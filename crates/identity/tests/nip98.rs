#![cfg(not(target_arch = "wasm32"))]

use base64::{Engine, engine::general_purpose::STANDARD};
use k256::schnorr::SigningKey;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_identity::{CredentialMechanism, Error, public_key, sign, verify};

// Published header from nostr-protocol/nips@ae0fd969, 98.md.
const OFFICIAL: &str = include_str!("nip98-vector.txt");
// Same request, re-signed with nostr-tools 2.23.9 finalizeEvent and secret scalar 3.
const CONFORMANT: &str = include_str!("conformant-vector.txt");
const OFFICIAL_URL: &str = "https://api.snort.social/api/v1/n5sp/list";
const URL: &str = "https://tixology.example/projects/demo/nodes?x=%2F&y=a";
const NOW: i64 = 1_682_327_852;
const BODY: &[u8] = br#"{"title":"demo"}"#;

fn secret(n: u8) -> String {
    format!("{n:064x}")
}

fn header() -> String {
    sign(&secret(1), URL, "POST", BODY, NOW, "first").unwrap()
}

fn decode_header(header: &str) -> Value {
    serde_json::from_slice(
        &STANDARD
            .decode(header.strip_prefix("Nostr ").unwrap())
            .unwrap(),
    )
    .unwrap()
}

fn encode_header(event: &Value) -> String {
    format!("Nostr {}", STANDARD.encode(event.to_string()))
}

fn resign(event: &mut Value) -> String {
    let message = json!([
        0,
        event["pubkey"],
        event["created_at"],
        event["kind"],
        event["tags"],
        event["content"]
    ]);
    let digest = Sha256::digest(message.to_string());
    let key = SigningKey::from_bytes(&hex::decode(secret(1)).unwrap()).unwrap();
    event["id"] = json!(hex::encode(digest));
    event["sig"] = json!(hex::encode(
        key.sign_raw(&digest, &[0; 32]).unwrap().to_bytes()
    ));
    encode_header(event)
}

#[test]
fn verifies_independently_signed_nip98_event() {
    let result = verify(CONFORMANT.trim_end(), OFFICIAL_URL, "GET", b"", NOW).unwrap();
    assert_eq!(result.mechanism, CredentialMechanism::Nostr);
    assert_eq!(result.credential_expires_at, None);
    assert_eq!(result.evidence, None);
    assert_eq!(
        result.principal,
        "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
    );
    assert_eq!(
        result.event_id,
        "fba3e7a1b75a8bb05a9e84630c20f6f685f4841e3b8df4f23f4d816e7fa4f025"
    );
    assert_eq!(result.valid_until, NOW + 60);
}

#[test]
fn rejects_id_mismatch_in_published_nip98_example() {
    // The original example signed a "url" tag. Later revisions renamed the
    // tag to "u" without replacing the event ID and signature.
    assert_eq!(
        verify(OFFICIAL.trim_end(), OFFICIAL_URL, "GET", b"", NOW),
        Err(Error::Event)
    );
}

#[test]
fn signs_for_three_disposable_identities() {
    let keys = [
        "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
        "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
    ];
    for (i, expected) in keys.into_iter().enumerate() {
        let secret = secret(i as u8 + 1);
        assert_eq!(public_key(&secret).unwrap(), expected);
        let header = sign(&secret, URL, "POST", BODY, NOW, "first").unwrap();
        assert_eq!(
            verify(&header, URL, "POST", BODY, NOW).unwrap().principal,
            expected
        );
    }
    assert!(public_key(&secret(0)).is_err());
    assert!(public_key("01").is_err());
}

#[test]
fn enforces_clock_window_in_both_directions() {
    let header = CONFORMANT.trim_end();
    for delta in [-60, 60] {
        assert!(verify(header, OFFICIAL_URL, "GET", b"", NOW + delta).is_ok());
    }
    for now in [i64::MIN, NOW - 61, NOW + 61, i64::MAX] {
        assert!(verify(header, OFFICIAL_URL, "GET", b"", now).is_err());
    }
}

#[test]
fn binds_exact_url_method_and_body() {
    let header = header();
    assert!(verify(&header, URL, "POST", BODY, NOW).is_ok());
    for (url, method, body) in [
        (
            "https://tixology.example/projects/demo/nodes?y=a&x=%2F",
            "POST",
            BODY,
        ),
        (URL, "post", BODY),
        (URL, "POST", &b""[..]),
        (URL, "POST", &b"{}"[..]),
    ] {
        assert!(verify(&header, url, method, body, NOW).is_err());
    }
    let unsigned_body = sign(&secret(1), URL, "POST", b"", NOW, "first").unwrap();
    assert!(verify(&unsigned_body, URL, "POST", BODY, NOW).is_err());
}

#[test]
fn rejects_invalid_event_id_and_signature() {
    let mut event = decode_header(&header());
    event["id"] = json!("0".repeat(64));
    assert!(verify(&encode_header(&event), URL, "POST", BODY, NOW).is_err());
    resign(&mut event);
    let alternate = sign(&secret(1), URL, "POST", BODY, NOW, "other").unwrap();
    event["sig"] = decode_header(&alternate)["sig"].clone();
    assert_eq!(
        verify(&encode_header(&event), URL, "POST", BODY, NOW),
        Err(Error::Signature)
    );
}

#[test]
fn rejects_wrong_kind_and_ambiguous_tags_even_when_signed() {
    let mut wrong_kind = decode_header(&header());
    wrong_kind["kind"] = json!(1);
    assert!(verify(&resign(&mut wrong_kind), URL, "POST", BODY, NOW).is_err());
    for tag in [
        ["u", URL],
        ["method", "POST"],
        ["payload", "bogus"],
        ["nonce", "again"],
    ] {
        let mut event = decode_header(&header());
        event["tags"].as_array_mut().unwrap().push(json!(tag));
        assert!(verify(&resign(&mut event), URL, "POST", BODY, NOW).is_err());
    }
}

#[test]
fn rejects_oversized_and_malformed_headers() {
    let mut event = decode_header(&header());
    event["tags"]
        .as_array_mut()
        .unwrap()
        .push(json!(["extra", "x".repeat(8192)]));
    assert_eq!(
        verify(&resign(&mut event), URL, "POST", BODY, NOW),
        Err(Error::Header)
    );
    for header in ["Nostr", "Nostr =bad?", "Nostr e30=", "Bearer token"] {
        assert!(verify(header, URL, "GET", b"", NOW).is_err());
    }
}

#[test]
fn distinct_nonces_produce_distinct_event_ids_in_the_same_second() {
    let first = verify(&header(), URL, "POST", BODY, NOW).unwrap();
    let retry = sign(&secret(1), URL, "POST", BODY, NOW, "retry").unwrap();
    let second = verify(&retry, URL, "POST", BODY, NOW).unwrap();
    assert_eq!(first.principal, second.principal);
    assert_ne!(first.event_id, second.event_id);
}

#[test]
fn accepts_multiple_ascii_spaces_after_authorization_scheme() {
    let encoded = CONFORMANT.trim_end().strip_prefix("Nostr ").unwrap();
    let header = format!("nOsTr   {encoded}");
    assert!(verify(&header, OFFICIAL_URL, "GET", b"", NOW).is_ok());
}

#[test]
fn rejects_negative_timestamps_even_within_the_clock_window() {
    let mut event = decode_header(&header());
    event["created_at"] = json!(-1);
    assert_eq!(
        verify(&resign(&mut event), URL, "POST", BODY, 0),
        Err(Error::Timestamp)
    );
    assert_eq!(
        verify(
            &sign(&secret(1), URL, "POST", BODY, 0, "nonce").unwrap(),
            URL,
            "POST",
            BODY,
            -1
        ),
        Err(Error::Timestamp)
    );
}

#[test]
fn validates_an_explicit_payload_digest_for_an_empty_body() {
    let mut event = decode_header(&sign(&secret(1), URL, "POST", b"", NOW, "nonce").unwrap());
    event["tags"].as_array_mut().unwrap().push(json!([
        "payload",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    ]));
    let explicit_digest = resign(&mut event);
    assert!(verify(&explicit_digest, URL, "POST", b"", NOW).is_ok());
    assert_eq!(
        verify(&explicit_digest, URL, "POST", BODY, NOW),
        Err(Error::Request)
    );
}

#[test]
fn rejects_malformed_url_tags_even_when_signed() {
    for tag in [json!(["u"]), json!(["u", URL, "extra"])] {
        let mut event = decode_header(&header());
        event["tags"][0] = tag;
        assert_eq!(
            verify(&resign(&mut event), URL, "POST", BODY, NOW),
            Err(Error::Event)
        );
    }
}

#[test]
fn rejects_noncanonical_uppercase_event_ids() {
    let mut event = decode_header(&header());
    event["id"] = json!(event["id"].as_str().unwrap().to_ascii_uppercase());
    assert_eq!(
        verify(&encode_header(&event), URL, "POST", BODY, NOW),
        Err(Error::Event)
    );
}

#[test]
fn signs_with_fresh_auxiliary_randomness_without_changing_event_id() {
    let first = header();
    let second = header();
    let first_event = decode_header(&first);
    let second_event = decode_header(&second);
    assert_eq!(first_event["id"], second_event["id"]);
    assert_ne!(first_event["sig"], second_event["sig"]);
    assert!(verify(&first, URL, "POST", BODY, NOW).is_ok());
    assert!(verify(&second, URL, "POST", BODY, NOW).is_ok());
}
