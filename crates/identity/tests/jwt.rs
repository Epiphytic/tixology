#![cfg(not(target_arch = "wasm32"))]

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_identity::{CredentialMechanism, JwtConfig, jwt_principal, sign_dpop, verify_http};

const ISSUER: &str = "https://issuer.example/";
const ORIGIN: &str = "https://api.example";
const TARGET: &str = "https://api.example/projects/demo/nodes?q=%2F";
const BODY: &[u8] = br#"{"title":"Demo"}"#;
const NOW: i64 = 10_000;

fn key(number: u8) -> SigningKey {
    let mut bytes = [0; 32];
    bytes[31] = number;
    SigningKey::from_slice(&bytes).unwrap()
}

fn jwk(number: u8) -> Value {
    let point = key(number).verifying_key().to_encoded_point(false);
    json!({"kty":"EC", "crv":"P-256", "x":B64.encode(point.x().unwrap()), "y":B64.encode(point.y().unwrap())})
}

fn thumbprint(number: u8) -> String {
    let jwk = jwk(number);
    let canonical = format!(
        r#"{{"crv":"P-256","kty":"EC","x":{},"y":{}}}"#,
        jwk["x"], jwk["y"],
    );
    B64.encode(Sha256::digest(canonical))
}

fn config_json() -> Value {
    let mut first = jwk(1);
    first["kid"] = json!("first");
    let mut second = jwk(2);
    second["kid"] = json!("second");
    json!({"issuer":ISSUER,"audience":ORIGIN,"jwks":{"keys":[first,second]}})
}

fn config() -> JwtConfig {
    JwtConfig::from_json(&config_json().to_string()).unwrap()
}

fn claims() -> Value {
    json!({"iss":ISSUER,"sub":"agent","aud":["other",ORIGIN],"iat":NOW - 5,"exp":NOW + 20,"roles":["ignored"]})
}

fn access_header() -> Value {
    json!({"alg":"ES256","typ":"at+jwt","kid":"second"})
}

fn compact(header: &Value, claims: &Value, key_number: u8) -> String {
    compact_json(&header.to_string(), &claims.to_string(), key_number)
}

fn compact_json(header: &str, claims: &str, key_number: u8) -> String {
    let input = format!("{}.{}", B64.encode(header), B64.encode(claims));
    let signature: Signature = key(key_number).sign(input.as_bytes());
    format!("{input}.{}", B64.encode(signature.to_bytes()))
}

fn bearer(token: &str, now: i64, read_only: bool) -> tixology_identity::Verified {
    verify_http(
        &format!("Bearer {token}"),
        None,
        Some(&config()),
        "demo",
        TARGET,
        "GET",
        b"",
        now,
        read_only,
    )
    .unwrap()
}

#[test]
fn reuses_a_pinned_bearer_token_for_reads_with_a_project_local_identity() {
    let token = compact(&access_header(), &claims(), 2);
    let first = bearer(&token, NOW, true);
    let second = bearer(&token, NOW + 1, true);
    assert_eq!(first.principal, jwt_principal(ISSUER, "agent", "demo"));
    assert_eq!(first.principal, second.principal);
    assert_ne!(first.principal, jwt_principal(ISSUER, "agent", "sibling"));
    assert_ne!(jwt_principal("ab", "c", "d"), jwt_principal("a", "bc", "d"));
    assert!(first.principal.starts_with("jwt:"));
    assert_eq!(first.principal.len(), 68);
    assert_eq!(first.mechanism, CredentialMechanism::JwtBearer);
    assert_eq!(first.credential_expires_at, Some(NOW + 20));
    assert_eq!(first.jwt_expires_at, Some(NOW + 20));
    assert_eq!(first.valid_until, NOW + 19);

    let header = format!("Bearer {token}");
    for (cfg, now, read_only) in [
        (None, NOW, true),
        (Some(config()), NOW, false),
        (Some(config()), NOW + 20, true),
    ] {
        assert!(
            verify_http(
                &header,
                None,
                cfg.as_ref(),
                "demo",
                TARGET,
                "GET",
                b"",
                now,
                read_only
            )
            .is_err()
        );
    }
}

#[test]
fn rejects_invalid_config_and_jose_overrides() {
    for field in ["crit", "jku", "jwk", "x5u", "x5c", "b64"] {
        let mut header = access_header();
        header[field] = Value::Null;
        let token = compact(&header, &claims(), 2);
        assert!(verify_bearer(&token).is_err(), "{field}");
    }
    for (field, value) in [("typ", "JWT"), ("alg", "none"), ("kid", "unknown")] {
        let mut header = access_header();
        header[field] = json!(value);
        assert!(
            verify_bearer(&compact(&header, &claims(), 2)).is_err(),
            "{field}"
        );
    }
    assert!(verify_bearer(&compact(&access_header(), &claims(), 1)).is_err());
    let token = compact(&access_header(), &claims(), 2);
    assert!(verify_bearer(&format!("{token}=")).is_err());
    assert!(verify_bearer(&format!("{token}.extra")).is_err());
    assert!(
        verify_bearer(&compact_json(
            r#"{"alg":"ES256","typ":"at+jwt","kid":"second","kid":"second"}"#,
            &claims().to_string(),
            2,
        ))
        .is_err()
    );
    for field in ["kid", "x", "crv"] {
        let mut config = config_json();
        config["jwks"]["keys"][1][field] = json!(if field == "kid" { "first" } else { "invalid" });
        assert!(
            JwtConfig::from_json(&config.to_string()).is_err(),
            "{field}"
        );
    }
}

fn verify_bearer(token: &str) -> Result<tixology_identity::Verified, tixology_identity::Error> {
    verify_http(
        &format!("Bearer {token}"),
        None,
        Some(&config()),
        "demo",
        TARGET,
        "GET",
        b"",
        NOW,
        true,
    )
}

#[test]
fn rejects_untrusted_claims_and_invalid_time_windows() {
    for (field, value) in [
        ("iss", json!("https://issuer.example")),
        ("aud", json!("elsewhere")),
        ("sub", json!("")),
        ("iat", json!(NOW + 61)),
        ("iat", json!(-1)),
        ("exp", json!(NOW + 3600)),
        ("exp", json!(NOW - 5)),
        ("nbf", json!(NOW + 61)),
        ("nbf", Value::Null),
        ("cnf", Value::Null),
        ("cnf", json!({"jwk": jwk(3)})),
    ] {
        let mut claims = claims();
        claims[field] = value;
        assert!(
            verify_bearer(&compact(&access_header(), &claims, 2)).is_err(),
            "{field}"
        );
    }
    let mut scalar = claims();
    scalar["aud"] = json!(ORIGIN);
    scalar["exp"] = json!(NOW + 120);
    scalar["nbf"] = json!(NOW + 60);
    assert!(verify_bearer(&compact(&access_header(), &scalar, 2)).is_ok());
    scalar["nbf"] = json!(NOW + 61);
    assert!(verify_bearer(&compact(&access_header(), &scalar, 2)).is_err());
    scalar["nbf"] = json!(NOW + 10);
    scalar["exp"] = json!(NOW + 10);
    assert!(verify_bearer(&compact(&access_header(), &scalar, 2)).is_err());
}

fn bound_token() -> String {
    let mut claims = claims();
    claims["cnf"] = json!({"jkt":thumbprint(3)});
    compact(&access_header(), &claims, 2)
}

#[test]
fn dpop_binds_token_key_method_exact_target_and_body() {
    let token = bound_token();
    let header = format!("DPoP {token}");
    let config = config();
    let verify = |header: &str,
                  proof: Option<&str>,
                  target: &str,
                  method: &str,
                  body: &[u8],
                  now,
                  read_only| {
        verify_http(
            header,
            proof,
            Some(&config),
            "demo",
            target,
            method,
            body,
            now,
            read_only,
        )
    };
    let proof = sign_dpop(
        &format!("{:064x}", 3),
        &token,
        "POST",
        TARGET,
        BODY,
        NOW,
        "proof-1",
    )
    .unwrap();
    let result = verify(&header, Some(&proof), TARGET, "POST", BODY, NOW, false).unwrap();
    assert_eq!(result.valid_until, NOW + 19);
    assert_eq!(result.mechanism, CredentialMechanism::JwtDpop);
    assert_eq!(result.credential_expires_at, Some(NOW + 20));
    assert_eq!(result.jwt_expires_at, Some(NOW + 20));
    assert!(result.event_id.starts_with("jwt:"));
    assert_eq!(
        verify(&header, Some(&proof), TARGET, "POST", BODY, NOW, false)
            .unwrap()
            .event_id,
        result.event_id
    );
    for (target, method, body) in [
        (
            "https://api.example/projects/demo/nodes?q=%2f",
            "POST",
            BODY,
        ),
        (TARGET, "PUT", BODY),
        (TARGET, "POST", b" " as &[u8]),
    ] {
        assert!(verify(&header, Some(&proof), target, method, body, NOW, false).is_err());
    }
    assert!(verify(&header, None, TARGET, "POST", BODY, NOW, true).is_err());
    assert!(verify_bearer(&token).is_err());
    let stale = sign_dpop(
        &format!("{:064x}", 3),
        &token,
        "POST",
        TARGET,
        BODY,
        NOW - 60,
        "stale",
    )
    .unwrap();
    assert_eq!(
        verify(&header, Some(&stale), TARGET, "POST", BODY, NOW, false)
            .unwrap()
            .valid_until,
        NOW
    );
    assert!(verify(&header, Some(&stale), TARGET, "POST", BODY, NOW + 1, false).is_err());
    let other_token = compact(&access_header(), &claims(), 2);
    for (private_key, proof_token) in [(4, token.as_str()), (3, other_token.as_str())] {
        let proof = sign_dpop(
            &format!("{private_key:064x}"),
            proof_token,
            "POST",
            TARGET,
            BODY,
            NOW,
            "proof-2",
        )
        .unwrap();
        assert!(verify(&header, Some(&proof), TARGET, "POST", BODY, NOW, false).is_err());
    }
    let no_binding = compact(&access_header(), &claims(), 2);
    assert!(
        verify(
            &format!("DPoP {no_binding}"),
            Some(&proof),
            TARGET,
            "POST",
            BODY,
            NOW,
            true
        )
        .is_err()
    );
}

#[test]
fn signs_token_endpoint_proof_and_resource_proof_with_separate_nonce_claims() {
    use p256::ecdsa::signature::Verifier;
    use tixology_identity::{sign_dpop_with_nonce, sign_token_endpoint_dpop};

    let secret = format!("{:064x}", 3);
    let jti = "nonce-retry";
    let endpoint = "https://issuer.example/token?tenant=work";
    let binding = thumbprint(3);
    let proof =
        sign_token_endpoint_dpop(&secret, endpoint, NOW, jti, Some("issuer.nonce")).unwrap();
    let (signed, raw_signature) = proof.rsplit_once('.').unwrap();
    let (header, payload) = signed.split_once('.').unwrap();
    let decode =
        |input: &str| -> Value { serde_json::from_slice(&B64.decode(input).unwrap()).unwrap() };
    let header = decode(header);
    assert_eq!(header["typ"], "dpop+jwt");
    assert_eq!(header["alg"], "ES256");
    assert_eq!(header["jwk"], jwk(3));
    key(3)
        .verifying_key()
        .verify(
            signed.as_bytes(),
            &Signature::from_slice(&B64.decode(raw_signature).unwrap()).unwrap(),
        )
        .unwrap();
    assert_eq!(
        decode(payload),
        json!({"htm":"POST","htu":"https://issuer.example/token","iat":NOW,
        "jti":jti,"nonce":"issuer.nonce"})
    );

    let mut access_claims = claims();
    access_claims["cnf"] = json!({"jkt":binding});
    let access = compact(&access_header(), &access_claims, 2);
    let proof = sign_dpop_with_nonce(
        &secret,
        &access,
        "PUT",
        TARGET,
        BODY,
        NOW,
        jti,
        Some("resource.nonce"),
    )
    .unwrap();
    let payload = decode(proof.split('.').nth(1).unwrap());
    assert_eq!(payload["nonce"], "resource.nonce");
    assert_eq!(payload["target"], TARGET);
    assert_eq!(payload["ath"], B64.encode(Sha256::digest(&access)));
    assert!(
        verify_http(
            &format!("DPoP {access}"),
            Some(&proof),
            Some(&config()),
            "demo",
            TARGET,
            "PUT",
            BODY,
            NOW,
            false
        )
        .is_ok()
    );
    let proof_header = decode(proof.split('.').next().unwrap());
    let mut malformed_payload = payload;
    malformed_payload["nonce"] = json!("invalid nonce");
    let malformed_proof = compact(&proof_header, &malformed_payload, 3);
    assert!(
        verify_http(
            &format!("DPoP {access}"),
            Some(&malformed_proof),
            Some(&config()),
            "demo",
            TARGET,
            "PUT",
            BODY,
            NOW,
            false
        )
        .is_err()
    );
    assert!(
        sign_token_endpoint_dpop(&secret, "https://issuer.example/to\tken", NOW, jti, None)
            .is_err()
    );
    for invalid in ["", "space separated", "back\\slash", "\"quote"] {
        assert!(sign_token_endpoint_dpop(&secret, endpoint, NOW, jti, Some(invalid)).is_err());
    }
}
