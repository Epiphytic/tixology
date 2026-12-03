mod common;
#[path = "common/delegation.rs"]
mod delegation;
// Each integration binary uses a subset of the shared socket fixture.
#[allow(dead_code)]
#[path = "common/socket.rs"]
mod socket;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use common::Project;
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

const ISSUER: &str = "https://issuer.tixology.test";
const AUDIENCE: &str = "urn:tixology:conformance";

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn key(id: u8) -> SigningKey {
    let mut secret = [0; 32];
    secret[31] = id;
    SigningKey::from_slice(&secret).unwrap()
}

fn public(id: u8) -> Value {
    let sk = key(id);
    let point = sk.verifying_key().to_encoded_point(false);
    json!({"crv":"P-256","kty":"EC","x":B64.encode(point.x().unwrap()),"y":B64.encode(point.y().unwrap())})
}

fn sign(key_id: u8, header: Value, claims: Value) -> String {
    let signing_input = format!(
        "{}.{}",
        B64.encode(header.to_string()),
        B64.encode(claims.to_string())
    );
    let sig: Signature = key(key_id).sign(signing_input.as_bytes());
    format!("{signing_input}.{}", B64.encode(sig.to_bytes()))
}

fn principal(p: &Project, subject: u8) -> String {
    let sub = format!("agent-{subject}");
    let mut hash = Sha256::new();
    hash.update(b"tixology/jwt-principal/v1");
    for field in [ISSUER, sub.as_str(), p.0.rsplit('/').next().unwrap()] {
        hash.update((field.len() as u64).to_be_bytes());
        hash.update(field.as_bytes());
    }
    format!("jwt:{:x}", hash.finalize())
}

fn token(subject: u8, bound: bool, exp: i64) -> String {
    let mut claims = json!({"iss":ISSUER,"aud":[AUDIENCE],"sub":format!("agent-{subject}"),"iat":now()-1,"exp":exp});
    if bound {
        claims["cnf"] = json!({"jkt":B64.encode(Sha256::digest(public(subject+10).to_string()))});
    }
    sign(
        1,
        json!({"alg":"ES256","typ":"at+jwt","kid":"fixture"}),
        claims,
    )
}

fn proof(sub: u8, token: &str, method: &str, url: &str, body: &str) -> String {
    sign(
        sub + 10,
        json!({"alg":"ES256","typ":"dpop+jwt","jwk":public(sub+10)}),
        json!({"htm":method,"htu":url.split('?').next().unwrap(),"target":url,
        "body_sha256":format!("{:x}",Sha256::digest(body.as_bytes())),
        "iat":now(),"jti":common::nonce(),"ath":B64.encode(Sha256::digest(token.as_bytes()))}),
    )
}

#[test]
#[ignore = "requires the local Worker storage probe"]
fn worker_hibernates_until_jwt_expires() {
    let p = Project::new();
    p.bootstrap();
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id": "jwt-watch",
            "parent_id": "root-task",
            "branch": "/task/",
            "recipient": principal(&p, 1),
            "actions": ["read"]
        })),
        201,
    );
    let bearer = format!("Bearer {}", token(1, false, now() + 14));
    let mut watch = socket::Watch::with_header(&p, "/watch?branch=/task/", &bearer);
    let marker = || p.check(1, "GET", "/_watch-instance", None, 200);
    let before = marker();
    assert!(before.is_number(), "invalid instance marker {before}");

    // Leave the object idle past workerd's hibernation interval. The JWT
    // alarm alone must wake the object and close the original socket.
    std::thread::sleep(std::time::Duration::from_secs(11));
    watch.expect_access_ended();
    let after = marker();
    assert!(after.is_number(), "invalid instance marker {after}");
    assert_ne!(before, after, "project did not hibernate");
}

#[test]
fn jwt_delegation_uses_the_same_authority_contract_as_nostr() {
    let p = Project::new();
    p.check(
        1,
        "POST",
        "/bootstrap",
        Some(json!({"recipient":principal(&p,1)})),
        201,
    );
    delegation::exercise(
        |k| principal(&p, k),
        |k, method, path, data, expected| {
            let token = token(k, true, now() + 120);
            let body = data.map(|v| v.to_string()).unwrap_or_default();
            let proof = proof(k, &token, method, &format!("{}{path}", p.0), &body);
            let (status, _, result) = p.send_headers(
                method,
                path,
                body.as_bytes(),
                Some(&format!("DPoP {token}")),
                Some(&proof),
            );
            assert_eq!(status, expected, "{method} {path}: {result}");
        },
    );
}

#[test]
fn reusable_read_tokens_expire_on_watch_and_mutation_proofs_cannot_be_replayed() {
    let p = Project::new();
    p.bootstrap();
    p.check(1,"POST","/grants",Some(json!({"id":"jwt-task","parent_id":"root-task","branch":"/task/","recipient":principal(&p,1),"actions":["read","write"]})),201);
    let token_bound = token(1, true, now() + 120);
    let target = "/nodes";
    let body = json!({"id":"first","path":"/task/first/","title":"First"}).to_string();
    let proof = proof(1, &token_bound, "POST", &format!("{}{target}", p.0), &body);
    let send = |auth: &str, proof: Option<&str>, body: &str| {
        p.send_headers("POST", target, body.as_bytes(), Some(auth), proof)
            .0
    };
    let auth = format!("DPoP {token_bound}");
    for (auth_values, proofs) in [
        (vec![auth.as_str()], vec![proof.as_str(), "extra"]),
        (vec![auth.as_str(), "Bearer extra"], vec![proof.as_str()]),
    ] {
        assert_eq!(
            p.send_credentials("POST", target, body.as_bytes(), &auth_values, &proofs)
                .0,
            401
        );
    }
    assert_eq!(send(&auth, Some(&proof), "{}"), 401);
    assert_eq!(send(&auth, Some(&proof), &body), 201);
    let (status, _, response) =
        p.send_headers("POST", target, body.as_bytes(), Some(&auth), Some(&proof));
    assert_eq!(status, 409);
    assert_eq!(
        serde_json::from_str::<Value>(&response).unwrap()["error"],
        "mutation event already consumed"
    );
    let bearer = format!("Bearer {}", token(1, false, now() + 3));
    assert_eq!(send(&bearer, None, &body), 401);
    let mut watch = socket::Watch::with_header(&p, "/watch?branch=/task/", &bearer);
    for _ in 0..2 {
        assert_eq!(p.send("GET", "/nodes/first", b"", Some(&bearer)).0, 200);
    }
    watch.expect_access_ended();
    assert_eq!(p.send("GET", "/nodes/first", b"", Some(&bearer)).0, 401);
}

#[test]
#[ignore = "release-profile signature verification latency"]
fn signed_request_verification_profile() {
    use std::hint::black_box;
    use std::time::Instant;
    let config =
        tixology_identity::JwtConfig::from_json(include_str!("../fixtures/jwt-config.json"))
            .unwrap();
    let at = now();
    let url = "https://api.example/projects/bench/nodes";
    let body = "{}";
    let bound = token(1, true, at + 120);
    let signed_proof = proof(1, &bound, "POST", url, body);
    let nostr =
        tixology_identity::sign(&common::key(1), url, "POST", body.as_bytes(), at, "profile")
            .unwrap();
    for (label, auth, proof, method) in [
        ("NIP-98", nostr, None, "POST"),
        (
            "JWT Bearer",
            format!("Bearer {}", token(1, false, at + 120)),
            None,
            "GET",
        ),
        (
            "JWT DPoP",
            format!("DPoP {bound}"),
            Some(signed_proof.as_str()),
            "POST",
        ),
    ] {
        let mut samples = Vec::new();
        for i in 0..501 {
            let start = Instant::now();
            let verified = tixology_identity::verify_http(
                black_box(&auth),
                proof,
                Some(&config),
                "bench",
                url,
                method,
                body.as_bytes(),
                at,
                method == "GET",
            )
            .unwrap();
            black_box(verified);
            if i > 0 {
                samples.push(start.elapsed().as_nanos());
            }
        }
        samples.sort_unstable();
        println!(
            "{label} verification (500 warm) p50={} ns p95={} ns",
            samples[249], samples[474]
        );
    }
}
#[test]
fn lease_and_idle_jwt_expirations_each_wake_watchers() {
    let p = Project::new();
    p.bootstrap();
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id":"jwt-task","parent_id":"root-task","branch":"/task/",
            "recipient":principal(&p,1),"actions":["read"]
        })),
        201,
    );
    for task in ["first", "second"] {
        p.check(
            1,
            "POST",
            "/nodes",
            Some(json!({
                "id":task,"path":format!("/task/{task}/"),"title":task
            })),
            201,
        );
    }
    let mut control = socket::Watch::connect(&p, 1, "/watch?branch=/task/&status=open");
    let mut short = socket::Watch::with_header(
        &p,
        "/watch?branch=/task/&status=completed",
        &format!("Bearer {}", token(1, false, now() + 3)),
    );
    let mut long = socket::Watch::with_header(
        &p,
        "/watch?branch=/task/&status=completed",
        &format!("Bearer {}", token(1, false, now() + 5)),
    );
    p.check(
        1,
        "POST",
        "/tasks/first/claim",
        Some(json!({"lease_seconds":1})),
        200,
    );
    p.check(
        1,
        "POST",
        "/tasks/second/claim",
        Some(json!({"lease_seconds":7})),
        200,
    );
    assert_eq!(control.event()["id"], "first");
    short.expect_access_ended();
    long.expect_access_ended();
    assert_eq!(control.event()["id"], "second");
}
