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

const OIDC_PROFILE: &str = "oidc-fixture";
const OIDC_ISSUER: &str = "https://oidc.tixology.test";
const OIDC_AUDIENCE: &str = "urn:tixology:oidc-conformance";
const SVID_PROFILE: &str = "svid-fixture";
const SVID_AUDIENCE: &str = "urn:tixology:svid-conformance";

fn oidc_token(subject: u8, bound: bool, rotated: bool, groups: Value, lifetime: i64) -> String {
    let mut claims = json!({
        "iss": OIDC_ISSUER, "aud":[OIDC_AUDIENCE], "sub":format!("agent-{subject}"),
        "iat":now()-1, "exp":now()+lifetime, "groups":groups
    });
    if bound {
        claims["cnf"] = json!({"jkt":B64.encode(Sha256::digest(public(subject+10).to_string()))});
    }
    let (key, kid) = if rotated {
        (4, "oidc-next")
    } else {
        (2, "oidc-current")
    };
    sign(key, json!({"alg":"ES256","typ":"at+jwt","kid":kid}), claims)
}

fn svid_token(id: &str, rotated: bool, lifetime: i64) -> String {
    let (key, kid) = if rotated {
        (5, "svid-next")
    } else {
        (3, "svid-current")
    };
    sign(
        key,
        json!({"alg":"ES256","typ":"JWT","kid":kid}),
        json!({
            "sub":id, "aud":[SVID_AUDIENCE], "iat":now()-1, "exp":now()+lifetime
        }),
    )
}

fn project_id(p: &Project) -> &str {
    p.0.rsplit('/').next().unwrap()
}

fn pool_task_read(p: &Project, id: &str) {
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id":id, "parent_id":"root-task", "recipient":"pool:workers",
            "branch":"/task/", "actions":["read"], "delegable":false
        })),
        201,
    );
}

fn bind_oidc_workers(p: &Project) {
    p.check(
        1,
        "POST",
        "/pool-bindings",
        Some(json!({
            "id":"oidc-workers","pool":"workers","membership":{
                "kind":"oidc","issuer":OIDC_ISSUER,"audience":OIDC_AUDIENCE,
                "claim":"groups","value":"workers"
            }
        })),
        201,
    );
}

#[allow(clippy::too_many_arguments)]
fn expect_selected(
    p: &Project,
    method: &str,
    path: &str,
    payload: Value,
    auth: &str,
    proof: Option<&str>,
    profile: Option<&str>,
    expected: u16,
) -> Value {
    let payload = if payload.is_null() {
        String::new()
    } else {
        payload.to_string()
    };
    let (status, _, body) = p.send_selected(
        method,
        path,
        payload.as_bytes(),
        &[auth],
        proof.as_slice(),
        profile,
    );
    assert_eq!(status, expected, "{method} {path}: {body}");
    serde_json::from_str(&body).unwrap_or(Value::Null)
}

fn oidc_write(
    p: &Project,
    subject: u8,
    path: &str,
    body: Value,
    rotated: bool,
    status: u16,
) -> Value {
    let token = oidc_token(subject, true, rotated, json!(["workers"]), 120);
    let proof = proof(
        subject,
        &token,
        "POST",
        &format!("{}{path}", p.0),
        &body.to_string(),
    );
    expect_selected(
        p,
        "POST",
        path,
        body,
        &format!("DPoP {token}"),
        Some(&proof),
        Some(OIDC_PROFILE),
        status,
    )
}

#[test]
fn federated_oidc_pool_preserves_individual_authority_and_rechecks_live_watches() {
    let p = Project::new();
    p.bootstrap();
    bind_oidc_workers(&p);
    pool_task_read(&p, "pool-read");
    for (id, subject) in [("first", 1), ("second", 2)] {
        let principal = tixology_identity::jwt_principal(
            OIDC_ISSUER,
            &format!("agent-{subject}"),
            project_id(&p),
        );
        p.check(
            1,
            "POST",
            "/nodes",
            Some(json!({"id":id,"path":format!("/task/{id}/"),"title":id})),
            201,
        );
        p.check(
            1,
            "POST",
            "/grants",
            Some(json!({
                "id":id,"parent_id":"root-task","recipient":principal,
                "branch":format!("/task/{id}/"),"actions":["read","claim","write"],"delegable":false
            })),
            201,
        );
    }
    for groups in [
        json!("workers"),
        json!(["workers", 123]),
        json!(["workers-almost"]),
    ] {
        let malformed = format!("Bearer {}", oidc_token(3, false, false, groups, 120));
        expect_selected(
            &p,
            "GET",
            "/nodes/first",
            Value::Null,
            &malformed,
            None,
            Some(OIDC_PROFILE),
            404,
        );
    }
    let member = |subject| {
        format!(
            "Bearer {}",
            oidc_token(subject, false, false, json!(["workers"]), 120)
        )
    };
    let one = member(1);
    let two = member(2);
    for auth in [&one, &two] {
        expect_selected(
            &p,
            "GET",
            "/nodes/first",
            Value::Null,
            auth,
            None,
            Some(OIDC_PROFILE),
            200,
        );
        expect_selected(
            &p,
            "GET",
            "/nodes/second",
            Value::Null,
            auth,
            None,
            Some(OIDC_PROFILE),
            200,
        );
    }
    expect_selected(
        &p,
        "GET",
        "/nodes/first",
        Value::Null,
        &one,
        None,
        None,
        401,
    );
    expect_selected(
        &p,
        "GET",
        "/nodes/first",
        Value::Null,
        &one,
        None,
        Some(SVID_PROFILE),
        401,
    );
    expect_selected(
        &p,
        "POST",
        "/tasks/first/claim",
        json!({"lease_seconds":30}),
        &one,
        None,
        Some(OIDC_PROFILE),
        401,
    );
    oidc_write(
        &p,
        3,
        "/tasks/first/claim",
        json!({"lease_seconds":30}),
        false,
        403,
    );
    let lease1 = oidc_write(
        &p,
        1,
        "/tasks/first/claim",
        json!({"lease_seconds":30}),
        false,
        200,
    );
    let lease2 = oidc_write(
        &p,
        2,
        "/tasks/second/claim",
        json!({"lease_seconds":30}),
        false,
        200,
    );
    let renew = |token: &Value| json!({"lease_seconds":30,"token":token});
    oidc_write(
        &p,
        1,
        "/tasks/first/heartbeat",
        renew(&lease1["token"]),
        true,
        200,
    );
    oidc_write(
        &p,
        2,
        "/tasks/first/heartbeat",
        renew(&lease1["token"]),
        false,
        403,
    );

    let mut watch = socket::Watch::with_profile(
        &p,
        "/watch?branch=/task/&status=completed",
        &one,
        Some(OIDC_PROFILE),
    );
    p.check(1, "POST", "/pool-bindings/oidc-workers/remove", None, 200);
    watch.expect_access_ended();
    expect_selected(
        &p,
        "GET",
        "/nodes/second",
        Value::Null,
        &one,
        None,
        Some(OIDC_PROFILE),
        404,
    );
    expect_selected(
        &p,
        "GET",
        "/nodes/first",
        Value::Null,
        &one,
        None,
        Some(OIDC_PROFILE),
        200,
    );

    let user1 = tixology_identity::jwt_principal(OIDC_ISSUER, "agent-1", project_id(&p));
    p.check(
        1,
        "POST",
        &format!("/principals/{user1}/disable"),
        None,
        200,
    );
    oidc_write(
        &p,
        1,
        "/tasks/first/heartbeat",
        renew(&lease1["token"]),
        true,
        403,
    );
    p.check(
        1,
        "POST",
        "/tasks/first/claim",
        Some(json!({"lease_seconds":30})),
        200,
    );
    oidc_write(
        &p,
        2,
        "/tasks/second/heartbeat",
        renew(&lease2["token"]),
        true,
        200,
    );
}

#[test]
fn federated_svid_profiles_enforce_exact_identity_and_read_only_tokens() {
    let p = Project::new();
    p.bootstrap();
    pool_task_read(&p, "pool-read");
    let one = "spiffe://tixology.test/agents/one";
    let two = "spiffe://tixology.test/agents/two";
    p.check(
        1,
        "POST",
        "/pool-bindings",
        Some(json!({
            "id":"svid-one","pool":"workers","membership":{"kind":"spiffe","id":one}
        })),
        201,
    );
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":"a","path":"/task/a/","title":"A"})),
        201,
    );
    let second = tixology_identity::spiffe_principal(two, project_id(&p)).unwrap();
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id":"direct","parent_id":"root-task","recipient":second,
            "branch":"/task/a/","actions":["read","claim","write"],"delegable":false
        })),
        201,
    );
    let auth1 = format!("Bearer {}", svid_token(one, false, 120));
    let auth2 = format!("Bearer {}", svid_token(two, true, 120));
    for (auth, expected) in [(&auth1, 200), (&auth2, 200)] {
        expect_selected(
            &p,
            "GET",
            "/nodes/a",
            Value::Null,
            auth,
            None,
            Some(SVID_PROFILE),
            expected,
        );
        expect_selected(
            &p,
            "POST",
            "/tasks/a/claim",
            json!({"lease_seconds":30}),
            auth,
            None,
            Some(SVID_PROFILE),
            401,
        );
    }
    for (id, expected) in [
        ("spiffe://tixology.test/agents/one-too", 404),
        ("spiffe://outside.test/agents/one", 401),
    ] {
        let auth = format!("Bearer {}", svid_token(id, false, 120));
        expect_selected(
            &p,
            "GET",
            "/nodes/a",
            Value::Null,
            &auth,
            None,
            Some(SVID_PROFILE),
            expected,
        );
    }
    expect_selected(&p, "GET", "/nodes/a", Value::Null, &auth1, None, None, 401);
    let mut watch = socket::Watch::with_profile(&p, "/watch?task=a", &auth1, Some(SVID_PROFILE));
    let first = tixology_identity::spiffe_principal(one, project_id(&p)).unwrap();
    p.check(
        1,
        "POST",
        &format!("/principals/{first}/disable"),
        None,
        200,
    );
    watch.expect_access_ended();
    let rotated = format!("Bearer {}", svid_token(one, true, 120));
    expect_selected(
        &p,
        "GET",
        "/nodes/a",
        Value::Null,
        &rotated,
        None,
        Some(SVID_PROFILE),
        403,
    );
    expect_selected(
        &p,
        "GET",
        "/nodes/a",
        Value::Null,
        &auth2,
        None,
        Some(SVID_PROFILE),
        200,
    );
}
