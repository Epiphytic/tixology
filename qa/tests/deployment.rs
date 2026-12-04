#[allow(dead_code)] // Shared project fixtures also cover the legacy bootstrap flow.
mod common;
#[path = "common/socket.rs"]
mod socket;

use common::{Project, pubkey};
use serde_json::{Value, json};
use socket::Watch;
use std::time::Instant;

fn endpoint(path: &str) -> Project {
    Project(format!(
        "{}{path}",
        std::env::var("TIXOLOGY_TEST_URL").unwrap()
    ))
}
fn authority() -> Project {
    endpoint("/v1/deployment")
}
fn project(name: &str) -> Project {
    endpoint(&format!("/projects/{name}"))
}
fn epoch(cold: u8, working: u8, id: &str) {
    let result = std::process::Command::new(std::env::var("TIXOLOGY_TEST_CLI").unwrap())
        .env_remove("TIXOLOGY_SITE")
        .env_remove("TIXOLOGY_ACCESS_TOKEN")
        .env_remove("TIXOLOGY_DPOP_SECRET_KEY")
        .env("TIXOLOGY_SECRET_KEY", common::key(cold))
        .args([
            "--origin",
            &std::env::var("TIXOLOGY_TEST_URL").unwrap(),
            "authority",
            "epoch",
            id,
            &pubkey(working),
        ])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let grant: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(grant["id"], id);
    assert_eq!(grant["recipient"], pubkey(working));
}
fn grant(signer: u8, parent: &str, recipient: u8, id: &str) -> Value {
    authority().check(
        signer,
        "POST",
        "/grants",
        Some(json!({"id":id,"parent_id":parent,"recipient":pubkey(recipient)})),
        201,
    )
}
fn revoke(signer: u8, target: u8) {
    authority().check(
        signer,
        "POST",
        &format!("/keys/{}/revoke", pubkey(target)),
        None,
        200,
    );
}
fn denied(p: &Project, signer: u8, method: &str, route: &str, body: Option<Value>) {
    let payload = body.map(|v| v.to_string()).unwrap_or_default();
    let auth = p.signed(signer, method, route, payload.as_bytes());
    let (status, result) = p.send(method, route, payload.as_bytes(), Some(&auth));
    assert!(
        matches!(status, 403 | 404),
        "{method} {route}: {status} {result}"
    );
}
fn node(id: &str) -> Value {
    json!({"id":id,"path":format!("/task/{id}/"),"title":id})
}

#[test]
#[ignore = "run by qa/deployment.py against isolated cold-root hosts"]
fn delegate_and_revoke() {
    let registry = authority();
    let projects = [project("first"), project("second")];
    denied(
        &registry,
        2,
        "POST",
        "/epochs",
        Some(json!({"id":"fake","recipient":pubkey(2)})),
    );
    epoch(11, 2, "working");
    let intermediary = grant(2, "working", 3, "intermediary");
    grant(3, "intermediary", 4, "descendant");
    let other = grant(2, "working", 5, "other");
    grant(5, "other", 4, "independent");

    for p in &projects {
        denied(
            p,
            1,
            "POST",
            "/bootstrap",
            Some(json!({"recipient":pubkey(1)})),
        );
        p.check(
            2,
            "POST",
            "/bootstrap",
            Some(json!({"recipient":pubkey(2)})),
            201,
        );
        p.check(3, "POST", "/nodes", Some(node("one")), 201);
        p.check(4, "GET", "/nodes/one", None, 200);
        p.check(
            3,
            "POST",
            "/grants",
            Some(json!({
                "id":"local-reader", "parent_id":intermediary["roots"]["task"],
                "recipient":pubkey(9), "branch":"/task/", "actions":["read"]
            })),
            201,
        );
        p.check(9, "GET", "/nodes/one", None, 200);
        p.check(
            5,
            "POST",
            "/grants",
            Some(json!({
                "id":"second-path-to-intermediary", "parent_id":other["roots"]["task"],
                "recipient":pubkey(3), "branch":"/task/", "actions":["read"]
            })),
            201,
        );
    }
    registry.check(3,"POST","/grants",Some(json!({"id":"limited","parent_id":"intermediary","recipient":pubkey(6),"project":"first","branch":"/task/one/","actions":["read"]})),201);
    projects[0].check(6, "GET", "/nodes/one", None, 200);
    denied(&projects[1], 6, "GET", "/nodes/one", None);
    let mut ws = Watch::connect(&projects[0], 3, "/watch?branch=/task/");
    projects[0].check(4, "POST", "/nodes", Some(node("before-revocation")), 201);
    assert_eq!(ws.event()["id"], "before-revocation");
    denied(
        &registry,
        3,
        "POST",
        &format!("/keys/{}/revoke", pubkey(2)),
        None,
    );
    revoke(2, 3);
    for p in &projects {
        denied(p, 3, "GET", "/nodes/one", None);
        denied(p, 9, "GET", "/nodes/one", None);
        denied(p, 6, "GET", "/nodes/one", None);
        p.check(4, "GET", "/nodes/one", None, 200);
    }
    projects[0].check(4, "POST", "/nodes", Some(node("two")), 201);
    ws.expect_access_ended();
    epoch(11, 7, "next");
    revoke(11, 2);
    for p in &projects {
        denied(p, 4, "GET", "/nodes/one", None);
        p.check(7, "GET", "/nodes/one", None, 200);
    }
}

#[test]
#[ignore = "requires persisted state from delegate_and_revoke"]
fn persistent_and_cold_revocation() {
    let p = project("first");
    p.check(7, "GET", "/nodes/one", None, 200);
    denied(&p, 4, "GET", "/nodes/one", None);
    let mut ms = Vec::new();
    for _ in 0..32 {
        let start = Instant::now();
        p.check(7, "GET", "/nodes/one", None, 200);
        ms.push(start.elapsed().as_micros());
    }
    ms.sort_unstable();
    println!(
        "32 signed reads, including curl startup: p50={} us p95={} us",
        ms[15], ms[30]
    );
    revoke(11, 11);
    denied(&p, 7, "GET", "/nodes/one", None);
}
#[test]
#[ignore = "requires a restart with a replacement cold root"]
fn configuration_recovery() {
    let p = project("first");
    denied(&p, 7, "GET", "/nodes/one", None);
    denied(
        &authority(),
        11,
        "POST",
        "/epochs",
        Some(json!({"id":"resurrect","recipient":pubkey(2)})),
    );
    epoch(12, 8, "replacement");
    p.check(8, "GET", "/nodes/one", None, 200);
    denied(&p, 4, "GET", "/nodes/one", None);
    let (scope, policy) = rotation_policy(8);
    authority().check(8, "POST", "/secrets/designate", Some(policy), 200);
    authority().check(14, "POST", "/secrets/checkout", Some(scope), 200);
}

#[test]
#[ignore = "requires persisted live grants and a configuration-only cold root change"]
fn replace_live_root() {
    let p = project("first");
    denied(&p, 8, "GET", "/nodes/one", None);
    denied(
        &authority(),
        12,
        "POST",
        "/epochs",
        Some(json!({"id":"old","recipient":pubkey(8)})),
    );
    epoch(13, 10, &"r".repeat(128));
    p.check(10, "GET", "/nodes/one", None, 200);
    denied(&p, 8, "GET", "/nodes/one", None);
    denied(&p, 9, "GET", "/nodes/one", None);
    let (scope, policy) = rotation_policy(10);
    authority().check(14, "POST", "/secrets/checkout", Some(scope.clone()), 403);
    authority().check(10, "POST", "/secrets/designate", Some(policy.clone()), 200);
    authority().check(10, "POST", "/secrets/designate", Some(policy), 409);
    let replacement = authority().check(14, "POST", "/secrets/checkout", Some(scope), 200);
    let p = project("rotation-proof");
    p.check(10, "POST", "/bootstrap", None, 201);
    p.check(10, "POST", "/nodes", Some(node("rotate")), 201);
    let claim = p.check(
        10,
        "POST",
        "/tasks/claim-next",
        Some(json!({"lease_seconds":60})),
        200,
    );
    assert_eq!(
        claim["context"]["secrets"][0]["checkout_generation"],
        replacement["checkout_generation"]
    );
}

fn rotation_policy(recipient: u8) -> (Value, Value) {
    let scope = json!({"scope_kind":"root","scope_path":"","reference":"rotating-registry"});
    let mut policy = scope.clone();
    policy["manager"] = json!(pubkey(14));
    policy["purpose"] = json!("Registry access across epochs");
    policy["max_ttl"] = json!(90);
    policy["recipients"] = json!([pubkey(recipient)]);
    (scope, policy)
}

#[test]
#[ignore = "run with python3 qa/deployment.py --profile [native|worker]"]
fn profile_deployment_grants() {
    let epoch_key = 2;
    epoch(11, epoch_key, "profile-epoch");
    // Use authenticated public requests to fill the authority ledger before each measurement.
    for count in 2..=2048 {
        grant(epoch_key, "profile-epoch", 3, &format!("grant-{count}"));
        if ![128, 2048].contains(&count) {
            continue;
        }
        let p = project(&format!("profile-{count}"));
        let start = Instant::now();
        p.check(
            epoch_key,
            "POST",
            "/bootstrap",
            Some(json!({"recipient":pubkey(epoch_key)})),
            201,
        );
        let bootstrap = start.elapsed();
        p.check(epoch_key, "POST", "/nodes", Some(node("sample")), 201);
        let mut samples = Vec::new();
        for _ in 0..32 {
            let start = Instant::now();
            p.check(epoch_key, "GET", "/nodes/sample", None, 200);
            samples.push(start.elapsed().as_micros());
        }
        samples.sort_unstable();
        println!(
            "{count} live grants: fresh project bootstrap {bootstrap:?}, 32 signed reads p50={} µs p95={} µs",
            samples[15], samples[30]
        );
    }
}

#[test]
#[ignore = "requires isolated deployment authority and two projects"]
fn deployment_secret_checkout_reaches_two_projects() {
    let registry = authority();
    epoch(11, 42, "shared-secrets");
    grant(42, "shared-secrets", 44, "secret-ancestor");
    grant(44, "secret-ancestor", 45, "secret-issuer");
    registry.check(
        45,
        "POST",
        "/grants",
        Some(json!({
            "id":"secret-leaf","parent_id":"secret-issuer","recipient":pubkey(46),"delegable":false
        })),
        201,
    );
    let scope = json!({"scope_kind":"root","scope_path":"","reference":"registry-read"});
    let mut policy = scope.clone();
    policy["manager"] = json!(pubkey(43));
    policy["purpose"] = json!("Pull the project image");
    policy["max_ttl"] = json!(120);
    policy["recipients"] = json!([pubkey(42)]);
    let mut withdrawal = scope.clone();
    withdrawal["manager"] = json!(pubkey(43));
    registry.check(45, "POST", "/secrets/designate", Some(policy.clone()), 200);
    registry.check(
        46,
        "POST",
        "/secrets/withdraw",
        Some(withdrawal.clone()),
        403,
    );
    registry.check(
        44,
        "POST",
        "/secrets/withdraw",
        Some(withdrawal.clone()),
        200,
    );
    registry.check(42, "POST", "/secrets/designate", Some(policy), 200);
    let checkout = registry.check(43, "POST", "/secrets/checkout", Some(scope.clone()), 200);
    let mut catalogs = Vec::new();
    for id in ["north", "south"] {
        let project = project(id);
        project.check(42, "POST", "/bootstrap", None, 201);
        project.check(42, "POST", "/nodes", Some(node("work")), 201);
        let mut local = withdrawal.clone();
        local["scope_kind"] = json!("project");
        local["purpose"] = json!("Scoped registry");
        local["max_ttl"] = json!(120);
        local["recipients"] = json!([pubkey(42)]);
        project.check(45, "POST", "/secrets/designate", Some(local.clone()), 200);
        project.check(46, "POST", "/secrets/withdraw", Some(local.clone()), 403);
        project.check(44, "POST", "/secrets/withdraw", Some(local), 200);
        let claim = project.check(
            42,
            "POST",
            "/tasks/work/claim",
            Some(json!({"lease_seconds":120})),
            200,
        );
        let route = format!(
            "/tasks/work/secrets?lease_generation={}",
            claim["generation"].as_str().unwrap()
        );
        let catalog = project.check(42, "GET", &route, None, 200);
        assert_eq!(
            catalog["catalog"][0]["checkout_generation"],
            checkout["checkout_generation"]
        );
        denied(
            &project,
            43,
            "POST",
            "/secrets/checkout",
            Some(scope.clone()),
        );
        catalogs.push((project, route));
    }
    revoke(42, 43);
    for (project, route) in catalogs {
        let catalog = project.check(42, "GET", &route, None, 200);
        assert!(
            catalog["catalog"]
                .as_array()
                .unwrap()
                .iter()
                .all(|entry| entry["available"] != true)
        );
    }
}

#[test]
#[ignore = "requires isolated deployment authority"]
fn deployment_grandparent_revises_claim_across_projected_grants() {
    epoch(11, 51, "revision-epoch");
    grant(51, "revision-epoch", 52, "revision-parent");
    grant(52, "revision-parent", 53, "revision-worker");
    let p = project("revision-project");
    p.check(51, "POST", "/bootstrap", None, 201);
    p.check(51, "POST", "/nodes", Some(node("ticket")), 201);
    let lease = p.check(
        53,
        "POST",
        "/tasks/ticket/claim",
        Some(json!({"lease_seconds":60})),
        200,
    );
    let changed = p.check(
        51,
        "PATCH",
        "/nodes/ticket",
        Some(json!({"title":"updated by grandparent","revision":lease["revision"]})),
        200,
    );
    assert_eq!(changed["pending_revision"]["revision"], 2);
}
