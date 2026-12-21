mod common;

use common::{Project, key, nonce, pubkey};
use serde_json::{Value, json};
use std::time::{SystemTime, UNIX_EPOCH};
use tixology_identity::human_condition::{Authority, sign_condition};

const STATUS: &str = "/tasks/shared/human-condition";
const POLICY: &str = "/tasks/shared/human-condition/policy";
const WITHDRAWAL: &str = "/tasks/shared/human-condition/withdrawal";
const RECEIPTS: &str = "/tasks/shared/human-condition/receipts";
const AUDIT: &str = "/tasks/shared/human-condition/audit";

fn post(project: &Project, actor: u8, route: &str, value: Value, status: u16) -> Value {
    project.check(actor, "POST", route, Some(value), status)
}

fn task(project: &Project) {
    project.bootstrap();
    post(
        project,
        1,
        "/nodes",
        json!({
            "id":"shared", "path":"/task/shared/", "title":"Shared task"
        }),
        201,
    );
}

fn proof(auth: &Authority, now: i64, expiry: i64, signer: u8) -> String {
    String::from_utf8(sign_condition(&key(signer), auth, expiry, now).unwrap()).unwrap()
}

#[test]
#[ignore = "requires two disposable hosts; run qa/human_gates.py"]
fn disconnected_human_gate_releases_once_and_retains_withdrawal_and_audit() {
    let destination = Project::new();
    let other_origin = std::env::var("TIXOLOGY_TEST_SECOND_URL").expect("second disposable host");
    common::assert_loopback(&other_origin);
    assert!(!destination.0.starts_with(&format!("{other_origin}/")));
    let source = Project(format!("{other_origin}/projects/private-{}", nonce()));
    task(&destination);
    task(&source);
    post(
        &source,
        1,
        "/grants",
        json!({
            "id":"human-source","parent_id":"root-task","recipient":pubkey(3),
            "branch":"/task/shared/","actions":["read"],"delegable":false
        }),
        201,
    );
    source.check(3, "GET", "/nodes/shared", None, 200);
    destination.check(3, "GET", "/nodes/shared", None, 404);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mut authority = Authority {
        condition: "11".repeat(32),
        audience: "22".repeat(32),
        challenge: "33".repeat(32),
        issuer: pubkey(3),
        revision: 1,
        valid_from: now - 60,
        valid_until: now + 900,
    };

    destination.check(1, "GET", STATUS, None, 404);
    post(&destination, 1, WITHDRAWAL, json!({"revision":2}), 200);
    post(&destination, 1, POLICY, json!(authority), 409);
    authority.revision = 3;
    post(&destination, 1, POLICY, json!(authority), 200);
    post(
        &destination,
        1,
        "/tasks/shared/claim",
        json!({"lease_seconds":60}),
        409,
    );
    assert_eq!(
        destination.check(1, "GET", "/tasks/ready", None, 200),
        json!([])
    );
    let projection = destination.check(1, "GET", "/tasks/shared/why", None, 200);
    assert!(
        projection["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|blocker| blocker["code"] == "external_human_condition")
    );
    post(
        &destination,
        1,
        "/grants",
        json!({
            "id":"read-only-relay","parent_id":"root-task","recipient":pubkey(4),
            "branch":"/task/shared/","actions":["read"],"delegable":false
        }),
        201,
    );
    let mut wrong_target = authority.clone();
    wrong_target.audience = "44".repeat(32);
    let wrong = proof(&wrong_target, now, now + 300, 3);
    let expired = proof(&authority, now - 10, now - 1, 3);
    for invalid in [wrong, expired, "not a proof".into()] {
        post(
            &destination,
            1,
            RECEIPTS,
            json!({"operation":"invalid","proof":invalid}),
            409,
        );
    }
    assert_eq!(
        destination.check(1, "GET", STATUS, None, 200)["state"],
        "waiting"
    );
    let signed = proof(&authority, now, now + 300, 3);
    // Only opaque evidence crosses the host boundary. An unconfigured receiver
    // cannot use it, even if the actor controls tasks at both installations.
    post(
        &source,
        1,
        RECEIPTS,
        json!({"operation":"wrong-host","proof":signed}),
        409,
    );
    destination.check(
        3,
        "POST",
        RECEIPTS,
        Some(json!({"operation":"untrusted-relay","proof":signed})),
        404,
    );
    post(
        &destination,
        4,
        RECEIPTS,
        json!({"operation":"readonly-relay","proof":signed}),
        403,
    );
    let delivery = json!({"operation":"release","proof":signed});
    let receipt = post(&destination, 1, RECEIPTS, delivery.clone(), 200);
    assert_eq!(receipt["state"], "released");
    assert_eq!(
        post(&destination, 1, RECEIPTS, delivery.clone(), 200),
        receipt
    );
    post(
        &destination,
        1,
        RECEIPTS,
        json!({"operation":"another","proof":signed}),
        409,
    );
    let lease = post(
        &destination,
        1,
        "/tasks/shared/claim",
        json!({"lease_seconds":120}),
        200,
    );
    post(&destination, 1, WITHDRAWAL, json!({"revision":4}), 200);
    post(
        &destination,
        1,
        "/tasks/shared/force",
        json!({"lease_seconds":120}),
        409,
    );
    post(
        &destination,
        1,
        "/tasks/shared/heartbeat",
        json!({"lease_seconds":120, "token":lease["token"]}),
        409,
    );
    post(
        &destination,
        1,
        "/tasks/shared/complete",
        json!({"token":lease["token"]}),
        409,
    );
    assert_eq!(
        post(&destination, 1, RECEIPTS, delivery.clone(), 200),
        receipt
    );
    authority.revision = 5;
    post(&destination, 1, POLICY, json!(authority), 200);
    let fresh_signature = proof(&authority, now, now + 301, 3);
    post(
        &destination,
        1,
        RECEIPTS,
        json!({"operation":"rotated","proof":fresh_signature}),
        409,
    );
    let audit = destination.check(1, "GET", AUDIT, None, 200);
    let events = audit["events"].as_array().unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|event| event["kind"] == "released")
            .count(),
        1
    );
    assert!(!audit.to_string().contains(&authority.condition));
    let recovery = std::env::var("TIXOLOGY_GATE_RECOVERY").expect("private fixture recovery file");
    std::fs::write(
        recovery,
        json!({
            "suffix": destination.0.split_once("/projects/").unwrap().1,
            "delivery": delivery,
            "receipt": receipt,
        })
        .to_string(),
    )
    .unwrap();
}

#[test]
#[ignore = "requires restart and recovery state from qa/human_gates.py"]
fn recovers_historical_receipt_after_destination_restart() {
    let origin = std::env::var("TIXOLOGY_TEST_URL").unwrap();
    common::assert_loopback(&origin);
    let stored = std::fs::read(std::env::var("TIXOLOGY_GATE_RECOVERY").unwrap()).unwrap();
    let recovery: Value = serde_json::from_slice(&stored).unwrap();
    let destination = Project(format!(
        "{origin}/projects/{}",
        recovery["suffix"].as_str().unwrap()
    ));
    assert_eq!(
        destination.check(1, "GET", STATUS, None, 200),
        json!({"revision":5, "state":"waiting"})
    );
    assert_eq!(
        post(&destination, 1, RECEIPTS, recovery["delivery"].clone(), 200),
        recovery["receipt"]
    );
    assert_eq!(
        destination.check(1, "GET", STATUS, None, 200)["state"],
        "waiting"
    );
    assert_eq!(
        destination.check(1, "GET", AUDIT, None, 200)["events"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|event| event["kind"] == "released")
            .count(),
        1
    );
}
