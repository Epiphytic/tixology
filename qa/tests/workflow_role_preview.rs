mod common;
#[allow(dead_code)]
#[path = "common/socket.rs"]
mod socket;

use common::{Project, pubkey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    env, thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const TREE: &str = "a23e82757619c128e391360eac49c0105d5c7f0a9de81d1e2aafba3b420bba4c";
const PREVIEW_DIGEST: &str = "db33b4d64ed417a6d78fd4d94e316da31da336e63e70c773663d0b01feb3cecd";
const TREE_IRI: &str = "https://tixology.dev/workflows/predetermined-tree";
const PHASE_REVIEW: &str = "https://tixology.dev/workflows/reviewed-build#phase-dependency-review";
const PHASE_APPROVE: &str = "https://tixology.dev/workflows/reviewed-build#accept-phase-transition";
const ENROLLMENT: &str = "https://tixology.dev/workflows/reviewed-build#enrollment";
const ENROLL: &str = "https://tixology.dev/workflows/reviewed-build#enroll-transition";
const ARTIFACT_READY: &str = "https://tixology.dev/workflows/reviewed-build#artifact-ready";
const ONTOLOGY_READY: &str = "https://tixology.dev/workflows/reviewed-build#ontology-ready";
const SUBMIT: &str = "https://tixology.dev/workflows/reviewed-build#submit-transition";
const BUILDER: &str = "https://tixology.dev/workflows/reviewed-build#builder";
const REVIEWER: &str = "https://tixology.dev/workflows/reviewed-build#phase-reviewer";
const ACTIVATIONS: &str = "/workflow/activations";
const ACCEPT: &str = "/tasks/managed/accept";
const WORKFLOW: &str = "/tasks/managed/workflow";
const LEGACY_EVENTS: &str = "/tasks/managed/workflow/events";
const LEASES: &str = "/tasks/managed/workflow/leases";
const ATTEMPT_EVENTS: &str = "/tasks/managed/workflow/attempts/1/events";
const PATCH: &str = include_str!("../fixtures/workflow-builder.patch");

fn preview_enabled() -> bool {
    match env::var("TIXOLOGY_ROLE_PREVIEW").as_deref() {
        Ok("1") => true,
        Ok("0") => false,
        Err(env::VarError::NotPresent) => cfg!(feature = "workflow-role-preview"),
        _ => panic!("set TIXOLOGY_ROLE_PREVIEW to 0 or 1"),
    }
}

fn preview_digest() -> &'static str {
    match env::var("TIXOLOGY_ROLE_PREVIEW_DIGEST") {
        Ok(digest) => assert_eq!(digest, PREVIEW_DIGEST, "exact preview identity"),
        Err(env::VarError::NotPresent) => {}
        Err(error) => panic!("cannot read TIXOLOGY_ROLE_PREVIEW_DIGEST: {error}"),
    }
    PREVIEW_DIGEST
}

fn post(p: &Project, actor: u8, route: &str, body: Value, status: u16) -> Value {
    p.check(actor, "POST", route, Some(body), status)
}

fn post_bytes(p: &Project, actor: u8, route: &str, body: &[u8], expected: u16) -> Value {
    let auth = p.signed(actor, "POST", route, body);
    let (status, reply) = p.send("POST", route, body, Some(&auth));
    assert_eq!(status, expected, "POST {route} returned {status}: {reply}");
    serde_json::from_str(&reply).expect("JSON response")
}

fn setup() -> Project {
    let p = Project::new();
    p.bootstrap();
    post(
        &p,
        1,
        "/phases",
        json!({"id":"release","path":"/task/release/"}),
        201,
    );
    post(
        &p,
        1,
        "/nodes",
        json!({
            "id":"managed","path":"/task/release/managed/","title":"Managed"
        }),
        201,
    );
    p
}

fn activation(digest: &str) -> Value {
    json!({
        "workflow":TREE_IRI,"digest":digest,"expected_generation":0,
        "idempotency_key":"activate-role-preview"
    })
}

fn workflow(p: &Project, actor: u8) -> Value {
    p.check(actor, "GET", WORKFLOW, None, 200)
}

fn artifact() -> Value {
    json!({
        "base":"b".repeat(40),"head":"a".repeat(40),
        "sha256":format!("{:x}", Sha256::digest(PATCH.as_bytes())), "patch":PATCH
    })
}

fn enroll(p: &Project, digest: &str, issuer_expiry: Option<u64>) -> (String, i64, Value) {
    post(
        p,
        1,
        "/grants",
        json!({
            "id":"enrollment-issuer","parent_id":"root-task","recipient":pubkey(6),
            "branch":"/task/release/","actions":["read","write","claim"],"delegable":true,
            "expires_at":issuer_expiry
        }),
        201,
    );
    post(
        p,
        1,
        "/grants",
        json!({
            "id":"phase-reviewer","parent_id":"root-task","recipient":pubkey(2),
            "branch":"/task/release/","actions":["read","approve"]
        }),
        201,
    );
    post(
        p,
        1,
        "/phases/authority",
        json!({"grant":"phase-reviewer"}),
        201,
    );

    let pinned = post(
        p,
        1,
        ACCEPT,
        json!({
            "workflow_digest":digest,"enrollment_issuer":pubkey(6)
        }),
        200,
    );
    assert_eq!(pinned["workflow"]["digest"], digest);
    assert_eq!(pinned["workflow"]["state"], PHASE_REVIEW);
    let revision = workflow(p, 2)["work_revision"].as_i64().unwrap();
    let review = post(
        p,
        2,
        LEGACY_EVENTS,
        json!({
            "workflow_digest":digest,"expected_revision":revision,"expected_state":PHASE_REVIEW,
            "transition":PHASE_APPROVE,"idempotency_key":"review"
        }),
        200,
    );
    assert_eq!(review["actor"], pubkey(2));
    assert_eq!(review["to_state"], ENROLLMENT);
    assert_eq!(review["work_revision"], revision);

    let provisioned = post(
        p,
        6,
        "/tasks/provision",
        json!({
            "idempotency_key":"provision-builder","assignee":pubkey(3),"nogrants":true,
            "grants":[{"action":"claim","branch":"/task/release/managed/"},
                      {"action":"read","branch":"/task/release/managed/"}],
            "workflow_enrollment":{"task":"managed","digest":digest,"revision":revision}
        }),
        201,
    );
    let grant = provisioned["grants"][0]["id"].as_str().unwrap().to_owned();
    let enrollment = json!({
        "workflow_digest":digest,"expected_revision":revision,"expected_state":ENROLLMENT,
        "transition":ENROLL,"enrollment_grant_id":grant,"idempotency_key":"enroll"
    });
    let enrolled = post(p, 3, LEGACY_EVENTS, enrollment.clone(), 200);
    assert_eq!(enrolled["actor"], pubkey(3));
    assert_eq!(enrolled["to_state"], ARTIFACT_READY);
    assert_eq!(enrolled["work_revision"], revision);
    assert_eq!(post(p, 3, LEGACY_EVENTS, enrollment, 200), enrolled);
    (grant, revision, enrolled)
}

fn legacy_submit(digest: &str, grant: &str, revision: i64, key: &str) -> Value {
    json!({
        "workflow_digest":digest,"expected_revision":revision,"expected_state":ARTIFACT_READY,
        "transition":SUBMIT,"enrollment_grant_id":grant,"idempotency_key":key,
        "artifact":artifact()
    })
}

#[test]
fn default_host_denies_preview_activation_pin_and_routes() {
    if preview_enabled() {
        return;
    }
    let digest = preview_digest();
    let p = setup();
    post(&p, 1, ACTIVATIONS, activation(digest), 400);
    assert_eq!(p.check(1, "GET", ACTIVATIONS, None, 200), json!([]));
    post(&p, 1, ACCEPT, json!({"workflow_digest":digest}), 400);
    post(
        &p,
        1,
        LEASES,
        json!({
            "workflow_digest":digest,"expected_revision":1,"expected_state":ARTIFACT_READY,
            "attempt":1,"role":BUILDER,"enrollment_grant_id":"absent",
            "expected_generation":0,"lease_seconds":30,"idempotency_key":"claim"
        }),
        404,
    );
    let mut submit = legacy_submit(digest, "absent", 1, "submit");
    submit["role"] = json!(BUILDER);
    submit["lease_generation"] = json!(1);
    post(&p, 1, ATTEMPT_EVENTS, submit, 404);
    let sha = artifact()["sha256"].as_str().unwrap().to_owned();
    p.check(
        1,
        "GET",
        &format!("{WORKFLOW}/attempts/1/artifact/{sha}"),
        None,
        404,
    );
    let current = workflow(&p, 1);
    assert!(current["workflow"].is_null());
    assert_no_preview_fields(&current);
    assert_eq!(p.check(1, "GET", "/tasks/ready", None, 200), json!([]));
}

fn assert_no_preview_fields(current: &Value) {
    for field in ["attempts", "role_leases", "attempt_receipts"] {
        assert!(
            current.get(field).is_none(),
            "unexpected {field}: {current}"
        );
    }
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn historical_tree_enrolls_submits_and_replays_without_preview_fields() {
    let p = setup();
    let (grant, revision, _) = enroll(&p, TREE, None);
    assert_no_preview_fields(&workflow(&p, 3));
    let submit = legacy_submit(TREE, &grant, revision, "legacy-submit");
    let receipt = post(&p, 3, LEGACY_EVENTS, submit.clone(), 200);
    assert_eq!(post(&p, 3, LEGACY_EVENTS, submit, 200), receipt);
    assert_eq!(receipt["to_state"], ONTOLOGY_READY);
    let current = workflow(&p, 2);
    assert_no_preview_fields(&current);
    assert_eq!(current["receipts"].as_array().unwrap().len(), 3);
    let sha = artifact()["sha256"].as_str().unwrap().to_owned();
    let download = p.check(2, "GET", &format!("{WORKFLOW}/artifacts/{sha}"), None, 200);
    assert_eq!(download["patch"], PATCH);
    assert_eq!(download["event_id"], receipt["event_id"]);
}

#[test]
#[ignore = "run on disposable HTTP hosts with TIXOLOGY_ROLE_PREVIEW=1 and the exact package digest"]
fn preview_builder_submit_requires_live_scoped_lease_and_replays_once() {
    assert!(preview_enabled(), "set TIXOLOGY_ROLE_PREVIEW=1");
    let digest = preview_digest();
    let p = setup();

    // Activation is the first positive operation and the intended red on 09e8e9f.
    let active = post(&p, 1, ACTIVATIONS, activation(digest), 200);
    assert_eq!(active["digest"], digest);
    assert_eq!(active["generation"], 1);
    let unactivated = setup();
    let pin = json!({"workflow_digest":digest});
    let bytes = pin.to_string();
    let auth = unactivated.signed(1, "POST", ACCEPT, bytes.as_bytes());
    let (status, reply) = unactivated.send("POST", ACCEPT, bytes.as_bytes(), Some(&auth));
    assert!(
        matches!(status, 400 | 409),
        "unactivated pin returned {status}: {reply}"
    );
    assert!(workflow(&unactivated, 1)["workflow"].is_null());

    let (grant, revision, enrolled) = enroll(&p, digest, None);
    let mut watch = socket::Watch::connect(&p, 1, "/watch?queue=tasks");
    let before = workflow(&p, 3);
    let attempts = before["attempts"].as_array().unwrap();
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[0]["attempt"], 1);
    assert_eq!(attempts[0]["work_revision"], revision);
    assert_eq!(attempts[0]["enrollment_event"], enrolled["event_id"]);
    assert_eq!(before["steps"][0]["unavailable"], "role_lease_required");
    assert_eq!(before["role_leases"], json!([]));
    assert_eq!(before["attempt_receipts"], json!([]));

    let claim = json!({
        "workflow_digest":digest,"expected_revision":revision,"expected_state":ARTIFACT_READY,
        "attempt":1,"role":BUILDER,"enrollment_grant_id":grant,
        "expected_generation":0,"lease_seconds":1,"idempotency_key":"claim-first"
    });
    let legacy = legacy_submit(digest, &grant, revision, "submit");
    let mut submit = legacy.clone();
    submit["role"] = json!(BUILDER);
    submit["lease_generation"] = json!(1);
    let sha = submit["artifact"]["sha256"].as_str().unwrap().to_owned();
    let download = format!("{WORKFLOW}/attempts/1/artifact/{sha}");
    p.check(3, "GET", &download, None, 404);
    post(&p, 3, ATTEMPT_EVENTS, submit.clone(), 409);

    for (field, invalid) in [
        ("attempt", json!(2)),
        ("expected_revision", json!(revision + 1)),
        ("expected_generation", json!(1)),
        ("workflow_digest", json!(TREE)),
    ] {
        let mut stale = claim.clone();
        stale[field] = invalid;
        post(&p, 3, LEASES, stale, 409);
    }
    for seconds in [0, 301] {
        let mut invalid = claim.clone();
        invalid["lease_seconds"] = json!(seconds);
        post(&p, 3, LEASES, invalid, 400);
    }
    let mut wrong_role = claim.clone();
    wrong_role["role"] = json!(REVIEWER);
    let bytes = wrong_role.to_string();
    let auth = p.signed(3, "POST", LEASES, bytes.as_bytes());
    let (status, reply) = p.send("POST", LEASES, bytes.as_bytes(), Some(&auth));
    assert!(
        matches!(status, 400 | 403 | 409),
        "wrong role returned {status}: {reply}"
    );
    post(&p, 2, LEASES, claim.clone(), 403);
    let mut wrong_grant = claim.clone();
    wrong_grant["enrollment_grant_id"] = json!("phase-reviewer");
    post(&p, 3, LEASES, wrong_grant, 403);

    let mut collision = claim.clone();
    collision["idempotency_key"] = json!("enroll");
    post(&p, 3, LEASES, collision, 409);
    assert_eq!(workflow(&p, 3)["role_leases"], json!([]));

    let first = post(&p, 3, LEASES, claim.clone(), 200);
    assert_eq!(first["attempt"], 1);
    assert_eq!(first["generation"], 1);
    assert_eq!(first["role"], BUILDER);
    let recorded = first["recorded_at"].as_i64().unwrap();
    let expires = first["expires_at"].as_i64().unwrap();
    assert_eq!(expires - recorded, 1_000_000);
    thread::sleep(Duration::from_millis(1100));

    // Replaying the expired claim leaves generation 1 expired.
    assert_eq!(post(&p, 3, LEASES, claim.clone(), 200), first);
    let pretty_claim = serde_json::to_vec_pretty(&claim).unwrap();
    assert_ne!(pretty_claim, claim.to_string().as_bytes());
    post_bytes(&p, 3, LEASES, &pretty_claim, 409);
    assert_eq!(
        workflow(&p, 3)["steps"][0]["unavailable"],
        "role_lease_required"
    );
    post(&p, 3, ATTEMPT_EVENTS, submit.clone(), 409);
    p.check(3, "GET", &download, None, 404);

    let mut reclaim = claim.clone();
    reclaim["idempotency_key"] = json!("claim-second");
    reclaim["expected_generation"] = json!(1);
    reclaim["lease_seconds"] = json!(300);
    let second = post(&p, 3, LEASES, reclaim.clone(), 200);
    assert_eq!(second["generation"], 2);
    assert_eq!(
        second["expires_at"].as_i64().unwrap() - second["recorded_at"].as_i64().unwrap(),
        300_000_000
    );

    let mut overtake = reclaim.clone();
    overtake["idempotency_key"] = json!("cannot-overtake");
    overtake["expected_generation"] = json!(2);
    post(&p, 3, LEASES, overtake, 409);
    post(&p, 3, ATTEMPT_EVENTS, submit.clone(), 409);
    submit["lease_generation"] = json!(2);
    post(
        &p,
        3,
        &format!("{WORKFLOW}/attempts/2/events"),
        submit.clone(),
        409,
    );
    post(
        &p,
        3,
        &format!("{WORKFLOW}/attempts/01/events"),
        submit.clone(),
        404,
    );
    post(&p, 2, ATTEMPT_EVENTS, submit.clone(), 403);
    let mut stale_revision = submit.clone();
    stale_revision["expected_revision"] = json!(revision + 1);
    post(&p, 3, ATTEMPT_EVENTS, stale_revision, 409);

    post(&p, 3, LEGACY_EVENTS, legacy, 409);
    post(&p, 3, LEGACY_EVENTS, submit.clone(), 400);
    for used_key in ["enroll", "claim-first", "claim-second"] {
        let mut collision = submit.clone();
        collision["idempotency_key"] = json!(used_key);
        post(&p, 3, ATTEMPT_EVENTS, collision, 409);
    }
    let pending = workflow(&p, 3);
    assert_eq!(pending["workflow"]["state"], ARTIFACT_READY);
    assert_eq!(pending["attempt_receipts"], json!([]));
    p.check(3, "GET", &download, None, 404);

    let receipt = post(&p, 3, ATTEMPT_EVENTS, submit.clone(), 200);
    assert_eq!(receipt["actor"], pubkey(3));
    assert_eq!(receipt["attempt"], 1);
    assert_eq!(receipt["generation"], 2);
    assert_eq!(receipt["transition"], SUBMIT);
    assert_eq!(receipt["to_state"], ONTOLOGY_READY);
    let event_id = receipt["event_id"]
        .as_str()
        .expect("signed submission event");
    assert_eq!(receipt["artifact_event"], event_id);

    // Fresh signatures over different JSON encodings recover the same typed receipt.
    let pretty_submit = serde_json::to_vec_pretty(&submit).unwrap();
    assert_ne!(pretty_submit, submit.to_string().as_bytes());
    assert_eq!(
        post_bytes(&p, 3, ATTEMPT_EVENTS, &pretty_submit, 200),
        receipt
    );
    assert_eq!(post(&p, 3, LEASES, reclaim.clone(), 200), second);
    assert_eq!(post(&p, 3, LEASES, claim, 200), first);
    let mut changed = submit.clone();
    changed["artifact"]["head"] = json!("c".repeat(40));
    post(&p, 3, ATTEMPT_EVENTS, changed, 409);

    let stored = workflow(&p, 2);
    assert_eq!(stored["workflow"]["state"], ONTOLOGY_READY);
    assert_eq!(stored["work_revision"], revision);
    assert_eq!(stored["attempts"], before["attempts"]);
    assert_eq!(stored["receipts"], before["receipts"]);
    let receipts = stored["attempt_receipts"].as_array().unwrap();
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0]["event_id"], event_id);
    assert_eq!(receipts[0]["artifact_event"], event_id);
    let downloaded = p.check(2, "GET", &download, None, 200);
    assert_eq!(downloaded["patch"], PATCH);
    assert_eq!(downloaded["sha256"], sha);
    assert_eq!(downloaded["event_id"], event_id);
    assert_eq!(downloaded["bytes"], PATCH.len());
    p.check(7, "GET", &download, None, 404);
    p.check(2, "GET", &format!("{WORKFLOW}/artifacts/{sha}"), None, 404);
    p.check(
        2,
        "GET",
        &format!("{WORKFLOW}/attempts/2/artifact/{sha}"),
        None,
        404,
    );
    assert_eq!(p.check(2, "GET", "/tasks/ready", None, 200), json!([]));
    post(
        &p,
        1,
        "/nodes",
        json!({"id":"watch-sentinel","path":"/task/release/watch-sentinel/","title":"Ready sentinel"}),
        201,
    );
    post(&p, 1, "/tasks/watch-sentinel/accept", json!({}), 200);
    assert_eq!(watch.event()["id"], "watch-sentinel");

    post(&p, 6, &format!("/grants/{grant}/revoke"), json!({}), 200);
    post(&p, 3, ATTEMPT_EVENTS, submit.clone(), 403);
    post(&p, 3, LEASES, reclaim, 403);
    assert_eq!(p.check(2, "GET", &download, None, 200), downloaded);
}

#[test]
#[ignore = "run on disposable preview HTTP hosts"]
fn preview_grant_expiry_and_revocation_fence_first_submission() {
    assert!(preview_enabled(), "set TIXOLOGY_ROLE_PREVIEW=1");
    let digest = preview_digest();
    for grant_expires in [true, false] {
        let p = setup();
        post(&p, 1, ACTIVATIONS, activation(digest), 200);
        post(
            &p,
            1,
            "/grants",
            json!({
                "id":"retained-builder-read","parent_id":"root-task","recipient":pubkey(3),
                "branch":"/task/release/managed/","actions":["read"]
            }),
            201,
        );
        let expiry = grant_expires.then(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
                + 5
        });
        let (grant, revision, _) = enroll(&p, digest, expiry);
        let claim = json!({
            "workflow_digest":digest,"expected_revision":revision,"expected_state":ARTIFACT_READY,
            "attempt":1,"role":BUILDER,"enrollment_grant_id":grant,
            "expected_generation":0,"lease_seconds":300,"idempotency_key":"claim"
        });
        let lease = post(&p, 3, LEASES, claim.clone(), 200);
        if let Some(expiry) = expiry {
            assert_eq!(lease["expires_at"], expiry * 1_000_000);
            let deadline = UNIX_EPOCH + Duration::from_secs(expiry) + Duration::from_millis(50);
            thread::sleep(
                deadline
                    .duration_since(SystemTime::now())
                    .unwrap_or_default(),
            );
        } else {
            post(&p, 6, &format!("/grants/{grant}/revoke"), json!({}), 200);
        }
        let mut submit = legacy_submit(digest, &grant, revision, "submit");
        submit["role"] = json!(BUILDER);
        submit["lease_generation"] = lease["generation"].clone();
        post(&p, 3, ATTEMPT_EVENTS, submit, 403);
        post(&p, 3, LEASES, claim, 403);
        let current = workflow(&p, 3);
        assert_eq!(current["workflow"]["state"], ARTIFACT_READY);
        assert_eq!(current["role_leases"], json!([lease]));
        assert_eq!(current["attempt_receipts"], json!([]));
    }
}
