mod common;
#[path = "common/git_review.rs"]
mod git_review;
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
    setup_project(Project::new())
}

fn setup_project(p: Project) -> Project {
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
    post(&p, 1, ACTIVATIONS, activation(REVIEWED_PREVIEW_DIGEST), 400);
    post(
        &p,
        1,
        ACCEPT,
        json!({"workflow_digest":REVIEWED_PREVIEW_DIGEST}),
        400,
    );
    post(&p, 1, ACTIVATIONS, activation(REWORK_PREVIEW_DIGEST), 400);
    post(
        &p,
        1,
        ACCEPT,
        json!({"workflow_digest":REWORK_PREVIEW_DIGEST}),
        400,
    );
    post(
        &p,
        1,
        &format!("{WORKFLOW}/attempts/2/enroll"),
        json!({}),
        404,
    );
    post(&p, 1, REVIEW_LEASES, json!({}), 404);
    post(&p, 1, ATTEMPT_REVIEWS, json!({}), 404);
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

const REVIEWED_PREVIEW_DIGEST: &str =
    "3b587b831a90a6dc37fb26c514d0b796033556ae62d113108e992f961ddb5c79";
const REWORK_PREVIEW_DIGEST: &str =
    "cb0749320724c855fcf16228d7fddb0b2c5f66f663d8c92536cb1b58ee12aee8";
const REVIEW_LEASES: &str = "/tasks/managed/workflow/review-leases";
const ATTEMPT_REVIEWS: &str = "/tasks/managed/workflow/attempts/1/reviews";
const ONTOLOGY_REVIEWER: &str = "https://tixology.dev/workflows/reviewed-build#ontology-reviewer";
const TECHNICAL_REVIEWER: &str = "https://tixology.dev/workflows/reviewed-build#technical-reviewer";
const TECHNICAL_READY: &str =
    "https://tixology.dev/workflows/reviewed-build#technical-review-ready";
const INTEGRATION_READY: &str = "https://tixology.dev/workflows/reviewed-build#integration-ready";
const ONTOLOGY_APPROVE: &str =
    "https://tixology.dev/workflows/reviewed-build#approve-ontology-transition";
const TECHNICAL_APPROVE: &str =
    "https://tixology.dev/workflows/reviewed-build#approve-technical-transition";

fn designate(p: &Project, actor: u8, id: &str, stage: &str, branch: &str) {
    post(
        p,
        1,
        "/grants",
        json!({
            "id":id,"parent_id":"root-task","recipient":pubkey(actor),
            "branch":branch,"actions":["read","approve"]
        }),
        201,
    );
    post(
        p,
        1,
        "/workflow/review-authority",
        json!({"grant":id,"stage":stage}),
        201,
    );
}

fn submit_for_review(p: &Project, digest: &str, artifact: &Value) -> (i64, Value, Value) {
    post(p, 1, ACTIVATIONS, activation(digest), 200);
    let (grant, revision, enrolled) = enroll(p, digest, None);
    let claim = json!({
        "workflow_digest":digest,"expected_revision":revision,"expected_state":ARTIFACT_READY,
        "attempt":1,"role":BUILDER,"enrollment_grant_id":grant,"expected_generation":0,
        "lease_seconds":60,"idempotency_key":"claim-builder"
    });
    let builder_lease = post(p, 3, LEASES, claim, 200);
    let mut submit = legacy_submit(digest, &grant, revision, "builder-submit");
    submit["artifact"] = artifact.clone();
    submit["role"] = json!(BUILDER);
    submit["lease_generation"] = builder_lease["generation"].clone();
    let submission = post(p, 3, ATTEMPT_EVENTS, submit, 200);
    assert_eq!(submission["to_state"], ONTOLOGY_READY);
    assert_eq!(submission["event_id"], submission["artifact_event"]);

    (revision, enrolled, submission)
}

#[test]
#[ignore = "requires independently built opt-in HTTP hosts and exact reviewed preview digest"]
fn reviewed_preview_uses_independent_leases_and_exact_attempt_evidence() {
    let digest = env::var("TIXOLOGY_REVIEW_ROLE_PREVIEW_DIGEST").unwrap();
    assert_eq!(digest, REVIEWED_PREVIEW_DIGEST);
    let p = setup();
    let cli_repo =
        env::var_os("TIXOLOGY_REVIEW_ROLE_CLI").map(|cli| (cli, git_review::ReviewRepo::new()));
    let artifact = if let Some((_, git_review::ReviewRepo(repo))) = &cli_repo {
        let (base, head, patch, _) = git_review::git_review_fixture(repo);
        json!({
            "base":base,"head":head,"sha256":format!("{:x}", Sha256::digest(patch.as_bytes())),
            "patch":patch
        })
    } else {
        artifact()
    };
    let (revision, enrolled, submission) = submit_for_review(&p, &digest, &artifact);

    for (actor, grant, stage, branch) in [
        (4, "ontology-review", "ontology", "/task/release/managed/"),
        (5, "technical-review", "technical", "/task/release/managed/"),
        (4, "technical-alt", "technical", "/task/release/managed/"),
        (3, "builder-review", "ontology", "/task/release/managed/"),
        (6, "issuer-review", "ontology", "/task/release/managed/"),
        (1, "acceptor-review", "ontology", "/task/release/managed/"),
        (7, "other-task-review", "ontology", "/task/elsewhere/"),
    ] {
        designate(&p, actor, grant, stage, branch);
    }
    assert_eq!(
        workflow(&p, 2)["steps"][0]["unavailable"],
        "permission_denied"
    );
    assert_eq!(
        workflow(&p, 3)["steps"][0]["unavailable"],
        "not_independent"
    );
    for (id, delegate, action) in [
        ("reviewer-delegates-claim", 8, "claim"),
        ("builder-delegates-review", 3, "approve"),
    ] {
        post(
            &p,
            1,
            "/grants",
            json!({
                "id":id,"parent_id":"root-task","recipient":pubkey(delegate),
                "branch":"/task/release/managed/","actions":["read",action],"delegable":true
            }),
            201,
        );
    }
    post(
        &p,
        8,
        "/grants",
        json!({
            "id":"secondary-builder-right","parent_id":"reviewer-delegates-claim",
            "recipient":pubkey(3),"branch":"/task/release/managed/","actions":["claim"]
        }),
        201,
    );
    post(
        &p,
        3,
        "/grants",
        json!({
            "id":"builder-derived-review","parent_id":"builder-delegates-review",
            "recipient":pubkey(9),"branch":"/task/release/managed/","actions":["read","approve"]
        }),
        201,
    );
    designate(
        &p,
        8,
        "reviewer-with-builder-delegation",
        "ontology",
        "/task/release/managed/",
    );
    post(
        &p,
        1,
        "/workflow/review-authority",
        json!({
            "grant":"builder-derived-review","stage":"ontology"
        }),
        201,
    );
    let evidence = json!({
        "artifact_event_id":submission["event_id"],"base":artifact["base"],
        "head":artifact["head"],"sha256":artifact["sha256"],"verification":"localGitDiff",
        "findings":"Verified the committed patch and reviewed its ontology effect."
    });
    let ontology_lease = json!({
        "workflow_digest":digest,"expected_revision":revision,"expected_state":ONTOLOGY_READY,
        "attempt":1,"role":ONTOLOGY_REVIEWER,"review_grant_id":"ontology-review",
        "enrollment_event_id":enrolled["event_id"],"artifact_event_id":submission["event_id"],
        "expected_generation":0,"lease_seconds":60,"idempotency_key":"claim-ontology"
    });
    for (actor, grant) in [
        (3, "builder-review"),
        (6, "issuer-review"),
        (1, "acceptor-review"),
        (8, "reviewer-with-builder-delegation"),
        (9, "builder-derived-review"),
    ] {
        let mut denied = ontology_lease.clone();
        denied["review_grant_id"] = json!(grant);
        post(&p, actor, REVIEW_LEASES, denied, 403);
    }
    let mut denied = ontology_lease.clone();
    denied["review_grant_id"] = json!("other-task-review");
    post(&p, 7, REVIEW_LEASES, denied, 404);
    let initial = post(&p, 4, REVIEW_LEASES, ontology_lease.clone(), 200);
    assert_eq!(initial["generation"], 1);
    assert_eq!(initial["holder"], pubkey(4));
    assert_eq!(
        post(&p, 4, REVIEW_LEASES, ontology_lease.clone(), 200),
        initial
    );
    let encoded = serde_json::to_vec_pretty(&ontology_lease).unwrap();
    post_bytes(&p, 4, REVIEW_LEASES, &encoded, 409);
    let mut competing = ontology_lease.clone();
    competing["expected_generation"] = json!(1);
    competing["idempotency_key"] = json!("competing-ontology");
    post(&p, 4, REVIEW_LEASES, competing, 409);

    let ontology = json!({
        "workflow_digest":digest,"expected_revision":revision,"expected_state":ONTOLOGY_READY,
        "role":ONTOLOGY_REVIEWER,"transition":ONTOLOGY_APPROVE,"review_grant_id":"ontology-review",
        "lease_generation":1,"enrollment_event_id":enrolled["event_id"],
        "review":evidence,"idempotency_key":"approve-ontology"
    });
    for (field, value) in [
        ("lease_generation", json!(2)),
        ("expected_revision", json!(revision + 1)),
        ("enrollment_event_id", json!("c".repeat(64))),
        ("expected_state", json!(TECHNICAL_READY)),
        ("workflow_digest", json!(PREVIEW_DIGEST)),
        ("idempotency_key", json!("claim-ontology")),
    ] {
        let mut stale = ontology.clone();
        stale[field] = value;
        post(&p, 4, ATTEMPT_REVIEWS, stale, 409);
    }
    for field in ["artifact_event_id", "head", "base", "sha256"] {
        let mut wrong = ontology.clone();
        wrong["review"][field] = if field == "artifact_event_id" {
            json!("c".repeat(64))
        } else {
            json!("c".repeat(wrong["review"][field].as_str().unwrap().len()))
        };
        post(&p, 4, ATTEMPT_REVIEWS, wrong, 409);
    }
    let accepted = review_with_cli_or_http(&p, &cli_repo, 1, 4, "ontology", &ontology);
    assert_eq!(
        post(&p, 4, ATTEMPT_REVIEWS, ontology.clone(), 200),
        accepted
    );
    assert_eq!(accepted["artifact_event"], submission["event_id"]);
    assert_eq!(accepted["actor"], pubkey(4));
    assert_eq!(accepted["to_state"], TECHNICAL_READY);
    let pretty_ontology = serde_json::to_vec_pretty(&ontology).unwrap();
    assert_eq!(
        post_bytes(&p, 4, ATTEMPT_REVIEWS, &pretty_ontology, 200),
        accepted
    );
    assert_eq!(post(&p, 4, REVIEW_LEASES, ontology_lease, 200), initial);
    post(&p, 1, "/grants/ontology-review/revoke", json!({}), 200);
    post(&p, 4, ATTEMPT_REVIEWS, ontology, 403);

    let technical_lease = json!({
        "workflow_digest":digest,"expected_revision":revision,"expected_state":TECHNICAL_READY,
        "attempt":1,"role":TECHNICAL_REVIEWER,"review_grant_id":"technical-review",
        "enrollment_event_id":enrolled["event_id"],"artifact_event_id":submission["event_id"],
        "ontology_event_id":accepted["event_id"],"expected_generation":0,"lease_seconds":60,
        "idempotency_key":"claim-technical"
    });
    let mut self_review = technical_lease.clone();
    self_review["review_grant_id"] = json!("technical-alt");
    post(&p, 4, REVIEW_LEASES, self_review, 403);
    let technical_claim = post(&p, 5, REVIEW_LEASES, technical_lease, 200);
    assert_eq!(technical_claim["generation"], 1);

    let mut technical = json!({
        "workflow_digest":digest,"expected_revision":revision,"expected_state":TECHNICAL_READY,
        "role":TECHNICAL_REVIEWER,"transition":TECHNICAL_APPROVE,"review_grant_id":"technical-review",
        "lease_generation":1,"enrollment_event_id":enrolled["event_id"],
        "review":evidence,"idempotency_key":"approve-technical"
    });
    technical["review"]["ontology_event_id"] = json!("c".repeat(64));
    post(&p, 5, ATTEMPT_REVIEWS, technical.clone(), 409);
    technical["review"]["ontology_event_id"] = accepted["event_id"].clone();
    let completed = review_with_cli_or_http(&p, &cli_repo, 1, 5, "technical", &technical);
    assert_eq!(completed["actor"], pubkey(5));
    assert_eq!(completed["artifact_event"], submission["event_id"]);
    assert_eq!(completed["ontology_event"], accepted["event_id"]);
    assert_eq!(completed["to_state"], INTEGRATION_READY);
    assert_eq!(post(&p, 5, ATTEMPT_REVIEWS, technical, 200), completed);
    assert_eq!(workflow(&p, 5)["workflow"]["state"], INTEGRATION_READY);
    assert_eq!(p.check(1, "GET", "/tasks/ready", None, 200), json!([]));
}

#[test]
#[ignore = "requires independently built opt-in HTTP hosts and exact reviewed preview digest"]
fn reviewed_preview_expires_lease_and_checks_reviewer_grant_before_approval() {
    assert_eq!(
        env::var("TIXOLOGY_REVIEW_ROLE_PREVIEW_DIGEST").unwrap(),
        REVIEWED_PREVIEW_DIGEST
    );
    for (operation, status) in [
        ("lease-expiry", 409),
        ("grant-expiry", 403),
        ("grant-revocation", 403),
        ("read-revocation", 404),
    ] {
        let p = setup();
        let artifact = artifact();
        let (revision, enrollment, submission) =
            submit_for_review(&p, REVIEWED_PREVIEW_DIGEST, &artifact);
        let grant_expiry = (operation == "grant-expiry").then(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
                + 4
        });
        post(
            &p,
            1,
            "/grants",
            json!({
                "id":"reviewer-read","parent_id":"root-task","recipient":pubkey(4),
                "branch":"/task/release/managed/","actions":["read"]
            }),
            201,
        );
        post(
            &p,
            1,
            "/grants",
            json!({
                "id":"reviewer-deadline","parent_id":"root-task","recipient":pubkey(4),
                "branch":"/task/release/managed/","actions":["approve"],"expires_at":grant_expiry
            }),
            201,
        );
        post(
            &p,
            1,
            "/workflow/review-authority",
            json!({
                "grant":"reviewer-deadline","stage":"ontology"
            }),
            201,
        );
        assert_eq!(
            workflow(&p, 4)["steps"][0]["unavailable"],
            "role_lease_required"
        );
        let claim = json!({
            "workflow_digest":REVIEWED_PREVIEW_DIGEST,"expected_revision":revision,
            "expected_state":ONTOLOGY_READY,"attempt":1,"role":ONTOLOGY_REVIEWER,
            "review_grant_id":"reviewer-deadline","expected_generation":0,
            "enrollment_event_id":enrollment["event_id"],"artifact_event_id":submission["event_id"],
            "lease_seconds":if operation == "lease-expiry" {1} else {300},
            "idempotency_key":"deadline-claim"
        });
        let lease = post(&p, 4, REVIEW_LEASES, claim.clone(), 200);
        assert_eq!(
            workflow(&p, 4)["steps"][0]["unavailable"],
            "review_evidence_required"
        );
        if operation == "grant-revocation" {
            post(&p, 1, "/grants/reviewer-deadline/revoke", json!({}), 200);
        } else if operation == "read-revocation" {
            post(&p, 1, "/grants/reviewer-read/revoke", json!({}), 200);
        } else {
            if let Some(expires) = grant_expiry {
                assert_eq!(lease["expires_at"], expires * 1_000_000);
            }
            let deadline = UNIX_EPOCH
                + Duration::from_micros(lease["expires_at"].as_u64().unwrap())
                + Duration::from_millis(50);
            if let Ok(wait) = deadline.duration_since(SystemTime::now()) {
                thread::sleep(wait);
            }
        }
        let mut approval = json!({
            "workflow_digest":REVIEWED_PREVIEW_DIGEST,"expected_revision":revision,
            "expected_state":ONTOLOGY_READY,"role":ONTOLOGY_REVIEWER,"transition":ONTOLOGY_APPROVE,
            "review_grant_id":"reviewer-deadline","lease_generation":1,
            "enrollment_event_id":enrollment["event_id"],"idempotency_key":"deadline-approval",
            "review":{
                "artifact_event_id":submission["event_id"],"base":artifact["base"],"head":artifact["head"],
                "sha256":artifact["sha256"],"verification":"localGitDiff","findings":"deadline fixture"
            }
        });
        post(&p, 4, ATTEMPT_REVIEWS, approval.clone(), status);
        let current = workflow(&p, 1);
        assert_eq!(current["workflow"]["state"], ONTOLOGY_READY);
        assert_eq!(current["review_receipts"], json!([]));
        if operation == "lease-expiry" {
            assert_eq!(post(&p, 4, REVIEW_LEASES, claim.clone(), 200), lease);
            let mut renewal = claim;
            renewal["idempotency_key"] = json!("new-generation");
            renewal["expected_generation"] = json!(1);
            renewal["lease_seconds"] = json!(60);
            let newer = post(&p, 4, REVIEW_LEASES, renewal, 200);
            assert_eq!(newer["generation"], 2);
            post(&p, 4, ATTEMPT_REVIEWS, approval.clone(), 409);
            approval["lease_generation"] = json!(2);
            assert_eq!(
                post(&p, 4, ATTEMPT_REVIEWS, approval, 200)["to_state"],
                TECHNICAL_READY
            );
        } else {
            post(&p, 4, REVIEW_LEASES, claim, status);
        }
    }
}

fn review_with_cli_or_http(
    p: &Project,
    cli_repo: &Option<(std::ffi::OsString, git_review::ReviewRepo)>,
    attempt: i64,
    actor: u8,
    stage: &str,
    body: &Value,
) -> Value {
    let Some((cli, git_review::ReviewRepo(repo))) = cli_repo else {
        return post(p, actor, &attempt_reviews(attempt), body.clone(), 200);
    };
    let (origin, project) = p.0.split_once("/projects/").unwrap();
    let invoke = |git_repo: &std::path::Path| {
        let mut command = std::process::Command::new(cli);
        command
            .args([
                "--origin",
                origin,
                "--project",
                project,
                "workflow",
                "review",
                "managed",
                stage,
            ])
            .args(["--attempt", &attempt.to_string()])
            .args(["--lease-generation", &body["lease_generation"].to_string()])
            .args(["--review-grant", body["review_grant_id"].as_str().unwrap()])
            .args([
                "--enrollment-event",
                body["enrollment_event_id"].as_str().unwrap(),
            ])
            .args(["--artifact", body["review"]["sha256"].as_str().unwrap()])
            .args(["--findings", body["review"]["findings"].as_str().unwrap()])
            .args(["--operation-key", body["idempotency_key"].as_str().unwrap()])
            .arg("--repo")
            .arg(git_repo)
            .current_dir(git_repo)
            .env("XDG_CONFIG_HOME", repo.join("client-config"))
            .env("XDG_STATE_HOME", repo.join("client-state"))
            .env("TIXOLOGY_SECRET_KEY", common::key(actor));
        if matches!(
            body["transition"].as_str(),
            Some(REQUEST_ONTOLOGY_CHANGES | REQUEST_TECHNICAL_CHANGES)
        ) {
            command.arg("--request-changes");
        }
        if let Some(ontology) = body["review"]["ontology_event_id"].as_str() {
            command.args(["--ontology-event", ontology]);
        }
        command.output().unwrap()
    };
    let before = workflow(p, actor);
    let git_review::ReviewRepo(missing_objects) = &git_review::ReviewRepo::new();
    assert!(
        std::process::Command::new("git")
            .args(["init", "-q", "--object-format=sha256"])
            .current_dir(missing_objects)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .status()
            .unwrap()
            .success()
    );
    let refused = invoke(missing_objects);
    assert!(!refused.status.success(), "{refused:?}");
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("not a local Git commit"),
        "{refused:?}"
    );
    assert_eq!(workflow(p, actor), before);
    let output = invoke(repo);
    assert!(output.status.success(), "{output:?}");
    let receipt: Value = serde_json::from_slice(&output.stdout).unwrap();
    let replay = invoke(repo);
    assert!(replay.status.success(), "{replay:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&replay.stdout).unwrap(),
        receipt
    );
    receipt
}

#[test]
#[ignore = "requires the role preview upgrade runner and real v26 then v28 local hosts"]
fn preview_one_signed_evidence_survives_host_schema_upgrade() {
    let host = env::var("TIXOLOGY_TEST_URL").unwrap();
    let project = env::var("TIXOLOGY_ROLE_UPGRADE_PROJECT").unwrap();
    let fixture = env::var("TIXOLOGY_ROLE_UPGRADE_PROOF").unwrap();
    let p = Project(format!("{host}/projects/{project}"));
    match env::var("TIXOLOGY_ROLE_UPGRADE_STAGE").as_deref() {
        Ok("seed") => {
            let p = setup_project(p);
            post(&p, 1, ACTIVATIONS, activation(PREVIEW_DIGEST), 200);
            let (grant, revision, _) = enroll(&p, PREVIEW_DIGEST, None);
            let claim = json!({
                "workflow_digest":PREVIEW_DIGEST,"expected_revision":revision,
                "expected_state":ARTIFACT_READY,"attempt":1,"role":BUILDER,
                "enrollment_grant_id":grant,"expected_generation":0,"lease_seconds":60,
                "idempotency_key":"v26-builder-lease"
            });
            let lease = post(&p, 3, LEASES, claim.clone(), 200);
            let mut submission = legacy_submit(PREVIEW_DIGEST, &grant, revision, "v26-submit");
            submission["role"] = json!(BUILDER);
            submission["lease_generation"] = lease["generation"].clone();
            let receipt = post(&p, 3, ATTEMPT_EVENTS, submission.clone(), 200);
            let sha = artifact()["sha256"].as_str().unwrap().to_owned();
            let route = format!("{WORKFLOW}/attempts/1/artifact/{sha}");
            let proof = json!({
                "claim":claim,"lease":lease,"submission":submission,"receipt":receipt,
                "workflow":workflow(&p, 3),"route":route,
                "artifact":p.check(3, "GET", &route, None, 200),
            });
            std::fs::write(fixture, proof.to_string()).unwrap();
        }
        Ok("verify") => {
            let snapshot = std::fs::read_to_string(fixture).unwrap();
            let proof: Value = serde_json::from_str(&snapshot).unwrap();
            assert_eq!(workflow(&p, 3), proof["workflow"]);
            assert_eq!(
                post(&p, 3, LEASES, proof["claim"].clone(), 200),
                proof["lease"]
            );
            assert_eq!(
                post(&p, 3, ATTEMPT_EVENTS, proof["submission"].clone(), 200),
                proof["receipt"]
            );
            assert_eq!(
                p.check(3, "GET", proof["route"].as_str().unwrap(), None, 200),
                proof["artifact"]
            );
            assert_eq!(
                workflow(&p, 3)["steps"][0]["unavailable"],
                "missing_adapter"
            );
        }
        _ => panic!("set TIXOLOGY_ROLE_UPGRADE_STAGE to seed or verify"),
    }
}

const REWORK_READY: &str = "https://tixology.dev/workflows/reviewed-build#rework-enrollment";
const REQUEST_ONTOLOGY_CHANGES: &str =
    "https://tixology.dev/workflows/reviewed-build#request-ontology-changes-transition";
const REQUEST_TECHNICAL_CHANGES: &str =
    "https://tixology.dev/workflows/reviewed-build#request-technical-changes-transition";

fn attempt_reviews(attempt: i64) -> String {
    format!("{WORKFLOW}/attempts/{attempt}/reviews")
}

#[allow(clippy::too_many_arguments)]
fn claim_and_attest_rework_review(
    p: &Project,
    digest: &str,
    attempt: i64,
    enrollment: &Value,
    artifact: &Value,
    submission: &Value,
    ontology_event: Option<&Value>,
    key: &str,
) -> (u8, Value) {
    let (actor, stage, role, grant, transition) = if ontology_event.is_some() {
        (
            5,
            TECHNICAL_READY,
            TECHNICAL_REVIEWER,
            "technical-review",
            TECHNICAL_APPROVE,
        )
    } else {
        (
            4,
            ONTOLOGY_READY,
            ONTOLOGY_REVIEWER,
            "ontology-review",
            ONTOLOGY_APPROVE,
        )
    };
    let mut claim = json!({
        "workflow_digest":digest,"expected_revision":submission["work_revision"],
        "expected_state":stage,"attempt":attempt,"role":role,"review_grant_id":grant,
        "enrollment_event_id":enrollment["event_id"],"artifact_event_id":submission["event_id"],
        "expected_generation":0,"lease_seconds":60,"idempotency_key":format!("claim-{key}")
    });
    let mut attestation = json!({
        "artifact_event_id":submission["event_id"],"base":artifact["base"],
        "head":artifact["head"],"sha256":artifact["sha256"],"verification":"localGitDiff",
        "findings":"Exact artifact decision for the current rework attempt."
    });
    if let Some(event) = ontology_event {
        claim["ontology_event_id"] = event.clone();
        attestation["ontology_event_id"] = event.clone();
    }
    let lease = post(p, actor, REVIEW_LEASES, claim, 200);
    assert_eq!(lease["generation"], 1);
    let approval = json!({
        "workflow_digest":digest,"expected_revision":submission["work_revision"],"expected_state":stage,
        "role":role,"transition":transition,"review_grant_id":grant,"lease_generation":lease["generation"],
        "enrollment_event_id":enrollment["event_id"],"review":attestation,
        "idempotency_key":format!("decide-{key}")
    });
    (actor, approval)
}

fn rework_artifacts(
    cli_repo: &Option<(std::ffi::OsString, git_review::ReviewRepo)>,
) -> (Value, Value) {
    let Some((_, git_review::ReviewRepo(repo))) = cli_repo else {
        let first = artifact();
        let patch = format!("{PATCH}\n");
        let replacement = json!({
            "base":first["base"],"head":"d".repeat(40),
            "sha256":format!("{:x}", Sha256::digest(patch.as_bytes())),
            "patch":patch
        });
        return (first, replacement);
    };
    let (base, first_head, first_patch, _) = git_review::git_review_fixture(repo);
    git_review::git(repo, &["config", "diff.suppressBlankEmpty", "false"]);
    std::fs::write(
        repo.join("README.md"),
        "Heading\n\nReviewed replacement Git object bytes.\n",
    )
    .unwrap();
    git_review::git(repo, &["add", "README.md"]);
    git_review::git(repo, &["commit", "-qm", "replacement"]);
    let replacement_head = git_review::git(repo, &["rev-parse", "HEAD"])
        .trim()
        .to_owned();
    let replacement_patch = git_review::git(
        repo,
        &[
            "diff",
            "--binary",
            "--full-index",
            "--no-ext-diff",
            "--no-textconv",
            &base,
            &replacement_head,
            "--",
        ],
    );
    let payload = |head: &str, patch: &str| {
        json!({
            "base":base,"head":head,"sha256":format!("{:x}", Sha256::digest(patch.as_bytes())),
            "patch":patch
        })
    };
    (
        payload(&first_head, &first_patch),
        payload(&replacement_head, &replacement_patch),
    )
}

#[test]
#[ignore = "requires the exact opt-in rework package and a disposable signed HTTP host"]
fn rejected_technical_attempt_reenrolls_and_requires_fresh_artifact_and_approvals() {
    let digest = env::var("TIXOLOGY_REWORK_ROLE_PREVIEW_DIGEST").unwrap();
    assert_eq!(digest, REWORK_PREVIEW_DIGEST);
    let p = setup();
    let cli_repo =
        env::var_os("TIXOLOGY_REVIEW_ROLE_CLI").map(|cli| (cli, git_review::ReviewRepo::new()));
    let (original_artifact, replacement_artifact) = rework_artifacts(&cli_repo);
    let (revision, enrolled, submitted) = submit_for_review(&p, &digest, &original_artifact);
    designate(
        &p,
        4,
        "ontology-review",
        "ontology",
        "/task/release/managed/",
    );
    designate(
        &p,
        5,
        "technical-review",
        "technical",
        "/task/release/managed/",
    );

    let (ontology_actor, original_approval) = claim_and_attest_rework_review(
        &p,
        &digest,
        1,
        &enrolled,
        &original_artifact,
        &submitted,
        None,
        "ontology-one",
    );
    let ontology = review_with_cli_or_http(
        &p,
        &cli_repo,
        1,
        ontology_actor,
        "ontology",
        &original_approval,
    );
    let (technical_actor, mut changes) = claim_and_attest_rework_review(
        &p,
        &digest,
        1,
        &enrolled,
        &original_artifact,
        &submitted,
        Some(&ontology["event_id"]),
        "technical-one",
    );
    changes["transition"] = json!(REQUEST_TECHNICAL_CHANGES);
    changes["review"]["findings"] =
        json!("Correct the boundary condition, then submit the replacement.");
    let rejected =
        review_with_cli_or_http(&p, &cli_repo, 1, technical_actor, "technical", &changes);
    assert_eq!(rejected["artifact_event"], submitted["event_id"]);
    assert_eq!(rejected["ontology_event"], ontology["event_id"]);
    assert_eq!(rejected["to_state"], REWORK_READY);
    assert_eq!(workflow(&p, 4)["workflow"]["state"], REWORK_READY);
    assert_eq!(
        post(
            &p,
            technical_actor,
            &attempt_reviews(1),
            changes.clone(),
            200
        ),
        rejected
    );
    let mut contradictory = changes.clone();
    contradictory["transition"] = json!(TECHNICAL_APPROVE);
    contradictory["idempotency_key"] = json!("contradictory-technical");
    post(&p, technical_actor, &attempt_reviews(1), contradictory, 409);

    let prior_grant = submitted["grant_id"].as_str().unwrap();
    assert_eq!(p.check(3, "GET", "/tasks/ready", None, 200), json!([]));
    assert_eq!(
        post(&p, 3, "/tasks/claim-next", json!({"lease_seconds":30}), 200),
        Value::Null
    );
    post(
        &p,
        3,
        "/tasks/managed/claim",
        json!({"lease_seconds":30}),
        409,
    );
    post(
        &p,
        3,
        "/tasks/managed/complete",
        json!({"token":"b".repeat(64)}),
        409,
    );
    post(
        &p,
        3,
        "/grants",
        json!({
            "id":"old-grant-delegated","parent_id":prior_grant,"recipient":pubkey(7),
            "branch":"/task/release/managed/","actions":["claim"]
        }),
        403,
    );
    let provision = json!({
        "idempotency_key":"replacement-provision","assignee":pubkey(3),"nogrants":true,
        "grants":[{"action":"claim","branch":"/task/release/managed/"},
                  {"action":"read","branch":"/task/release/managed/"}],
        "workflow_rework":{
            "task":"managed","digest":digest,"revision":revision,"rejected_attempt":1,
            "rejection_event_id":rejected["event_id"],"next_attempt":2,"expected_binding_generation":0
        }
    });
    post(&p, 1, "/tasks/provision", provision.clone(), 403);
    let mut wrong_rejection = provision.clone();
    wrong_rejection["workflow_rework"]["rejection_event_id"] = json!("c".repeat(64));
    post(&p, 6, "/tasks/provision", wrong_rejection, 409);
    let mut race_provision = provision.clone();
    race_provision["idempotency_key"] = json!("competing-provision");
    let barrier = std::sync::Barrier::new(2);
    let claims = thread::scope(|scope| {
        let start = &barrier;
        let project = &p;
        let trials = [provision.clone(), race_provision];
        let outcomes = trials.map(|candidate| {
            scope.spawn(move || {
                let route = "/tasks/provision";
                let body = candidate.to_string();
                let auth = project.signed(6, "POST", route, body.as_bytes());
                start.wait();
                let (code, response) = project.send("POST", route, body.as_bytes(), Some(&auth));
                (
                    code,
                    candidate,
                    serde_json::from_str::<Value>(&response).unwrap(),
                )
            })
        });
        outcomes.map(|outcome| outcome.join().unwrap())
    });
    let mut statuses = claims
        .iter()
        .map(|(status, _, _)| *status)
        .collect::<Vec<_>>();
    statuses.sort_unstable();
    assert_eq!(statuses, [201, 409], "{claims:?}");
    let (_, issued_request, first_provision) = claims
        .into_iter()
        .find(|(status, _, _)| *status == 201)
        .unwrap();
    let first_grant = first_provision["grants"][0]["id"].as_str().unwrap();
    assert_ne!(first_grant, prior_grant);
    assert_eq!(
        post(&p, 6, "/tasks/provision", issued_request.clone(), 201),
        first_provision
    );
    let mut provision = provision;
    provision["idempotency_key"] = json!("replacement-provision-retry");
    provision["workflow_rework"]["expected_binding_generation"] = json!(1);
    post(&p, 6, "/tasks/provision", provision.clone(), 409);
    post(
        &p,
        6,
        &format!("/grants/{first_grant}/revoke"),
        json!({}),
        200,
    );
    post(&p, 6, "/tasks/provision", issued_request, 403);
    let granted = post(&p, 6, "/tasks/provision", provision.clone(), 201);
    let replacement_grant = granted["grants"][0]["id"].as_str().unwrap();
    assert_ne!(replacement_grant, prior_grant);
    assert_ne!(replacement_grant, first_grant);
    assert_eq!(workflow(&p, 4)["workflow"]["state"], REWORK_READY);
    let enroll_path = format!("{WORKFLOW}/attempts/2/enroll");
    let enrollment = json!({
        "workflow_digest":digest,"expected_state":REWORK_READY,"expected_revision":revision,
        "rejected_attempt":1,"rejection_event_id":rejected["event_id"],
        "enrollment_grant_id":replacement_grant,"idempotency_key":"replacement-enrollment"
    });
    let mut superseded_authority = enrollment.clone();
    superseded_authority["enrollment_grant_id"] = json!(first_grant);
    post(&p, 3, &enroll_path, superseded_authority, 403);
    let mut old_authority = enrollment.clone();
    old_authority["enrollment_grant_id"] = json!(prior_grant);
    post(&p, 3, &enroll_path, old_authority, 403);
    let enrolled_again = post(&p, 3, &enroll_path, enrollment.clone(), 200);
    assert_eq!(enrolled_again["to_state"], ARTIFACT_READY);
    assert_eq!(post(&p, 3, &enroll_path, enrollment, 200), enrolled_again);
    assert_eq!(post(&p, 6, "/tasks/provision", provision, 201), granted);
    assert_eq!(
        post(&p, technical_actor, &attempt_reviews(1), changes, 200),
        rejected
    );

    let replacement_claim = json!({
        "workflow_digest":digest,"expected_revision":revision,"expected_state":ARTIFACT_READY,
        "attempt":2,"role":BUILDER,"enrollment_grant_id":replacement_grant,"expected_generation":0,
        "lease_seconds":60,"idempotency_key":"replacement-builder-lease"
    });
    let mut stale_claim = replacement_claim.clone();
    stale_claim["attempt"] = json!(1);
    stale_claim["enrollment_grant_id"] = json!(prior_grant);
    post(&p, 3, LEASES, stale_claim, 409);
    let replacement_lease = post(&p, 3, LEASES, replacement_claim, 200);
    assert_eq!(replacement_lease["generation"], 1);
    let mut replacement = legacy_submit(&digest, replacement_grant, revision, "replacement-submit");
    replacement["artifact"] = original_artifact.clone();
    replacement["role"] = json!(BUILDER);
    replacement["lease_generation"] = replacement_lease["generation"].clone();
    let submit_route = format!("{WORKFLOW}/attempts/2/events");
    post(&p, 3, &submit_route, replacement.clone(), 409);
    replacement["artifact"]["head"] = replacement_artifact["head"].clone();
    post(&p, 3, &submit_route, replacement.clone(), 409);
    replacement["artifact"] = replacement_artifact.clone();
    let new_artifact = replacement_artifact;
    let new_submission = post(&p, 3, &submit_route, replacement, 200);
    assert_ne!(new_submission["event_id"], submitted["event_id"]);
    assert_eq!(new_submission["to_state"], ONTOLOGY_READY);
    assert_eq!(
        post(
            &p,
            ontology_actor,
            &attempt_reviews(1),
            original_approval,
            200
        ),
        ontology
    );
    let archived = format!(
        "{WORKFLOW}/attempts/1/artifact/{}",
        original_artifact["sha256"].as_str().unwrap()
    );
    assert_eq!(
        p.check(4, "GET", &archived, None, 200)["event_id"],
        submitted["event_id"]
    );

    let (_, new_ontology) = claim_and_attest_rework_review(
        &p,
        &digest,
        2,
        &enrolled_again,
        &new_artifact,
        &new_submission,
        None,
        "ontology-two",
    );
    let new_ontology = review_with_cli_or_http(&p, &cli_repo, 2, 4, "ontology", &new_ontology);
    assert_ne!(new_ontology["event_id"], ontology["event_id"]);
    let (_, mut new_technical) = claim_and_attest_rework_review(
        &p,
        &digest,
        2,
        &enrolled_again,
        &new_artifact,
        &new_submission,
        Some(&new_ontology["event_id"]),
        "technical-two",
    );
    let mut stale_ontology = new_technical.clone();
    stale_ontology["review"]["ontology_event_id"] = ontology["event_id"].clone();
    post(&p, 5, &attempt_reviews(2), stale_ontology, 409);
    new_technical["review"]["findings"] =
        json!("Verified the replacement after the requested fix.");
    let ready = review_with_cli_or_http(&p, &cli_repo, 2, 5, "technical", &new_technical);
    assert_eq!(ready["artifact_event"], new_submission["event_id"]);
    assert_eq!(ready["ontology_event"], new_ontology["event_id"]);
    assert_eq!(ready["to_state"], INTEGRATION_READY);
    let readback = workflow(&p, 4);
    assert_eq!(readback["attempts"].as_array().unwrap().len(), 2);
    assert_eq!(readback["review_receipts"].as_array().unwrap().len(), 4);
    assert_eq!(p.check(3, "GET", "/tasks/ready", None, 200), json!([]));
}

#[test]
#[ignore = "requires the role preview upgrade runner and real v27 then v28 local hosts"]
fn preview_two_signed_evidence_survives_rework_host_schema_upgrade() {
    let host = env::var("TIXOLOGY_TEST_URL").unwrap();
    let project = env::var("TIXOLOGY_ROLE_UPGRADE_PROJECT").unwrap();
    let fixture = env::var("TIXOLOGY_ROLE_UPGRADE_PROOF").unwrap();
    let p = Project(format!("{host}/projects/{project}"));
    match env::var("TIXOLOGY_ROLE_UPGRADE_STAGE").as_deref() {
        Ok("seed") => {
            let p = setup_project(p);
            let artifact = artifact();
            let (_, enrollment, submission) =
                submit_for_review(&p, REVIEWED_PREVIEW_DIGEST, &artifact);
            designate(
                &p,
                4,
                "ontology-review",
                "ontology",
                "/task/release/managed/",
            );
            designate(
                &p,
                5,
                "technical-review",
                "technical",
                "/task/release/managed/",
            );
            let (_, ontology_body) = claim_and_attest_rework_review(
                &p,
                REVIEWED_PREVIEW_DIGEST,
                1,
                &enrollment,
                &artifact,
                &submission,
                None,
                "upgrade-ontology",
            );
            let ontology = post(&p, 4, ATTEMPT_REVIEWS, ontology_body.clone(), 200);
            let (_, technical_body) = claim_and_attest_rework_review(
                &p,
                REVIEWED_PREVIEW_DIGEST,
                1,
                &enrollment,
                &artifact,
                &submission,
                Some(&ontology["event_id"]),
                "upgrade-technical",
            );
            let technical = post(&p, 5, ATTEMPT_REVIEWS, technical_body.clone(), 200);
            let route = format!(
                "{WORKFLOW}/attempts/1/artifact/{}",
                artifact["sha256"].as_str().unwrap()
            );
            let proof = json!({
                "ontology_body":ontology_body,"ontology":ontology,
                "technical_body":technical_body,"technical":technical,
                "workflow":workflow(&p, 4),"route":route,"artifact":p.check(4, "GET", &route, None, 200)
            });
            std::fs::write(fixture, proof.to_string()).unwrap();
        }
        Ok("verify") => {
            let snapshot = std::fs::read_to_string(fixture).unwrap();
            let proof: Value = serde_json::from_str(&snapshot).unwrap();
            assert_eq!(workflow(&p, 4), proof["workflow"]);
            for (actor, key) in [(4, "ontology"), (5, "technical")] {
                let body = format!("{key}_body");
                assert_eq!(
                    post(&p, actor, ATTEMPT_REVIEWS, proof[&body].clone(), 200),
                    proof[key]
                );
            }
            assert_eq!(
                p.check(4, "GET", proof["route"].as_str().unwrap(), None, 200),
                proof["artifact"]
            );
            assert_eq!(workflow(&p, 4)["workflow"]["state"], INTEGRATION_READY);
        }
        _ => panic!("set TIXOLOGY_ROLE_UPGRADE_STAGE to seed or verify"),
    }
}

#[test]
#[ignore = "requires the exact opt-in rework package and a disposable signed HTTP host"]
fn ontology_can_request_changes_without_an_ontology_approval_or_technical_lease() {
    assert_eq!(
        env::var("TIXOLOGY_REWORK_ROLE_PREVIEW_DIGEST").unwrap(),
        REWORK_PREVIEW_DIGEST
    );
    let p = setup();
    let cli_repo =
        env::var_os("TIXOLOGY_REVIEW_ROLE_CLI").map(|cli| (cli, git_review::ReviewRepo::new()));
    let (artifact, _) = rework_artifacts(&cli_repo);
    let (_, enrollment, submission) = submit_for_review(&p, REWORK_PREVIEW_DIGEST, &artifact);
    designate(
        &p,
        4,
        "ontology-review",
        "ontology",
        "/task/release/managed/",
    );
    let (_, mut rejected) = claim_and_attest_rework_review(
        &p,
        REWORK_PREVIEW_DIGEST,
        1,
        &enrollment,
        &artifact,
        &submission,
        None,
        "ontology-rejection",
    );
    rejected["transition"] = json!(REQUEST_ONTOLOGY_CHANGES);
    let receipt = review_with_cli_or_http(&p, &cli_repo, 1, 4, "ontology", &rejected);
    assert_eq!(receipt["to_state"], REWORK_READY);
    assert!(receipt["ontology_event"].is_null());
    assert_eq!(receipt["artifact_event"], submission["event_id"]);
    let state = workflow(&p, 4);
    assert_eq!(state["attempts"].as_array().unwrap().len(), 1);
    assert_eq!(state["review_receipts"].as_array().unwrap().len(), 1);
    assert_eq!(
        state["steps"][0]["unavailable"],
        "rework_enrollment_required"
    );
    assert_eq!(p.check(3, "GET", "/tasks/ready", None, 200), json!([]));
}

#[test]
#[ignore = "requires the opt-in workflow preview on a disposable signed host"]
fn lifecycle_builder_qualification_precedes_managed_lease() {
    let p = setup();
    let digest = preview_digest();
    post(&p, 1, ACTIVATIONS, activation(digest), 200);
    let (grant, revision, _) = enroll(&p, digest, None);
    let mut policy = json!({"expected_revision":0, "selector":{"ticket":"managed"},
        "lifecycle":{"required_skills":["release"],"qualified_principals":{"release":[pubkey(1)]}}});
    let route = "/rules/managed/promote";
    post(&p, 1, route, policy.clone(), 201);
    let lease = json!({
        "workflow_digest":digest,"expected_revision":revision,"expected_state":ARTIFACT_READY,
        "attempt":1,"role":BUILDER,"enrollment_grant_id":grant,
        "expected_generation":0,"lease_seconds":30,"idempotency_key":"policy-claim"
    });
    post(&p, 3, LEASES, lease.clone(), 409);
    let old = post(&p, 1, ACCEPT, json!({}), 200);
    post(&p, 3, LEASES, lease.clone(), 409);
    policy["expected_revision"] = json!(1);
    policy["lifecycle"]["qualified_principals"]["release"] = json!([pubkey(3)]);
    post(&p, 1, route, policy, 201);
    post(
        &p,
        1,
        ACCEPT,
        json!({"expected_policy":old["admitted_policy"]}),
        200,
    );
    post(&p, 3, LEASES, lease, 200);
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn historical_technical_review_rejects_unusable_lifecycle_evidence() {
    let p = setup();
    let (grant, revision, _) = enroll(&p, TREE, None);
    let artifact = artifact();
    let built = post(
        &p,
        3,
        LEGACY_EVENTS,
        legacy_submit(TREE, &grant, revision, "submit-historical"),
        200,
    );
    designate(
        &p,
        4,
        "history-ontology",
        "ontology",
        "/task/release/managed/",
    );
    designate(
        &p,
        5,
        "history-technical",
        "technical",
        "/task/release/managed/",
    );
    let evidence = json!({"artifact_event_id":built["event_id"],"base":artifact["base"],
        "head":artifact["head"],"sha256":artifact["sha256"],"verification":"localGitDiff",
        "findings":"Verified artifact"});
    let ontology = post(
        &p,
        4,
        LEGACY_EVENTS,
        json!({
            "workflow_digest":TREE,"expected_revision":revision,"expected_state":ONTOLOGY_READY,
            "transition":ONTOLOGY_APPROVE,"idempotency_key":"history-ontology","review":evidence
        }),
        200,
    );
    post(
        &p,
        1,
        "/rules/historical/promote",
        json!({
            "expected_revision":0, "selector":{"ticket":"managed"},
            "lifecycle":{"review_criteria":["proof"]}
        }),
        201,
    );
    let admission = post(&p, 1, ACCEPT, json!({}), 200);
    let mut review = evidence;
    review["ontology_event_id"] = ontology["event_id"].clone();
    let mut request = json!({"workflow_digest":TREE,"expected_revision":revision,
        "expected_state":ontology["to_state"],"transition":TECHNICAL_APPROVE,
        "idempotency_key":"history-technical","review":review});
    request["policy_evidence"] = json!({
        "policy":admission["admitted_policy"],"criteria":{"proof":"Exact head reviewed"}
    });
    post(&p, 5, LEGACY_EVENTS, request.clone(), 400);
    request.as_object_mut().unwrap().remove("policy_evidence");
    let failure = post(&p, 5, LEGACY_EVENTS, request, 409);
    assert_eq!(
        failure["error"],
        "workflow transition has no installed adapter"
    );
}
