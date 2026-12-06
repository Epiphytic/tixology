mod common;
#[allow(dead_code)]
#[path = "common/socket.rs"]
mod socket;

use common::{Project, pubkey};
use serde_json::{Value, json};

const TREE: &str = "a23e82757619c128e391360eac49c0105d5c7f0a9de81d1e2aafba3b420bba4c";
const POOL: &str = "f9752df057ff6eb1fe70015972269a9318abb5dd41117901364803cc04d54f36";

fn post(project: &Project, key: u8, route: &str, body: Value, status: u16) -> Value {
    project.check(key, "POST", route, Some(body), status)
}

fn setup() -> Project {
    let project = Project::new();
    project.bootstrap();
    post(
        &project,
        1,
        "/phases",
        json!({"id":"release","path":"/task/release/"}),
        201,
    );
    for id in ["managed", "legacy"] {
        post(
            &project,
            1,
            "/nodes",
            json!({"id":id,"path":format!("/task/release/{id}/"),"title":id}),
            201,
        );
    }
    project
}

#[test]
fn accepts_and_pins_an_immutable_server_verified_workflow() {
    let p = setup();
    let before = p.check(1, "GET", "/tasks/managed/workflow", None, 200);
    assert!(before["workflow"].is_null());
    let accepted = post(
        &p,
        1,
        "/tasks/managed/accept",
        json!({"workflow_digest":TREE}),
        200,
    );
    assert_eq!(accepted["workflow"]["digest"], TREE);
    assert_eq!(
        accepted["workflow"]["state"],
        "https://tixology.dev/workflows/reviewed-build#phase-dependency-review"
    );
    assert_eq!(
        post(
            &p,
            1,
            "/tasks/managed/accept",
            json!({"workflow_digest":TREE}),
            200
        ),
        accepted,
    );
    post(
        &p,
        1,
        "/tasks/managed/accept",
        json!({"workflow_digest":POOL}),
        409,
    );
    let current = p.check(1, "GET", "/tasks/managed/workflow", None, 200);
    assert_eq!(current["workflow"], accepted["workflow"]);
}

#[test]
fn readback_exposes_current_step_and_independence_denial() {
    let p = setup();
    post(
        &p,
        1,
        "/tasks/managed/accept",
        json!({"workflow_digest":TREE}),
        200,
    );
    let current = p.check(1, "GET", "/tasks/managed/workflow", None, 200);
    let step = &current["steps"][0];
    assert_eq!(
        step["event"],
        "https://tixology.dev/workflows/reviewed-build#accept-phase"
    );
    assert_eq!(
        step["role"],
        "https://tixology.dev/workflows/reviewed-build#phase-reviewer"
    );
    assert_eq!(step["required_evidence"], json!(["phaseReview"]));
    assert_eq!(step["operation"], "reviewPhaseDependencies");
    assert_eq!(step["unavailable"], "not_independent");
    assert_eq!(current["work_revision"], 1);
}

#[test]
fn unknown_workflow_does_not_accept_and_unscoped_key_cannot_pin() {
    let p = setup();
    post(
        &p,
        1,
        "/grants",
        json!({"id":"builder","parent_id":"root-task","recipient":pubkey(2),
            "branch":"/task/release/managed/","actions":["read","write","claim"]}),
        201,
    );
    post(
        &p,
        2,
        "/tasks/managed/accept",
        json!({"workflow_digest":TREE}),
        403,
    );
    post(
        &p,
        1,
        "/tasks/managed/accept",
        json!({"workflow_digest":"0".repeat(64)}),
        400,
    );
    p.check(3, "GET", "/tasks/managed/workflow", None, 404);
    let scoped = p.check(1, "GET", "/tasks/managed/workflow", None, 200);
    assert!(scoped["workflow"].is_null());
    assert_eq!(p.check(1, "GET", "/tasks/ready", None, 200), json!([]),);
    post(&p, 1, "/tasks/legacy/accept", json!({}), 200);
    let legacy = p.check(1, "GET", "/tasks/legacy/workflow", None, 200);
    assert!(legacy["workflow"].is_null());
    post(
        &p,
        1,
        "/tasks/legacy/accept",
        json!({"workflow_digest":TREE}),
        409,
    );
}

#[test]
fn a_pinned_initial_state_cannot_be_bypassed_by_the_legacy_builder_queue() {
    let p = setup();
    post(
        &p,
        1,
        "/tasks/managed/accept",
        json!({"workflow_digest":TREE}),
        200,
    );
    let ready = p.check(1, "GET", "/tasks/ready", None, 200);
    assert_eq!(ready, json!([]));
    post(
        &p,
        1,
        "/tasks/managed/claim",
        json!({"lease_seconds":30}),
        409,
    );
    post(
        &p,
        1,
        "/tasks/managed/force",
        json!({"lease_seconds":30}),
        409,
    );
}

#[test]
fn pinning_does_not_emit_a_legacy_queue_ready_event() {
    let p = setup();
    let mut watch = socket::Watch::connect(&p, 1, "/watch?queue=tasks");
    post(
        &p,
        1,
        "/tasks/managed/accept",
        json!({"workflow_digest":TREE}),
        200,
    );
    post(&p, 1, "/tasks/legacy/accept", json!({}), 200);
    assert_eq!(watch.event()["id"], "legacy");
}

#[test]
fn parallel_acceptances_cannot_pin_different_workflows() {
    let p = setup();
    let attempts: Vec<_> = std::thread::scope(|scope| {
        [TREE, POOL]
            .into_iter()
            .map(|digest| {
                let p = &p;
                scope.spawn(move || {
                    let route = "/tasks/managed/accept";
                    let body = json!({"workflow_digest":digest}).to_string();
                    let signed = p.signed(1, "POST", route, body.as_bytes());
                    (
                        digest,
                        p.send("POST", route, body.as_bytes(), Some(&signed)).0,
                    )
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|attempt| attempt.join().unwrap())
            .collect()
    });
    let winners: Vec<_> = attempts
        .iter()
        .filter(|(_, status)| *status == 200)
        .map(|(digest, _)| *digest)
        .collect();
    assert_eq!(winners.len(), 1);
    assert_eq!(
        attempts.iter().filter(|(_, status)| *status == 409).count(),
        1
    );
    let pinned = p.check(1, "GET", "/tasks/managed/workflow", None, 200);
    assert_eq!(pinned["workflow"]["digest"], winners[0]);
}

#[test]
fn rescoping_does_not_allow_pinning_a_task_with_prior_legacy_claims() {
    let p = Project::new();
    p.bootstrap();
    post(
        &p,
        1,
        "/nodes",
        json!({"id":"worked","path":"/task/phase/worked/","title":"Worked"}),
        201,
    );
    post(
        &p,
        1,
        "/grants",
        json!({"id":"claim-worker","parent_id":"root-task","recipient":pubkey(2),
            "branch":"/task/phase/worked/","actions":["claim","read"]}),
        201,
    );
    post(
        &p,
        2,
        "/tasks/worked/claim",
        json!({"lease_seconds":30}),
        200,
    );
    post(&p, 1, "/grants/claim-worker/revoke", json!({}), 200);
    post(
        &p,
        1,
        "/phases",
        json!({"id":"phase","path":"/task/phase/"}),
        201,
    );
    post(
        &p,
        1,
        "/tasks/worked/accept",
        json!({"workflow_digest":TREE}),
        409,
    );
    assert!(p.check(1, "GET", "/tasks/worked/workflow", None, 200)["workflow"].is_null());
}

const PHASE_INTAKE: &str = "https://tixology.dev/workflows/reviewed-build#accept-phase-transition";
const PHASE_INITIAL: &str = "https://tixology.dev/workflows/reviewed-build#phase-dependency-review";
const PHASE_ENROLLMENT: &str = "https://tixology.dev/workflows/reviewed-build#enrollment";

fn phase_event(key: &str, revision: i64) -> Value {
    json!({
        "idempotency_key":key,
        "workflow_digest":TREE,
        "transition":PHASE_INTAKE,
        "expected_state":PHASE_INITIAL,
        "expected_revision":revision,
    })
}

fn install_phase_reviewer(p: &Project, key: u8, id: &str) {
    post(
        p,
        1,
        "/grants",
        json!({"id":id,"parent_id":"root-task","recipient":pubkey(key),
               "branch":"/task/release/","actions":["read","approve"]}),
        201,
    );
    post(p, 1, "/phases/authority", json!({"grant":id}), 201);
}

#[test]
fn phase_intake_records_independent_signed_review_and_fences_retries() {
    let p = setup();
    install_phase_reviewer(&p, 2, "phase-reviewer");
    post(
        &p,
        1,
        "/tasks/managed/reassign",
        json!({"assignee":pubkey(3)}),
        200,
    );
    post(
        &p,
        1,
        "/tasks/managed/accept",
        json!({"workflow_digest":TREE}),
        200,
    );
    post(
        &p,
        1,
        "/tasks/managed/reassign",
        json!({"assignee":pubkey(4)}),
        409,
    );
    let route = "/tasks/managed/workflow/events";
    let revision = p.check(1, "GET", "/nodes/managed", None, 200)["version"]
        .as_i64()
        .unwrap();
    let event = phase_event("phase-approval", revision);
    let available = p.check(2, "GET", "/tasks/managed/workflow", None, 200);
    assert!(available["steps"][0]["unavailable"].is_null());
    assert_eq!(available["work_revision"], revision);
    post(&p, 1, route, event.clone(), 403);
    post(&p, 2, route, phase_event("old-revision", revision + 1), 409);
    let receipt = post(&p, 2, route, event.clone(), 200);
    assert_eq!(receipt["transition"], PHASE_INTAKE);
    assert_eq!(receipt["to_state"], PHASE_ENROLLMENT);
    assert_eq!(receipt["actor"], pubkey(2));
    assert_eq!(receipt["work_revision"], revision);
    assert!(receipt.get("evidence_digest").is_none());
    assert_eq!(post(&p, 2, route, event.clone(), 200), receipt);
    post(
        &p,
        2,
        route,
        phase_event("phase-approval", revision + 1),
        409,
    );
    let current = p.check(2, "GET", "/tasks/managed/workflow", None, 200);
    assert_eq!(current["workflow"]["state"], PHASE_ENROLLMENT);
    assert_eq!(current["steps"][0]["unavailable"], "missing_adapter");
    assert_eq!(current["receipts"], json!([receipt]));
    let mut replay_from_enrollment = phase_event("new-key", revision);
    replay_from_enrollment["expected_state"] = json!(PHASE_ENROLLMENT);
    post(&p, 2, route, replay_from_enrollment, 409);
    post(
        &p,
        1,
        "/grants",
        json!({
            "id":"retained-read","parent_id":"root-task","recipient":pubkey(2),
            "branch":"/task/release/","actions":["read"]
        }),
        201,
    );
    post(&p, 1, "/grants/phase-reviewer/revoke", json!({}), 200);
    post(&p, 2, route, event, 403);
    p.check(2, "GET", "/tasks/managed/workflow", None, 200);
    let ready = p.check(1, "GET", "/tasks/ready", None, 200);
    assert_eq!(ready, json!([]));
}

#[test]
fn phase_review_receipt_prevents_structural_changes_to_reviewed_prerequisites() {
    let p = setup();
    install_phase_reviewer(&p, 2, "phase-reviewer");
    post(
        &p,
        1,
        "/phases",
        json!({"id":"producer","path":"/task/producer/"}),
        201,
    );
    post(
        &p,
        1,
        "/tasks/managed/accept",
        json!({"workflow_digest":TREE}),
        200,
    );
    post(
        &p,
        2,
        "/tasks/managed/workflow/events",
        phase_event("review", 1),
        200,
    );
    post(
        &p,
        1,
        "/phases/release/prerequisites",
        json!({"phase":"producer"}),
        409,
    );
    post(
        &p,
        1,
        "/phases",
        json!({"id":"nested","path":"/task/release/managed/"}),
        409,
    );
}

#[test]
fn phase_review_rejects_claim_scope_and_grant_ancestry_from_the_builder() {
    let p = setup();
    post(
        &p,
        1,
        "/grants",
        json!({
            "id":"builder","parent_id":"root-task","recipient":pubkey(3),
            "branch":"/task/release/","actions":["read","approve"],"delegable":true
        }),
        201,
    );
    post(
        &p,
        3,
        "/grants",
        json!({
            "id":"builder-delegate","parent_id":"builder","recipient":pubkey(2),
            "branch":"/task/release/","actions":["read","approve"]
        }),
        201,
    );
    post(
        &p,
        1,
        "/phases/authority",
        json!({"grant":"builder-delegate"}),
        201,
    );
    post(
        &p,
        1,
        "/tasks/managed/reassign",
        json!({"assignee":pubkey(3)}),
        200,
    );
    post(
        &p,
        1,
        "/tasks/managed/accept",
        json!({"workflow_digest":TREE}),
        200,
    );
    let route = "/tasks/managed/workflow/events";
    let revision = p.check(1, "GET", "/nodes/managed", None, 200)["version"]
        .as_i64()
        .unwrap();
    let body = phase_event("review", revision);
    post(&p, 4, route, body.clone(), 404);
    post(&p, 2, route, body.clone(), 403);
    install_phase_reviewer(&p, 2, "independent-phase-reviewer");
    post(&p, 2, route, body, 200);
}

#[test]
fn phase_review_has_one_winner_when_independent_reviewers_race() {
    let p = setup();
    install_phase_reviewer(&p, 2, "reviewer-a");
    install_phase_reviewer(&p, 3, "reviewer-b");
    post(
        &p,
        1,
        "/tasks/managed/accept",
        json!({"workflow_digest":TREE}),
        200,
    );
    let route = "/tasks/managed/workflow/events";
    let body = phase_event("phase-review", 1).to_string();
    let mut results = std::thread::scope(|scope| {
        let submit = |key| {
            let header = p.signed(key, "POST", route, body.as_bytes());
            p.send("POST", route, body.as_bytes(), Some(&header)).0
        };
        let first = scope.spawn(move || submit(2));
        let second = scope.spawn(move || submit(3));
        [first.join().unwrap(), second.join().unwrap()]
    });
    results.sort_unstable();
    assert_eq!(results, [200, 409]);
}

#[test]
fn phase_review_cannot_advance_past_an_unresolved_prerequisite() {
    let p = setup();
    install_phase_reviewer(&p, 2, "phase-reviewer");
    post(
        &p,
        1,
        "/phases",
        json!({"id":"producer","path":"/task/producer/"}),
        201,
    );
    post(
        &p,
        1,
        "/phases/release/prerequisites",
        json!({"phase":"producer"}),
        201,
    );
    post(
        &p,
        1,
        "/tasks/managed/accept",
        json!({"workflow_digest":TREE}),
        200,
    );
    let current = p.check(2, "GET", "/tasks/managed/workflow", None, 200);
    assert_eq!(current["steps"][0]["unavailable"], "prerequisite_blocked");
    post(
        &p,
        2,
        "/tasks/managed/workflow/events",
        phase_event("review", 1),
        409,
    );
}

#[test]
fn phase_review_rejects_a_reviewer_who_conferred_the_builders_claim_grant() {
    let p = setup();
    post(
        &p,
        1,
        "/grants",
        json!({
            "id":"reviewer","parent_id":"root-task","recipient":pubkey(2),
            "branch":"/task/release/","actions":["read","approve","claim"],"delegable":true
        }),
        201,
    );
    post(&p, 1, "/phases/authority", json!({"grant":"reviewer"}), 201);
    post(
        &p,
        2,
        "/grants",
        json!({
            "id":"builder","parent_id":"reviewer","recipient":pubkey(3),
            "branch":"/task/release/managed/","actions":["read","claim"]
        }),
        201,
    );
    post(
        &p,
        1,
        "/tasks/managed/reassign",
        json!({"assignee":pubkey(3)}),
        200,
    );
    post(
        &p,
        1,
        "/tasks/managed/accept",
        json!({"workflow_digest":TREE}),
        200,
    );
    let revision = p.check(1, "GET", "/nodes/managed", None, 200)["version"]
        .as_i64()
        .unwrap();
    post(
        &p,
        2,
        "/tasks/managed/workflow/events",
        phase_event("supervisor", revision),
        403,
    );
}
