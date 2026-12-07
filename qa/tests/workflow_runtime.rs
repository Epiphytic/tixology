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
    setup_project(&project);
    project
}

fn setup_project(project: &Project) {
    project.bootstrap();
    post(
        project,
        1,
        "/phases",
        json!({"id":"release","path":"/task/release/"}),
        201,
    );
    for id in ["managed", "legacy"] {
        post(
            project,
            1,
            "/nodes",
            json!({"id":id,"path":format!("/task/release/{id}/"),"title":id}),
            201,
        );
    }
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
fn priority_ranks_the_legacy_queue_without_admitting_pinned_work() {
    let p = setup();
    for (id, priority) in [("managed", 255), ("legacy", 200)] {
        assert_eq!(
            p.check(
                1,
                "PATCH",
                &format!("/nodes/{id}"),
                Some(json!({"expected_version":1,"priority":priority})),
                200
            )["priority"],
            priority
        );
    }
    post(
        &p,
        1,
        "/nodes",
        json!({"id":"earlier","path":"/task/release/earlier/","title":"Earlier path"}),
        201,
    );
    post(
        &p,
        1,
        "/tasks/managed/accept",
        json!({"workflow_digest":TREE}),
        200,
    );
    for id in ["earlier", "legacy"] {
        post(&p, 1, &format!("/tasks/{id}/accept"), json!({}), 200);
    }
    let ready = p.check(1, "GET", "/tasks/ready", None, 200);
    assert_eq!(ready.as_array().unwrap().len(), 2);
    assert_eq!(ready[0]["id"], "legacy");
    assert_eq!(ready[0]["priority"], 200);
    assert_eq!(ready[1]["id"], "earlier");
    assert_eq!(ready[1]["priority"], 100);
    post(
        &p,
        1,
        "/tasks/managed/claim",
        json!({"lease_seconds":30}),
        409,
    );
    let claim = post(&p, 1, "/tasks/claim-next", json!({"lease_seconds":30}), 200);
    assert_eq!(claim["task"]["id"], "legacy");
    assert_eq!(claim["task"]["priority"], 200);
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
    assert_eq!(
        current["steps"][0]["unavailable"],
        "enrollment_issuer_required"
    );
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

const SUGGESTION_INTAKE: &str =
    "https://tixology.dev/workflows/reviewed-build#accept-suggestion-transition";
const SUGGESTION_INITIAL: &str = "https://tixology.dev/workflows/reviewed-build#suggestion-review";

#[test]
fn suggestion_intake_requires_the_original_approved_followup_and_reviewer() {
    let p = setup();
    install_enrollment_issuer(&p);
    post(
        &p,
        1,
        "/grants",
        json!({
            "id":"proposer","parent_id":"root-task","recipient":pubkey(4),
            "branch":"/task/release/","actions":["read","suggest"]
        }),
        201,
    );
    install_phase_reviewer(&p, 2, "suggestion-reviewer");
    install_phase_reviewer(&p, 3, "other-reviewer");
    let propose = |id| {
        post(
            &p,
            4,
            "/proposals",
            json!({
                "kind":"follow_up","parent_id":"managed","expected_version":1,
                "id":id,"title":id
            }),
            201,
        )
    };
    let proposal = propose("approved");
    let proposal_id = proposal["id"].as_str().unwrap();
    let other = propose("unrelated");
    let other_id = other["id"].as_str().unwrap();
    for id in [proposal_id, other_id] {
        let approved = post(&p, 2, &format!("/proposals/{id}/approve"), json!({}), 200);
        assert_eq!(approved["outcome"], "approved");
    }
    post(
        &p,
        1,
        "/tasks/approved/accept",
        json!({"workflow_digest":POOL,"enrollment_issuer":pubkey(6)}),
        200,
    );
    post(
        &p,
        1,
        "/edges",
        json!({"kind":"depends_on","from_id":"approved","to_id":"legacy"}),
        201,
    );
    let current = p.check(2, "GET", "/tasks/approved/workflow", None, 200);
    assert_eq!(
        current["steps"][0]["unavailable"],
        "proposal_evidence_required"
    );
    let route = "/tasks/approved/workflow/events";
    let mut event = json!({
        "idempotency_key":"suggestion-intake","workflow_digest":POOL,
        "transition":SUGGESTION_INTAKE,"expected_state":SUGGESTION_INITIAL,
        "expected_revision":1
    });
    post(&p, 2, route, event.clone(), 400);
    event["proposal_id"] = json!(other_id);
    post(&p, 2, route, event.clone(), 409);
    event["proposal_id"] = json!(proposal_id);
    post(&p, 3, route, event.clone(), 403);
    let receipt = post(&p, 2, route, event.clone(), 200);
    assert_eq!(receipt["actor"], pubkey(2));
    assert_eq!(receipt["to_state"], PHASE_ENROLLMENT);
    assert_eq!(post(&p, 2, route, event.clone(), 200), receipt);
    event["proposal_id"] = json!(other_id);
    post(&p, 2, route, event, 409);
    assert_eq!(
        p.check(2, "GET", "/tasks/approved/workflow", None, 200)["receipts"],
        json!([receipt])
    );

    let enrollment_body = json!({
        "idempotency_key":"pool-enrollment",
        "assignee":pubkey(5),"nogrants":true,
        "grants":[
            {"action":"read","branch":"/task/release/managed/approved/"},
            {"action":"claim","branch":"/task/release/managed/approved/"}
        ],
        "workflow_enrollment":{"task":"approved","digest":POOL,"revision":1}
    });
    post(&p, 6, "/tasks/provision", enrollment_body.clone(), 409);
    post(&p, 1, "/tasks/legacy/accept", json!({}), 200);
    let lease = post(
        &p,
        1,
        "/tasks/legacy/claim",
        json!({"lease_seconds":30}),
        200,
    );
    post(
        &p,
        1,
        "/tasks/legacy/complete",
        json!({"token":lease["token"],"revision":lease["revision"]}),
        200,
    );
    let provisioned = post(&p, 6, "/tasks/provision", enrollment_body, 201);
    let mut event = enrollment_event(provisioned["grants"][0]["id"].as_str().unwrap());
    event["workflow_digest"] = json!(POOL);
    assert_eq!(post(&p, 5, route, event, 200)["to_state"], ARTIFACT_READY);
    let mut artifact = artifact_event(
        provisioned["grants"][0]["id"].as_str().unwrap(),
        BUILDER_PATCH,
    );
    artifact["workflow_digest"] = json!(POOL);
    let submitted = post(&p, 5, route, artifact, 200);
    assert_eq!(submitted["to_state"], ONTOLOGY_READY);
    let workflow = p.check(2, "GET", "/tasks/approved/workflow", None, 200);
    assert_eq!(workflow["artifact"]["workflow_digest"], POOL);

    post(
        &p,
        1,
        "/tasks/unrelated/accept",
        json!({"workflow_digest":POOL}),
        200,
    );
    p.check(
        1,
        "PUT",
        "/nodes/unrelated",
        Some(json!({"expected_version":1,"title":"Changed after approval"})),
        200,
    );
    post(
        &p,
        2,
        "/tasks/unrelated/workflow/events",
        json!({
            "idempotency_key":"stale-intake","workflow_digest":POOL,
            "transition":SUGGESTION_INTAKE,"expected_state":SUGGESTION_INITIAL,
            "expected_revision":2,"proposal_id":other_id
        }),
        409,
    );
}

#[test]
fn suggestion_intake_rejects_a_reviewer_who_conferred_the_proposers_suggest_grant() {
    let p = setup();
    post(
        &p,
        1,
        "/grants",
        json!({
            "id":"reviewer","parent_id":"root-task","recipient":pubkey(2),
            "branch":"/task/release/","actions":["read","approve","suggest"],"delegable":true
        }),
        201,
    );
    post(&p, 1, "/phases/authority", json!({"grant":"reviewer"}), 201);
    post(
        &p,
        2,
        "/grants",
        json!({
            "id":"proposer","parent_id":"reviewer","recipient":pubkey(4),
            "branch":"/task/release/managed/","actions":["read","suggest"]
        }),
        201,
    );
    let proposal = post(
        &p,
        4,
        "/proposals",
        json!({
            "kind":"follow_up","parent_id":"managed","expected_version":1,
            "id":"delegated","title":"Delegated suggestion"
        }),
        201,
    );
    let proposal_id = proposal["id"].as_str().unwrap();
    post(
        &p,
        2,
        &format!("/proposals/{proposal_id}/approve"),
        json!({}),
        200,
    );
    post(
        &p,
        1,
        "/tasks/delegated/accept",
        json!({"workflow_digest":POOL}),
        200,
    );
    let event = json!({
        "idempotency_key":"delegated-intake","workflow_digest":POOL,
        "transition":SUGGESTION_INTAKE,"expected_state":SUGGESTION_INITIAL,
        "expected_revision":1,"proposal_id":proposal_id
    });
    let route = "/tasks/delegated/workflow/events";
    post(&p, 2, route, event.clone(), 403);
    post(&p, 2, "/grants/proposer/revoke", json!({}), 200);
    post(&p, 2, route, event, 403);
}

#[test]
fn suggestion_intake_rejects_a_review_lineage_that_includes_the_proposer() {
    let p = setup();
    post(
        &p,
        1,
        "/grants",
        json!({
            "id":"proposer","parent_id":"root-task","recipient":pubkey(4),
            "branch":"/task/release/","actions":["read","approve","suggest"],"delegable":true
        }),
        201,
    );
    post(
        &p,
        4,
        "/grants",
        json!({
            "id":"reviewer","parent_id":"proposer","recipient":pubkey(2),
            "branch":"/task/release/managed/","actions":["read","approve"]
        }),
        201,
    );
    post(&p, 1, "/phases/authority", json!({"grant":"reviewer"}), 201);
    let proposal = post(
        &p,
        4,
        "/proposals",
        json!({
            "kind":"follow_up","parent_id":"managed","expected_version":1,
            "id":"related","title":"Related reviewers"
        }),
        201,
    );
    let proposal_id = proposal["id"].as_str().unwrap();
    post(
        &p,
        2,
        &format!("/proposals/{proposal_id}/approve"),
        json!({}),
        200,
    );
    post(
        &p,
        1,
        "/tasks/related/accept",
        json!({"workflow_digest":POOL}),
        200,
    );
    post(
        &p,
        2,
        "/tasks/related/workflow/events",
        json!({
            "idempotency_key":"related-intake","workflow_digest":POOL,
            "transition":SUGGESTION_INTAKE,"expected_state":SUGGESTION_INITIAL,
            "expected_revision":1,"proposal_id":proposal_id
        }),
        403,
    );
}

const ENROLL_TRANSITION: &str = "https://tixology.dev/workflows/reviewed-build#enroll-transition";
const ARTIFACT_READY: &str = "https://tixology.dev/workflows/reviewed-build#artifact-ready";
const MANAGED_EVENTS: &str = "/tasks/managed/workflow/events";

fn install_enrollment_issuer(p: &Project) {
    post(
        p,
        1,
        "/grants",
        json!({
            "id":"enrollment-issuer","parent_id":"root-task","recipient":pubkey(6),
            "branch":"/task/release/","actions":["read","write","claim"],"delegable":true
        }),
        201,
    );
}

fn setup_enrollment(issuer: u8, assigned: Option<u8>) -> Project {
    let p = setup();
    review_for_enrollment(&p, issuer, assigned);
    p
}

fn review_for_enrollment(p: &Project, issuer: u8, assigned: Option<u8>) {
    install_enrollment_issuer(p);
    install_phase_reviewer(p, 2, "phase-reviewer");
    if let Some(assigned) = assigned {
        post(
            p,
            1,
            "/tasks/managed/reassign",
            json!({"assignee":pubkey(assigned)}),
            200,
        );
    }
    post(
        p,
        1,
        "/tasks/managed/accept",
        json!({"workflow_digest":TREE,"enrollment_issuer":pubkey(issuer)}),
        200,
    );
    let revision = p.check(1, "GET", "/nodes/managed", None, 200)["version"]
        .as_i64()
        .unwrap();
    post(p, 2, MANAGED_EVENTS, phase_event("review", revision), 200);
}

fn provision_body(signer: u8, branch: &str, revision: i64) -> Value {
    json!({
        "idempotency_key":format!("worktree-{signer}"),
        "assignee":pubkey(signer),"nogrants":true,
        "grants":[{"action":"claim","branch":branch},{"action":"read","branch":branch}],
        "workflow_enrollment":{"task":"managed","digest":TREE,"revision":revision}
    })
}

fn provision_enrollee(p: &Project, issuer: u8, signer: u8, branch: &str) -> String {
    let revision = p.check(issuer, "GET", "/tasks/managed/workflow", None, 200)["work_revision"]
        .as_i64()
        .unwrap();
    let body = provision_body(signer, branch, revision);
    let reply = post(p, issuer, "/tasks/provision", body.clone(), 201);
    assert_eq!(post(p, issuer, "/tasks/provision", body, 201), reply);
    reply["grants"][0]["id"].as_str().unwrap().to_owned()
}

fn enrollment_event(grant: &str) -> Value {
    json!({
        "idempotency_key":"enroll-worktree","workflow_digest":TREE,
        "transition":ENROLL_TRANSITION,"expected_state":PHASE_ENROLLMENT,
        "expected_revision":1,"enrollment_grant_id":grant
    })
}

#[test]
fn enrollment_records_live_provisioned_scope_without_releasing_legacy_builders() {
    let p = setup_enrollment(6, None);
    let grant = provision_enrollee(&p, 6, 3, "/task/release/managed/");
    let event = enrollment_event(&grant);
    let receipt = post(&p, 3, MANAGED_EVENTS, event.clone(), 200);
    assert_eq!(receipt["to_state"], ARTIFACT_READY);
    assert_eq!(receipt["actor"], pubkey(3));
    assert_eq!(receipt["work_revision"], 1);
    assert!(receipt.get("evidence").is_none());
    assert_eq!(post(&p, 3, MANAGED_EVENTS, event.clone(), 200), receipt);
    let current = p.check(3, "GET", "/tasks/managed/workflow", None, 200);
    assert_eq!(current["workflow"]["state"], ARTIFACT_READY);
    assert_eq!(
        current["steps"][0]["unavailable"],
        "artifact_evidence_required"
    );
    assert_eq!(current["receipts"].as_array().unwrap().len(), 2);
    assert_eq!(p.check(3, "GET", "/tasks/ready", None, 200), json!([]));

    assert_eq!(
        post(&p, 3, "/tasks/claim-next", json!({"lease_seconds":30}), 200),
        Value::Null,
    );
    post(
        &p,
        3,
        "/tasks/managed/claim",
        json!({"lease_seconds":30}),
        409,
    );
    post(&p, 6, &format!("/grants/{grant}/revoke"), json!({}), 200);
    post(&p, 3, MANAGED_EVENTS, event, 403);
}

#[test]
fn enrollment_denies_unprovisioned_broad_wrong_signer_and_stale_evidence() {
    let p = setup_enrollment(6, None);
    post(
        &p,
        1,
        "/grants",
        json!({
            "id":"ordinary","parent_id":"root-task","recipient":pubkey(3),
            "branch":"/task/release/managed/","actions":["read","claim"]
        }),
        201,
    );
    post(
        &p,
        6,
        "/tasks/provision",
        provision_body(4, "/task/release/", 1),
        400,
    );
    let mut generic_body = provision_body(4, "/task/release/managed/", 1);
    generic_body
        .as_object_mut()
        .unwrap()
        .remove("workflow_enrollment");
    let generic = post(&p, 1, "/tasks/provision", generic_body, 201);
    let generic_grant = generic["grants"][0]["id"].as_str().unwrap();
    let exact = provision_enrollee(&p, 6, 5, "/task/release/managed/");
    post(&p, 3, MANAGED_EVENTS, enrollment_event("ordinary"), 403);
    post(&p, 4, MANAGED_EVENTS, enrollment_event(generic_grant), 403);
    post(&p, 3, MANAGED_EVENTS, enrollment_event(&exact), 403);
    let mut stale = enrollment_event(&exact);
    stale["expected_revision"] = json!(2);
    post(&p, 5, MANAGED_EVENTS, stale, 409);
    let current = p.check(5, "GET", "/tasks/managed/workflow", None, 200);
    assert_eq!(current["workflow"]["state"], PHASE_ENROLLMENT);
    assert_eq!(current["receipts"].as_array().unwrap().len(), 1);
}

#[test]
fn enrollment_issuance_respects_designation_and_assignee() {
    let p = setup_enrollment(6, Some(3));
    let path = "/task/release/managed/";
    post(
        &p,
        1,
        "/tasks/managed/accept",
        json!({"workflow_digest":TREE,"enrollment_issuer":pubkey(4)}),
        409,
    );
    let revision = p.check(1, "GET", "/tasks/managed/workflow", None, 200)["work_revision"]
        .as_i64()
        .unwrap();
    post(
        &p,
        2,
        "/tasks/provision",
        provision_body(3, path, revision),
        403,
    );
    post(
        &p,
        6,
        "/tasks/provision",
        provision_body(4, path, revision),
        403,
    );
    let mut wrong = provision_body(3, path, revision);
    wrong["workflow_enrollment"]["digest"] = json!(POOL);
    post(&p, 6, "/tasks/provision", wrong, 409);
    let grant = provision_enrollee(&p, 6, 3, path);
    let mut event = enrollment_event(&grant);
    event["expected_revision"] = json!(revision);
    post(&p, 3, MANAGED_EVENTS, event, 200);
}

#[test]
fn enrollment_issuance_denies_the_reviewer_as_designee() {
    let p = setup_enrollment(2, None);
    let path = "/task/release/managed/";
    post(
        &p,
        1,
        "/grants",
        json!({
            "id":"delegating-reviewer","parent_id":"root-task","recipient":pubkey(2),
            "branch":"/task/release/","actions":["read","claim"],"delegable":true
        }),
        201,
    );
    post(&p, 2, "/tasks/provision", provision_body(3, path, 1), 403);
}

#[test]
fn enrollment_rejects_the_ancestor_of_the_intake_reviewer_as_issuer() {
    let p = setup_enrollment(1, None);
    post(
        &p,
        1,
        "/tasks/provision",
        provision_body(3, "/task/release/managed/", 1),
        403,
    );
}

#[test]
fn original_acceptor_can_supply_missing_issuer_on_existing_pin() {
    let p = setup();
    install_enrollment_issuer(&p);
    let route = "/tasks/managed/accept";
    post(&p, 1, route, json!({"workflow_digest":TREE}), 200);
    install_phase_reviewer(&p, 2, "phase-reviewer");
    post(&p, 2, MANAGED_EVENTS, phase_event("review", 1), 200);
    let accepted = post(
        &p,
        1,
        route,
        json!({"workflow_digest":TREE,"enrollment_issuer":pubkey(6)}),
        200,
    );
    assert_eq!(accepted["workflow"]["enrollment_issuer"], pubkey(6));
    let grant = provision_enrollee(&p, 6, 3, "/task/release/managed/");
    post(&p, 3, MANAGED_EVENTS, enrollment_event(&grant), 200);
}

#[test]
fn enrollment_allows_one_live_provision_and_replacement_after_revocation() {
    let p = setup_enrollment(6, None);
    let path = "/task/release/managed/";
    let first = provision_enrollee(&p, 6, 3, path);
    post(&p, 6, "/tasks/provision", provision_body(4, path, 1), 409);
    post(
        &p,
        6,
        &format!("/tasks/provision/{}/revoke", pubkey(3)),
        json!({}),
        200,
    );
    post(&p, 3, MANAGED_EVENTS, enrollment_event(&first), 404);
    let replacement = provision_enrollee(&p, 6, 4, path);
    post(&p, 4, MANAGED_EVENTS, enrollment_event(&replacement), 200);
    post(&p, 6, "/tasks/provision", provision_body(5, path, 1), 409);
}

#[test]
fn enrollment_exact_retry_survives_a_stale_phase_prerequisite() {
    let p = setup();
    install_enrollment_issuer(&p);
    install_phase_reviewer(&p, 2, "phase-reviewer");
    let first = "a".repeat(40);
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
        "/phases/producer/progress",
        json!({"expected_revision":null,"revision":first,"stage":"review_approved","evidence":"fixture"}),
        200,
    );
    post(
        &p,
        1,
        "/phases/release/prerequisites/producer/override",
        json!({"revision":first,"reason":"fixture"}),
        200,
    );
    post(
        &p,
        1,
        "/tasks/managed/accept",
        json!({"workflow_digest":TREE,"enrollment_issuer":pubkey(6)}),
        200,
    );
    post(&p, 2, MANAGED_EVENTS, phase_event("review", 1), 200);
    let path = "/task/release/managed/";
    let grant = provision_enrollee(&p, 6, 3, path);
    let event = enrollment_event(&grant);
    let receipt = post(&p, 3, MANAGED_EVENTS, event.clone(), 200);
    post(
        &p,
        1,
        "/phases/producer/progress",
        json!({"expected_revision":first,"revision":"b".repeat(40),"stage":"building","evidence":"fixture"}),
        200,
    );
    assert_eq!(post(&p, 3, MANAGED_EVENTS, event, 200), receipt);
    let replay = post(&p, 6, "/tasks/provision", provision_body(3, path, 1), 201);
    assert_eq!(replay["grants"][0]["id"], grant);
}

#[test]
fn enrollment_rejects_an_issuer_whose_authority_came_from_the_builder() {
    let p = setup();
    install_phase_reviewer(&p, 2, "phase-reviewer");
    for (issuer, recipient, id, parent) in [
        (1, 3, "builder-authority", "root-task"),
        (3, 6, "builder-appointed-issuer", "builder-authority"),
    ] {
        post(
            &p,
            issuer,
            "/grants",
            json!({"id":id,"parent_id":parent,"recipient":pubkey(recipient),
                    "branch":"/task/release/","actions":["read","claim"],"delegable":true}),
            201,
        );
    }
    post(
        &p,
        1,
        "/tasks/managed/accept",
        json!({"workflow_digest":TREE,"enrollment_issuer":pubkey(6)}),
        200,
    );
    post(&p, 2, MANAGED_EVENTS, phase_event("review", 1), 200);
    post(
        &p,
        6,
        "/tasks/provision",
        provision_body(3, "/task/release/managed/", 1),
        403,
    );
}

#[test]
fn enrollment_issuance_checks_the_ancestry_of_companion_grants() {
    let p = setup();
    install_phase_reviewer(&p, 2, "phase-reviewer");
    for (issuer, recipient, id, parent, action) in [
        (1, 2, "reviewer-read", "root-task", "read"),
        (2, 6, "reviewer-appointed-read", "reviewer-read", "read"),
        (1, 6, "independent-claim", "root-task", "claim"),
    ] {
        post(
            &p,
            issuer,
            "/grants",
            json!({"id":id,"parent_id":parent,"recipient":pubkey(recipient),
                    "branch":"/task/release/","actions":[action],"delegable":true}),
            201,
        );
    }
    post(
        &p,
        1,
        "/tasks/managed/accept",
        json!({"workflow_digest":TREE,"enrollment_issuer":pubkey(6)}),
        200,
    );
    post(&p, 2, MANAGED_EVENTS, phase_event("review", 1), 200);
    post(
        &p,
        6,
        "/tasks/provision",
        provision_body(3, "/task/release/managed/", 1),
        403,
    );
    p.check(3, "GET", "/tasks/managed/workflow", None, 404);
}

const SUBMIT_ARTIFACT: &str = "https://tixology.dev/workflows/reviewed-build#submit-transition";
const ONTOLOGY_READY: &str = "https://tixology.dev/workflows/reviewed-build#ontology-ready";
const BUILDER_PATCH: &str = include_str!("../fixtures/workflow-builder.patch");

fn sha256(data: &str) -> String {
    use sha2::{Digest, Sha256};

    format!("{:x}", Sha256::digest(data.as_bytes()))
}

fn artifact_event(grant_id: &str, patch: &str) -> Value {
    json!({
        "idempotency_key": "submit-builder-patch",
        "workflow_digest": TREE,
        "transition": SUBMIT_ARTIFACT,
        "expected_state": ARTIFACT_READY,
        "expected_revision": 1,
        "enrollment_grant_id": grant_id,
        "artifact": {
            "base": "b".repeat(40),
            "head": "a".repeat(40),
            "sha256": sha256(patch),
            "patch": patch,
        }
    })
}

#[test]
fn builder_artifact_is_durable_and_retrievable_by_an_independent_reader() {
    let p = setup_enrollment(6, None);
    let grant = provision_enrollee(&p, 6, 3, "/task/release/managed/");
    post(&p, 3, MANAGED_EVENTS, enrollment_event(&grant), 200);
    let event = artifact_event(&grant, BUILDER_PATCH);
    let receipt = post(&p, 3, MANAGED_EVENTS, event.clone(), 200);
    assert_eq!(receipt["to_state"], ONTOLOGY_READY);
    assert_eq!(receipt["actor"], pubkey(3));
    assert_eq!(receipt["work_revision"], 1);

    let workflow = p.check(2, "GET", "/tasks/managed/workflow", None, 200);
    assert_eq!(workflow["workflow"]["state"], ONTOLOGY_READY);
    assert_eq!(workflow["steps"][0]["unavailable"], "missing_adapter");
    assert_eq!(workflow["receipts"].as_array().unwrap().len(), 3);
    let artifact = &workflow["artifact"];
    assert_eq!(artifact["sha256"], event["artifact"]["sha256"]);
    assert_eq!(artifact["head"], event["artifact"]["head"]);
    assert_eq!(artifact["base"], event["artifact"]["base"]);
    assert_eq!(artifact["workflow_digest"], TREE);
    assert_eq!(artifact["work_revision"], 1);
    assert_eq!(artifact["bytes"], BUILDER_PATCH.len());
    assert_eq!(artifact["event_id"], receipt["event_id"]);
    assert!(artifact.get("patch").is_none());

    let digest = artifact["sha256"].as_str().unwrap();
    let route = format!("/tasks/managed/workflow/artifacts/{digest}");
    let downloaded = p.check(2, "GET", &route, None, 200);
    assert_eq!(downloaded["patch"], BUILDER_PATCH);
    assert_eq!(sha256(downloaded["patch"].as_str().unwrap()), digest);
    p.check(7, "GET", &route, None, 404);
    p.check(
        2,
        "GET",
        &format!("/tasks/legacy/workflow/artifacts/{digest}"),
        None,
        404,
    );
    assert_eq!(post(&p, 3, MANAGED_EVENTS, event.clone(), 200), receipt);

    let mut altered = artifact_event(&grant, "changed patch");
    altered["idempotency_key"] = event["idempotency_key"].clone();
    post(&p, 3, MANAGED_EVENTS, altered, 409);
    let mut altered = event.clone();
    altered["artifact"]["head"] = json!("c".repeat(40));
    post(&p, 3, MANAGED_EVENTS, altered, 409);
    post(&p, 6, &format!("/grants/{grant}/revoke"), json!({}), 200);
    post(&p, 3, MANAGED_EVENTS, event, 403);
    assert_eq!(p.check(2, "GET", &route, None, 200), downloaded);
    assert_eq!(p.check(3, "GET", "/tasks/ready", None, 200), json!([]));
}

#[test]
fn builder_artifact_denies_forged_stale_and_oversize_evidence_without_advancing() {
    let p = setup_enrollment(6, None);
    let grant = provision_enrollee(&p, 6, 3, "/task/release/managed/");
    let event = artifact_event(&grant, BUILDER_PATCH);
    post(&p, 3, MANAGED_EVENTS, event.clone(), 409);
    post(&p, 3, MANAGED_EVENTS, enrollment_event(&grant), 200);
    post(&p, 2, MANAGED_EVENTS, event.clone(), 403);
    post(&p, 6, MANAGED_EVENTS, event.clone(), 403);
    post(&p, 7, MANAGED_EVENTS, event.clone(), 404);
    let mut stale = event.clone();
    stale["expected_revision"] = json!(2);
    post(&p, 3, MANAGED_EVENTS, stale, 409);
    let mut stale = event.clone();
    stale["workflow_digest"] = json!(POOL);
    post(&p, 3, MANAGED_EVENTS, stale, 409);
    let mut forged = event.clone();
    forged["artifact"]["patch"] = json!("bytes do not match");
    post(&p, 3, MANAGED_EVENTS, forged, 400);
    let mut forged = event.clone();
    forged["artifact"]["head"] = json!("https://example.test/commit");
    post(&p, 3, MANAGED_EVENTS, forged, 400);
    let mut forged = event.clone();
    forged["artifact"]["url"] = json!("https://example.test/artifact");
    post(&p, 3, MANAGED_EVENTS, forged, 400);
    let mut forged = event.clone();
    forged["artifact"]["base"] = forged["artifact"]["head"].clone();
    post(&p, 3, MANAGED_EVENTS, forged, 400);
    let wide_json = artifact_event(&grant, &"\t".repeat(32 * 1024 - 1));
    post(&p, 3, MANAGED_EVENTS, wide_json, 413);
    post(&p, 3, MANAGED_EVENTS, artifact_event(&grant, ""), 400);
    let oversized = artifact_event(&grant, &"x".repeat(32 * 1024 + 1));
    post(&p, 3, MANAGED_EVENTS, oversized, 413);
    let workflow = p.check(2, "GET", "/tasks/managed/workflow", None, 200);
    assert_eq!(workflow["workflow"]["state"], ARTIFACT_READY);
    assert_eq!(workflow["receipts"].as_array().unwrap().len(), 2);
    assert_eq!(workflow["steps"][0]["unavailable"], "permission_denied");
    let owner = p.check(3, "GET", "/tasks/managed/workflow", None, 200);
    assert_eq!(
        owner["steps"][0]["unavailable"],
        "artifact_evidence_required"
    );

    let max_patch = fixture_patch(32 * 1024);
    post(
        &p,
        3,
        MANAGED_EVENTS,
        artifact_event(&grant, &max_patch),
        200,
    );
}

fn fixture_patch(size: usize) -> String {
    let extra = "x".repeat(size - BUILDER_PATCH.len());
    format!("{}{extra}\n", BUILDER_PATCH.strip_suffix('\n').unwrap())
}

#[test]
fn parallel_artifact_submissions_leave_one_patch_and_receipt() {
    let p = setup_enrollment(6, None);
    let grant = provision_enrollee(&p, 6, 3, "/task/release/managed/");
    post(&p, 3, MANAGED_EVENTS, enrollment_event(&grant), 200);

    let attempts = std::thread::scope(|scope| {
        [0, 1]
            .map(|extra| {
                let p = &p;
                let patch = fixture_patch(BUILDER_PATCH.len() + extra);
                let body = artifact_event(&grant, &patch).to_string();
                scope.spawn(move || {
                    let signed = p.signed(3, "POST", MANAGED_EVENTS, body.as_bytes());
                    let (status, _) =
                        p.send("POST", MANAGED_EVENTS, body.as_bytes(), Some(&signed));
                    (status, patch)
                })
            })
            .map(|attempt| attempt.join().unwrap())
    });
    let winner = attempts.iter().find(|(status, _)| *status == 200).unwrap();
    assert_eq!(
        attempts.iter().filter(|(status, _)| *status == 409).count(),
        1
    );
    let workflow = p.check(2, "GET", "/tasks/managed/workflow", None, 200);
    let digest = sha256(&winner.1);
    assert_eq!(workflow["receipts"].as_array().unwrap().len(), 3);
    assert_eq!(workflow["artifact"]["sha256"], digest);
    let route = format!("/tasks/managed/workflow/artifacts/{digest}");
    assert_eq!(p.check(2, "GET", &route, None, 200)["patch"], winner.1);
}

#[test]
#[ignore = "run through qa/workflow_artifact_recovery.py"]
fn builder_artifact_recovers_across_host_restart() {
    let project = std::env::var("TIXOLOGY_RECOVERY_PROJECT").unwrap();
    let host = std::env::var("TIXOLOGY_TEST_URL").unwrap();
    let p = Project(format!("{host}/projects/{project}"));
    let state = std::path::PathBuf::from(std::env::var_os("TIXOLOGY_RECOVERY_STATE").unwrap());
    let submitted = state.join("submitted.json");
    let receipt_path = state.join("receipt.json");
    let size = std::env::var("TIXOLOGY_RECOVERY_SIZE")
        .unwrap()
        .parse()
        .unwrap();
    let patch = fixture_patch(size);
    let digest = sha256(&patch);
    let route = format!("/tasks/managed/workflow/artifacts/{digest}");
    let get_state = |principal| p.check(principal, "GET", "/tasks/managed/workflow", None, 200);

    match std::env::var("TIXOLOGY_RECOVERY_PHASE").unwrap().as_str() {
        "enroll" => {
            setup_project(&p);
            review_for_enrollment(&p, 6, None);
            let grant = provision_enrollee(&p, 6, 3, "/task/release/managed/");
            post(&p, 3, MANAGED_EVENTS, enrollment_event(&grant), 200);
            std::fs::write(submitted, artifact_event(&grant, &patch).to_string()).unwrap();
        }
        "submit" => {
            let event = serde_json::from_slice(&std::fs::read(submitted).unwrap()).unwrap();
            assert_eq!(get_state(3)["workflow"]["state"], ARTIFACT_READY);
            p.check(2, "GET", &route, None, 404);
            let timer = std::time::Instant::now();
            let receipt = post(&p, 3, MANAGED_EVENTS, event, 200);
            eprintln!("uploaded {} bytes in {:?}", patch.len(), timer.elapsed());
            assert_eq!(receipt["to_state"], ONTOLOGY_READY);
            std::fs::write(receipt_path, receipt.to_string()).unwrap();
        }
        "retrieve" => {
            let event = serde_json::from_slice(&std::fs::read(submitted).unwrap()).unwrap();
            let receipt: Value =
                serde_json::from_slice(&std::fs::read(receipt_path).unwrap()).unwrap();
            let workflow = get_state(2);
            assert_eq!(workflow["workflow"]["state"], ONTOLOGY_READY);
            assert_eq!(workflow["artifact"]["event_id"], receipt["event_id"]);
            let timer = std::time::Instant::now();
            let artifact = p.check(2, "GET", &route, None, 200);
            eprintln!("downloaded {} bytes in {:?}", patch.len(), timer.elapsed());
            assert_eq!(sha256(artifact["patch"].as_str().unwrap()), digest);
            let checkout = state.join("reviewer-checkout");
            std::fs::create_dir(&checkout).unwrap();
            std::fs::write(
                checkout.join("recovered.patch"),
                artifact["patch"].as_str().unwrap(),
            )
            .unwrap();
            let apply = std::process::Command::new("git")
                .current_dir(&checkout)
                .args(["apply", "recovered.patch"])
                .output()
                .unwrap();
            assert!(
                apply.status.success(),
                "{}",
                String::from_utf8_lossy(&apply.stderr)
            );
            assert_eq!(
                std::fs::read_to_string(checkout.join("README.md")).unwrap(),
                patch
                    .lines()
                    .last()
                    .unwrap()
                    .strip_prefix('+')
                    .unwrap()
                    .to_owned()
                    + "\n"
            );
            assert_eq!(post(&p, 3, MANAGED_EVENTS, event, 200), receipt);
        }
        _ => panic!("invalid workflow artifact recovery phase"),
    }
}
