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
fn readback_identifies_the_current_event_role_evidence_and_missing_adapter() {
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
    assert_eq!(step["unavailable"], "missing_adapter");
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
