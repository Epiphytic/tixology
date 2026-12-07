mod common;

use common::{Project, pubkey};
use serde_json::{Value, json};

const TASK: &str = "/tasks/reviewed";
const OLD_HEAD: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HEAD: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const MERGE: &str = "cccccccccccccccccccccccccccccccccccccccc";

fn setup() -> Project {
    let project = Project::new();
    project.bootstrap();
    project.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":"reviewed","path":"/task/reviewed/","title":"Reviewed work"})),
        201,
    );
    for (key, actions) in [
        (2, vec!["read", "claim", "approve"]),
        (3, vec!["read", "approve"]),
        (4, vec!["read"]),
    ] {
        project.check(
            1,
            "POST",
            "/grants",
            Some(json!({
                "id":format!("worker-{key}"),"parent_id":"root-task","recipient":pubkey(key),
                "branch":"/task/reviewed/","actions":actions
            })),
            201,
        );
    }
    project
}

fn claim(project: &Project, key: u8, op: &str) -> Value {
    project.check(
        key,
        "POST",
        &format!("{TASK}/{op}"),
        Some(json!({"lease_seconds":900})),
        200,
    )
}

fn readiness(project: &Project, lease: &Value, turn: &str, head: &str, status: u16) -> Value {
    project.check(
        2,
        "POST",
        &format!("{TASK}/turn"),
        Some(json!({
            "token":lease["token"], "claim":lease["claim_id"], "turn_id":turn,
            "comment":"Local verification passed", "state":"in_progress", "revision":lease["revision"],
            "review_ready":{"generation":lease["generation"], "artifact_head":head}
        })),
        status,
    )
}

fn review_path(turn: &str) -> String {
    format!("{TASK}/review-readiness/{turn}")
}

fn review(lease: &Value, head: &str, decision: &str) -> Value {
    json!({
        "claim_id":lease["claim_id"], "owner":pubkey(2), "generation":lease["generation"],
        "revision":lease["revision"], "artifact_head":head,
        "decision":decision, "evidence":"Independent review completed"
    })
}

fn complete(project: &Project, key: u8, lease: &Value, status: u16) {
    project.check(
        key,
        "POST",
        &format!("{TASK}/complete"),
        Some(json!({"token":lease["token"],"revision":lease["revision"]})),
        status,
    );
}

#[test]
fn reviews_are_independent_immutable_and_consumed_by_exact_completion() {
    let p = setup();
    let lease = claim(&p, 2, "claim");
    let first = review_path("first");
    let rejected = review(&lease, OLD_HEAD, "changes_requested");

    p.check(4, "POST", &first, Some(rejected.clone()), 403);
    readiness(&p, &lease, "first", OLD_HEAD, 200);
    p.check(2, "POST", &first, Some(rejected.clone()), 403);
    assert!(p.check(2, "GET", &first, None, 200)["disposition"].is_null());
    readiness(&p, &lease, "premature", HEAD, 409);
    complete(&p, 2, &lease, 409);

    let wrong_head = review(&lease, HEAD, "changes_requested");
    p.check(3, "POST", &first, Some(wrong_head), 409);
    let disposition = p.check(3, "POST", &first, Some(rejected.clone()), 200);
    assert_eq!(disposition["disposition"]["decision"], "changes_requested");
    assert_eq!(disposition["disposition"]["reviewer"], pubkey(3));
    assert_eq!(p.check(3, "POST", &first, Some(rejected), 200), disposition);
    p.check(
        3,
        "POST",
        &first,
        Some(review(&lease, OLD_HEAD, "deferred")),
        409,
    );
    complete(&p, 2, &lease, 409);
    readiness(&p, &lease, "same-head", OLD_HEAD, 409);
    readiness(&p, &lease, "second", HEAD, 200);
    let second = review_path("second");
    assert_eq!(p.check(2, "GET", &first, None, 200)["current"], false);

    let mut accepted = review(&lease, HEAD, "accepted");
    p.check(3, "POST", &second, Some(accepted.clone()), 400);
    accepted["merge_commit"] = json!(MERGE);
    let disposition = p.check(3, "POST", &second, Some(accepted.clone()), 200);
    assert_eq!(disposition["disposition"]["merge_commit"], MERGE);
    assert!(disposition["consumed_at"].is_null());
    complete(&p, 2, &lease, 200);
    let consumed = p.check(2, "GET", &second, None, 200);
    assert_eq!(consumed["current"], false);
    assert!(consumed["consumed_at"].is_number());
    assert_eq!(p.check(3, "POST", &second, Some(accepted), 200), consumed);
}

#[test]
fn a_forced_successor_cannot_consume_the_old_claim_review() {
    let p = setup();
    let lease = claim(&p, 2, "claim");
    readiness(&p, &lease, "first", OLD_HEAD, 200);
    let first = review_path("first");
    let mut accepted = review(&lease, OLD_HEAD, "accepted");
    accepted["merge_commit"] = json!(MERGE);
    p.check(3, "POST", &first, Some(accepted), 200);

    let successor = claim(&p, 1, "force");
    complete(&p, 2, &lease, 409);
    complete(&p, 1, &successor, 409);
    let prior = p.check(1, "GET", &first, None, 200);
    assert!(prior["consumed_at"].is_null());
    assert_eq!(prior["current"], false);
}
