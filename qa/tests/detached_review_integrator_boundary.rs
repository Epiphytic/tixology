//! Live-server AAF-03 boundary integration test verifying:
//! - Strict 3-party cryptographic separation (builder != reviewer != integrator)
//! - Detached-review queue filtering for integrator (`WRITE`, `owner != self && reviewer != self`)
//! - `invalidate-acceptance` server transition keeping `task_open = 1` and `reviewer` populated
//! - Closeout receipt verification and `POST /graph/dependencies` downstream dependent unlock

mod common;

use common::{Project, pubkey};
use serde_json::{Value, json};

const HEAD: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const MOVED: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const MERGE: &str = "cccccccccccccccccccccccccccccccccccccccc";

#[test]
fn aaf03_detached_integrator_full_server_lifecycle_and_separation() {
    let p = Project::new();
    p.bootstrap();

    // Create task and dependent successor task.
    for id in ["aaf03-task", "aaf03-next"] {
        p.check(
            1,
            "POST",
            "/nodes",
            Some(json!({ "id": id, "path": format!("/task/{id}/"), "title": id })),
            201,
        );
    }
    p.check(
        1,
        "POST",
        "/edges",
        Some(json!({ "from_id": "aaf03-next", "to_id": "aaf03-task", "kind": "depends_on" })),
        201,
    );

    // Grants: 2 = builder (read+claim), 3 = reviewer (read+approve), 4 = integrator (read+write).
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id": "builder", "recipient": pubkey(2), "parent_id": "root-task",
            "branch": "/task/aaf03-task/", "actions": ["read", "claim"], "delegable": false,
        })),
        201,
    );
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id": "reviewer", "recipient": pubkey(3), "parent_id": "root-task",
            "branch": "/task/aaf03-task/", "actions": ["read", "approve"], "delegable": false,
        })),
        201,
    );
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id": "integrator", "recipient": pubkey(4), "parent_id": "root-task",
            "branch": "/task/aaf03-task/", "actions": ["read", "write"], "delegable": false,
        })),
        201,
    );
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id": "integrator-next", "recipient": pubkey(4), "parent_id": "root-task",
            "branch": "/task/aaf03-next/", "actions": ["read"], "delegable": false,
        })),
        201,
    );

    let review_path = "/tasks/aaf03-task/detached-review";

    // Cycle 1: Build -> Submit -> Acquire -> Accept -> Post-accepted head move -> invalidate-acceptance.
    let lease1 = p.check(
        2,
        "POST",
        "/tasks/aaf03-task/claim",
        Some(json!({ "lease_seconds": 900 })),
        200,
    );
    p.check(
        2,
        "POST",
        &format!("{review_path}/submit"),
        Some(json!({
            "token": lease1["token"], "claim_id": lease1["claim_id"],
            "generation": lease1["generation"], "revision": lease1["revision"],
            "operation_id": "sub-1", "artifact_head": HEAD, "evidence": "Cycle 1 ready",
        })),
        200,
    );
    let acq1 = p.check(
        3,
        "POST",
        &format!("{review_path}/acquire"),
        Some(json!({
            "handoff_operation_id": "sub-1", "operation_id": "acq-1", "lease_seconds": 900,
        })),
        200,
    );
    p.check(
        3,
        "POST",
        &format!("{review_path}/decision"),
        Some(json!({
            "handoff_operation_id": "sub-1", "operation_id": "dec-1",
            "review_generation": acq1["review_generation"],
            "decision": "accepted", "evidence": "Accepted HEAD",
        })),
        200,
    );

    // Integrator sees accepted row in queue; builder and reviewer do not.
    let int_q = p.check(4, "GET", "/tasks/detached-review/queue", None, 200);
    assert_eq!(int_q["reviews"].as_array().unwrap().len(), 1);
    assert_eq!(int_q["reviews"][0]["state"], "accepted");
    assert_eq!(int_q["reviews"][0]["requeue_reason"], Value::Null);
    let bld_q = p.check(2, "GET", "/tasks/detached-review/queue", None, 200);
    assert_eq!(bld_q["reviews"].as_array().unwrap().len(), 0);
    let rev_q = p.check(3, "GET", "/tasks/detached-review/queue", None, 200);
    assert_eq!(rev_q["reviews"].as_array().unwrap().len(), 0);

    // Integrator invalidates acceptance due to moved head.
    let inv = p.check(
        4,
        "POST",
        &format!("{review_path}/invalidate-acceptance"),
        Some(json!({
            "handoff_operation_id": "sub-1", "operation_id": "inv-1",
            "artifact_head": HEAD, "observed_head": MOVED, "evidence": "PR rebased",
        })),
        200,
    );
    assert_eq!(inv["state"], "requeued");
    assert_eq!(inv["requeue_reason"], "acceptance_invalidated");
    assert_eq!(inv["reviewer"], pubkey(3));

    // Cycle 2: Re-claim -> Submit MOVED -> Acquire -> Accept -> Closeout -> Downstream unlocks.
    let lease2 = p.check(
        2,
        "POST",
        "/tasks/aaf03-task/claim",
        Some(json!({ "lease_seconds": 900 })),
        200,
    );
    let sub2 = p.check(
        2,
        "POST",
        &format!("{review_path}/submit"),
        Some(json!({
            "token": lease2["token"], "claim_id": lease2["claim_id"],
            "generation": lease2["generation"], "revision": lease2["revision"],
            "operation_id": "sub-2", "artifact_head": MOVED, "evidence": "Cycle 2 ready",
        })),
        200,
    );
    assert_eq!(sub2["requeue_reason"], Value::Null);
    let acq2 = p.check(
        3,
        "POST",
        &format!("{review_path}/acquire"),
        Some(json!({
            "handoff_operation_id": "sub-2", "operation_id": "acq-2", "lease_seconds": 900,
        })),
        200,
    );
    p.check(
        3,
        "POST",
        &format!("{review_path}/decision"),
        Some(json!({
            "handoff_operation_id": "sub-2", "operation_id": "dec-2",
            "review_generation": acq2["review_generation"],
            "decision": "accepted", "evidence": "Accepted MOVED",
        })),
        200,
    );

    // Closeout succeeds for independent integrator (4), fails 403 for builder (2) or reviewer (3).
    let close_body = json!({
        "handoff_operation_id": "sub-2", "operation_id": "cls-1",
        "artifact_head": MOVED, "merge_commit": MERGE, "evidence": "Verified landed on main",
    });
    p.check(
        2,
        "POST",
        &format!("{review_path}/closeout"),
        Some(close_body.clone()),
        403,
    );
    p.check(
        3,
        "POST",
        &format!("{review_path}/closeout"),
        Some(close_body.clone()),
        403,
    );
    let closed = p.check(
        4,
        "POST",
        &format!("{review_path}/closeout"),
        Some(close_body.clone()),
        200,
    );
    assert_eq!(closed["state"], "completed");
    assert_eq!(closed["merge_commit"], MERGE);
    assert_eq!(closed["requeue_reason"], Value::Null);

    // Idempotent replay.
    assert_eq!(
        p.check(
            4,
            "POST",
            &format!("{review_path}/closeout"),
            Some(close_body),
            200
        ),
        closed
    );

    // Verify task is completed and dependent successor is no longer blocked via
    // both `POST /graph/dependencies` and task status `dependency_blocked` (R11).
    let deps = p.check(
        4,
        "POST",
        "/graph/dependencies",
        Some(json!({
            "task": "aaf03-task",
            "direction": "downstream",
            "depth": 1,
            "limit": 100,
            "include_completed": true,
        })),
        200,
    );
    let rows = deps["rows"].as_array().expect("rows array");
    let edge = rows
        .iter()
        .find(|r| {
            r["kind"] == "depends_on"
                && r["producer"]["id"] == "aaf03-task"
                && r["consumer"]["id"] == "aaf03-next"
        })
        .expect("downstream depends_on edge must be present");
    assert_eq!(edge["blocking"], false);

    let t_status = p.check(4, "GET", "/tasks/aaf03-task/status", None, 200);
    assert_eq!(t_status["status"], "completed");
    let next_status = p.check(4, "GET", "/tasks/aaf03-next/status", None, 200);
    assert_ne!(next_status["status"], "blocked");
    assert_eq!(next_status["dependency_blocked"], false);
}
