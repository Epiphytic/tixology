//! Live-server AAF-04 boundary integration test verifying:
//! - Strict 4-party cryptographic separation (builder != reviewer != integrator != release-agent)
//! - Release Agent can read delivery tasks, spec/history, and write evidence on
//!   designated `/task/release/` tracking tasks only
//! - Release Agent receives HTTP 403 on `claim`, writes to ordinary delivery
//!   tasks, detached-review `approve`/`closeout`, `/spec/` `suggest`, and
//!   `/history/` `append`.

mod common;

use std::collections::BTreeSet;

use common::{Project, pubkey};
use serde_json::json;

const HEAD: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

#[test]
fn aaf04_release_agent_server_permissions_and_role_separation() {
    let p = Project::new();
    p.bootstrap();

    // Ensure all 4 fleet identities are strictly disjoint.
    let ids: BTreeSet<String> = [pubkey(2), pubkey(3), pubkey(4), pubkey(5)]
        .into_iter()
        .collect();
    assert_eq!(ids.len(), 4);

    // Create ordinary delivery task and designated release tracking task.
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({
            "id": "delivery-t1",
            "path": "/task/delivery/t1/",
            "title": "Ordinary delivery task"
        })),
        201,
    );
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({
            "id": "release-v1-52-0",
            "path": "/task/release/v1-52-0/",
            "title": "Release tracking v1.52.0"
        })),
        201,
    );

    // Provision builder (2), reviewer (3), integrator (4), release-agent (5).
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id": "builder", "recipient": pubkey(2), "parent_id": "root-task",
            "branch": "/task/delivery/", "actions": ["read", "claim"], "delegable": false,
        })),
        201,
    );
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id": "reviewer", "recipient": pubkey(3), "parent_id": "root-task",
            "branch": "/task/delivery/", "actions": ["read", "approve"], "delegable": false,
        })),
        201,
    );
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id": "integrator", "recipient": pubkey(4), "parent_id": "root-task",
            "branch": "/task/delivery/", "actions": ["read", "write"], "delegable": false,
        })),
        201,
    );
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id": "rel-task-read", "recipient": pubkey(5), "parent_id": "root-task",
            "branch": "/task/", "actions": ["read"], "delegable": false,
        })),
        201,
    );
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id": "rel-track-rw", "recipient": pubkey(5), "parent_id": "root-task",
            "branch": "/task/release/", "actions": ["read", "write"], "delegable": false,
        })),
        201,
    );
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id": "rel-spec-read", "recipient": pubkey(5), "parent_id": "root-spec",
            "branch": "/spec/", "actions": ["read"], "delegable": false,
        })),
        201,
    );
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id": "rel-history-read", "recipient": pubkey(5), "parent_id": "root-history",
            "branch": "/history/", "actions": ["read"], "delegable": false,
        })),
        201,
    );

    // Allowed: read delivery task and write release evidence comment on release tracking task.
    let status = p.check(5, "GET", "/tasks/delivery-t1/status", None, 200);
    assert_eq!(status["id"], "delivery-t1");
    p.check(
        5,
        "POST",
        "/tasks/release-v1-52-0/comment",
        Some(json!({ "comment": "AAF-04 verified v1.52.0 release evidence" })),
        200,
    );

    // Denied: cannot claim either task.
    p.check(
        5,
        "POST",
        "/tasks/delivery-t1/claim",
        Some(json!({ "lease_seconds": 900 })),
        403,
    );
    p.check(
        5,
        "POST",
        "/tasks/release-v1-52-0/claim",
        Some(json!({ "lease_seconds": 900 })),
        403,
    );

    // Denied: cannot write/comment on ordinary delivery task.
    p.check(
        5,
        "POST",
        "/tasks/delivery-t1/comment",
        Some(json!({ "comment": "unauthorized write" })),
        403,
    );

    // Builder submits delivery-t1 for detached review; release-agent cannot acquire, approve, or closeout.
    let lease = p.check(
        2,
        "POST",
        "/tasks/delivery-t1/claim",
        Some(json!({ "lease_seconds": 900 })),
        200,
    );
    p.check(
        2,
        "POST",
        "/tasks/delivery-t1/detached-review/submit",
        Some(json!({
            "token": lease["token"], "claim_id": lease["claim_id"],
            "generation": lease["generation"], "revision": lease["revision"],
            "operation_id": "sub-1", "artifact_head": HEAD, "evidence": "ready",
        })),
        200,
    );
    p.check(
        5,
        "POST",
        "/tasks/delivery-t1/detached-review/acquire",
        Some(json!({
            "handoff_operation_id": "sub-1", "operation_id": "acq-rel", "lease_seconds": 900,
        })),
        403,
    );
    let acq = p.check(
        3,
        "POST",
        "/tasks/delivery-t1/detached-review/acquire",
        Some(json!({
            "handoff_operation_id": "sub-1", "operation_id": "acq-1", "lease_seconds": 900,
        })),
        200,
    );
    p.check(
        3,
        "POST",
        "/tasks/delivery-t1/detached-review/decision",
        Some(json!({
            "handoff_operation_id": "sub-1", "operation_id": "dec-1",
            "review_generation": acq["review_generation"],
            "decision": "accepted", "evidence": "ok",
        })),
        200,
    );
    p.check(
        5,
        "POST",
        "/tasks/delivery-t1/detached-review/closeout",
        Some(json!({
            "handoff_operation_id": "sub-1", "operation_id": "cls-rel",
            "artifact_head": HEAD, "merge_commit": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "evidence": "unauthorized closeout",
        })),
        403,
    );

    // Denied: cannot propose on /spec/ or append to /history/.
    p.check(
        5,
        "POST",
        "/imports/rdf-stage",
        Some(json!({
            "destination": "/spec/repository/",
            "source": "aaf04-unauth-spec-prop",
            "expected_version": 0,
            "manifest": "54495852444631310000000000000000",
            "mode": "proposal",
        })),
        403,
    );
    p.check(
        5,
        "POST",
        "/nodes",
        Some(json!({
            "id": "rel-hist-node", "path": "/history/repository/unauth/",
            "title": "Unauth history append"
        })),
        403,
    );
}
