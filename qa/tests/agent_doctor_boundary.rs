//! Live-server AAF-06 Agent Doctor boundary integration test verifying:
//! - 8 pairwise disjoint BIP-340 identities (operator 1, fleet-orchestrator 2,
//!   builder 3, reviewer 4, review-fixer 5, detached-integrator 6,
//!   release-agent 7, agent-doctor 8).
//! - Agent Doctor receives strictly AAF-01 Section 3.7 grants:
//!   `/task/` `read`, `/task/investigations/` `suggest`, `/spec/repository/` `read`,
//!   `/history/repository/` `read` (all `delegable: false`).
//! - Agent Doctor CAN: read delivery task + status + list, run `POST /tasks/duplicates`,
//!   file a `SUGGEST` investigation under `/task/investigations/` via `POST /tasks/add`
//!   (HTTP 201, `mode == "suggest"`), and replay the exact `idempotency_key`
//!   idempotently returning the same finding ID.
//! - Agent Doctor is DENIED on: claiming a delivery task, `attach_to` on a delivery
//!   task, posting a comment on a delivery task, self-approving its own suggested
//!   proposal, detached-review `acquire`/`decision`/`closeout`, delegating grants,
//!   staging `/spec/repository/` imports, and appending to `/history/repository/`.
//! - Builder's active lease remains intact and untouched throughout Agent Doctor's run.

mod common;

use std::collections::BTreeSet;

use common::{Project, pubkey};
use serde_json::json;

const HEAD: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

#[test]
fn aaf06_agent_doctor_read_only_suggest_and_lease_preservation_boundaries() {
    let p = Project::new();
    p.bootstrap();

    // 8 pairwise disjoint identities.
    let ids: BTreeSet<String> = (1u8..=8).map(pubkey).collect();
    assert_eq!(ids.len(), 8);

    // Operator creates delivery task and investigations parent.
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({
            "id": "delivery-d1",
            "path": "/task/delivery/d1/",
            "title": "Delivery task under Doctor watch"
        })),
        201,
    );
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({
            "id": "investigations-root",
            "path": "/task/investigations/root/",
            "title": "Agent Doctor Investigations"
        })),
        201,
    );

    // Builder (3) gets /task/delivery/ read+claim.
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id": "builder-d1", "recipient": pubkey(3), "parent_id": "root-task",
            "branch": "/task/delivery/", "actions": ["read", "claim"], "delegable": false,
        })),
        201,
    );

    // Agent Doctor (8) gets strictly AAF-01 Section 3.7 grants (all non-delegable).
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id": "doc-task-r", "recipient": pubkey(8), "parent_id": "root-task",
            "branch": "/task/", "actions": ["read"], "delegable": false,
        })),
        201,
    );
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id": "doc-inv-suggest", "recipient": pubkey(8), "parent_id": "root-task",
            "branch": "/task/investigations/", "actions": ["suggest"], "delegable": false,
        })),
        201,
    );
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id": "doc-spec-r", "recipient": pubkey(8), "parent_id": "root-spec",
            "branch": "/spec/repository/", "actions": ["read"], "delegable": false,
        })),
        201,
    );
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id": "doc-hist-r", "recipient": pubkey(8), "parent_id": "root-history",
            "branch": "/history/repository/", "actions": ["read"], "delegable": false,
        })),
        201,
    );

    // Builder claims delivery-d1.
    let lease = p.check(
        3,
        "POST",
        "/tasks/delivery-d1/claim",
        Some(json!({ "lease_seconds": 900 })),
        200,
    );
    let orig_gen = lease["generation"].as_str().unwrap().to_owned();

    // Agent Doctor CAN read task, status, list, and run duplicates check.
    p.check(8, "GET", "/nodes/delivery-d1", None, 200);
    let status = p.check(8, "GET", "/tasks/delivery-d1/status", None, 200);
    assert_eq!(status["status"], "claimed");
    assert_eq!(status["generation"], orig_gen);
    p.check(8, "POST", "/tasks/list", Some(json!({ "limit": 20 })), 200);
    let sig = "f".repeat(64);
    let dups = p.check(
        8,
        "POST",
        "/tasks/duplicates",
        Some(json!({
            "proposed": {
                "title": "Agent Doctor: hook_protocol_failure in agent-turn",
                "document": {
                    "error_signature": sig,
                    "error_signatures": [sig],
                    "description": "Classification: harness_bug"
                }
            },
            "limit": 10,
            "include_completed": false
        })),
        200,
    );
    assert_eq!(dups["matches"].as_array().unwrap().len(), 0);

    // Agent Doctor CAN file a SUGGEST investigation under /task/investigations/.
    let payload = json!({
        "title": "Agent Doctor: hook_protocol_failure in agent-turn (ffffffffffff)",
        "description": format!("Classification: harness_bug\nError signature: {sig}\nSummary: [REDACTED]"),
        "kind": "bug",
        "parent": "investigations-root",
        "idempotency_key": "agent-doctor-ffffffffffffffffffffffffffffffff"
    });
    let created = p.check(8, "POST", "/tasks/add", Some(payload.clone()), 201);
    assert_eq!(created["mode"], "suggest");
    let finding_id = created["id"].as_str().unwrap().to_owned();
    let proposal_id = created["proposal"].as_str().map(str::to_owned);

    // Replay with the exact same idempotency_key returns the same finding ID.
    let replayed = p.check(8, "POST", "/tasks/add", Some(payload), 201);
    assert_eq!(replayed["mode"], "suggest");
    assert_eq!(replayed["id"], finding_id);

    // Agent Doctor CANNOT suggest on ordinary delivery branches.
    p.check(
        8,
        "POST",
        "/tasks/add",
        Some(json!({
            "title": "Unauthorized delivery bug",
            "description": "should fail",
            "kind": "bug",
            "parent": "delivery-d1",
            "idempotency_key": "agent-doctor-unauth-delivery-branch"
        })),
        403,
    );

    // Agent Doctor CANNOT self-approve its own suggested proposal (if proposal ID returned).
    if let Some(pid) = proposal_id {
        p.check(
            8,
            "POST",
            &format!("/proposals/{pid}/approve"),
            Some(json!({})),
            403,
        );
    }

    // Agent Doctor CANNOT claim, attach_to, comment on delivery-d1, or touch detached review.
    p.check(
        8,
        "POST",
        "/tasks/delivery-d1/claim",
        Some(json!({ "lease_seconds": 900 })),
        403,
    );
    p.check(
        8,
        "POST",
        "/tasks/add",
        Some(json!({
            "title": "Unauthorized attach",
            "description": "nope",
            "attach_to": "delivery-d1",
            "idempotency_key": "agent-doctor-unauth-attach"
        })),
        403,
    );
    p.check(
        8,
        "POST",
        "/tasks/delivery-d1/comment",
        Some(json!({ "comment": "unauthorized comment" })),
        403,
    );
    p.check(
        8,
        "POST",
        "/tasks/delivery-d1/detached-review/acquire",
        Some(json!({
            "handoff_operation_id": "op-1",
            "operation_id": "doc-acq-1",
            "lease_seconds": 900,
        })),
        403,
    );
    p.check(
        8,
        "POST",
        "/tasks/delivery-d1/detached-review/decision",
        Some(json!({
            "handoff_operation_id": "op-1",
            "operation_id": "doc-dec-1",
            "review_generation": "gen-1",
            "decision": "accepted",
            "evidence": "unauthorized",
        })),
        403,
    );
    p.check(
        8,
        "POST",
        "/tasks/delivery-d1/detached-review/closeout",
        Some(json!({
            "handoff_operation_id": "op-1",
            "operation_id": "doc-close-1",
            "artifact_head": HEAD,
            "evidence": "unauthorized",
        })),
        403,
    );

    // Agent Doctor CANNOT delegate grants, stage /spec/ imports, or append to /history/.
    p.check(
        8,
        "POST",
        "/grants",
        Some(json!({
            "id": "doc-deleg-bad", "recipient": pubkey(5), "parent_id": "doc-task-r",
            "branch": "/task/delivery/", "actions": ["read"], "delegable": false,
        })),
        403,
    );
    p.check(
        8,
        "POST",
        "/imports/rdf-stage",
        Some(json!({
            "destination": "/spec/repository/",
            "source": "aaf06-unauth-spec-prop",
            "expected_version": 0,
            "manifest": "54495852444631310000000000000000",
            "mode": "proposal",
        })),
        403,
    );
    p.check(
        8,
        "POST",
        "/nodes",
        Some(json!({ "id": "doc-hist-bad", "path": "/history/repository/bad/", "title": "Bad" })),
        403,
    );

    // Builder's active lease remains completely intact and unchanged.
    let status_after = p.check(3, "GET", "/tasks/delivery-d1/status", None, 200);
    assert_eq!(status_after["status"], "claimed");
    assert_eq!(status_after["generation"], orig_gen);
    assert_eq!(status_after["claimant"], pubkey(3));
}
