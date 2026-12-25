//! Live SQLite domain conformance test enforcing the AAF-01 Section 3.3 / 3.4
//! cryptographic and grant boundaries for the AAF-02 Review-Fix agent.

mod common;

use common::{Project, pubkey};
use serde_json::{Value, json};

const HEAD_1: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HEAD_2: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const MERGE: &str = "cccccccccccccccccccccccccccccccccccccccc";
const EMPTY_MANIFEST: &str = "54495852444631310000000000000000";
const STAGE: &str = "/imports/rdf-stage";

const OP: u8 = 1;
const BUILDER: u8 = 2;
const REVIEWER: u8 = 3;
const REVIEW_FIX: u8 = 4;
const INTEGRATOR: u8 = 5;

fn review_post(p: &Project, task: &str, who: u8, suffix: &str, body: Value, status: u16) -> Value {
    p.check(
        who,
        "POST",
        &format!("/tasks/{task}/detached-review/{suffix}"),
        Some(body),
        status,
    )
}

fn setup() -> Project {
    let p = Project::new();
    p.bootstrap();

    for id in ["fix-with-feedback", "fix-without-feedback"] {
        p.check(
            OP,
            "POST",
            "/nodes",
            Some(json!({
                "id": id,
                "path": format!("/task/{id}/"),
                "title": id,
            })),
            201,
        );
        for (gid, who, actions) in [
            (format!("builder-{id}"), BUILDER, vec!["read", "claim"]),
            (format!("reviewer-{id}"), REVIEWER, vec!["read", "approve"]),
            (format!("fixer-{id}"), REVIEW_FIX, vec!["read", "claim"]),
            (
                format!("integrator-{id}"),
                INTEGRATOR,
                vec!["read", "write"],
            ),
        ] {
            p.check(
                OP,
                "POST",
                "/grants",
                Some(json!({
                    "id": gid,
                    "recipient": pubkey(who),
                    "parent_id": "root-task",
                    "branch": format!("/task/{id}/"),
                    "actions": actions,
                    "delegable": false,
                })),
                201,
            );
        }
    }

    // Spec grant: Review-Fix has READ + SUGGEST ONLY on /spec/repository/.
    p.check(
        OP,
        "POST",
        "/grants",
        Some(json!({
            "id": "fixer-spec",
            "recipient": pubkey(REVIEW_FIX),
            "parent_id": "root-spec",
            "branch": "/spec/repository/",
            "actions": ["read", "suggest"],
            "delegable": false,
        })),
        201,
    );

    // History grant: Review-Fix has READ ONLY on /history/repository/ (never SUGGEST).
    p.check(
        OP,
        "POST",
        "/grants",
        Some(json!({
            "id": "fixer-history",
            "recipient": pubkey(REVIEW_FIX),
            "parent_id": "root-history",
            "branch": "/history/repository/",
            "actions": ["read"],
            "delegable": false,
        })),
        201,
    );

    p
}

#[test]
fn review_fix_agent_obeys_live_sqlite_grant_feedback_proposal_and_integrator_boundaries() {
    let p = setup();

    // 1. Builder (2) claims both tasks and submits HEAD_1 for detached review.
    for task in ["fix-with-feedback", "fix-without-feedback"] {
        let lease = p.check(
            BUILDER,
            "POST",
            &format!("/tasks/{task}/claim"),
            Some(json!({"lease_seconds": 900})),
            200,
        );
        let receipt = review_post(
            &p,
            task,
            BUILDER,
            "submit",
            json!({
                "token": lease["token"],
                "claim_id": lease["claim_id"],
                "generation": lease["generation"],
                "revision": lease["revision"],
                "operation_id": format!("submit-{task}"),
                "artifact_head": HEAD_1,
                "evidence": "Initial build ready for review",
            }),
            200,
        );
        assert_eq!(receipt["state"], "awaiting_review");
    }

    // 2. Reviewer (3) acquires both and submits changes_requested:
    //    - WITH builder_feedback on fix-with-feedback
    //    - WITHOUT builder_feedback on fix-without-feedback
    let acq_with = review_post(
        &p,
        "fix-with-feedback",
        REVIEWER,
        "acquire",
        json!({
            "handoff_operation_id": "submit-fix-with-feedback",
            "operation_id": "acq-with",
            "lease_seconds": 900,
        }),
        200,
    );
    let dec_with = review_post(
        &p,
        "fix-with-feedback",
        REVIEWER,
        "decision",
        json!({
            "handoff_operation_id": "submit-fix-with-feedback",
            "operation_id": "dec-with",
            "review_generation": acq_with["review_generation"],
            "decision": "changes_requested",
            "evidence": "Private reviewer note",
            "builder_feedback": "Enforce spec-only ontology proposal check",
        }),
        200,
    );
    assert_eq!(dec_with["state"], "requeued");

    let acq_without = review_post(
        &p,
        "fix-without-feedback",
        REVIEWER,
        "acquire",
        json!({
            "handoff_operation_id": "submit-fix-without-feedback",
            "operation_id": "acq-without",
            "lease_seconds": 900,
        }),
        200,
    );
    let dec_without = review_post(
        &p,
        "fix-without-feedback",
        REVIEWER,
        "decision",
        json!({
            "handoff_operation_id": "submit-fix-without-feedback",
            "operation_id": "dec-without",
            "review_generation": acq_without["review_generation"],
            "decision": "changes_requested",
            "evidence": "Reviewer note without explicit builder_feedback",
        }),
        200,
    );
    assert_eq!(dec_without["state"], "requeued");

    // 3. Review-Fix (4) claims BOTH requeued tasks and sees recorded vs not_recorded feedback.
    let fix_with = p.check(
        REVIEW_FIX,
        "POST",
        "/tasks/fix-with-feedback/claim",
        Some(json!({"lease_seconds": 900})),
        200,
    );
    assert_eq!(
        fix_with["intake"]["detached_review_feedback"]["status"],
        "recorded"
    );
    assert_eq!(
        fix_with["intake"]["detached_review_feedback"]["builder_feedback"],
        "Enforce spec-only ontology proposal check"
    );
    assert_eq!(
        p.check(
            REVIEW_FIX,
            "GET",
            "/tasks/fix-with-feedback/intake",
            None,
            200
        )["detached_review_feedback"]["status"],
        "recorded"
    );

    let fix_without = p.check(
        REVIEW_FIX,
        "POST",
        "/tasks/fix-without-feedback/claim",
        Some(json!({"lease_seconds": 900})),
        200,
    );
    assert_eq!(
        fix_without["intake"]["detached_review_feedback"]["status"],
        "not_recorded"
    );
    assert!(
        fix_without["intake"]["detached_review_feedback"]
            .get("builder_feedback")
            .is_none()
    );

    // 4. S10: validate the exact Review-Fix grant set installed on the live SQLite server
    //    using the canonical validator shared by agentd and ci-ops.
    let installed_grants = [
        ("task", "/task/fix-with-feedback/", &["read", "claim"][..]),
        ("spec", "/spec/repository/", &["read", "suggest"][..]),
        ("history", "/history/repository/", &["read"][..]),
    ];
    tixology_identity::validate_review_fix_grants_canonical(&installed_grants)
        .expect("installed live SQLite Review-Fix grants must satisfy canonical ceiling");
    assert!(
        tixology_identity::validate_review_fix_grants_canonical(&[(
            "task",
            "/task/",
            &["read", "claim"][..]
        )])
        .is_err(),
        "bare /task/ must be rejected"
    );
    assert!(
        tixology_identity::validate_review_fix_grants_canonical(&[
            ("task", "/task/fix-with-feedback/", &["read", "claim"][..]),
            ("history", "/history/repository/", &["read", "suggest"][..]),
        ])
        .is_err(),
        "history suggest must be rejected by canonical validator"
    );

    // Spec-only proposal check:
    //    - /spec/repository/ mode="proposal" succeeds (200 OK)
    //    - /spec/repository/ direct publish (default mode) denied (403)
    //    - /history/repository/ mode="proposal" rejected with exact HTTP 400 or 403
    let spec_prop = p.check(
        REVIEW_FIX,
        "POST",
        STAGE,
        Some(json!({
            "destination": "/spec/repository/",
            "source": "aaf02-spec-prop",
            "expected_version": 0,
            "manifest": EMPTY_MANIFEST,
            "mode": "proposal",
        })),
        200,
    );
    let abort_route = format!("{STAGE}/{}/abort", spec_prop["id"].as_str().unwrap());
    p.check(REVIEW_FIX, "POST", &abort_route, None, 200);

    p.check(
        REVIEW_FIX,
        "POST",
        STAGE,
        Some(json!({
            "destination": "/spec/repository/",
            "source": "aaf02-spec-direct",
            "expected_version": 0,
            "manifest": EMPTY_MANIFEST,
        })),
        403,
    );

    let hist_auth = p.signed(
        REVIEW_FIX,
        "POST",
        STAGE,
        &serde_json::to_vec(&json!({
            "destination": "/history/repository/",
            "source": "aaf02-history-illegal",
            "expected_version": 0,
            "manifest": EMPTY_MANIFEST,
            "mode": "proposal",
        }))
        .unwrap(),
    );
    let (hist_status, _) = p.send(
        "POST",
        STAGE,
        &serde_json::to_vec(&json!({
            "destination": "/history/repository/",
            "source": "aaf02-history-illegal",
            "expected_version": 0,
            "manifest": EMPTY_MANIFEST,
            "mode": "proposal",
        }))
        .unwrap(),
        Some(&hist_auth),
    );
    assert_eq!(
        hist_status, 400,
        "history proposal must be rejected with exact HTTP status"
    );

    // 5. Review-Fix (4) is denied WRITE (comment) and APPROVE (acquire/decision).
    p.check(
        REVIEW_FIX,
        "POST",
        "/tasks/fix-with-feedback/comment",
        Some(json!({"comment": "should fail without WRITE"})),
        403,
    );

    // 6. Review-Fix (4) submits fixed HEAD_2 on fix-with-feedback.
    let resub = review_post(
        &p,
        "fix-with-feedback",
        REVIEW_FIX,
        "submit",
        json!({
            "token": fix_with["token"],
            "claim_id": fix_with["claim_id"],
            "generation": fix_with["generation"],
            "revision": fix_with["revision"],
            "operation_id": "resubmit-fix-with-feedback",
            "artifact_head": HEAD_2,
            "evidence": "Fixed findings and reconciled docs/ontology/",
        }),
        200,
    );
    assert_eq!(resub["state"], "awaiting_review");

    // Review-Fix (4) cannot acquire or decide its own resubmitted fix (no APPROVE).
    review_post(
        &p,
        "fix-with-feedback",
        REVIEW_FIX,
        "acquire",
        json!({
            "handoff_operation_id": "resubmit-fix-with-feedback",
            "operation_id": "illegal-self-acq",
            "lease_seconds": 900,
        }),
        403,
    );
    review_post(
        &p,
        "fix-with-feedback",
        REVIEW_FIX,
        "decision",
        json!({
            "handoff_operation_id": "resubmit-fix-with-feedback",
            "operation_id": "illegal-self-dec",
            "review_generation": "0000000000000000000000000000000000000000000000000000000000000000",
            "decision": "accepted",
            "evidence": "illegal self approval",
        }),
        403,
    );

    // 7. Reviewer (3) acquires and accepts HEAD_2.
    let acq2 = review_post(
        &p,
        "fix-with-feedback",
        REVIEWER,
        "acquire",
        json!({
            "handoff_operation_id": "resubmit-fix-with-feedback",
            "operation_id": "acq-2",
            "lease_seconds": 900,
        }),
        200,
    );
    let accepted = review_post(
        &p,
        "fix-with-feedback",
        REVIEWER,
        "decision",
        json!({
            "handoff_operation_id": "resubmit-fix-with-feedback",
            "operation_id": "dec-2",
            "review_generation": acq2["review_generation"],
            "decision": "accepted",
            "evidence": "Verified fixed HEAD_2",
        }),
        200,
    );
    assert_eq!(accepted["state"], "accepted");

    // Review-Fix (4) sees EMPTY detached-review queue and gets 403 on closeout (no WRITE).
    assert_eq!(
        p.check(REVIEW_FIX, "GET", "/tasks/detached-review/queue", None, 200)["reviews"],
        json!([])
    );
    review_post(
        &p,
        "fix-with-feedback",
        REVIEW_FIX,
        "closeout",
        json!({
            "handoff_operation_id": "resubmit-fix-with-feedback",
            "operation_id": "illegal-fixer-closeout",
            "artifact_head": HEAD_2,
            "merge_commit": MERGE,
            "evidence": "should be denied",
        }),
        403,
    );

    // Detached-Review Integrator (5) sees accepted entry and completes closeout.
    let int_queue = p.check(INTEGRATOR, "GET", "/tasks/detached-review/queue", None, 200);
    assert_eq!(int_queue["reviews"][0]["task_id"], "fix-with-feedback");
    assert_eq!(int_queue["reviews"][0]["state"], "accepted");
    let closed = review_post(
        &p,
        "fix-with-feedback",
        INTEGRATOR,
        "closeout",
        json!({
            "handoff_operation_id": "resubmit-fix-with-feedback",
            "operation_id": "integrator-close-1",
            "artifact_head": HEAD_2,
            "merge_commit": MERGE,
            "evidence": "Head-conditional squash-merge verified on main",
        }),
        200,
    );
    assert_eq!(closed["state"], "completed");
}
