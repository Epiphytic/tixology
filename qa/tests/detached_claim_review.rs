mod common;

use common::{Project, pubkey};
use serde_json::{Value, json};

const TASK: &str = "/tasks/reviewed";
const REVIEW: &str = "/tasks/reviewed/detached-review";
const HEAD: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const MERGE: &str = "cccccccccccccccccccccccccccccccccccccccc";

fn request(p: &Project, who: u8, suffix: &str, input: Value, status: u16) -> Value {
    p.check(
        who,
        "POST",
        &format!("{REVIEW}/{suffix}"),
        Some(input),
        status,
    )
}

fn setup() -> Project {
    let p = Project::new();
    p.bootstrap();
    for ticket in ["reviewed", "successor"] {
        p.check(
            1,
            "POST",
            "/nodes",
            Some(json!({
                "id":ticket, "path":format!("/task/{ticket}/"), "title":ticket,
            })),
            201,
        );
    }
    for (key, actions) in [
        (2, vec!["read", "claim", "approve"]),
        (3, vec!["read", "approve"]),
        (4, vec!["read", "write"]),
        (5, vec!["read", "approve"]),
    ] {
        p.check(
            1,
            "POST",
            "/grants",
            Some(json!({
                "id":format!("role-{key}"),"recipient":pubkey(key),"parent_id":"root-task",
                "branch":"/task/reviewed/","actions":actions,"delegable":false,
            })),
            201,
        );
    }
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id":"successor","recipient":pubkey(2),"parent_id":"root-task",
            "branch":"/task/successor/","actions":["read","claim"],"delegable":false,
        })),
        201,
    );
    p
}

fn claim(p: &Project) -> Value {
    p.check(
        2,
        "POST",
        &format!("{TASK}/claim"),
        Some(json!({"lease_seconds":900})),
        200,
    )
}

fn submit(lease: &Value, operation: &str) -> Value {
    json!({
        "token":lease["token"],"claim_id":lease["claim_id"],"generation":lease["generation"],
        "revision":lease["revision"],"operation_id":operation,"artifact_head":HEAD,"evidence":"Verified local QA",
    })
}

#[test]
fn explicit_submission_releases_and_fences_claim_then_independent_closeout_completes() {
    let p = setup();
    let old = claim(&p);
    let input = submit(&old, "submit-1");
    let receipt = request(&p, 2, "submit", input.clone(), 200);
    assert_eq!(receipt["released"], true);
    assert_eq!(receipt["state"], "awaiting_review");
    assert_eq!(receipt["claim_id"], old["claim_id"]);
    assert_eq!(receipt["generation"], old["generation"]);
    assert_eq!(receipt["artifact_head"], HEAD);
    assert_eq!(request(&p, 2, "submit", input.clone(), 200), receipt);
    let mut changed = input.clone();
    changed["evidence"] = json!("conflicting replay");
    request(&p, 2, "submit", changed, 409);
    assert_eq!(
        p.check(2, "GET", &format!("{REVIEW}/receipts/submit-1"), None, 200),
        receipt
    );
    p.check(
        2,
        "POST",
        &format!("{TASK}/heartbeat"),
        Some(json!({"token":old["token"],"lease_seconds":900})),
        409,
    );
    p.check(
        2,
        "POST",
        &format!("{TASK}/claim"),
        Some(json!({"lease_seconds":900})),
        409,
    );
    assert_eq!(
        p.check(
            2,
            "POST",
            "/tasks/claim-next",
            Some(json!({"lease_seconds":900})),
            200
        )["task"]["id"],
        "successor"
    );
    let acquire =
        json!({"handoff_operation_id":"submit-1","operation_id":"acq-1","lease_seconds":900});
    request(&p, 2, "acquire", acquire.clone(), 403);
    let review = request(&p, 3, "acquire", acquire.clone(), 200);
    assert_eq!(review["artifact_head"], HEAD);
    assert_eq!(request(&p, 3, "acquire", acquire.clone(), 200), review);
    request(&p, 5, "acquire", acquire, 409);
    let decision = json!({"handoff_operation_id":"submit-1","operation_id":"decision-1",
                          "review_generation":review["review_generation"],"decision":"accepted","evidence":"Exact reviewed head passed"});
    request(&p, 5, "decision", decision.clone(), 409);
    assert_eq!(
        request(&p, 3, "decision", decision, 200)["state"],
        "accepted"
    );
    let closeout = json!({"handoff_operation_id":"submit-1","operation_id":"close-1",
                          "artifact_head":HEAD,"merge_commit":MERGE,"evidence":"Verified merge tree and checks"});
    request(&p, 3, "closeout", closeout.clone(), 403);
    p.check(
        1,
        "POST",
        &format!("{TASK}/human-condition/withdrawal"),
        Some(json!({"revision":1})),
        200,
    );
    let denied = request(&p, 4, "closeout", closeout.clone(), 409);
    assert_eq!(denied["error"], "task awaits an external human condition");
    assert_eq!(p.check(4, "GET", REVIEW, None, 200)["state"], "accepted");
    assert!(
        p.check(4, "GET", &format!("{TASK}/revision/effective"), None, 200)["completion"].is_null()
    );

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let authority = tixology_identity::human_condition::Authority {
        condition: "11".repeat(32),
        audience: "22".repeat(32),
        challenge: "33".repeat(32),
        issuer: pubkey(6),
        revision: 2,
        valid_from: now - 10,
        valid_until: now + 600,
    };
    p.check(
        1,
        "POST",
        &format!("{TASK}/human-condition/policy"),
        Some(json!(authority)),
        200,
    );
    let proof = tixology_identity::human_condition::sign_condition(
        &common::key(6),
        &authority,
        now + 60,
        now,
    )
    .unwrap();
    p.check(
        1,
        "POST",
        &format!("{TASK}/human-condition/receipts"),
        Some(json!({"operation":"release-closeout","proof":String::from_utf8(proof).unwrap()})),
        200,
    );
    let completed = request(&p, 4, "closeout", closeout.clone(), 200);
    assert_eq!(completed["state"], "completed");
    assert_eq!(completed["merge_commit"], MERGE);
    p.check(
        1,
        "POST",
        &format!("{TASK}/human-condition/withdrawal"),
        Some(json!({"revision":3})),
        200,
    );
    assert_eq!(request(&p, 4, "closeout", closeout, 200), completed);
    assert_eq!(
        p.check(2, "GET", &format!("{TASK}/status"), None, 200)["status"],
        "completed"
    );
}

#[test]
fn hold_names_next_owner_and_changes_requeue_under_new_generation() {
    let p = setup();
    let old = claim(&p);
    let held = request(
        &p,
        2,
        "hold",
        json!({
            "token":old["token"],"generation":old["generation"],"claim_id":old["claim_id"],"revision":old["revision"],
            "operation_id":"hold-1","next_owner":pubkey(4),"evidence":"Await owner decision",
        }),
        200,
    );
    assert_eq!(held["state"], "held");
    assert_eq!(held["released"], true);
    p.check(
        2,
        "POST",
        &format!("{TASK}/claim"),
        Some(json!({"lease_seconds":900})),
        409,
    );
    let resume = json!({"handoff_operation_id":"hold-1","operation_id":"resume-1","evidence":"Owner decision recorded"});
    request(&p, 2, "resume", resume.clone(), 403);
    assert_eq!(request(&p, 4, "resume", resume, 200)["state"], "requeued");
    let fresh = claim(&p);
    assert_ne!(fresh["generation"], old["generation"]);
    request(&p, 2, "submit", submit(&old, "stale-1"), 409);
    let submitted = request(&p, 2, "submit", submit(&fresh, "by-claim"), 200);
    let bound_receipt = |claim: &Value, generation: &Value| {
        format!(
            "{REVIEW}/receipts/by-claim?claim={}&generation={}",
            claim.as_str().unwrap(),
            generation.as_str().unwrap(),
        )
    };
    let old_receipt = bound_receipt(&old["claim_id"], &old["generation"]);
    let fresh_receipt = bound_receipt(&fresh["claim_id"], &fresh["generation"]);
    assert_eq!(p.check(2, "GET", &old_receipt, None, 200), held);
    assert_eq!(p.check(2, "GET", &fresh_receipt, None, 200), submitted);
    assert_eq!(
        p.check(2, "GET", &format!("{REVIEW}/receipts/by-claim"), None, 200),
        submitted,
    );
    p.check(1, "GET", &old_receipt, None, 404);
    p.check(
        2,
        "GET",
        &old_receipt.replace(TASK, "/tasks/successor"),
        None,
        404,
    );
    p.check(
        2,
        "GET",
        &bound_receipt(&old["claim_id"], &fresh["generation"]),
        None,
        404,
    );
    p.check(
        2,
        "GET",
        &format!("{REVIEW}/receipts/by-claim?claim=invalid"),
        None,
        400,
    );
    let review = request(
        &p,
        3,
        "acquire",
        json!({
        "handoff_operation_id":"by-claim","operation_id":"acq-2","lease_seconds":900}),
        200,
    );
    assert_eq!(
        request(
            &p,
            3,
            "decision",
            json!({
        "handoff_operation_id":"by-claim","operation_id":"changes-2","review_generation":review["review_generation"],
        "decision":"changes_requested","evidence":"Fix QA finding"}),
            200
        )["state"],
        "requeued"
    );
    assert_ne!(claim(&p)["generation"], fresh["generation"]);
    p.check(1, "POST", "/grants/role-2/revoke", None, 200);
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id":"former-claimant-reader","recipient":pubkey(2),"parent_id":"root-task",
            "branch":"/task/reviewed/","actions":["read"],"delegable":false,
        })),
        201,
    );
    p.check(2, "GET", &old_receipt, None, 404);
}

#[path = "common/socket.rs"]
#[allow(dead_code)]
mod socket;

#[test]
fn role_queue_and_background_detached_review_expiry_are_visible_without_build_requeue() {
    let p = setup();
    let mut watch = socket::Watch::connect(&p, 3, "/watch?task=reviewed&status=awaiting_review");
    let old = claim(&p);
    let state = p.check(2, "GET", REVIEW, None, 200);
    assert_eq!(state["protocol"], "detached-review-v1");
    assert_eq!(state["supported"], true);
    assert!(state["state"].is_null());
    request(&p, 2, "submit", submit(&old, "witness"), 200);
    assert_eq!(watch.event()["status"], "awaiting_review");
    assert_eq!(
        p.check(2, "GET", &format!("{TASK}/status"), None, 200)["status"],
        "awaiting_review"
    );
    let queue = "/tasks/detached-review/queue";
    assert_eq!(
        p.check(3, "GET", queue, None, 200)["reviews"][0]["task_id"],
        "reviewed"
    );
    assert_eq!(p.check(2, "GET", queue, None, 200)["reviews"], json!([]));
    assert_eq!(
        p.check(
            3,
            "GET",
            &format!("{queue}?after=/task/reviewed/"),
            None,
            200
        )["reviews"],
        json!([])
    );
    let first = request(
        &p,
        3,
        "acquire",
        json!({"handoff_operation_id":"witness",
       "operation_id":"short-acquire","lease_seconds":2}),
        200,
    );
    assert_eq!(
        p.check(2, "GET", &format!("{TASK}/status"), None, 200)["status"],
        "reviewing"
    );
    assert_eq!(watch.event()["status"], "awaiting_review");
    p.check(
        2,
        "POST",
        &format!("{TASK}/claim"),
        Some(json!({"lease_seconds":900})),
        409,
    );
    let next = request(
        &p,
        5,
        "acquire",
        json!({"handoff_operation_id":"witness",
       "operation_id":"new-acquire","lease_seconds":900}),
        200,
    );
    assert_ne!(first["review_generation"], next["review_generation"]);
    request(
        &p,
        3,
        "decision",
        json!({"handoff_operation_id":"witness","operation_id":"stale-decision",
        "review_generation":first["review_generation"],"decision":"accepted","evidence":"Prior reviewer expired"}),
        409,
    );
}

#[test]
fn legacy_readiness_prevents_detach_and_revoked_hold_owner_allows_coordinator_recovery() {
    let p = setup();
    let old = claim(&p);
    p.check(2, "POST", &format!("{TASK}/turn"), Some(json!({
        "token":old["token"], "claim":old["claim_id"], "revision":old["revision"],
        "turn_id":"legacy-ready","state":"in_progress","comment":"Requires ordinary legacy review",
        "review_ready":{"generation":old["generation"],"artifact_head":HEAD},
    })),200);
    request(&p, 2, "submit", submit(&old, "no-switch"), 409);
    let current = p.check(
        1,
        "POST",
        &format!("{TASK}/force"),
        Some(json!({"lease_seconds":900})),
        200,
    );
    let input = json!({"token":current["token"],"generation":current["generation"],
        "claim_id":current["claim_id"],"revision":current["revision"],"operation_id":"hold-revocation",
        "next_owner":pubkey(4),"evidence":"Await a named coordinator"});
    let mut invalid = input.clone();
    invalid["next_owner"] = json!(pubkey(3));
    request(&p, 1, "hold", invalid, 409);
    request(&p, 1, "hold", input, 200);
    let resume = json!({"handoff_operation_id":"hold-revocation","operation_id":"recover-resume","evidence":"Coordinator recovered lost hold authority"});
    request(&p, 1, "resume", resume.clone(), 403);
    p.check(1, "POST", "/grants/role-4/revoke", None, 200);
    p.check(
        4,
        "GET",
        &format!("{REVIEW}/receipts/hold-revocation"),
        None,
        404,
    );
    let readback = request(&p, 1, "resume", resume, 200);
    assert_eq!(readback["state"], "requeued");
    assert_eq!(readback["coordinator_recovery"], true);
}

#[test]
fn revoked_review_context_cannot_replay_and_another_reviewer_can_acquire() {
    let p = setup();
    let old = claim(&p);
    request(&p, 2, "submit", submit(&old, "bounded"), 200);
    let acquired = request(
        &p,
        3,
        "acquire",
        json!({
            "handoff_operation_id":"bounded","operation_id":"before-revoke","lease_seconds":900,
        }),
        200,
    );
    p.check(1, "POST", "/grants/role-3/revoke", None, 200);
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id":"retained-read","recipient":pubkey(3),"parent_id":"root-task",
            "branch":"/task/reviewed/","actions":["read"],"delegable":false,
        })),
        201,
    );
    assert_eq!(p.check(3, "GET", REVIEW, None, 200)["state"], "reviewing");
    p.check(
        3,
        "GET",
        &format!("{REVIEW}/receipts/before-revoke"),
        None,
        404,
    );
    request(
        &p,
        3,
        "decision",
        json!({"handoff_operation_id":"bounded","operation_id":"revoked-decision",
        "review_generation":acquired["review_generation"],"decision":"accepted","evidence":"Prior reviewer revoked"}),
        403,
    );
    let successor = request(
        &p,
        5,
        "acquire",
        json!({
            "handoff_operation_id":"bounded","operation_id":"after-revoke","lease_seconds":900,
        }),
        200,
    );
    assert_ne!(
        successor["review_generation"],
        acquired["review_generation"]
    );
}

#[test]
fn detached_review_queue_handoff_cursor_can_fetch_second_page_in_scope() {
    let p = Project::new();
    p.bootstrap();
    for (key, actions) in [(2, vec!["read", "claim"]), (3, vec!["read", "approve"])] {
        p.check(
            1,
            "POST",
            "/grants",
            Some(json!({
                "id":format!("page-role-{key}"),"recipient":pubkey(key),"parent_id":"root-task",
                "branch":"/task/page/","actions":actions,"delegable":false,
            })),
            201,
        );
    }
    for index in 0..=50 {
        let id = format!("page-{index:02}");
        let task = format!("/tasks/{id}");
        p.check(
            1,
            "POST",
            "/nodes",
            Some(json!({
                "id":id,"path":format!("/task/page/{id}/"),"title":id
            })),
            201,
        );
        let lease = p.check(
            2,
            "POST",
            &format!("{task}/claim"),
            Some(json!({"lease_seconds":900})),
            200,
        );
        p.check(
            2,
            "POST",
            &format!("{task}/detached-review/submit"),
            Some(submit(&lease, "paging")),
            200,
        );
    }
    let queue = "/tasks/detached-review/queue";
    let page = p.check(3, "GET", queue, None, 200);
    assert_eq!(page["reviews"].as_array().unwrap().len(), 50);
    let after = page["next"].as_str().unwrap();
    let tail = p.check(3, "GET", &format!("{queue}?after={after}"), None, 200);
    assert_eq!(tail["reviews"].as_array().unwrap().len(), 1);
    assert_eq!(tail["reviews"][0]["task_id"], "page-50");
    assert!(tail["next"].is_null());
}

#[test]
fn independent_roles_enroll_and_read_back_after_detached_release() {
    const GRANTS: &str = "/grants?replay=exact";
    const OPERATION: &str = "late-role-release";
    let p = setup();
    let lease = claim(&p);
    let receipt = request(&p, 2, "submit", submit(&lease, OPERATION), 200);
    let receipt_path = format!("{REVIEW}/receipts/{OPERATION}");
    assert_eq!(p.check(2, "GET", &receipt_path, None, 200), receipt);
    p.check(1, "GET", &receipt_path, None, 404);

    let queue = p.check(1, "GET", "/tasks/detached-review/queue", None, 200);
    let pending = &queue["reviews"][0];
    assert_eq!(pending["path"], "/task/reviewed/");
    assert_eq!(pending["claim_id"], lease["claim_id"]);
    assert_eq!(pending["generation"], lease["generation"]);
    assert_eq!(pending["handoff_operation_id"], OPERATION);
    assert_eq!(pending["artifact_head"], HEAD);

    p.check(6, "GET", REVIEW, None, 404);
    p.check(7, "GET", REVIEW, None, 404);
    for (key, action) in [(6, "approve"), (7, "write")] {
        let grant = json!({
            "id":format!("late-role-{key}"), "recipient":pubkey(key), "parent_id":"root-task",
            "branch":"/task/reviewed/", "actions":["read",action], "delegable":false,
        });
        let issued = p.check(1, "POST", GRANTS, Some(grant.clone()), 201);
        assert_eq!(p.check(1, "POST", GRANTS, Some(grant), 201), issued);
        let readback = p.check(key, "GET", REVIEW, None, 200);
        assert_eq!(readback["handoff_operation_id"], OPERATION);
        assert_eq!(readback["generation"], lease["generation"]);
        assert_eq!(readback["artifact_head"], HEAD);
        p.check(key, "GET", "/tasks/successor/status", None, 404);
    }
    let acquire = json!({
        "handoff_operation_id":OPERATION, "operation_id":"late-review", "lease_seconds":900,
    });
    request(&p, 7, "acquire", acquire.clone(), 403);
    let review = request(&p, 6, "acquire", acquire, 200);
    assert_eq!(review["reviewer"], pubkey(6));
    assert_eq!(review["generation"], lease["generation"]);
    let decision = json!({
        "handoff_operation_id":OPERATION, "operation_id":"late-decision",
        "review_generation":review["review_generation"], "decision":"accepted",
        "evidence":"Verified the artifact after release.",
    });
    assert_eq!(
        request(&p, 6, "decision", decision, 200)["state"],
        "accepted"
    );
    assert_eq!(p.check(7, "GET", REVIEW, None, 200)["state"], "accepted");
}

#[test]
fn successor_intake_projects_only_current_requested_changes() {
    let p = setup();
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id":"feedback-successor","recipient":pubkey(6),"parent_id":"root-task",
            "branch":"/task/reviewed/","actions":["read","claim"],"delegable":false,
        })),
        201,
    );
    let first = claim(&p);
    request(&p, 2, "submit", submit(&first, "feedback-submission"), 200);
    let acquire = |handoff, operation| {
        request(
            &p,
            3,
            "acquire",
            json!({
                "handoff_operation_id":handoff,"operation_id":operation,"lease_seconds":900
            }),
            200,
        )
    };
    let reviewed = acquire("feedback-submission", "feedback-acquire");
    let decision = json!({
        "handoff_operation_id":"feedback-submission","operation_id":"feedback-decision",
        "review_generation":reviewed["review_generation"],"decision":"changes_requested",
        "evidence":"Reviewer private notes",
        "builder_feedback":"Fix the signed QA regression"
    });
    let mut invalid = decision.clone();
    invalid["decision"] = json!("accepted");
    request(&p, 3, "decision", invalid, 400);
    let receipt = request(&p, 3, "decision", decision.clone(), 200);
    assert_eq!(receipt["decision_evidence"], "Reviewer private notes");
    assert_eq!(request(&p, 3, "decision", decision.clone(), 200), receipt);
    let mut different = decision.clone();
    different["builder_feedback"] = json!("Other feedback");
    request(&p, 3, "decision", different, 409);

    let intake_route = format!("{TASK}/intake");
    p.check(6, "GET", &intake_route, None, 404);
    let next = p.check(
        6,
        "POST",
        "/tasks/claim-next",
        Some(json!({"lease_seconds":900})),
        200,
    );
    assert_ne!(next["generation"], first["generation"]);
    let expected = json!({
        "handoff_operation_id":"feedback-submission",
        "decision_operation_id":"feedback-decision",
        "review_generation":reviewed["review_generation"],
        "artifact_head":HEAD,
        "revision":first["revision"],
        "submission_evidence":"Verified local QA",
        "status":"recorded",
        "builder_feedback":"Fix the signed QA regression"
    });
    assert_eq!(next["intake"]["detached_review_feedback"], expected);
    assert_eq!(
        p.check(6, "GET", &intake_route, None, 200)["detached_review_feedback"],
        expected
    );
    p.check(2, "GET", &intake_route, None, 404);
    p.check(3, "GET", &intake_route, None, 404);
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id":"feedback-read-only","recipient":pubkey(7),"parent_id":"root-task",
            "branch":"/task/reviewed/","actions":["read"],"delegable":false,
        })),
        201,
    );
    p.check(7, "GET", &intake_route, None, 404);
    p.check(6, "GET", "/tasks/successor/intake", None, 404);
    p.check(
        6,
        "GET",
        &format!("{REVIEW}/receipts/feedback-decision"),
        None,
        404,
    );
    let public = p.check(6, "GET", REVIEW, None, 200);
    assert!(public.get("decision_evidence").is_none());
    assert!(public.get("builder_feedback").is_none());
    assert_eq!(public["evidence"], "Verified local QA");

    let mut revised = submit(&next, "feedback-resubmission");
    revised["artifact_head"] = json!(MERGE);
    request(&p, 6, "submit", revised, 200);
    p.check(6, "GET", &intake_route, None, 404);
    let reviewed = acquire("feedback-resubmission", "feedback-acquire-2");
    request(
        &p,
        3,
        "decision",
        json!({
            "handoff_operation_id":"feedback-resubmission","operation_id":"feedback-decision-2",
            "review_generation":reviewed["review_generation"],"decision":"changes_requested",
            "evidence":"Second reviewer private notes","builder_feedback":"Fix the new finding"
        }),
        200,
    );
    assert_eq!(request(&p, 3, "decision", decision, 200), receipt);
    let fresh = claim(&p);
    let feedback = &fresh["intake"]["detached_review_feedback"];
    assert_eq!(feedback["artifact_head"], MERGE);
    assert_eq!(feedback["decision_operation_id"], "feedback-decision-2");
    assert_eq!(feedback["builder_feedback"], "Fix the new finding");
    assert!(
        p.check(2, "GET", &format!("{TASK}/context"), None, 200)
            .get("detached_review_feedback")
            .is_none()
    );
    let proposed = p.check(
        1,
        "PATCH",
        "/nodes/reviewed",
        Some(json!({"revision":fresh["revision"],"title":"Changed build assignment"})),
        200,
    );
    assert!(
        p.check(2, "GET", &intake_route, None, 200)
            .get("detached_review_feedback")
            .is_none()
    );
    let revision = &proposed["pending_revision"]["revision"];
    p.check(
        2,
        "POST",
        &format!("{TASK}/ack"),
        Some(json!({"revision":revision,"token":fresh["token"]})),
        200,
    );
    assert!(
        p.check(2, "GET", &intake_route, None, 200)
            .get("detached_review_feedback")
            .is_none()
    );

    let mut renewed = submit(&fresh, "feedback-same-builder");
    renewed["revision"] = revision.clone();
    request(&p, 2, "submit", renewed, 200);
    let reviewed = acquire("feedback-same-builder", "feedback-acquire-3");
    request(
        &p,
        3,
        "decision",
        json!({
            "handoff_operation_id":"feedback-same-builder","operation_id":"feedback-decision-3",
            "review_generation":reviewed["review_generation"],"decision":"changes_requested",
            "evidence":"Private","builder_feedback":"Fix the current finding"
        }),
        200,
    );
    p.check(2, "GET", &intake_route, None, 404);
    let same_builder = claim(&p);
    assert_ne!(same_builder["generation"], fresh["generation"]);
    p.check(
        2,
        "POST",
        &format!("{TASK}/heartbeat"),
        Some(json!({"token":fresh["token"],"lease_seconds":900})),
        409,
    );
    let feedback = &same_builder["intake"]["detached_review_feedback"];
    assert_eq!(feedback["status"], "recorded");
    assert_eq!(feedback["builder_feedback"], "Fix the current finding");
    assert_eq!(feedback["decision_operation_id"], "feedback-decision-3");
    assert_eq!(
        p.check(2, "GET", &intake_route, None, 200)["detached_review_feedback"],
        *feedback
    );
    request(&p, 2, "submit", submit(&fresh, "stale-submission"), 409);
}

#[test]
fn evidence_only_decision_exposes_artifact_identity_without_private_review_evidence() {
    let p = setup();
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id":"legacy-feedback-successor","recipient":pubkey(6),"parent_id":"root-task",
            "branch":"/task/reviewed/","actions":["read","claim"],"delegable":false,
        })),
        201,
    );
    let first = claim(&p);
    request(&p, 2, "submit", submit(&first, "legacy-submission"), 200);
    let review = request(
        &p,
        3,
        "acquire",
        json!({
            "handoff_operation_id":"legacy-submission","operation_id":"legacy-acquire",
            "lease_seconds":900,
        }),
        200,
    );
    let decision = json!({
        "handoff_operation_id":"legacy-submission","operation_id":"legacy-decision",
        "review_generation":review["review_generation"],"decision":"changes_requested",
        "evidence":"Private review notes from a legacy client",
    });
    let receipt = request(&p, 3, "decision", decision.clone(), 200);
    let next = p.check(
        6,
        "POST",
        "/tasks/claim-next",
        Some(json!({"lease_seconds":900})),
        200,
    );
    let expected = json!({
        "handoff_operation_id":"legacy-submission",
        "decision_operation_id":"legacy-decision",
        "review_generation":review["review_generation"],
        "artifact_head":HEAD,
        "revision":first["revision"],
        "submission_evidence":"Verified local QA",
        "status":"not_recorded",
    });
    assert_eq!(next["intake"]["detached_review_feedback"], expected);
    assert_eq!(
        p.check(6, "GET", &format!("{TASK}/intake"), None, 200)["detached_review_feedback"],
        expected
    );
    assert_eq!(request(&p, 3, "decision", decision, 200), receipt);
}

fn attended_approval(lease: &Value, operation: &str) -> Value {
    use sha2::{Digest, Sha256};
    json!({
        "operation_id":operation,"owner":pubkey(2),"path":"/task/reviewed/",
        "claim_id":lease["claim_id"],"generation":lease["generation"],"revision":lease["revision"],
        "artifact_head":HEAD,"evidence_sha256":format!("{:x}", Sha256::digest(b"Verified local QA")),
        "approval":"Checked the exact archived authored diff and independently reviewed head",
    })
}

#[test]
fn attended_submit_requires_independent_exact_approval_and_replays_after_closeout() {
    let p = setup();
    let lease = claim(&p);
    let approval = attended_approval(&lease, "permission");
    request(&p, 2, "recovery-approval", approval.clone(), 403);
    request(&p, 4, "recovery-approval", approval.clone(), 403);
    let mut wrong = approval.clone();
    wrong["path"] = json!("/task/successor/");
    request(&p, 5, "recovery-approval", wrong, 409);
    let approved = request(&p, 5, "recovery-approval", approval.clone(), 200);
    assert_eq!(approved["approver"], pubkey(5));
    assert_eq!(request(&p, 5, "recovery-approval", approval, 200), approved);
    assert_eq!(
        p.check(
            2,
            "GET",
            &format!("{REVIEW}/recovery-approval/permission"),
            None,
            200
        ),
        approved
    );

    assert_eq!(
        p.check(
            5,
            "GET",
            &format!("{REVIEW}/receipts/permission"),
            None,
            200
        ),
        approved
    );

    let mut input = submit(&lease, "attended");
    input["recovery_approval"] = json!("permission");
    for (key, value) in [
        ("recovery_approval", json!("missing")),
        ("artifact_head", json!(MERGE)),
        ("evidence", json!("A different attendance statement")),
        ("revision", json!(lease["revision"].as_i64().unwrap() + 1)),
    ] {
        let mut wrong = input.clone();
        wrong[key] = value;
        request(&p, 2, "submit", wrong, 409);
    }
    request(&p, 5, "submit", input.clone(), 403);
    let mut hold = input.clone();
    hold.as_object_mut().unwrap().remove("artifact_head");
    hold["next_owner"] = json!(pubkey(4));
    request(&p, 2, "hold", hold, 400);
    let receipt = request(&p, 2, "submit", input.clone(), 200);
    assert_eq!(receipt["recovery_approval"], approved);
    assert_eq!(receipt["state"], "awaiting_review");
    let mut lost = input.clone();
    lost.as_object_mut().unwrap().remove("token");
    assert_eq!(request(&p, 2, "submit", lost.clone(), 200), receipt);
    let claims = format!(
        "{REVIEW}/receipts/by-claim?claim={}&generation={}",
        lease["claim_id"].as_str().unwrap(),
        lease["generation"].as_str().unwrap()
    );
    assert_eq!(p.check(2, "GET", &claims, None, 200), receipt);
    let target =
        json!({"handoff_operation_id":"attended","operation_id":"review","lease_seconds":900});
    request(&p, 2, "acquire", target.clone(), 403);
    let review = request(&p, 3, "acquire", target, 200);
    let closeout = json!({"handoff_operation_id":"attended","operation_id":"close",
                         "artifact_head":HEAD,"merge_commit":MERGE,"evidence":"Verified merged tree"});
    request(&p, 4, "closeout", closeout.clone(), 409);
    let decision = json!({"handoff_operation_id":"attended","operation_id":"decision",
        "review_generation":review["review_generation"],"decision":"accepted","evidence":"Independent exact review"});
    request(&p, 3, "decision", decision, 200);
    request(&p, 3, "closeout", closeout.clone(), 403);
    assert_eq!(
        request(&p, 4, "closeout", closeout, 200)["state"],
        "completed"
    );
    assert_eq!(request(&p, 2, "submit", lost, 200), receipt);
    input.as_object_mut().unwrap().remove("recovery_approval");
    request(&p, 2, "submit", input, 409);
}

#[test]
fn attended_submit_refuses_changed_claim_or_pending_revision() {
    for stale in [true, false] {
        let p = setup();
        let lease = claim(&p);
        request(
            &p,
            5,
            "recovery-approval",
            attended_approval(&lease, "permission"),
            200,
        );
        if stale {
            p.check(
                1,
                "POST",
                &format!("{TASK}/force"),
                Some(json!({"lease_seconds":900})),
                200,
            );
        } else {
            p.check(
                1,
                "PATCH",
                "/nodes/reviewed",
                Some(json!({"revision":lease["revision"],"title":"Assignment changed"})),
                200,
            );
        }
        let mut input = submit(&lease, "attended");
        input["recovery_approval"] = json!("permission");
        request(&p, 2, "submit", input, 409);
        p.check(2, "GET", &format!("{REVIEW}/receipts/attended"), None, 404);
        assert_eq!(p.check(1, "GET", REVIEW, None, 200)["state"], Value::Null);
    }
}

#[test]
fn lifecycle_evidence_survives_detached_handoff_and_exact_closeout() {
    let p = setup();
    p.check(
        1,
        "POST",
        "/rules/detached/promote",
        Some(json!({
            "expected_revision":0, "selector":{"ticket":"reviewed"},
            "lifecycle":{"review_criteria":["artifact"]}
        })),
        201,
    );
    let accepted = p.check(1, "POST", &format!("{TASK}/accept"), Some(json!({})), 200);
    let lease = claim(&p);
    request(&p, 2, "submit", submit(&lease, "policy-submit"), 200);
    let review = request(
        &p,
        3,
        "acquire",
        json!({
            "handoff_operation_id":"policy-submit","operation_id":"policy-acquire","lease_seconds":900
        }),
        200,
    );
    let mut decision = json!({"handoff_operation_id":"policy-submit","operation_id":"policy-decision",
        "review_generation":review["review_generation"],"decision":"accepted","evidence":"Verified artifact"});
    request(&p, 3, "decision", decision.clone(), 409);
    decision["policy_evidence"] = json!({
        "policy":accepted["admitted_policy"], "criteria":{"artifact":"Verified exact patch"}
    });
    request(&p, 3, "decision", decision, 200);
    request(
        &p,
        4,
        "closeout",
        json!({
            "handoff_operation_id":"policy-submit","operation_id":"policy-close","artifact_head":HEAD,
            "merge_commit":MERGE,"evidence":"Verified merge tree"
        }),
        200,
    );
}

#[test]
fn requeue_reason_and_invalidate_acceptance_preserve_open_task_and_three_party_separation() {
    let p = setup();
    // Add a dependent task so we confirm invalidate-acceptance keeps dependents feasible.
    p.check(
        1,
        "POST",
        "/edges",
        Some(json!({"from_id":"successor","to_id":"reviewed","kind":"depends_on"})),
        201,
    );

    // 1. Submit -> changes_requested sets requeue_reason = "changes_requested".
    let lease1 = claim(&p);
    let sub1 = request(&p, 2, "submit", submit(&lease1, "rr-sub-1"), 200);
    assert_eq!(sub1["requeue_reason"], Value::Null);
    let acq1 = request(
        &p,
        3,
        "acquire",
        json!({"handoff_operation_id":"rr-sub-1","operation_id":"rr-acq-1","lease_seconds":900}),
        200,
    );
    let dec1 = request(
        &p,
        3,
        "decision",
        json!({
            "handoff_operation_id":"rr-sub-1","operation_id":"rr-dec-1",
            "review_generation":acq1["review_generation"],"decision":"changes_requested",
            "evidence":"Need fix","builder_feedback":"Fix test assertion"
        }),
        200,
    );
    assert_eq!(dec1["state"], "requeued");
    assert_eq!(dec1["requeue_reason"], "changes_requested");
    assert_eq!(
        p.check(1, "GET", REVIEW, None, 200)["requeue_reason"],
        "changes_requested"
    );

    // 2. Re-claim -> hold -> resume sets requeue_reason = "resumed".
    let lease2 = claim(&p);
    let hold = request(
        &p,
        2,
        "hold",
        json!({
            "token":lease2["token"],"claim_id":lease2["claim_id"],"generation":lease2["generation"],
            "revision":lease2["revision"],"operation_id":"rr-hold-1",
            "next_owner":pubkey(4),"evidence":"Waiting on dependency"
        }),
        200,
    );
    assert_eq!(hold["requeue_reason"], Value::Null);
    let resumed = request(
        &p,
        4,
        "resume",
        json!({"handoff_operation_id":"rr-hold-1","operation_id":"rr-res-1","evidence":"Dependency ready"}),
        200,
    );
    assert_eq!(resumed["state"], "requeued");
    assert_eq!(resumed["requeue_reason"], "resumed");

    // 3. Re-claim -> submit (clears requeue_reason) -> accept -> invalidate-acceptance.
    let lease3 = claim(&p);
    let sub2 = request(&p, 2, "submit", submit(&lease3, "rr-sub-2"), 200);
    assert_eq!(sub2["requeue_reason"], Value::Null);
    let acq2 = request(
        &p,
        3,
        "acquire",
        json!({"handoff_operation_id":"rr-sub-2","operation_id":"rr-acq-2","lease_seconds":900}),
        200,
    );
    let dec2 = request(
        &p,
        3,
        "decision",
        json!({
            "handoff_operation_id":"rr-sub-2","operation_id":"rr-dec-2",
            "review_generation":acq2["review_generation"],"decision":"accepted",
            "evidence":"Approved exact head"
        }),
        200,
    );
    assert_eq!(dec2["state"], "accepted");
    assert_eq!(dec2["requeue_reason"], Value::Null);
    let inspected = p.check(4, "GET", REVIEW, None, 200);
    assert!(
        inspected["next_actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a == "invalidate-acceptance")
    );

    let inv_body = json!({
        "handoff_operation_id":"rr-sub-2","operation_id":"rr-inv-1",
        "artifact_head":HEAD,"observed_head":MERGE,"evidence":"Rebase moved PR head"
    });
    // Builder (2) and reviewer (3) must be denied with 403.
    request(&p, 2, "invalidate-acceptance", inv_body.clone(), 403);
    request(&p, 3, "invalidate-acceptance", inv_body.clone(), 403);

    // Same observed_head == artifact_head is rejected with 400.
    let mut bad_obs = inv_body.clone();
    bad_obs["observed_head"] = json!(HEAD);
    request(&p, 4, "invalidate-acceptance", bad_obs, 400);

    // Wrong artifact_head is rejected with 409.
    let mut bad_head = inv_body.clone();
    bad_head["operation_id"] = json!("rr-inv-bad");
    bad_head["artifact_head"] = json!("dddddddddddddddddddddddddddddddddddddddd");
    request(&p, 4, "invalidate-acceptance", bad_head, 409);

    // Independent integrator (4) succeeds, keeps task_open = 1 and reviewer populated!
    let inv = request(&p, 4, "invalidate-acceptance", inv_body.clone(), 200);
    assert_eq!(inv["state"], "requeued");
    assert_eq!(inv["requeue_reason"], "acceptance_invalidated");
    assert_eq!(inv["reviewer"], pubkey(3));
    assert_eq!(inv["invalidation_actor"], pubkey(4));
    assert_eq!(inv["observed_head"], MERGE);

    // Idempotent replay returns identical receipt.
    assert_eq!(request(&p, 4, "invalidate-acceptance", inv_body, 200), inv);
    assert_eq!(
        p.check(4, "GET", &format!("{REVIEW}/receipts/rr-inv-1"), None, 200),
        inv
    );

    // Task remains open and claimable; dependent remains open/feasible.
    let status = p.check(1, "GET", &format!("{TASK}/status"), None, 200);
    assert_ne!(status["status"], "completed");
    let lease4 = claim(&p);
    let sub3 = request(&p, 2, "submit", submit(&lease4, "rr-sub-3"), 200);
    assert_eq!(sub3["requeue_reason"], Value::Null);
}
