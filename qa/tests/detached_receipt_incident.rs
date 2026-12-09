mod common;

use common::{Project, pubkey};
use serde_json::{Value, json};

const TASK: &str = "/tasks/stack-receipt";
const REJECTED_HEAD: &str = "1a939b6e3f1a99b11bff0fa4d85a08a3607d14c8";
const PROPOSED_HEAD: &str = "5dd6d96f63cbc482223f3ae5c760536d9cc299ca";

#[test]
fn rejected_revision_two_head_keeps_lease_while_revision_three_is_pending() {
    let project = Project::new();
    project.bootstrap();
    let check = |key, method, route: &str, body, status| {
        project.check(key, method, &format!("{TASK}{route}"), body, status)
    };
    project.check(
        1,
        "POST",
        "/nodes",
        Some(json!({
            "id":"stack-receipt","path":"/task/stack-receipt/","title":"Stack receipt fixture",
        })),
        201,
    );
    for (key, actions) in [(2, ["read", "claim"]), (3, ["read", "approve"])] {
        project.check(
            1,
            "POST",
            "/grants",
            Some(json!({
                "id":format!("fixture-{key}"),"parent_id":"root-task","recipient":pubkey(key),
                "branch":"/task/stack-receipt/","actions":actions,
            })),
            201,
        );
    }
    let claim = || check(2, "POST", "/claim", Some(json!({"lease_seconds":900})), 200);
    let original = claim();
    let proposal = project.check(
        1,
        "PATCH",
        "/nodes/stack-receipt",
        Some(json!({
            "revision":1,"title":"Revision two",
        })),
        200,
    );
    assert_eq!(proposal["pending_revision"]["revision"], 2);
    check(
        2,
        "POST",
        "/ack",
        Some(json!({"revision":2,"token":original["token"]})),
        200,
    );

    check(
        2,
        "POST",
        "/turn",
        Some(json!({
            "token":original["token"],"claim":original["claim_id"],"turn_id":"historical-review",
            "comment":"Ready for review","state":"in_progress","revision":2,
            "review_ready":{"generation":original["generation"],"artifact_head":REJECTED_HEAD},
        })),
        200,
    );
    let review = "/review-readiness/historical-review";
    let binding = json!({
        "claim_id":original["claim_id"],"owner":pubkey(2),"generation":original["generation"],
        "revision":2,"artifact_head":REJECTED_HEAD,
    });
    let mut acquire = binding.clone();
    acquire["operation_id"] = json!("fixture-review");
    acquire["lease_seconds"] = json!(4);
    let acquired = check(
        3,
        "POST",
        "/review-readiness/historical-review/acquire",
        Some(acquire),
        200,
    );
    let mut disposition = binding;
    disposition["decision"] = json!("changes_requested");
    disposition["evidence"] = json!("Historical head requires changes");
    disposition["review_generation"] = acquired["review_generation"].clone();
    let recorded = check(3, "POST", review, Some(disposition), 200);
    // The explicit hold is permitted after the review lease expires.
    std::thread::sleep(std::time::Duration::from_secs(5));
    let hold = check(
        2,
        "POST",
        "/detached-review/hold",
        Some(json!({
            "token":original["token"],"claim_id":original["claim_id"],"generation":original["generation"],
            "revision":2,"operation_id":"historical-hold","next_owner":pubkey(1),"evidence":"Preserve review",
        })),
        200,
    );
    assert_eq!(hold["legacy_review"]["artifact_head"], REJECTED_HEAD);
    check(
        1,
        "POST",
        "/detached-review/resume",
        Some(json!({
            "operation_id":"coordinator-resume","handoff_operation_id":"historical-hold",
            "evidence":"Assign work on a new artifact",
        })),
        200,
    );

    let retained = claim();
    assert_ne!(retained["generation"], original["generation"]);
    assert_eq!(retained["revision"], 2);
    let status = check(2, "GET", "/status", None, 200);
    assert_eq!(status["status"], "claimed");
    assert_eq!(status["claimant"], pubkey(2));
    assert_eq!(status["generation"], retained["generation"]);
    let armed = json!({
        "token":retained["token"],"claim_id":retained["claim_id"],"generation":retained["generation"],
        "revision":2,"operation_id":"armed-revision-two","artifact_head":REJECTED_HEAD,
        "evidence":"Attempt to submit the historical head",
    });
    let assert_rejected = |expected_error: &str| {
        let error = check(
            2,
            "POST",
            "/detached-review/submit",
            Some(armed.clone()),
            409,
        );
        assert_eq!(error["error"], expected_error);
        check(
            2,
            "GET",
            "/detached-review/receipts/armed-revision-two",
            None,
            404,
        );
        assert_eq!(check(2, "GET", "/status", None, 200), status);
        assert_eq!(
            check(2, "GET", "/intake", None, 200)["claim_id"],
            retained["claim_id"]
        );
        assert_eq!(
            check(2, "GET", "/revision/effective", None, 200)["revision"],
            2
        );
        assert_eq!(
            check(1, "GET", review, None, 200)["disposition"],
            recorded["disposition"]
        );
    };
    assert_rejected("legacy review requires a new artifact head");

    let pending = project.check(
        1,
        "PATCH",
        "/nodes/stack-receipt",
        Some(json!({
            "revision":2,"document":{"artifact_head":PROPOSED_HEAD},
        })),
        200,
    );
    assert_eq!(pending["pending_revision"]["revision"], 3);
    assert_rejected("detached review ticket revision is no longer current");
    let old_hold: Value = check(
        2,
        "GET",
        "/detached-review/receipts/historical-hold",
        None,
        200,
    );
    assert_eq!(old_hold, hold);
}
