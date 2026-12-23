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
        (5, vec!["read", "approve"]),
        (6, vec!["read", "claim"]),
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

fn acquire_input(lease: &Value, head: &str, operation: &str, seconds: i64) -> Value {
    json!({
        "claim_id":lease["claim_id"], "owner":pubkey(2), "generation":lease["generation"],
        "revision":lease["revision"], "artifact_head":head, "operation_id":operation,
        "lease_seconds":seconds
    })
}

fn acquire(p: &Project, reviewer: u8, path: &str, input: Value, status: u16) -> Value {
    p.check(
        reviewer,
        "POST",
        &format!("{path}/acquire"),
        Some(input),
        status,
    )
}

fn hold_request(lease: &Value, operation: &str, owner: u8) -> Value {
    json!({
        "token":lease["token"],"claim_id":lease["claim_id"],"generation":lease["generation"],
        "revision":lease["revision"],"operation_id":operation,"next_owner":pubkey(owner),
        "evidence":"Paused for scoped coordinator action after independent review"
    })
}

#[test]
fn reviewer_acquisition_is_exclusive_replayable_and_recoverable_after_expiry() {
    let p = setup();
    let lease = claim(&p, 2, "claim");
    readiness(&p, &lease, "acquire", OLD_HEAD, 200);
    let path = review_path("acquire");
    let initial = acquire_input(&lease, OLD_HEAD, "race", 2);
    acquire(&p, 2, &path, initial.clone(), 403);
    acquire(&p, 4, &path, initial.clone(), 403);
    let mut wrong_binding = initial.clone();
    wrong_binding["artifact_head"] = json!(HEAD);
    acquire(&p, 3, &path, wrong_binding, 409);

    let mut unassigned = review(&lease, OLD_HEAD, "changes_requested");
    unassigned["review_generation"] = json!("0".repeat(64));
    p.check(3, "POST", &path, Some(unassigned), 409);

    let barrier = std::sync::Barrier::new(2);
    let ((first_status, first), (second_status, second)) = std::thread::scope(|scope| {
        let deliver = |reviewer| {
            let route = format!("{path}/acquire");
            let body = initial.to_string();
            let auth = p.signed(reviewer, "POST", &route, body.as_bytes());
            barrier.wait();
            let (status, body) = p.send("POST", &route, body.as_bytes(), Some(&auth));
            (status, serde_json::from_str::<Value>(&body).unwrap())
        };
        let a = scope.spawn(move || deliver(3));
        let b = scope.spawn(move || deliver(5));
        (a.join().unwrap(), b.join().unwrap())
    });
    let (winner, loser, receipt) = match (first_status, second_status) {
        (200, 409) => (3, 5, first),
        (409, 200) => (5, 3, second),
        outcomes => panic!("expected one acquisition, observed {outcomes:?}: {first}, {second}"),
    };
    assert_eq!(receipt["reviewer"], pubkey(winner));
    assert_eq!(receipt["generation"], lease["generation"]);
    assert_eq!(receipt["artifact_head"], OLD_HEAD);
    assert_eq!(acquire(&p, winner, &path, initial.clone(), 200), receipt);
    let mut conflict = initial.clone();
    conflict["lease_seconds"] = json!(900);
    acquire(&p, winner, &path, conflict, 409);

    let mut old_review = review(&lease, OLD_HEAD, "changes_requested");
    old_review["review_generation"] = receipt["review_generation"].clone();
    p.check(loser, "POST", &path, Some(old_review.clone()), 409);
    std::thread::sleep(std::time::Duration::from_secs(3));
    p.check(winner, "POST", &path, Some(old_review.clone()), 409);
    let replacement = acquire(
        &p,
        loser,
        &path,
        acquire_input(&lease, OLD_HEAD, "retry", 60),
        200,
    );
    assert_ne!(
        replacement["review_generation"],
        receipt["review_generation"]
    );
    assert_eq!(acquire(&p, winner, &path, initial, 200), receipt);
    p.check(winner, "POST", &path, Some(old_review), 409);

    let mut new_review = review(&lease, OLD_HEAD, "changes_requested");
    new_review["review_generation"] = replacement["review_generation"].clone();
    let recorded = p.check(loser, "POST", &path, Some(new_review.clone()), 200);
    assert_eq!(
        recorded["disposition"]["review_generation"],
        replacement["review_generation"]
    );
    assert_eq!(
        p.check(loser, "POST", &path, Some(new_review), 200),
        recorded
    );
    acquire(
        &p,
        winner,
        &path,
        acquire_input(&lease, OLD_HEAD, "after-disposition", 60),
        409,
    );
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

fn complete_turn(project: &Project, lease: &Value, status: u16) {
    project.check(
        2,
        "POST",
        &format!("{TASK}/turn"),
        Some(json!({
            "token":lease["token"], "claim":lease["claim_id"], "turn_id":"complete",
            "comment":"Work completed", "state":"completed", "revision":lease["revision"]
        })),
        status,
    );
}

#[test]
fn reviews_are_independent_immutable_and_consumed_by_exact_completion() {
    let p = setup();
    let lease = claim(&p, 2, "claim");
    let first = review_path("first");
    let mut rejected = review(&lease, OLD_HEAD, "changes_requested");
    rejected["review_generation"] = json!("0".repeat(64));

    p.check(4, "POST", &first, Some(rejected.clone()), 403);
    readiness(&p, &lease, "first", OLD_HEAD, 200);
    p.check(2, "POST", &first, Some(rejected.clone()), 403);
    assert!(p.check(2, "GET", &first, None, 200)["disposition"].is_null());
    readiness(&p, &lease, "premature", HEAD, 409);
    complete(&p, 2, &lease, 409);
    complete_turn(&p, &lease, 409);

    let acquisition = acquire(
        &p,
        3,
        &first,
        acquire_input(&lease, OLD_HEAD, "first-review", 60),
        200,
    );
    rejected["review_generation"] = acquisition["review_generation"].clone();
    let mut wrong_head = review(&lease, HEAD, "changes_requested");
    wrong_head["review_generation"] = acquisition["review_generation"].clone();
    p.check(3, "POST", &first, Some(wrong_head), 409);
    let disposition = p.check(3, "POST", &first, Some(rejected.clone()), 200);
    assert_eq!(disposition["disposition"]["decision"], "changes_requested");
    assert_eq!(disposition["disposition"]["reviewer"], pubkey(3));
    assert_eq!(p.check(3, "POST", &first, Some(rejected), 200), disposition);
    let mut changed = review(&lease, OLD_HEAD, "deferred");
    changed["review_generation"] = acquisition["review_generation"].clone();
    p.check(3, "POST", &first, Some(changed), 409);
    complete(&p, 2, &lease, 409);
    readiness(&p, &lease, "same-head", OLD_HEAD, 409);
    readiness(&p, &lease, "second", HEAD, 200);
    let second = review_path("second");
    assert_eq!(p.check(2, "GET", &first, None, 200)["current"], false);

    let acquisition = acquire(
        &p,
        3,
        &second,
        acquire_input(&lease, HEAD, "second-review", 60),
        200,
    );
    let mut accepted = review(&lease, HEAD, "accepted");
    accepted["review_generation"] = acquisition["review_generation"].clone();
    p.check(3, "POST", &second, Some(accepted.clone()), 400);
    accepted["merge_commit"] = json!(MERGE);
    let disposition = p.check(3, "POST", &second, Some(accepted.clone()), 200);
    assert_eq!(disposition["disposition"]["merge_commit"], MERGE);
    assert!(disposition["consumed_at"].is_null());
    p.check(
        2,
        "POST",
        &format!("{TASK}/detached-review/hold"),
        Some(hold_request(&lease, "accepted-hold-denied", 1)),
        409,
    );
    complete_turn(&p, &lease, 200);
    complete_turn(&p, &lease, 200);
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
    let acquisition = acquire(
        &p,
        3,
        &first,
        acquire_input(&lease, OLD_HEAD, "first-review", 60),
        200,
    );
    let mut accepted = review(&lease, OLD_HEAD, "accepted");
    accepted["review_generation"] = acquisition["review_generation"].clone();
    accepted["merge_commit"] = json!(MERGE);
    p.check(3, "POST", &first, Some(accepted), 200);

    let successor = claim(&p, 1, "force");
    complete(&p, 2, &lease, 409);
    complete(&p, 1, &successor, 409);
    let prior = p.check(1, "GET", &first, None, 200);
    assert!(prior["consumed_at"].is_null());
    assert_eq!(prior["current"], false);
}

#[test]
fn deferred_review_allows_same_head_with_a_new_turn() {
    let p = setup();
    let lease = claim(&p, 2, "claim");
    readiness(&p, &lease, "first", OLD_HEAD, 200);
    let first = review_path("first");
    let acquisition = acquire(
        &p,
        3,
        &first,
        acquire_input(&lease, OLD_HEAD, "defer", 60),
        200,
    );
    let mut deferred = review(&lease, OLD_HEAD, "deferred");
    deferred["review_generation"] = acquisition["review_generation"].clone();
    let original = p.check(3, "POST", &first, Some(deferred.clone()), 200);
    assert_eq!(original["disposition"]["decision"], "deferred");
    p.check(
        2,
        "POST",
        &format!("{TASK}/detached-review/hold"),
        Some(hold_request(&lease, "deferred-hold-denied", 1)),
        409,
    );
    let replay = readiness(&p, &lease, "first", OLD_HEAD, 200);
    assert_eq!(replay["turn_id"], "first");

    readiness(&p, &lease, "retry", OLD_HEAD, 200);
    assert!(p.check(2, "GET", &review_path("retry"), None, 200)["disposition"].is_null());
    let prior = p.check(3, "POST", &first, Some(deferred), 200);
    assert_eq!(prior["disposition"], original["disposition"]);
    assert_eq!(prior["current"], false);
    complete(&p, 2, &lease, 409);
}

#[test]
fn same_key_reclaim_after_expiry_requires_fresh_review_of_the_same_head() {
    use std::time::{Duration, Instant};

    const LEASE_SECONDS: u64 = 15;
    let p = setup();
    let predecessor = p.check(
        2,
        "POST",
        &format!("{TASK}/claim"),
        Some(json!({"lease_seconds":LEASE_SECONDS})),
        200,
    );
    let old_path = review_path("old-generation");
    let old_receipt = readiness(&p, &predecessor, "old-generation", HEAD, 200);
    let old_acquisition = acquire(
        &p,
        3,
        &old_path,
        acquire_input(&predecessor, HEAD, "before-expiry", 60),
        200,
    );
    let mut delayed = review(&predecessor, HEAD, "accepted");
    delayed["merge_commit"] = json!(MERGE);
    delayed["review_generation"] = old_acquisition["review_generation"].clone();

    let deadline = Instant::now() + Duration::from_secs(LEASE_SECONDS + 5);
    loop {
        let receipt = p.check(2, "GET", &old_path, None, 200);
        if !receipt["current"]
            .as_bool()
            .expect("boolean current status")
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "predecessor lease stayed current"
        );
        std::thread::sleep(Duration::from_millis(250));
    }
    let successor = claim(&p, 2, "claim");
    assert_ne!(successor["generation"], predecessor["generation"]);
    assert_ne!(successor["claim_id"], predecessor["claim_id"]);
    assert_eq!(successor["revision"], predecessor["revision"]);
    p.check(3, "POST", &old_path, Some(delayed.clone()), 409);
    complete(&p, 2, &predecessor, 409);
    complete(&p, 2, &successor, 409);

    let new_path = review_path("new-generation");
    readiness(&p, &successor, "new-generation", HEAD, 200);
    assert_eq!(
        readiness(&p, &predecessor, "old-generation", HEAD, 200),
        old_receipt
    );
    p.check(3, "POST", &old_path, Some(delayed.clone()), 409);
    p.check(3, "POST", &new_path, Some(delayed), 409);
    complete(&p, 2, &successor, 409);

    let new_acquisition = acquire(
        &p,
        3,
        &new_path,
        acquire_input(&successor, HEAD, "after-reclaim", 60),
        200,
    );
    assert_ne!(
        new_acquisition["review_generation"],
        old_acquisition["review_generation"]
    );
    let mut accepted = review(&successor, HEAD, "accepted");
    accepted["merge_commit"] = json!(MERGE);
    accepted["review_generation"] = old_acquisition["review_generation"].clone();
    p.check(3, "POST", &new_path, Some(accepted.clone()), 409);
    accepted["review_generation"] = new_acquisition["review_generation"].clone();
    p.check(3, "POST", &new_path, Some(accepted), 200);
    complete(&p, 2, &predecessor, 409);
    complete(&p, 2, &successor, 200);
    assert!(p.check(2, "GET", &new_path, None, 200)["consumed_at"].is_number());
    let old = p.check(2, "GET", &old_path, None, 200);
    assert!(old["disposition"].is_null());
    assert!(old["consumed_at"].is_null());
}

#[test]
fn current_legacy_changes_requested_can_handoff_to_coordinator_without_consuming_review() {
    let p = setup();
    let lease = claim(&p, 2, "claim");
    readiness(&p, &lease, "detached-hold", OLD_HEAD, 200);
    let path = review_path("detached-hold");
    let route = format!("{TASK}/detached-review/hold");
    let hold = hold_request(&lease, "legacy-hold", 1);
    p.check(2, "POST", &route, Some(hold.clone()), 409);
    let acquired = acquire(
        &p,
        3,
        &path,
        acquire_input(&lease, OLD_HEAD, "short", 4),
        200,
    );
    p.check(2, "POST", &route, Some(hold.clone()), 409);
    let mut change = review(&lease, OLD_HEAD, "changes_requested");
    change["review_generation"] = acquired["review_generation"].clone();
    let recorded = p.check(3, "POST", &path, Some(change.clone()), 200);
    p.check(2, "POST", &route, Some(hold.clone()), 409);
    std::thread::sleep(std::time::Duration::from_secs(5));

    p.check(4, "POST", &route, Some(hold.clone()), 403);
    p.check(6, "POST", &route, Some(hold.clone()), 409);
    let mut wrong_revision = hold.clone();
    wrong_revision["revision"] = json!(999);
    p.check(2, "POST", &route, Some(wrong_revision), 409);
    let mut bypass = hold.clone();
    bypass.as_object_mut().unwrap().remove("next_owner");
    bypass["artifact_head"] = json!(HEAD);
    p.check(
        2,
        "POST",
        &format!("{TASK}/detached-review/submit"),
        Some(bypass),
        409,
    );
    let mut unqualified = hold.clone();
    unqualified["next_owner"] = json!(pubkey(4));
    p.check(2, "POST", &route, Some(unqualified), 409);
    let mut wrong_generation = hold.clone();
    wrong_generation["generation"] = json!("1".repeat(64));
    p.check(2, "POST", &route, Some(wrong_generation), 409);

    let receipt = p.check(2, "POST", &route, Some(hold.clone()), 200);
    assert_eq!(receipt["released"], true);
    assert_eq!(receipt["generation"], lease["generation"]);
    assert_eq!(receipt["next_owner"], pubkey(1));
    let bridge = &receipt["legacy_review"];
    assert_eq!(bridge["turn_id"], "detached-hold");
    assert_eq!(bridge["review_generation"], acquired["review_generation"]);
    assert_eq!(bridge["reviewer"], pubkey(3));
    assert_eq!(bridge["artifact_head"], OLD_HEAD);
    assert_eq!(p.check(2, "POST", &route, Some(hold), 200), receipt);
    acquire(
        &p,
        5,
        &path,
        acquire_input(&lease, OLD_HEAD, "late", 60),
        409,
    );

    let mut accept = change;
    accept["decision"] = json!("accepted");
    accept["merge_commit"] = json!(MERGE);
    p.check(3, "POST", &path, Some(accept), 409);
    let retained = p.check(1, "GET", &path, None, 200);
    assert_eq!(retained["current"], false);
    assert_eq!(retained["consumed_at"], Value::Null);
    assert_eq!(retained["disposition"], recorded["disposition"]);
    p.check(
        1,
        "POST",
        &format!("{TASK}/detached-review/resume"),
        Some(
            json!({"operation_id":"resume-by-coordinator","handoff_operation_id":"legacy-hold",
            "evidence":"Coordinator assigned actual rework"}),
        ),
        200,
    );
    let successor = claim(&p, 2, "claim");
    assert_ne!(successor["generation"], lease["generation"]);
    let detached = json!({
        "token":successor["token"],"claim_id":successor["claim_id"],"generation":successor["generation"],
        "revision":successor["revision"],"operation_id":"successor-submit","artifact_head":OLD_HEAD,
        "evidence":"This formerly rejected artifact has not changed",
    });
    p.check(
        2,
        "POST",
        &format!("{TASK}/detached-review/submit"),
        Some(detached),
        409,
    );
    readiness(&p, &successor, "same-rejected-head", OLD_HEAD, 409);
    readiness(&p, &successor, "actual-rework", HEAD, 200);
}

#[test]
fn rejected_head_replay_keeps_exact_lease_until_acknowledged_replacement() {
    let p = setup();
    let mut lease = claim(&p, 2, "claim");
    let proposal = p.check(
        1,
        "PATCH",
        "/nodes/reviewed",
        Some(json!({
            "revision":1,"title":"Revision 2 for independent review",
        })),
        200,
    );
    assert_eq!(proposal["pending_revision"]["revision"], 2);
    p.check(
        2,
        "POST",
        &format!("{TASK}/ack"),
        Some(json!({
            "revision":2,"token":lease["token"],
        })),
        200,
    );
    lease["revision"] = json!(2);
    readiness(&p, &lease, "legacy-rejected", OLD_HEAD, 200);
    let path = review_path("legacy-rejected");
    let acquired = acquire(
        &p,
        3,
        &path,
        acquire_input(&lease, OLD_HEAD, "review", 4),
        200,
    );
    let mut change = review(&lease, OLD_HEAD, "changes_requested");
    change["review_generation"] = acquired["review_generation"].clone();
    let recorded = p.check(3, "POST", &path, Some(change), 200);
    std::thread::sleep(std::time::Duration::from_secs(5));
    let receipt = p.check(
        2,
        "POST",
        &format!("{TASK}/detached-review/hold"),
        Some(hold_request(&lease, "legacy-hold", 1)),
        200,
    );
    p.check(
        1,
        "POST",
        &format!("{TASK}/detached-review/resume"),
        Some(json!({
            "operation_id":"coordinator-resume","handoff_operation_id":"legacy-hold",
            "evidence":"Coordinator assigned actual rework",
        })),
        200,
    );
    let successor = claim(&p, 2, "claim");
    assert_ne!(successor["generation"], lease["generation"]);
    let detached = json!({
        "token":successor["token"],"claim_id":successor["claim_id"],"generation":successor["generation"],
        "revision":successor["revision"],"operation_id":"successor-submit","artifact_head":OLD_HEAD,
        "evidence":"This formerly rejected artifact has not changed",
    });
    let submit = format!("{TASK}/detached-review/submit");
    let missing = format!("{TASK}/detached-review/receipts/successor-submit");
    let current_lease = || {
        let status = p.check(2, "GET", &format!("{TASK}/status"), None, 200);
        assert_eq!(status["status"], "claimed");
        assert_eq!(status["claimant"], pubkey(2));
        assert_eq!(status["generation"], successor["generation"]);
        let intake = p.check(2, "GET", &format!("{TASK}/intake"), None, 200);
        assert_eq!(intake["claim_id"], successor["claim_id"]);
    };
    let reject = || {
        let error = p.check(2, "POST", &submit, Some(detached.clone()), 409);
        assert_eq!(error["error"], "legacy review requires a new artifact head");
        p.check(2, "GET", &missing, None, 404);
        current_lease();
    };
    let effective = format!("{TASK}/revision/effective");
    assert_eq!(successor["revision"], 2);
    reject();
    readiness(&p, &successor, "same-rejected-head", OLD_HEAD, 409);
    let proposal = p.check(
        1,
        "PATCH",
        "/nodes/reviewed",
        Some(json!({
            "revision":2,"document":{"artifact_head":HEAD},
        })),
        200,
    );
    assert_eq!(proposal["pending_revision"]["revision"], 3);
    assert_eq!(p.check(2, "GET", &effective, None, 200)["revision"], 2);
    reject();
    let mut wrong_token = detached.clone();
    wrong_token["token"] = lease["token"].clone();
    assert_eq!(
        p.check(2, "POST", &submit, Some(wrong_token), 409)["error"],
        "lease is no longer current"
    );

    let mut replacement = detached.clone();
    replacement["revision"] = json!(3);
    replacement["operation_id"] = json!("replacement-submit");
    replacement["artifact_head"] = json!(HEAD);
    let replacement_receipt = format!("{TASK}/detached-review/receipts/replacement-submit");
    p.check(2, "POST", &submit, Some(replacement.clone()), 409);
    p.check(2, "GET", &replacement_receipt, None, 404);

    let ack = json!({"revision":3,"token":successor["token"]});
    p.check(6, "POST", &format!("{TASK}/ack"), Some(ack.clone()), 409);
    let applied = p.check(2, "POST", &format!("{TASK}/ack"), Some(ack), 200);
    assert_eq!(applied["revision"], 3);
    assert_eq!(applied["pending_revision"], Value::Null);
    let acknowledged = p.check(2, "GET", &effective, None, 200);
    assert_eq!(acknowledged["revision"], 3);
    assert_eq!(acknowledged["author"], pubkey(1));
    assert_eq!(acknowledged["proposal_generation"], successor["generation"]);
    assert_eq!(acknowledged["task"]["document"]["artifact_head"], HEAD);
    reject();

    let competing = p.check(
        1,
        "PATCH",
        "/nodes/reviewed",
        Some(json!({"revision":3,"title":"Additional coordinator proposal"})),
        200,
    );
    assert_eq!(competing["pending_revision"]["revision"], 4);
    let blocked = p.check(2, "POST", &submit, Some(replacement.clone()), 409);
    assert_eq!(
        blocked["error"],
        "detached review ticket revision is no longer current"
    );
    p.check(2, "GET", &replacement_receipt, None, 404);
    current_lease();
    let withdrawn = p.check(
        1,
        "POST",
        &format!("{TASK}/withdraw"),
        Some(json!({"revision":4})),
        200,
    );
    assert_eq!(withdrawn["revision"], 3);
    assert_eq!(withdrawn["pending_revision"], Value::Null);
    current_lease();

    let accepted = p.check(2, "POST", &submit, Some(replacement.clone()), 200);
    assert_eq!(accepted["released"], true);
    assert_eq!(accepted["task_id"], "reviewed");
    assert_eq!(accepted["operation_id"], "replacement-submit");
    assert_eq!(accepted["claim_id"], successor["claim_id"]);
    assert_eq!(accepted["generation"], successor["generation"]);
    assert_eq!(accepted["owner"], pubkey(2));
    assert_eq!(accepted["revision"], 3);
    assert_eq!(accepted["artifact_head"], HEAD);
    assert_eq!(
        p.check(2, "POST", &submit, Some(replacement), 200),
        accepted
    );
    assert_eq!(p.check(2, "GET", &replacement_receipt, None, 200), accepted);
    p.check(2, "GET", &missing, None, 404);
    assert_eq!(
        p.check(
            2,
            "GET",
            &format!("{TASK}/detached-review/receipts/legacy-hold"),
            None,
            200
        ),
        receipt
    );
    let legacy = p.check(1, "GET", &path, None, 200);
    assert_eq!(legacy["disposition"], recorded["disposition"]);
    assert_eq!(legacy["consumed_at"], Value::Null);
}

#[test]
fn lifecycle_review_requires_current_evidence_for_each_criterion() {
    let p = setup();
    let route = "/rules/review-evidence/promote";
    let mut policy = json!({"expected_revision":0, "selector":{"ticket":"reviewed"},
        "lifecycle":{"review_criteria":["tests","behavior"]}});
    p.check(1, "POST", route, Some(policy.clone()), 201);
    let accepted = p.check(1, "POST", &format!("{TASK}/accept"), Some(json!({})), 200);
    let lease = claim(&p, 2, "claim");
    readiness(&p, &lease, "policy", HEAD, 200);
    let path = review_path("policy");
    let acquisition = acquire(
        &p,
        3,
        &path,
        acquire_input(&lease, HEAD, "policy-review", 900),
        200,
    );
    let mut disposition = review(&lease, HEAD, "accepted");
    disposition["review_generation"] = acquisition["review_generation"].clone();
    disposition["merge_commit"] = json!(MERGE);
    p.check(3, "POST", &path, Some(disposition.clone()), 409);
    disposition["policy_evidence"] = json!({
        "policy":accepted["admitted_policy"], "criteria":{"tests":"Run logs","behavior":"Verified behavior"}
    });
    let recorded = p.check(3, "POST", &path, Some(disposition.clone()), 200);
    assert_eq!(
        recorded["disposition"]["policy_evidence"],
        disposition["policy_evidence"]
    );
    let mut changed = disposition.clone();
    changed["policy_evidence"]["criteria"]["tests"] = json!("Different proof");
    p.check(3, "POST", &path, Some(changed), 409);
    assert_eq!(p.check(3, "POST", &path, Some(disposition), 200), recorded);
    policy["expected_revision"] = json!(1);
    p.check(1, "POST", route, Some(policy), 201);
    let current = p.check(
        1,
        "POST",
        &format!("{TASK}/accept"),
        Some(json!({
            "expected_policy":accepted["admitted_policy"]
        })),
        200,
    );
    p.check(
        2,
        "POST",
        &format!("{TASK}/complete"),
        Some(json!({"token":lease["token"]})),
        409,
    );
    p.check(
        1,
        "POST",
        "/rules/review-evidence/revoke",
        Some(json!({"expected_revision":2})),
        201,
    );
    p.check(
        2,
        "POST",
        &format!("{TASK}/complete"),
        Some(json!({"token":lease["token"]})),
        409,
    );
    assert!(
        p.check(
            1,
            "POST",
            &format!("{TASK}/accept"),
            Some(json!({
                "expected_policy":current["admitted_policy"]
            })),
            200
        )["admitted_policy"]
            .is_null()
    );
    p.check(
        2,
        "POST",
        &format!("{TASK}/complete"),
        Some(json!({"token":lease["token"]})),
        200,
    );
}

#[test]
fn owner_release_preserves_active_review_and_changes_requested() {
    let p = setup();
    let lease = claim(&p, 2, "claim");
    readiness(&p, &lease, "release-review", OLD_HEAD, 200);
    let path = review_path("release-review");
    let acquired = acquire(
        &p,
        3,
        &path,
        acquire_input(&lease, OLD_HEAD, "release-review", 4),
        200,
    );
    let route = format!("{TASK}/release");
    let input = json!({
        "token":lease["token"], "claim_id":lease["claim_id"], "generation":lease["generation"],
        "revision":lease["revision"], "operation_id":"review-release"
    });
    let assert_release_denied = || {
        let reply = p.check(2, "POST", &route, Some(input.clone()), 409);
        assert_eq!(reply["error"], "existing claim review controls this lease");
        p.check(2, "GET", &format!("{route}/review-release"), None, 404);
        assert_eq!(
            p.check(2, "GET", &format!("{TASK}/status"), None, 200)["generation"],
            lease["generation"]
        );
    };
    assert_release_denied();
    let mut rejection = review(&lease, OLD_HEAD, "changes_requested");
    rejection["review_generation"] = acquired["review_generation"].clone();
    let disposition = p.check(3, "POST", &path, Some(rejection), 200);
    assert_eq!(disposition["disposition"]["decision"], "changes_requested");
    std::thread::sleep(std::time::Duration::from_secs(5));
    assert_release_denied();
}
