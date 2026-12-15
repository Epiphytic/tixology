mod common;
use common::Project;
use serde_json::json;

#[test]
fn lifecycle_admission_warns_on_submission() {
    let p = Project::new();
    p.bootstrap();
    p.check(
        1,
        "POST",
        "/rules/admission/promote",
        Some(json!({
            "expected_revision":0, "selector":{"ticket":"draft"},
            "lifecycle":{"admission_fields":["description"]}
        })),
        201,
    );
    let task = p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({
            "id":"draft", "path":"/task/draft/", "title":"Draft"
        })),
        201,
    );
    assert_eq!(task["policy_warnings"], json!(["missing_description"]));
    p.check(1, "POST", "/tasks/draft/accept", Some(json!({})), 409);
}

#[test]
fn lifecycle_claim_and_completion_use_current_signed_policy() {
    let p = Project::new();
    p.bootstrap();
    let url = "/rules/execution/promote";
    let mut rule = json!({
        "expected_revision":0, "selector":{"ticket":"work"},
        "lifecycle":{"prerequisite_tickets":["prepare"], "required_skills":["rust"],
                     "completion_outcomes":["fixed"]}
    });
    p.check(1, "POST", url, Some(rule.clone()), 201);
    for id in ["work", "prepare"] {
        p.check(
            1,
            "POST",
            "/nodes",
            Some(json!({
                "id":id, "path":format!("/task/{id}/"), "title":id
            })),
            201,
        );
    }
    let pin = p.check(1, "GET", "/tasks/work/policy", None, 200)["admitted_policy"].clone();
    let claim = Some(json!({"lease_seconds":300}));
    p.check(1, "POST", "/tasks/work/claim", claim.clone(), 409);
    let prep = p.check(1, "POST", "/tasks/prepare/claim", claim.clone(), 200);
    p.check(
        1,
        "POST",
        "/tasks/prepare/complete",
        Some(json!({"token":prep["token"]})),
        200,
    );
    p.check(1, "POST", "/tasks/work/claim", claim.clone(), 409);
    rule["expected_revision"] = json!(1);
    rule["lifecycle"]["qualified_principals"] = json!({"rust":[common::pubkey(1)]});
    p.check(1, "POST", url, Some(rule.clone()), 201);
    p.check(1, "POST", "/tasks/work/claim", claim.clone(), 409);
    let admission = p.check(
        1,
        "POST",
        "/tasks/work/accept",
        Some(json!({"expected_policy":pin})),
        200,
    );
    let lease = p.check(1, "POST", "/tasks/work/claim", claim, 200);
    rule["expected_revision"] = json!(2);
    p.check(1, "POST", url, Some(rule), 201);
    let finish = Some(json!({"token":lease["token"]}));
    p.check(1, "POST", "/tasks/work/complete", finish.clone(), 409);
    p.check(
        1,
        "POST",
        "/tasks/work/accept",
        Some(json!({"expected_policy":admission["admitted_policy"]})),
        200,
    );
    p.check(1, "POST", "/tasks/work/complete", finish, 200);
}

#[test]
fn solvable_admission_and_legacy_policy_retirement_leave_work_claimable() {
    let p = Project::new();
    p.bootstrap();
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({
            "id":"legacy", "path":"/task/legacy/", "title":"Legacy"
        })),
        201,
    );
    let lease = p.check(
        1,
        "POST",
        "/tasks/legacy/claim",
        Some(json!({"lease_seconds":300})),
        200,
    );
    p.check(
        1,
        "POST",
        "/rules/solvability/promote",
        Some(json!({
            "expected_revision":0, "selector":{"ticket":"legacy"},
            "lifecycle":{"require_solvability":true,"completion_outcomes":["obsolete"]}
        })),
        201,
    );
    let admission = p.check(1, "POST", "/tasks/legacy/accept", Some(json!({})), 200);
    let complete = Some(json!({"token":lease["token"]}));
    p.check(1, "POST", "/tasks/legacy/complete", complete.clone(), 409);
    p.check(
        1,
        "POST",
        "/rules/solvability/revoke",
        Some(json!({"expected_revision":1})),
        201,
    );
    p.check(1, "POST", "/tasks/legacy/complete", complete.clone(), 409);
    p.check(
        1,
        "POST",
        "/tasks/legacy/accept",
        Some(json!({"expected_policy":"stale"})),
        409,
    );
    p.check(
        1,
        "POST",
        "/tasks/legacy/accept",
        Some(json!({
            "expected_policy":admission["admitted_policy"]
        })),
        200,
    );
    p.check(1, "POST", "/tasks/legacy/complete", complete, 200);
}

#[test]
#[ignore = "profiles the signed claim queue at the matching-rule limit"]
fn profile_lifecycle_policy() {
    use std::time::Instant;

    let p = Project::new();
    p.bootstrap();
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({
            "id":"profile", "path":"/task/profile/", "title":"Profile",
            "document":{"description":"A complete draft"}
        })),
        201,
    );
    let mut previous = serde_json::Value::Null;
    for rules in 0..=257 {
        if rules > 0 {
            p.check(
                1,
                "POST",
                &format!("/rules/profile-{rules}/promote"),
                Some(json!({
                    "expected_revision":0, "selector":{"ticket":"profile"},
                    "lifecycle":{"admission_fields":["description"]}
                })),
                201,
            );
        }
        if rules == 257 {
            p.check(
                1,
                "POST",
                "/tasks/profile/accept",
                Some(json!({"expected_policy":previous})),
                409,
            );
            assert_eq!(p.check(1, "GET", "/tasks/ready", None, 200), json!([]));
        } else if [0, 1, 32, 256].contains(&rules) {
            previous = p.check(
                1,
                "POST",
                "/tasks/profile/accept",
                Some(json!({
                    "expected_policy":previous
                })),
                200,
            )["admitted_policy"]
                .clone();
            let mut samples = Vec::new();
            for _ in 0..9 {
                let start = Instant::now();
                assert_eq!(
                    p.check(1, "GET", "/tasks/ready", None, 200)[0]["id"],
                    "profile"
                );
                samples.push(start.elapsed());
            }
            samples.sort_unstable();
            println!(
                "matching_rules={rules} median_ms={:.2} max_ms={:.2}",
                samples[4].as_secs_f64() * 1000.0,
                samples[8].as_secs_f64() * 1000.0
            );
        }
    }
}

#[test]
fn lifecycle_phase_batch_and_handoff_keep_drafts_out_of_claims() {
    let p = Project::new();
    p.bootstrap();
    p.check(
        1,
        "POST",
        "/phases",
        Some(json!({"id":"phase","path":"/task/work-phase/"})),
        201,
    );
    p.check(
        1,
        "POST",
        "/rules/phase/promote",
        Some(json!({"expected_revision":0,
        "selector":{"phase":"phase"},"lifecycle":{"admission_fields":["description"]}})),
        201,
    );
    for (id, description) in [
        ("complete-draft", "Ready for review"),
        ("incomplete-draft", "  "),
    ] {
        p.check(
            1,
            "POST",
            "/nodes",
            Some(
                json!({"id":id,"title":id,"path":format!("/task/work-phase/{id}/"),
            "document":{"description":description}}),
            ),
            201,
        );
    }
    p.check(
        1,
        "POST",
        "/phases/phase/accept",
        Some(json!({"tasks":["complete-draft","incomplete-draft"]})),
        409,
    );
    assert_eq!(p.check(1, "GET", "/tasks/ready", None, 200), json!([]));
    assert!(
        p.check(1, "GET", "/tasks/complete-draft/policy", None, 200)["admitted_policy"].is_null()
    );
    p.check(
        1,
        "POST",
        "/tasks/incomplete-draft/force",
        Some(json!({"lease_seconds":30})),
        409,
    );
    let accepted = p.check(
        1,
        "POST",
        "/phases/phase/accept",
        Some(json!({"tasks":["complete-draft"]})),
        200,
    );
    assert_eq!(
        accepted["tasks"][0]["admitted_policy"],
        p.check(1, "GET", "/tasks/complete-draft/policy", None, 200)["admitted_policy"]
    );
    assert!(accepted["tasks"][0]["admitted_policy"].is_string());

    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":"parent","title":"Parent","path":"/task/parent/"})),
        201,
    );
    p.check(
        1,
        "POST",
        "/rules/handoff/promote",
        Some(json!({"expected_revision":0,
        "selector":{"ticket":"child"},"lifecycle":{"admission_fields":["description"]}})),
        201,
    );
    let handoff = p.check(
        1,
        "POST",
        "/tasks/handoff",
        Some(json!({
            "idempotency_key":"policy-handoff","parent_id":"parent","assignee":common::pubkey(2),
            "task":{"id":"child","title":"Child","path":"/task/parent/child/"},
            "grants":[{"id":"child-claim","parent_id":"root-task","branch":"/task/parent/child/",
                       "actions":["read","claim"]}]
        })),
        201,
    );
    assert_eq!(handoff["task"]["status"], "blocked");
    assert_eq!(handoff["task"]["policy_admission"], "pending");
    p.check(
        2,
        "POST",
        "/tasks/child/claim",
        Some(json!({"lease_seconds":30})),
        409,
    );
    assert!(
        p.check(
            2,
            "POST",
            "/tasks/claim-next",
            Some(json!({"lease_seconds":30})),
            200
        )
        .is_null()
    );
    p.check(2, "POST", "/tasks/child/accept", Some(json!({})), 403);
}
