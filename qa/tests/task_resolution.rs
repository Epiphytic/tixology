mod common;

use common::{Project, pubkey};
use serde_json::{Value, json};

fn node(p: &Project, id: &str) {
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({
            "id":id,"path":format!("/task/{id}/"),"title":id
        })),
        201,
    );
}

fn resolve(p: &Project, id: &str, outcome: &str, target: Option<&str>, status: u16) -> Value {
    p.check(
        1,
        "POST",
        &format!("/tasks/{id}/resolve"),
        Some(json!({
            "outcome":outcome,"target":target,"expected_version":1,
            "reason":"Reviewed resolution","evidence":["urn:fixture:evidence"]
        })),
        status,
    )
}

fn view(p: &Project, actor: u8, id: &str) -> Value {
    p.check(actor, "GET", &format!("/tasks/{id}/resolution"), None, 200)
}

#[test]
fn unresolved_replacement_does_not_satisfy_dependencies_and_reopen_recovers_work() {
    let p = Project::new();
    p.bootstrap();
    for id in ["original", "replacement", "consumer"] {
        node(&p, id);
    }
    p.check(
        1,
        "POST",
        "/edges",
        Some(json!({"from_id":"consumer","to_id":"original","kind":"depends_on"})),
        201,
    );

    let result = resolve(&p, "original", "duplicate", Some("replacement"), 200);
    assert_eq!(result["current"]["outcome"], "duplicate");
    assert_eq!(result["canonical"], "replacement");
    assert_eq!(
        view(&p, 1, "replacement")["reverse"][0]["task_id"],
        "original"
    );
    let ready = p.check(1, "GET", "/tasks/ready", None, 200);
    assert!(
        !ready
            .as_array()
            .unwrap()
            .iter()
            .any(|node| node["id"] == "original" || node["id"] == "consumer")
    );
    let list = p.check(1, "POST", "/tasks/list", Some(json!({})), 200);
    assert!(!list.to_string().contains("original"));
    assert_eq!(
        p.check(1, "GET", "/tasks/queue-summary", None, 200)["remaining"],
        2
    );
    p.check(
        1,
        "POST",
        "/tasks/original/claim",
        Some(json!({"lease_seconds":60})),
        409,
    );

    let other = p.check(
        1,
        "POST",
        "/tasks/replacement/claim",
        Some(json!({"lease_seconds":60})),
        200,
    );
    p.check(
        1,
        "POST",
        "/tasks/replacement/complete",
        Some(json!({"token":other["token"]})),
        200,
    );
    p.check(
        1,
        "POST",
        "/tasks/consumer/claim",
        Some(json!({"lease_seconds":60})),
        409,
    );
    let reopened = p.check(1, "POST", "/tasks/original/resolve", Some(json!({
        "outcome":"reopened","expected_version":1,"expected_resolution":result["current"]["event_id"], "reason":"Restore the required work","evidence":["urn:fixture:reopen"]
    })), 200);
    assert_eq!(
        view(&p, 1, "original")["history"].as_array().unwrap().len(),
        2
    );
    assert_eq!(view(&p, 1, "replacement")["reverse"], json!([]));
    let lease = p.check(
        1,
        "POST",
        "/tasks/original/claim",
        Some(json!({"lease_seconds":60})),
        200,
    );
    p.check(
        1,
        "POST",
        "/tasks/original/resolve",
        Some(json!({
            "outcome":"fixed","expected_version":1,"expected_resolution":reopened["history"][0]["event_id"],
            "revision":lease["revision"],
            "token":lease["token"],"reason":"Verified work","evidence":["urn:fixture:test"]
        })),
        200,
    );
    p.check(
        1,
        "POST",
        "/tasks/consumer/claim",
        Some(json!({"lease_seconds":60})),
        200,
    );
}

#[test]
fn resolution_chains_reject_transitive_cycles_and_hide_both_link_directions() {
    let p = Project::new();
    p.bootstrap();
    for id in ["a", "b", "c"] {
        node(&p, id);
    }
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id":"read-b","parent_id":"root-task","recipient":pubkey(2),
            "branch":"/task/b/","actions":["read"]
        })),
        201,
    );
    let before = view(&p, 2, "b");
    resolve(&p, "a", "duplicate", Some("b"), 200);
    resolve(&p, "b", "superseded", Some("c"), 200);
    assert_eq!(
        view(&p, 2, "b"),
        before,
        "neither hidden end affects scoped readback"
    );
    assert_eq!(view(&p, 1, "a")["canonical"], "c");
    resolve(&p, "c", "duplicate", Some("a"), 409);
    resolve(&p, "c", "duplicate", Some("c"), 400);
}

#[test]
fn reopening_recovers_an_accepted_phase_gate_without_counting_a_replacement_as_work() {
    let p = Project::new();
    p.bootstrap();
    p.check(
        1,
        "POST",
        "/phases",
        Some(json!({"id":"build","path":"/task/build/"})),
        201,
    );
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({
            "id":"work","path":"/task/build/work/","title":"Required work"
        })),
        201,
    );
    p.check(
        1,
        "POST",
        "/phases/build/accept",
        Some(json!({"tasks":["work"]})),
        200,
    );
    let resolved = resolve(&p, "work", "obsolete", None, 200);
    let planned = || p.check(1, "POST", "/graph/check", Some(json!({})), 200)["current"].clone();
    assert_eq!(planned()["outcome"], "infeasible");
    assert_eq!(
        planned()["findings"][0]["milestone"],
        "phase/build/verified"
    );
    assert_eq!(
        planned()["findings"][0]["witness"]["unreachable"],
        json!(["task/work/completed"])
    );
    assert_eq!(
        p.check(1, "GET", "/tasks/work/status", None, 200)["status"],
        "resolved"
    );
    let reopen = json!({
        "outcome":"reopened","expected_version":1,"expected_resolution":resolved["current"]["event_id"],
        "reason":"Reinstate accepted work","evidence":["urn:fixture:phase-review"]
    });
    let route = "/tasks/work/resolve";
    let body = reopen.to_string();
    let auth = p.signed(1, "POST", route, body.as_bytes());
    let first = p.send("POST", route, body.as_bytes(), Some(&auth));
    assert_eq!(first.0, 200, "{}", first.1);
    assert_eq!(p.send("POST", route, body.as_bytes(), Some(&auth)), first);
    assert_eq!(planned()["outcome"], "conditional");
    assert_eq!(
        p.check(1, "GET", "/tasks/work/status", None, 200)["status"],
        "open"
    );

    // A previous request cannot reapply its outcome after the event changes.
    resolve(&p, "work", "obsolete", None, 409);
    let lease = p.check(
        1,
        "POST",
        "/tasks/work/claim",
        Some(json!({"lease_seconds":60})),
        200,
    );
    p.check(
        1,
        "POST",
        "/tasks/work/complete",
        Some(json!({"token":lease["token"]})),
        200,
    );
    assert_eq!(
        planned()["outcome"],
        "conditional",
        "verified integration still requires evidence"
    );
}

#[test]
fn only_successful_completion_appears_in_the_completed_ticket_filter() {
    let p = Project::new();
    p.bootstrap();
    node(&p, "rejected");
    node(&p, "done");
    resolve(&p, "rejected", "rejected", None, 200);
    let lease = p.check(
        1,
        "POST",
        "/tasks/done/claim",
        Some(json!({"lease_seconds":60})),
        200,
    );
    p.check(
        1,
        "POST",
        "/tasks/done/complete",
        Some(json!({"token":lease["token"]})),
        200,
    );
    let fixed = resolve(&p, "done", "fixed", None, 200);
    assert_eq!(fixed["current"]["outcome"], "fixed");
    let list = |filter| {
        p.check(1, "POST", "/tasks/list", Some(filter), 200)
            .to_string()
    };
    let done = list(json!({"completion":"completed"}));
    assert!(done.contains("done"));
    assert!(!done.contains("rejected"));
    let resolved = list(json!({"status":"resolved"}));
    assert!(resolved.contains("rejected"));
    assert!(!resolved.contains("done"));
}

#[test]
#[ignore = "run explicitly to profile the configured replacement-chain bound"]
fn resolution_chain_bound_profile() {
    let p = Project::new();
    p.bootstrap();
    for i in 0..=129 {
        node(&p, &format!("entry-{i}"));
    }
    let setup = std::time::Instant::now();
    for i in (0..128).rev() {
        resolve(
            &p,
            &format!("entry-{i}"),
            "duplicate",
            Some(&format!("entry-{}", i + 1)),
            200,
        );
    }
    let setup_time = setup.elapsed();
    let started = std::time::Instant::now();
    let report = view(&p, 1, "entry-0");
    println!(
        "128-link resolution read: {:?}; linked fixture setup: {setup_time:?}",
        started.elapsed()
    );
    assert_eq!(report["canonical"], "entry-128");
    resolve(&p, "entry-129", "superseded", Some("entry-0"), 409);
}

#[test]
fn search_and_previous_work_distinguish_unsuccessful_resolution_from_completion() {
    let p = Project::new();
    p.bootstrap();
    p.check(
        1,
        "POST",
        "/phases",
        Some(json!({"id":"classification","path":"/task/classification/"})),
        201,
    );
    for id in ["active", "success", "unsuccessful"] {
        p.check(1, "POST", "/nodes", Some(json!({
            "id":id,"path":format!("/task/classification/{id}/"),"title":format!("Resolutionfixture {id}")
        })), 201);
    }
    p.check(
        1,
        "POST",
        "/phases/classification/accept",
        Some(json!({"tasks":["active","success","unsuccessful"]})),
        200,
    );
    let lease = p.check(
        1,
        "POST",
        "/tasks/success/claim",
        Some(json!({"lease_seconds":60})),
        200,
    );
    p.check(
        1,
        "POST",
        "/tasks/success/complete",
        Some(json!({"token":lease["token"]})),
        200,
    );
    resolve(&p, "unsuccessful", "rejected", None, 200);
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id":"classification-read","parent_id":"root-task","recipient":pubkey(2),
            "branch":"/task/classification/","actions":["read"]
        })),
        201,
    );

    let lookup = |completion| {
        p.check(
            2,
            "POST",
            "/search",
            Some(json!({
                "query":"Resolutionfixture","mode":"unified","completion":completion
            })),
            200,
        )
    };
    let statuses = |items: &Value| {
        items
            .as_array()
            .unwrap()
            .iter()
            .filter(|item| item["kind"] == "ticket")
            .map(|item| {
                (
                    item["id"].as_str().unwrap().to_owned(),
                    item["status"].as_str().unwrap().to_owned(),
                )
            })
            .collect::<std::collections::BTreeMap<_, _>>()
    };
    assert_eq!(
        statuses(&lookup("unfinished")["hits"]),
        [("active".into(), "active".into())].into()
    );
    assert_eq!(
        statuses(&lookup("completed")["hits"]),
        [("success".into(), "completed".into())].into()
    );
    let all = [
        ("active".into(), "active".into()),
        ("success".into(), "completed".into()),
        ("unsuccessful".into(), "resolved".into()),
    ]
    .into();
    assert_eq!(statuses(&lookup("all")["hits"]), all);

    let previous = |kind, value| {
        p.check(
            2,
            "POST",
            "/search",
            Some(json!({
                "mode":"previous_work","selector":{"kind":kind,"value":value},"depth":1
            })),
            200,
        )
    };
    assert_eq!(statuses(&previous("phase", "classification")["items"]), all);
    assert_eq!(
        statuses(&previous("ticket", "unsuccessful")["items"]),
        [("unsuccessful".into(), "resolved".into())].into(),
    );
}

#[test]
fn reopen_requires_current_read_access_to_the_stored_replacement() {
    let p = Project::new();
    p.bootstrap();
    node(&p, "source");
    node(&p, "replacement");
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id":"source-write","parent_id":"root-task","recipient":pubkey(2),
            "branch":"/task/source/","actions":["read","write"]
        })),
        201,
    );
    let record = resolve(&p, "source", "duplicate", Some("replacement"), 200);
    let request = json!({
        "outcome":"reopened","expected_version":1,"expected_resolution":record["current"]["event_id"],
        "reason":"Restore the source","evidence":["urn:fixture:authorized-review"]
    });
    let denied = p.check(
        2,
        "POST",
        "/tasks/source/resolve",
        Some(request.clone()),
        404,
    );
    assert!(!denied.to_string().contains("replacement"));
    let hidden = view(&p, 2, "source");
    assert!(hidden["current"].is_null());
    assert_eq!(hidden["history"], json!([]));
    assert_eq!(
        p.check(2, "GET", "/tasks/source/status", None, 200)["status"],
        "resolved"
    );

    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id":"replacement-read","parent_id":"root-task","recipient":pubkey(2),
            "branch":"/task/replacement/","actions":["read"]
        })),
        201,
    );
    p.check(2, "POST", "/tasks/source/resolve", Some(request), 200);
    assert_eq!(
        p.check(2, "GET", "/tasks/source/status", None, 200)["status"],
        "open"
    );
}
