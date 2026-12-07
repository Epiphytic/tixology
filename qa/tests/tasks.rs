mod common;

use common::{Project, pubkey};
use serde_json::{Value, json};
use std::{thread, time::Duration};

fn node(id: &str, path: &str) -> Value {
    json!({"id":id,"path":path,"title":id})
}

fn handoff(
    parent: &str,
    id: &str,
    path: &str,
    assignee: u8,
    grant: &str,
    parent_grant: &str,
) -> Value {
    json!({
        "parent_id":parent, "idempotency_key":format!("assign-{id}"),
        "task": node(id,path), "assignee":pubkey(assignee),
        "grants":[{"id":grant,"parent_id":parent_grant,"branch":path,"actions":["read","write","claim"]}]
    })
}

#[test]
fn three_agents_assign_subtasks_and_revoke_active_leases() {
    let p = Project::new();
    p.bootstrap();
    p.check(
        1,
        "POST",
        "/nodes",
        Some(node("parser", "/task/parser/")),
        201,
    );
    p.check(
        1,
        "POST",
        "/nodes",
        Some(node("csv-spec", "/spec/formats/csv/")),
        201,
    );
    let mut task = handoff(
        "parser",
        "csv",
        "/task/parser/csv/",
        2,
        "csv-work",
        "root-task",
    );
    task["grants"].as_array_mut().unwrap().push(json!({"id":"csv-context","parent_id":"root-spec","branch":"/spec/formats/csv/","actions":["read"]}));
    task["task"]["priority"] = json!(255);
    let assigned = p.check(1, "POST", "/tasks/handoff", Some(task), 201);
    assert_eq!(assigned["task"]["priority"], 255);
    p.check(2, "GET", "/nodes/csv-spec", None, 200);
    let mut nested = handoff(
        "csv",
        "quoting",
        "/task/parser/csv/quoting/",
        3,
        "quoting-work",
        "csv-work",
    );
    nested["grants"].as_array_mut().unwrap().push(json!({"id":"quoting-context","parent_id":"csv-context","branch":"/spec/","actions":["write"]}));
    p.check(2, "POST", "/tasks/handoff", Some(nested.clone()), 403);
    p.check(1, "GET", "/nodes/quoting", None, 404);
    nested["grants"][1]["branch"] = json!("/spec/formats/csv/");
    nested["grants"][1]["actions"] = json!(["read"]);
    p.check(2, "POST", "/tasks/handoff", Some(nested), 201);
    p.check(3, "GET", "/nodes/csv-spec", None, 200);
    let lease = p.check(
        3,
        "POST",
        "/tasks/quoting/claim",
        Some(json!({"lease_seconds":30})),
        200,
    );
    p.check(
        3,
        "POST",
        "/tasks/quoting/heartbeat",
        Some(json!({"lease_seconds":30,"token":lease["token"]})),
        200,
    );
    p.check(1, "POST", "/grants/csv-work/revoke", None, 200);
    let body = json!({"token":lease["token"]}).to_string();
    let path = "/tasks/quoting/complete";
    let header = p.signed(3, "POST", path, body.as_bytes());
    let (status, _) = p.send("POST", path, body.as_bytes(), Some(&header));
    assert!(matches!(status, 403 | 404));
}

#[test]
fn claim_race_has_one_winner_and_an_expired_token_cannot_complete() {
    let p = Project::new();
    p.bootstrap();
    p.check(1, "POST", "/nodes", Some(node("race", "/task/race/")), 201);
    p.check(1,"POST","/grants",Some(json!({"id":"racer","parent_id":"root-task","recipient":pubkey(2),"branch":"/task/race/","actions":["read","claim"]})),201);
    let start = std::sync::Barrier::new(8);
    let mut results = thread::scope(|scope| {
        let attempts: Vec<_> = (0..8)
            .map(|attempt| {
                let key = 1 + attempt % 2;
                let barrier = &start;
                let project = &p;
                scope.spawn(move || {
                    let target = "/tasks/race/claim";
                    let body = br#"{"lease_seconds":2}"#;
                    let header = project.signed(key, "POST", target, body);
                    barrier.wait();
                    (key, project.send("POST", target, body, Some(&header)))
                })
            })
            .collect();
        attempts
            .into_iter()
            .map(|t| t.join().unwrap())
            .collect::<Vec<_>>()
    });
    results.sort_by_key(|(_, r)| r.0);
    let [(winner, (200, lease)), others @ ..] = results.as_slice() else {
        panic!("unexpected claim results {results:?}")
    };
    assert!(
        others.iter().all(|(_, (status, _))| *status == 409),
        "{others:?}"
    );
    let lease: Value = serde_json::from_str(lease).unwrap();
    thread::sleep(Duration::from_millis(2100));
    let successor = if *winner == 1 { 2 } else { 1 };
    let active = p.check(
        successor,
        "POST",
        "/tasks/race/claim",
        Some(json!({"lease_seconds":30})),
        200,
    );
    assert_ne!(lease["token"], active["token"]);
    let stale = json!({"token":lease["token"]}).to_string();
    let target = "/tasks/race/complete";
    let header = p.signed(*winner, "POST", target, stale.as_bytes());
    assert!(matches!(
        p.send("POST", target, stale.as_bytes(), Some(&header)).0,
        403 | 409
    ));
    p.check(
        successor,
        "POST",
        target,
        Some(json!({"token":active["token"]})),
        200,
    );
}

#[test]
fn task_priority_is_numeric_versioned_metadata() {
    let p = Project::new();
    p.bootstrap();
    let mut task = node("default", "/task/default/");
    task["document"] = json!({"priority": 4});
    let created = p.check(1, "POST", "/nodes", Some(task), 201);
    assert_eq!(created["priority"], 100);
    assert_eq!(created["document"]["priority"], 4);

    for value in [json!(-1), json!(256), json!(1.5), json!("100"), Value::Null] {
        let mut invalid = node("invalid", "/task/invalid/");
        invalid["priority"] = value.clone();
        p.check(1, "POST", "/nodes", Some(invalid), 400);
        p.check(
            1,
            "PATCH",
            "/nodes/default",
            Some(json!({"expected_version": 1, "priority": &value})),
            400,
        );
        assert_eq!(
            p.check(1, "GET", "/nodes/invalid", None, 404)["error"],
            "node not found",
            "{value}"
        );
    }
    let updated = p.check(
        1,
        "PATCH",
        "/nodes/default",
        Some(json!({"expected_version": 1, "priority": 0})),
        200,
    );
    assert_eq!(updated["priority"], 0);
    assert_eq!(updated["version"], 2);
    assert_eq!(updated["document"]["priority"], 4);
    p.check(
        1,
        "PATCH",
        "/nodes/default",
        Some(json!({"expected_version": 1, "priority": 255})),
        409,
    );
    let read = p.check(1, "GET", "/nodes/default", None, 200);
    assert_eq!(read["priority"], 0);
}

#[test]
fn task_priority_ranks_only_eligible_tasks_and_preserves_resume() {
    let p = Project::new();
    p.bootstrap();
    for (id, path, priority) in [
        ("default", "/task/a/default/", 100),
        ("tie-first", "/task/a/tie/", 200),
        ("tie-last", "/task/z/tie/", 200),
        ("highest", "/task/z/highest/", 253),
        ("blocked", "/task/z/blocked/", 254),
        ("unreadable", "/task/hidden/", 255),
    ] {
        let mut body = node(id, path);
        body["priority"] = json!(priority);
        p.check(1, "POST", "/nodes", Some(body), 201);
    }
    for branch in ["a", "z"] {
        p.check(
            1,
            "POST",
            "/grants",
            Some(json!({
                "id": branch, "parent_id": "root-task", "recipient": pubkey(2),
                "branch": format!("/task/{branch}/"), "actions": ["read","claim"]
            })),
            201,
        );
    }
    p.check(
        1,
        "POST",
        "/edges",
        Some(json!({"from_id": "blocked", "to_id": "default", "kind": "depends_on"})),
        201,
    );
    let ready = p.check(2, "GET", "/tasks/ready", None, 200);
    let ids: Vec<_> = ready
        .as_array()
        .unwrap()
        .iter()
        .map(|task| task["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["highest", "tie-first", "tie-last", "default"]);
    let after = p.check(2, "GET", "/tasks/ready?after=/task/a/tie/", None, 200);
    assert_eq!(after.as_array().unwrap().len(), 2);
    assert_eq!(after[0]["id"], "tie-last");
    assert_eq!(after[1]["id"], "default");

    let seek = p.check(2, "GET", "/tasks/ready?after=/task/a/absent/", None, 200);
    assert_eq!(seek, ready);

    let body = json!({"lease_seconds":30});
    let lease = p.check(2, "POST", "/tasks/claim-next", Some(body.clone()), 200);
    assert_eq!(lease["task"]["id"], "highest");
    assert_eq!(lease["task"]["priority"], 253);
    let mut newer = node("new-high", "/task/a/new-high/");
    newer["priority"] = json!(255);
    p.check(1, "POST", "/nodes", Some(newer), 201);
    p.check(
        2,
        "PATCH",
        "/nodes/highest",
        Some(json!({"expected_version": 1, "priority": 0})),
        403,
    );
    p.check(
        1,
        "PATCH",
        "/nodes/highest",
        Some(json!({"expected_version": 1, "priority": 0})),
        200,
    );
    let resumed = p.check(2, "POST", "/tasks/claim-next", Some(body), 200);
    assert_eq!(resumed["task"]["id"], "highest");
    assert_eq!(resumed["task"]["priority"], 0);
    assert_eq!(resumed["revision"], lease["revision"]);
    assert_eq!(resumed["token"], lease["token"]);
    assert_eq!(resumed["expires_at"], lease["expires_at"]);
    assert_eq!(resumed["resumed"], true);
}

#[test]
fn priority_update_waits_for_a_pending_work_revision() {
    let p = Project::new();
    p.bootstrap();
    p.check(1, "POST", "/nodes", Some(node("work", "/task/work/")), 201);
    p.check(
        1,
        "POST",
        "/grants",
        Some(
            json!({"id":"writer","parent_id":"root-task","recipient":pubkey(2),
            "branch":"/task/work/","actions":["read","claim"]}),
        ),
        201,
    );
    let lease = p.check(
        2,
        "POST",
        "/tasks/work/claim",
        Some(json!({"lease_seconds":30})),
        200,
    );
    let proposal = p.check(
        1,
        "PATCH",
        "/nodes/work",
        Some(json!({"revision":lease["revision"],"title":"Pending title"})),
        200,
    );
    p.check(
        1,
        "PATCH",
        "/nodes/work",
        Some(json!({"expected_version":1,"priority":200})),
        409,
    );
    p.check(
        2,
        "POST",
        "/tasks/work/ack",
        Some(json!({"revision":proposal["pending_revision"]["revision"],"token":lease["token"]})),
        200,
    );
    let updated = p.check(
        1,
        "PATCH",
        "/nodes/work",
        Some(json!({"expected_version":2,"priority":200})),
        200,
    );
    assert_eq!(updated["title"], "Pending title");
    assert_eq!(updated["priority"], 200);
}
