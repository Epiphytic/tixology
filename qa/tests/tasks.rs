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
    p.check(1, "POST", "/tasks/handoff", Some(task), 201);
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
