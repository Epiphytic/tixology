mod common;

use common::{Project, pubkey};
use serde_json::{Value, json};
use std::{
    thread,
    time::{Duration, Instant},
};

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
    let assigned = p.check(2, "POST", "/tasks/handoff", Some(nested), 201);
    assert_eq!(assigned["task"]["priority"], 10);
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

fn signed_task_request(
    project: &Project,
    key: u8,
    method: &str,
    target: &str,
    body: &[u8],
) -> (u16, Value) {
    // Claim replies contain a bearer token. Keep the raw reply out of diagnostics.
    let header = project.signed(key, method, target, body);
    let (status, reply) = project.send(method, target, body, Some(&header));
    (status, serde_json::from_str(&reply).unwrap_or(Value::Null))
}

#[test]
fn claim_race_has_one_winner_while_its_lease_is_active() {
    let p = Project::new();
    p.bootstrap();
    p.check(1, "POST", "/nodes", Some(node("race", "/task/race/")), 201);
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id": "racer", "parent_id": "root-task", "recipient": pubkey(2),
            "branch": "/task/race/", "actions": ["read", "claim"]
        })),
        201,
    );

    let start = std::sync::Barrier::new(8);
    let evidence = thread::scope(|scope| {
        let attempts: Vec<_> = (0..8)
            .map(|attempt| {
                let key = 1 + attempt % 2;
                let barrier = &start;
                let project = &p;
                scope.spawn(move || {
                    let target = "/tasks/race/claim";
                    let body = br#"{"lease_seconds":300}"#;
                    let header = project.signed(key, "POST", target, body);
                    barrier.wait();
                    let (status, reply) = project.send("POST", target, body, Some(&header));
                    let reply: Value = serde_json::from_str(&reply).unwrap_or(Value::Null);
                    (
                        key,
                        status,
                        reply["generation"].as_str().map(str::to_owned),
                        reply["expires_at"].as_i64(),
                    )
                })
            })
            .collect();
        attempts
            .into_iter()
            .map(|attempt| attempt.join().unwrap())
            .collect::<Vec<_>>()
    });

    eprintln!("contention (signer, HTTP status, generation, expiry): {evidence:?}");
    let winners: Vec<_> = evidence.iter().filter(|entry| entry.1 == 200).collect();
    let [(winner, _, Some(generation), Some(expiry))] = winners.as_slice() else {
        panic!("expected one claim with generation and expiry: {evidence:?}");
    };
    assert_eq!(
        evidence.iter().filter(|entry| entry.1 == 409).count(),
        7,
        "{evidence:?}"
    );

    let (http, status) = signed_task_request(&p, 1, "GET", "/tasks/race/status", b"");
    assert_eq!(http, 200);
    assert_eq!(status["status"].as_str(), Some("claimed"));
    assert_eq!(status["claimant"].as_str(), Some(pubkey(*winner).as_str()));
    assert_eq!(status["generation"].as_str(), Some(generation.as_str()));
    assert_eq!(status["expires_at"].as_i64(), Some(*expiry));
}

#[test]
fn expired_claim_cannot_complete_before_or_after_reclaim() {
    let p = Project::new();
    p.bootstrap();
    p.check(
        1,
        "POST",
        "/nodes",
        Some(node("expiry", "/task/expiry/")),
        201,
    );
    let claim = "/tasks/expiry/claim";
    let status = "/tasks/expiry/status";
    let complete = "/tasks/expiry/complete";
    let (first_http, first) = signed_task_request(&p, 1, "POST", claim, br#"{"lease_seconds":2}"#);
    assert_eq!(first_http, 200);
    let first_generation = first["generation"]
        .as_str()
        .expect("first claim generation");
    let first_expiry = first["expires_at"].as_i64().expect("first claim expiry");
    let stale = json!({"token": first["token"].as_str().expect("first claim token")}).to_string();

    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let (http, current) = signed_task_request(&p, 1, "GET", status, b"");
        assert_eq!(http, 200);
        if current["status"] == "open" {
            assert!(
                current.get("generation").is_none(),
                "open status has a generation"
            );
            break;
        }
        assert_eq!(current["status"].as_str(), Some("claimed"));
        assert_eq!(current["generation"].as_str(), Some(first_generation));
        assert!(
            Instant::now() < deadline,
            "generation {first_generation} with expiry {first_expiry} did not return to open"
        );
        thread::sleep(Duration::from_millis(50));
    }

    let (expired_http, _) = signed_task_request(&p, 1, "POST", complete, stale.as_bytes());
    assert_eq!(expired_http, 409);

    let (next_http, next) = signed_task_request(&p, 1, "POST", claim, br#"{"lease_seconds":300}"#);
    assert_eq!(next_http, 200);
    let next_generation = next["generation"]
        .as_str()
        .expect("replacement claim generation");
    assert_ne!(first_generation, next_generation);
    let next_expiry = next["expires_at"]
        .as_i64()
        .expect("replacement claim expiry");
    assert!(next_expiry > first_expiry);

    // Reclaim as the same signer so claimant identity cannot account for the conflict.
    let (stale_http, _) = signed_task_request(&p, 1, "POST", complete, stale.as_bytes());
    assert_eq!(stale_http, 409);
    let current =
        json!({"token": next["token"].as_str().expect("replacement claim token")}).to_string();
    let (completed_http, _) = signed_task_request(&p, 1, "POST", complete, current.as_bytes());
    assert_eq!(completed_http, 200);
    let (http, completed) = signed_task_request(&p, 1, "GET", status, b"");
    assert_eq!(http, 200);
    assert_eq!(completed["status"].as_str(), Some("completed"));

    eprintln!(
        "expiry: claim {first_http} generation {first_generation} (expiry {first_expiry}), \
         status open, expired completion {expired_http}, reclaim {next_http} generation \
         {next_generation} (expiry {next_expiry}), stale completion {stale_http}, \
         current completion {completed_http}"
    );
}

#[test]
fn task_priority_is_numeric_versioned_metadata() {
    let p = Project::new();
    p.bootstrap();
    let mut task = node("default", "/task/default/");
    task["document"] = json!({"priority": 4});
    let created = p.check(1, "POST", "/nodes", Some(task), 201);
    assert_eq!(created["priority"], 10);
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
    p.check(
        1,
        "POST",
        "/edges",
        Some(json!({"from_id":"unreadable","to_id":"highest","kind":"depends_on"})),
        201,
    );
    let ready = p.check(2, "GET", "/tasks/ready", None, 200);
    let ids: Vec<_> = ready
        .as_array()
        .unwrap()
        .iter()
        .map(|task| task["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["default", "highest", "tie-first", "tie-last"]);
    let after = p.check(2, "GET", "/tasks/ready?after=/task/a/tie/", None, 200);
    assert_eq!(after.as_array().unwrap().len(), 1);
    assert_eq!(after[0]["id"], "tie-last");

    let seek = p.check(2, "GET", "/tasks/ready?after=/task/a/absent/", None, 200);
    assert_eq!(seek, ready);

    let explained = p.check(2, "GET", "/tasks/ready?explain=1", None, 200);
    let rank = &explained["tasks"][0]["explanation"];
    assert_eq!(rank["assigned_priority"], 100);
    assert_eq!(rank["effective_priority"], 254);
    assert_eq!(rank["downstream_count"], 1);

    p.check(
        1,
        "PATCH",
        "/nodes/blocked",
        Some(json!({"expected_version":1,"priority":10})),
        200,
    );
    assert_eq!(
        p.check(2, "GET", "/tasks/ready", None, 200)[0]["id"],
        "highest"
    );
    p.check(
        1,
        "PATCH",
        "/nodes/blocked",
        Some(json!({"expected_version":2,"priority":254})),
        200,
    );

    let body = json!({"lease_seconds":30});
    let lease = p.check(2, "POST", "/tasks/claim-next", Some(body.clone()), 200);
    assert_eq!(lease["task"]["id"], "default");
    assert_eq!(lease["task"]["priority"], 100);
    let mut newer = node("new-high", "/task/a/new-high/");
    newer["priority"] = json!(255);
    p.check(1, "POST", "/nodes", Some(newer), 201);
    p.check(
        2,
        "PATCH",
        "/nodes/default",
        Some(json!({"expected_version": 1, "priority": 0})),
        403,
    );
    p.check(
        1,
        "PATCH",
        "/nodes/default",
        Some(json!({"expected_version": 1, "priority": 0})),
        200,
    );
    let resumed = p.check(2, "POST", "/tasks/claim-next", Some(body), 200);
    assert_eq!(resumed["task"]["id"], "default");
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
