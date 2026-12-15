mod common;

use common::{Project, pubkey};
use serde_json::{Value, json};

fn node(project: &Project, id: &str, document: Value) {
    project.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":id,"path":format!("/task/{id}/"),"title":id,"document":document})),
        201,
    );
}

#[test]
fn graph_check_reads_current_and_hypothetical_graphs_without_consuming_the_event() {
    let p = Project::new();
    p.bootstrap();
    node(&p, "a", json!({}));
    node(&p, "b", json!({}));
    node(&p, "deferred", json!({"defer_until":"2099-12-31"}));
    p.check(
        1,
        "POST",
        "/edges",
        Some(json!({"from_id":"a","to_id":"b","kind":"depends_on"})),
        201,
    );
    let body =
        json!({"changes":[{"op":"add","kind":"depends_on","from":"b","to":"a"}]}).to_string();
    let auth = p.signed(1, "POST", "/graph/check", body.as_bytes());
    let (status, first) = p.send("POST", "/graph/check", body.as_bytes(), Some(&auth));
    assert_eq!(status, 200, "{first}");
    assert_eq!(
        p.send("POST", "/graph/check", body.as_bytes(), Some(&auth)),
        (200, first.clone())
    );
    let first: Value = serde_json::from_str(&first).unwrap();
    assert_eq!(first["version"], 1);
    assert_eq!(first["current"]["outcome"], "conditional");
    assert_eq!(first["proposed"]["outcome"], "infeasible");
    let report = first["proposed"]["findings"].as_array().unwrap();
    let a = report
        .iter()
        .find(|entry| entry["milestone"] == "task/a/completed")
        .unwrap();
    assert_eq!(a["outcome"], "infeasible");
    assert_eq!(
        a["witness"]["cycle"],
        json!(["task/a/completed", "task/b/completed", "task/a/completed"])
    );
    assert!(
        a["repair_options"]
            .as_array()
            .is_some_and(|options| !options.is_empty())
    );
    let deferred = report
        .iter()
        .find(|entry| entry["milestone"] == "task/deferred/completed")
        .unwrap();
    assert_eq!(deferred["outcome"], "conditional");
    assert_eq!(deferred["witness"]["assumptions"][0]["kind"], "deferred");
    assert_eq!(
        p.check(1, "POST", "/graph/check", Some(json!({})), 200)["current"],
        first["current"]
    );
    let claim = p.check(
        1,
        "POST",
        "/tasks/b/claim",
        Some(json!({"lease_seconds":60})),
        200,
    );
    p.check(
        1,
        "POST",
        "/tasks/b/complete",
        Some(json!({
            "token":claim["token"],"revision":claim["revision"]
        })),
        200,
    );
    let with_completed = p.check(
        1,
        "POST",
        "/graph/check",
        Some(json!({
            "changes":[{"op":"add","kind":"depends_on","from":"deferred","to":"b"}]
        })),
        200,
    );
    assert_eq!(with_completed["current"], with_completed["proposed"]);
    assert_eq!(with_completed["current"]["outcome"], "conditional");
}

#[test]
fn graph_check_scoped_view_is_identical_when_hidden_records_and_edges_change() {
    let p = Project::new();
    p.bootstrap();
    node(&p, "visible", json!({}));
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id":"viewer","parent_id":"root-task","recipient":pubkey(2),
            "branch":"/task/visible/","actions":["read"]
        })),
        201,
    );
    let request =
        br#"{"changes":[{"op":"add","kind":"depends_on","from":"visible","to":"private"}]}"#;
    let send = || {
        let auth = p.signed(2, "POST", "/graph/check", request);
        p.send("POST", "/graph/check", request, Some(&auth))
    };
    let (status, before) = send();
    assert_eq!(status, 200, "{before}");
    assert!(!before.contains("private") && !before.contains("visible"));
    let decoded: Value = serde_json::from_str(&before).unwrap();
    assert_eq!(decoded["current"]["outcome"], "unknown");
    assert_eq!(decoded["current"]["visibility"], "incomplete");
    node(&p, "private", json!({}));
    p.check(
        1,
        "POST",
        "/edges",
        Some(json!({"from_id":"visible","to_id":"private","kind":"depends_on"})),
        201,
    );
    assert_eq!(send(), (200, before));
    p.check(3, "POST", "/graph/check", Some(json!({})), 403);
}

#[test]
fn phase_review_and_merge_waits_can_be_distinguished_from_a_mixed_cycle() {
    let p = Project::new();
    p.bootstrap();
    for id in ["consumer", "producer"] {
        let path = format!("/task/{id}/");
        p.check(
            1,
            "POST",
            "/phases",
            Some(json!({"id":id,"path":path})),
            201,
        );
        let task = format!("{id}-task");
        p.check(
            1,
            "POST",
            "/nodes",
            Some(json!({"id":task,"path":format!("{path}{task}/"),"title":task})),
            201,
        );
        p.check(
            1,
            "POST",
            &format!("/phases/{id}/accept"),
            Some(json!({"tasks":[task]})),
            200,
        );
    }
    p.check(
        1,
        "POST",
        "/edges",
        Some(json!({
            "from_id":"producer-task","to_id":"consumer-task","kind":"depends_on"
        })),
        201,
    );
    let report = p.check(
        1,
        "POST",
        "/graph/check",
        Some(json!({
            "changes":[{"op":"add","kind":"phase_prerequisite","from":"consumer","to":"producer"}]
        })),
        200,
    );
    assert_eq!(report["current"]["outcome"], "conditional");
    let current = report["current"]["findings"].as_array().unwrap();
    let phase = current
        .iter()
        .find(|item| item["milestone"] == "phase/producer/verified")
        .unwrap();
    assert_eq!(
        phase["witness"]["assumptions"],
        json!([
            {"fact":"integration/phase/producer","kind":"external"},
            {"fact":"review/phase/producer","kind":"review"}
        ])
    );
    assert_eq!(report["proposed"]["outcome"], "infeasible");
    let proposed = report["proposed"]["findings"].as_array().unwrap();
    let goal = proposed
        .iter()
        .find(|item| item["milestone"] == "phase/producer/verified")
        .unwrap();
    assert_eq!(
        goal["witness"]["cycle"],
        json!([
            "phase/producer/verified",
            "task/producer-task/completed",
            "task/consumer-task/completed",
            "phase/producer/verified"
        ])
    );
}

#[test]
fn graph_check_reports_unknown_above_the_task_bound() {
    let p = Project::new();
    p.bootstrap();
    let import = |start, end| {
        let records: Vec<_> = (start..end)
            .map(|i| json!({"id":format!("i{i}"),"status":"open","title":"Fixture"}))
            .collect();
        p.check(
            1,
            "POST",
            "/imports",
            Some(json!({
                "format":"beads","destination":"/task/generated/","source":"graph-bound",
                "content":serde_json::to_string(&records).unwrap()
            })),
            200,
        );
    };
    import(0, 250);
    import(250, 500);
    p.check(
        1, "POST", "/imports", Some(json!({
            "format":"beads","destination":"/task/generated/","source":"graph-bound",
            "content":r#"{"id":"done","status":"closed","title":"Already done","closed_at":"2026-12-01T00:00:00Z"}"#
        })), 200,
    );
    let started = std::time::Instant::now();
    let at_limit = p.check(1, "POST", "/graph/check", Some(json!({})), 200);
    println!("500-task graph check took {:?}", started.elapsed());
    assert_eq!(at_limit["current"]["outcome"], "feasible");
    import(500, 501);
    let above_limit = p.check(1, "POST", "/graph/check", Some(json!({})), 200);
    assert_eq!(above_limit["current"]["outcome"], "unknown");
    assert_eq!(above_limit["current"]["reason"], "snapshot_limit");
    assert_eq!(above_limit["current"]["findings"], json!([]));
}

#[test]
fn signed_explanations_keep_cycles_and_valid_repairs_stable() {
    let p = Project::new();
    p.bootstrap();
    for id in ["a", "b", "c", "d", "independent"] {
        node(&p, id, json!({}));
    }
    for (from, to) in [("a", "b"), ("c", "d")] {
        p.check(
            1,
            "POST",
            "/edges",
            Some(json!({"from_id":from,"to_id":to,"kind":"depends_on"})),
            201,
        );
    }
    let edits = [
        json!({"op":"add","kind":"depends_on","from":"b","to":"a"}),
        json!({"op":"add","kind":"depends_on","from":"d","to":"c"}),
        json!({"op":"add","kind":"depends_on","from":"independent","to":"a"}),
    ];
    let proposed = p.check(
        1,
        "POST",
        "/graph/check",
        Some(json!({"changes":edits})),
        200,
    );
    assert_eq!(proposed["current"]["outcome"], "feasible");
    assert_eq!(proposed["proposed"]["outcome"], "infeasible");
    for order in [[0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]] {
        let changes = order.map(|index| &edits[index]);
        assert_eq!(
            p.check(
                1,
                "POST",
                "/graph/check",
                Some(json!({"changes":changes})),
                200
            ),
            proposed
        );
    }
    p.check(
        1,
        "POST",
        "/edges",
        Some(json!({"from_id":"b","to_id":"a","kind":"depends_on"})),
        409,
    );
    let repaired = p.check(
        1,
        "POST",
        "/graph/check",
        Some(json!({"changes":[
            edits[0], {"op":"remove","kind":"depends_on","from":"a","to":"b"}
        ]})),
        200,
    );
    assert_eq!(repaired["current"], proposed["current"]);
    assert_eq!(repaired["proposed"]["outcome"], "feasible");
}

fn shared_outcome(initial: &str, external: &str, unknown: &str, rules: &str) -> &'static str {
    include_str!("../fixtures/graph-safety.tsv")
        .lines()
        .find_map(|line| {
            let cells = line.split('\t').collect::<Vec<_>>();
            match cells.as_slice() {
                ["a", i, e, u, r, expected]
                    if (*i, *e, *u, *r) == (initial, external, unknown, rules) =>
                {
                    Some(*expected)
                }
                _ => None,
            }
        })
        .expect("shared graph vector")
}

fn diagnostic_outcome<'a>(report: &'a Value, goal: &str) -> &'a str {
    assert_eq!(report["visibility"], "complete");
    assert_eq!(report["findings_truncated"], false);
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["milestone"] == goal)
        .map_or("feasible", |finding| finding["outcome"].as_str().unwrap())
}

#[test]
fn shared_cycle_vector_rejects_a_plan_without_partial_writes() {
    assert_eq!(shared_outcome("-", "-", "-", "a:b;b:a"), "infeasible");
    let p = Project::new();
    p.bootstrap();
    let mut plan = json!({
        "version":1, "operation_key":"safety-cycle",
        "phase":{"id":"safety-cycle","path":"/task/safety-cycle/"},
        "tasks":[{"local_id":"a","title":"First"},{"local_id":"b","title":"Second"}],
        "relationships":[{"from":"a","kind":"depends_on","to":{"local":"b"}}]
    });
    let preview = p.check(1, "POST", "/phases/plan/preview", Some(plan.clone()), 200);
    plan["relationships"]
        .as_array_mut()
        .unwrap()
        .push(json!({"from":"b","kind":"depends_on","to":{"local":"a"}}));
    p.check(1, "POST", "/phases/plan/preview", Some(plan.clone()), 409);
    plan["expected_digest"] = preview["digest"].clone();
    p.check(1, "POST", "/phases/plan", Some(plan.clone()), 409);
    p.check(1, "GET", "/phases/safety-cycle", None, 404);
    for id in preview["task_ids"].as_object().unwrap().values() {
        p.check(
            1,
            "GET",
            &format!("/nodes/{}", id.as_str().unwrap()),
            None,
            404,
        );
    }
    plan["relationships"].as_array_mut().unwrap().pop();
    assert_eq!(p.check(1, "POST", "/phases/plan", Some(plan), 201), preview);
}

#[test]
fn shared_external_vector_projects_plan_and_timed_deferral_without_a_graph_edit() {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    let p = Project::new();
    p.bootstrap();
    node(&p, "x", json!({}));
    node(&p, "y", json!({}));
    let lease = p.check(
        1,
        "POST",
        "/tasks/x/claim",
        Some(json!({"lease_seconds":60})),
        200,
    );
    p.check(
        1,
        "POST",
        "/tasks/x/complete",
        Some(json!({"token":lease["token"],"revision":lease["revision"]})),
        200,
    );
    let x = p.check(1, "GET", "/nodes/x", None, 200);
    let mut plan = json!({
        "version":1, "operation_key":"safety-wait",
        "phase":{"id":"safety-wait","path":"/task/safety-wait/"},
        "tasks":[{"local_id":"a","title":"Goal"},{"local_id":"b","title":"Done prerequisite"},
                 {"local_id":"c","title":"Waiting prerequisite"}],
        "relationships":[
            {"from":"a","kind":"depends_on","to":{"local":"b"}},
            {"from":"a","kind":"depends_on","to":{"local":"c"}},
            {"from":"b","kind":"depends_on","to":{"ticket":"x","expected_version":x["version"]}},
            {"from":"c","kind":"depends_on","to":{"ticket":"y","expected_version":1}}
        ]
    });
    let preview = p.check(1, "POST", "/phases/plan/preview", Some(plan.clone()), 200);
    plan["expected_digest"] = preview["digest"].clone();
    assert_eq!(p.check(1, "POST", "/phases/plan", Some(plan), 201), preview);
    let a = preview["task_ids"]["a"].as_str().unwrap();
    let goal = format!("task/{a}/completed");
    let now = || SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let until = now().as_secs() + 8;
    p.check(1,"POST","/tasks/y/defer",Some(json!({
        "until":until,"operation_key":"maintenance","expected_sequence":0,"reason":"Wait for maintenance"
    })),200);
    let graph = || p.check(1, "POST", "/graph/check", Some(json!({})), 200)["current"].clone();
    let edges = || {
        p.check(
            1,
            "POST",
            "/graph/dependencies",
            Some(json!({"task":a,"depth":4,"include_completed":true})),
            200,
        )["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| json!([row["kind"], row["consumer"]["id"], row["producer"]["id"]]))
            .collect::<Vec<_>>()
    };
    let before = graph();
    assert_eq!(
        diagnostic_outcome(&before, &goal),
        shared_outcome("x", "y", "z", "a:b,c;b:x;c:y")
    );
    let finding = before["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["milestone"] == goal)
        .unwrap();
    assert!(
        finding["witness"]["assumptions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|fact| fact["kind"] == "deferred")
    );
    let original_edges = edges();
    assert!(!original_edges.is_empty());
    let original = p.check(1, "GET", "/nodes/y", None, 200);
    std::thread::sleep(
        Duration::from_secs(until).saturating_sub(now()) + Duration::from_millis(150),
    );
    assert_eq!(diagnostic_outcome(&graph(), &goal), "feasible");
    assert_eq!(edges(), original_edges);
    assert_eq!(p.check(1, "GET", "/nodes/y", None, 200), original);
}
