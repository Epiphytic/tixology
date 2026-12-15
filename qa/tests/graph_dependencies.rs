mod common;

use common::{Project, pubkey};
use serde_json::{Value, json};

fn create_task(p: &Project, id: &str, path: &str, document: Value) {
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({
            "id":id, "path":path, "title":id, "document":document,
        })),
        201,
    );
}

fn depends(p: &Project, from: &str, to: &str) {
    p.check(
        1,
        "POST",
        "/edges",
        Some(json!({
            "from_id":from, "to_id":to, "kind":"depends_on",
        })),
        201,
    );
}

fn inspect(p: &Project, actor: u8, request: Value, expected: u16) -> Value {
    p.check(
        actor,
        "POST",
        "/graph/dependencies",
        Some(request),
        expected,
    )
}

fn phase(p: &Project, id: &str, path: &str) {
    p.check(
        1,
        "POST",
        "/phases",
        Some(json!({"id":id,"path":path})),
        201,
    );
}

fn complete(p: &Project, id: &str) {
    let claim = p.check(
        1,
        "POST",
        &format!("/tasks/{id}/claim"),
        Some(json!({"lease_seconds":60})),
        200,
    );
    p.check(
        1,
        "POST",
        &format!("/tasks/{id}/complete"),
        Some(json!({
            "token":claim["token"],"revision":claim["revision"],
        })),
        200,
    );
}

#[test]
fn mixed_graph_reports_gates_reverse_links_risks_and_explicit_history() {
    let p = Project::new();
    p.bootstrap();
    phase(&p, "consumer", "/task/consumer/");
    phase(&p, "producer", "/task/producer/");
    create_task(
        &p,
        "root",
        "/task/consumer/root/",
        json!({"description":"root"}),
    );
    create_task(&p, "producer-task", "/task/producer/work/", json!({}));
    create_task(&p, "mid", "/task/mid/", json!({}));
    create_task(&p, "peer", "/task/peer/", json!({}));
    create_task(
        &p,
        "finished",
        "/task/finished/",
        json!({"outcome":"COMPLETED-PRIVATE-BODY"}),
    );
    for (phase_id, member) in [("consumer", "root"), ("producer", "producer-task")] {
        p.check(
            1,
            "POST",
            &format!("/phases/{phase_id}/accept"),
            Some(json!({"tasks":[member]})),
            200,
        );
    }
    complete(&p, "finished");
    depends(&p, "root", "mid");
    depends(&p, "peer", "mid");
    depends(&p, "mid", "finished");
    p.check(
        1,
        "POST",
        "/phases/consumer/prerequisites",
        Some(json!({"phase":"producer"})),
        201,
    );

    let input = json!({"task":"root","depth":2});
    let started = std::time::Instant::now();
    let summary = inspect(&p, 1, input.clone(), 200);
    println!("Mixed dependency graph page took {:?}", started.elapsed());
    assert_eq!(summary["version"], 1);
    let rows = summary["rows"].as_array().unwrap();
    assert!(rows.iter().any(|r| r["kind"] == "depends_on"
        && r["producer"]["id"] == "mid"
        && r["blocking"] == true));
    assert!(rows.iter().any(|r| r["kind"] == "inherited_phase_gate"
        && r["producer"]["id"] == "producer"
        && r["via"]["id"] == "consumer"
        && r["blocking"] == true
        && r["milestone"]["required"] == "verified_integration"));
    assert!(
        rows.iter()
            .any(|r| r["kind"] == "phase_member" && r["producer"]["id"] == "producer-task")
    );
    assert!(rows.iter().any(|r| r["kind"] == "shared_prerequisite"
        && r["producer"]["id"] == "peer"
        && r["via"]["id"] == "mid"
        && r["blocking"] == false));
    assert!(!summary.to_string().contains("finished"));
    assert!(!summary.to_string().contains("COMPLETED-PRIVATE-BODY"));
    assert_eq!(inspect(&p, 1, input.clone(), 200), summary);
    let reverse = inspect(
        &p,
        1,
        json!({"phase":"producer","direction":"downstream","depth":1}),
        200,
    );
    assert!(
        reverse["rows"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["consumer"]["id"] == "root")
    );
    assert!(
        reverse["rows"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["consumer"]["id"] == "consumer")
    );

    let explicit = inspect(
        &p,
        1,
        json!({"task":"root","depth":2,"include_completed":true}),
        200,
    );
    assert!(
        explicit["rows"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["producer"]["id"] == "finished"
                && r["producer"]["completed"] == true
                && r["blocking"] == false)
    );
    assert!(!explicit.to_string().contains("COMPLETED-PRIVATE-BODY"));
    inspect(&p, 1, json!({"task":"finished"}), 404);
    assert_eq!(
        inspect(
            &p,
            1,
            json!({"task":"finished","include_completed":true}),
            200
        )["target"]["completed"],
        true
    );

    let mut page = json!({"task":"root","depth":2,"limit":1});
    let mut combined = Vec::new();
    for _ in 0..rows.len() {
        let result = inspect(&p, 1, page.clone(), 200);
        combined.extend(result["rows"].as_array().unwrap().iter().cloned());
        page["cursor"] = result["next_cursor"].clone();
    }
    assert_eq!(&combined, rows);
    assert!(page["cursor"].is_null());
    let first = inspect(&p, 1, json!({"task":"root","depth":2,"limit":1}), 200);
    inspect(
        &p,
        1,
        json!({"task":"root","depth":1,"limit":1,"cursor":first["next_cursor"]}),
        409,
    );
    depends(&p, "root", "producer-task");
    inspect(
        &p,
        1,
        json!({"task":"root","depth":2,"limit":1,"cursor":first["next_cursor"]}),
        409,
    );
}

#[test]
fn hidden_dependencies_and_hidden_neighbors_do_not_change_a_scoped_page() {
    let p = Project::new();
    p.bootstrap();
    create_task(&p, "visible", "/task/visible/", json!({}));
    create_task(&p, "neighbor", "/task/visible/neighbor/", json!({}));
    depends(&p, "visible", "neighbor");
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({"id":"viewer","parent_id":"root-task",
        "recipient":pubkey(2),"branch":"/task/visible/","actions":["read"]})),
        201,
    );
    let query = json!({"task":"visible","direction":"both","depth":3,"limit":1});
    let before = inspect(&p, 2, query.clone(), 200);
    create_task(
        &p,
        "private",
        "/task/private/",
        json!({"description":"SECRET-TASK"}),
    );
    depends(&p, "visible", "private");
    create_task(&p, "private-link", "/task/private-link/", json!({}));
    depends(&p, "private", "private-link");
    depends(&p, "private", "neighbor");
    assert_eq!(inspect(&p, 2, query, 200), before);
    inspect(&p, 2, json!({"task":"private"}), 404);
    assert_eq!(before["visibility"], "scoped");
}

#[test]
fn reviewed_phase_override_releases_only_the_effective_gate() {
    let p = Project::new();
    p.bootstrap();
    phase(&p, "delivery", "/task/delivery/");
    phase(&p, "nested", "/task/delivery/nested/");
    phase(&p, "build", "/task/build/");
    create_task(&p, "work", "/task/delivery/nested/work/", json!({}));
    p.check(
        1,
        "POST",
        "/phases/delivery/accept",
        Some(json!({"tasks":["work"]})),
        200,
    );
    p.check(
        1,
        "POST",
        "/phases/delivery/prerequisites",
        Some(json!({"phase":"build"})),
        201,
    );
    p.check(
        1,
        "POST",
        "/phases/build/prerequisites",
        Some(json!({"phase":"delivery"})),
        409,
    );
    let revision = "a".repeat(40);
    p.check(1, "POST", "/phases/build/progress", Some(json!({
        "expected_revision":null,"revision":revision,"stage":"review_approved","evidence":"approved"
    })), 200);
    let query = json!({"phase":"nested","depth":1});
    let gate = |report: Value| {
        report["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["kind"] == "inherited_phase_gate")
            .unwrap()
            .clone()
    };
    let before = gate(inspect(&p, 1, query.clone(), 200));
    assert_eq!(before["blocking"], true);
    assert_eq!(before["milestone"]["required"], "verified_integration");
    p.check(
        1,
        "POST",
        "/phases/delivery/prerequisites/build/override",
        Some(json!({"revision":revision,"reason":"The reviewed contract is sufficient"})),
        200,
    );
    let after = gate(inspect(&p, 1, query, 200));
    assert_eq!(after["blocking"], false);
    assert_eq!(after["milestone"]["required"], "review_approved");
    assert_eq!(after["milestone"]["revision"], revision);
    let ready = p.check(1, "GET", "/tasks/ready", None, 200);
    assert!(
        ready
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"] == "work")
    );
}
