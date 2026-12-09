mod common;

use common::{Project, pubkey};
use serde_json::{Value, json};
use std::time::Instant;

const SUMMARY: &str = "/tasks/queue-summary";

fn node(project: &Project, id: &str, path: &str) {
    project.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id": id, "path": path, "title": id})),
        201,
    );
}

fn summary(total: u64, completed: u64) -> Value {
    json!({
        "scope": "/task/",
        "total": total,
        "completed": completed,
        "remaining": total - completed,
    })
}

fn grant(project: &Project, issuer: u8, id: &str, parent: &str, recipient: u8, branch: &str) {
    project.check(
        issuer,
        "POST",
        "/grants",
        Some(json!({
            "id": id, "parent_id": parent, "recipient": pubkey(recipient),
            "branch": branch, "actions": ["read"], "delegable": true,
        })),
        201,
    );
}

#[test]
fn requires_current_task_root_read_even_when_scoped_grants_cover_every_existing_root() {
    let project = Project::new();
    project.bootstrap();
    node(&project, "first", "/task/first/");
    node(&project, "second", "/task/second/");

    assert_eq!(project.send("GET", SUMMARY, b"", None).0, 401);
    let denied = project.check(2, "GET", SUMMARY, None, 403);
    assert_eq!(denied.as_object().unwrap().len(), 1);
    assert!(denied["error"].is_string());
    grant(&project, 1, "first-read", "root-task", 2, "/task/first/");
    assert_eq!(
        project.check(2, "GET", "/nodes/first", None, 200)["id"],
        "first"
    );
    project.check(2, "GET", "/nodes/second", None, 404);
    assert_eq!(project.check(2, "GET", SUMMARY, None, 403), denied);
    grant(&project, 1, "second-read", "root-task", 2, "/task/second/");
    assert_eq!(project.check(2, "GET", SUMMARY, None, 403), denied);

    grant(&project, 1, "root-parent", "root-task", 3, "/task/");
    grant(&project, 3, "root-read", "root-parent", 2, "/task/");
    let authorization = project.signed(2, "GET", SUMMARY, b"");
    let (status, body) = project.send("GET", SUMMARY, b"", Some(&authorization));
    assert_eq!(status, 200);
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap(), summary(2, 0));
    project.check(1, "POST", "/grants/root-parent/revoke", None, 200);
    let (status, body) = project.send("GET", SUMMARY, b"", Some(&authorization));
    assert_eq!(status, 403);
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap(), denied);
    assert_eq!(
        project.check(2, "GET", "/nodes/second", None, 200)["id"],
        "second"
    );
    assert_eq!(project.check(1, "GET", SUMMARY, None, 200), summary(2, 0));
}

fn claim(project: &Project, task: &str) -> Value {
    project.check(
        1,
        "POST",
        &format!("/tasks/{task}/claim"),
        Some(json!({"lease_seconds": 900})),
        200,
    )
}

fn complete(project: &Project, task: &str, lease: &Value) {
    project.check(
        1,
        "POST",
        &format!("/tasks/{task}/complete"),
        Some(json!({"token": lease["token"]})),
        200,
    );
}

#[test]
fn counts_all_task_roots_and_nonterminal_states_even_when_ready_is_empty() {
    let project = Project::new();
    project.bootstrap();
    assert_eq!(project.check(1, "GET", SUMMARY, None, 200), summary(0, 0));
    project.check(1, "GET", &format!("{SUMMARY}?scope=/task/open/"), None, 404);
    project.check(1, "POST", SUMMARY, Some(json!({})), 404);
    for (id, path) in [
        ("open", "/task/open/"),
        ("done", "/task/open/done/"),
        ("claimed", "/task/claimed/"),
        ("held", "/task/held/"),
        ("reviewed", "/task/reviewed/"),
        ("other-tree", "/spec/other/"),
    ] {
        node(&project, id, path);
    }
    complete(&project, "done", &claim(&project, "done"));
    let claimed = claim(&project, "claimed");
    project.check(
        1,
        "POST",
        "/edges",
        Some(json!({"from_id": "open", "to_id": "claimed", "kind": "depends_on"})),
        201,
    );
    for (task, mode, expected, input) in [
        ("held", "hold", "held", json!({"next_owner": pubkey(1)})),
        (
            "reviewed",
            "submit",
            "awaiting_review",
            json!({"artifact_head": "a".repeat(40)}),
        ),
    ] {
        let lease = claim(&project, task);
        let mut handoff = input;
        handoff["token"] = lease["token"].clone();
        handoff["claim_id"] = lease["claim_id"].clone();
        handoff["generation"] = lease["generation"].clone();
        handoff["revision"] = lease["revision"].clone();
        handoff["operation_id"] = json!("handoff");
        handoff["evidence"] = json!("Local fixture");
        assert_eq!(
            project.check(
                1,
                "POST",
                &format!("/tasks/{task}/detached-review/{mode}"),
                Some(handoff),
                200,
            )["state"],
            expected,
        );
    }
    assert_eq!(
        project.check(1, "GET", "/tasks/ready", None, 200),
        json!([])
    );
    assert_eq!(project.check(1, "GET", SUMMARY, None, 200), summary(5, 1));
    complete(&project, "claimed", &claimed);
    complete(&project, "open", &claim(&project, "open"));
    assert_eq!(project.check(1, "GET", SUMMARY, None, 200), summary(5, 3));
}

#[test]
fn counts_imported_tasks_and_proves_completion_across_the_full_project() {
    let project = Project::new();
    project.bootstrap();
    node(&project, "native", "/task/native/");
    complete(&project, "native", &claim(&project, "native"));
    const IMPORT_LIMIT: usize = 512;
    let content = (0..IMPORT_LIMIT)
        .map(|i| {
            let mut issue =
                json!({"id": format!("fixture-{i}"), "title": "Imported", "status": "open"});
            if i != 0 {
                issue["status"] = json!("closed");
                issue["closed_at"] = json!("2026-01-01T00:00:00Z");
            }
            issue.to_string()
        })
        .collect::<Vec<_>>()
        .join("\n");
    project.check(
        1,
        "POST",
        "/imports",
        Some(json!({
            "destination": "/task/imported/", "source": "fixture", "format": "beads",
            "content": content,
        })),
        200,
    );
    assert_eq!(
        project.check(1, "GET", SUMMARY, None, 200),
        summary(513, 512)
    );
    let ready = project.check(1, "GET", "/tasks/ready", None, 200);
    let [open] = ready.as_array().unwrap().as_slice() else {
        panic!("expected exactly one open imported task");
    };
    let task = open["id"].as_str().unwrap();
    complete(&project, task, &claim(&project, task));
    let expected = summary(513, 513);
    let mut samples = [0; 10];
    for sample in &mut samples {
        let start = Instant::now();
        assert_eq!(project.check(1, "GET", SUMMARY, None, 200), expected);
        *sample = start.elapsed().as_micros();
    }
    samples.sort_unstable();
    println!(
        "scope=/task/ total=513 completed=513 remaining=0 signed_reads=10 median_us={}",
        (samples[4] + samples[5]) / 2
    );
}
