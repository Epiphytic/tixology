mod common;

use common::{Project, pubkey};
use serde_json::{Value, json};

fn project() -> Project {
    // Keep concurrent first-use migrations within the signed fixture timeout.
    static BOOTSTRAP: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = BOOTSTRAP.lock().unwrap();
    let p = Project::new();
    p.bootstrap();
    p
}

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
fn graph_findings_continue_without_changing_visibility_or_global_verdict() {
    let p = project();
    for i in 0..65 {
        node(
            &p,
            &format!("wait-{i:02}"),
            json!({"defer_until":"2099-12-31"}),
        );
    }
    let first = p.check(1, "POST", "/graph/check", Some(json!({"changes":[]})), 200);
    let revision = first["findings_revision"].as_str().unwrap();
    let page = json!({"findings_offset":64,"changes":[],"expected_revision":revision});
    let second = p.check(1, "POST", "/graph/check", Some(page.clone()), 200);
    assert_eq!(first["current"]["findings"].as_array().unwrap().len(), 64);
    assert_eq!(first["current"]["next_findings_offset"], 64);
    assert_eq!(second["current"], second["proposed"]);
    assert_eq!(
        second["current"]["findings"][0]["milestone"],
        "task/wait-64/completed"
    );
    assert_eq!(second["current"]["findings_truncated"], false);
    assert_eq!(second["current"]["visibility"], "complete");
    let empty = p.check(
        1,
        "POST",
        "/graph/check",
        Some(json!({"findings_offset":65,"changes":[],"expected_revision":revision})),
        200,
    );
    assert_eq!(empty["current"]["findings"], json!([]));
    assert_eq!(empty["current"]["outcome"], "conditional");
    p.check(1,"POST","/grants",Some(json!({"id":"viewer","parent_id":"root-task","recipient":pubkey(2),"branch":"/task/wait-00/","actions":["read"]})),201);
    let scoped = p.check(2, "POST", "/graph/check", Some(page.clone()), 200);
    assert_eq!(scoped["current"]["visibility"], "incomplete");
    assert_eq!(scoped["current"]["findings"], json!([]));
    assert!(scoped["current"].get("next_findings_offset").is_none());
    assert!(scoped.get("findings_revision").is_none());
    p.check(
        1,
        "POST",
        "/graph/check",
        Some(json!({"findings_offset":64})),
        400,
    );
    p.check(
        1,
        "POST",
        "/graph/check",
        Some(json!({"findings_offset":64,"expected_revision":revision})),
        409,
    );
    node(&p, "later", json!({}));
    p.check(1, "POST", "/graph/check", Some(page), 409);
}

fn dependency_fixture() -> (Project, Value) {
    let p = project();
    for id in ["consumer", "old", "new", "other"] {
        node(&p, id, json!({}));
    }
    p.check(
        1,
        "POST",
        "/edges",
        Some(json!({"kind":"depends_on","from_id":"consumer","to_id":"old"})),
        201,
    );
    for (id, key, actions) in [
        ("suggest", 2, json!(["read", "suggest", "approve", "write"])),
        ("approve", 3, json!(["read", "approve"])),
        ("writer", 4, json!(["read", "write"])),
    ] {
        p.check(1,"POST","/grants",Some(json!({"id":id,"parent_id":"root-task","recipient":pubkey(key),"branch":"/task/","actions":actions})),201);
    }
    let changes = json!([{"op":"remove","kind":"depends_on","from":"consumer","to":"old"},{"op":"add","kind":"depends_on","from":"consumer","to":"new"}]);
    let preview = p.check(
        2,
        "POST",
        "/graph/check",
        Some(json!({"changes":changes})),
        200,
    );
    let revision = preview["dependency_revision"].as_str().expect("revision");
    (
        p,
        json!({"kind":"dependency_edit","changes":changes,"expected_revision":revision}),
    )
}

#[test]
fn dependency_edit_requires_independent_writer_and_returns_immutable_receipt() {
    let (p, change) = dependency_fixture();
    let mut substituted = change.clone();
    substituted["changes"][1]["to"] = json!("other");
    p.check(2, "POST", "/proposals", Some(substituted), 409);
    let result = p.check(2, "POST", "/proposals", Some(change), 201);
    assert_eq!(result["before"]["dependencies"], json!(["old"]));
    let path = format!("/proposals/{}/approve", result["id"].as_str().unwrap());
    p.check(2, "POST", &path, None, 403);
    p.check(3, "POST", &path, None, 403);
    p.check(4, "POST", &path, None, 403);
    p.check(1,"POST","/grants",Some(json!({"id":"branch-reader","parent_id":"root-task","recipient":pubkey(5),"branch":"/task/consumer/","actions":["read","approve","write"]})),201);
    p.check(5, "POST", &path, None, 404);
    let proposal = path.strip_suffix("/approve").unwrap();
    assert_eq!(p.check(1, "GET", proposal, None, 200)["outcome"], "pending");
    let receipt = p.check(1, "POST", &path, None, 200);
    assert_eq!(receipt["outcome"], "approved");
    assert_eq!(receipt["proposer"], pubkey(2));
    assert_eq!(receipt["reviewer"], pubkey(1));
    assert_eq!(
        p.check(1, "GET", "/history/proposals/outcomes", None, 200)["proposals"],
        json!([receipt])
    );
    assert_eq!(
        p.check(1, "GET", "/nodes/consumer", None, 200)["version"],
        2
    );
    assert_eq!(
        receipt["resulting_revisions"][0]["dependencies"],
        json!(["new"])
    );
    assert_eq!(receipt["resulting_revisions"][0]["version"], 2);
    assert_eq!(p.check(1, "POST", &path, None, 200), receipt);
    p.check(
        1,
        "POST",
        "/edges",
        Some(json!({"kind":"depends_on","from_id":"consumer","to_id":"old"})),
        201,
    );
    p.check(
        1,
        "POST",
        "/edges",
        Some(json!({"kind":"depends_on","from_id":"consumer","to_id":"new"})),
        409,
    );
}

#[test]
fn dependency_edit_rejects_stale_topology_or_leased_consumer() {
    let (p, change) = dependency_fixture();
    let result = p.check(2, "POST", "/proposals", Some(change), 201);
    let path = format!("/proposals/{}/approve", result["id"].as_str().unwrap());
    p.check(
        1,
        "POST",
        "/edges",
        Some(json!({"kind":"depends_on","from_id":"consumer","to_id":"other"})),
        201,
    );
    assert_eq!(p.check(1, "POST", &path, None, 200)["outcome"], "stale");
    p.check(
        1,
        "POST",
        "/edges",
        Some(json!({"kind":"depends_on","from_id":"consumer","to_id":"old"})),
        409,
    );
    let changes = json!([{"op":"add","kind":"depends_on","from":"new","to":"old"}]);
    let preview = p.check(
        2,
        "POST",
        "/graph/check",
        Some(json!({"changes":changes})),
        200,
    );
    let suggestion = json!({"kind":"dependency_edit","changes":changes,"expected_revision":preview["dependency_revision"]});
    let result = p.check(2, "POST", "/proposals", Some(suggestion), 201);
    let path = format!("/proposals/{}/approve", result["id"].as_str().unwrap());
    p.check(
        1,
        "POST",
        "/tasks/new/claim",
        Some(json!({"lease_seconds":60})),
        200,
    );
    assert_eq!(p.check(1, "POST", &path, None, 200)["outcome"], "stale");
    let leased = p.check(
        2,
        "POST",
        "/graph/check",
        Some(json!({"changes":changes})),
        200,
    );
    assert!(leased.get("dependency_revision").is_none());
}

#[test]
fn dependency_edits_hide_non_task_consumers_and_reject_cycles() {
    let (p, mut change) = dependency_fixture();
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":"hidden","title":"hidden","path":"/spec/hidden/"})),
        201,
    );
    for from in ["unknown", "hidden"] {
        change["changes"] = json!([{"op":"add","kind":"depends_on","from":from,"to":"new"}]);
        p.check(2, "POST", "/proposals", Some(change.clone()), 404);
    }
    let changes = json!([{"op":"add","kind":"depends_on","from":"old","to":"consumer"}]);
    let preview = p.check(
        2,
        "POST",
        "/graph/check",
        Some(json!({"changes":changes})),
        200,
    );
    assert!(preview.get("dependency_revision").is_none());
    p.check(
        2,
        "POST",
        "/proposals",
        Some(
            json!({"kind":"dependency_edit","changes":changes,"expected_revision":"a".repeat(64)}),
        ),
        409,
    );
    for (op, to) in [("add", "old"), ("remove", "new")] {
        let report = p.check(
            2,
            "POST",
            "/graph/check",
            Some(json!({"changes":[{"op":op,"kind":"depends_on","from":"consumer","to":to}]})),
            200,
        );
        assert!(report.get("dependency_revision").is_none());
    }
}
