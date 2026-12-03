mod common;

use common::Project;
use oxrdfio::{RdfFormat, RdfParser};
use serde_json::{Value, json};
use std::collections::HashSet;

fn envelope(format: &str, destination: &str, source: &str, content: &str) -> Value {
    json!({ "destination": destination, "source": source, "format": format, "content":content })
}

#[test]
fn original_beads_release_is_an_idempotent_seven_issue_import() {
    let p = Project::new();
    p.bootstrap();
    let body = envelope(
        "beads",
        "/task/release/",
        "beads",
        include_str!("../fixtures/initial-issues.jsonl"),
    );
    for counts in [(7, 0, 0), (0, 0, 7)] {
        let report = p.check(1, "POST", "/imports", Some(body.clone()), 200);
        assert_eq!(
            (
                report["created"].as_u64().unwrap(),
                report["updated"].as_u64().unwrap(),
                report["skipped"].as_u64().unwrap()
            ),
            counts
        );
    }
    assert!(
        p.check(1, "GET", "/tasks/ready", None, 200)
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn repository_graphs_round_trip_as_turtle() {
    let p = Project::new();
    p.bootstrap();
    for (source, content) in [
        (
            "vocabulary",
            include_str!("../../docs/ontology/vocabulary.ttl"),
        ),
        (
            "specification",
            include_str!("../../docs/ontology/specification.ttl"),
        ),
        ("history", include_str!("../../docs/ontology/history.ttl")),
    ] {
        let body = envelope("turtle", "/spec/repository/", source, content);
        let report = p.check(1, "POST", "/imports", Some(body), 200);
        assert_eq!(report["created"], 1);
        let route = "/exports/turtle";
        let body =
            json!({"mode":"import","destination":"/spec/repository/","source":source}).to_string();
        let header = p.signed(1, "POST", route, body.as_bytes());
        let (status, output) = p.send("POST", route, body.as_bytes(), Some(&header));
        assert_eq!(status, 200, "{output}");
        let graph = |s: &str| {
            RdfParser::from_format(RdfFormat::Turtle)
                .for_slice(s.as_bytes())
                .collect::<Result<HashSet<_>, _>>()
                .unwrap()
        };
        assert_eq!(graph(content), graph(&output));
    }
}

fn issue(id: &str, title: &str, when: &str) -> Value {
    json!({"id":id,"status":"open","title":title,"updated_at":when})
}

fn task_batch(records: Value, policy: Option<&str>, sync: bool) -> Value {
    let mut body = envelope("beads", "/task/import/", "board", &records.to_string());
    body["sync"] = sync.into();
    if let Some(policy) = policy {
        body["policy"] = policy.into();
    }
    body
}

#[test]
fn conflict_modes_and_sync_clocks_apply_to_the_whole_batch() {
    let p = Project::new();
    p.bootstrap();
    let older = "2026-01-01T00:00:00Z";
    let newer = "2026-01-02T00:00:00Z";
    let original = issue("a", "Original", older);
    let changed = issue("a", "Changed", newer);
    let extra = issue("b", "New issue", newer);
    let post = |records, policy, sync, status| {
        p.check(
            1,
            "POST",
            "/imports",
            Some(task_batch(records, policy, sync)),
            status,
        )
    };
    post(original.clone(), None, false, 200);
    post(json!([extra, changed]), None, false, 409);
    let result = post(json!([extra, changed]), Some("trust_tixology"), true, 200);
    assert_eq!(
        (result["created"].as_u64(), result["skipped"].as_u64()),
        (Some(1), Some(1))
    );
    assert_eq!(post(changed.clone(), None, true, 200)["updated"], 1);
    assert_eq!(
        post(original.clone(), Some("last_updated"), false, 200)["skipped"],
        1
    );
    let tied = issue("a", "Different title", "2026-01-02T01:00:00+01:00");
    post(tied, None, true, 409);
    let mut unknown = original.clone();
    unknown.as_object_mut().unwrap().remove("updated_at");
    post(unknown, Some("last_updated"), false, 409);
    assert_eq!(
        post(original.clone(), Some("trust_import"), false, 200)["updated"],
        1
    );
    assert_eq!(
        post(original, Some("conflict_on_change"), true, 200)["skipped"],
        1
    );
}

#[test]
fn dependency_access_is_checked_before_skip_and_again_after_revocation() {
    let p = Project::new();
    p.bootstrap();
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":"other","title":"External","path":"/task/outside/"})),
        201,
    );
    for (id, branch, actions) in [
        ("writer", "/task/import/", json!(["read", "write"])),
        ("reference", "/task/outside/", json!(["read"])),
    ] {
        p.check(1,"POST","/grants",Some(json!({"id":id,"recipient":common::pubkey(2),"parent_id":"root-task","branch":branch,"actions":actions})),201);
    }
    let mut linked = issue("issue", "Linked", "2026-01-01T00:00:00Z");
    linked["dependencies"] = json!([{"issue_id":"issue","depends_on_id":"other","type":"blocks"}]);
    let body = task_batch(linked.clone(), Some("trust_tixology"), false);
    p.check(2, "POST", "/imports", Some(body.clone()), 200);
    p.check(1, "POST", "/grants/reference/revoke", None, 200);
    let hidden = p.check(2, "POST", "/imports", Some(body), 404);
    linked["dependencies"][0]["depends_on_id"] = "absent".into();
    let missing = p.check(
        2,
        "POST",
        "/imports",
        Some(task_batch(linked, None, false)),
        404,
    );
    assert_eq!(hidden, missing);
    p.check(1, "POST", "/grants/writer/revoke", None, 200);
    p.check(
        2,
        "POST",
        "/imports",
        Some(task_batch(
            issue("new", "Denied", "2026-01-01T00:00:00Z"),
            None,
            false,
        )),
        403,
    );
}

#[test]
fn graph_identity_visibility_and_source_ownership() {
    let p = Project::new();
    p.bootstrap();
    let pid = p.0.rsplit('/').next().unwrap();
    let hidden = format!("urn:tixology:node:{pid}:hidden");
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":"hidden","title":"Hidden","path":"/spec/secret/"})),
        201,
    );
    let graph = format!(
        r#"<urn:s> <urn:p> _:x . _:x <urn:q> "label"@en .
<urn:s> <{hidden}> <urn:o> . <urn:s> <urn:q> "v"^^<{hidden}> ."#
    );
    let target = "/spec/public/";
    let upload = |key, source: &str, content: &str, policy: Option<&str>, status| {
        let mut body = envelope("turtle", target, source, content);
        if let Some(policy) = policy {
            body["policy"] = policy.into();
        }
        p.check(key, "POST", "/imports", Some(body), status)
    };
    for source in ["one", "two"] {
        assert_eq!(upload(1, source, &graph, None, 200)["created"], 1);
    }
    let equivalent = format!(
        r#"_:y <urn:q> "label"@en . <urn:s> <{hidden}> <urn:o> ; <urn:q> "v"^^<{hidden}> ; <urn:p> _:y ."#
    );
    assert_eq!(upload(1, "one", &equivalent, None, 200)["skipped"], 1);
    upload(
        1,
        "one",
        "<urn:a> <urn:p> <urn:o> .",
        Some("trust_import"),
        200,
    );
    p.check(1,"POST","/grants",Some(json!({"id":"public","recipient":common::pubkey(2),"parent_id":"root-spec","branch":target,"actions":["read","write"]})),201);
    let body = json!({"mode":"import","destination":target,"source":"two"}).to_string();
    let route = "/exports/turtle";
    for key in [1, 2] {
        let header = p.signed(key, "POST", route, body.as_bytes());
        let (status, text) = p.send("POST", route, body.as_bytes(), Some(&header));
        assert_eq!(status, 200, "{text}");
        assert!(text.contains("label"));
        assert_eq!(text.contains(&hidden), key == 1);
    }
    upload(2, "two", &graph, Some("trust_tixology"), 404);
    upload(
        1,
        "bad",
        &format!("<{hidden}> <urn:p> <urn:o> ."),
        None,
        403,
    );
    upload(
        1,
        "bad",
        "<urn:tixology:node:foreign:hidden> <urn:p> <urn:o> .",
        None,
        404,
    );
}

#[test]
fn leased_task_rejects_mixed_batch_changes_but_allows_replays() {
    let p = Project::new();
    p.bootstrap();
    let original = issue("a", "Original", "2026-01-01T00:00:00Z");
    let post = |records, policy, status| {
        p.check(
            1,
            "POST",
            "/imports",
            Some(task_batch(records, policy, false)),
            status,
        )
    };
    post(original.clone(), None, 200);
    let lease = p.check(
        1,
        "POST",
        "/tasks/claim-next",
        Some(json!({"lease_seconds":60})),
        200,
    );
    assert_eq!(post(original, None, 200)["skipped"], 1);
    let extra = issue("b", "New", "2026-01-02T00:00:00Z");
    let changed = issue("a", "Changed", "2026-01-02T00:00:00Z");
    post(json!([extra, changed]), Some("trust_import"), 409);
    assert_eq!(post(extra, None, 200)["created"], 1);
    let route = format!("/tasks/{}/complete", lease["task"]["id"].as_str().unwrap());
    p.check(
        1,
        "POST",
        &route,
        Some(json!({"token":lease["token"]})),
        200,
    );
    assert_eq!(post(changed, Some("last_updated"), 200)["skipped"], 1);
}

#[test]
fn changing_dependency_lists_updates_scheduler_readiness() {
    let p = Project::new();
    p.bootstrap();
    let old = "2026-01-01T00:00:00Z";
    let mut a = issue("a", "Prerequisite", old);
    let mut b = issue("b", "Blocked", old);
    let mut closed = issue("c", "Closed", old);
    closed["status"] = "closed".into();
    closed["closed_at"] = old.into();
    let mut d = issue("d", "Available", old);
    let edge = |from, to| json!([{"issue_id":from,"depends_on_id":to,"type":"blocks","metadata":{"note":"retain"}}]);
    b["dependencies"] = edge("b", "a");
    d["dependencies"] = edge("d", "c");
    let post = |records, policy, status| {
        p.check(
            1,
            "POST",
            "/imports",
            Some(task_batch(records, policy, false)),
            status,
        )
    };
    post(json!([b, d, a, closed]), None, 200);
    let ready = || {
        let v = p.check(1, "GET", "/tasks/ready", None, 200);
        v.as_array()
            .unwrap()
            .iter()
            .map(|t| t["title"].as_str().unwrap().to_string())
            .collect::<HashSet<_>>()
    };
    assert_eq!(
        ready(),
        ["Prerequisite".to_string(), "Available".to_string()].into()
    );
    b.as_object_mut().unwrap().remove("dependencies");
    assert_eq!(post(b.clone(), None, 200)["skipped"], 1);
    a["dependencies"] = edge("a", "b");
    post(a, Some("trust_import"), 409);
    b["dependencies"] = json!([]);
    assert_eq!(post(b, Some("trust_import"), 200)["updated"], 1);
    assert!(ready().contains("Blocked"));
}

#[test]
fn imports_racing_for_the_same_source_serialize() {
    let p = Project::new();
    p.bootstrap();
    let start = std::sync::Barrier::new(2);
    let mut reports = std::thread::scope(|scope| {
        let jobs: Vec<_> = (0..2)
            .map(|i| {
                let p = &p;
                let start = &start;
                scope.spawn(move || {
                    let graph = format!("<urn:s> <urn:p> <urn:o{i}> .");
                    let body = envelope("turtle", "/spec/race/", "doc", &graph).to_string();
                    let auth = p.signed(1, "POST", "/imports", body.as_bytes());
                    start.wait();
                    p.send("POST", "/imports", body.as_bytes(), Some(&auth)).0
                })
            })
            .collect();
        jobs.into_iter()
            .map(|j| j.join().unwrap())
            .collect::<Vec<_>>()
    });
    reports.sort();
    assert_eq!(reports, [200, 409]);
}
