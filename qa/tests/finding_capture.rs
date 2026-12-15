mod common;

use common::{Project, pubkey};
use serde_json::{Value, json};

fn setup() -> Project {
    let p = Project::new();
    p.bootstrap();
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({
            "id":"parent","path":"/task/parent/","title":"Parent","priority":35
        })),
        201,
    );
    p
}

fn capture(p: &Project, actor: u8, route: &str, body: &Value, status: u16) -> Value {
    p.check(actor, "POST", route, Some(body.clone()), status)
}

#[test]
fn previews_and_retries_use_one_server_authorized_capture() {
    let p = setup();
    let body = json!({"title":"Found an issue","parent":"parent","expected_version":1,"idempotency_key":"same"});
    let preview = capture(&p, 1, "/tasks/add/preview", &body, 200);
    assert_eq!(preview["mode"], "create");
    assert_eq!(preview["priority"], 35);
    let id = preview["id"].as_str().unwrap();
    let route = format!("/nodes/{id}");
    p.check(1, "GET", &route, None, 404);
    let created = capture(&p, 1, "/tasks/add", &body, 201);
    assert_eq!(created["id"], id);
    assert_eq!(capture(&p, 1, "/tasks/add", &body, 201), created);
    assert_eq!(p.check(1, "GET", &route, None, 200)["priority"], 35);
    let mut changed = body;
    changed["title"] = json!("Different");
    capture(&p, 1, "/tasks/add", &changed, 409);
    capture(
        &p,
        1,
        "/tasks/add",
        &json!({"title":"Stale","parent":"parent","expected_version":2}),
        409,
    );
    capture(&p, 1, "/tasks/add", &json!({"title":"No destination"}), 400);
}

#[test]
fn suggestion_only_authority_captures_a_follow_up() {
    let p = setup();
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id":"suggest","parent_id":"root-task","recipient":pubkey(2),
            "branch":"/task/parent/","actions":["read","suggest"]
        })),
        201,
    );
    let input =
        json!({"title":"Follow up","parent":"parent","kind":"bug","idempotency_key":"suggest-one"});
    let preview = capture(&p, 2, "/tasks/add/preview", &input, 200);
    assert_eq!(preview["mode"], "suggest");
    let result = capture(&p, 2, "/tasks/add", &input, 201);
    assert_eq!(result["mode"], "suggest");
    assert_eq!(capture(&p, 2, "/tasks/add", &input, 201), result);
    let approval = format!(
        "/proposals/{}/approve",
        result["proposal_id"].as_str().unwrap()
    );
    p.check(1, "POST", &approval, None, 200);
    let path = format!("/nodes/{}", result["id"].as_str().unwrap());
    let task = p.check(1, "GET", &path, None, 200);
    assert_eq!(task["priority"], 35);
    assert_eq!(task["document"]["issue_type"], "bug");
    capture(&p, 3, "/tasks/add/preview", &input, 404);
    p.check(1, "POST", "/grants/suggest/revoke", None, 200);
    capture(&p, 2, "/tasks/add", &input, 404);
}

#[test]
fn capture_infers_binding_provenance_phase_and_owner_without_a_blocking_edge() {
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
            "id":"source","path":"/task/build/source/","title":"Source work","priority":12
        })),
        201,
    );
    p.check(
        1,
        "POST",
        "/phases/build/accept",
        Some(json!({"tasks":["source"]})),
        200,
    );
    let lease = p.check(
        1,
        "POST",
        "/tasks/source/claim",
        Some(json!({"lease_seconds":60})),
        200,
    );
    let mut body = json!({
        "title":"Follow-up discovery",
        "description":"Observed during work",
        "binding":{"ticket":"source","claim":lease["claim_id"],"generation":lease["generation"]}
    });
    let receipt = capture(&p, 1, "/tasks/add", &body, 201);
    assert_eq!(receipt["parent"], "source");
    assert_eq!(receipt["phase"], "build");
    assert_eq!(receipt["owner"], pubkey(1));
    assert_eq!(receipt["priority"], 12);
    assert_eq!(receipt["discovered_from"], "source");

    let id = receipt["id"].as_str().unwrap();
    let finding = p.check(1, "GET", &format!("/nodes/{id}"), None, 200);
    assert_eq!(finding["document"]["discovered_from"], "source");
    assert_eq!(finding["document"]["description"], "Observed during work");
    assert!(finding["document"].get("dependencies").is_none());
    p.check(
        1,
        "POST",
        "/phases/build/accept",
        Some(json!({"tasks":[id]})),
        200,
    );
    let next = p.check(
        1,
        "POST",
        &format!("/tasks/{id}/claim"),
        Some(json!({"lease_seconds":60})),
        200,
    );
    assert_eq!(
        next["task"]["id"], id,
        "source remains open but does not block its finding"
    );

    assert_eq!(next["task"]["assignee"], pubkey(1));
    body["title"] = json!("A different finding");
    body["binding"]["generation"] = json!("stale");
    capture(&p, 1, "/tasks/add/preview", &body, 409);
    capture(&p, 1, "/tasks/add", &body, 409);
}

#[test]
fn signed_dry_run_event_does_not_create_a_receipt_or_consume_the_event() {
    let p = setup();
    let path = "/tasks/add/preview";
    let body = br#"{"title":"Preview","parent":"parent","idempotency_key":"preview-only"}"#;
    let auth = p.signed(1, "POST", path, body);
    let first = p.send("POST", path, body, Some(&auth));
    assert_eq!(first.0, 200, "{}", first.1);
    assert_eq!(p.send("POST", path, body, Some(&auth)), first);
    let changed =
        json!({"title":"Capture after edit","parent":"parent","idempotency_key":"preview-only"});
    let write_path = "/tasks/add";
    let changed = changed.to_string();
    let auth = p.signed(1, "POST", write_path, changed.as_bytes());
    let write = p.send("POST", write_path, changed.as_bytes(), Some(&auth));
    assert_eq!(write.0, 201, "{}", write.1);
    assert_eq!(
        p.send("POST", write_path, changed.as_bytes(), Some(&auth)),
        write
    );
}

#[test]
fn a_reviewer_cannot_read_a_cross_scope_finding_without_its_source_scope() {
    let p = setup();
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({
            "id":"source","path":"/task/source/","title":"Source"
        })),
        201,
    );
    for (id, key, scope, actions) in [
        (
            "source-holder",
            2,
            "/task/source/",
            json!(["read", "claim"]),
        ),
        (
            "destination-suggest",
            2,
            "/task/parent/",
            json!(["read", "suggest"]),
        ),
        (
            "destination-review",
            3,
            "/task/parent/",
            json!(["read", "approve"]),
        ),
    ] {
        p.check(1, "POST", "/grants", Some(json!({
            "id":id,"parent_id":"root-task","recipient":pubkey(key),"branch":scope,"actions":actions
        })), 201);
    }
    let lease = p.check(
        2,
        "POST",
        "/tasks/source/claim",
        Some(json!({"lease_seconds":60})),
        200,
    );
    let body = json!({
        "title":"Cross-scope finding","parent":"parent",
        "binding":{"ticket":"source","claim":lease["claim_id"],"generation":lease["generation"]}
    });
    let receipt = capture(&p, 2, "/tasks/add", &body, 201);
    let proposal = format!("/proposals/{}", receipt["proposal_id"].as_str().unwrap());
    p.check(3, "GET", &proposal, None, 404);
    p.check(3, "POST", &format!("{proposal}/approve"), None, 404);
    p.check(1, "POST", &format!("{proposal}/approve"), None, 200);
    let finding = format!("/nodes/{}", receipt["id"].as_str().unwrap());
    assert_eq!(
        p.check(1, "GET", &finding, None, 200)["document"]["discovered_from"],
        "source"
    );
}
