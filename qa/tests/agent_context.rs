mod common;

use common::{Project, pubkey};
use serde_json::{Value, json};

fn create(p: &Project, id: &str, path: &str) {
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":id, "path":path, "title":id})),
        201,
    );
}

fn edge(p: &Project, from: &str, to: &str) {
    p.check(
        1,
        "POST",
        "/edges",
        Some(json!({"from_id":from, "to_id":to, "kind":"references"})),
        201,
    );
}

#[test]
fn assigned_provisioning_retries_and_limits_onward_grants() {
    let p = Project::new();
    p.bootstrap();
    create(&p, "parent", "/task/parent/");
    let request = json!({
        "idempotency_key":"child-operation", "assignee":pubkey(2), "parent_id":"parent",
        "task":{"id":"child","path":"/task/parent/child/","title":"Child"}, "nogrants":true
    });
    let first = p.check(1, "POST", "/tasks/provision", Some(request.clone()), 201);
    let retry = p.check(1, "POST", "/tasks/provision", Some(request.clone()), 201);
    assert_eq!(first, retry);
    assert!(
        first["grants"]
            .as_array()
            .unwrap()
            .iter()
            .all(|grant| grant["delegable"] == false)
    );
    let mut changed = request;
    changed["nogrants"] = json!(false);
    p.check(1, "POST", "/tasks/provision", Some(changed), 409);
    let child = p.check(
        2,
        "POST",
        "/tasks/claim-next",
        Some(json!({"lease_seconds":30})),
        200,
    );
    assert_eq!(child["task"]["id"], "child");
    assert_eq!(child["context"]["can_delegate"], false);
}

#[test]
fn scoped_provisioning_and_context_ignore_unreadable_reference_chain() {
    let p = Project::new();
    p.bootstrap();
    create(&p, "opening", "/task/opening/");
    create(&p, "visible", "/spec/public/visible/");
    create(&p, "second", "/spec/public/second/");
    create(&p, "secret", "/spec/private/secret/");
    create(&p, "hidden-hop", "/spec/public/hidden-hop/");
    edge(&p, "opening", "visible");
    edge(&p, "visible", "second");
    edge(&p, "second", "visible");
    edge(&p, "visible", "secret");
    edge(&p, "secret", "hidden-hop");

    let provisioned = p.check(
        1,
        "POST",
        "/tasks/provision",
        Some(json!({
            "idempotency_key":"worker", "assignee":pubkey(2), "grants":[
                {"action":"read","branch":"/task/opening/"},
                {"action":"claim","branch":"/task/opening/"},
                {"action":"read","branch":"/spec/public/"}
            ]
        })),
        201,
    );
    assert_eq!(provisioned["task"], Value::Null);
    let lease = p.check(
        2,
        "POST",
        "/tasks/claim-next",
        Some(json!({"lease_seconds":30})),
        200,
    );
    let specs = lease["context"]["specifications"].as_array().unwrap();
    let mut ids: Vec<_> = specs
        .iter()
        .map(|spec| spec["id"].as_str().unwrap())
        .collect();
    ids.sort_unstable();
    assert_eq!(ids, ["second", "visible"]);
}

#[test]
fn turn_updates_deduplicate_completed_delivery_and_bind_to_the_lease() {
    let p = Project::new();
    p.bootstrap();
    create(&p, "turn-task", "/task/turn-task/");
    let lease = p.check(
        1,
        "POST",
        "/tasks/claim-next",
        Some(json!({"lease_seconds":30})),
        200,
    );
    let active = json!({
        "claim":lease["claim_id"], "token":lease["token"],
        "turn_id":"session/1", "comment":"Context verified"
    });
    let update = p.check(
        1,
        "POST",
        "/tasks/turn-task/turn",
        Some(active.clone()),
        200,
    );
    assert_eq!(update["state"], Value::Null);
    let mut completion = active;
    completion["state"] = json!("completed");
    p.check(
        1,
        "POST",
        "/tasks/turn-task/turn",
        Some(completion.clone()),
        409,
    );
    completion["turn_id"] = json!("session/2");
    let finished = p.check(
        1,
        "POST",
        "/tasks/turn-task/turn",
        Some(completion.clone()),
        200,
    );
    let duplicate = p.check(
        1,
        "POST",
        "/tasks/turn-task/turn",
        Some(completion.clone()),
        200,
    );
    assert_eq!(finished, duplicate);
    let mut tokenless = completion.clone();
    tokenless.as_object_mut().unwrap().remove("token");
    assert_eq!(
        p.check(
            1,
            "POST",
            "/tasks/turn-task/turn",
            Some(tokenless.clone()),
            200
        ),
        finished
    );
    p.check(
        2,
        "POST",
        "/tasks/turn-task/turn",
        Some(tokenless.clone()),
        404,
    );
    tokenless["turn_id"] = json!("session/3");
    p.check(1, "POST", "/tasks/turn-task/turn", Some(tokenless), 409);
    let notes = p.check(1, "GET", "/tasks/turn-task/turns", None, 200);
    assert_eq!(notes["updates"].as_array().unwrap().len(), 2);
    assert_eq!(notes["updates"][0]["comment"], "Context verified");
    assert_eq!(notes["updates"][1]["state"], "completed");
    p.check(2, "GET", "/tasks/turn-task/turns", None, 404);
    completion["turn_id"] = json!("session/3");
    p.check(1, "POST", "/tasks/turn-task/turn", Some(completion), 409);
}

#[test]
fn context_pages_are_bound_to_the_claim_and_graph_snapshot() {
    let p = Project::new();
    p.bootstrap();
    create(&p, "pages", "/task/pages/");
    for index in 0..24 {
        create(
            &p,
            &format!("spec-{index:02}"),
            &format!("/spec/project/spec-{index:02}/"),
        );
    }
    let first = p.check(
        1,
        "POST",
        "/tasks/claim-next",
        Some(json!({"lease_seconds":60})),
        200,
    );
    assert_eq!(
        first["context"]["specifications"].as_array().unwrap().len(),
        20
    );
    let cursor = first["context"]["next_cursor"].as_str().unwrap();
    let page = format!("/tasks/pages/context?cursor={cursor}");
    let second = p.check(1, "GET", &page, None, 200);
    assert_eq!(second["specifications"].as_array().unwrap().len(), 4);
    assert!(second["next_cursor"].is_null());
    p.check(2, "GET", &page, None, 404);
    create(&p, "spec-new", "/spec/project/spec-new/");
    p.check(1, "GET", &page, None, 409);
}

#[test]
fn issuer_revokes_own_subagent_grants_and_descendant_leases() {
    let p = Project::new();
    p.bootstrap();
    create(&p, "revoked", "/task/revoked/");
    let provisioned = p.check(
        1,
        "POST",
        "/tasks/provision",
        Some(json!({
            "idempotency_key":"worker", "assignee":pubkey(2), "grants":[
                {"action":"read","branch":"/task/revoked/"},
                {"action":"claim","branch":"/task/revoked/"}
            ]
        })),
        201,
    );
    let grants = provisioned["grants"].as_array().unwrap();
    for (index, grant) in grants.iter().enumerate() {
        p.check(
            2,
            "POST",
            "/grants",
            Some(json!({
                "id":format!("descendant-{index}"), "recipient":pubkey(3), "parent_id":grant["id"],
                "branch":"/task/revoked/", "actions":grant["actions"]
            })),
            201,
        );
    }
    let lease = p.check(
        3,
        "POST",
        "/tasks/claim-next",
        Some(json!({"lease_seconds":60})),
        200,
    );
    let revoke = format!("/tasks/provision/{}/revoke", pubkey(2));
    p.check(4, "POST", &revoke, None, 403);
    assert_eq!(p.check(1, "POST", &revoke, None, 200)["revoked"], 2);
    p.check(3, "GET", "/nodes/revoked", None, 404);
    p.check(
        3,
        "POST",
        "/tasks/revoked/complete",
        Some(json!({"token":lease["token"]})),
        404,
    );
    assert_eq!(
        p.check(1, "GET", "/tasks/revoked/status", None, 200)["status"],
        "open"
    );
}

#[test]
fn context_exports_readable_project_rdf_and_resolves_typed_local_spec_links() {
    let p = Project::new();
    p.bootstrap();
    create(&p, "rdf-task", "/task/rdf-task/");
    create(&p, "rdf-seed", "/spec/repository/rdf-seed/");
    create(&p, "rdf-linked", "/spec/outside/rdf-linked/");
    create(&p, "rdf-secret", "/spec/secret/rdf-secret/");
    let project = p.0.rsplit('/').next().unwrap();
    let content = format!(
        "<urn:tixology:node:{project}:rdf-seed> <urn:tixology:relation:references> <urn:tixology:node:{project}:rdf-linked> .\n\
         <urn:tixology:node:{project}:rdf-seed> <urn:tixology:relation:references> <urn:tixology:node:{project}:rdf-secret> ."
    );
    p.check(1, "POST", "/imports", Some(json!({
        "format":"turtle", "destination":"/spec/repository/", "source":"specification", "content":content
    })), 200);
    for (index, (branch, actions)) in [
        ("/task/rdf-task/", vec!["read", "claim"]),
        ("/spec/repository/", vec!["read"]),
        ("/spec/outside/", vec!["read"]),
    ]
    .into_iter()
    .enumerate()
    {
        let parent = if index == 0 { "root-task" } else { "root-spec" };
        p.check(
            1,
            "POST",
            "/grants",
            Some(json!({
                "id":format!("rdf-reader-{index}"), "recipient":pubkey(2),
                "parent_id":parent, "branch":branch, "actions":actions
            })),
            201,
        );
    }
    let lease = p.check(
        2,
        "POST",
        "/tasks/claim-next",
        Some(json!({"lease_seconds":60})),
        200,
    );
    let context = &lease["context"];
    let ontologies = context["project_ontologies"].as_array().unwrap();
    assert_eq!(ontologies.len(), 1);
    let turtle = ontologies[0]["turtle"].as_str().unwrap();
    assert!(turtle.contains("rdf-linked"));
    assert!(!turtle.contains("rdf-secret"));
    assert!(
        context["specifications"]
            .as_array()
            .unwrap()
            .iter()
            .any(|spec| spec["id"] == "rdf-linked")
    );
}
