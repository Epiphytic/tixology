mod common;
use common::{Project, pubkey};
use serde_json::json;

#[test]
fn signed_policy_is_distinct_from_task_text_and_rechecked_on_revocation() {
    let p = Project::new();
    p.bootstrap();
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({
            "id":"output", "path":"/task/output/", "title":"Repair output",
            "document":{"description":"Fix `src/out.rs`.", "affected":{"files":["src/other.rs"]},
                        "rules":[{"kind":"test","test":"untrusted"}]}
        })),
        201,
    );
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id":"reader", "recipient":pubkey(2), "parent_id":"root-task",
            "branch":"/task/output/", "actions":["read"], "delegable":false
        })),
        201,
    );
    let route = "/tasks/output/policy";
    assert_eq!(p.check(2, "GET", route, None, 200)["rules"], json!([]));
    for (id, selector) in [
        ("pair", json!({"file":"src/out.rs"})),
        ("group", json!({"path_pattern":"src/*.rs"})),
    ] {
        let request = json!({"expected_revision":0,"selector":selector,
            "requirements":[{"kind":"paired_file_edit","file":"docs/out.md"}]});
        let url = format!("/rules/{id}/promote");
        p.check(2, "POST", &url, Some(request.clone()), 403);
        p.check(1, "POST", &url, Some(request.clone()), 201);
        p.check(1, "POST", &url, Some(request), 409);
    }
    p.check(2, "GET", route, None, 403);
    let result = p.check(1, "GET", route, None, 200);
    assert_eq!(result["paths"], json!(["src/other.rs", "src/out.rs"]));
    assert_eq!(result["requirements"].as_array().unwrap().len(), 1);
    assert_eq!(
        result["requirements"][0]["sources"],
        json!([
        {"id":"group","revision":1},{"id":"pair","revision":1}])
    );
    assert_eq!(result["ready"], true);
    for id in ["pair", "group"] {
        p.check(
            1,
            "POST",
            &format!("/rules/{id}/revoke"),
            Some(json!({"expected_revision":1})),
            201,
        );
    }
    assert_eq!(
        p.check(2, "GET", route, None, 200)["requirements"],
        json!([])
    );
}
