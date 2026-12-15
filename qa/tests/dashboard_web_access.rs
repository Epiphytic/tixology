mod common;

use common::{Project, pubkey};
use serde_json::{Value, json};

fn invite(p: &Project, key: u8, action: &str, body: Value, status: u16) -> Value {
    p.check(
        key,
        "POST",
        &format!("/dashboard/invitations/{action}"),
        Some(body),
        status,
    )
}

fn read(p: &Project, actor: u8, operation: &str, scope: &str, status: u16) -> Value {
    let body = if operation == "access" {
        json!({"scope":scope})
    } else {
        json!({"scope":scope,"limit":10})
    };
    p.check(
        actor,
        "POST",
        &format!("/dashboard/{operation}"),
        Some(body),
        status,
    )
}

#[test]
fn preview_discloses_only_proven_pairing_metadata_and_access_is_live() {
    let p = Project::new();
    p.bootstrap();
    for (id, path, title) in [
        ("visible", "/task/selected/one/", "visible protected title"),
        ("hidden", "/task/private/two/", "private protected title"),
    ] {
        p.check(
            1,
            "POST",
            "/nodes",
            Some(json!({
                "id":id,"path":path,"title":title,"document":{"private":"raw private document"}
            })),
            201,
        );
    }
    let scope = "/task/selected/";
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":"selected","path":scope,"title":"Selected scope"})),
        201,
    );
    let issued = invite(&p, 1, "issue", json!({"scope":scope}), 201);
    let pair = json!({"invitation_id":issued["invitation_id"],"secret":issued["secret"]});
    let unsigned = p.send(
        "POST",
        "/dashboard/read",
        br#"{"scope":"/task/selected/","limit":10}"#,
        None,
    );
    assert_eq!(unsigned.0, 401);
    assert!(!unsigned.1.contains("protected"));
    for operation in ["access", "read"] {
        let denied = read(&p, 2, operation, scope, 403);
        assert!(!denied.to_string().contains("protected"));
    }
    for operation in ["access", "read"] {
        let malformed = read(&p, 2, operation, "/task/selected", 400);
        assert!(!malformed.to_string().contains("protected"));
    }
    let preview = invite(&p, 2, "preview", pair.clone(), 200);
    assert_eq!(preview["scope"], scope);
    assert_eq!(preview["browser_key"], pubkey(2));
    assert!(!preview.to_string().contains("protected"));
    assert!(
        !preview
            .to_string()
            .contains(issued["secret"].as_str().unwrap())
    );
    assert_eq!(
        invite(&p, 3, "preview", pair.clone(), 200)["browser_key"],
        pubkey(3)
    );
    invite(
        &p,
        1,
        "approve",
        json!({"invitation_id":issued["invitation_id"],"browser_key":pubkey(2)}),
        403,
    );
    invite(&p, 2, "pair", pair.clone(), 200);
    invite(&p, 3, "preview", pair.clone(), 403);
    let receipt = invite(
        &p,
        1,
        "approve",
        json!({"invitation_id":issued["invitation_id"],"browser_key":pubkey(2)}),
        200,
    );
    invite(&p, 2, "preview", pair, 403);
    let session = read(&p, 2, "access", scope, 200);
    assert_eq!(session["scope"], scope);
    assert!(session["valid_for"].as_i64().unwrap() > 0);
    let rows = read(&p, 2, "read", scope, 200);
    assert!(
        rows["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["title"] == "visible protected title")
    );
    assert!(!rows.to_string().contains("private protected title"));
    assert!(!rows.to_string().contains("raw private document"));
    read(&p, 2, "read", "/task/private/", 403);
    let other = Project::new();
    other.bootstrap();
    read(&other, 2, "access", scope, 403);
    let path = "/dashboard/read";
    let body = br#"{"scope":"/task/selected/","limit":10}"#;
    let foreign = other.signed(2, "POST", path, body);
    let rejected = p.send("POST", path, body, Some(&foreign));
    assert_eq!(rejected.0, 401);
    assert!(!rejected.1.contains("protected"));
    let fresh = p.signed(2, "POST", path, body);
    assert_eq!(p.send("POST", path, body, Some(&fresh)).0, 200);
    let reused = p.send("POST", path, body, Some(&fresh));
    assert_eq!(reused.0, 409);
    assert!(!reused.1.contains("protected"));
    p.check(
        1,
        "POST",
        &format!("/grants/{}/revoke", receipt["grant_id"].as_str().unwrap()),
        None,
        200,
    );
    read(&p, 2, "access", scope, 403);
    read(&p, 2, "read", scope, 403);
}
