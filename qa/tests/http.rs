mod common;
use common::{Project, pubkey};
use serde_json::json;

#[test]
fn create_read_isolate_and_reject_conflicting_nodes() {
    let p = Project::new();
    p.bootstrap();
    let node = json!({"id":"csv","path":"/task/parser/csv/","title":"CSV parser"});
    p.check(1, "POST", "/nodes", Some(node.clone()), 201);
    let saved = p.check(1, "GET", "/nodes/csv", None, 200);
    for field in ["id", "path", "title"] {
        assert_eq!(saved[field], node[field]);
    }
    let other = Project::new();
    other.bootstrap();
    other.check(1, "GET", "/nodes/csv", None, 404);
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":"other","path":node["path"],"title":"duplicate"})),
        409,
    );
    p.check(1, "GET", "/nodes/other", None, 404);
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":"bad","path":"/task/../spec/","title":"invalid"})),
        400,
    );
}

#[test]
fn require_authentication_and_reject_mutation_replay() {
    let p = Project::new();
    assert_eq!(p.send("GET", "/nodes/secret", b"", None).0, 401);
    let body = json!({"recipient":pubkey(1)}).to_string();
    let auth = p.signed(1, "POST", "/bootstrap", body.as_bytes());
    assert_eq!(
        p.send("POST", "/bootstrap", body.as_bytes(), Some(&auth)).0,
        201
    );
    let replay = p.send("POST", "/bootstrap", body.as_bytes(), Some(&auth));
    assert!(matches!(replay.0, 401 | 409), "{replay:?}");
}

#[test]
fn recursive_delegation_cannot_escape_or_survive_revocation() {
    let p = Project::new();
    p.bootstrap();
    p.check(1,"POST","/grants",Some(json!({"id":"child","parent_id":"root-task","recipient":pubkey(2),"branch":"/task/parser/","actions":["read","write"]})),201);
    p.check(2,"POST","/grants",Some(json!({"id":"broad","parent_id":"child","recipient":pubkey(3),"branch":"/task/","actions":["read"]})),403);
    p.check(2,"POST","/grants",Some(json!({"id":"grandchild","parent_id":"child","recipient":pubkey(3),"branch":"/task/parser/csv/","actions":["read","write"]})),201);
    p.check(
        3,
        "POST",
        "/nodes",
        Some(json!({"id":"csv","path":"/task/parser/csv/","title":"Parse CSV"})),
        201,
    );
    p.check(
        3,
        "POST",
        "/nodes",
        Some(json!({"id":"sibling","path":"/task/parser2/","title":"Sibling"})),
        403,
    );
    p.check(1, "POST", "/grants/child/revoke", None, 200);
    let auth = p.signed(3, "GET", "/nodes/csv", b"");
    let (status, _) = p.send("GET", "/nodes/csv", b"", Some(&auth));
    assert!(matches!(status, 403 | 404));
    p.check(1, "GET", "/nodes/csv", None, 200);
}

#[test]
fn signed_target_preserves_query_encoding_and_order() {
    let p = Project::new();
    p.bootstrap();
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":"q","path":"/spec/q/","title":"Query"})),
        201,
    );
    let target = "/nodes/q?first=%2F&second=2";
    let header = p.signed(1, "GET", target, b"");
    assert_eq!(p.send("GET", target, b"", Some(&header)).0, 200);
    assert_eq!(
        p.send("GET", "/nodes/q?second=2&first=%2F", b"", Some(&header))
            .0,
        401
    );
}

#[test]
fn replace_compromised_root_without_reviving_old_delegations() {
    let p = Project::new();
    p.check(
        1,
        "POST",
        "/bootstrap",
        Some(json!({"recipient":pubkey(2)})),
        201,
    );
    p.check(2,"POST","/grants",Some(json!({"id":"observer","parent_id":"root-spec","recipient":pubkey(3),"branch":"/spec/","actions":["read"]})),201);
    p.check(
        2,
        "POST",
        "/nodes",
        Some(json!({"id":"design","path":"/spec/design/","title":"Design"})),
        201,
    );
    p.check(3, "GET", "/nodes/design", None, 200);
    p.check(1, "POST", &format!("/keys/{}/revoke", pubkey(2)), None, 200);
    let roots = p.check(
        1,
        "POST",
        "/roots/recover",
        Some(json!({"recipient":pubkey(4)})),
        201,
    );
    assert_eq!(roots["grants"].as_array().unwrap().len(), 3);
    p.check(3, "GET", "/nodes/design", None, 404);
    p.check(4, "GET", "/nodes/design", None, 200);
}
