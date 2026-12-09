mod common;

use common::{Project, pubkey};
use serde_json::{Value, json};

const EXACT: &str = "/grants?replay=exact";

#[test]
fn exact_grant_replay_preserves_authority_and_returns_original_grant() {
    let project = Project::new();
    project.bootstrap();
    project.check(
        1,
        "POST",
        "/grants",
        Some(
            json!({"id":"parent","parent_id":"root-task","recipient":pubkey(2),
                    "branch":"/task/role-routing/","actions":["read","write","approve"]}),
        ),
        201,
    );
    let grant = json!({"id":"detached-role","parent_id":"parent","recipient":pubkey(3),
                       "branch":"/task/role-routing/leaf/","actions":["read","approve"],
                       "delegable":false});
    let create = project.check(2, "POST", EXACT, Some(grant.clone()), 201);
    assert_eq!(create["revoked_at"], Value::Null);
    assert_eq!(
        project.check(2, "POST", EXACT, Some(grant.clone()), 201),
        create
    );
    project.check(2, "POST", "/grants", Some(grant.clone()), 409);
    for (field, replacement) in [
        ("recipient", json!(pubkey(4))),
        ("actions", json!(["read", "write"])),
        ("branch", json!("/task/role-routing/sibling/")),
        ("delegable", json!(true)),
    ] {
        let mut mismatched = grant.clone();
        mismatched[field] = replacement;
        project.check(2, "POST", EXACT, Some(mismatched), 409);
    }
    project.check(1, "POST", EXACT, Some(grant.clone()), 403);
    project.check(2, "POST", "/grants/detached-role/revoke", None, 200);
    project.check(2, "POST", EXACT, Some(grant), 409);
}
