use super::*;

const ROOT_IRI: &str = "urn:fixture:intake";
const RELATION: &str = "urn:fixture:related";
const TASK: &str = "aaa-linked-intake";
const LINKED_INTAKE: &str = "/tasks/aaa-linked-intake/intake/linked";

fn publish(host: &mut Host, destination: &str, source: &str, content: &str) {
    host.invoke(
        ROOT,
        "POST",
        "/imports",
        json!({
            "destination": destination,
            "source": source,
            "format": "turtle",
            "content": content,
            "policy": "trust_import",
        }),
        200,
    );
}

#[test]
fn signed_linked_intake_negotiates_scoped_indexed_pages_without_changing_legacy_intake() {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/nodes",
        json!({"id":TASK,"path":format!("/task/{TASK}/"),"title":"Linked RDF"}),
        201,
    );
    publish(
        &mut host,
        "/spec/repository/",
        "root-module",
        "<urn:fixture:intake> <urn:fixture:related> <urn:fixture:a> .\n\
         <urn:fixture:intake> <urn:fixture:related> <urn:fixture:b> .",
    );
    publish(
        &mut host,
        "/spec/project/",
        "leaf-module",
        "<urn:fixture:a> <urn:fixture:related> <urn:fixture:leaf> .\n\
         <urn:fixture:b> <urn:fixture:related> <urn:fixture:leaf> .\n\
         <urn:fixture:leaf> <urn:fixture:related> <urn:fixture:intake> .",
    );
    publish(
        &mut host,
        "/history/",
        "outside-intake",
        "<urn:fixture:intake> <urn:fixture:related> <urn:fixture:history-only> .\n\
         <urn:fixture:history-only> <urn:fixture:label> \"Outside project spec\" .",
    );
    let claim = host.invoke(
        ROOT,
        "POST",
        "/tasks/claim-next",
        json!({"lease_seconds":90}),
        200,
    );
    assert_eq!(claim["task"]["id"], TASK);
    let legacy = host.invoke(
        ROOT,
        "GET",
        &format!("/tasks/{TASK}/intake"),
        Value::Null,
        200,
    );
    assert_eq!(legacy["project_ontologies"].as_array().unwrap().len(), 2);
    assert!(legacy.get("neighborhood").is_none());
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
    host.conn
        .authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
            AuthAction::Read {
                table_name: "import_graphs",
                column_name: "document",
                ..
            }
            | AuthAction::Read {
                table_name: "rdf_part_content",
                column_name: "turtle",
                ..
            } => Authorization::Deny,
            _ => Authorization::Allow,
        }))
        .unwrap();
    let mut input = json!({
        "root":ROOT_IRI,"predicates":[RELATION],"direction":"outgoing","depth":2,"page_size":1,
    });
    host.invoke(CHILD, "POST", LINKED_INTAKE, input.clone(), 404);
    let first = host.invoke(ROOT, "POST", LINKED_INTAKE, input.clone(), 200);
    assert_eq!(first["format"], "rdf-neighborhood-v1");
    assert_eq!(first["ticket"], TASK);
    assert_eq!(first["claim_id"], claim["claim_id"]);
    assert_eq!(first["generation"], claim["generation"]);
    assert_eq!(first["neighborhood"]["entities"][0]["iri"], ROOT_IRI);
    assert!(first["neighborhood"]["sha256"].is_null());
    let mut cursor = first["neighborhood"]["cursor"].clone();
    for expected in ["urn:fixture:a", "urn:fixture:b", "urn:fixture:leaf"] {
        assert!(cursor.is_string());
        input["cursor"] = cursor;
        let page = host.invoke(ROOT, "POST", LINKED_INTAKE, input.clone(), 200);
        assert_eq!(page["neighborhood"]["entities"][0]["iri"], expected);
        cursor = page["neighborhood"]["cursor"].clone();
    }
    assert!(cursor.is_null());
}

#[test]
fn linked_intake_cursor_pins_old_inline_heads_until_its_original_expiry() {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/nodes",
        json!({"id":TASK,"path":format!("/task/{TASK}/"),"title":"Linked RDF"}),
        201,
    );
    publish(
        &mut host,
        "/spec/repository/",
        "moving",
        "<urn:fixture:intake> <urn:fixture:related> <urn:fixture:old> .\n\
         <urn:fixture:old> <urn:fixture:label> \"old\" .",
    );
    host.invoke(
        ROOT,
        "POST",
        "/tasks/claim-next",
        json!({"lease_seconds":90}),
        200,
    );
    let input = json!({
        "root":ROOT_IRI,"predicates":[RELATION],"direction":"outgoing","depth":1,"page_size":1,
    });
    let linked = host.invoke(ROOT, "POST", LINKED_INTAKE, input.clone(), 200);
    let standalone = host.invoke(
        ROOT,
        "POST",
        "/imports/rdf-neighborhood",
        input.clone(),
        200,
    );
    let old_revision: String = host
        .conn
        .query_row(
            "SELECT id FROM rdf_index_revisions WHERE source='moving' AND version=1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    publish(
        &mut host,
        "/spec/repository/",
        "moving",
        "<urn:fixture:intake> <urn:fixture:related> <urn:fixture:new> .\n\
         <urn:fixture:new> <urn:fixture:label> \"new\" .",
    );
    let mut linked_continuation = input.clone();
    linked_continuation["cursor"] = linked["neighborhood"]["cursor"].clone();
    let old_page = host.invoke(
        ROOT,
        "POST",
        LINKED_INTAKE,
        linked_continuation.clone(),
        200,
    );
    assert_eq!(
        old_page["neighborhood"]["entities"][0]["iri"],
        "urn:fixture:old"
    );
    let mut standalone_continuation = input.clone();
    standalone_continuation["cursor"] = standalone["cursor"].clone();
    host.invoke(
        ROOT,
        "POST",
        "/imports/rdf-neighborhood",
        standalone_continuation,
        409,
    );
    let current = host.invoke(ROOT, "POST", LINKED_INTAKE, input, 200);
    assert_eq!(
        current["neighborhood"]["entities"][0]["statements"][0]["object"]["value"],
        "urn:fixture:new"
    );

    host.conn
        .execute(
            "UPDATE rdf_neighborhood_sessions SET expires_at=?1
         WHERE scope_key LIKE 'intake-v1:%' AND EXISTS (
             SELECT 1 FROM json_each(source_revisions) WHERE value=?2
         )",
            rusqlite::params![host.now, old_revision],
        )
        .unwrap();
    host.invoke(ROOT, "POST", LINKED_INTAKE, linked_continuation, 409);
    publish(
        &mut host,
        "/spec/repository/",
        "sweep",
        "<urn:fixture:other> <urn:fixture:label> \"advance cleanup\" .",
    );
    let remains: bool = host
        .conn
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM rdf_index_revisions WHERE id=?1)",
            [old_revision],
            |row| row.get(0),
        )
        .unwrap();
    assert!(!remains);
}
