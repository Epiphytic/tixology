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
