use super::*;

const ROUTE: &str = "/imports/rdf-neighborhood";
const ROOT_ENTITY: &str = "urn:fixture:root";
const RELATION: &str = "urn:fixture:link";
const DESTINATION: &str = "/spec/repository/";

fn import(host: &mut Host, source: &str, text: &str) {
    host.invoke(
        ROOT,
        "POST",
        "/imports",
        json!({
            "destination": DESTINATION,
            "source": source,
            "format": "turtle",
            "content": text,
        }),
        200,
    );
}

fn query(host: &mut Host, depth: usize) -> Value {
    host.invoke(
        ROOT,
        "POST",
        ROUTE,
        json!({
            "root": ROOT_ENTITY,
            "predicates": [RELATION],
            "direction": "outgoing",
            "depth": depth,
            "page_size": 16,
        }),
        200,
    )
}

#[test]
fn signed_rdf_neighborhood_is_breadth_first_across_sources() {
    let mut host = Host::new();
    host.bootstrap();
    import(
        &mut host,
        "module-b",
        "<urn:fixture:b> <urn:fixture:link> <urn:fixture:c> .\n\
         <urn:fixture:a> <urn:fixture:link> <urn:fixture:c> .\n\
         <urn:fixture:c> <urn:fixture:link> <urn:fixture:root> .\n\
         <urn:fixture:c> <urn:fixture:label> \"leaf\" .\n",
    );
    import(
        &mut host,
        "module-a",
        "<urn:fixture:root> <urn:fixture:link> <urn:fixture:b> .\n\
         <urn:fixture:root> <urn:fixture:link> <urn:fixture:a> .\n\
         <urn:fixture:root> <urn:fixture:label> \"root\" .\n\
         <urn:fixture:root> <urn:fixture:link> <https://reference.invalid/page> .\n",
    );

    let expectations = [
        vec!["urn:fixture:root"],
        vec!["urn:fixture:root", "urn:fixture:a", "urn:fixture:b"],
        vec![
            "urn:fixture:root",
            "urn:fixture:a",
            "urn:fixture:b",
            "urn:fixture:c",
        ],
    ];
    for (depth, expected) in expectations.iter().enumerate() {
        let response = query(&mut host, depth);
        let entities = response["entities"].as_array().unwrap();
        assert_eq!(
            entities
                .iter()
                .map(|value| value["iri"].as_str().unwrap())
                .collect::<Vec<_>>(),
            *expected,
        );
        assert_eq!(entities[0]["depth"], 0);
        assert!(
            entities[0]["statements"]
                .as_array()
                .unwrap()
                .iter()
                .any(|statement| {
                    statement["predicate"] == "urn:fixture:label"
                        && statement["object"]["value"] == "root"
                })
        );
        assert!(
            entities[0]["statements"]
                .as_array()
                .unwrap()
                .iter()
                .any(|statement| {
                    statement["object"]["value"] == "https://reference.invalid/page"
                })
        );
        assert!(response["cursor"].is_null());
    }
    assert_eq!(query(&mut host, 2)["sha256"], query(&mut host, 2)["sha256"]);
}

#[test]
fn signed_rdf_neighborhood_digest_excludes_hidden_references_in_readable_source() {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant("linked-reader", "root-spec", CHILD, DESTINATION, &["read"]),
        201,
    );
    host.invoke(
        ROOT,
        "POST",
        "/nodes",
        json!({"id":"hidden","path":"/task/hidden/","title":"Hidden"}),
        201,
    );
    import(
        &mut host,
        "module-a",
        "<urn:fixture:root> <urn:fixture:label> \"root\" .\n\
         <urn:fixture:root> <urn:fixture:link> <urn:fixture:a> .\n\
         <urn:fixture:a> <urn:fixture:label> \"visible child\" .\n",
    );
    let input = json!({
        "root": ROOT_ENTITY,
        "predicates": [RELATION],
        "direction": "outgoing",
        "depth": 1,
        "page_size": 16,
    });
    let visible = host.invoke(CHILD, "POST", ROUTE, input.clone(), 200);
    assert_eq!(visible["entities"].as_array().unwrap().len(), 2);

    import(
        &mut host,
        "module-private-ref",
        "<urn:fixture:root> <urn:fixture:link> <urn:tixology:node:alpha:hidden> .\n",
    );
    let with_hidden = host.invoke(CHILD, "POST", ROUTE, input.clone(), 200);
    assert_eq!(with_hidden["entities"], visible["entities"]);
    assert_eq!(with_hidden["sha256"], visible["sha256"]);
    assert_eq!(with_hidden["cursor"], visible["cursor"]);

    let mut missing = input.clone();
    missing["root"] = json!("urn:tixology:node:alpha:unknown");
    let mut unreadable = input;
    unreadable["root"] = json!("urn:tixology:node:alpha:hidden");
    assert_eq!(
        host.invoke(CHILD, "POST", ROUTE, missing, 404),
        host.invoke(CHILD, "POST", ROUTE, unreadable, 404),
    );
}
