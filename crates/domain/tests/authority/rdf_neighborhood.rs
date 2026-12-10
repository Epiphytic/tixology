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
