use std::collections::BTreeSet;

use oxrdfio::{RdfFormat, RdfParser};
use serde_json::{Value, json};
use tixology_ontology::render;

fn quads(format: RdfFormat, body: &str) -> BTreeSet<String> {
    RdfParser::from_format(format)
        .for_slice(body.as_bytes())
        .map(|quad| quad.unwrap().to_string())
        .collect()
}

fn formats(project: &str, graph: &Value) -> BTreeSet<String> {
    let (mime, yaml) = render("yaml", project, graph).unwrap();
    assert_eq!(mime, "application/yaml");
    let yaml: Value = serde_yaml_ng::from_str(&yaml).unwrap();
    let mut expected = graph.clone();
    expected["project"] = json!(project);
    assert_eq!(yaml, expected);

    let (mime, ld) = render("jsonld", project, graph).unwrap();
    assert_eq!(mime, "application/ld+json");
    let ld = quads(
        RdfFormat::JsonLd {
            profile: Default::default(),
        },
        &ld,
    );

    let (mime, turtle) = render("turtle", project, graph).unwrap();
    assert_eq!(mime, "text/turtle");
    let turtle = quads(RdfFormat::Turtle, &turtle);
    assert_eq!(ld, turtle);
    ld
}

#[test]
fn formats_preserve_nodes_relations_documents_and_boundaries() {
    let title = "Title \"quoted\" \\ slash \n 雪 \u{7} \u{85}";
    let graph = json!({
        "nodes": [
            {"id": "a/b", "path": "/task/A", "title": title, "tree": "task", "document": {"kind": null}, "version": 42},
            {"id": "a%2Fb", "path": "/task/A/B", "title": "B", "tree": "task", "document": null, "version": 1}
        ],
        "edges": [
            {"from_id": "a/b", "to_id": "a%2Fb", "kind": "contains"},
            {"from_id": "a/b", "to_id": "a%2Fb", "kind": "depends_on"},
            {"from_id": "a%2Fb", "to_id": "a/b", "kind": "references"},
            {"from_id": "a%2Fb", "to_id": "a/b", "kind": "records"}
        ],
        "boundaries": [
            {"id": "outside", "from_id": "a/b", "kind": "references", "direction": "incoming"},
            {"id": "outside", "from_id": "a/b", "kind": "references", "direction": "outgoing"},
            {"id": "outside", "from_id": "a%2Fb", "kind": "contains"}
        ],
        "selection": {"depth": 0}
    });

    let rdf = formats("acme/\u{2603}", &graph);
    let project = "<urn:tixology:project:acme%2F%E2%98%83>";
    let a = "<urn:tixology:node:acme%2F%E2%98%83:a%2Fb>";
    let b = "<urn:tixology:node:acme%2F%E2%98%83:a%252Fb>";
    for (from, to, kind) in [
        (a, b, "contains"),
        (a, b, "depends_on"),
        (b, a, "references"),
        (b, a, "records"),
    ] {
        assert!(
            rdf.contains(&format!("{from} <urn:tixology:relation:{kind}> {to}")),
            "{rdf:?}"
        );
    }
    let incoming =
        "<urn:tixology:boundary:acme%2F%E2%98%83:anchor:a%2Fb:outside:references:incoming>";
    let outgoing =
        "<urn:tixology:boundary:acme%2F%E2%98%83:anchor:a%2Fb:outside:references:outgoing>";
    let marker_b = "<urn:tixology:boundary:acme%2F%E2%98%83:anchor:a%252Fb:outside:contains>";
    for expected in [
        format!("{project} <urn:tixology:vocab:node> {a}"),
        format!("{project} <urn:tixology:vocab:node> {b}"),
        format!("{project} <urn:tixology:vocab:boundary> {incoming}"),
        format!("{project} <urn:tixology:vocab:boundary> {outgoing}"),
        format!("{project} <urn:tixology:vocab:boundary> {marker_b}"),
        format!("{incoming} <urn:tixology:vocab:anchor> {a}"),
        format!("{outgoing} <urn:tixology:vocab:anchor> {a}"),
        format!("{marker_b} <urn:tixology:vocab:anchor> {b}"),
        format!(r#"{incoming} <urn:tixology:vocab:id> "outside""#),
        format!(r#"{incoming} <urn:tixology:vocab:boundaryKind> "references""#),
        format!(r#"{incoming} <urn:tixology:vocab:boundaryDirection> "incoming""#),
        format!(r#"{outgoing} <urn:tixology:vocab:boundaryDirection> "outgoing""#),
        format!(r#"{a} <urn:tixology:vocab:id> "a/b""#),
        format!(r#"{b} <urn:tixology:vocab:id> "a%2Fb""#),
        format!(
            r#"{a} <urn:tixology:vocab:version> "42"^^<http://www.w3.org/2001/XMLSchema#integer>"#
        ),
        format!(
            r#"{a} <urn:tixology:vocab:document> "{{\"kind\":null}}"^^<http://www.w3.org/1999/02/22-rdf-syntax-ns#JSON>"#
        ),
    ] {
        assert!(rdf.contains(&expected), "{expected}\n{rdf:?}");
    }
    assert!(
        rdf.iter()
            .any(|statement| statement.starts_with(&format!("{a} <urn:tixology:vocab:title> ")))
    );
    assert!(rdf.is_disjoint(&formats("other", &graph)));
}

#[test]
fn empty_exports_still_identify_the_project() {
    let graph = json!({"nodes": [], "edges": [], "boundaries": []});
    let rdf = formats("p", &graph);
    assert!(rdf.contains(r#"<urn:tixology:project:p> <urn:tixology:vocab:projectKey> "p""#));
}

#[test]
fn invalid_formats_and_shapes_are_errors() {
    let graph = json!({"nodes": [], "edges": [], "boundaries": []});
    assert!(render("toml", "p", &graph).is_err());
    assert!(render("yaml", "p", &json!({"nodes": ["n"]})).is_err());
}
