mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::{Project, pubkey};
use oxrdf::{NamedOrBlankNode, Quad, Term};
use oxrdfio::{RdfFormat, RdfParser};
use serde::Deserialize;
use serde_json::json;

const VOCAB: &str = "urn:tixology:vocab:";
const RELATION: &str = "urn:tixology:relation:";

#[derive(Debug, Deserialize)]
struct Node {
    id: String,
}

#[derive(Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
struct Edge {
    from_id: String,
    to_id: String,
    kind: String,
}

#[derive(Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
struct Boundary {
    id: String,
    from_id: String,
    kind: String,
    direction: String,
}

#[derive(Debug, Default, Eq, PartialEq)]
struct Graph {
    nodes: BTreeSet<String>,
    edges: BTreeSet<Edge>,
    boundaries: BTreeSet<Boundary>,
}

fn yaml_graph(body: &str) -> Graph {
    #[derive(Deserialize)]
    struct Export {
        nodes: Vec<Node>,
        edges: Vec<Edge>,
        boundaries: Vec<Boundary>,
    }

    let export: Export = serde_yaml_ng::from_str(body).expect("failed to parse YAML");
    Graph {
        nodes: export.nodes.into_iter().map(|node| node.id).collect(),
        edges: export.edges.into_iter().collect(),
        boundaries: export.boundaries.into_iter().collect(),
    }
}

fn literal(term: &Term) -> &str {
    let Term::Literal(value) = term else {
        panic!("expected literal, got {term}");
    };
    value.value()
}

fn iri(term: &Term) -> &str {
    let Term::NamedNode(value) = term else {
        panic!("expected IRI, got {term}");
    };
    value.as_str()
}

fn named_subject(subject: &NamedOrBlankNode) -> &str {
    let NamedOrBlankNode::NamedNode(value) = subject else {
        panic!("expected named subject, got {subject}");
    };
    value.as_str()
}

fn rdf_graph(format: RdfFormat, body: &str) -> Graph {
    let triples: Vec<Quad> = RdfParser::from_format(format)
        .for_slice(body.as_bytes())
        .collect::<Result<_, _>>()
        .expect("failed to parse RDF");

    let vocab_objects = |property: &str| {
        let predicate = format!("{VOCAB}{property}");
        triples
            .iter()
            .filter(move |triple| triple.predicate.as_str() == predicate)
            .map(|triple| (named_subject(&triple.subject), &triple.object))
    };
    let ids: BTreeMap<_, _> = vocab_objects("id")
        .map(|(resource, value)| (resource, literal(value)))
        .collect();
    let anchors: BTreeMap<_, _> = vocab_objects("anchor")
        .map(|(marker, value)| (marker, ids[iri(value)]))
        .collect();
    let kinds: BTreeMap<_, _> = vocab_objects("boundaryKind")
        .map(|(marker, value)| (marker, literal(value)))
        .collect();
    let directions: BTreeMap<_, _> = vocab_objects("boundaryDirection")
        .map(|(marker, value)| (marker, literal(value)))
        .collect();
    Graph {
        nodes: vocab_objects("node")
            .map(|(_, value)| ids[iri(value)].into())
            .collect(),
        edges: triples
            .iter()
            .filter_map(|triple| {
                let kind = triple.predicate.as_str().strip_prefix(RELATION)?;
                Some(Edge {
                    from_id: ids[named_subject(&triple.subject)].into(),
                    to_id: ids[iri(&triple.object)].into(),
                    kind: kind.into(),
                })
            })
            .collect(),
        boundaries: vocab_objects("boundary")
            .map(|(_, value)| {
                let marker = iri(value);
                Boundary {
                    id: ids[marker].into(),
                    from_id: anchors[marker].into(),
                    kind: kinds[marker].into(),
                    direction: directions[marker].into(),
                }
            })
            .collect(),
    }
}

#[test]
fn formats_agree_on_selected_graph_and_directional_boundaries() {
    let p = Project::new();
    p.bootstrap();
    for (id, path) in [
        ("design", "/spec/design/"),
        ("detail", "/spec/design/detail/"),
        ("secret", "/spec/secret/"),
        ("work", "/task/work/"),
        ("visible-cut", "/spec/visible-cut/"),
    ] {
        p.check(
            1,
            "POST",
            "/nodes",
            Some(json!({"id":id,"path":path,"title":format!("Title {id}")})),
            201,
        );
    }
    for (from, to) in [
        ("work", "design"),
        ("detail", "secret"),
        ("secret", "detail"),
        ("work", "visible-cut"),
        ("visible-cut", "work"),
    ] {
        p.check(
            1,
            "POST",
            "/edges",
            Some(json!({"from_id":from,"to_id":to,"kind":"references"})),
            201,
        );
    }
    for (id, tree, branch) in [
        ("design-read", "spec", "/spec/design/"),
        ("task-read", "task", "/task/work/"),
        ("cut-read", "spec", "/spec/visible-cut/"),
    ] {
        p.check(
            1,
            "POST",
            "/grants",
            Some(json!({
                "id": id, "parent_id": format!("root-{tree}"), "branch": branch,
                "recipient": pubkey(2), "actions": ["read"]
            })),
            201,
        );
    }
    let request = json!({
        "mode": "neighborhood",
        "roots": [{"id": "work", "depth": 0}, {"id": "design", "depth": 1}]
    })
    .to_string();
    let expected = Graph {
        nodes: ["design", "detail", "work"].map(String::from).into(),
        edges: [
            Edge {
                from_id: "design".into(),
                to_id: "detail".into(),
                kind: "contains".into(),
            },
            Edge {
                from_id: "work".into(),
                to_id: "design".into(),
                kind: "references".into(),
            },
        ]
        .into(),
        boundaries: ["incoming", "outgoing"]
            .map(|direction| Boundary {
                id: "visible-cut".into(),
                from_id: "work".into(),
                kind: "references".into(),
                direction: direction.into(),
            })
            .into(),
    };
    for (format, expected_mime, rdf) in [
        (
            "jsonld",
            "application/ld+json",
            Some(RdfFormat::JsonLd {
                profile: Default::default(),
            }),
        ),
        ("yaml", "application/yaml", None),
        ("turtle", "text/turtle", Some(RdfFormat::Turtle)),
    ] {
        let target = format!("/exports/{format}");
        let header = p.signed(2, "POST", &target, request.as_bytes());
        let (status, mime, data) =
            p.send_with_content_type("POST", &target, request.as_bytes(), Some(&header));
        assert_eq!(status, 200, "{format} {data}");
        assert_eq!(mime, expected_mime, "{format}");
        assert!(!data.contains("secret"), "{format} leaked hidden node");
        let actual = match rdf {
            Some(rdf) => rdf_graph(rdf, &data),
            None => yaml_graph(&data),
        };
        assert_eq!(actual, expected, "{format}");
    }
}

#[test]
fn external_references_have_distinct_rdf_nodes_for_passages_and_origins() {
    let p = Project::new();
    p.bootstrap();
    let target = "https://example.invalid/source";
    for (id, start) in [("record-one", "17"), ("record-two", "41")] {
        p.check(
            1,
            "POST",
            "/nodes",
            Some(json!({"id": id, "path": format!("/spec/{id}/"), "title": id, "document": {
                "externalReferences": [{
                    "relation": "cites", "target": target, "label": "Passage",
                    "versionUri": "https://example.invalid/source/v1",
                    "selector": {"type": "lines", "rangeConvention": "one-based-inclusive",
                                 "sourceVersion": "https://example.invalid/source/v1", "value": start},
                    "digest": {"algorithm": "sha-256", "covers": "selectedPassage", "value": "abcdef"}
                }]
            }})),
            201,
        );
    }
    let body = json!({"mode":"forest"}).to_string();
    for (route, format) in [
        ("/exports/turtle", RdfFormat::Turtle),
        (
            "/exports/jsonld",
            RdfFormat::JsonLd {
                profile: Default::default(),
            },
        ),
    ] {
        let header = p.signed(1, "POST", route, body.as_bytes());
        let (status, output) = p.send("POST", route, body.as_bytes(), Some(&header));
        assert_eq!(status, 200, "{output}");
        let quads: Vec<Quad> = RdfParser::from_format(format)
            .for_slice(output.as_bytes())
            .collect::<Result<_, _>>()
            .expect("failed to parse external references");
        let property = |subject: &Term, name: &str| {
            let predicate = format!("urn:tixology:external-reference:{name}");
            quads
                .iter()
                .find(|quad| {
                    Term::from(quad.subject.clone()) == *subject
                        && quad.predicate.as_str() == predicate
                })
                .unwrap_or_else(|| panic!("missing external reference property {name}"))
                .object
                .clone()
        };
        let attached: Vec<_> = quads
            .iter()
            .filter(|quad| {
                quad.predicate.as_str() == "urn:tixology:external-reference:externalReference"
            })
            .collect();
        assert_eq!(attached.len(), 2, "{output}");
        assert_ne!(attached[0].object, attached[1].object);
        for attachment in attached {
            let reference = &attachment.object;
            let origin = named_subject(&attachment.subject);
            assert!(matches!(reference, Term::BlankNode(_)));
            assert_eq!(iri(&property(reference, "target")), target);
            assert_eq!(literal(&property(reference, "relation")), "cites");
            assert_eq!(literal(&property(reference, "label")), "Passage");
            assert_eq!(
                iri(&property(reference, "versionUri")),
                "https://example.invalid/source/v1"
            );
            let selector = property(reference, "selector");
            assert_eq!(literal(&property(&selector, "type")), "lines");
            assert_eq!(
                literal(&property(&selector, "rangeConvention")),
                "one-based-inclusive"
            );
            assert_eq!(
                iri(&property(&selector, "sourceVersion")),
                "https://example.invalid/source/v1"
            );
            assert_eq!(
                literal(&property(&selector, "value")),
                if origin.ends_with(":record-one") {
                    "17"
                } else {
                    "41"
                }
            );
            let digest = property(reference, "digest");
            assert_eq!(literal(&property(&digest, "algorithm")), "sha-256");
            assert_eq!(literal(&property(&digest, "covers")), "selectedPassage");
            assert_eq!(literal(&property(&digest, "value")), "abcdef");
        }
    }
}
