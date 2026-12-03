//! Portable serializations of an already-authorized Tixology graph.

use std::{collections::BTreeMap, fmt, fmt::Write as _};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const VOCAB: &str = "urn:tixology:vocab:";
const RELATION: &str = "urn:tixology:relation:";
const RDF_TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
const RDF_JSON: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#JSON";
const XSD_INTEGER: &str = "http://www.w3.org/2001/XMLSchema#integer";

#[derive(Debug)]
pub enum RenderError {
    UnsupportedFormat(String),
    InvalidGraph(serde_json::Error),
    Yaml(serde_yaml_ng::Error),
}

impl fmt::Display for RenderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedFormat(format) => write!(f, "unsupported ontology format {format:?}"),
            Self::InvalidGraph(error) => write!(f, "invalid export graph: {error}"),
            Self::Yaml(error) => write!(f, "YAML serialization failed: {error}"),
        }
    }
}

impl std::error::Error for RenderError {}

#[derive(Deserialize, Serialize)]
struct Graph {
    nodes: Vec<Node>,
    edges: Vec<Edge>,
    boundaries: Vec<Boundary>,
    #[serde(flatten)]
    metadata: BTreeMap<String, Value>,
}

#[derive(Deserialize, Serialize)]
struct Node {
    id: String,
    path: String,
    title: String,
    tree: String,
    document: Value,
    version: u64,
}

#[derive(Deserialize, Serialize)]
struct Edge {
    from_id: String,
    to_id: String,
    kind: String,
}

#[derive(Deserialize, Serialize)]
struct Boundary {
    id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    from_id: Option<String>,
    kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    direction: Option<Direction>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Direction {
    Incoming,
    Outgoing,
}

impl Direction {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Incoming => "incoming",
            Self::Outgoing => "outgoing",
        }
    }
}

#[derive(Serialize)]
struct YamlExport<'a> {
    project: &'a str,
    #[serde(flatten)]
    graph: Graph,
}

/// Returns the MIME type and body for `jsonld`, `yaml` or `turtle` (`ttl`).
///
/// The caller provides the authorized graph and its stable project key. The
/// renderer preserves the selected nodes, relations and boundaries.
pub fn render(format: &str, project: &str, graph: &Value) -> Result<(String, String), RenderError> {
    let mime = match format {
        "jsonld" => "application/ld+json",
        "yaml" => "application/yaml",
        "turtle" | "ttl" => "text/turtle",
        _ => return Err(RenderError::UnsupportedFormat(format.into())),
    };
    let mut graph = Graph::deserialize(graph).map_err(RenderError::InvalidGraph)?;
    graph.metadata.remove("project");

    let body = match format {
        "yaml" => {
            serde_yaml_ng::to_string(&YamlExport { project, graph }).map_err(RenderError::Yaml)?
        }
        "jsonld" => rdf(project, graph).json_ld(),
        _ => rdf(project, graph).turtle(),
    };
    Ok((mime.into(), body))
}

enum Term {
    Iri(String),
    Text(String),
    Typed(String, &'static str),
}

#[derive(Default)]
struct Rdf(BTreeMap<String, BTreeMap<String, Vec<Term>>>);

impl Rdf {
    fn add(&mut self, subject: &str, predicate: impl Into<String>, object: Term) {
        self.0
            .entry(subject.into())
            .or_default()
            .entry(predicate.into())
            .or_default()
            .push(object);
    }

    fn text(&mut self, subject: &str, property: &str, value: String) {
        self.add(subject, format!("{VOCAB}{property}"), Term::Text(value));
    }

    fn json_ld(self) -> String {
        let graph: Vec<_> = self
            .0
            .into_iter()
            .map(|(id, properties)| {
                let mut node = serde_json::Map::new();
                node.insert("@id".into(), json!(id));
                for (predicate, terms) in properties {
                    let values = terms
                        .into_iter()
                        .map(|term| match term {
                            Term::Iri(iri) => json!({ "@id": iri }),
                            Term::Text(text) => json!(text),
                            Term::Typed(text, datatype) => {
                                json!({ "@value": text, "@type": datatype })
                            }
                        })
                        .collect();
                    node.insert(predicate, Value::Array(values));
                }
                Value::Object(node)
            })
            .collect();
        serde_json::to_string_pretty(&json!({ "@graph": graph }))
            .expect("JSON values are serializable")
    }

    fn turtle(self) -> String {
        let mut output = String::new();
        for (subject, properties) in self.0 {
            for (predicate, terms) in properties {
                for term in terms {
                    let object = match term {
                        Term::Iri(iri) => format!("<{iri}>"),
                        Term::Text(text) => json!(text).to_string(),
                        Term::Typed(text, datatype) => format!("{}^^<{datatype}>", json!(text)),
                    };
                    writeln!(output, "<{subject}> <{predicate}> {object} .")
                        .expect("writing to a String is infallible");
                }
            }
        }
        output
    }
}

fn rdf(project: &str, graph: Graph) -> Rdf {
    let mut rdf = Rdf::default();
    let project_segment = iri_segment(project);
    let project_iri = format!("urn:tixology:project:{project_segment}");
    let node_iri = |id: &str| format!("urn:tixology:node:{project_segment}:{}", iri_segment(id));

    rdf.add(&project_iri, RDF_TYPE, Term::Iri(format!("{VOCAB}Project")));
    rdf.text(&project_iri, "projectKey", project.into());
    if !graph.metadata.is_empty() {
        rdf.add(
            &project_iri,
            format!("{VOCAB}metadata"),
            Term::Typed(json!(graph.metadata).to_string(), RDF_JSON),
        );
    }

    for node in graph.nodes {
        let iri = node_iri(&node.id);
        rdf.add(&project_iri, format!("{VOCAB}node"), Term::Iri(iri.clone()));
        rdf.add(&iri, RDF_TYPE, Term::Iri(format!("{VOCAB}Node")));
        rdf.text(&iri, "id", node.id);
        rdf.text(&iri, "path", node.path);
        rdf.text(&iri, "title", node.title);
        rdf.text(&iri, "tree", node.tree);
        rdf.add(
            &iri,
            format!("{VOCAB}document"),
            Term::Typed(node.document.to_string(), RDF_JSON),
        );
        rdf.add(
            &iri,
            format!("{VOCAB}version"),
            Term::Typed(node.version.to_string(), XSD_INTEGER),
        );
    }
    for edge in graph.edges {
        rdf.add(
            &node_iri(&edge.from_id),
            format!("{RELATION}{}", iri_segment(&edge.kind)),
            Term::Iri(node_iri(&edge.to_id)),
        );
    }
    for boundary in graph.boundaries {
        let anchor_segment = boundary.from_id.as_ref().map_or_else(
            || "unanchored".into(),
            |id| format!("anchor:{}", iri_segment(id)),
        );
        let mut iri = format!(
            "urn:tixology:boundary:{project_segment}:{anchor_segment}:{}:{}",
            iri_segment(&boundary.id),
            iri_segment(&boundary.kind)
        );
        if let Some(direction) = &boundary.direction {
            iri.push(':');
            iri.push_str(direction.as_str());
        }
        rdf.add(
            &project_iri,
            format!("{VOCAB}boundary"),
            Term::Iri(iri.clone()),
        );
        rdf.add(&iri, RDF_TYPE, Term::Iri(format!("{VOCAB}Boundary")));
        rdf.text(&iri, "id", boundary.id);
        rdf.text(&iri, "boundaryKind", boundary.kind);
        if let Some(direction) = boundary.direction {
            rdf.text(&iri, "boundaryDirection", direction.as_str().into());
        }
        if let Some(anchor) = boundary.from_id {
            rdf.add(&iri, format!("{VOCAB}anchor"), Term::Iri(node_iri(&anchor)));
        }
    }

    rdf
}

fn iri_segment(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                encoded.push(char::from(byte));
            }
            _ => write!(encoded, "%{byte:02X}").expect("writing to a String is infallible"),
        }
    }
    encoded
}
