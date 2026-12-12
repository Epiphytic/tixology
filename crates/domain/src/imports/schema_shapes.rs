//! Compile the bounded schema profile in docs/schema-shapes.md.
mod eval;
pub use eval::Finding;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use oxrdf::{NamedOrBlankNode, Term};
use serde::Serialize;
use sha2::{Digest, Sha256};

use super::rdf;
use crate::Failure;

const RDF: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#";
const RDFS: &str = "http://www.w3.org/2000/01/rdf-schema#";
const SH: &str = "http://www.w3.org/ns/shacl#";
const INTEGER: &str = "http://www.w3.org/2001/XMLSchema#integer";

type Vocabulary = BTreeMap<String, BTreeSet<String>>;

// Field order participates in the v1 digest. Terms in labels and values use
// RDF syntax to preserve datatype, language and literal-versus-IRI identity.
#[derive(Debug, Serialize, Default)]
pub struct Schema {
    pub(crate) classes: Vocabulary,
    pub(crate) properties: Vocabulary,
    pub(crate) rules: BTreeMap<String, BTreeSet<Rule>>,
}

#[derive(Debug, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Rule {
    pub path: String,
    pub min: u32,
    pub max: Option<u32>,
    pub datatype: Option<String>,
    pub kind: Option<String>,
    pub values: Option<BTreeSet<String>>,
}

impl Schema {
    pub fn digest(&self) -> String {
        let json = serde_json::to_vec(self).expect("schema contains only JSON values");
        let hash = Sha256::new()
            .chain_update(b"tixology-schema-v1\0")
            .chain_update((json.len() as u64).to_be_bytes())
            .chain_update(json)
            .finalize();
        format!("{hash:x}")
    }
}

type Graph = HashMap<NamedOrBlankNode, Fields>;
#[derive(Default)]
struct Fields(HashMap<String, Vec<Term>>);

fn invalid() -> Failure {
    Failure::bad_request("missing or invalid schema field")
}

impl Fields {
    fn take(&mut self, ns: &str, key: &str) -> Vec<Term> {
        self.0.remove(&format!("{ns}{key}")).unwrap_or_default()
    }

    fn one(&mut self, ns: &str, key: &str) -> Result<Option<Term>, Failure> {
        let mut terms = self.take(ns, key);
        if terms.len() > 1 {
            return Err(Failure::bad_request(format!(
                "multiple schema values for {key}"
            )));
        }
        Ok(terms.pop())
    }

    fn count(&mut self, key: &str) -> Result<Option<u32>, Failure> {
        self.one(SH, key)?
            .map(|t| match t {
                Term::Literal(n) if n.datatype().as_str() == INTEGER => {
                    n.value().parse().map_err(|_| invalid())
                }
                _ => Err(invalid()),
            })
            .transpose()
    }

    fn finish(self) -> Result<(), Failure> {
        if let Some(key) = self.0.keys().min() {
            let name: String = key.chars().take(128).collect();
            return Err(Failure::bad_request(format!(
                "unsupported schema predicate {name}"
            )));
        }
        Ok(())
    }
}

fn iri(value: Term) -> Result<String, Failure> {
    match value {
        Term::NamedNode(n) => Ok(n.into_string()),
        _ => Err(invalid()),
    }
}

// Consume each owned node exactly once. Cycles and shared tails therefore fail
// without recursion or repeated expansion of a list or property shape.
fn consume(graph: &mut Graph, id: Term) -> Result<Fields, Failure> {
    let Term::BlankNode(n) = id else {
        return Err(invalid());
    };
    graph.remove(&n.into()).ok_or_else(invalid)
}

fn enumeration(graph: &mut Graph, mut head: Term) -> Result<BTreeSet<String>, Failure> {
    let mut values = BTreeSet::new();
    while !matches!(&head, Term::NamedNode(n) if n.as_str().strip_prefix(RDF)==Some("nil")) {
        let mut cell = consume(graph, head)?;
        let first = cell.one(RDF, "first")?.ok_or_else(invalid)?;
        if first.is_blank_node() {
            return Err(invalid());
        }
        values.insert(first.to_string());
        head = cell.one(RDF, "rest")?.ok_or_else(invalid)?;
        cell.finish()?;
    }
    Ok(values)
}

fn property(graph: &mut Graph, id: Term) -> Result<Rule, Failure> {
    let mut fields = consume(graph, id)?;
    let path = iri(fields.one(SH, "path")?.ok_or_else(invalid)?)?;
    let min = fields.count("minCount")?.unwrap_or_default();
    let max = fields.count("maxCount")?;
    if max.is_some_and(|limit| limit < min) {
        return Err(Failure::bad_request("minimum exceeds maximum"));
    }
    let datatype = fields.one(SH, "datatype")?.map(iri).transpose()?;
    let kind = fields
        .one(SH, "nodeKind")?
        .map(|value| {
            let name = iri(value)?;
            match name.strip_prefix(SH) {
                Some(
                    kind @ ("IRI" | "Literal" | "BlankNode" | "BlankNodeOrIRI"
                    | "BlankNodeOrLiteral" | "IRIOrLiteral"),
                ) => Ok(kind.to_owned()),
                _ => Err(Failure::bad_request("unsupported node kind")),
            }
        })
        .transpose()?;
    let values = fields
        .one(SH, "in")?
        .map(|v| enumeration(graph, v))
        .transpose()?;
    fields.finish()?;
    Ok(Rule {
        path,
        min,
        max,
        datatype,
        kind,
        values,
    })
}

pub fn compile(turtle: &str) -> Result<Schema, Failure> {
    if turtle.len() > rdf::MAX_GRAPH_BYTES {
        return Err(rdf::rdf_limit());
    }
    let mut graph = Graph::new();
    for t in rdf::parse_graph(turtle)? {
        graph
            .entry(t.subject)
            .or_default()
            .0
            .entry(t.predicate.into_string())
            .or_default()
            .push(t.object);
    }
    let mut schema = Schema::default();
    let mut shapes = Vec::new();
    let mut children = Graph::new();
    for (id, mut fields) in graph {
        let Some(ty) = fields.one(RDF, "type")? else {
            children.insert(id, fields);
            continue;
        };
        let ty = iri(ty)?;
        if ty.strip_prefix(SH) == Some("NodeShape") {
            shapes.push(fields);
            continue;
        }
        let vocab = if ty.strip_prefix(RDFS) == Some("Class") {
            &mut schema.classes
        } else if ty.strip_prefix(RDF) == Some("Property") {
            &mut schema.properties
        } else {
            return Err(Failure::bad_request("unsupported schema type"));
        };
        let NamedOrBlankNode::NamedNode(name) = id else {
            return Err(invalid());
        };
        let mut labels = BTreeSet::new();
        for label in fields.take(RDFS, "label") {
            if !label.is_literal() {
                return Err(invalid());
            }
            labels.insert(label.to_string());
        }
        fields.finish()?;
        vocab.insert(name.into_string(), labels);
    }
    for mut shape in shapes {
        let target = iri(shape.one(SH, "targetClass")?.ok_or_else(invalid)?)?;
        if !schema.classes.contains_key(&target) {
            return Err(Failure::bad_request("undeclared target class"));
        }
        let rules = schema.rules.entry(target).or_default();
        let properties = shape.take(SH, "property");
        if properties.is_empty() {
            return Err(invalid());
        }
        for id in properties {
            rules.insert(property(&mut children, id)?);
        }
        shape.finish()?;
    }
    if !children.is_empty() || schema.rules.is_empty() {
        return Err(Failure::bad_request(
            "unsupported schema node or missing shape",
        ));
    }
    Ok(schema)
}

#[cfg(test)]
mod tests {
    use super::*;
    const COMPANY: &str = include_str!("../../../../qa/fixtures/schemas/company.ttl");
    const RESEARCH: &str = include_str!("../../../../qa/fixtures/schemas/research.ttl");
    fn hash(input: &str) -> String {
        compile(input).unwrap().digest()
    }

    #[test]
    fn independent_profiles() {
        assert_eq!(
            hash(COMPANY),
            "60bf175e5c34059ecf26f81c03921f6b8b70551365a22a3f21a4dd3266d276af"
        );
        assert_eq!(
            hash(RESEARCH),
            "687193a6c0ae67c42d67fe36407c1b44de16f7d8e94825be85b61c02bb998f1c"
        );
    }

    #[test]
    fn canonical_model() {
        let mut lines: Vec<_> = COMPANY.lines().collect();
        lines[4..].reverse();
        let shuffled = lines
            .join("\n")
            .replace("_:role", "_:anonymous")
            .replace("_:employee", "_:node")
            .replace("\"manager\" \"staff\"", "\"staff\" \"manager\"");
        assert_eq!(hash(COMPANY), hash(&shuffled));
        for (old, new) in [
            ("maxCount 1", "maxCount 2"),
            ("manager", "director"),
            ("Employee\"", "Human\""),
            ("path c:role", "path c:task"),
        ] {
            assert_ne!(hash(COMPANY), hash(&COMPANY.replace(old, new)));
        }
    }

    #[test]
    fn rejects_unsupported_or_ambiguous_shapes() {
        for extra in [
            "c:Employee <http://www.w3.org/2002/07/owl#imports> c:other .",
            "_:employee sh:sparql [] .",
            "_:role sh:pattern \".+\" .",
            "_:role sh:path c:other .",
            "_:role sh:minCount 0 .",
            "c:other rdfs:label \"Unknown\" .",
            "_:other sh:path c:role .",
        ] {
            let e = compile(&format!("{COMPANY}{extra}")).unwrap_err();
            assert_eq!(e.status, 400, "{extra}");
            assert!(!e.body["error"].as_str().unwrap().is_empty());
        }
        for (old, new) in [
            ("targetClass c:Employee", "targetClass c:missing"),
            ("path c:role", "path (c:role)"),
            ("minCount 1", "minCount 2"),
            ("maxCount 1", "maxCount \"2\""),
            ("minCount 1", "minCount -1"),
            (
                "in (\"manager\" \"staff\")",
                "in _:l . _:l rdf:first 1 ; rdf:rest _:l",
            ),
            ("in (\"manager\" \"staff\")", "in ([])"),
            ("in (\"manager\" \"staff\")", "nodeKind c:bad"),
            ("in (\"manager\" \"staff\")", "datatype \"string\""),
            (
                r#"in ("manager" "staff")"#,
                "in _:shared . _:employee sh:property _:x . _:x sh:path c:role ; sh:in _:shared . _:shared rdf:first 1 ; rdf:rest rdf:nil",
            ),
        ] {
            assert_eq!(
                compile(&COMPANY.replace(old, new)).unwrap_err().status,
                400,
                "{new}"
            );
        }
        assert!(compile("").is_err());
    }

    #[test]
    fn diagnostics_identify_unsupported_predicates_without_echoing_values() {
        let bad = format!("{COMPANY}_:employee sh:sparql \"untrusted payload\" .");
        let failure = compile(&bad).unwrap_err();
        let message = failure.body["error"].as_str().unwrap();
        assert!(message.contains("sparql"), "{message}");
        assert!(!message.contains("payload"));
    }

    #[test]
    fn research_rules_and_node_kinds() {
        let schema = compile(RESEARCH).unwrap();
        let mut rules = schema.rules["urn:research:Claim"].iter();
        let evidence = rules.next().unwrap();
        assert_eq!(evidence.path, "urn:research:evidence");
        assert_eq!(evidence.kind.as_deref(), Some("IRI"));
        assert_eq!(evidence.min, 1);
        assert_eq!(
            rules.next().unwrap().datatype.as_deref(),
            Some("http://www.w3.org/2001/XMLSchema#string")
        );
        for kind in [
            "Literal",
            "BlankNode",
            "BlankNodeOrIRI",
            "BlankNodeOrLiteral",
            "IRIOrLiteral",
        ] {
            let variant = RESEARCH.replace("sh:IRI", &format!("sh:{kind}"));
            assert_ne!(schema.digest(), hash(&variant));
        }
    }

    #[test]
    fn enforces_bounds() {
        for text in [
            format!("{COMPANY}{}", " ".repeat(262144)),
            COMPANY.to_owned() + &"c:role a rdf:Property .\n".repeat(2048),
            COMPANY.replace("\"manager\"", &"1 ".repeat(256)),
        ] {
            assert_eq!(compile(&text).unwrap_err().status, 413);
        }
    }
}
