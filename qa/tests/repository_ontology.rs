//! Validate the checked-in repository graphs offline, without starting a host.
use std::{collections::HashSet, fs, path::Path};

use oxrdf::{NamedOrBlankNode, Term};
use oxrdfio::{RdfFormat, RdfParser};

const NS: &str = "urn:tixology:repo:";
const BLOB: &str = "https://github.com/Epiphytic/tixology/blob/main/";
const TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";

#[test]
fn repository_graphs_resolve_vocabulary_capabilities_and_evidence() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut quads = Vec::new();
    for file in ["vocabulary.ttl", "specification.ttl", "history.ttl"] {
        let source = fs::read(root.join("docs/ontology").join(file)).unwrap();
        for quad in RdfParser::from_format(RdfFormat::Turtle).for_slice(&source) {
            quads.push(quad.unwrap_or_else(|err| panic!("{file}: {err}")));
        }
    }
    let subjects: HashSet<_> = quads
        .iter()
        .filter_map(|q| match &q.subject {
            NamedOrBlankNode::NamedNode(n) => Some(n.as_str()),
            _ => None,
        })
        .collect();
    for required in [
        "specification",
        "history",
        "Capability",
        "PullRequest",
        "Decision",
    ] {
        assert!(
            subjects.contains(format!("{NS}{required}").as_str()),
            "missing {required}"
        );
    }
    let has_class = |iri: &str, class: &str| {
        quads.iter().any(|q| {
            matches!(&q.subject, NamedOrBlankNode::NamedNode(subject) if subject.as_str() == iri)
                && q.predicate.as_str() == TYPE
                && matches!(&q.object, Term::NamedNode(object) if object.as_str().strip_prefix(NS) == Some(class))
        })
    };
    assert!(
        !has_class("urn:tixology:repo:history", "Capability"),
        "repository history and project history entries need distinct IRIs"
    );
    for q in &quads {
        let p = q.predicate.as_str();
        if p.starts_with(NS) {
            assert!(subjects.contains(p), "undefined predicate in {q}");
        }
        if let Term::NamedNode(n) = &q.object {
            let iri = n.as_str();
            if iri.starts_with(NS) {
                assert!(subjects.contains(iri), "unresolved reference in {q}");
            }
            if let Some(path) = iri.strip_prefix(BLOB) {
                let path = path.split('#').next().unwrap();
                assert!(root.join(path).is_file(), "missing evidence file in {q}");
            }
        }
        if p.strip_prefix(NS) == Some("affects") || p.strip_prefix(NS) == Some("partOf") {
            let Term::NamedNode(target) = &q.object else {
                panic!("expected a specification subject in {q}")
            };
            assert!(
                has_class(target.as_str(), "Capability")
                    || has_class(target.as_str(), "Specification"),
                "expected a specification subject in {q}"
            );
        }
        if p != TYPE {
            continue;
        }
        let Term::NamedNode(class) = &q.object else {
            continue;
        };
        let Some(class) = class.as_str().strip_prefix(NS) else {
            continue;
        };
        let required: &[&str] = match class {
            "Capability" => &["partOf", "implementedBy", "verifiedBy"],
            "Decision" => &["affects", "recordedIn", "evidence"],
            "PullRequest" => &["number", "url", "state", "affects"],
            _ => continue,
        };
        for name in required {
            assert!(
                quads.iter().any(|other| other.subject == q.subject
                    && other.predicate.as_str() == format!("{NS}{name}")),
                "{} lacks {name}",
                q.subject
            );
        }
    }
}

#[test]
fn checked_in_history_fits_its_current_rdf_processing_budget() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../docs/ontology/history.ttl");
    let source = fs::read(path).unwrap();
    let mut parsed = 0;
    let mut expanded = 0;
    for quad in RdfParser::from_format(RdfFormat::Turtle).for_slice(&source) {
        let quad = quad.unwrap();
        parsed += 1;
        expanded += oxrdf::Triple::new(quad.subject, quad.predicate, quad.object)
            .to_string()
            .len()
            + 3; // Space, period, newline match the import's canonical accounting.
    }
    const MAX_TRIPLES: usize = 2_048;
    const MAX_BYTES: usize = 256 * 1024;
    eprintln!(
        "history: {parsed}/{MAX_TRIPLES} parsed triples, {expanded}/{MAX_BYTES} expanded bytes"
    );
    assert!(
        parsed <= MAX_TRIPLES && expanded <= MAX_BYTES,
        "history needs a publication scaling decision before it can round trip"
    );
}
