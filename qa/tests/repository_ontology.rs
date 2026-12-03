//! Validate the checked-in repository graphs offline, without starting a host.
use std::{collections::HashSet, fs, path::Path};

use oxrdf::{NamedOrBlankNode, Quad, Term};
use oxrdfio::{RdfFormat, RdfParser};

const NS: &str = "urn:tixology:repo:";
const BLOB: &str = "https://github.com/Epiphytic/tixology/blob/main/";
const TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";

fn objects<'a>(quads: &'a [Quad], subject: &NamedOrBlankNode, predicate: &str) -> Vec<&'a Term> {
    quads
        .iter()
        .filter(|q| &q.subject == subject && q.predicate.as_str() == predicate)
        .map(|q| &q.object)
        .collect()
}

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
            "PullRequest" => &["number", "url", "affects"],
            _ => continue,
        };
        for name in required {
            assert!(
                !objects(&quads, &q.subject, &format!("{NS}{name}")).is_empty(),
                "{} lacks {name}",
                q.subject
            );
        }
    }
}
