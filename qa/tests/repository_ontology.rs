//! Validate the checked-in repository graphs offline, without starting a host.
use std::{collections::HashSet, fs, path::Path};

#[path = "../support/repository_ontology.rs"]
mod reader;

use oxrdf::{NamedOrBlankNode, Term, Triple};
use oxrdfio::{RdfFormat, RdfParser};

const NS: &str = "urn:tixology:repo:";
const BLOB: &str = "https://github.com/Epiphytic/tixology/blob/main/";
const TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";

fn check_single_stage_statement_limit(family: &str, count: usize) -> Result<(), String> {
    const MAX_STATEMENTS: usize = 20_480;
    if count > MAX_STATEMENTS {
        return Err(format!(
            "{family} has {count} statements, exceeding the single-source limit of {MAX_STATEMENTS}"
        ));
    }
    Ok(())
}

#[test]
fn mutable_repository_statement_guard_accepts_limit_and_rejects_next_statement() {
    assert_eq!(
        check_single_stage_statement_limit("specification", 20_480),
        Ok(())
    );
    assert_eq!(
        check_single_stage_statement_limit("specification", 20_481),
        Err(
            "specification has 20481 statements, exceeding the single-source limit of 20480".into()
        )
    );
}

#[test]
fn mutable_repository_graphs_fit_single_stage_statement_limit() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    for family in ["specification", "vocabulary"] {
        let statements: HashSet<_> = reader::documents(root, family, parse)
            .unwrap()
            .into_iter()
            .flat_map(|(_, triples)| triples)
            .collect();
        check_single_stage_statement_limit(family, statements.len())
            .unwrap_or_else(|error| panic!("{error}"));
    }
}

#[test]
fn repository_graphs_resolve_vocabulary_capabilities_and_evidence() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut quads = Vec::new();
    for family in ["vocabulary", "specification", "history"] {
        quads.extend(
            reader::documents(root, family, parse)
                .unwrap()
                .into_iter()
                .flat_map(|(_, triples)| triples),
        );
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
fn repository_reader_follows_links_once_and_keeps_blank_scopes() {
    let root = std::env::temp_dir().join(format!("tix-linked-ontology-{}", std::process::id()));
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    fs::create_dir(&root).unwrap();
    let _cleanup = Cleanup(root.clone());
    let directory = root.join("docs/ontology");
    fs::create_dir_all(directory.join("history")).unwrap();
    let link = |module: &str| {
        format!(
            "<urn:h> <http://www.w3.org/2002/07/owl#imports> <{BLOB}docs/ontology/history/{module}.ttl> .\n"
        )
    };
    fs::write(directory.join("history.ttl"), link("a") + &link("b")).unwrap();
    let blank = "_:local <urn:p> <urn:o> .\n";
    fs::write(directory.join("history/a.ttl"), link("b") + blank).unwrap();
    fs::write(directory.join("history/b.ttl"), link("a") + blank).unwrap();

    let documents = reader::documents(&root, "history", parse).unwrap();
    assert_eq!(documents.len(), 3);
    let subjects: HashSet<_> = documents
        .into_iter()
        .flat_map(|(_, triples)| triples)
        .filter_map(|triple| match triple.subject {
            NamedOrBlankNode::BlankNode(node) => Some(node),
            _ => None,
        })
        .collect();
    assert_eq!(subjects.len(), 2);
    fs::remove_file(directory.join("history/b.ttl")).unwrap();
    assert!(reader::documents(&root, "history", parse).is_err());
    fs::write(
        directory.join("history/b.ttl"),
        link("../specification/escape"),
    )
    .unwrap();
    assert!(reader::documents(&root, "history", parse).is_err());
}

fn parse(data: &[u8]) -> Result<Vec<Triple>, oxrdfio::RdfSyntaxError> {
    RdfParser::from_format(RdfFormat::Turtle)
        .for_slice(data)
        .map(|quad| quad.map(Triple::from))
        .collect()
}

#[path = "../support/code_ontology.rs"]
mod code_ontology;
