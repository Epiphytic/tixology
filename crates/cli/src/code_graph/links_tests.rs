use super::*;

const CAP: &str = "urn:tixology:repo:fixtureCapability";
const LINK: &str = "links/index.ttl";
const PY: &str =
    "class Example:\n    def method(self):\n        def helper(): pass\n        return helper()\n";

fn turtle(mut output: Modules) -> Modules {
    output.retain(|path, _| path.ends_with(".ttl"));
    output
}

fn project() -> tempfile::TempDir {
    fixture(&[
        (
            "docs/ontology/specification.ttl",
            "<urn:tixology:repo:specification> <http://www.w3.org/2002/07/owl#imports> <https://github.com/Epiphytic/tixology/blob/main/docs/ontology/specification/area.ttl> .",
        ),
        (
            "docs/ontology/specification/area.ttl",
            r#"<urn:tixology:repo:fixtureCapability> a <urn:tixology:repo:Capability> ;
               <http://www.w3.org/2000/01/rdf-schema#label> "Fixture" ."#,
        ),
        (
            "docs/ontology/specification/unreachable.ttl",
            "<urn:tixology:repo:unreachable> a <urn:tixology:repo:Capability> .",
        ),
        ("pkg/code.py", PY),
        ("guide.md", "# Guide\n"),
    ])
}

fn mapping(label: &str) -> serde_json::Value {
    let source = PY.as_bytes();
    let path = "pkg/code.py";
    let file = symbols::SourceFile::new(path, Some(source)).unwrap();
    let mut builder = symbols::Builder::default();
    builder.add_python(&file, &python::extract(source)).unwrap();
    let id = builder
        .finish()
        .symbols
        .into_iter()
        .find(|s| s.label == label)
        .unwrap()
        .id
        .0;
    serde_json::json!({
        "capability": CAP,
        "path": path,
        "scheme": symbols::SCHEME,
        "target": id,
        "relationship": "implementation",
        "contract": "Maps the implementation for the fixture capability.",
        "reviewer_evidence": "Fixture review."
    })
}

fn write_mapping(root: &Path, json: &str) {
    fs::write(root.join(REVIEWED_LINKS), json).unwrap();
    git(root, &["add", REVIEWED_LINKS]);
}

#[test]
fn reviewed_links_are_separate_and_traverse_resolved_helpers() {
    let temp = project();
    let root = temp.path();
    check(root, Mode::Refresh).unwrap();
    let old = existing(root).unwrap();
    write_mapping(root, "[\n ]");
    check(root, Mode::Refresh).unwrap();
    let empty = existing(root).unwrap();
    assert_eq!(turtle(old), turtle(empty.clone()));
    let item = mapping("method");
    let target = item["target"].as_str().unwrap();
    write_mapping(
        root,
        &serde_json::json!({"version":1,"mappings":[item]}).to_string(),
    );
    assert!(check(root, Mode::Check).is_err());
    check(root, Mode::Refresh).unwrap();
    check(root, Mode::Check).unwrap();
    let links = existing(root).unwrap();
    let link_graph = &links[LINK];
    assert!(link_graph.contains(&format!(r#"<{CAP}> code:capabilityLabel "Fixture""#)));
    let symbol_iri = |id| format!("<{NS}symbol/{id}>");
    let target = symbol_iri(target);
    let helper = mapping("helper");
    let helper = symbol_iri(helper["target"].as_str().unwrap());
    let (rows, reachable, _) = closure(&turtle(links.clone()));
    let index = format!("<{NS}index>");
    let link_iri = format!("<{NS}links>");
    for (from, predicate, to) in [
        (&index, "capabilityLinks", link_iri.as_str()),
        (
            &index,
            "repositorySpecification",
            "<urn:tixology:repo:specification>",
        ),
        (
            &index,
            "repositoryVocabulary",
            "<https://github.com/Epiphytic/tixology/blob/main/docs/ontology/vocabulary.ttl>",
        ),
        (&format!("<{CAP}>"), "implementedBySymbol", &target),
        (&target, "referencesSymbol", &helper),
        (&helper, "parent", &target),
    ] {
        assert!(
            rows.iter()
                .any(|row| row.predicate.as_str() == format!("{NS}{predicate}")
                    && row.subject.to_string() == *from
                    && row.object.to_string() == to),
            "{predicate}"
        );
    }
    assert!(reachable.contains(&format!("{NS}links")));
    assert_eq!(link_graph.matches("code:mappedSymbolCount").count(), 9);
    for (path, text) in turtle(empty.clone()) {
        if path != "index.ttl" {
            assert_eq!(links[&path], text);
        }
    }
    assert_ne!(empty[manifest::ROOT], links[manifest::ROOT]);
    let limits = bounds::Limits {
        bytes: 2400,
        triples: 12,
    };
    let tool = Path::new("missing-fixture-analyzer");
    let digest = run_with_limits(root, Mode::Refresh, tool, limits).unwrap();
    verify_checkout(root, &digest, LINK).unwrap();
    let split = existing(root).unwrap();
    assert!(split.keys().any(|p| p.starts_with("links/") && p != LINK));
    assert_eq!(
        run_with_limits(root, Mode::Check, tool, limits).unwrap(),
        digest
    );
    write_mapping(root, "[]");
    check(root, Mode::Refresh).unwrap();
    let cleared = existing(root).unwrap();
    assert_ne!(cleared[manifest::ROOT], empty[manifest::ROOT]);
    assert_eq!(turtle(cleared), turtle(empty));
}

#[test]
fn invalid_reviewed_links_fail_before_publication() {
    let temp = project();
    let root = temp.path();
    check(root, Mode::Refresh).unwrap();
    let before = existing(root).unwrap();
    let valid = mapping("method");
    for (field, value, expected) in [
        (
            "capability",
            "urn:tixology:repo:unreachable",
            "unknown capability",
        ),
        ("path", "guide.md", "path mismatch"),
        ("scheme", "stale", "OutdatedScheme"),
        ("target", "not-an-id", "InvalidTarget"),
        ("target", &"0".repeat(64), "Unindexed"),
        ("reviewer_evidence", " ", "empty"),
        ("relationship", "invented", "unknown variant"),
        ("extra", "surprise", "unknown field"),
    ] {
        let mut changed = valid.clone();
        changed[field] = value.into();
        let raw = serde_json::json!({"version":1,"mappings":[changed]}).to_string();
        write_mapping(root, &raw);
        let error = check(root, Mode::Refresh).expect_err("invalid mapping accepted");
        assert!(error.contains(expected), "{field}: {error}");
        assert_eq!(existing(root).unwrap(), before);
    }
}

#[test]
fn invalid_reviewed_document_rejects_duplicates_and_versions() {
    let temp = project();
    let root = temp.path();
    let valid = mapping("method").to_string();
    for (raw, expected) in [
        (format!("[1,[{valid}]]"), "versioned object"),
        (
            format!(r#"{{"version":2,"mappings":[{valid}]}}"#),
            "version",
        ),
        (
            format!(r#"{{"version":1,"mappings":[{valid},{valid}]}}"#),
            "duplicate mapping",
        ),
        (
            format!(r#"{{"version":1,"version":1,"mappings":[{valid}]}}"#),
            "duplicate field",
        ),
    ] {
        write_mapping(root, &raw);
        let error = check(root, Mode::Refresh).expect_err("invalid mapping accepted");
        assert!(error.contains(expected), "{error}");
        assert!(!root.join(OUTPUT).exists());
    }
}

#[test]
fn shipped_mappings_cite_history_pull_requests_affecting_the_capability() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut history = Vec::new();
    for module in ["repository-ontologies", "rdf-publication"] {
        let path = root.join(format!("docs/ontology/history/{module}.ttl"));
        history.extend(triples(&fs::read_to_string(path).unwrap()));
    }
    let document: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join(REVIEWED_LINKS)).unwrap()).unwrap();
    let mappings = document["mappings"].as_array().unwrap();
    assert_eq!(mappings.len(), 8);
    let subjects = |predicate: &str, object: &str| {
        history
            .iter()
            .filter(|row| {
                row.predicate.as_str() == predicate
                    && matches!(&row.object, Term::NamedNode(node) if node.as_str() == object)
            })
            .map(|row| &row.subject)
            .collect::<Vec<_>>()
    };
    let pull_requests = subjects(
        "http://www.w3.org/1999/02/22-rdf-syntax-ns#type",
        "urn:tixology:repo:PullRequest",
    );
    for row in mappings {
        let evidence = row["reviewer_evidence"].as_str().unwrap();
        let capability = row["capability"].as_str().unwrap();
        let affects = subjects("urn:tixology:repo:affects", capability);
        assert!(
            subjects("urn:tixology:repo:url", evidence)
                .iter()
                .any(|pr| pull_requests.contains(pr) && affects.contains(pr)),
            "{evidence} does not affect {capability}"
        );
    }
}
