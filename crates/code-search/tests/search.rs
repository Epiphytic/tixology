use std::path::Path;

use tixology_code_search::{
    FormatOptions, KindFilter, Language, QueryOptions, RecordKind, SearchStatus, extract, format,
    rank, tokenize,
};

#[test]
fn tokenizes_camel_snake_kebab_and_paths() {
    assert_eq!(
        tokenize::split_identifier("workflowBuilderScopeWakePreview"),
        ["workflow", "builder", "scope", "wake", "preview"]
    );
    assert_eq!(
        tokenize::split_identifier("integrations/agent-turn/scripts/role_standby.py"),
        [
            "integrations",
            "agent",
            "turn",
            "scripts",
            "role",
            "standby",
            "py"
        ]
    );
    assert_eq!(
        tokenize::split_identifier("Custody::acknowledge"),
        ["custody", "acknowledge"]
    );
    assert_eq!(
        tokenize::split_identifier("HTMLParserHTTP2"),
        ["html", "parser", "http", "2"]
    );
}

#[test]
fn extracts_repo_paths_from_github_blob_urls_and_literals() {
    assert_eq!(
        tokenize::extract_repo_path(
            "https://github.com/Epiphytic/tixology/blob/main/crates/agent-supervisor/src/custody.rs#L180-L198"
        )
        .as_deref(),
        Some("crates/agent-supervisor/src/custody.rs")
    );
    assert_eq!(
        tokenize::extract_repo_path(
            "<https://github.com/Epiphytic/tixology/blob/ecf0cb365a328e5d16ca169daf2f3f4fbde2a9a3/integrations/agent-turn/scripts/role_standby.py>"
        )
        .as_deref(),
        Some("integrations/agent-turn/scripts/role_standby.py")
    );
    assert_eq!(
        tokenize::extract_repo_path("crates/agentd/src/daemon.rs").as_deref(),
        Some("crates/agentd/src/daemon.rs")
    );
    assert_eq!(tokenize::extract_repo_path("https://example.org/foo"), None);
    assert_eq!(tokenize::extract_repo_path("../escape.rs"), None);
}

#[test]
fn extracts_rust_symbols_with_qualified_names_and_docs() {
    let src = r#"//! Module doc.

pub struct Custody {
    entries: Vec<String>,
}

impl Custody {
    /// Acknowledge a routed item without releasing custody.
    pub fn acknowledge(&mut self, id: &str) -> Result<(), String> {
        let _ = id;
        Ok(())
    }
}

pub async fn run_daemon(port: u16) -> bool {
    port > 0
}
"#;
    let records = extract::extract_rust("crates/agent-supervisor/src/custody.rs", src);
    let custody = records
        .iter()
        .find(|r| r.name == "Custody" && r.kind == RecordKind::Struct)
        .expect("struct Custody");
    assert_eq!(custody.line, 3);
    let ack = records
        .iter()
        .find(|r| r.name == "acknowledge")
        .expect("method acknowledge");
    assert_eq!(ack.kind, RecordKind::Method);
    assert_eq!(ack.qualified_name, "Custody::acknowledge");
    assert_eq!(ack.line, 9);
    assert!(ack.signature.contains("pub fn acknowledge"));
    assert!(ack.doc.contains("Acknowledge a routed item"));
    let daemon = records
        .iter()
        .find(|r| r.name == "run_daemon")
        .expect("async fn run_daemon");
    assert_eq!(daemon.kind, RecordKind::Function);
    assert_eq!(daemon.line, 15);
}

#[test]
fn extracts_python_classes_functions_and_methods() {
    let src = r#""""Standby role coordinator."""

class StandbyLoop:
    """Manage role polling."""

    def dispatch_once(self, role: str) -> bool:
        """Poll one signed queue once."""
        return bool(role)


async def run_observer(path: str) -> None:
    """Sample active workers."""
    pass
"#;
    let records = extract::extract_python("integrations/agent-turn/scripts/role_standby.py", src);
    let cls = records
        .iter()
        .find(|r| r.name == "StandbyLoop")
        .expect("StandbyLoop");
    assert_eq!(cls.kind, RecordKind::Class);
    assert_eq!(cls.line, 3);
    let method = records
        .iter()
        .find(|r| r.name == "dispatch_once")
        .expect("dispatch_once");
    assert_eq!(method.kind, RecordKind::Method);
    assert_eq!(method.qualified_name, "StandbyLoop.dispatch_once");
    assert_eq!(method.line, 6);
    assert!(method.doc.contains("Poll one signed queue once"));
    let obs = records
        .iter()
        .find(|r| r.name == "run_observer")
        .expect("run_observer");
    assert_eq!(obs.kind, RecordKind::Function);
    assert_eq!(obs.line, 11);
}

#[test]
fn extracts_markdown_headings_and_ontology_links() {
    let md = "# Guide\nIntro line.\n\n## Search flow\nUse tix code search.\n";
    let md_recs = extract::extract_markdown("docs/guide.md", md);
    assert_eq!(md_recs.len(), 2);
    assert_eq!(md_recs[1].name, "Search flow");
    assert_eq!(md_recs[1].qualified_name, "Guide > Search flow");
    assert_eq!(md_recs[1].line, 4);
    assert!(md_recs[1].doc.contains("Use tix code search"));

    let ttl = r#"
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix tx: <urn:tixology:repo:> .

tx:repositoryCodeSearch a tx:Capability ;
    rdfs:label "Search and rank local code symbols" ;
    rdfs:comment "Compact local code symbol search. Additional prose." ;
    tx:implementedBy <https://github.com/Epiphytic/tixology/blob/main/crates/code-search/src/rank.rs> .
"#;
    let ont_recs = extract::extract_ontology("docs/ontology/specification/repo.ttl", ttl);
    let cap = ont_recs
        .iter()
        .find(|r| r.kind == RecordKind::Capability)
        .expect("capability");
    assert_eq!(cap.name, "Search and rank local code symbols");
    assert!(
        cap.files
            .contains(&"crates/code-search/src/rank.rs".to_string())
    );
}

#[test]
fn ranks_exact_implementation_above_tests_and_formats_compactly() {
    let mut records = Vec::new();
    records.extend(extract::extract_rust(
        "crates/agent-supervisor/src/custody.rs",
        "pub fn acknowledge(id: &str) {}\n",
    ));
    records.extend(extract::extract_rust(
        "crates/agent-supervisor/tests/supervision.rs",
        "fn test_acknowledge_retry() { acknowledge(\"a\"); }\n",
    ));
    records.extend(extract::extract_markdown(
        "docs/notes.md",
        "# Acknowledge\nMentions acknowledge in prose.\n",
    ));
    let mut opts = QueryOptions::new("acknowledge");
    opts.limit = 5;
    let (hits, total) = rank::search_records(&records, &opts);
    assert!(total >= 3);
    assert_eq!(hits[0].path, "crates/agent-supervisor/src/custody.rs");
    assert_eq!(hits[0].name, "acknowledge");

    let resp = tixology_code_search::SearchResponse {
        version: 3,
        status: SearchStatus::Current,
        elapsed_ms: 4,
        indexed_files: 3,
        reparsed_files: 0,
        total_matches: total,
        results: hits,
        reason: None,
    };
    let text = format::render_text(
        &resp,
        FormatOptions {
            json: false,
            excerpt: false,
        },
    );
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), resp.results.len());
    for line in lines {
        assert!(line.len() <= 260, "compact line exceeded 260 bytes: {line}");
    }
}

#[test]
fn soft_and_fallback_handles_multi_term_natural_queries() {
    let records = extract::extract_ontology(
        "docs/ontology/specification/repo.ttl",
        r#"@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix tx: <urn:tixology:repo:> .
tx:repositoryCodeSearch a tx:Capability ;
    rdfs:label "Search and rank local code symbols" ;
    rdfs:comment "Ontology-backed code discovery." ;
    tx:implementedBy <https://github.com/Epiphytic/tixology/blob/main/crates/cli/src/code_graph/search.rs> ."#,
    );
    let (hits, _) = rank::search_records(&records, &QueryOptions::new("ontology code search"));
    assert!(!hits.is_empty());
    assert_eq!(hits[0].language, Language::Ontology);
    assert_eq!(hits[0].kind, RecordKind::Capability);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn live_workspace_search_finds_repo_modules_and_tracks_dirty_edits() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();

    let cases = [
        (
            "role_standby.py",
            "integrations/agent-turn/scripts/role_standby.py",
        ),
        (
            "review-apply.py",
            "integrations/agent-turn/scripts/review-apply.py",
        ),
        (
            "attended-recovery.py",
            "integrations/agent-turn/scripts/attended-recovery.py",
        ),
        (
            "build-observer.py",
            "integrations/agent-turn/scripts/build-observer.py",
        ),
        ("crates/agentd", "crates/agentd/"),
        ("crates/agent-supervisor", "crates/agent-supervisor/"),
        (
            "tix_release_prepare.py",
            ".github/scripts/tix_release_prepare.py",
        ),
        ("ontology code search", "repository-ontologies.ttl"),
    ];
    for (query, expected_path_fragment) in cases {
        let mut opts = QueryOptions::new(query);
        opts.limit = 5;
        let resp = tixology_code_search::search_workspace(&repo_root, &opts);
        assert_eq!(
            resp.status,
            SearchStatus::Current,
            "query={query} reason={:?}",
            resp.reason
        );
        assert!(
            resp.results
                .iter()
                .any(|h| h.path.contains(expected_path_fragment)),
            "query={query} missing {expected_path_fragment} in {:?}",
            resp.results.iter().map(|h| &h.path).collect::<Vec<_>>()
        );
    }

    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(dir)
        .status()
        .unwrap();
    std::fs::write(dir.join("mod.py"), "def original_symbol():\n    pass\n").unwrap();
    std::process::Command::new("git")
        .args(["add", "mod.py"])
        .current_dir(dir)
        .status()
        .unwrap();
    assert_eq!(
        tixology_code_search::search_workspace(dir, &QueryOptions::new("original_symbol")).results
            [0]
        .name,
        "original_symbol"
    );
    // Live dirty working-tree edit must be indexed immediately, never failing stale.
    std::fs::write(dir.join("mod.py"), "def updated_symbol():\n    pass\n").unwrap();
    let dirty_resp =
        tixology_code_search::search_workspace(dir, &QueryOptions::new("updated_symbol"));
    assert_eq!(dirty_resp.status, SearchStatus::Current);
    assert_eq!(dirty_resp.results[0].name, "updated_symbol");
    let mut cap_opts = QueryOptions::new("anything");
    cap_opts.kind = KindFilter::Capability;
    assert!(
        tixology_code_search::search_workspace(dir, &cap_opts)
            .results
            .is_empty()
    );
}
