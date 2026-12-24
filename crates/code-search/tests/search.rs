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

#[cfg(unix)]
#[test]
fn rejects_symlinks_in_final_component_and_parent_directory_for_indexing_and_excerpt() {
    use std::os::unix::fs::symlink;

    let outside = tempfile::tempdir().unwrap();
    let secret_file = outside.path().join("secret.rs");
    std::fs::write(&secret_file, "pub fn outside_secret_token() {}\n").unwrap();
    let secret_dir = outside.path().join("secret_dir");
    std::fs::create_dir(&secret_dir).unwrap();
    std::fs::write(
        secret_dir.join("inside.rs"),
        "pub fn parent_symlink_secret() {}\n",
    )
    .unwrap();

    let repo = tempfile::tempdir().unwrap();
    let dir = repo.path();
    std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(dir)
        .status()
        .unwrap();

    // Symlinked final component.
    symlink(&secret_file, dir.join("link_file.rs")).unwrap();
    // Symlinked parent directory with a regular file inside.
    symlink(&secret_dir, dir.join("link_dir")).unwrap();
    // Force-track both paths as if committed/staged as regular entries.
    std::process::Command::new("git")
        .args(["add", "-f", "link_file.rs", "link_dir"])
        .current_dir(dir)
        .status()
        .unwrap();

    // First index a regular file with the same name, then replace it with a symlink
    // to verify --excerpt also refuses to follow symlinks.
    std::fs::write(dir.join("swap.rs"), "pub fn safe_swap_fn() {}\n").unwrap();
    std::fs::create_dir(dir.join("sub")).unwrap();
    std::fs::write(dir.join("sub/nested.rs"), "pub fn safe_nested_fn() {}\n").unwrap();
    std::process::Command::new("git")
        .args(["add", "swap.rs", "sub/nested.rs"])
        .current_dir(dir)
        .status()
        .unwrap();

    let mut q_file = QueryOptions::new("outside_secret_token");
    q_file.excerpt = true;
    assert!(
        tixology_code_search::search_workspace(dir, &q_file)
            .results
            .is_empty(),
        "symlinked final file leaked into search results"
    );

    let mut q_parent = QueryOptions::new("parent_symlink_secret");
    q_parent.excerpt = true;
    assert!(
        tixology_code_search::search_workspace(dir, &q_parent)
            .results
            .is_empty(),
        "file under symlinked parent dir leaked into search results"
    );

    // Populate cache for swap.rs and sub/nested.rs.
    assert_eq!(
        tixology_code_search::search_workspace(dir, &QueryOptions::new("safe_swap_fn"))
            .results
            .len(),
        1
    );
    assert_eq!(
        tixology_code_search::search_workspace(dir, &QueryOptions::new("safe_nested_fn"))
            .results
            .len(),
        1
    );

    // Swap both to symlinks and verify neither returns results nor leaks excerpt.
    std::fs::remove_file(dir.join("swap.rs")).unwrap();
    symlink(&secret_file, dir.join("swap.rs")).unwrap();
    std::fs::remove_dir_all(dir.join("sub")).unwrap();
    symlink(&secret_dir, dir.join("sub")).unwrap();

    let mut swap_opts = QueryOptions::new("safe_swap_fn");
    swap_opts.excerpt = true;
    assert!(
        tixology_code_search::search_workspace(dir, &swap_opts)
            .results
            .is_empty(),
        "stale cached swap.rs must be evicted when replaced with symlink"
    );
    let mut nested_opts = QueryOptions::new("safe_nested_fn");
    nested_opts.excerpt = true;
    assert!(
        tixology_code_search::search_workspace(dir, &nested_opts)
            .results
            .is_empty(),
        "stale cached sub/nested.rs must be evicted when parent becomes symlink"
    );

    // Verify status no longer counts evicted files.
    let status = tixology_code_search::cache_status(dir).unwrap();
    assert_eq!(status.indexed_files, 0, "{status:?}");
}

#[test]
fn evicts_stale_cache_entries_for_oversized_and_invalid_utf8_files() {
    let repo = tempfile::tempdir().unwrap();
    let dir = repo.path();
    std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(dir)
        .status()
        .unwrap();

    std::fs::write(dir.join("big.rs"), "pub fn was_small_big() {}\n").unwrap();
    std::fs::write(dir.join("bad.rs"), "pub fn was_valid_bad() {}\n").unwrap();
    std::process::Command::new("git")
        .args(["add", "big.rs", "bad.rs"])
        .current_dir(dir)
        .status()
        .unwrap();

    assert_eq!(
        tixology_code_search::search_workspace(dir, &QueryOptions::new("was_small_big"))
            .results
            .len(),
        1
    );
    assert_eq!(
        tixology_code_search::search_workspace(dir, &QueryOptions::new("was_valid_bad"))
            .results
            .len(),
        1
    );

    // Replace with >4 MiB file and invalid UTF-8 bytes.
    std::fs::write(dir.join("big.rs"), vec![b' '; 4 * 1024 * 1024 + 1]).unwrap();
    std::fs::write(dir.join("bad.rs"), [0xff, 0xfe, 0xfd]).unwrap();

    assert!(
        tixology_code_search::search_workspace(dir, &QueryOptions::new("was_small_big"))
            .results
            .is_empty(),
        "oversized file kept stale cache entry"
    );
    assert!(
        tixology_code_search::search_workspace(dir, &QueryOptions::new("was_valid_bad"))
            .results
            .is_empty(),
        "invalid UTF-8 file kept stale cache entry"
    );
    let status = tixology_code_search::cache_status(dir).unwrap();
    assert_eq!(status.indexed_files, 0, "{status:?}");
}

#[test]
fn non_ascii_path_query_does_not_panic() {
    let records = extract::extract_file("d/é.md", "# Café\nNotes.\n");
    let (hits, _) = rank::search_records(&records, &QueryOptions::new("d/x"));
    assert!(hits.len() <= 2);
}

#[test]
fn extracts_js_ts_shell_and_sql_symbols_and_files() {
    let mjs = r#"// Worker helper.
export default async function handleRequest(req) {
    return req;
}
export const helperArrow = async (x) => x + 1;
const localFn = function(y) { return y; };
"#;
    let mjs_recs = extract::extract_file("web/worker.mjs", mjs);
    assert!(
        mjs_recs
            .iter()
            .any(|r| r.kind == RecordKind::File && r.language.as_str() == "javascript"),
        "expected javascript file record, got {mjs_recs:?}"
    );
    assert!(
        mjs_recs
            .iter()
            .any(|r| r.name == "handleRequest" && r.kind == RecordKind::Function)
    );
    assert!(
        mjs_recs
            .iter()
            .any(|r| r.name == "helperArrow" && r.kind == RecordKind::Function)
    );
    assert!(
        mjs_recs
            .iter()
            .any(|r| r.name == "localFn" && r.kind == RecordKind::Function)
    );

    let ts = r#"
export interface WidgetProps {
    id: string;
}
export type WidgetId = string;
export enum WidgetKind {
    Small,
}
export class WidgetService {
    async loadWidget(id: WidgetId): Promise<WidgetProps> {
        return { id };
    }
}
"#;
    let ts_recs = extract::extract_file("web/widget.ts", ts);
    assert!(ts_recs.iter().any(|r| r.name == "WidgetProps"));
    assert!(ts_recs.iter().any(|r| r.name == "WidgetId"));
    assert!(
        ts_recs
            .iter()
            .any(|r| r.name == "WidgetKind" && r.kind == RecordKind::Enum)
    );
    assert!(
        ts_recs
            .iter()
            .any(|r| r.name == "WidgetService" && r.kind == RecordKind::Class)
    );
    assert!(
        ts_recs.iter().any(|r| r.name == "loadWidget"
            && r.kind == RecordKind::Method
            && r.qualified_name == "WidgetService.loadWidget"),
        "expected WidgetService.loadWidget method in {ts_recs:?}"
    );

    let sh = r#"#!/usr/bin/env bash
# Deploy helper.
deploy_all() {
    echo ok
}
function cleanup-temp {
    rm -rf /tmp/none
}
"#;
    let sh_recs = extract::extract_file("scripts/deploy.sh", sh);
    assert!(
        sh_recs
            .iter()
            .any(|r| r.kind == RecordKind::File && r.language.as_str() == "shell"),
        "expected shell file record, got {sh_recs:?}"
    );
    assert!(
        sh_recs
            .iter()
            .any(|r| r.name == "deploy_all" && r.kind == RecordKind::Function)
    );
    assert!(
        sh_recs
            .iter()
            .any(|r| r.name == "cleanup-temp" && r.kind == RecordKind::Function)
    );

    let sql = r#"-- Ontology search migration.
CREATE TABLE IF NOT EXISTS rdf_search_entities (
    key INTEGER PRIMARY KEY
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_rdf_search_rev ON rdf_search_entities(key);
CREATE TEMP VIEW IF NOT EXISTS active_entities AS SELECT * FROM rdf_search_entities;
CREATE TRIGGER IF NOT EXISTS rdf_search_ai AFTER INSERT ON rdf_search_entities BEGIN
    SELECT 1;
END;
"#;
    let sql_recs = extract::extract_file("migrations/0164_rdf_ontology_search.sql", sql);
    assert!(
        sql_recs
            .iter()
            .any(|r| r.kind == RecordKind::File && r.language.as_str() == "sql"),
        "expected sql file record, got {sql_recs:?}"
    );
    assert!(sql_recs.iter().any(|r| r.name == "rdf_search_entities"));
    assert!(sql_recs.iter().any(|r| r.name == "idx_rdf_search_rev"));
    assert!(sql_recs.iter().any(|r| r.name == "active_entities"));
    assert!(sql_recs.iter().any(|r| r.name == "rdf_search_ai"));

    let mut all = Vec::new();
    all.extend(mjs_recs);
    all.extend(ts_recs);
    all.extend(sh_recs);
    all.extend(sql_recs);
    let (hits, _) = rank::search_records(&all, &QueryOptions::new("0164_rdf_ontology_search.sql"));
    assert_eq!(hits[0].path, "migrations/0164_rdf_ontology_search.sql");
}

#[test]
fn extracts_rust_static_macro_rules_and_multiline_impl_methods() {
    let src = r#"
pub static COARSE_CHANGE_TIME: bool = false;
static mut COUNTER: u64 = 0;

#[macro_export]
macro_rules! define_helper {
    () => {};
}

impl<T>
    MyService<T>
where
    T: Clone,
{
    pub fn render_admission(&self) -> bool {
        true
    }
}
"#;
    let records = extract::extract_rust("crates/core/src/lib.rs", src);
    let static_rec = records
        .iter()
        .find(|r| r.name == "COARSE_CHANGE_TIME")
        .expect("static COARSE_CHANGE_TIME");
    assert_eq!(static_rec.kind.as_str(), "static");
    assert!(
        records
            .iter()
            .any(|r| r.name == "COUNTER" && r.kind.as_str() == "static")
    );
    let macro_rec = records
        .iter()
        .find(|r| r.name == "define_helper")
        .expect("macro_rules! define_helper");
    assert_eq!(macro_rec.kind.as_str(), "macro");
    let method = records
        .iter()
        .find(|r| r.name == "render_admission")
        .expect("method render_admission");
    assert_eq!(method.kind, RecordKind::Method);
    assert_eq!(method.qualified_name, "MyService::render_admission");
}

#[test]
fn clears_dirty_log_after_successful_cache_save() {
    let repo = tempfile::tempdir().unwrap();
    let dir = repo.path();
    std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(dir)
        .status()
        .unwrap();
    std::fs::write(dir.join("app.rs"), "pub fn first_fn() {}\n").unwrap();
    std::process::Command::new("git")
        .args(["add", "app.rs"])
        .current_dir(dir)
        .status()
        .unwrap();

    tixology_code_search::record_dirty_paths(dir, &["app.rs".to_owned()]).unwrap();
    assert_eq!(
        tixology_code_search::cache_status(dir).unwrap().dirty_hints,
        vec!["app.rs"]
    );

    tixology_code_search::search_workspace(dir, &QueryOptions::new("first_fn"));
    assert!(
        tixology_code_search::cache_status(dir)
            .unwrap()
            .dirty_hints
            .is_empty(),
        "dirty log should be cleared after successful cache save"
    );

    // Dirty hint for an unchanged file should also be cleared after a successful search.
    tixology_code_search::record_dirty_paths(dir, &["app.rs".to_owned()]).unwrap();
    tixology_code_search::search_workspace(dir, &QueryOptions::new("first_fn"));
    assert!(
        tixology_code_search::cache_status(dir)
            .unwrap()
            .dirty_hints
            .is_empty(),
        "dirty log should be cleared even when cache did not change"
    );
}

#[test]
fn extracts_visibility_scoped_rust_consts_without_breaking_const_fn() {
    let src = r#"
pub(crate) const UNPINNED_INTAKE_INDEX: usize = 3;
pub(super) const SUPER_LIMIT: u64 = 16;
pub(in crate::imports) const SCOPED_CAP: u32 = 8;
pub const PUBLIC_CAP: usize = 4;
const PRIVATE_CAP: usize = 2;
pub(crate) const fn helper_value() -> usize {
    42
}
"#;
    let records = extract::extract_rust("crates/core/src/lib.rs", src);
    for name in [
        "UNPINNED_INTAKE_INDEX",
        "SUPER_LIMIT",
        "SCOPED_CAP",
        "PUBLIC_CAP",
        "PRIVATE_CAP",
    ] {
        let rec = records.iter().find(|r| r.name == name).expect(name);
        assert_eq!(rec.kind, RecordKind::Const, "{name} should be Const");
    }
    let fn_rec = records
        .iter()
        .find(|r| r.name == "helper_value")
        .expect("helper_value");
    assert_eq!(fn_rec.kind, RecordKind::Function);
}

#[test]
fn distinguishes_js_arrow_functions_from_value_expressions_and_exported_consts() {
    let src = r#"
const ids = rows.map((r) => r.id);
export const API_LIMIT = 42;
export const run = async (x) => {
    return x;
};
export const single = x => x + 1;
"#;
    let records = extract::extract_file("scripts/sample.mjs", src);
    assert!(
        !records
            .iter()
            .any(|r| r.name == "ids" && r.kind == RecordKind::Function),
        "ids = rows.map((r) => r.id) must not be classified as Function"
    );
    let api_limit = records
        .iter()
        .find(|r| r.name == "API_LIMIT")
        .expect("API_LIMIT");
    assert_eq!(api_limit.kind, RecordKind::Const);
    let run = records.iter().find(|r| r.name == "run").expect("run");
    assert_eq!(run.kind, RecordKind::Function);
    let single = records.iter().find(|r| r.name == "single").expect("single");
    assert_eq!(single.kind, RecordKind::Function);
}
