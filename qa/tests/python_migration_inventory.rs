//! Conformance checks for the RCP-01 Python-to-Rust migration inventory and
//! ratified modular Rust/WASM/plugin architecture documents.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
    process::Command,
};

use serde::Deserialize;

const VALID_CLASSIFICATIONS: [&str; 4] = [
    "modular-rust-crate",
    "wasm-shared-crate",
    "external-schema-config",
    "test-only-harness",
];

const REQUIRED_SCOPE_PREFIXES: [&str; 5] = [
    "integrations/",
    ".devcontainer/",
    ".github/scripts/",
    "deploy/",
    "docs/ci-migration/",
];

const REQUIRED_ARCHITECTURE_TOKENS: [&str; 36] = [
    "crates/config-core",
    "crates/plugin-sdk",
    "crates/turn-policy",
    "crates/turn-runtime",
    "crates/ci-ops",
    "crates/ontology-ops",
    "crates/pool-ops",
    "crates/code-search",
    "crates/domain",
    "crates/ticket-archive",
    "crates/native",
    "wasm32-unknown-unknown",
    "crates/dashboard-web",
    ".tixology/config.toml",
    "harness",
    "cloud",
    "sandbox",
    "bridge",
    "agy",
    "claude",
    "codex",
    "opencode",
    "gcp",
    "cloudflare",
    "devcontainer",
    "localvm",
    "kubernetes",
    "github-events",
    "beads-sync",
    "queue-watcher",
    "RCP-13",
    "crates/workflow-lean",
    "RCP-04",
    "RCP-12",
    "RCP-01",
    "RCP-11",
];

const VALID_TARGET_PREFIXES: [&str; 6] = [
    "crates/",
    "schemas/",
    ".tixology/",
    "docs/",
    "qa/",
    "plugins/",
];

const VALID_OWNER_TASKS: [&str; 13] = [
    "RCP-01", "RCP-02", "RCP-03", "RCP-04", "RCP-05", "RCP-06", "RCP-07", "RCP-08", "RCP-09",
    "RCP-10", "RCP-11", "RCP-12", "RCP-13",
];

#[derive(Debug, Deserialize)]
struct InventoryDocument {
    schema_version: u32,
    baseline_commit: String,
    summary: InventorySummary,
    entries: Vec<InventoryEntry>,
}

#[derive(Debug, Deserialize)]
struct InventorySummary {
    total_files: usize,
    total_lines: usize,
    by_classification: BTreeMap<String, usize>,
    by_directory: BTreeMap<String, usize>,
}

#[derive(Debug, Deserialize)]
struct InventoryEntry {
    path: String,
    directory_group: String,
    lines: usize,
    classification: String,
    target: String,
    owner_task: String,
    rationale: String,
    #[serde(default)]
    wasm_consumers: Vec<String>,
}

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap()
}

fn tracked_non_qa_python_files(root: &Path) -> BTreeSet<String> {
    let output = Command::new("git")
        .args(["-C", root.to_str().unwrap(), "ls-files", "*.py"])
        .output()
        .expect("git ls-files *.py must execute");
    assert!(
        output.status.success(),
        "git ls-files *.py failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .expect("git ls-files output must be valid UTF-8")
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with("qa/"))
        .map(str::to_owned)
        .collect()
}

fn load_inventory(root: &Path) -> InventoryDocument {
    let json_path = root.join("docs/architecture/python-migration-inventory.json");
    let raw = fs::read_to_string(&json_path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", json_path.display()));
    serde_json::from_str(&raw)
        .unwrap_or_else(|err| panic!("failed to parse {}: {err}", json_path.display()))
}

fn file_line_count(path: &Path) -> usize {
    let bytes = fs::read(path)
        .unwrap_or_else(|err| panic!("failed to read {} for line count: {err}", path.display()));
    bytes.iter().filter(|&&b| b == b'\n').count()
        + usize::from(!bytes.is_empty() && !bytes.ends_with(b"\n"))
}

#[test]
fn python_migration_inventory_covers_every_tracked_non_qa_script() {
    let root = repo_root();
    let tracked = tracked_non_qa_python_files(root);
    let doc = load_inventory(root);

    assert_eq!(doc.schema_version, 1, "expected schema_version 1");
    assert_eq!(
        doc.baseline_commit.len(),
        40,
        "baseline_commit must be a 40-char hex SHA"
    );
    assert!(
        doc.baseline_commit.bytes().all(|b| b.is_ascii_hexdigit()),
        "baseline_commit must be hex: {}",
        doc.baseline_commit
    );

    let mut seen_paths = BTreeSet::new();
    let mut by_class: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_dir: BTreeMap<String, usize> = BTreeMap::new();
    let mut computed_lines = 0usize;
    let mut class_by_path: BTreeMap<String, String> = BTreeMap::new();

    for entry in &doc.entries {
        assert!(
            seen_paths.insert(entry.path.clone()),
            "duplicate inventory path: {}",
            entry.path
        );
        assert!(
            VALID_CLASSIFICATIONS.contains(&entry.classification.as_str()),
            "invalid classification '{}' for {}",
            entry.classification,
            entry.path
        );
        assert!(
            !entry.directory_group.trim().is_empty(),
            "empty directory_group for {}",
            entry.path
        );
        assert!(
            VALID_TARGET_PREFIXES
                .iter()
                .any(|prefix| entry.target.trim().starts_with(prefix)),
            "target '{}' for {} must start with a valid workspace prefix",
            entry.target,
            entry.path
        );
        for task in entry.owner_task.split(',').map(str::trim) {
            assert!(
                VALID_OWNER_TASKS.contains(&task),
                "invalid owner_task '{task}' for {}",
                entry.path
            );
        }
        assert!(
            !entry.rationale.trim().is_empty(),
            "empty rationale for {}",
            entry.path
        );
        let actual_lines = file_line_count(&root.join(&entry.path));
        assert_eq!(
            entry.lines, actual_lines,
            "line count mismatch for {} (json={}, disk={})",
            entry.path, entry.lines, actual_lines
        );
        computed_lines += entry.lines;

        if entry.classification == "wasm-shared-crate" {
            assert!(
                !entry.wasm_consumers.is_empty(),
                "wasm-shared-crate entry {} must list wasm_consumers",
                entry.path
            );
            assert!(
                entry
                    .wasm_consumers
                    .iter()
                    .any(|c| c == "crates/dashboard-web" || c == "crates/worker"),
                "wasm-shared-crate entry {} must include crates/dashboard-web or crates/worker",
                entry.path
            );
        }

        if entry.classification == "test-only-harness" {
            let rationale_lower = entry.rationale.to_ascii_lowercase();
            assert!(
                rationale_lower.contains("test-only")
                    || rationale_lower.contains("test ")
                    || rationale_lower.contains("fixture")
                    || rationale_lower.contains("offline")
                    || rationale_lower.contains("qualification"),
                "test-only-harness entry {} must state an explicit test-only rationale",
                entry.path
            );
            assert!(
                rationale_lower.contains("not ")
                    || rationale_lower.contains("never ")
                    || rationale_lower.contains("no production"),
                "test-only-harness entry {} rationale must confirm it is not production runtime",
                entry.path
            );
        }

        class_by_path.insert(entry.path.clone(), entry.classification.clone());
        *by_class.entry(entry.classification.clone()).or_insert(0) += 1;
        *by_dir.entry(entry.directory_group.clone()).or_insert(0) += 1;
    }

    let missing: Vec<_> = tracked.difference(&seen_paths).cloned().collect();
    let stale: Vec<_> = seen_paths.difference(&tracked).cloned().collect();
    assert!(
        missing.is_empty() && stale.is_empty(),
        "inventory mismatch:\nmissing: {missing:?}\nstale: {stale:?}"
    );

    assert_eq!(doc.summary.total_files, doc.entries.len());
    assert_eq!(doc.summary.total_lines, computed_lines);
    assert_eq!(doc.summary.by_classification, by_class);
    assert_eq!(doc.summary.by_directory, by_dir);

    // Runtime scripts must not import test-only-harness sibling modules in the same directory.
    for entry in &doc.entries {
        if entry.classification == "test-only-harness" {
            continue;
        }
        let source = fs::read_to_string(root.join(&entry.path)).unwrap_or_default();
        let parent = Path::new(&entry.path).parent().unwrap_or(Path::new(""));
        for line in source.lines() {
            let trimmed = line.trim();
            let modules: Vec<&str> = if let Some(rest) = trimmed.strip_prefix("from ") {
                rest.split_whitespace()
                    .next()
                    .into_iter()
                    .map(|m| m.trim_start_matches('.'))
                    .collect()
            } else if let Some(rest) = trimmed.strip_prefix("import ") {
                rest.split(',')
                    .filter_map(|part| part.split_whitespace().next())
                    .collect()
            } else {
                Vec::new()
            };
            for mod_name in modules {
                if !mod_name.is_empty() && !mod_name.contains('.') {
                    let sibling = parent.join(format!("{mod_name}.py"));
                    let sibling_str = sibling.to_string_lossy();
                    if let Some(sib_class) = class_by_path.get(sibling_str.as_ref()) {
                        assert_ne!(
                            sib_class, "test-only-harness",
                            "runtime entry {} imports test-only-harness sibling {}",
                            entry.path, sibling_str
                        );
                    }
                }
            }
        }
    }

    for prefix in REQUIRED_SCOPE_PREFIXES {
        assert!(
            seen_paths.iter().any(|p| p.starts_with(prefix)),
            "expected required scope prefix '{prefix}' in inventory"
        );
    }
}

#[test]
fn python_migration_inventory_markdown_lists_every_path() {
    let root = repo_root();
    let doc = load_inventory(root);
    let md_path = root.join("docs/architecture/python-migration-inventory.md");
    let markdown = fs::read_to_string(&md_path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", md_path.display()));

    let mut mismatched = Vec::new();
    for entry in &doc.entries {
        let tgt = entry.target.replace('|', "\\|");
        let rat = entry.rationale.replace('|', "\\|");
        let expected_row = format!(
            "| `{}` | {} | `{}` | {} | {} | {} |",
            entry.path, entry.lines, entry.classification, tgt, entry.owner_task, rat
        );
        if !markdown.contains(&expected_row) {
            mismatched.push(expected_row);
        }
    }
    assert!(
        mismatched.is_empty(),
        "python-migration-inventory.md is missing exact rows:\n{}",
        mismatched.join("\n")
    );
}

#[test]
fn ratified_architecture_document_defines_required_boundaries_and_plugins() {
    let root = repo_root();
    let arch_path = root.join("docs/architecture/rust-cli-platform-v2.md");
    let arch = fs::read_to_string(&arch_path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", arch_path.display()));

    let missing: Vec<_> = REQUIRED_ARCHITECTURE_TOKENS
        .iter()
        .copied()
        .filter(|token| !arch.contains(token))
        .collect();
    assert!(
        missing.is_empty(),
        "rust-cli-platform-v2.md is missing required tokens: {missing:?}"
    );

    for task_num in 1..=13 {
        let task_id = format!("RCP-{task_num:02}");
        assert!(
            arch.contains(&task_id),
            "rust-cli-platform-v2.md must include migration wave {task_id}"
        );
    }
}
