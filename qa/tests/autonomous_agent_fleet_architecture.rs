//! Strict structural conformance checks for the AAF-01 autonomous agent fleet
//! architecture, tree-valid role grant matrix, signer disjointness, exact
//! `tix` CLI allowlist, dynamic 52+1 workspace crate reuse map, word-boundary
//! symbol resolution, wave plan IDs, and mutation rejection coverage.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

const ARCH_DOC: &str = "docs/architecture/autonomous-agent-fleet-v2.md";

const VALID_DECISIONS: [&str; 3] = ["Reuse as-is", "Extend", "Replace"];

const ALL_GRANT_ACTIONS: [&str; 7] = [
    "READ",
    "WRITE",
    "CLAIM",
    "APPEND",
    "SUGGEST",
    "APPROVE",
    "SECRETS_MANAGE",
];

// Exact server tree masks from `crates/domain/src/authority.rs:593-598`
// and `crates/domain/src/deployment.rs:471-481`.
fn tree_allows(tree: &str, action: &str) -> bool {
    match tree {
        "task" => matches!(
            action,
            "READ" | "WRITE" | "CLAIM" | "SUGGEST" | "APPROVE" | "SECRETS_MANAGE"
        ),
        "spec" => matches!(action, "READ" | "WRITE" | "SUGGEST" | "APPROVE"),
        "history" => matches!(action, "READ" | "APPEND"),
        _ => false,
    }
}

const EXPECTED_WAVES: [(&str, &str); 7] = [
    (
        "AAF-01",
        "plan-3bb78f8fc793bdb9af05d08bb6ee30f95dc1f177ede69f4066cb44593ed70b76",
    ),
    (
        "AAF-02",
        "plan-0d08885dd38264cafc15a071e1a283223302ad46ed30d5facfa852781f79a4df",
    ),
    (
        "AAF-03",
        "plan-a896a564c6239d38446f875943a0c7a4509897a5079e4834ba371cd128dba603",
    ),
    (
        "AAF-04",
        "plan-537cef1a73f9d3d77a9ef53d9dd8a865a9dc1eacaf89a9545dce1ed4870241c2",
    ),
    (
        "AAF-05",
        "plan-e54a3b1e131fb615465bff6a6e8744b86e94a0ecdb74a8e9abdddb4396b776e0",
    ),
    (
        "AAF-06",
        "plan-bfe5fed1d5065bf93fb2d7d2a4e9428698e50aaa15b50ec4c5ae9ebf53536b68",
    ),
    (
        "AAF-07",
        "plan-a67bf5b7101e5edd9d515b393ca0d7c31529b219e63bee8474e0d8b51936e6f0",
    ),
];

struct RolePolicy {
    match_prefix: &'static str,
    status_must_contain: &'static str,
    status_must_not_contain: &'static [&'static str],
    task_granted: &'static [&'static str],
    spec_granted: &'static [&'static str],
    history_granted: &'static [&'static str],
    required_denied: &'static [&'static str],
    must_mention_delegable: &'static [&'static str],
}

const ROLE_POLICIES: [RolePolicy; 7] = [
    RolePolicy {
        match_prefix: "Builder",
        status_must_contain: "planned (`AAF-05`)",
        status_must_not_contain: &[],
        task_granted: &["READ", "CLAIM"],
        spec_granted: &["READ"],
        history_granted: &["READ"],
        required_denied: &["APPROVE", "WRITE", "SECRETS_MANAGE", "APPEND", "SUGGEST"],
        must_mention_delegable: &[],
    },
    RolePolicy {
        match_prefix: "Independent Reviewer",
        status_must_contain: "planned (`AAF-03`)",
        status_must_not_contain: &[],
        task_granted: &["READ", "APPROVE"],
        spec_granted: &["READ"],
        history_granted: &["READ"],
        required_denied: &["CLAIM", "WRITE", "SECRETS_MANAGE", "APPEND", "SUGGEST"],
        must_mention_delegable: &[],
    },
    RolePolicy {
        match_prefix: "Review-Fix",
        status_must_contain: "Planned (`AAF-02`)",
        status_must_not_contain: &["Shipped today", "shipped"],
        task_granted: &["READ", "CLAIM"],
        spec_granted: &["READ", "SUGGEST"],
        history_granted: &["READ"],
        required_denied: &["APPROVE", "WRITE", "SECRETS_MANAGE", "APPEND"],
        must_mention_delegable: &[],
    },
    RolePolicy {
        match_prefix: "Detached-Review Integrator",
        status_must_contain: "Planned (`AAF-03`)",
        status_must_not_contain: &["Shipped today", "shipped"],
        task_granted: &["READ", "WRITE"],
        spec_granted: &["READ", "WRITE"],
        history_granted: &["READ", "APPEND"],
        required_denied: &["CLAIM", "APPROVE", "SECRETS_MANAGE", "SUGGEST"],
        must_mention_delegable: &[],
    },
    RolePolicy {
        match_prefix: "Isolated Release Agent",
        status_must_contain: "Planned (`AAF-04`)",
        status_must_not_contain: &["Shipped today", "shipped"],
        task_granted: &["READ", "WRITE"],
        spec_granted: &["READ"],
        history_granted: &["READ"],
        required_denied: &["CLAIM", "APPROVE", "SECRETS_MANAGE", "APPEND", "SUGGEST"],
        must_mention_delegable: &[],
    },
    RolePolicy {
        match_prefix: "Fleet Orchestrator",
        status_must_contain: "Planned (`AAF-05`)",
        status_must_not_contain: &["Shipped today", "shipped"],
        task_granted: &["READ", "WRITE", "CLAIM"],
        spec_granted: &["READ"],
        history_granted: &["READ"],
        required_denied: &["APPROVE", "SECRETS_MANAGE", "APPEND", "SUGGEST"],
        must_mention_delegable: &["delegable `READ` and `CLAIM`"],
    },
    RolePolicy {
        match_prefix: "Agent Doctor",
        status_must_contain: "Planned (`AAF-06`)",
        status_must_not_contain: &["Shipped today", "shipped"],
        task_granted: &["READ", "SUGGEST"],
        spec_granted: &["READ"],
        history_granted: &["READ"],
        required_denied: &["CLAIM", "APPROVE", "WRITE", "SECRETS_MANAGE", "APPEND"],
        must_mention_delegable: &[],
    },
];

// Real `tix` CLI commands cited in the architecture doc (verified against
// `crates/cli/src/main.rs`, `ci_sign.rs`, `ci_ops_cmd.rs`, `ontology_cmd.rs`,
// and `detached_review_cli.rs`).
const ALLOWED_TIX_COMMANDS: [&str; 25] = [
    "tix create",
    "tix accept",
    "tix priority",
    "tix phase",
    "tix graph",
    "tix ci",
    "tix ci review",
    "tix ci review tick",
    "tix pool",
    "tix ontology",
    "tix ontology batch status",
    "tix ontology batch tick",
    "tix ontology batch flush",
    "tix turn",
    "tix review",
    "tix review closeout",
    "tix review inspect",
    "tix review retire",
    "tix doctor",
    "tix config",
    "tix plugin",
    "tix claim-next",
    "tix trace recovery-report",
    "tix stale",
    "tix duplicates",
];

const REQUIRED_CLI_COMMANDS: [&str; 7] = [
    "tix ci",
    "tix ci review",
    "tix ci review tick",
    "tix review closeout",
    "tix ontology batch status",
    "tix ontology batch tick",
    "tix doctor",
];

const REQUIRED_DISCLOSURES: [&str; 15] = [
    "Check::PrReview",
    "assert_publication_target",
    "PRODUCTION_REPOSITORY_ID",
    "bundle_codex_release.py",
    "statement.py",
    "2-59/5",
    "PluginReviewDriverHost",
    "issuer_secret_hex",
    "verify_git_workspace",
    "placement = \"local\"",
    "invalidate_acceptance_and_requeue",
    "deploy/cloudflare/ontology_batch.py",
    "not wired into CLI",
    "delegate_grant",
    "proposals.rs:706",
];

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap()
}

fn read_arch_doc() -> String {
    let path = repo_root().join(ARCH_DOC);
    fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()))
}

fn discover_workspace_crates(root: &Path) -> BTreeSet<String> {
    let mut crates = BTreeSet::new();
    let crates_dir = root.join("crates");
    for entry in fs::read_dir(&crates_dir).expect("read crates/ directory") {
        let entry = entry.expect("read crates/ entry");
        let path = entry.path();
        if path.is_dir() && path.join("Cargo.toml").is_file() {
            let name = entry.file_name().to_string_lossy().into_owned();
            crates.insert(format!("crates/{name}"));
        }
    }
    crates.insert("tixology".to_owned());
    crates
}

fn split_md_row(line: &str) -> Vec<String> {
    let trimmed = line.trim();
    let inner = trimmed
        .strip_prefix('|')
        .unwrap_or(trimmed)
        .strip_suffix('|')
        .unwrap_or(trimmed);
    inner.split('|').map(|c| c.trim().to_owned()).collect()
}

fn extract_table_under_heading(doc: &str, heading: &str) -> Result<Vec<Vec<String>>, String> {
    let Some(pos) = doc.find(heading) else {
        return Err(format!("missing heading {heading:?}"));
    };
    let section = &doc[pos..];
    let mut rows = Vec::new();
    let mut in_table = false;
    for line in section.lines().skip(1) {
        let trimmed = line.trim();
        if trimmed.starts_with('|') {
            in_table = true;
            let is_sep = trimmed
                .chars()
                .all(|c| matches!(c, '|' | '-' | ':' | ' ' | '\t'));
            if !is_sep {
                rows.push(split_md_row(trimmed));
            }
        } else if in_table {
            break;
        }
    }
    if rows.len() < 2 {
        return Err(format!("heading {heading:?} has no data table rows"));
    }
    Ok(rows.into_iter().skip(1).collect())
}

fn extract_backticked_tokens(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find('`') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('`') else {
            break;
        };
        tokens.push(after[..end].to_owned());
        rest = &after[end + 1..];
    }
    tokens
}

fn collect_backticked_rust_source_paths(markdown: &str) -> Vec<String> {
    let mut paths = Vec::new();
    for token in extract_backticked_tokens(markdown) {
        if (token.starts_with("crates/") || token.starts_with("src/"))
            && (token.contains("/src/") || token.starts_with("src/"))
            && token.ends_with(".rs")
            && !token.contains('*')
            && !token.contains('{')
            && !token.contains(' ')
        {
            paths.push(token);
        }
    }
    paths.sort();
    paths.dedup();
    paths
}

fn extract_all_secret_refs(cell: &str) -> Vec<String> {
    let mut refs = Vec::new();
    let mut rest = cell;
    while let Some(idx) = rest.find("secret://") {
        let tail = &rest[idx..];
        let end = tail
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '`' | ',' | ';' | ')' | ']' | '|' | '"' | '\'')
            })
            .unwrap_or(tail.len());
        refs.push(tail[..end].to_owned());
        rest = &tail[end..];
    }
    refs
}

fn contains_grant_word_ci(text: &str, action: &str) -> bool {
    let lower_text = text.to_ascii_lowercase();
    let lower_action = action.to_ascii_lowercase();
    word_present(&lower_text, &lower_action)
}

fn word_present(haystack: &str, needle: &str) -> bool {
    let mut start = 0;
    while let Some(idx) = haystack[start..].find(needle) {
        let abs = start + idx;
        let end = abs + needle.len();
        let left_ok = abs == 0
            || (!haystack.as_bytes()[abs - 1].is_ascii_alphanumeric()
                && haystack.as_bytes()[abs - 1] != b'_');
        let right_ok = end == haystack.len()
            || (!haystack.as_bytes()[end].is_ascii_alphanumeric()
                && haystack.as_bytes()[end] != b'_');
        if left_ok && right_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

/// Parse `Granted: task `READ`, `CLAIM`; spec `READ`; history `READ`. Denied: ...`
/// Case-insensitively detects ANY grant token (backticked or unbackticked) and
/// validates every granted action against its server tree mask.
fn parse_and_check_grant_cell(role_name: &str, cell: &str) -> Result<BTreeSet<String>, String> {
    let Some(granted_start) = cell.find("Granted:") else {
        return Err(format!(
            "role `{role_name}` grant cell missing 'Granted:': {cell:?}"
        ));
    };
    let Some(denied_start) = cell.find("Denied:") else {
        return Err(format!(
            "role `{role_name}` grant cell missing 'Denied:': {cell:?}"
        ));
    };
    if denied_start <= granted_start {
        return Err(format!(
            "role `{role_name}` grant cell must list 'Granted:' before 'Denied:'"
        ));
    }
    let granted_slice = &cell[granted_start + "Granted:".len()..denied_start];
    let denied_slice = &cell[denied_start + "Denied:".len()..];

    // Check every backticked token in Granted: and Denied: is a recognized uppercase action.
    for tok in extract_backticked_tokens(granted_slice) {
        if !ALL_GRANT_ACTIONS.contains(&tok.as_str()) {
            return Err(format!(
                "role `{role_name}` has unknown or lowercase grant token `{tok}` in Granted:"
            ));
        }
    }
    for tok in extract_backticked_tokens(denied_slice) {
        if !ALL_GRANT_ACTIONS.contains(&tok.as_str()) {
            return Err(format!(
                "role `{role_name}` has unknown or lowercase grant token `{tok}` in Denied:"
            ));
        }
    }

    let mut per_tree: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for clause in granted_slice.trim().trim_end_matches('.').split(';') {
        let clause = clause.trim();
        if clause.is_empty() {
            continue;
        }
        let mut words = clause.split_whitespace();
        let tree = words
            .next()
            .ok_or_else(|| format!("role `{role_name}` empty grant clause"))?;
        if !matches!(tree, "task" | "spec" | "history") {
            return Err(format!(
                "role `{role_name}` invalid grant tree `{tree}` in clause `{clause}`"
            ));
        }
        // Strip parenthetical annotations (e.g., `(delegable `READ` and `CLAIM`)`).
        let mut depth = 0usize;
        let mut main_part = String::new();
        for ch in clause[tree.len()..].chars() {
            match ch {
                '(' => depth += 1,
                ')' => depth = depth.saturating_sub(1),
                _ if depth == 0 => main_part.push(ch),
                _ => {}
            }
        }
        let entry = per_tree.entry(tree.to_owned()).or_default();
        // Catch BOTH backticked and unbackticked / lowercase grant action mentions!
        for action in ALL_GRANT_ACTIONS {
            if contains_grant_word_ci(&main_part, action) {
                if !tree_allows(tree, action) {
                    return Err(format!(
                        "role `{role_name}` grants `{action}` on `/{tree}/`, which server rejects"
                    ));
                }
                if !extract_backticked_tokens(&main_part).contains(&action.to_owned()) {
                    return Err(format!(
                        "role `{role_name}` mentions unbackticked or wrong-case `{action}` in `{main_part}`"
                    ));
                }
                entry.insert(action.to_owned());
            }
        }
        if entry.is_empty() {
            return Err(format!(
                "role `{role_name}` tree `{tree}` has no valid granted actions in `{clause}`"
            ));
        }
    }

    let policy = ROLE_POLICIES
        .iter()
        .find(|p| role_name.starts_with(p.match_prefix))
        .ok_or_else(|| format!("unexpected role `{role_name}`"))?;

    let expected_task: BTreeSet<String> = policy.task_granted.iter().map(|s| (*s).into()).collect();
    let expected_spec: BTreeSet<String> = policy.spec_granted.iter().map(|s| (*s).into()).collect();
    let expected_hist: BTreeSet<String> =
        policy.history_granted.iter().map(|s| (*s).into()).collect();

    if per_tree.get("task").cloned().unwrap_or_default() != expected_task {
        return Err(format!(
            "role `{role_name}` task grants mismatch: expected {expected_task:?}, got {:?}",
            per_tree.get("task")
        ));
    }
    if per_tree.get("spec").cloned().unwrap_or_default() != expected_spec {
        return Err(format!(
            "role `{role_name}` spec grants mismatch: expected {expected_spec:?}, got {:?}",
            per_tree.get("spec")
        ));
    }
    if per_tree.get("history").cloned().unwrap_or_default() != expected_hist {
        return Err(format!(
            "role `{role_name}` history grants mismatch: expected {expected_hist:?}, got {:?}",
            per_tree.get("history")
        ));
    }

    for req_del in policy.must_mention_delegable {
        if !granted_slice.contains(req_del) {
            return Err(format!(
                "role `{role_name}` must disclose `{req_del}` in Granted:"
            ));
        }
    }

    // Verify no unexpected action word appears anywhere in Granted: outside expected trees.
    let allowed_union: BTreeSet<String> = expected_task
        .union(&expected_spec)
        .chain(expected_hist.iter())
        .cloned()
        .collect();
    for action in ALL_GRANT_ACTIONS {
        if contains_grant_word_ci(granted_slice, action) && !allowed_union.contains(action) {
            return Err(format!(
                "role `{role_name}` illegally mentions forbidden action `{action}` in Granted: `{granted_slice}`"
            ));
        }
    }

    let denied: BTreeSet<String> = extract_backticked_tokens(denied_slice)
        .into_iter()
        .collect();
    for req in policy.required_denied {
        if !denied.contains(*req) {
            return Err(format!(
                "role `{role_name}` must explicitly deny `{req}` (found {denied:?})"
            ));
        }
    }
    Ok(denied)
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

fn crate_source_corpus(root: &Path, crate_key: &str) -> String {
    let src_dir = if crate_key == "tixology" {
        root.join("src")
    } else {
        root.join(crate_key).join("src")
    };
    let mut files = Vec::new();
    collect_rs_files(&src_dir, &mut files);
    files.sort();
    let mut corpus = String::new();
    for file in files {
        if let Ok(content) = fs::read_to_string(&file) {
            corpus.push_str(&format!("\n// FILE: {}\n", file.display()));
            corpus.push_str(&content);
        }
    }
    corpus
}

fn symbol_defined_with_exact_boundary(
    root: &Path,
    crate_key: &str,
    corpus: &str,
    symbol: &str,
) -> Result<(), String> {
    if symbol.is_empty() || symbol.contains('/') || symbol.ends_with(".rs") || symbol.contains(' ')
    {
        return Ok(());
    }
    let prefixes = [
        "fn", "struct", "enum", "trait", "type", "const", "static", "mod",
    ];
    for kw in prefixes {
        let pat = format!("{kw} {symbol}");
        let mut start = 0;
        while let Some(idx) = corpus[start..].find(&pat) {
            let abs = start + idx;
            let end = abs + pat.len();
            let left_ok = abs == 0
                || (!corpus.as_bytes()[abs - 1].is_ascii_alphanumeric()
                    && corpus.as_bytes()[abs - 1] != b'_');
            let right_ok = end == corpus.len()
                || (!corpus.as_bytes()[end].is_ascii_alphanumeric()
                    && corpus.as_bytes()[end] != b'_');
            if left_ok && right_ok {
                return Ok(());
            }
            start = abs + 1;
        }
    }
    let src_dir = if crate_key == "tixology" {
        root.join("src")
    } else {
        root.join(crate_key).join("src")
    };
    if src_dir.join(format!("{symbol}.rs")).is_file()
        || src_dir.join(symbol).join("mod.rs").is_file()
    {
        return Ok(());
    }
    Err(format!(
        "symbol `{symbol}` not found with exact word boundary in {crate_key}"
    ))
}

/// Extract ALL backticked symbol names in a reuse-map cell, including after `;`,
/// while ignoring crate names (`crates/...`, `tixology`) and source file paths.
fn extract_symbols_for_validation(cell: &str) -> Vec<(String, bool)> {
    // Returns `(symbol, is_reexport_note)`.
    let mut results = Vec::new();
    let mut depth = 0usize;
    let mut seg = String::new();
    let flush = |segment: &str, reexp: bool, out: &mut Vec<(String, bool)>| {
        for tok in extract_backticked_tokens(segment) {
            if tok.contains('/')
                || tok.ends_with(".rs")
                || tok.contains(' ')
                || tok == "tixology"
                || tok == "crates"
            {
                continue;
            }
            out.push((tok, reexp));
        }
    };
    for ch in cell.chars() {
        match ch {
            '(' => {
                flush(&seg, false, &mut results);
                seg.clear();
                depth += 1;
            }
            ')' => {
                if depth == 1 && seg.contains(';') {
                    for (i, part) in seg.split(';').enumerate() {
                        if i > 0 {
                            flush(part, true, &mut results);
                        }
                    }
                    seg.clear();
                }
                depth = depth.saturating_sub(1);
                seg.clear();
            }
            _ => seg.push(ch),
        }
    }
    flush(&seg, false, &mut results);
    results
}

fn validate_role_matrix_and_prose(doc: &str) -> Result<(), String> {
    let rows = extract_table_under_heading(doc, "### Master role separation matrix")?;
    if rows.len() != ROLE_POLICIES.len() {
        return Err(format!(
            "expected {} role rows, got {}",
            ROLE_POLICIES.len(),
            rows.len()
        ));
    }
    let mut seen_signers = BTreeSet::new();
    let mut matched_roles = BTreeSet::new();
    let mut requeued_sole_owners = Vec::new();

    for row in &rows {
        if row.len() < 7 {
            return Err(format!(
                "role matrix row has {} columns (expected 7)",
                row.len()
            ));
        }
        let role_name = &row[0];
        let status_cell = &row[1];
        let signer_cell = &row[2];
        let grant_cell = &row[3];
        let queue_cell = &row[6];

        let policy = ROLE_POLICIES
            .iter()
            .find(|p| role_name.starts_with(p.match_prefix))
            .ok_or_else(|| format!("unexpected role `{role_name}` in matrix"))?;
        if !matched_roles.insert(policy.match_prefix) {
            return Err(format!("duplicate role `{}`", policy.match_prefix));
        }

        if !status_cell.contains(policy.status_must_contain) {
            return Err(format!(
                "role `{role_name}` status `{status_cell}` missing `{}`",
                policy.status_must_contain
            ));
        }
        for banned in policy.status_must_not_contain {
            if status_cell.contains(banned) {
                return Err(format!(
                    "role `{role_name}` status `{status_cell}` must not claim `{banned}`"
                ));
            }
        }

        // Collect ALL secret:// refs in the signer cell and enforce global disjointness!
        let refs = extract_all_secret_refs(signer_cell);
        if refs.is_empty() {
            return Err(format!("role `{role_name}` missing secret:// signer ref"));
        }
        for secret in refs {
            if !seen_signers.insert(secret.clone()) {
                return Err(format!(
                    "duplicate signer ref `{secret}` shared across roles"
                ));
            }
        }

        parse_and_check_grant_cell(role_name, grant_cell)?;

        if queue_cell
            .to_ascii_lowercase()
            .contains("sole owner** of `requeued`")
            || queue_cell
                .to_ascii_lowercase()
                .contains("sole owner of `requeued`")
        {
            requeued_sole_owners.push(role_name.clone());
        }
    }

    if requeued_sole_owners.len() != 1 || !requeued_sole_owners[0].starts_with("Review-Fix") {
        return Err(format!(
            "expected exactly Review-Fix as sole owner of `requeued`, found {requeued_sole_owners:?}"
        ));
    }

    // Check Section 3.3 explicitly forbids self-approve and self-merge.
    let Some(s33_start) = doc.find("### 3.3 Review-Fix") else {
        return Err("missing Section 3.3 Review-Fix".to_owned());
    };
    let s33_end = doc[s33_start..]
        .find("\n### 3.4")
        .map_or(doc.len(), |i| s33_start + i);
    let s33 = &doc[s33_start..s33_end];
    if !s33.contains("never self-approves") || !s33.contains("never self-merges") {
        return Err(
            "Section 3.3 must state Review-Fix never self-approves and never self-merges"
                .to_owned(),
        );
    }
    if s33.contains("approves and merges its own")
        || s33.contains("approves its own")
        || s33.contains("merges its own")
    {
        return Err(
            "Section 3.3 contradicts separation by claiming self-approve/self-merge".to_owned(),
        );
    }

    Ok(())
}

fn validate_reuse_map(
    root: &Path,
    doc: &str,
    expected_crates: &BTreeSet<String>,
) -> Result<(), String> {
    let rows = extract_table_under_heading(
        doc,
        "## 4. Complete Rust crate reuse map (`rust-cli-platform-v2` to `autonomous-agent-fleet-v2`)",
    )?;
    let mut seen_crates = BTreeMap::new();
    let mut errors = Vec::new();
    let identity_corpus = crate_source_corpus(root, "crates/identity");
    let root_corpus = crate_source_corpus(root, "tixology");

    for row in &rows {
        if row.len() < 5 {
            return Err(format!(
                "reuse map row has {} columns (expected 5)",
                row.len()
            ));
        }
        let crate_tokens = extract_backticked_tokens(&row[0]);
        let crate_key = crate_tokens
            .first()
            .ok_or_else(|| format!("reuse map row missing backticked crate name: {row:?}"))?
            .clone();
        if let Some(prev) = seen_crates.insert(crate_key.clone(), row[3].clone()) {
            return Err(format!(
                "duplicate reuse-map row for `{crate_key}` (previous `{prev}`)"
            ));
        }
        let decision = row[3].as_str();
        if !VALID_DECISIONS.contains(&decision) {
            return Err(format!(
                "crate `{crate_key}` has invalid decision `{decision}`"
            ));
        }
        let symbols = extract_symbols_for_validation(&row[2]);
        let primary_count = symbols.iter().filter(|(_, reexp)| !*reexp).count();
        if primary_count == 0 {
            return Err(format!(
                "crate `{crate_key}` reuse-map row must cite at least one defining symbol"
            ));
        }
        let corpus = crate_source_corpus(root, &crate_key);
        for (symbol, is_reexport) in symbols {
            if is_reexport {
                let target_ok = match crate_key.as_str() {
                    "crates/agent-environment" => {
                        symbol_defined_with_exact_boundary(root, "tixology", &root_corpus, &symbol)
                    }
                    "crates/agent-provider" => symbol_defined_with_exact_boundary(
                        root,
                        "crates/identity",
                        &identity_corpus,
                        &symbol,
                    ),
                    _ => symbol_defined_with_exact_boundary(root, &crate_key, &corpus, &symbol),
                };
                if let Err(err) = target_ok {
                    errors.push(format!("{crate_key} (re-export): {err}"));
                }
            } else if let Err(err) =
                symbol_defined_with_exact_boundary(root, &crate_key, &corpus, &symbol)
            {
                errors.push(err);
            }
        }
    }

    let seen_keys: BTreeSet<String> = seen_crates.keys().cloned().collect();
    let missing: Vec<_> = expected_crates.difference(&seen_keys).cloned().collect();
    if !missing.is_empty() {
        return Err(format!("reuse map missing workspace crates: {missing:?}"));
    }
    let extra: Vec<_> = seen_keys.difference(expected_crates).cloned().collect();
    if !extra.is_empty() {
        return Err(format!("reuse map has unknown crates: {extra:?}"));
    }
    if !errors.is_empty() {
        return Err(format!("reuse map symbol resolution failures: {errors:?}"));
    }
    Ok(())
}

fn validate_waves(doc: &str) -> Result<(), String> {
    let rows = extract_table_under_heading(doc, "### Phase wave plan")?;
    if rows.len() != EXPECTED_WAVES.len() {
        return Err(format!(
            "expected {} wave rows, got {}",
            EXPECTED_WAVES.len(),
            rows.len()
        ));
    }
    for (row, (expected_wave, expected_id)) in rows.iter().zip(EXPECTED_WAVES.iter()) {
        if row.len() < 4 {
            return Err(format!("wave row has {} columns", row.len()));
        }
        let wave = extract_backticked_tokens(&row[0])
            .into_iter()
            .next()
            .unwrap_or_default();
        let id = extract_backticked_tokens(&row[2])
            .into_iter()
            .next()
            .unwrap_or_default();
        let scope = row[3].trim();
        if wave != *expected_wave {
            return Err(format!("expected wave `{expected_wave}`, got `{wave}`"));
        }
        if id != *expected_id {
            return Err(format!(
                "wave `{wave}` expected ID `{expected_id}`, got `{id}`"
            ));
        }
        let hex_part = id
            .strip_prefix("plan-")
            .ok_or_else(|| format!("wave `{wave}` ID must start with `plan-`"))?;
        if hex_part.len() != 64
            || !hex_part
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        {
            return Err(format!(
                "wave `{wave}` ID must be 64 lowercase hex chars: `{id}`"
            ));
        }
        if scope.len() < 20 {
            return Err(format!("wave `{wave}` scope is blank or too short"));
        }
    }
    Ok(())
}

fn validate_cli_paths_and_disclosures(root: &Path, doc: &str) -> Result<(), String> {
    if doc.contains("tix ci ops") {
        return Err("document must not reference non-existent `tix ci ops`".to_owned());
    }
    if doc.contains("/Users/") {
        return Err("document must not contain hardcoded `/Users/...` paths".to_owned());
    }
    // Check EVERY backticked `tix ...` command against the explicit allowlist.
    for tok in extract_backticked_tokens(doc) {
        if tok == "tix" || !tok.starts_with("tix ") {
            continue;
        }
        // Strip trailing flag examples like `--run-id` or `--operation-id`.
        let cmd_prefix = tok.split(" --").next().unwrap_or(&tok).trim();
        if !ALLOWED_TIX_COMMANDS.contains(&cmd_prefix) {
            return Err(format!(
                "document cites unverified or disallowed CLI command `{tok}`"
            ));
        }
    }
    for cmd in REQUIRED_CLI_COMMANDS {
        if !doc.contains(cmd) {
            return Err(format!("document missing required CLI command `{cmd}`"));
        }
    }
    for token in REQUIRED_DISCLOSURES {
        if !doc.contains(token) {
            return Err(format!(
                "document missing required honesty disclosure `{token}`"
            ));
        }
    }
    // Reject contradictory false claim about `assert_publication_target`.
    let lower = doc.to_ascii_lowercase();
    if lower.contains("assert_publication_target enforces the official repository")
        || lower.contains("assert_publication_target enforces only epiphytic/tixology")
    {
        return Err(
            "document falsely claims assert_publication_target enforces an allowlist today"
                .to_owned(),
        );
    }
    let paths = collect_backticked_rust_source_paths(doc);
    if paths.is_empty() {
        return Err("document must cite verified Rust source paths".to_owned());
    }
    let missing: Vec<_> = paths
        .into_iter()
        .filter(|rel| !root.join(rel).is_file())
        .collect();
    if !missing.is_empty() {
        return Err(format!("cited Rust source paths do not exist: {missing:?}"));
    }
    Ok(())
}

fn validate_full_doc(root: &Path, doc: &str) -> Result<(), String> {
    let expected_crates = discover_workspace_crates(root);
    validate_role_matrix_and_prose(doc)?;
    validate_reuse_map(root, doc, &expected_crates)?;
    validate_waves(doc)?;
    validate_cli_paths_and_disclosures(root, doc)?;
    Ok(())
}

#[test]
fn autonomous_fleet_architecture_passes_full_structural_validation() {
    let root = repo_root();
    let doc = read_arch_doc();
    let crates = discover_workspace_crates(root);
    assert_eq!(
        crates.len(),
        53,
        "expected 52 workspace crates + root tixology, found {}: {crates:?}",
        crates.len()
    );
    if let Err(err) = validate_full_doc(root, &doc) {
        panic!("{ARCH_DOC} failed structural conformance:\n{err}");
    }
}

#[test]
fn parser_rejects_all_mutated_invalid_architecture_documents() {
    let root = repo_root();
    let doc = read_arch_doc();
    let crates = discover_workspace_crates(root);

    // 1. Lowercase grant token (`approve`).
    let lowercase_grant = doc.replace(
        "Granted: task `READ`, `CLAIM`; spec `READ`, `SUGGEST`; history `READ`.",
        "Granted: task `READ`, `CLAIM`, `approve`; spec `READ`, `SUGGEST`; history `READ`.",
    );
    assert!(validate_role_matrix_and_prose(&lowercase_grant).is_err());

    // 2. Unbackticked grant words ("APPROVE and WRITE on everything").
    let unbackticked = doc.replace(
        "Granted: task `READ`, `CLAIM`; spec `READ`, `SUGGEST`; history `READ`.",
        "Granted: task `READ`, `CLAIM`, APPROVE and WRITE on everything; spec `READ`, `SUGGEST`; history `READ`.",
    );
    assert!(validate_role_matrix_and_prose(&unbackticked).is_err());

    // 3. Invalid server tree grant: `APPEND` on `/task/`.
    let task_append = doc.replace(
        "Granted: task `READ`, `CLAIM`; spec `READ`; history `READ`.",
        "Granted: task `READ`, `CLAIM`, `APPEND`; spec `READ`; history `READ`.",
    );
    assert!(validate_role_matrix_and_prose(&task_append).is_err());

    // 4. Invalid server tree grant: `SUGGEST` on `/history/`.
    let hist_suggest = doc.replace(
        "Granted: task `READ`, `CLAIM`; spec `READ`, `SUGGEST`; history `READ`.",
        "Granted: task `READ`, `CLAIM`; spec `READ`, `SUGGEST`; history `READ`, `SUGGEST`.",
    );
    assert!(validate_role_matrix_and_prose(&hist_suggest).is_err());

    // 5. Multiple secret:// refs sharing reviewer signer inside Review-Fix cell.
    let multi_secret = doc.replace(
        "`secret://roles/review-fixer`; disjoint",
        "`secret://roles/review-fixer` and `secret://roles/reviewer`; disjoint",
    );
    assert!(validate_role_matrix_and_prose(&multi_secret).is_err());

    // 6. Contradictory self-approve / self-merge wording in Section 3.3.
    let self_merge_prose = doc.replace(
        "**never self-approves** its own fixes",
        "approves and merges its own fixes",
    );
    assert!(validate_role_matrix_and_prose(&self_merge_prose).is_err());

    // 7. Builder also declared sole owner of `requeued`.
    let dual_owner = doc.replace(
        "Receives exact-ID dispatch from Orchestrator for fresh `ready` tickets",
        "**Sole owner** of `requeued` tickets; receives fresh `ready` tickets",
    );
    assert!(validate_role_matrix_and_prose(&dual_owner).is_err());

    // 8. Planned role falsely marked "Shipped today".
    let fake_shipped = doc.replace("| Planned (`AAF-02`) |", "| Shipped today (`AAF-02`) |");
    assert!(validate_role_matrix_and_prose(&fake_shipped).is_err());

    // 9. Prefix symbol (`CommandBro` instead of `CommandBroker`).
    let prefix_sym = doc.replace("`CommandBroker`", "`CommandBro`");
    assert!(validate_reuse_map(root, &prefix_sym, &crates).is_err());

    // 10. Bogus symbol after `;` in re-export note.
    let bogus_after_semi = doc.replace(
        "re-exports `Isolation` from root `tixology`",
        "re-exports `Isolation`, `BogusReexport` from root `tixology`",
    );
    assert!(validate_reuse_map(root, &bogus_after_semi, &crates).is_err());

    // 11. Empty symbols cell replaced with "none".
    let empty_syms = doc.replace(
        "`CommandBroker` (`crates/agent-supervisor-broker/src/lib.rs`)",
        "none",
    );
    assert!(validate_reuse_map(root, &empty_syms, &crates).is_err());

    // 12. Unknown CLI command (`tix ontology frobnicate`).
    let bad_cli = format!("{doc}\nRun `tix ontology frobnicate`.\n");
    assert!(validate_cli_paths_and_disclosures(root, &bad_cli).is_err());

    // 13. False `assert_publication_target` claim appended.
    let false_pub = format!("{doc}\nassert_publication_target enforces the official repository.\n");
    assert!(validate_cli_paths_and_disclosures(root, &false_pub).is_err());

    // 14. Blanked wave scope.
    let blank_wave = doc.replace(
        "| `AAF-07` | Planned | `plan-a67bf5b7101e5edd9d515b393ca0d7c31529b219e63bee8474e0d8b51936e6f0` | Qualify end-to-end autonomous fleet on dual hosts, author role skills, and lock Lean ontology proofs |",
        "| `AAF-07` | Planned | `plan-a67bf5b7101e5edd9d515b393ca0d7c31529b219e63bee8474e0d8b51936e6f0` |  |",
    );
    assert!(validate_waves(&blank_wave).is_err());

    // 15. Flat token bag instead of structured tables.
    let token_bag = REQUIRED_DISCLOSURES.join(" ");
    assert!(validate_full_doc(root, &token_bag).is_err());
}
