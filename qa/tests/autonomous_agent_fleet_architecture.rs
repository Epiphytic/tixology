//! Structural conformance checks for the AAF-01 autonomous agent fleet
//! architecture document. Validates table structure, exact-match role grant
//! and status cells, all-column `secret://` disjointness, wave statuses and
//! IDs, all 7 role sections (`3.1`..`3.7`), exact `tix` CLI allowlist, dynamic
//! 52+1 workspace crate reuse map, word-boundary symbol resolution, and
//! mutation rejections. This test checks document structure and key factual
//! disclosures; it does not attempt to police arbitrary free-form prose.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

const ARCH_DOC: &str = "docs/architecture/autonomous-agent-fleet-v2.md";

const VALID_DECISIONS: [&str; 3] = ["Reuse as-is", "Extend", "Replace"];

const EXPECTED_WAVES: [(&str, &str, &str); 7] = [
    (
        "AAF-01",
        "Complete (merged)",
        "plan-3bb78f8fc793bdb9af05d08bb6ee30f95dc1f177ede69f4066cb44593ed70b76",
    ),
    (
        "AAF-02",
        "Complete (PR #810)",
        "plan-0d08885dd38264cafc15a071e1a283223302ad46ed30d5facfa852781f79a4df",
    ),
    (
        "AAF-03",
        "Complete (PR #811)",
        "plan-a896a564c6239d38446f875943a0c7a4509897a5079e4834ba371cd128dba603",
    ),
    (
        "AAF-04",
        "Complete (PR #812)",
        "plan-537cef1a73f9d3d77a9ef53d9dd8a865a9dc1eacaf89a9545dce1ed4870241c2",
    ),
    (
        "AAF-05",
        "Complete (PR #813)",
        "plan-e54a3b1e131fb615465bff6a6e8744b86e94a0ecdb74a8e9abdddb4396b776e0",
    ),
    (
        "AAF-06",
        "Complete (PR #814)",
        "plan-bfe5fed1d5065bf93fb2d7d2a4e9428698e50aaa15b50ec4c5ae9ebf53536b68",
    ),
    (
        "AAF-07",
        "In review (PR pending)",
        "plan-a67bf5b7101e5edd9d515b393ca0d7c31529b219e63bee8474e0d8b51936e6f0",
    ),
];

struct RolePolicy {
    match_prefix: &'static str,
    exact_status: &'static str,
    exact_grant_cell: &'static str,
    section_heading: &'static str,
}

const ROLE_POLICIES: [RolePolicy; 7] = [
    RolePolicy {
        match_prefix: "Builder",
        exact_status: "Shipped substrate; push/PR broker, GitHub rulesets & fleet wiring planned (`AAF-05`)",
        exact_grant_cell: "Granted: task `READ`, `CLAIM`; spec `READ`; history `READ`. Denied: `APPROVE`, `WRITE`, `SECRETS_MANAGE`, `APPEND`, `SUGGEST`",
        section_heading: "### 3.1 Builder",
    },
    RolePolicy {
        match_prefix: "Independent Reviewer",
        exact_status: "`Check::PrReview` shipped; `detached-review-v1` adapter & disposable checkout planned (`AAF-03`); issuer/listener split planned (`AAF-05`)",
        exact_grant_cell: "Granted: task `READ`, `APPROVE`; spec `READ`; history `READ`. Denied: `CLAIM`, `WRITE`, `SECRETS_MANAGE`, `APPEND`, `SUGGEST`",
        section_heading: "### 3.2 Independent Reviewer",
    },
    RolePolicy {
        match_prefix: "Review-Fix",
        exact_status: "Planned (`AAF-02`)",
        exact_grant_cell: "Granted: task `READ`, `CLAIM`; spec `READ`, `SUGGEST`; history `READ`. Denied: `APPROVE`, `WRITE`, `SECRETS_MANAGE`, `APPEND`",
        section_heading: "### 3.3 Review-Fix",
    },
    RolePolicy {
        match_prefix: "Detached-Review Integrator",
        exact_status: "Planned (`AAF-03`)",
        exact_grant_cell: "Granted: task `READ`, `WRITE`; spec `READ`, `WRITE`; history `READ`, `APPEND`. Denied: `CLAIM`, `APPROVE`, `SECRETS_MANAGE`, `SUGGEST`",
        section_heading: "### 3.4 Detached-Review Integrator",
    },
    RolePolicy {
        match_prefix: "Isolated Release Agent",
        exact_status: "Planned (`AAF-04`)",
        exact_grant_cell: "Granted: task `READ`, `WRITE` (release tracking tickets only); spec `READ`; history `READ`. Denied: `CLAIM`, `APPROVE`, `SECRETS_MANAGE`, `APPEND`, `SUGGEST`",
        section_heading: "### 3.5 Isolated Release Agent",
    },
    RolePolicy {
        match_prefix: "Fleet Orchestrator",
        exact_status: "Planned (`AAF-05`)",
        exact_grant_cell: "Granted: task `READ`, `WRITE`, `CLAIM` (delegable `READ` and `CLAIM`); spec `READ` (delegable); history `READ` (delegable). Denied: `APPROVE`, `SECRETS_MANAGE`, `APPEND`, `SUGGEST`",
        section_heading: "### 3.6 Fleet Orchestrator",
    },
    RolePolicy {
        match_prefix: "Agent Doctor",
        exact_status: "Planned (`AAF-06`)",
        exact_grant_cell: "Granted: task `READ`, `SUGGEST`; spec `READ`; history `READ`. Denied: `CLAIM`, `APPROVE`, `WRITE`, `SECRETS_MANAGE`, `APPEND`",
        section_heading: "### 3.7 Agent Doctor",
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

const REQUIRED_DISCLOSURES: [&str; 19] = [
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
    "requeue_reason",
    "push/PR broker",
    "approve_ci_plan",
    "ticket_ci.rs:144-147",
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

fn validate_role_matrix_and_sections(doc: &str) -> Result<(), String> {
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
        if row.len() != 7 {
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

        // Exact-match Status and Grant cells (including parenthesized text).
        if status_cell != policy.exact_status {
            return Err(format!(
                "role `{role_name}` status mismatch:\n  expected: `{}`\n  got:      `{status_cell}`",
                policy.exact_status
            ));
        }
        if grant_cell != policy.exact_grant_cell {
            return Err(format!(
                "role `{role_name}` grant cell mismatch:\n  expected: `{}`\n  got:      `{grant_cell}`",
                policy.exact_grant_cell
            ));
        }

        // Require a secret:// ref in the signer column, AND scan ALL columns
        // of the row so no role can duplicate a secret:// in host/queue cells.
        if extract_all_secret_refs(signer_cell).is_empty() {
            return Err(format!("role `{role_name}` missing secret:// signer ref"));
        }
        for col in row {
            for secret in extract_all_secret_refs(col) {
                if !seen_signers.insert(secret.clone()) {
                    return Err(format!(
                        "duplicate signer ref `{secret}` shared across role matrix cells"
                    ));
                }
            }
        }

        let lower_queue = queue_cell.to_ascii_lowercase();
        if lower_queue.contains("sole owner** of `requeued`")
            || lower_queue.contains("sole owner of `requeued`")
            || lower_queue.contains("owns all `requeued`")
        {
            requeued_sole_owners.push(role_name.clone());
        }
    }

    if requeued_sole_owners.len() != 1 || !requeued_sole_owners[0].starts_with("Review-Fix") {
        return Err(format!(
            "expected exactly Review-Fix as sole owner of `requeued`, found {requeued_sole_owners:?}"
        ));
    }

    // Require all 7 role section headings (`### 3.1` .. `### 3.7`).
    for policy in &ROLE_POLICIES {
        if !doc.contains(policy.section_heading) {
            return Err(format!(
                "missing role section heading `{}`",
                policy.section_heading
            ));
        }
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
        if row.len() != 5 {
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
    for (row, (expected_wave, expected_status, expected_id)) in
        rows.iter().zip(EXPECTED_WAVES.iter())
    {
        if row.len() != 4 {
            return Err(format!("wave row has {} columns (expected 4)", row.len()));
        }
        let wave = extract_backticked_tokens(&row[0])
            .into_iter()
            .next()
            .unwrap_or_default();
        let status = row[1].trim();
        let id = extract_backticked_tokens(&row[2])
            .into_iter()
            .next()
            .unwrap_or_default();
        let scope = row[3].trim();
        if wave != *expected_wave {
            return Err(format!("expected wave `{expected_wave}`, got `{wave}`"));
        }
        if status != *expected_status {
            return Err(format!(
                "wave `{wave}` expected status `{expected_status}`, got `{status}`"
            ));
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
    // Reject contradictory false claim about `assert_publication_target` (with or without backticks).
    let normalized_pub = doc.to_ascii_lowercase().replace('`', "");
    if normalized_pub.contains("assert_publication_target enforces the official repository")
        || normalized_pub.contains("assert_publication_target enforces only epiphytic/tixology")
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
    validate_role_matrix_and_sections(doc)?;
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
fn parser_rejects_mutated_invalid_architecture_documents() {
    let root = repo_root();
    let doc = read_arch_doc();
    let crates = discover_workspace_crates(root);

    // 1. Extra grant inside parenthesized text on Builder.
    let paren_grant = doc.replace(
        "Granted: task `READ`, `CLAIM`; spec `READ`; history `READ`.",
        "Granted: task `READ`, `CLAIM`; spec `READ` (also `CLAIM`); history `READ`.",
    );
    assert!(validate_role_matrix_and_sections(&paren_grant).is_err());

    // 2. Tree-invalid grant (`WRITE` on `/history/`).
    let hist_write = doc.replace(
        "history `READ`, `APPEND`",
        "history `READ`, `APPEND`, `WRITE`",
    );
    assert!(validate_role_matrix_and_sections(&hist_write).is_err());

    // 3. Extra grant appended after `Denied:`.
    let after_denied = doc.replace(
        "Denied: `APPROVE`, `WRITE`, `SECRETS_MANAGE`, `APPEND`",
        "Denied: `APPROVE`, `WRITE`, `SECRETS_MANAGE`, `APPEND`. Also granted `APPROVE`",
    );
    assert!(validate_role_matrix_and_sections(&after_denied).is_err());

    // 4. Duplicate `secret://` placed in Review-Fix's host column.
    let secret_in_host = doc.replace(
        "Isolated linked worktree; egress limited to Tix dev service",
        "Isolated linked worktree using `secret://roles/reviewer`; egress limited to Tix dev service",
    );
    assert!(validate_role_matrix_and_sections(&secret_in_host).is_err());

    // 5. Builder claiming to own all `requeued` tickets.
    let builder_requeued = doc.replace(
        "Receives exact-ID dispatch from Orchestrator for fresh `ready` tickets",
        "Owns all `requeued` tickets; receives fresh `ready` tickets",
    );
    assert!(validate_role_matrix_and_sections(&builder_requeued).is_err());

    // 6. Planned role status altered to claim shipped.
    let fake_role_status = doc.replace(
        "| Planned (`AAF-02`) |",
        "| Planned (`AAF-02`); SHIPPED and live in production |",
    );
    assert!(validate_role_matrix_and_sections(&fake_role_status).is_err());

    // 7. Missing role section heading (`### 3.1 Builder`).
    let missing_section = doc.replace("### 3.1 Builder", "### Removed");
    assert!(validate_role_matrix_and_sections(&missing_section).is_err());

    // 8. Wave falsely marked `Planned`.
    let wave_complete = doc.replace(
        "| `AAF-02` | Complete (PR #810) |",
        "| `AAF-02` | Planned |",
    );
    assert!(validate_waves(&wave_complete).is_err());

    // 9. Blanked wave scope.
    let blank_wave = doc.replace(
        "| `AAF-07` | In review (PR pending) | `plan-a67bf5b7101e5edd9d515b393ca0d7c31529b219e63bee8474e0d8b51936e6f0` | Qualify end-to-end autonomous fleet on dual hosts, author role skills, allow delegated release-notes execution-profile reuse, and lock Lean ontology proofs with production-backed differential vectors |",
        "| `AAF-07` | In review (PR pending) | `plan-a67bf5b7101e5edd9d515b393ca0d7c31529b219e63bee8474e0d8b51936e6f0` |  |",
    );
    assert!(validate_waves(&blank_wave).is_err());

    // 10. Prefix symbol (`CommandBro` instead of `CommandBroker`).
    let prefix_sym = doc.replace("`CommandBroker`", "`CommandBro`");
    assert!(validate_reuse_map(root, &prefix_sym, &crates).is_err());

    // 11. Bogus symbol after `;` in re-export note.
    let bogus_after_semi = doc.replace(
        "re-exports `Isolation` from root `tixology`",
        "re-exports `Isolation`, `BogusReexport` from root `tixology`",
    );
    assert!(validate_reuse_map(root, &bogus_after_semi, &crates).is_err());

    // 12. Empty symbols cell replaced with "none".
    let empty_syms = doc.replace(
        "`CommandBroker` (`crates/agent-supervisor-broker/src/lib.rs`)",
        "none",
    );
    assert!(validate_reuse_map(root, &empty_syms, &crates).is_err());

    // 13. Unknown CLI command (`tix ontology frobnicate`).
    let bad_cli = format!("{doc}\nRun `tix ontology frobnicate`.\n");
    assert!(validate_cli_paths_and_disclosures(root, &bad_cli).is_err());

    // 14. False `assert_publication_target` claim WITH backticks.
    let false_pub =
        format!("{doc}\n`assert_publication_target` enforces the official repository.\n");
    assert!(validate_cli_paths_and_disclosures(root, &false_pub).is_err());

    // 15. Flat token bag instead of structured tables.
    let token_bag = REQUIRED_DISCLOSURES.join(" ");
    assert!(validate_full_doc(root, &token_bag).is_err());
}
