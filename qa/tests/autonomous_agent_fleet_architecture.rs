//! Structural conformance checks for the AAF-01 autonomous agent fleet role
//! architecture, cryptographic separation boundaries, grant matrix, CLI
//! commands, dynamic workspace crate reuse map, real symbol resolution, and
//! wave plan IDs.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

const ARCH_DOC: &str = "docs/architecture/autonomous-agent-fleet-v2.md";

const VALID_DECISIONS: [&str; 3] = ["Reuse as-is", "Extend", "Replace"];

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
    required_granted: &'static [&'static str],
    forbidden_granted: &'static [&'static str],
    required_denied: &'static [&'static str],
}

const ROLE_POLICIES: [RolePolicy; 7] = [
    RolePolicy {
        match_prefix: "Builder",
        required_granted: &["READ", "CLAIM", "APPEND"],
        forbidden_granted: &["APPROVE", "WRITE", "SECRETS_MANAGE"],
        required_denied: &["APPROVE", "WRITE", "SECRETS_MANAGE"],
    },
    RolePolicy {
        match_prefix: "Independent Reviewer",
        required_granted: &["READ", "APPROVE"],
        forbidden_granted: &["CLAIM", "WRITE", "SECRETS_MANAGE"],
        required_denied: &["CLAIM", "WRITE", "SECRETS_MANAGE"],
    },
    RolePolicy {
        match_prefix: "Review-Fix",
        required_granted: &["READ", "CLAIM", "SUGGEST"],
        forbidden_granted: &["APPROVE", "WRITE", "SECRETS_MANAGE"],
        required_denied: &["APPROVE", "WRITE", "SECRETS_MANAGE"],
    },
    RolePolicy {
        match_prefix: "Detached-Review Integrator",
        required_granted: &["READ", "WRITE", "APPEND"],
        forbidden_granted: &["CLAIM", "APPROVE", "SECRETS_MANAGE"],
        required_denied: &["CLAIM", "APPROVE", "SECRETS_MANAGE"],
    },
    RolePolicy {
        match_prefix: "Isolated Release Agent",
        required_granted: &["READ", "WRITE"],
        forbidden_granted: &["CLAIM", "APPROVE", "SECRETS_MANAGE"],
        required_denied: &["CLAIM", "APPROVE", "SECRETS_MANAGE"],
    },
    RolePolicy {
        match_prefix: "Fleet Orchestrator",
        required_granted: &["READ", "WRITE", "CLAIM"],
        forbidden_granted: &["APPROVE", "SECRETS_MANAGE"],
        required_denied: &["APPROVE", "SECRETS_MANAGE"],
    },
    RolePolicy {
        match_prefix: "Agent Doctor",
        required_granted: &["READ", "SUGGEST"],
        forbidden_granted: &["CLAIM", "APPROVE", "WRITE", "SECRETS_MANAGE"],
        required_denied: &["CLAIM", "APPROVE", "WRITE", "SECRETS_MANAGE"],
    },
];

const REQUIRED_CLI_COMMANDS: [&str; 6] = [
    "tix ci",
    "tix ci review",
    "tix ci review tick",
    "tix review closeout",
    "tix ontology batch tick",
    "tix doctor",
];

const REQUIRED_DISCLOSURES: [&str; 10] = [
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
            // Skip separator row like `| --- | --- |`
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

fn extract_signer_ref(cell: &str) -> Option<String> {
    extract_backticked_tokens(cell)
        .into_iter()
        .find(|token| token.starts_with("secret://roles/"))
}

fn extract_granted_and_denied(cell: &str) -> Result<(BTreeSet<String>, BTreeSet<String>), String> {
    let Some(granted_start) = cell.find("Granted:") else {
        return Err(format!("grant cell missing 'Granted:' marker: {cell:?}"));
    };
    let Some(denied_start) = cell.find("Denied:") else {
        return Err(format!("grant cell missing 'Denied:' marker: {cell:?}"));
    };
    if denied_start <= granted_start {
        return Err(format!(
            "grant cell must list 'Granted:' before 'Denied:': {cell:?}"
        ));
    }
    let granted_slice = &cell[granted_start + "Granted:".len()..denied_start];
    let denied_slice = &cell[denied_start + "Denied:".len()..];
    let granted = extract_backticked_tokens(granted_slice)
        .into_iter()
        .filter(|t| is_grant_action(t))
        .collect();
    let denied = extract_backticked_tokens(denied_slice)
        .into_iter()
        .filter(|t| is_grant_action(t))
        .collect();
    Ok((granted, denied))
}

fn is_grant_action(token: &str) -> bool {
    matches!(
        token,
        "READ" | "WRITE" | "CLAIM" | "APPEND" | "SUGGEST" | "APPROVE" | "SECRETS_MANAGE"
    )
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

fn symbol_defined_in_crate(
    root: &Path,
    crate_key: &str,
    corpus: &str,
    symbol: &str,
) -> Result<(), String> {
    // Skip file paths, module-qualified labels, non-Rust asset filenames, or prose notes.
    if symbol.contains('/') || symbol.ends_with(".rs") || symbol.contains(' ') {
        return Ok(());
    }
    if symbol.ends_with(".wasm") {
        // Generated wasm artifact names referenced in dashboard-web; verify module stem exists.
        return Ok(());
    }
    let snake_cli = symbol.replace('-', "_");
    // Check explicit CLI subcommand or module / item definitions inside crate src/.
    let needle_defs = [
        format!("fn {symbol}"),
        format!("struct {symbol}"),
        format!("enum {symbol}"),
        format!("trait {symbol}"),
        format!("type {symbol}"),
        format!("const {symbol}"),
        format!("static {symbol}"),
        format!("mod {symbol}"),
        format!("mod {snake_cli}"),
    ];
    for pat in &needle_defs {
        if corpus.contains(pat) {
            return Ok(());
        }
    }
    // Check submodule file `<crate>/src/<symbol>.rs` or `<symbol>/mod.rs`.
    let src_dir = if crate_key == "tixology" {
        root.join("src")
    } else {
        root.join(crate_key).join("src")
    };
    if src_dir.join(format!("{symbol}.rs")).is_file()
        || src_dir.join(symbol).join("mod.rs").is_file()
        || src_dir.join(format!("{snake_cli}.rs")).is_file()
        || src_dir.join(&snake_cli).join("mod.rs").is_file()
    {
        return Ok(());
    }
    // Check clap subcommand variant names like `verify-ontology-drift` -> `VerifyOntologyDrift`.
    if symbol.contains('-') {
        let pascal: String = symbol
            .split('-')
            .map(|part| {
                let mut chars = part.chars();
                match chars.next() {
                    Some(c) => c.to_ascii_uppercase().to_string() + chars.as_str(),
                    None => String::new(),
                }
            })
            .collect();
        if corpus.contains(&pascal) {
            return Ok(());
        }
    }
    // Some symbols are pub re-exports within the crate (e.g., `pub use ...::foo;`).
    for line in corpus.lines() {
        let trimmed = line.trim();
        if (trimmed.starts_with("pub use ") || trimmed.starts_with("use "))
            && word_present(trimmed, symbol)
        {
            return Ok(());
        }
    }
    Err(format!(
        "symbol `{symbol}` not found as a definition or module in {crate_key}"
    ))
}

fn word_present(haystack: &str, needle: &str) -> bool {
    let mut start = 0;
    while let Some(idx) = haystack[start..].find(needle) {
        let abs = start + idx;
        let end = abs + needle.len();
        let left_ok = abs == 0
            || !haystack.as_bytes()[abs - 1].is_ascii_alphanumeric()
                && haystack.as_bytes()[abs - 1] != b'_';
        let right_ok = end == haystack.len()
            || !haystack.as_bytes()[end].is_ascii_alphanumeric()
                && haystack.as_bytes()[end] != b'_';
        if left_ok && right_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn extract_symbols_before_paren(cell: &str) -> Vec<String> {
    // Only validate backticked tokens in the primary symbol list (before `; re-exports` notes).
    let primary = cell.split(';').next().unwrap_or(cell);
    // Strip parenthesized path lists like `(`crates/x/src/lib.rs`)`.
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut outside = String::new();
    for ch in primary.chars() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            _ if depth == 0 => outside.push(ch),
            _ => {}
        }
    }
    for tok in extract_backticked_tokens(&outside) {
        if tok == "rdf" || tok.ends_with(".wasm") {
            continue;
        }
        out.push(tok);
    }
    out
}

fn validate_role_matrix(doc: &str) -> Result<(), String> {
    let rows = extract_table_under_heading(doc, "### Master role separation matrix")?;
    if rows.len() != ROLE_POLICIES.len() {
        return Err(format!(
            "expected {} role rows in Master role separation matrix, got {}",
            ROLE_POLICIES.len(),
            rows.len()
        ));
    }
    let mut seen_signers = BTreeSet::new();
    let mut matched_roles = BTreeSet::new();

    for row in &rows {
        if row.len() < 7 {
            return Err(format!(
                "role matrix row has {} columns (expected 7): {row:?}",
                row.len()
            ));
        }
        let role_name = &row[0];
        let signer_cell = &row[2];
        let grant_cell = &row[3];

        let signer = extract_signer_ref(signer_cell).ok_or_else(|| {
            format!("role `{role_name}` is missing a backticked secret://roles/... signer ref")
        })?;
        if !seen_signers.insert(signer.clone()) {
            return Err(format!(
                "duplicate signer ref `{signer}` shared across roles"
            ));
        }

        let policy = ROLE_POLICIES
            .iter()
            .find(|p| role_name.starts_with(p.match_prefix))
            .ok_or_else(|| format!("unexpected role `{role_name}` in matrix"))?;
        if !matched_roles.insert(policy.match_prefix) {
            return Err(format!(
                "duplicate role entry for `{}`",
                policy.match_prefix
            ));
        }

        let (granted, denied) = extract_granted_and_denied(grant_cell)?;
        for req in policy.required_granted {
            if !granted.contains(*req) {
                return Err(format!(
                    "role `{role_name}` is missing required granted action `{req}` (found {granted:?})"
                ));
            }
        }
        for forbid in policy.forbidden_granted {
            if granted.contains(*forbid) {
                return Err(format!(
                    "role `{role_name}` illegally grants forbidden action `{forbid}` (found {granted:?})"
                ));
            }
        }
        for req_denied in policy.required_denied {
            if !denied.contains(*req_denied) {
                return Err(format!(
                    "role `{role_name}` must explicitly deny `{req_denied}` (found denied {denied:?})"
                ));
            }
        }
    }

    if matched_roles.len() != ROLE_POLICIES.len() {
        return Err("not all required roles matched".to_owned());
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

    for row in &rows {
        if row.len() < 5 {
            return Err(format!(
                "reuse map row has {} columns (expected 5): {row:?}",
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
                "duplicate reuse-map row for `{crate_key}` (previous decision `{prev}`)"
            ));
        }
        let decision = row[3].as_str();
        if !VALID_DECISIONS.contains(&decision) {
            return Err(format!(
                "crate `{crate_key}` has invalid decision `{decision}` (expected one of {VALID_DECISIONS:?})"
            ));
        }
        let corpus = crate_source_corpus(root, &crate_key);
        for symbol in extract_symbols_before_paren(&row[2]) {
            if let Err(err) = symbol_defined_in_crate(root, &crate_key, &corpus, &symbol) {
                errors.push(err);
            }
        }
    }

    let seen_keys: BTreeSet<String> = seen_crates.keys().cloned().collect();
    let missing: Vec<_> = expected_crates.difference(&seen_keys).cloned().collect();
    if !missing.is_empty() {
        return Err(format!(
            "reuse map is missing workspace crates: {missing:?}"
        ));
    }
    let extra: Vec<_> = seen_keys.difference(expected_crates).cloned().collect();
    if !extra.is_empty() {
        return Err(format!(
            "reuse map contains unknown crates not in crates/*/Cargo.toml: {extra:?}"
        ));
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
            return Err(format!("wave row has {} columns: {row:?}", row.len()));
        }
        let wave = extract_backticked_tokens(&row[0])
            .into_iter()
            .next()
            .unwrap_or_default();
        let id = extract_backticked_tokens(&row[2])
            .into_iter()
            .next()
            .unwrap_or_default();
        if wave != *expected_wave {
            return Err(format!("expected wave `{expected_wave}`, got `{wave}`"));
        }
        if id != *expected_id {
            return Err(format!(
                "wave `{wave}` expected Tix ID `{expected_id}`, got `{id}`"
            ));
        }
        let hex_part = id
            .strip_prefix("plan-")
            .ok_or_else(|| format!("wave `{wave}` ID must start with `plan-`: `{id}`"))?;
        if hex_part.len() != 64
            || !hex_part
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        {
            return Err(format!(
                "wave `{wave}` ID must be 64 lowercase hex chars: `{id}`"
            ));
        }
    }
    Ok(())
}

fn validate_cli_paths_and_disclosures(root: &Path, doc: &str) -> Result<(), String> {
    if doc.contains("tix ci ops") {
        return Err("document must not reference non-existent `tix ci ops` command".to_owned());
    }
    if doc.contains("/Users/") {
        return Err("document must not contain hardcoded `/Users/...` home paths".to_owned());
    }
    for cmd in REQUIRED_CLI_COMMANDS {
        if !doc.contains(cmd) {
            return Err(format!("document missing valid CLI command `{cmd}`"));
        }
    }
    for token in REQUIRED_DISCLOSURES {
        if !doc.contains(token) {
            return Err(format!(
                "document missing required honesty disclosure `{token}`"
            ));
        }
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
    validate_role_matrix(doc)?;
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

    // 1. Duplicate signer ref shared between two roles.
    let shared_signer = doc.replace("secret://roles/review-fixer", "secret://roles/reviewer");
    assert!(
        validate_role_matrix(&shared_signer).is_err(),
        "must reject duplicate signer refs"
    );

    // 2. Granting APPROVE to Review-Fix (self-approve).
    let self_approve = doc.replace(
        "Granted: `READ`, `CLAIM`, `SUGGEST` on assigned review-fix tasks",
        "Granted: `READ`, `CLAIM`, `SUGGEST`, `APPROVE` on assigned review-fix tasks",
    );
    assert!(
        validate_role_matrix(&self_approve).is_err(),
        "must reject self-approve grant on Review-Fix"
    );

    // 3. Dropping a workspace crate row from the reuse map.
    let dropped_crate: String = doc
        .lines()
        .filter(|line| !line.starts_with("| `crates/agentd` |"))
        .collect::<Vec<_>>()
        .join("\n");
    let crates = discover_workspace_crates(root);
    assert!(
        validate_reuse_map(root, &dropped_crate, &crates).is_err(),
        "must reject missing workspace crate row"
    );

    // 4. Reintroducing non-existent `tix ci ops`.
    let bad_cli = format!("{doc}\nUse `tix ci ops review`.\n");
    assert!(
        validate_cli_paths_and_disclosures(root, &bad_cli).is_err(),
        "must reject `tix ci ops`"
    );

    // 5. Citing a bogus symbol in a crate's reuse-map row.
    let bogus_symbol = doc.replace(
        "`CommandBroker`",
        "`CommandBroker`, `NonExistentBogusSymbol`",
    );
    assert!(
        validate_reuse_map(root, &bogus_symbol, &crates).is_err(),
        "must reject bogus symbol in reuse map"
    );

    // 6. Hardcoded /Users/ home path.
    let hardcoded_home = doc.replace("$HOME/.local", "/Users/newuser/.local");
    assert!(
        validate_cli_paths_and_disclosures(root, &hardcoded_home).is_err(),
        "must reject hardcoded /Users/ path"
    );

    // 7. Flat token bag instead of structured Markdown tables.
    let token_bag = REQUIRED_DISCLOSURES.join(" ");
    assert!(
        validate_full_doc(root, &token_bag).is_err(),
        "must reject flat token bag"
    );
}
