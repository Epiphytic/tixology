//! 3-way RDF ontology merge preview matching the retired
//! `integrations/agent-turn/scripts/ontology-merge-preview.py`.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
    time::Duration,
};

use oxrdf::{NamedNodeRef, NamedOrBlankNodeRef, TermRef};
use oxttl::TurtleParser;
use serde_json::{Value, json};
use tempfile::TempDir;

use crate::{
    error::{OntologyOpsError, OntologyResult},
    fs_and_proc::{is_valid_git_sha, local_git_env, run_with_deadline},
};

pub const HISTORY_PATH: &str = "docs/ontology/history.ttl";
pub const SPECIFICATION_PATH: &str = "docs/ontology/specification.ttl";
const INCLUDES_IRI: &str = "urn:tixology:repo:includes";
const NUMBER_IRI: &str = "urn:tixology:repo:number";
const OWL_IMPORTS_IRI: &str = "http://www.w3.org/2002/07/owl#imports";
const REPOSITORY_PREFIX: &str = "https://github.com/Epiphytic/tixology/blob/main/";
const ONTOLOGY_DIR: &str = "docs/ontology/";

type TripleKey = (String, String, String);

fn is_valid_module_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    name.ends_with(".ttl")
        && bytes.len() >= 5
        && (bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_' || bytes[0] == b'-')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'.' | b'-'))
}

fn read_tree_blob(repo: &Path, rev: &str, path: &str) -> OntologyResult<Vec<u8>> {
    let (entry, _) = git_cmd(
        repo,
        &["ls-tree", "--full-tree", "-z", rev, "--", path],
        None,
        &[0],
    )?;
    if entry.is_empty() {
        return Err(OntologyOpsError::with_details(
            "rework_required",
            "missing_ontology_module",
            json!({ "path": path }),
        ));
    }
    let Some(tab) = entry.iter().position(|&b| b == b'\t') else {
        return Err(OntologyOpsError::with_details(
            "rework_required",
            "non_regular_ontology_module",
            json!({ "path": path }),
        ));
    };
    let meta = std::str::from_utf8(&entry[..tab]).unwrap_or("");
    let mut parts = meta.split_whitespace();
    let (Some(mode), Some(kind), Some(oid)) = (parts.next(), parts.next(), parts.next()) else {
        return Err(OntologyOpsError::with_details(
            "rework_required",
            "non_regular_ontology_module",
            json!({ "path": path }),
        ));
    };
    if kind != "blob" || !matches!(mode, "100644" | "100755") {
        return Err(OntologyOpsError::with_details(
            "rework_required",
            "non_regular_ontology_module",
            json!({ "path": path }),
        ));
    }
    let (blob, _) = git_cmd(repo, &["cat-file", "blob", oid], None, &[0])?;
    Ok(blob)
}

fn git_cmd(
    repo: &Path,
    args: &[&str],
    index: Option<&Path>,
    allowed: &[i32],
) -> OntologyResult<(Vec<u8>, i32)> {
    let mut env = local_git_env();
    if let Some(idx) = index {
        env.insert("GIT_INDEX_FILE".into(), idx.to_string_lossy().into_owned());
    }
    let mut full = vec!["-C".to_owned(), repo.to_string_lossy().into_owned()];
    full.extend(args.iter().map(|s| (*s).to_owned()));
    let out = run_with_deadline(
        "git",
        &full,
        None,
        Some(&env),
        None,
        Duration::from_secs(30),
    )?;
    if out.timed_out || !allowed.contains(&out.status) {
        return Err(OntologyOpsError::with_details(
            "rework_required",
            "git_operation_failed",
            json!({ "operation": args.first().copied().unwrap_or("") }),
        ));
    }
    Ok((out.stdout, out.status))
}

fn read_graph_triples(repo: &Path, rev: &str, path: &str) -> OntologyResult<BTreeSet<TripleKey>> {
    let family = Path::new(path)
        .file_stem()
        .and_then(|s| s.to_str())
        .ok_or_else(|| OntologyOpsError::new("rework_required", "invalid_ontology_family"))?;
    if !matches!(family, "history" | "specification" | "vocabulary") {
        return Err(OntologyOpsError::with_details(
            "rework_required",
            "unknown_ontology_family",
            json!({ "path": path }),
        ));
    }
    let prefix = format!("{ONTOLOGY_DIR}{family}/");
    let root = format!("{ONTOLOGY_DIR}{family}.ttl");
    let import_prefix = format!("{REPOSITORY_PREFIX}{prefix}");

    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut pending: Vec<String> = vec![root];
    let mut triples = BTreeSet::new();

    while let Some(mod_path) = pending.pop() {
        if !seen.insert(mod_path.clone()) {
            continue;
        }
        let raw = read_tree_blob(repo, rev, &mod_path)?;
        let mut imports: BTreeSet<String> = BTreeSet::new();
        for res in TurtleParser::new().for_slice(&raw) {
            let t = res.map_err(|_| {
                OntologyOpsError::with_details(
                    "rework_required",
                    "invalid_turtle",
                    json!({ "path": mod_path }),
                )
            })?;
            if matches!(t.subject.as_ref(), NamedOrBlankNodeRef::BlankNode(_))
                || matches!(t.object.as_ref(), TermRef::BlankNode(_))
            {
                return Err(OntologyOpsError::with_details(
                    "rework_required",
                    "blank_nodes_need_review",
                    json!({ "path": mod_path }),
                ));
            }
            if t.predicate.as_str() == OWL_IMPORTS_IRI {
                let TermRef::NamedNode(target) = t.object.as_ref() else {
                    return Err(OntologyOpsError::with_details(
                        "rework_required",
                        "invalid_ontology_import",
                        json!({
                            "path": mod_path,
                            "target": display_rdf_term(&t.object.to_string()),
                        }),
                    ));
                };
                let target_str = target.as_str();
                let Some(name) = target_str.strip_prefix(&import_prefix) else {
                    return Err(OntologyOpsError::with_details(
                        "rework_required",
                        "invalid_ontology_import",
                        json!({ "path": mod_path, "target": target_str }),
                    ));
                };
                if family == "vocabulary" || !is_valid_module_name(name) {
                    return Err(OntologyOpsError::with_details(
                        "rework_required",
                        "invalid_ontology_import",
                        json!({ "path": mod_path, "target": target_str }),
                    ));
                }
                imports.insert(format!("{prefix}{name}"));
            }
            triples.insert((
                t.subject.to_string(),
                t.predicate.to_string(),
                t.object.to_string(),
            ));
        }
        for imp in imports.into_iter().rev() {
            pending.push(imp);
        }
    }
    Ok(triples)
}

fn display_rdf_term(nt: &str) -> String {
    if let Some(iri) = nt.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
        return iri.to_owned();
    }
    let synthetic = format!("<urn:s> <urn:p> {nt} .");
    if let Some(Ok(t)) = TurtleParser::new().for_slice(synthetic.as_bytes()).next() {
        return match t.object.as_ref() {
            TermRef::NamedNode(n) => n.as_str().to_owned(),
            TermRef::Literal(l) => l.value().to_owned(),
            TermRef::BlankNode(b) => b.as_str().to_owned(),
        };
    }
    nt.to_owned()
}

fn group_by_sp(triples: &BTreeSet<TripleKey>) -> BTreeMap<(String, String), BTreeSet<String>> {
    let mut grouped: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    for (s, p, o) in triples {
        grouped
            .entry((s.clone(), p.clone()))
            .or_default()
            .insert(o.clone());
    }
    grouped
}

/// Compute the expected 3-way merged RDF triple set for `path`.
pub fn expected_graph(
    repo: &Path,
    ancestor: &str,
    base: &str,
    head: &str,
    path: &str,
) -> OntologyResult<BTreeSet<TripleKey>> {
    let old = group_by_sp(&read_graph_triples(repo, ancestor, path)?);
    let left = group_by_sp(&read_graph_triples(repo, base, path)?);
    let right = group_by_sp(&read_graph_triples(repo, head, path)?);

    let includes = format!("<{INCLUDES_IRI}>");
    let imports = format!("<{OWL_IMPORTS_IRI}>");
    let number = format!("<{NUMBER_IRI}>");
    let _ = NamedNodeRef::new_unchecked(INCLUDES_IRI);

    let mut keys = BTreeSet::new();
    keys.extend(old.keys().cloned());
    keys.extend(left.keys().cloned());
    keys.extend(right.keys().cloned());

    let empty = BTreeSet::new();
    let mut expected = BTreeSet::new();
    let mut pr_numbers: BTreeMap<String, String> = BTreeMap::new();

    for (s, p) in keys {
        let prior = old.get(&(s.clone(), p.clone())).unwrap_or(&empty);
        let a = left.get(&(s.clone(), p.clone())).unwrap_or(&empty);
        let b = right.get(&(s.clone(), p.clone())).unwrap_or(&empty);
        let selected: BTreeSet<String> = if a == prior || a == b {
            b.clone()
        } else if b == prior {
            a.clone()
        } else if (p == includes || p == imports) && prior.is_subset(a) && prior.is_subset(b) {
            a.union(b).cloned().collect()
        } else {
            return Err(OntologyOpsError::with_details(
                "rework_required",
                "divergent_values",
                json!({
                    "path": path,
                    "subject": display_rdf_term(&s),
                    "predicate": display_rdf_term(&p),
                }),
            ));
        };
        if p == number && path == HISTORY_PATH {
            if selected.len() > 1 {
                return Err(OntologyOpsError::with_details(
                    "rework_required",
                    "multiple_pull_request_numbers",
                    json!({ "path": path, "subject": display_rdf_term(&s) }),
                ));
            }
            for num in &selected {
                if let Some(prev_s) = pr_numbers.insert(num.clone(), s.clone())
                    && prev_s != s
                {
                    return Err(OntologyOpsError::with_details(
                        "rework_required",
                        "duplicate_pull_request_number",
                        json!({ "path": path, "number": display_rdf_term(num) }),
                    ));
                }
            }
        }
        for o in selected {
            expected.insert((s.clone(), p.clone(), o));
        }
    }
    Ok(expected)
}

fn repair_history_conflict(
    repo: &Path,
    tree: &str,
    entries: &[&[u8]],
    dir: &Path,
) -> OntologyResult<String> {
    if entries.len() != 3 {
        return Err(OntologyOpsError::new(
            "rework_required",
            "git_conflict_needs_manual_resolution",
        ));
    }
    let mut stage_paths = Vec::with_capacity(3);
    for (entry, expected_stage) in entries.iter().zip([b"1", b"2", b"3"]) {
        let Some(tab) = entry.iter().position(|&b| b == b'\t') else {
            return Err(OntologyOpsError::new(
                "rework_required",
                "git_conflict_needs_manual_resolution",
            ));
        };
        let meta = std::str::from_utf8(&entry[..tab]).unwrap_or("");
        let path = &entry[tab + 1..];
        let mut parts = meta.split_whitespace();
        let (Some(mode), Some(oid), Some(stage)) = (parts.next(), parts.next(), parts.next())
        else {
            return Err(OntologyOpsError::new(
                "rework_required",
                "git_conflict_needs_manual_resolution",
            ));
        };
        if path != HISTORY_PATH.as_bytes() || mode != "100644" || stage.as_bytes() != expected_stage
        {
            return Err(OntologyOpsError::new(
                "rework_required",
                "git_conflict_needs_manual_resolution",
            ));
        }
        let (blob, _) = git_cmd(repo, &["cat-file", "blob", oid], None, &[0])?;
        let file = dir.join(stage);
        fs::write(&file, blob)?;
        stage_paths.push(file);
    }
    let (merged, _) = git_cmd(
        repo,
        &[
            "merge-file",
            "--union",
            "-p",
            &stage_paths[1].to_string_lossy(),
            &stage_paths[0].to_string_lossy(),
            &stage_paths[2].to_string_lossy(),
        ],
        None,
        &[0, 1],
    )?;
    let env = local_git_env();
    let hash_out = run_with_deadline(
        "git",
        &[
            "-C".into(),
            repo.to_string_lossy().into_owned(),
            "hash-object".into(),
            "-w".into(),
            "--stdin".into(),
        ],
        None,
        Some(&env),
        Some(&merged),
        Duration::from_secs(30),
    )?;
    if hash_out.status != 0 {
        return Err(OntologyOpsError::new(
            "rework_required",
            "git_hash_object_failed",
        ));
    }
    let new_oid = String::from_utf8_lossy(&hash_out.stdout).trim().to_owned();
    let index = dir.join("index");
    git_cmd(repo, &["read-tree", tree], Some(&index), &[0])?;
    git_cmd(
        repo,
        &[
            "update-index",
            "--cacheinfo",
            &format!("100644,{new_oid},{HISTORY_PATH}"),
        ],
        Some(&index),
        &[0],
    )?;
    let (written, _) = git_cmd(repo, &["write-tree"], Some(&index), &[0])?;
    Ok(String::from_utf8_lossy(&written).trim().to_owned())
}

/// Preview the exact merged Git tree for `base` and `head` and verify RDF graphs.
pub fn preview(repo: &Path, base: &str, head: &str) -> OntologyResult<Value> {
    for c in [base, head] {
        if !is_valid_git_sha(c) {
            return Err(OntologyOpsError::new(
                "rework_required",
                "exact_commit_required",
            ));
        }
        let (t, _) = git_cmd(repo, &["cat-file", "-t", c], None, &[0])?;
        if t != b"commit\n" {
            return Err(OntologyOpsError::new(
                "rework_required",
                "exact_commit_required",
            ));
        }
    }
    let (mb_out, _) = git_cmd(repo, &["merge-base", "--all", base, head], None, &[0])?;
    let ancestors: Vec<&str> = std::str::from_utf8(&mb_out)
        .unwrap_or("")
        .lines()
        .filter(|l| !l.is_empty())
        .collect();
    if ancestors.len() != 1 {
        return Err(OntologyOpsError::new(
            "rework_required",
            "single_merge_base_required",
        ));
    }
    let ancestor = ancestors[0];
    let exp_hist = expected_graph(repo, ancestor, base, head, HISTORY_PATH)?;
    let exp_spec = expected_graph(repo, ancestor, base, head, SPECIFICATION_PATH)?;

    let (mt_out, code) = git_cmd(
        repo,
        &["merge-tree", "--write-tree", "-z", base, head],
        None,
        &[0, 1],
    )?;
    let nul = mt_out.iter().position(|&b| b == 0).unwrap_or(mt_out.len());
    let mut tree = String::from_utf8_lossy(&mt_out[..nul]).trim().to_owned();
    if !is_valid_git_sha(&tree) {
        return Err(OntologyOpsError::new("rework_required", "invalid_git_tree"));
    }
    if code == 1 {
        let rest = if nul < mt_out.len() {
            &mt_out[nul + 1..]
        } else {
            &[]
        };
        let section = rest
            .windows(2)
            .position(|w| w == b"\0\0")
            .map(|p| &rest[..p])
            .unwrap_or(rest);
        let entries: Vec<&[u8]> = section
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .collect();
        let tmp = TempDir::new()?;
        tree = repair_history_conflict(repo, &tree, &entries, tmp.path())?;
    }
    if read_graph_triples(repo, &tree, HISTORY_PATH)? != exp_hist {
        return Err(OntologyOpsError::with_details(
            "rework_required",
            "tree_graph_differs",
            json!({ "path": HISTORY_PATH }),
        ));
    }
    if read_graph_triples(repo, &tree, SPECIFICATION_PATH)? != exp_spec {
        return Err(OntologyOpsError::with_details(
            "rework_required",
            "tree_graph_differs",
            json!({ "path": SPECIFICATION_PATH }),
        ));
    }
    Ok(json!({
        "base": base,
        "head": head,
        "status": "review_required",
        "tree": tree,
        "merge_base": ancestor,
        "history_conflict_resolved": code == 1,
    }))
}
