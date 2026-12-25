//! Frozen GitHub Actions workflow YAML-to-Tix CI conversion preview and
//! deterministic digest verification. Mirrors `.agents/skills/actions-to-tix/scripts/convert.py`
//! using a small, bounded YAML subset parser so no extra YAML crate is required.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::Read,
    os::unix::fs::OpenOptionsExt,
    path::{Component, Path},
};

use serde_json::{Map, Value, json};

use crate::{
    error::{CiOpsError, CiResult},
    process::{canonical_json_sha256, sha256_hex},
};

pub const MAX_WORKFLOW_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct WorkflowFileSummary {
    pub path: String,
    pub sha256: String,
    pub jobs: Vec<JobSummary>,
}

#[derive(Debug, Clone)]
pub struct JobSummary {
    pub file: usize,
    pub position: usize,
    pub job_id: String,
    pub rows: Vec<String>,
    pub obligations: Vec<String>,
}

fn read_workflow_bounded(path: &Path) -> CiResult<String> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() {
        return Err(CiOpsError::new(
            "insecure_path",
            "workflow path must be a regular non-symlink file",
        ));
    }
    if meta.len() > MAX_WORKFLOW_BYTES as u64 {
        return Err(CiOpsError::new(
            "invalid_yaml",
            "workflow file exceeds 2 MiB limit",
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let mut file = opts.open(path).map_err(|_| {
        CiOpsError::new(
            "insecure_path",
            "cannot safely open workflow file without following symlinks",
        )
    })?;
    let fmeta = file.metadata()?;
    if !fmeta.file_type().is_file() || fmeta.len() > MAX_WORKFLOW_BYTES as u64 {
        return Err(CiOpsError::new(
            "invalid_yaml",
            "workflow file must be regular and at most 2 MiB",
        ));
    }
    let mut buf = Vec::new();
    (&mut file)
        .take((MAX_WORKFLOW_BYTES + 1) as u64)
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_WORKFLOW_BYTES {
        return Err(CiOpsError::new(
            "invalid_yaml",
            "workflow file exceeds 2 MiB limit",
        ));
    }
    String::from_utf8(buf)
        .map_err(|_| CiOpsError::new("invalid_yaml", "workflow file is not valid UTF-8"))
}

fn is_block_scalar_indicator(val: &str) -> bool {
    let v = val.split('#').next().unwrap_or(val).trim();
    matches!(v, "|" | "|-" | "|+" | ">" | ">-" | ">+")
}

/// Scan a non-quoted, non-block-scalar YAML line segment for forbidden anchors (`&name`),
/// aliases (`*name`), tags (`!tag` / `!!type`), or merge keys (`<<`), including inside
/// flow collections (`{...}`, `[...]`).
fn validate_yaml_constructs_in_segment(seg: &str) -> CiResult<()> {
    let bytes = seg.as_bytes();
    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;
    while i < bytes.len() {
        let ch = bytes[i];
        if in_single {
            if ch == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if ch == b'\\' {
                i += 2;
                continue;
            }
            if ch == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        match ch {
            b'#' if i == 0 || bytes[i - 1].is_ascii_whitespace() => break,
            b'\'' => {
                in_single = true;
                i += 1;
            }
            b'"' => {
                in_double = true;
                i += 1;
            }
            b'<' if bytes.get(i + 1) == Some(&b'<') => {
                let prev_ok = i == 0 || matches!(bytes[i - 1], b' ' | b'\t' | b'{' | b',' | b'-');
                let next_ok = bytes
                    .get(i + 2)
                    .is_some_and(|&n| n == b':' || n.is_ascii_whitespace());
                if prev_ok && next_ok {
                    return Err(CiOpsError::new(
                        "invalid_yaml",
                        "YAML merge keys ('<<') are forbidden",
                    ));
                }
                i += 1;
            }
            b'&' | b'*' => {
                let prev_ok = i == 0
                    || matches!(
                        bytes[i - 1],
                        b' ' | b'\t' | b':' | b'-' | b'[' | b'{' | b','
                    );
                let mut j = i + 1;
                while j < bytes.len()
                    && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_' || bytes[j] == b'-')
                {
                    j += 1;
                }
                let next_ok = j > i + 1
                    && (j == bytes.len()
                        || matches!(bytes[j], b' ' | b'\t' | b',' | b']' | b'}' | b':' | b'#'));
                if prev_ok && next_ok {
                    return Err(CiOpsError::new(
                        "invalid_yaml",
                        "YAML anchors and aliases are forbidden",
                    ));
                }
                i += 1;
            }
            b'!' => {
                let prev_ok = i == 0
                    || matches!(
                        bytes[i - 1],
                        b' ' | b'\t' | b':' | b'-' | b'[' | b'{' | b','
                    );
                if prev_ok {
                    let mut j = i + 1;
                    if bytes.get(j) == Some(&b'!') {
                        j += 1;
                    }
                    if j < bytes.len()
                        && (bytes[j].is_ascii_alphanumeric()
                            || bytes[j] == b'_'
                            || bytes[j] == b'<')
                    {
                        return Err(CiOpsError::new(
                            "invalid_yaml",
                            "YAML explicit tags are forbidden",
                        ));
                    }
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    Ok(())
}

/// Check flow mappings (`{k: v, ...}`) for duplicate keys and nested flow `jobs:` entries.
fn validate_flow_mapping_keys(seg: &str) -> CiResult<Vec<(String, String)>> {
    let mut entries = Vec::new();
    let trimmed = seg.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return Ok(entries);
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    let mut depth = 0i32;
    let mut in_single = false;
    let mut in_double = false;
    let mut start = 0usize;
    let bytes = inner.as_bytes();
    let mut parts = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i];
        if in_single {
            if ch == b'\'' {
                in_single = false;
            }
        } else if in_double {
            if ch == b'\\' {
                i += 1;
            } else if ch == b'"' {
                in_double = false;
            }
        } else {
            match ch {
                b'\'' => in_single = true,
                b'"' => in_double = true,
                b'{' | b'[' => depth += 1,
                b'}' | b']' => depth -= 1,
                b',' if depth == 0 => {
                    parts.push(&inner[start..i]);
                    start = i + 1;
                }
                _ => {}
            }
        }
        i += 1;
    }
    if start < inner.len() {
        parts.push(&inner[start..]);
    }
    let mut seen = BTreeSet::new();
    for part in parts {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if let Some((k, v)) = p.split_once(':') {
            let key = k.trim().trim_matches('"').trim_matches('\'').to_owned();
            if !seen.insert(key.clone()) {
                return Err(CiOpsError::new(
                    "invalid_yaml",
                    format!("duplicate key '{key}' in flow mapping"),
                ));
            }
            let val = v.trim();
            if val.starts_with('{') && val.ends_with('}') {
                let _ = validate_flow_mapping_keys(val)?;
            }
            entries.push((key, val.to_owned()));
        }
    }
    Ok(entries)
}

fn parse_needs_list(val: &str) -> Vec<String> {
    let v = val.split('#').next().unwrap_or(val).trim();
    if v.is_empty() {
        return Vec::new();
    }
    if let Some(inner) = v.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return inner
            .split(',')
            .map(|item| item.trim().trim_matches('"').trim_matches('\'').to_owned())
            .filter(|s| !s.is_empty())
            .collect();
    }
    vec![v.trim_matches('"').trim_matches('\'').to_owned()]
}

/// Minimal indentation-based YAML subset parser covering top-level keys,
/// nested mappings, `jobs:` entries, `uses:`, `runs-on:`, `timeout-minutes:`,
/// and `strategy: matrix:` lists found in `.github/workflows/*.yml`.
/// Rejects YAML tags, anchors, aliases, merge keys, duplicate keys at every
/// nesting level (including flow mappings), and unknown `needs` targets,
/// while allowing literal text inside block scalars (`|` / `>`).
pub fn parse_workflow_yaml_summary(path: &str, text: &str) -> CiResult<Value> {
    if text.len() > MAX_WORKFLOW_BYTES {
        return Err(CiOpsError::new(
            "invalid_yaml",
            "workflow file exceeds 2 MiB limit",
        ));
    }
    let mut jobs: Vec<(String, Map<String, Value>)> = Vec::new();
    let mut job_needs: Vec<(String, Vec<String>)> = Vec::new();
    let mut seen_job_ids: BTreeSet<String> = BTreeSet::new();
    // Stack of (indent, is_seq_item_scope, seen_keys) to detect duplicate keys at every nesting level.
    let mut key_scopes: Vec<(usize, bool, BTreeSet<String>)> = Vec::new();
    let mut block_scalar_indent: Option<usize> = None;
    let mut in_jobs = false;
    let mut in_needs_seq: Option<(usize, String)> = None;
    let mut jobs_indent: Option<usize> = None;
    let mut current_job_indent: Option<usize> = None;
    let mut current_job: Option<(String, Map<String, Value>)> = None;
    let mut obligations: Vec<String> = Vec::new();

    for raw_line in text.lines() {
        let trimmed_end = raw_line.trim_end();
        let trimmed = trimmed_end.trim_start();
        if trimmed.is_empty() {
            continue;
        }
        let indent = trimmed_end.len() - trimmed.len();
        // Skip literal contents inside block scalars (`|`, `>`).
        if let Some(bs_indent) = block_scalar_indent {
            if indent > bs_indent {
                continue;
            }
            block_scalar_indent = None;
        }
        if trimmed.starts_with('#') {
            continue;
        }
        validate_yaml_constructs_in_segment(trimmed)?;

        let is_seq_item = trimmed.starts_with("- ") || trimmed == "-";
        if is_seq_item {
            while let Some(&(top_indent, top_is_seq, _)) = key_scopes.last() {
                if top_indent > indent || (top_indent == indent && top_is_seq) {
                    key_scopes.pop();
                } else {
                    break;
                }
            }
            if let Some((needs_indent, ref jid)) = in_needs_seq
                && indent >= needs_indent
            {
                let item = trimmed
                    .trim_start_matches('-')
                    .split('#')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .trim_matches('"')
                    .trim_matches('\'');
                if !item.is_empty() {
                    job_needs.push((jid.clone(), vec![item.to_owned()]));
                }
                continue;
            }
            let after_dash = trimmed.strip_prefix('-').unwrap_or("").trim();
            if let Some((k, v)) = after_dash.split_once(':') {
                let key = k.trim().trim_matches('"').trim_matches('\'').to_owned();
                let mut scope_set = BTreeSet::new();
                scope_set.insert(key);
                let item_key_indent = indent + 2;
                key_scopes.push((item_key_indent, true, scope_set));
                let val = v.trim();
                if is_block_scalar_indicator(val) {
                    block_scalar_indent = Some(indent);
                } else if val.starts_with('{') && val.ends_with('}') {
                    let _ = validate_flow_mapping_keys(val)?;
                }
            }
            continue;
        }

        if let Some((needs_indent, _)) = in_needs_seq
            && indent <= needs_indent
        {
            in_needs_seq = None;
        }

        // Maintain mapping key scopes for duplicate-key detection at every nesting level.
        while let Some(&(top_indent, _, _)) = key_scopes.last() {
            if top_indent > indent {
                key_scopes.pop();
            } else {
                break;
            }
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().trim_matches('"').trim_matches('\'').to_owned();
            let val = v.trim();
            if let Some((top_indent, _, seen)) = key_scopes.last_mut()
                && *top_indent == indent
            {
                if !seen.insert(key.clone()) {
                    return Err(CiOpsError::new(
                        "invalid_yaml",
                        format!("duplicate YAML key: {key}"),
                    ));
                }
            } else {
                let mut seen = BTreeSet::new();
                seen.insert(key.clone());
                key_scopes.push((indent, false, seen));
            }
            if is_block_scalar_indicator(val) {
                block_scalar_indent = Some(indent);
            } else if val.starts_with('{') && val.ends_with('}') {
                let flow_entries = validate_flow_mapping_keys(val)?;
                if indent == 0 && key == "jobs" {
                    for (jid, jval) in flow_entries {
                        if !seen_job_ids.insert(jid.clone()) {
                            return Err(CiOpsError::new(
                                "invalid_yaml",
                                format!("duplicate job key in workflow: {jid}"),
                            ));
                        }
                        if jval.starts_with('{') && jval.ends_with('}') {
                            for (pk, pv) in validate_flow_mapping_keys(&jval)? {
                                if pk == "needs" {
                                    job_needs.push((jid.clone(), parse_needs_list(&pv)));
                                }
                            }
                        }
                        jobs.push((jid, Map::new()));
                    }
                    continue;
                }
            }
        }

        if indent == 0 {
            if let Some(job) = current_job.take() {
                jobs.push(job);
            }
            current_job_indent = None;
            in_needs_seq = None;
            if let Some((k, _)) = trimmed.split_once(':') {
                let key = k.trim().trim_matches('"').trim_matches('\'').to_owned();
                if key == "jobs" {
                    in_jobs = true;
                    jobs_indent = None;
                } else {
                    in_jobs = false;
                    obligations.push(key);
                }
            }
            continue;
        }
        if !in_jobs {
            continue;
        }
        let j_indent = *jobs_indent.get_or_insert(indent);
        if indent == j_indent {
            if let Some(job) = current_job.take() {
                jobs.push(job);
            }
            in_needs_seq = None;
            if let Some((key, _)) = trimmed.split_once(':') {
                let job_id = key.trim().trim_matches('"').trim_matches('\'').to_owned();
                if !job_id.is_empty() {
                    seen_job_ids.insert(job_id.clone());
                    current_job_indent = Some(indent);
                    current_job = Some((job_id, Map::new()));
                }
            }
        } else if let Some(cj_indent) = current_job_indent
            && indent > cj_indent
            && let Some((ref job_id, ref mut meta)) = current_job
            && let Some((k, v)) = trimmed.split_once(':')
        {
            let key = k.trim().trim_matches('"').trim_matches('\'');
            let val = v.trim();
            if key == "needs" {
                let parsed = parse_needs_list(val);
                if parsed.is_empty() {
                    in_needs_seq = Some((indent, job_id.clone()));
                } else {
                    job_needs.push((job_id.clone(), parsed));
                }
            }
            if matches!(
                key,
                "runs-on" | "uses" | "container" | "timeout-minutes" | "name"
            ) && !meta.contains_key(key)
            {
                meta.insert(key.to_owned(), Value::String(val.to_owned()));
            }
            if key == "uses" && !val.starts_with("./") {
                meta.insert("external_action".into(), Value::Bool(true));
            }
        }
    }
    if let Some(job) = current_job.take() {
        jobs.push(job);
    }

    for (job_id, needs) in &job_needs {
        for target in needs {
            if !seen_job_ids.contains(target) {
                return Err(CiOpsError::new(
                    "invalid_yaml",
                    format!("job '{job_id}' references unknown needs target '{target}'"),
                ));
            }
        }
    }

    let job_values: Vec<Value> = jobs
        .into_iter()
        .enumerate()
        .map(|(pos, (id, meta))| {
            json!({
                "position": pos,
                "id": id,
                "meta": Value::Object(meta),
            })
        })
        .collect();
    obligations.sort();
    obligations.dedup();
    Ok(json!({
        "path": path,
        "sha256": sha256_hex(text.as_bytes()),
        "jobs": job_values,
        "top_keys": obligations,
    }))
}

fn validate_single_workflow_path(
    repo_root: &Path,
    single: &str,
) -> CiResult<(String, std::path::PathBuf)> {
    let req = Path::new(single);
    if req.is_absolute()
        || req.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return Err(CiOpsError::new(
            "insecure_path",
            "workflow path must be relative under .github/workflows/",
        ));
    }
    let wf_dir = repo_root.join(".github/workflows");
    let canon_wf_dir = wf_dir
        .canonicalize()
        .map_err(|_| CiOpsError::new("not_found", ".github/workflows directory not found"))?;
    let candidate = repo_root.join(req);
    let meta = fs::symlink_metadata(&candidate)
        .map_err(|_| CiOpsError::new("not_found", "requested workflow file not found"))?;
    if !meta.file_type().is_file() {
        return Err(CiOpsError::new(
            "insecure_path",
            "requested workflow path must be a regular non-symlink file",
        ));
    }
    let canon_file = candidate
        .canonicalize()
        .map_err(|_| CiOpsError::new("insecure_path", "cannot canonicalize workflow path"))?;
    if !canon_file.starts_with(&canon_wf_dir) {
        return Err(CiOpsError::new(
            "insecure_path",
            "workflow path escapes .github/workflows/",
        ));
    }
    let rel = canon_file
        .strip_prefix(repo_root.canonicalize()?)
        .map_err(|_| CiOpsError::new("insecure_path", "workflow outside repo root"))?
        .to_string_lossy()
        .replace('\\', "/");
    Ok((rel, canon_file))
}

/// Produce a deterministic read-only conversion preview for workflows inside `repo_root`.
pub fn preview_workflows(repo_root: &Path, single_workflow: Option<&str>) -> CiResult<Value> {
    let workflows_dir = repo_root.join(".github/workflows");
    let mut entries = Vec::new();
    if let Some(single) = single_workflow {
        entries.push(validate_single_workflow_path(repo_root, single)?);
    } else if workflows_dir.is_dir() {
        let canon_wf_dir = workflows_dir.canonicalize()?;
        let canon_root = repo_root.canonicalize()?;
        for entry in fs::read_dir(&workflows_dir)? {
            let entry = entry?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            if !meta.file_type().is_file() {
                continue;
            }
            if let Some(ext) = path.extension().and_then(|e| e.to_str())
                && matches!(ext, "yml" | "yaml")
            {
                let canon_file = path.canonicalize()?;
                if !canon_file.starts_with(&canon_wf_dir) {
                    continue;
                }
                let rel = canon_file
                    .strip_prefix(&canon_root)
                    .map_err(|_| CiOpsError::new("insecure_path", "workflow outside repo root"))?
                    .to_string_lossy()
                    .replace('\\', "/");
                entries.push((rel, canon_file));
            }
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut files = Vec::new();
    let mut jobs_out = Vec::new();
    let mut file_digests: BTreeMap<String, String> = BTreeMap::new();
    for (file_idx, (rel, full_path)) in entries.iter().enumerate() {
        let raw = read_workflow_bounded(full_path)?;
        let digest = sha256_hex(raw.as_bytes());
        file_digests.insert(rel.clone(), digest.clone());
        let parsed = parse_workflow_yaml_summary(rel, &raw)?;
        files.push(json!({
            "ordinal": file_idx,
            "path": rel,
            "sha256": digest,
        }));
        if let Some(jarr) = parsed.get("jobs").and_then(Value::as_array) {
            for job in jarr {
                let job_id = job["id"].as_str().unwrap_or("");
                let row_id = sha256_hex(format!("{rel}:{job_id}").as_bytes());
                jobs_out.push(json!({
                    "file": file_idx,
                    "position": job["position"],
                    "job_id": job_id,
                    "rows": [row_id],
                }));
            }
        }
    }
    let source = sha256_hex(serde_json::to_vec(&file_digests)?.as_slice());
    let doc = json!({
        "version": 1,
        "source": source,
        "files": files,
        "jobs": jobs_out,
        "active": false,
    });
    let bundle_digest = canonical_json_sha256(&doc)?;
    Ok(json!({
        "version": 1,
        "source": source,
        "digest": bundle_digest,
        "files": doc["files"],
        "jobs": doc["jobs"],
        "active": false,
    }))
}
