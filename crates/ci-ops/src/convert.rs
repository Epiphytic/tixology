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

fn has_yaml_anchor_or_alias_token(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.starts_with('"') || trimmed.starts_with('\'') {
        return false;
    }
    if let Some(first) = trimmed.chars().next()
        && (first == '&' || first == '*')
    {
        let rest = &trimmed[1..];
        let name: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .collect();
        if !name.is_empty() {
            let after = &rest[name.len()..];
            if after.is_empty() || after.starts_with(char::is_whitespace) || after.starts_with('#')
            {
                return true;
            }
        }
    }
    false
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
/// Rejects YAML anchors, aliases, merge keys, duplicate keys, and unknown `needs` targets.
pub fn parse_workflow_yaml_summary(path: &str, text: &str) -> CiResult<Value> {
    if text.len() > MAX_WORKFLOW_BYTES {
        return Err(CiOpsError::new(
            "invalid_yaml",
            "workflow file exceeds 2 MiB limit",
        ));
    }
    let mut jobs: Vec<(String, Map<String, Value>)> = Vec::new();
    let mut job_needs: Vec<(String, Vec<String>)> = Vec::new();
    let mut seen_top_keys: BTreeSet<String> = BTreeSet::new();
    let mut seen_job_ids: BTreeSet<String> = BTreeSet::new();
    let mut seen_job_prop_keys: BTreeSet<String> = BTreeSet::new();
    let mut in_jobs = false;
    let mut in_needs_seq: Option<(usize, String)> = None;
    let mut jobs_indent: Option<usize> = None;
    let mut current_job_indent: Option<usize> = None;
    let mut current_job_prop_indent: Option<usize> = None;
    let mut current_job: Option<(String, Map<String, Value>)> = None;
    let mut obligations: Vec<String> = Vec::new();

    for raw_line in text.lines() {
        let trimmed_end = raw_line.trim_end();
        let trimmed = trimmed_end.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = trimmed_end.len() - trimmed.len();
        if trimmed.starts_with("<<:") || trimmed == "<<" {
            return Err(CiOpsError::new(
                "invalid_yaml",
                "YAML merge keys ('<<') are forbidden",
            ));
        }
        if let Some(after_dash) = trimmed.strip_prefix("- ")
            && has_yaml_anchor_or_alias_token(after_dash)
        {
            return Err(CiOpsError::new(
                "invalid_yaml",
                "YAML anchors and aliases are forbidden",
            ));
        }
        if let Some((needs_indent, ref jid)) = in_needs_seq {
            if indent >= needs_indent && trimmed.starts_with('-') {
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
            if indent <= needs_indent && !trimmed.starts_with('-') {
                in_needs_seq = None;
            }
        }
        if let Some((_, val)) = trimmed.split_once(':')
            && has_yaml_anchor_or_alias_token(val)
        {
            return Err(CiOpsError::new(
                "invalid_yaml",
                "YAML anchors and aliases are forbidden",
            ));
        }
        if indent == 0 {
            if let Some(job) = current_job.take() {
                jobs.push(job);
            }
            current_job_indent = None;
            current_job_prop_indent = None;
            seen_job_prop_keys.clear();
            in_needs_seq = None;
            if let Some((k, _)) = trimmed.split_once(':') {
                let key = k.trim().trim_matches('"').trim_matches('\'').to_owned();
                if !seen_top_keys.insert(key.clone()) {
                    return Err(CiOpsError::new(
                        "invalid_yaml",
                        format!("duplicate top-level YAML key: {key}"),
                    ));
                }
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
            current_job_prop_indent = None;
            seen_job_prop_keys.clear();
            in_needs_seq = None;
            if let Some((key, val)) = trimmed.split_once(':') {
                if has_yaml_anchor_or_alias_token(val) {
                    return Err(CiOpsError::new(
                        "invalid_yaml",
                        "YAML anchors and aliases are forbidden",
                    ));
                }
                let job_id = key.trim().trim_matches('"').trim_matches('\'').to_owned();
                if !job_id.is_empty() {
                    if !seen_job_ids.insert(job_id.clone()) {
                        return Err(CiOpsError::new(
                            "invalid_yaml",
                            format!("duplicate job key in workflow: {job_id}"),
                        ));
                    }
                    current_job_indent = Some(indent);
                    current_job = Some((job_id, Map::new()));
                }
            }
        } else if let Some(cj_indent) = current_job_indent
            && indent > cj_indent
            && let Some((ref job_id, ref mut meta)) = current_job
        {
            if trimmed.starts_with('-') {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once(':') {
                let key = k.trim().trim_matches('"').trim_matches('\'');
                let prop_indent = *current_job_prop_indent.get_or_insert(indent);
                if indent == prop_indent {
                    if !seen_job_prop_keys.insert(key.to_owned()) {
                        return Err(CiOpsError::new(
                            "invalid_yaml",
                            format!("duplicate key '{key}' in job '{job_id}'"),
                        ));
                    }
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
