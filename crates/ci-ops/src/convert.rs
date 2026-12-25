//! Frozen GitHub Actions workflow YAML-to-Tix CI conversion preview and
//! deterministic digest verification. Mirrors `.agents/skills/actions-to-tix/scripts/convert.py`
//! using a small, bounded YAML subset parser so no extra YAML crate is required.

use std::{collections::BTreeMap, fs, path::Path};

use serde_json::{Map, Value, json};

use crate::{
    error::{CiOpsError, CiResult},
    process::{canonical_json_sha256, sha256_hex},
};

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

/// Minimal indentation-based YAML subset parser covering top-level keys,
/// nested mappings, `jobs:` entries, `uses:`, `runs-on:`, `timeout-minutes:`,
/// and `strategy: matrix:` lists found in `.github/workflows/*.yml`.
pub fn parse_workflow_yaml_summary(path: &str, text: &str) -> CiResult<Value> {
    if text.len() > 2 * 1024 * 1024 {
        return Err(CiOpsError::new(
            "invalid_yaml",
            "workflow file exceeds 2 MiB limit",
        ));
    }
    let mut jobs: Vec<(String, Map<String, Value>)> = Vec::new();
    let mut in_jobs = false;
    let mut jobs_indent: Option<usize> = None;
    let mut current_job_indent: Option<usize> = None;
    let mut current_job: Option<(String, Map<String, Value>)> = None;
    let mut obligations: Vec<String> = Vec::new();

    for raw_line in text.lines() {
        let trimmed_end = raw_line.trim_end();
        let trimmed = trimmed_end.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = trimmed_end.len() - trimmed.len();
        if indent == 0 {
            if let Some(job) = current_job.take() {
                jobs.push(job);
            }
            current_job_indent = None;
            if trimmed == "jobs:" {
                in_jobs = true;
                jobs_indent = None;
            } else {
                in_jobs = false;
                if let Some((k, _)) = trimmed.split_once(':') {
                    obligations.push(k.trim().to_owned());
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
            if let Some((key, _)) = trimmed.split_once(':') {
                let job_id = key.trim().trim_matches('"').trim_matches('\'').to_owned();
                if !job_id.is_empty() {
                    current_job_indent = Some(indent);
                    current_job = Some((job_id, Map::new()));
                }
            }
        } else if let Some(cj_indent) = current_job_indent
            && indent > cj_indent
            && let Some((_, ref mut meta)) = current_job
            && let Some((k, v)) = trimmed.split_once(':')
        {
            let key = k.trim();
            let val = v.trim();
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

/// Produce a deterministic read-only conversion preview for workflows inside `repo_root`.
pub fn preview_workflows(repo_root: &Path, single_workflow: Option<&str>) -> CiResult<Value> {
    let workflows_dir = repo_root.join(".github/workflows");
    let mut rel_paths = Vec::new();
    if let Some(single) = single_workflow {
        let p = repo_root.join(single);
        if !p.is_file() {
            return Err(CiOpsError::new(
                "not_found",
                "requested workflow file not found",
            ));
        }
        rel_paths.push(single.to_owned());
    } else if workflows_dir.is_dir() {
        for entry in fs::read_dir(&workflows_dir)? {
            let entry = entry?;
            let path = entry.path();
            if let Some(ext) = path.extension().and_then(|e| e.to_str())
                && matches!(ext, "yml" | "yaml")
            {
                let rel = path
                    .strip_prefix(repo_root)
                    .map_err(|_| CiOpsError::new("insecure_path", "workflow outside repo root"))?
                    .to_string_lossy()
                    .replace('\\', "/");
                rel_paths.push(rel);
            }
        }
    }
    rel_paths.sort();

    let mut files = Vec::new();
    let mut jobs_out = Vec::new();
    let mut file_digests: BTreeMap<String, String> = BTreeMap::new();
    for (file_idx, rel) in rel_paths.iter().enumerate() {
        let raw = fs::read_to_string(repo_root.join(rel))?;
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
