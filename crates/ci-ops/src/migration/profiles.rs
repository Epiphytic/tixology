//! Review-only `actions-to-tix` profile builders for `prepare-release.yml`,
//! `release-preview.yml`, and `release.yml`. Mirrors
//! `docs/ci-migration/{prepare_profile,publish_profile}.py` using native `crate::convert`.

use std::{collections::BTreeMap, fs, path::Path};

use serde_json::{Map, Value, json};

use crate::{
    convert::{self, ConvertOptions},
    error::{CiOpsError, CiResult},
    process::sha256_hex,
    schemas::{load_prepare_profile, load_publish_profile},
};

fn default_turtle_check(ttl: &str) -> Result<(), String> {
    if !ttl.starts_with("@prefix w: <https://tixology.dev/workflow/v1#> .")
        || !ttl.contains("a w:Workflow")
    {
        return Err("invalid generated workflow Turtle".to_owned());
    }
    Ok(())
}

fn file_ordinals(root: &Path) -> CiResult<BTreeMap<String, usize>> {
    let mut paths = Vec::new();
    let wf_dir = root.join(".github/workflows");
    if wf_dir.is_dir() {
        for entry in fs::read_dir(&wf_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with('.'))
            {
                continue;
            }
            if matches!(
                path.extension().and_then(|s| s.to_str()),
                Some("yml" | "yaml")
            ) {
                paths.push(
                    path.strip_prefix(root)
                        .unwrap()
                        .to_string_lossy()
                        .replace('\\', "/"),
                );
            }
        }
    }
    let actions_dir = root.join(".github/actions");
    if actions_dir.is_dir() {
        for entry in fs::read_dir(&actions_dir)? {
            let entry = entry?;
            let sub = entry.path();
            if sub.is_dir() {
                for fname in ["action.yml", "action.yaml"] {
                    let cand = sub.join(fname);
                    if cand.is_file() {
                        paths.push(
                            cand.strip_prefix(root)
                                .unwrap()
                                .to_string_lossy()
                                .replace('\\', "/"),
                        );
                    }
                }
            }
        }
    }
    paths.sort();
    paths.dedup();
    Ok(paths.into_iter().enumerate().map(|(i, p)| (p, i)).collect())
}

/// Discover `prepare-release` and `release-preview` row IDs via native `crate::convert`.
pub fn prepare_discover_rows(root: &Path) -> CiResult<Value> {
    let root = fs::canonicalize(root)?;
    let root = root.as_path();
    let prof = load_prepare_profile()?;
    let preview = convert::convert_workflows(root, &ConvertOptions::default())?;
    let ordinals = file_ordinals(root)?;
    let jobs = preview["jobs"]
        .as_array()
        .ok_or_else(|| CiOpsError::new("refused", "preview missing jobs"))?;
    let mut row_ids = Map::new();
    let mut matched_jobs = Map::new();
    for (stem, rel_path) in &prof.workflow_paths {
        let file_idx = ordinals
            .get(rel_path)
            .copied()
            .ok_or_else(|| CiOpsError::new("refused", format!("missing workflow {rel_path}")))?;
        let matches: Vec<&Value> = jobs
            .iter()
            .filter(|j| j["file"].as_u64() == Some(file_idx as u64))
            .collect();
        if matches.len() != 1 || matches[0]["rows"].as_array().is_none_or(|r| r.len() != 1) {
            return Err(CiOpsError::new(
                "refused",
                format!("expected one job row for {rel_path}"),
            ));
        }
        row_ids.insert(stem.clone(), matches[0]["rows"][0].clone());
        matched_jobs.insert(stem.clone(), matches[0].clone());
    }
    Ok(json!({
        "source": preview["source"],
        "row_ids": Value::Object(row_ids),
        "jobs": Value::Object(matched_jobs),
    }))
}

/// Build review-only `actions-to-tix` policy for `prepare-release` and `release-preview`.
pub fn prepare_build_policy(root: &Path) -> CiResult<Value> {
    let root = fs::canonicalize(root)?;
    let root = root.as_path();
    let prof = load_prepare_profile()?;
    let info = prepare_discover_rows(root)?;
    let mut profiles = Map::new();
    for (stem, check_id) in [
        ("prepare-release", "prepare-notes-offline"),
        ("release-preview", "preview-notes-offline"),
    ] {
        let row_id = info["row_ids"][stem]
            .as_str()
            .ok_or_else(|| CiOpsError::new("refused", format!("missing row_id for {stem}")))?;
        let check = prof
            .checks
            .get(stem)
            .ok_or_else(|| CiOpsError::new("refused", format!("missing check entry for {stem}")))?;
        profiles.insert(
            row_id.to_owned(),
            json!({
                "version": 1,
                "platform": prof.platform,
                "image": prof.image,
                "tools": prof.tools,
                "inputs": prof.inputs,
                "fixtures": prof.fixtures,
                "fetch_refs": [],
                "checks": [{
                    "check_id": check_id,
                    "version": check.version,
                    "argv": check.argv,
                    "cwd": check.cwd,
                    "timeout": check.timeout,
                }],
            }),
        );
    }
    Ok(json!({
        "source": info["source"],
        "profiles": Value::Object(profiles),
    }))
}

pub fn publish_load_source_digest(root: &Path) -> CiResult<String> {
    let prof = load_publish_profile()?;
    let data = fs::read(root.join(&prof.workflow_path))?;
    let actual = sha256_hex(&data);
    if actual != prof.expected_release_digest {
        return Err(CiOpsError::new(
            "refused",
            format!(
                "{} digest changed: expected {}, got {actual}",
                prof.workflow_path, prof.expected_release_digest
            ),
        ));
    }
    Ok(actual)
}

pub fn publish_preview_release(root: &Path) -> CiResult<Value> {
    let root = fs::canonicalize(root)?;
    let root = root.as_path();
    let prof = load_publish_profile()?;
    let _ = publish_load_source_digest(root)?;
    let wfs = [prof.workflow_path];
    convert::convert_workflows(
        root,
        &ConvertOptions {
            workflows: Some(&wfs),
            ..Default::default()
        },
    )
}

fn locate_release_jobs(
    preview: &Value,
    expected_digest: &str,
) -> CiResult<(usize, Map<String, Value>)> {
    let files = preview["files"]
        .as_array()
        .ok_or_else(|| CiOpsError::new("refused", "preview missing files"))?;
    let matching: Vec<usize> = files
        .iter()
        .enumerate()
        .filter_map(|(i, m)| {
            (m.get("sha256").and_then(Value::as_str) == Some(expected_digest)).then_some(i)
        })
        .collect();
    if matching.len() != 1 {
        return Err(CiOpsError::new(
            "refused",
            "could not uniquely identify release.yml file ordinal in preview",
        ));
    }
    let file_idx = matching[0];
    let mut release_jobs: Vec<&Value> = preview["jobs"]
        .as_array()
        .ok_or_else(|| CiOpsError::new("refused", "preview missing jobs"))?
        .iter()
        .filter(|j| j["file"].as_u64() == Some(file_idx as u64))
        .collect();
    release_jobs.sort_by_key(|j| j["position"].as_u64().unwrap_or(0));
    if release_jobs.len() != 4 {
        return Err(CiOpsError::new(
            "refused",
            format!(
                "expected 4 jobs in release.yml, found {}",
                release_jobs.len()
            ),
        ));
    }
    let mut out = Map::new();
    out.insert("select".into(), release_jobs[0].clone());
    out.insert("checks".into(), release_jobs[1].clone());
    out.insert("build".into(), release_jobs[2].clone());
    out.insert("publish".into(), release_jobs[3].clone());
    Ok((file_idx, out))
}

pub fn publish_build_catalog(root: &Path) -> CiResult<Value> {
    let root = fs::canonicalize(root)?;
    let root = root.as_path();
    let prof = load_publish_profile()?;
    let preview = publish_preview_release(root)?;
    let (file_idx, jobs) = locate_release_jobs(&preview, &prof.expected_release_digest)?;
    let build_row_ids = jobs["build"]["rows"]
        .as_array()
        .filter(|a| a.len() == 4)
        .ok_or_else(|| CiOpsError::new("refused", "expected 4 matrix rows in release/build"))?;
    let mut build_rows = Vec::with_capacity(4);
    let mut missing_build_rows = Vec::with_capacity(4);
    for (row_id, spec) in build_row_ids.iter().zip(prof.build_targets.iter()) {
        let mut obj = serde_json::to_value(spec)?;
        obj["row_id"] = row_id.clone();
        missing_build_rows.push(row_id.clone());
        build_rows.push(obj);
    }
    let sel_row = jobs["select"]["rows"][0].clone();
    let pub_row = jobs["publish"]["rows"][0].clone();
    Ok(json!({
        "workflow": prof.workflow_path,
        "file_ordinal": file_idx,
        "workflow_sha256": prof.expected_release_digest,
        "source": preview["source"],
        "admission": prof.release_admission,
        "jobs": {
            "select": {
                "row_id": sel_row,
                "conversion_status": "converted_offline",
                "max_checkpoint_seconds": 600,
                "image": prof.image_amd64,
            },
            "checks": {
                "row_id": jobs["checks"]["rows"][0],
                "reusable": true,
                "conversion_status": "delegated_to_mci07",
                "callee_jobs": jobs["checks"]["callee_jobs"],
            },
            "build": {
                "conversion_status": "missing",
                "rows": build_rows,
            },
            "publish": {
                "row_id": pub_row,
                "conversion_status": "converted_offline",
                "max_checkpoint_seconds": 600,
                "image": prof.image_amd64,
            },
        },
        "rendered_rows": [sel_row, pub_row],
        "missing_build_rows": missing_build_rows,
    }))
}

pub fn publish_build_policy(root: &Path) -> CiResult<Value> {
    let root = fs::canonicalize(root)?;
    let root = root.as_path();
    let prof = load_publish_profile()?;
    let preview = publish_preview_release(root)?;
    let (file_idx, jobs) = locate_release_jobs(&preview, &prof.expected_release_digest)?;
    let select_row = jobs["select"]["rows"][0].as_str().unwrap_or("").to_owned();
    let publish_row = jobs["publish"]["rows"][0].as_str().unwrap_or("").to_owned();
    let mut profiles = Map::new();
    profiles.insert(
        select_row,
        json!({
            "version": 1,
            "platform": prof.platform_amd64,
            "image": prof.image_amd64,
            "tools": prof.tools,
            "inputs": prof.select_inputs,
            "fixtures": prof.fixtures,
            "fetch_refs": [],
            "checks": [{
                "check_id": "release-select-offline",
                "version": "1",
                "argv": [
                    "python3",
                    "-B",
                    ".github/scripts/tix_release_publish.py",
                    "self-check",
                    "--mode",
                    "select",
                ],
                "cwd": ".",
                "timeout": 600,
            }],
        }),
    );
    profiles.insert(
        publish_row,
        json!({
            "version": 1,
            "platform": prof.platform_amd64,
            "image": prof.image_amd64,
            "tools": prof.tools,
            "inputs": prof.publish_inputs,
            "fixtures": [],
            "fetch_refs": [],
            "checks": [{
                "check_id": "release-publish-offline",
                "version": "1",
                "argv": [
                    "python3",
                    "-B",
                    ".github/scripts/tix_release_publish.py",
                    "self-check",
                    "--mode",
                    "publish",
                ],
                "cwd": ".",
                "timeout": 600,
            }],
        }),
    );
    let mut adm = Map::new();
    adm.insert(file_idx.to_string(), prof.release_admission);
    Ok(json!({
        "source": preview["source"],
        "profiles": Value::Object(profiles),
        "admission": Value::Object(adm),
    }))
}

pub fn publish_run_conversion_with_validator<F>(
    root: &Path,
    work_dir: &Path,
    mut validate_turtle: F,
) -> CiResult<Value>
where
    F: FnMut(&str) -> Result<(), String>,
{
    let root = fs::canonicalize(root)?;
    let root = root.as_path();
    let prof = load_publish_profile()?;
    fs::create_dir_all(work_dir)?;
    let policy = publish_build_policy(root)?;
    let policy_path = work_dir.join("policy.json");
    fs::write(
        &policy_path,
        format!("{}\n", serde_json::to_string_pretty(&policy)?),
    )?;
    let bundle_dir = work_dir.join("bundle");
    let wfs = [prof.workflow_path];
    let opts = ConvertOptions {
        workflows: Some(&wfs),
        policy: Some(&policy_path),
        out: Some(&bundle_dir),
        verify: None,
    };
    let first = convert::convert_workflows_with_validator(root, &opts, &mut validate_turtle)?;
    let second = convert::convert_workflows_with_validator(root, &opts, &mut validate_turtle)?;
    if first["digest"] != second["digest"] {
        return Err(CiOpsError::new(
            "refused",
            "conversion output digest was not idempotent",
        ));
    }
    let digest = first["digest"].as_str().unwrap_or("").to_owned();
    let _ = convert::convert_workflows_with_validator(
        root,
        &ConvertOptions {
            workflows: Some(&wfs),
            policy: Some(&policy_path),
            out: Some(&bundle_dir),
            verify: Some(&digest),
        },
        &mut validate_turtle,
    )?;
    let ttl = fs::read_to_string(bundle_dir.join("workflow.ttl"))?;
    validate_turtle(&ttl)
        .map_err(|e| CiOpsError::new("refused", format!("workflow.ttl validation failed: {e}")))?;

    let mut rendered_rows: Vec<String> = first["profiles"]
        .as_object()
        .map(|o| o.keys().cloned().collect())
        .unwrap_or_default();
    rendered_rows.sort();
    Ok(json!({
        "source": first["source"],
        "digest": digest,
        "rendered_rows": rendered_rows,
        "missing": first["missing"],
        "active": first["active"],
    }))
}

pub fn publish_run_conversion(root: &Path, work_dir: &Path) -> CiResult<Value> {
    publish_run_conversion_with_validator(root, work_dir, default_turtle_check)
}

pub fn publish_verify_conversion_with_validator<F>(
    root: &Path,
    validate_turtle: F,
) -> CiResult<Value>
where
    F: FnMut(&str) -> Result<(), String>,
{
    let root = fs::canonicalize(root)?;
    let root = root.as_path();
    let tmp = tempfile::tempdir()?;
    let result = publish_run_conversion_with_validator(root, tmp.path(), validate_turtle)?;
    let catalog = publish_build_catalog(root)?;
    let mut r1: Vec<&str> = result["rendered_rows"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let mut r2: Vec<&str> = catalog["rendered_rows"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    r1.sort();
    r2.sort();
    if r1 != r2 {
        return Err(CiOpsError::new(
            "refused",
            "rendered rows do not match catalog",
        ));
    }
    let missing: Vec<&str> = result["missing"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for row in catalog["missing_build_rows"].as_array().unwrap() {
        if let Some(s) = row.as_str()
            && !missing.contains(&s)
        {
            return Err(CiOpsError::new(
                "refused",
                format!("expected build row {s} to stay in missing"),
            ));
        }
    }
    if result["active"].as_bool() != Some(false) {
        return Err(CiOpsError::new(
            "refused",
            "conversion must remain inactive review-only",
        ));
    }
    Ok(result)
}

pub fn publish_verify_conversion(root: &Path) -> CiResult<Value> {
    publish_verify_conversion_with_validator(root, default_turtle_check)
}
