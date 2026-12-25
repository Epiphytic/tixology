//! MCI-11 side-by-side conversion parity (16x8 = 128 matrix), sample repository
//! check with v2->v1 rollback, and deterministic zero-gap rollback rehearsal.
//! Native Rust implementation replacing retired `docs/ci-migration/parity.py`,
//! using `crate::convert`.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

use serde_json::{Map, Value, json};

use crate::{
    convert::{self, ConvertOptions},
    error::{CiOpsError, CiResult},
    event,
    images::{self, DEFAULT_SHADOW_REPO, PRODUCTION_PREFIXES},
    migration::{checks, evidence, profiles},
    process::{ProcessOptions, canonical_json_sha256, run_with_deadline, sha256_hex},
    release_prepare,
};

pub const ORIGINAL_WORKFLOWS: [&str; 8] = [
    ".github/workflows/ci-images.yml",
    ".github/workflows/macos-file-events.yml",
    ".github/workflows/phase-checks.yml",
    ".github/workflows/prepare-release.yml",
    ".github/workflows/release-checks.yml",
    ".github/workflows/release-preview.yml",
    ".github/workflows/release.yml",
    ".github/workflows/workflow-handoffs.yml",
];

pub const EXPECTED_TOTAL_JOBS: usize = 16;
pub const EXPECTED_TOTAL_ROWS: usize = 33;
pub const EXPECTED_REUSABLE_ROWS: usize = 3;
pub const EXPECTED_RENDERED_ROWS: usize = 7;
pub const EXPECTED_MISSING_ROWS: usize = 23;

const DEFAULT_PR_TYPES: [&str; 3] = ["opened", "synchronize", "reopened"];
const PHASE_CHECKS_GROUP_EXPR: &str = "${{ github.event_name == 'pull_request' && github.run_attempt == 1 && format('phase-trial-{0}', github.event.pull_request.number) || format('phase-suite-{0}-{1}', github.run_id, github.run_attempt) }}";
const PHASE_CHECKS_CANCEL_EXPR: &str =
    "${{ github.event_name == 'pull_request' && github.run_attempt == 1 }}";

fn default_turtle_check(ttl: &str) -> Result<(), String> {
    if !ttl.starts_with("@prefix w: <https://tixology.dev/workflow/v1#> .")
        || !ttl.contains("a w:Workflow")
    {
        return Err("invalid generated workflow Turtle".to_owned());
    }
    Ok(())
}

fn workflow_args_owned() -> Vec<String> {
    ORIGINAL_WORKFLOWS.iter().map(|s| (*s).to_owned()).collect()
}

fn file_ordinal_map(root: &Path, preview: &Value) -> CiResult<BTreeMap<String, usize>> {
    let mut out = BTreeMap::new();
    let files = preview["files"]
        .as_array()
        .ok_or_else(|| CiOpsError::new("refused", "preview missing files"))?;
    let mut digest_to_idx: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (i, m) in files.iter().enumerate() {
        if let Some(s) = m.get("sha256").and_then(Value::as_str) {
            digest_to_idx.entry(s.to_owned()).or_default().push(i);
        }
    }
    for rel in ORIGINAL_WORKFLOWS {
        let sha = sha256_hex(&fs::read(root.join(rel))?);
        let matches = digest_to_idx.get(&sha).cloned().unwrap_or_default();
        if matches.len() != 1 {
            return Err(CiOpsError::new(
                "refused",
                format!("could not uniquely map {rel} by sha256 in preview"),
            ));
        }
        out.insert(rel.to_owned(), matches[0]);
    }
    Ok(out)
}

fn job_by_file_pos(preview: &Value, file_idx: usize, pos: usize) -> CiResult<&Value> {
    let jobs = preview["jobs"]
        .as_array()
        .ok_or_else(|| CiOpsError::new("refused", "preview missing jobs"))?;
    let matches: Vec<&Value> = jobs
        .iter()
        .filter(|j| {
            j["file"].as_u64() == Some(file_idx as u64)
                && j["position"].as_u64() == Some(pos as u64)
        })
        .collect();
    if matches.len() != 1 {
        return Err(CiOpsError::new(
            "refused",
            format!("expected one job at file={file_idx}, position={pos}"),
        ));
    }
    Ok(matches[0])
}

/// Validate topological wave ordering covering every job exactly once.
pub fn check_wave_order(jobs: &[Value], waves: &[Value]) -> CiResult<bool> {
    let mut job_to_wave: BTreeMap<usize, usize> = BTreeMap::new();
    for (wave_idx, wave) in waves.iter().enumerate() {
        let members = wave
            .as_array()
            .ok_or_else(|| CiOpsError::new("refused", "wave entry must be an array"))?;
        for item in members {
            let job_idx = item
                .as_u64()
                .ok_or_else(|| CiOpsError::new("refused", "wave job index must be integer"))?
                as usize;
            if job_to_wave.insert(job_idx, wave_idx).is_some() {
                return Err(CiOpsError::new(
                    "refused",
                    format!("job {job_idx} appears in multiple waves"),
                ));
            }
        }
    }
    if job_to_wave.len() != jobs.len() || (0..jobs.len()).any(|i| !job_to_wave.contains_key(&i)) {
        return Err(CiOpsError::new("refused", "waves do not cover every job"));
    }
    for (job_idx, job) in jobs.iter().enumerate() {
        for field in ["needs", "callee_jobs"] {
            if let Some(deps) = job.get(field).and_then(Value::as_array) {
                for dep_val in deps {
                    let dep = dep_val.as_u64().ok_or_else(|| {
                        CiOpsError::new("refused", format!("invalid {field} entry"))
                    })? as usize;
                    let dep_wave = *job_to_wave
                        .get(&dep)
                        .ok_or_else(|| CiOpsError::new("refused", "dependency missing wave"))?;
                    if dep_wave >= job_to_wave[&job_idx] {
                        return Err(CiOpsError::new(
                            "refused",
                            format!("dependency {dep} is not ordered before job {job_idx}"),
                        ));
                    }
                }
            }
        }
    }
    Ok(true)
}

pub fn workflow_admission_specs(release_admission: &Value) -> BTreeMap<&'static str, Value> {
    let mut map = BTreeMap::new();
    map.insert(
        ".github/workflows/ci-images.yml",
        json!({
            "events": ["push", "workflow_dispatch"],
            "push": {
                "branches": ["main"],
                "paths": [".github/ci/Dockerfile", ".github/workflows/ci-images.yml"],
            },
            "workflow_dispatch": true,
            "ref_guard": "refs/heads/main",
            "concurrency": {
                "group": "phase-images-${{ github.ref }}",
                "cancel_in_progress": false,
            },
            "fail_fast": false,
            "permissions": { "contents": "read", "packages": "write" },
            "shadow_isolation": true,
        }),
    );
    map.insert(
        ".github/workflows/macos-file-events.yml",
        json!({
            "events": ["workflow_dispatch"],
            "workflow_dispatch": true,
            "ref_guard": "refs/heads/main",
            "concurrency": Value::Null,
            "fail_fast": true,
            "permissions": { "contents": "read" },
            "shadow_isolation": false,
        }),
    );
    map.insert(
        ".github/workflows/phase-checks.yml",
        json!({
            "events": ["workflow_call", "pull_request"],
            "pull_request": {
                "branches": ["main"],
                "same_repo_only": true,
            },
            "workflow_dispatch": false,
            "ref_guard": Value::Null,
            "concurrency": {
                "group": PHASE_CHECKS_GROUP_EXPR,
                "cancel_in_progress": "pull_request_attempt_1",
            },
            "fail_fast": false,
            "permissions": { "contents": "read", "packages": "read" },
            "shadow_isolation": false,
        }),
    );
    map.insert(
        ".github/workflows/prepare-release.yml",
        json!({
            "events": ["workflow_dispatch"],
            "workflow_dispatch": true,
            "ref_guard": "refs/heads/main",
            "concurrency": Value::Null,
            "fail_fast": true,
            "permissions": { "contents": "write" },
            "shadow_isolation": true,
        }),
    );
    map.insert(
        ".github/workflows/release-checks.yml",
        json!({
            "events": ["workflow_call"],
            "workflow_dispatch": false,
            "ref_guard": "refs/heads/main",
            "concurrency": {
                "group": "release-checks-rerun-${{ github.run_id }}-${{ github.run_attempt }}",
                "cancel_in_progress": false,
            },
            "fail_fast": false,
            "permissions": { "contents": "read", "packages": "read" },
            "shadow_isolation": false,
        }),
    );
    map.insert(
        ".github/workflows/release-preview.yml",
        json!({
            "events": ["pull_request"],
            "pull_request": {
                "branches": ["main"],
                "paths": ["releases/v*.md"],
                "types": [
                    "opened",
                    "reopened",
                    "synchronize",
                    "labeled",
                    "unlabeled",
                    "ready_for_review",
                ],
                "same_repo_only": true,
            },
            "workflow_dispatch": false,
            "ref_guard": Value::Null,
            "concurrency": {
                "group": "release-preview-${{ github.event.pull_request.number }}",
                "cancel_in_progress": true,
            },
            "fail_fast": true,
            "permissions": { "contents": "read" },
            "shadow_isolation": false,
        }),
    );
    map.insert(".github/workflows/release.yml", release_admission.clone());
    map.insert(
        ".github/workflows/workflow-handoffs.yml",
        json!({
            "events": ["workflow_call"],
            "workflow_dispatch": false,
            "ref_guard": "refs/heads/main",
            "concurrency": {
                "group": "workflow-handoffs-rerun-${{ github.run_id }}",
                "cancel_in_progress": false,
            },
            "fail_fast": true,
            "permissions": { "contents": "read", "packages": "read" },
            "shadow_isolation": false,
        }),
    );
    map
}

/// Build the combined review-only policy and metadata for all eight original workflows.
pub fn build_combined_bundle(root: &Path, shadow_repo: &str) -> CiResult<Value> {
    let root = fs::canonicalize(root)?;
    let root = root.as_path();
    let wfs = workflow_args_owned();
    let preview = convert::convert_workflows(
        root,
        &ConvertOptions {
            workflows: Some(&wfs),
            ..Default::default()
        },
    )?;
    let source = preview["source"]
        .as_str()
        .ok_or_else(|| CiOpsError::new("refused", "missing preview source"))?;
    let path_to_idx = file_ordinal_map(root, &preview)?;

    let sources07 = checks::load_sources(root)?;
    let phase_pr_paths =
        sources07["workflows"]["phase-checks"]["on"]["pull_request"]["paths"].clone();

    let mut combined_profiles = Map::new();
    let mut rendered_owners = Map::new();

    // MCI-06
    let mci06 = images::build_policy(source, shadow_repo, None)?;
    let ci_images_rows =
        job_by_file_pos(&preview, path_to_idx[".github/workflows/ci-images.yml"], 0)?["rows"]
            .as_array()
            .unwrap();
    let mac_rows = job_by_file_pos(
        &preview,
        path_to_idx[".github/workflows/macos-file-events.yml"],
        0,
    )?["rows"]
        .as_array()
        .unwrap();
    if ci_images_rows.len() != 2 || mac_rows.len() != 1 {
        return Err(CiOpsError::new(
            "refused",
            "unexpected row counts for MCI-06 workflows",
        ));
    }
    for (rk_val, src_key) in [
        (&ci_images_rows[0], "j0r0"),
        (&ci_images_rows[1], "j0r1"),
        (&mac_rows[0], "j1r0"),
    ] {
        let rk = rk_val.as_str().unwrap().to_owned();
        combined_profiles.insert(rk.clone(), mci06["profiles"][src_key].clone());
        rendered_owners.insert(rk, json!("MCI-06"));
    }

    // MCI-08
    let mci08 = profiles::prepare_build_policy(root)?;
    let mci08_info = profiles::prepare_discover_rows(root)?;
    for (stem, rel) in [
        ("prepare-release", ".github/workflows/prepare-release.yml"),
        ("release-preview", ".github/workflows/release-preview.yml"),
    ] {
        let target_row = job_by_file_pos(&preview, path_to_idx[rel], 0)?["rows"][0]
            .as_str()
            .unwrap()
            .to_owned();
        let src_row = mci08_info["row_ids"][stem].as_str().ok_or_else(|| {
            CiOpsError::new("refused", format!("missing mci08 row_id for {stem}"))
        })?;
        combined_profiles.insert(target_row.clone(), mci08["profiles"][src_row].clone());
        rendered_owners.insert(target_row, json!("MCI-08"));
    }

    // MCI-09
    let mci09 = profiles::publish_build_policy(root)?;
    let mci09_cat = profiles::publish_build_catalog(root)?;
    let rel_file_idx = path_to_idx[".github/workflows/release.yml"];
    for (pos, src_name) in [(0usize, "select"), (3usize, "publish")] {
        let target_row = job_by_file_pos(&preview, rel_file_idx, pos)?["rows"][0]
            .as_str()
            .unwrap()
            .to_owned();
        let src_row = mci09_cat["jobs"][src_name]["row_id"]
            .as_str()
            .ok_or_else(|| {
                CiOpsError::new("refused", format!("missing mci09 row_id for {src_name}"))
            })?;
        combined_profiles.insert(target_row.clone(), mci09["profiles"][src_row].clone());
        rendered_owners.insert(target_row, json!("MCI-09"));
    }

    // Admission rules keyed by stringified file ordinal.
    let specs = workflow_admission_specs(&mci09_cat["admission"]);
    let mut admission = Map::new();
    for rel in ORIGINAL_WORKFLOWS {
        let mut entry = specs[rel].clone();
        if rel == ".github/workflows/phase-checks.yml" {
            entry["pull_request"]["paths"] = phase_pr_paths.clone();
        }
        admission.insert(path_to_idx[rel].to_string(), entry);
    }

    // Map all 23 missing rows explicitly with categorized blocking reasons.
    let mut missing_reasons = Map::new();
    let catalog07 = checks::build_catalog(root)?;
    let preview_rows = preview["rows"].as_object().unwrap();
    for row in catalog07["rows"].as_array().unwrap() {
        let wf_path = row["workflow_path"].as_str().unwrap();
        let job_pos = row["job_position"].as_u64().unwrap() as usize;
        let file_idx = path_to_idx[wf_path];
        let job = job_by_file_pos(&preview, file_idx, job_pos)?;
        let expected_digest = canonical_json_sha256(&row["matrix_variant"])?;
        let matches: Vec<&str> = job["rows"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .filter(|rk| {
                preview_rows.get(*rk).and_then(Value::as_str) == Some(expected_digest.as_str())
            })
            .collect();
        if matches.len() != 1 {
            return Err(CiOpsError::new(
                "refused",
                format!("could not uniquely map MCI-07 row {}", row["check_id"]),
            ));
        }
        missing_reasons.insert(
            matches[0].to_owned(),
            json!({
                "owner": "MCI-07",
                "check_id": row["check_id"],
                "conversion_status": row["conversion_status"],
                "blocking_reasons": row["blocking_reasons"],
            }),
        );
    }

    let rel_build_rows = job_by_file_pos(&preview, rel_file_idx, 2)?["rows"]
        .as_array()
        .unwrap();
    let cat09_build_rows = mci09_cat["jobs"]["build"]["rows"].as_array().unwrap();
    if rel_build_rows.len() != cat09_build_rows.len() {
        return Err(CiOpsError::new(
            "refused",
            "release/build row count mismatch",
        ));
    }
    for (rk_val, spec) in rel_build_rows.iter().zip(cat09_build_rows.iter()) {
        let rk = rk_val.as_str().unwrap().to_owned();
        missing_reasons.insert(
            rk,
            json!({
                "owner": "MCI-09",
                "check_id": format!("release/build/{}", spec["target"].as_str().unwrap_or("")),
                "conversion_status": "missing",
                "blocking_reasons": spec["blocking_reasons"],
            }),
        );
    }

    let policy = json!({
        "source": source,
        "profiles": Value::Object(combined_profiles),
        "admission": Value::Object(admission),
    });
    Ok(json!({
        "preview": preview,
        "policy": policy,
        "path_to_idx": path_to_idx,
        "rendered_owners": Value::Object(rendered_owners),
        "missing_reasons": Value::Object(missing_reasons),
    }))
}

/// Build the combined review-only policy JSON for all eight original workflows.
pub fn build_combined_policy(root: &Path, shadow_repo: &str) -> CiResult<Value> {
    Ok(build_combined_bundle(root, shadow_repo)?["policy"].clone())
}

fn find_first_lock_file(dir: &Path) -> Option<PathBuf> {
    let mut stack = vec![dir.to_path_buf()];
    let mut found = Vec::new();
    while let Some(cur) = stack.pop() {
        if let Ok(rd) = fs::read_dir(&cur) {
            for entry in rd.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(".lock.json"))
                {
                    found.push(p);
                }
            }
        }
    }
    found.sort();
    found.into_iter().next()
}

/// Convert all eight original workflows and `rust-cache/action.yml` as one
/// review-only bundle (`active: false`, 9 files, 16 jobs, 33 rows), validating
/// inventory parity, wave order, full idempotence, Turtle syntax, zero unrunnable
/// locks, and tamper rejection on both `admission.json` and a rendered lock file.
pub fn verify_all_workflows_with_validator<F>(
    root: &Path,
    mut validate_turtle: F,
) -> CiResult<Value>
where
    F: FnMut(&str) -> Result<(), String>,
{
    let root = fs::canonicalize(root)?;
    let root = root.as_path();
    let built = build_combined_bundle(root, DEFAULT_SHADOW_REPO)?;
    let preview = &built["preview"];
    let policy = &built["policy"];

    // Cross-check against source inventory at HEAD (excluding tix-shadow/).
    let inv = evidence::source_inventory(root, "HEAD")?;
    let inv_jobs: BTreeMap<&str, &Value> = inv["jobs"]
        .as_object()
        .unwrap()
        .iter()
        .filter(|(k, _)| !k.starts_with("tix-shadow/"))
        .map(|(k, v)| (k.as_str(), v))
        .collect();
    let inv_job_count = inv_jobs.len();
    let inv_row_count: usize = inv_jobs
        .values()
        .map(|v| v["rows"].as_array().map(Vec::len).unwrap_or(0))
        .sum();
    let inv_reusable_count = inv_jobs.values().filter(|v| !v["calls"].is_null()).count();
    if inv_job_count != EXPECTED_TOTAL_JOBS
        || inv_row_count != EXPECTED_TOTAL_ROWS
        || inv_reusable_count != EXPECTED_REUSABLE_ROWS
    {
        return Err(CiOpsError::new(
            "refused",
            format!(
                "inventory mismatch: jobs={inv_job_count} rows={inv_row_count} reusable={inv_reusable_count}"
            ),
        ));
    }

    let files_count = preview["files"].as_array().map(Vec::len).unwrap_or(0);
    let jobs = preview["jobs"].as_array().unwrap();
    let total_rows: usize = jobs
        .iter()
        .map(|j| j["rows"].as_array().map(Vec::len).unwrap_or(0))
        .sum();
    let reusable_rows: usize = jobs
        .iter()
        .filter(|j| j["reusable"].as_bool() == Some(true))
        .count();
    if jobs.len() != EXPECTED_TOTAL_JOBS
        || total_rows != EXPECTED_TOTAL_ROWS
        || reusable_rows != EXPECTED_REUSABLE_ROWS
    {
        return Err(CiOpsError::new(
            "refused",
            format!(
                "converted inventory mismatch: jobs={} rows={total_rows} reusable={reusable_rows}",
                jobs.len()
            ),
        ));
    }

    let waves = preview["waves"].as_array().unwrap();
    let waves_valid = check_wave_order(jobs, waves)?;

    let tmp = tempfile::Builder::new().prefix("mci11-all-wf-").tempdir()?;
    let policy_path = tmp.path().join("policy.json");
    let bundle_dir = tmp.path().join("bundle");
    fs::write(
        &policy_path,
        format!("{}\n", serde_json::to_string_pretty(policy)?),
    )?;
    let wfs = workflow_args_owned();
    let render_opts = ConvertOptions {
        workflows: Some(&wfs),
        policy: Some(&policy_path),
        out: Some(&bundle_dir),
        verify: None,
    };
    let first =
        convert::convert_workflows_with_validator(root, &render_opts, &mut validate_turtle)?;
    let second =
        convert::convert_workflows_with_validator(root, &render_opts, &mut validate_turtle)?;
    if first != second {
        return Err(CiOpsError::new(
            "refused",
            "combined 8-workflow conversion was not idempotent",
        ));
    }
    let digest = first["digest"].as_str().unwrap_or("").to_owned();
    let verify_opts = ConvertOptions {
        workflows: Some(&wfs),
        policy: Some(&policy_path),
        out: Some(&bundle_dir),
        verify: Some(&digest),
    };
    let _ = convert::convert_workflows_with_validator(root, &verify_opts, &mut validate_turtle)?;

    // Validate written workflow.ttl bytes.
    let ttl_text = fs::read_to_string(bundle_dir.join("workflow.ttl"))?;
    validate_turtle(&ttl_text)
        .map_err(|e| CiOpsError::new("refused", format!("workflow.ttl validate failed: {e}")))?;

    let mut rendered_rows: Vec<String> = first["profiles"]
        .as_object()
        .map(|o| o.keys().cloned().collect())
        .unwrap_or_default();
    rendered_rows.sort();
    let missing_rows: Vec<String> = first["missing"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect();
    let missing_set: BTreeSet<&str> = missing_rows.iter().map(String::as_str).collect();
    let reason_keys: BTreeSet<&str> = built["missing_reasons"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();

    if first["active"].as_bool() != Some(false)
        || files_count != 9
        || rendered_rows.len() != EXPECTED_RENDERED_ROWS
        || missing_rows.len() != EXPECTED_MISSING_ROWS
        || missing_set != reason_keys
    {
        return Err(CiOpsError::new(
            "refused",
            format!(
                "combined workflow partition mismatch: files={files_count} rendered={} missing={}",
                rendered_rows.len(),
                missing_rows.len()
            ),
        ));
    }

    // Tamper rejection on admission.json and a rendered *.lock.json file.
    let adm_path = bundle_dir.join("admission.json");
    let saved_adm = fs::read(&adm_path)?;
    fs::write(&adm_path, "{}")?;
    let tamper_adm_ok =
        convert::convert_workflows_with_validator(root, &verify_opts, &mut validate_turtle)
            .is_err();
    fs::write(&adm_path, &saved_adm)?;
    if !tamper_adm_ok {
        return Err(CiOpsError::new(
            "refused",
            "tampered admission.json was not rejected",
        ));
    }

    let sample_lock = find_first_lock_file(&bundle_dir)
        .ok_or_else(|| CiOpsError::new("refused", "no rendered *.lock.json found"))?;
    let saved_lock = fs::read(&sample_lock)?;
    fs::write(&sample_lock, "{}")?;
    let tamper_lock_ok =
        convert::convert_workflows_with_validator(root, &verify_opts, &mut validate_turtle)
            .is_err();
    fs::write(&sample_lock, &saved_lock)?;
    if !tamper_lock_ok {
        return Err(CiOpsError::new(
            "refused",
            format!(
                "tampered {} was not rejected",
                sample_lock.file_name().unwrap().to_string_lossy()
            ),
        ));
    }

    // Actually verify zero lock directories exist for any missing row.
    let mut unrunnable_locks = 0usize;
    for mr in &missing_rows {
        if bundle_dir.join(mr).exists() {
            unrunnable_locks += 1;
        }
    }
    if unrunnable_locks > 0 {
        return Err(CiOpsError::new(
            "refused",
            format!("found {unrunnable_locks} unexpected lock directories for missing rows"),
        ));
    }

    let mut by_status: BTreeMap<String, usize> = BTreeMap::new();
    for meta in built["missing_reasons"].as_object().unwrap().values() {
        let key = format!(
            "{}:{}",
            meta["owner"].as_str().unwrap_or(""),
            meta["conversion_status"].as_str().unwrap_or("")
        );
        *by_status.entry(key).or_insert(0) += 1;
    }

    Ok(json!({
        "active": first["active"],
        "source": first["source"],
        "digest": digest,
        "converter": first["converter"],
        "renderer": first["renderer"],
        "workflows": ORIGINAL_WORKFLOWS,
        "files_count": files_count,
        "jobs_count": jobs.len(),
        "rows_total": total_rows,
        "reusable_rows": reusable_rows,
        "rendered_rows": rendered_rows,
        "rendered_owners": built["rendered_owners"],
        "missing_rows": missing_rows,
        "missing_by_status": by_status,
        "waves_valid": waves_valid,
        "tamper_rejected": true,
        "unrunnable_locks": unrunnable_locks,
    }))
}

pub fn verify_all_workflows(root: &Path) -> CiResult<Value> {
    verify_all_workflows_with_validator(root, default_turtle_check)
}

fn resolve_concurrency_group(group_expr: &str, event: &Value) -> CiResult<String> {
    let ev_name = event["event"].as_str().unwrap_or("");
    let attempt = event
        .get("run_attempt")
        .and_then(Value::as_i64)
        .unwrap_or(1);
    let pr_number = event.get("pr_number").and_then(Value::as_i64).unwrap_or(0);
    let run_id = event.get("run_id").and_then(Value::as_i64).unwrap_or(0);
    if group_expr == PHASE_CHECKS_GROUP_EXPR {
        return Ok(if ev_name == "pull_request" && attempt == 1 {
            format!("phase-trial-{pr_number}")
        } else {
            format!("phase-suite-{run_id}-{attempt}")
        });
    }
    let mut resolved = group_expr.to_owned();
    for (token, value) in [
        (
            "${{ github.ref }}",
            event
                .get("ref")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
        ),
        (
            "${{ github.sha }}",
            event
                .get("sha")
                .and_then(Value::as_str)
                .unwrap_or(&"a".repeat(40))
                .to_owned(),
        ),
        ("${{ github.event_name }}", ev_name.to_owned()),
        (
            "${{ github.event.pull_request.number }}",
            pr_number.to_string(),
        ),
        ("${{ github.run_id }}", run_id.to_string()),
        ("${{ github.run_attempt }}", attempt.to_string()),
    ] {
        resolved = resolved.replace(token, &value);
    }
    if resolved.contains("${{") {
        return Err(CiOpsError::new(
            "refused",
            format!("unresolved concurrency group expression: {group_expr}"),
        ));
    }
    Ok(resolved)
}

fn eval_yaml_concurrency(doc: &Value, event: &Value) -> CiResult<Option<(String, bool)>> {
    let Some(conc) = doc.get("concurrency") else {
        return Ok(None);
    };
    if conc.is_null() {
        return Ok(None);
    }
    let obj = conc
        .as_object()
        .ok_or_else(|| CiOpsError::new("refused", "unexpected non-mapping concurrency block"))?;
    let group_expr = obj
        .get("group")
        .and_then(Value::as_str)
        .ok_or_else(|| CiOpsError::new("refused", "missing concurrency.group"))?;
    let group = resolve_concurrency_group(group_expr, event)?;
    let ev_name = event["event"].as_str().unwrap_or("");
    let attempt = event
        .get("run_attempt")
        .and_then(Value::as_i64)
        .unwrap_or(1);
    let cancel = match obj.get("cancel-in-progress") {
        None | Some(Value::Null) | Some(Value::Bool(false)) => false,
        Some(Value::Bool(true)) => true,
        Some(Value::String(s)) if s == "false" => false,
        Some(Value::String(s)) if s == "true" => true,
        Some(Value::String(s)) if s == PHASE_CHECKS_CANCEL_EXPR => {
            ev_name == "pull_request" && attempt == 1
        }
        Some(Value::String(s)) if s == "${{ github.event_name == 'pull_request' }}" => {
            ev_name == "pull_request"
        }
        other => {
            return Err(CiOpsError::new(
                "refused",
                format!("unsupported YAML cancel-in-progress expression: {other:?}"),
            ));
        }
    };
    Ok(Some((group, cancel)))
}

/// Evaluate converted `admission.json` concurrency rule for an event.
pub fn eval_converted_concurrency(adm: &Value, event: &Value) -> CiResult<Option<(String, bool)>> {
    let Some(conc) = adm.get("concurrency") else {
        return Ok(None);
    };
    if conc.is_null() {
        return Ok(None);
    }
    let group_expr = conc["group"]
        .as_str()
        .ok_or_else(|| CiOpsError::new("refused", "missing converted concurrency.group"))?;
    let group = resolve_concurrency_group(group_expr, event)?;
    let ev_name = event["event"].as_str().unwrap_or("");
    let attempt = event
        .get("run_attempt")
        .and_then(Value::as_i64)
        .unwrap_or(1);
    let cancel = match conc.get("cancel_in_progress") {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) if s == "pull_request_attempt_1" => {
            ev_name == "pull_request" && attempt == 1
        }
        Some(Value::String(s)) if s == "pull_request" => ev_name == "pull_request",
        other => {
            return Err(CiOpsError::new(
                "refused",
                format!("unsupported converted cancel_in_progress token: {other:?}"),
            ));
        }
    };
    Ok(Some((group, cancel)))
}

fn extract_yaml_write_scopes(doc: &Value) -> CiResult<Vec<String>> {
    let mut writes = BTreeSet::new();
    let mut scopes = Vec::new();
    if let Some(p) = doc.get("permissions") {
        scopes.push(p);
    }
    if let Some(jobs) = doc.get("jobs").and_then(Value::as_object) {
        for job in jobs.values() {
            if let Some(p) = job.get("permissions") {
                scopes.push(p);
            }
        }
    }
    for perm in scopes {
        if perm.is_null() {
            continue;
        }
        if let Some(s) = perm.as_str() {
            if s == "write-all" {
                writes.insert("*".to_owned());
            } else if s != "read-all" {
                return Err(CiOpsError::new(
                    "refused",
                    format!("unsupported string permissions value: {s}"),
                ));
            }
        } else if let Some(obj) = perm.as_object() {
            for (k, level) in obj {
                if level.as_str() == Some("write") {
                    writes.insert(k.clone());
                }
            }
        } else {
            return Err(CiOpsError::new(
                "refused",
                format!("unsupported permissions value: {perm}"),
            ));
        }
    }
    Ok(writes.into_iter().collect())
}

fn eval_yaml_workflow(doc: &Value, event: &Value) -> bool {
    let ev_name = event["event"].as_str().unwrap_or("");
    let on_val = doc.get("on").unwrap_or(&Value::Null);
    let cfg: Option<&Value> = match on_val {
        Value::String(s) => (s == ev_name).then_some(&Value::Null),
        Value::Array(arr) => arr
            .iter()
            .any(|v| v.as_str() == Some(ev_name))
            .then_some(&Value::Null),
        Value::Object(map) => map.get(ev_name),
        _ => None,
    };
    let Some(cfg) = cfg else {
        return false;
    };
    let ref_s = event.get("ref").and_then(Value::as_str).unwrap_or("");
    let changed: Vec<&str> = event
        .get("changed_paths")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    match ev_name {
        "push" => {
            let branches = cfg.get("branches").and_then(Value::as_array);
            if let Some(brs) = branches
                && !brs.is_empty()
                && !brs
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|b| ref_s == format!("refs/heads/{b}"))
            {
                return false;
            }
            if let Some(paths) = cfg.get("paths").and_then(Value::as_array)
                && !paths.is_empty()
                && !paths
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|p| changed.iter().any(|c| checks::match_pr_path(p, c)))
            {
                return false;
            }
            ref_s == "refs/heads/main" || branches.is_none_or(Vec::is_empty)
        }
        "pull_request" => {
            if !event
                .get("same_repo")
                .and_then(Value::as_bool)
                .unwrap_or(true)
            {
                return false;
            }
            if let Some(brs) = cfg.get("branches").and_then(Value::as_array)
                && !brs.is_empty()
            {
                let base_ref = event
                    .get("base_ref")
                    .and_then(Value::as_str)
                    .unwrap_or("main");
                if !brs.iter().any(|b| b.as_str() == Some(base_ref)) {
                    return false;
                }
            }
            let action = event
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("opened");
            let type_ok = if let Some(types) = cfg.get("types").and_then(Value::as_array)
                && !types.is_empty()
            {
                types.iter().any(|t| t.as_str() == Some(action))
            } else {
                DEFAULT_PR_TYPES.contains(&action)
            };
            if !type_ok {
                return false;
            }
            if let Some(paths) = cfg.get("paths").and_then(Value::as_array)
                && !paths.is_empty()
                && !paths
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|p| changed.iter().any(|c| checks::match_pr_path(p, c)))
            {
                return false;
            }
            true
        }
        "workflow_dispatch" => ref_s == "refs/heads/main",
        "workflow_call" => true,
        _ => false,
    }
}

fn eval_converted_admission(adm: &Value, event: &Value) -> bool {
    let ev_name = event["event"].as_str().unwrap_or("");
    let allowed = adm["events"]
        .as_array()
        .is_some_and(|a| a.iter().any(|v| v.as_str() == Some(ev_name)));
    if !allowed {
        return false;
    }
    let ref_s = event.get("ref").and_then(Value::as_str).unwrap_or("");
    if let Some(guard) = adm.get("ref_guard").and_then(Value::as_str)
        && ref_s != guard
    {
        return false;
    }
    match ev_name {
        "push" => {
            let Some(push_cfg) = adm.get("push").and_then(Value::as_object) else {
                return false;
            };
            if let Some(brs) = push_cfg.get("branches").and_then(Value::as_array) {
                let Some(branch) = ref_s.strip_prefix("refs/heads/") else {
                    return false;
                };
                if !brs.iter().any(|b| b.as_str() == Some(branch)) {
                    return false;
                }
            }
            if let Some(paths) = push_cfg.get("paths").and_then(Value::as_array) {
                let changed: Vec<&str> = event
                    .get("changed_paths")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();
                if !paths
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|p| changed.iter().any(|c| checks::match_pr_path(p, c)))
                {
                    return false;
                }
            }
            true
        }
        "workflow_dispatch" => images::evaluate_trigger(adm, event)["admitted"]
            .as_bool()
            .unwrap_or(false),
        "pull_request" => {
            let pr_cfg = adm.get("pull_request").and_then(Value::as_object);
            if let Some(cfg) = pr_cfg {
                if cfg
                    .get("same_repo_only")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                    && !event
                        .get("same_repo")
                        .and_then(Value::as_bool)
                        .unwrap_or(true)
                {
                    return false;
                }
                if let Some(brs) = cfg.get("branches").and_then(Value::as_array) {
                    let base_ref = event
                        .get("base_ref")
                        .and_then(Value::as_str)
                        .unwrap_or("main");
                    if !brs.iter().any(|b| b.as_str() == Some(base_ref)) {
                        return false;
                    }
                }
                let action = event
                    .get("action")
                    .and_then(Value::as_str)
                    .unwrap_or("opened");
                let type_ok = if let Some(types) = cfg.get("types").and_then(Value::as_array) {
                    types.iter().any(|t| t.as_str() == Some(action))
                } else {
                    DEFAULT_PR_TYPES.contains(&action)
                };
                if !type_ok {
                    return false;
                }
                if let Some(paths) = cfg.get("paths").and_then(Value::as_array) {
                    let changed: Vec<&str> = event
                        .get("changed_paths")
                        .and_then(Value::as_array)
                        .map(|a| a.iter().filter_map(Value::as_str).collect())
                        .unwrap_or_default();
                    if !paths
                        .iter()
                        .filter_map(Value::as_str)
                        .any(|p| changed.iter().any(|c| checks::match_pr_path(p, c)))
                    {
                        return false;
                    }
                }
                true
            } else {
                DEFAULT_PR_TYPES.contains(
                    &event
                        .get("action")
                        .and_then(Value::as_str)
                        .unwrap_or("opened"),
                )
            }
        }
        "workflow_call" => true,
        _ => false,
    }
}

fn is_valid_preview_check_name(name: &str) -> bool {
    let Some(hex_part) = name.strip_prefix("Tix shadow preview ") else {
        return false;
    };
    hex_part.len() == 24
        && hex_part
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Compare original YAML definitions and converted admission, concurrency,
/// privilege boundaries, and check identities across all 16 events × 8 workflows (128 cases).
pub fn evaluate_side_by_side(root: &Path) -> CiResult<Value> {
    let root = fs::canonicalize(root)?;
    let root = root.as_path();
    let mut yaml_docs: BTreeMap<&'static str, Value> = BTreeMap::new();
    for rel in ORIGINAL_WORKFLOWS {
        let text = fs::read_to_string(root.join(rel))?;
        yaml_docs.insert(rel, evidence::parse_yaml_base(&text)?);
    }
    let phase_pr_paths =
        yaml_docs[".github/workflows/phase-checks.yml"]["on"]["pull_request"]["paths"].clone();
    let mci09_cat = profiles::publish_build_catalog(root)?;
    let specs = workflow_admission_specs(&mci09_cat["admission"]);
    let mut converted_adm: BTreeMap<&'static str, Value> = BTreeMap::new();
    for rel in ORIGINAL_WORKFLOWS {
        let mut entry = specs[rel].clone();
        if rel == ".github/workflows/phase-checks.yml" {
            entry["pull_request"]["paths"] = phase_pr_paths.clone();
        }
        converted_adm.insert(rel, entry);
    }

    let events = vec![
        json!({
            "name": "internal_pr_rust_and_ci", "event": "pull_request", "action": "synchronize",
            "base_ref": "main", "ref": "refs/pull/42/merge", "pr_number": 42, "run_id": 100,
            "run_attempt": 1, "same_repo": true,
            "changed_paths": ["crates/cli/src/main.rs", ".github/scripts/tix_event.py"],
        }),
        json!({
            "name": "internal_pr_rust_attempt_2", "event": "pull_request", "action": "synchronize",
            "base_ref": "main", "ref": "refs/pull/42/merge", "pr_number": 42, "run_id": 101,
            "run_attempt": 2, "same_repo": true, "changed_paths": ["crates/cli/src/main.rs"],
        }),
        json!({
            "name": "internal_pr_rust_labeled", "event": "pull_request", "action": "labeled",
            "base_ref": "main", "ref": "refs/pull/42/merge", "pr_number": 42, "run_id": 102,
            "run_attempt": 1, "same_repo": true, "changed_paths": ["crates/cli/src/main.rs"],
        }),
        json!({
            "name": "internal_pr_docs_only", "event": "pull_request", "action": "opened",
            "base_ref": "main", "ref": "refs/pull/43/merge", "pr_number": 43, "run_id": 103,
            "run_attempt": 1, "same_repo": true, "changed_paths": ["docs/ci-migration/parity.md"],
        }),
        json!({
            "name": "untrusted_fork_pr_workflows_and_notes", "event": "pull_request", "action": "opened",
            "base_ref": "main", "ref": "refs/pull/44/merge", "pr_number": 44, "run_id": 104,
            "run_attempt": 1, "same_repo": false,
            "changed_paths": [".github/workflows/release.yml", "releases/v1.52.0.md"],
        }),
        json!({
            "name": "release_notes_pr_opened", "event": "pull_request", "action": "opened",
            "base_ref": "main", "ref": "refs/pull/45/merge", "pr_number": 45, "run_id": 105,
            "run_attempt": 1, "same_repo": true, "changed_paths": ["releases/v1.52.0.md"],
        }),
        json!({
            "name": "release_notes_pr_labeled", "event": "pull_request", "action": "labeled",
            "base_ref": "main", "ref": "refs/pull/45/merge", "pr_number": 45, "run_id": 106,
            "run_attempt": 1, "same_repo": true, "changed_paths": ["releases/v1.52.0.md"],
        }),
        json!({
            "name": "release_notes_pr_unlabeled", "event": "pull_request", "action": "unlabeled",
            "base_ref": "main", "ref": "refs/pull/45/merge", "pr_number": 45, "run_id": 107,
            "run_attempt": 1, "same_repo": true, "changed_paths": ["releases/v1.52.0.md"],
        }),
        json!({
            "name": "release_notes_pr_ready_for_review", "event": "pull_request", "action": "ready_for_review",
            "base_ref": "main", "ref": "refs/pull/45/merge", "pr_number": 45, "run_id": 108,
            "run_attempt": 1, "same_repo": true, "changed_paths": ["releases/v1.52.0.md"],
        }),
        json!({
            "name": "release_notes_pr_closed_ignored", "event": "pull_request", "action": "closed",
            "base_ref": "main", "ref": "refs/pull/45/merge", "pr_number": 45, "run_id": 109,
            "run_attempt": 1, "same_repo": true, "changed_paths": ["releases/v1.52.0.md"],
        }),
        json!({
            "name": "push_main_dockerfile", "event": "push", "ref": "refs/heads/main",
            "sha": "a".repeat(40), "run_id": 110, "run_attempt": 1, "same_repo": true,
            "changed_paths": [".github/ci/Dockerfile"],
        }),
        json!({
            "name": "push_main_release_notes", "event": "push", "ref": "refs/heads/main",
            "sha": "b".repeat(40), "run_id": 111, "run_attempt": 1, "same_repo": true,
            "changed_paths": ["releases/v1.52.0.md"],
        }),
        json!({
            "name": "push_feature_branch_dockerfile_and_notes", "event": "push",
            "ref": "refs/heads/feature/test", "sha": "c".repeat(40), "run_id": 112,
            "run_attempt": 1, "same_repo": true,
            "changed_paths": [".github/ci/Dockerfile", "releases/v1.52.0.md"],
        }),
        json!({
            "name": "workflow_dispatch_main", "event": "workflow_dispatch", "ref": "refs/heads/main",
            "sha": "d".repeat(40), "run_id": 113, "run_attempt": 1, "same_repo": true,
            "changed_paths": [],
        }),
        json!({
            "name": "workflow_dispatch_feature_branch", "event": "workflow_dispatch",
            "ref": "refs/heads/feature/test", "sha": "e".repeat(40), "run_id": 114,
            "run_attempt": 1, "same_repo": true, "changed_paths": [],
        }),
        json!({
            "name": "workflow_call_main", "event": "workflow_call", "ref": "refs/heads/main",
            "sha": "f".repeat(40), "run_id": 115, "run_attempt": 1, "same_repo": true,
            "changed_paths": [],
        }),
    ];

    let mut external_trigger_workflows = 0usize;
    let mut workflow_call_only_workflows = 0usize;
    for rel in ORIGINAL_WORKFLOWS {
        let on_val = &yaml_docs[rel]["on"];
        let is_call_only = match on_val {
            Value::String(s) => s == "workflow_call",
            Value::Array(a) => a.len() == 1 && a[0].as_str() == Some("workflow_call"),
            Value::Object(m) => m.len() == 1 && m.contains_key("workflow_call"),
            _ => false,
        };
        if is_call_only {
            workflow_call_only_workflows += 1;
        } else {
            external_trigger_workflows += 1;
        }
    }

    let mut mismatches = Vec::new();
    let mut concurrency_checked_events = BTreeSet::new();
    let mut rejected_by_default_pr_types = BTreeSet::new();
    let mut comparisons = 0usize;

    for ev in &events {
        let ev_name = ev["name"].as_str().unwrap_or("");
        for rel in ORIGINAL_WORKFLOWS {
            comparisons += 1;
            let yaml_ok = eval_yaml_workflow(&yaml_docs[rel], ev);
            let conv_ok = eval_converted_admission(&converted_adm[rel], ev);

            if rel == ".github/workflows/release-preview.yml"
                && ev["event"].as_str() == Some("pull_request")
            {
                let notes_match = ev["changed_paths"].as_array().is_some_and(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .any(release_prepare::matches_release_notes_path)
                });
                if !notes_match && conv_ok {
                    mismatches.push(format!("notes_filter_mismatch:{ev_name}"));
                }
            }
            if rel == ".github/workflows/phase-checks.yml" && ev_name == "internal_pr_rust_labeled"
            {
                if yaml_ok || conv_ok {
                    mismatches.push(format!("default_pr_types_mismatch:{ev_name}:{rel}"));
                } else {
                    rejected_by_default_pr_types.insert(ev_name.to_owned());
                }
            }
            if yaml_ok && conv_ok {
                let yc = eval_yaml_concurrency(&yaml_docs[rel], ev)?;
                let cc = eval_converted_concurrency(&converted_adm[rel], ev)?;
                if rel == ".github/workflows/phase-checks.yml" {
                    concurrency_checked_events.insert(ev_name.to_owned());
                }
                if yc != cc {
                    mismatches.push(format!(
                        "concurrency_mismatch:{ev_name}:{rel}:yaml={yc:?}:conv={cc:?}"
                    ));
                }
            }
            if yaml_ok != conv_ok {
                mismatches.push(format!("{ev_name}:{rel}:yaml={yaml_ok}:conv={conv_ok}"));
            }
        }
    }

    let mut privilege_boundaries = Map::new();
    for rel in ORIGINAL_WORKFLOWS {
        let yaml_writes = extract_yaml_write_scopes(&yaml_docs[rel])?;
        let mut declared_writes: Vec<String> = converted_adm[rel]["permissions"]
            .as_object()
            .unwrap()
            .iter()
            .filter(|&(_, v)| v.as_str() == Some("write"))
            .map(|(k, _)| k.clone())
            .collect();
        declared_writes.sort();
        let shadow_iso = converted_adm[rel]["shadow_isolation"]
            .as_bool()
            .unwrap_or(false);
        if declared_writes != yaml_writes {
            mismatches.push(format!(
                "privilege_mismatch:{rel}:conv={declared_writes:?}:yaml={yaml_writes:?}"
            ));
        }
        if !yaml_writes.is_empty() && !shadow_iso {
            mismatches.push(format!("missing_shadow_isolation:{rel}"));
        }
        privilege_boundaries.insert(
            rel.to_owned(),
            json!({
                "write_scopes": yaml_writes,
                "shadow_isolation": shadow_iso,
                "guest_tokens": false,
            }),
        );
    }

    let shadow_gate_checks = vec![
        json!({
            "check_id": "phase-checks/smoke",
            "github_check_name": "smoke",
            "shadow_check_name": "Tix shadow / smoke",
        }),
        json!({
            "check_id": "release/publish",
            "github_check_name": "publish",
            "shadow_check_name": "Tix shadow / release-publish",
        }),
    ];
    let existing_gh_checks = vec![
        "smoke".to_owned(),
        "preview".to_owned(),
        "publish".to_owned(),
    ];
    let protected_contexts = vec!["smoke".to_owned()];
    event::validate_identities(
        &shadow_gate_checks,
        &existing_gh_checks,
        &protected_contexts,
    )?;

    let preview_check_name = format!(
        "Tix shadow preview {}",
        &sha256_hex(b"mci11-preview-identity")[..24]
    );
    let shadow_names: BTreeSet<&str> = shadow_gate_checks
        .iter()
        .filter_map(|c| c["shadow_check_name"].as_str())
        .collect();
    let preview_check_disjoint = is_valid_preview_check_name(&preview_check_name)
        && !existing_gh_checks.iter().any(|s| s == &preview_check_name)
        && !protected_contexts.iter().any(|s| s == &preview_check_name)
        && !shadow_names.contains(preview_check_name.as_str());
    if !preview_check_disjoint {
        mismatches.push(format!(
            "preview_check_identity_invalid_or_collides:{preview_check_name}"
        ));
    }
    if !mismatches.is_empty() {
        return Err(CiOpsError::new(
            "refused",
            format!("side-by-side parity mismatches: {mismatches:?}"),
        ));
    }

    Ok(json!({
        "events_tested": events.len(),
        "external_trigger_workflows": external_trigger_workflows,
        "workflow_call_only_workflows": workflow_call_only_workflows,
        "comparisons": comparisons,
        "concurrency_checked_events": concurrency_checked_events,
        "rejected_by_default_pr_types": rejected_by_default_pr_types,
        "mismatches": mismatches,
        "privilege_boundaries": Value::Object(privilege_boundaries),
        "artifacts": {
            "phase_quality": {
                "pattern": "phase-<suite>-<attempt>",
                "retention_days": 30,
                "required_files": ["suite.log", "result.md"],
            },
            "release_publication": {
                "binaries": [
                    "tix-aarch64-apple-darwin",
                    "tix-aarch64-unknown-linux-gnu",
                    "tix-x86_64-apple-darwin",
                    "tix-x86_64-unknown-linux-gnu",
                ],
                "bundle": "tix-agent-turn.zip",
                "provenance_statement": "statement.json",
                "optional_post_publish": "tix-macos-developer-id.zip",
            },
        },
        "shadow_checks_disjoint": true,
        "preview_check_disjoint": preview_check_disjoint,
    }))
}

fn dir_contains_bytes(dir: &Path, needle: &[u8]) -> CiResult<bool> {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        for entry in fs::read_dir(&cur)? {
            let entry = entry?;
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.is_file() {
                let bytes = fs::read(&p)?;
                if bytes.windows(needle.len()).any(|w| w == needle) {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

/// Exercise native `crate::convert` on a separate sample repository including
/// diagnostic checks, canary non-leakage, v2 -> v1 rollback, and tamper refusal.
pub fn verify_sample_repo_with_validator<F>(mut validate_turtle: F) -> CiResult<Value>
where
    F: FnMut(&str) -> Result<(), String>,
{
    let tmp = tempfile::Builder::new()
        .prefix("mci11-sample-repo-")
        .tempdir()?;
    let base = fs::canonicalize(tmp.path())?;
    let repo = base.join("sample-repo");
    fs::create_dir_all(repo.join(".github/workflows"))?;
    fs::create_dir_all(repo.join(".github/actions/setup-env"))?;
    fs::create_dir_all(repo.join("src"))?;
    fs::write(repo.join("Cargo.lock"), "sample-lock-v1\n")?;
    fs::write(repo.join("Dockerfile"), "FROM scratch\n")?;
    fs::write(repo.join("build_image.py"), "print('ok')\n")?;

    let action_yml = "name: Setup sample env\ndescription: Local composite action for sample parity check\nruns:\n  using: composite\n  steps:\n    - shell: bash\n      run: echo CANARY_ACTION\n";
    fs::write(
        repo.join(".github/actions/setup-env/action.yml"),
        action_yml,
    )?;

    let reusable_lint = "name: Reusable lint\non: workflow_call\npermissions:\n  contents: read\njobs:\n  lint:\n    runs-on: ubuntu-latest\n    steps:\n      - run: cargo fmt --check\n      - run: cargo check --frozen\n";
    fs::write(
        repo.join(".github/workflows/reusable-lint.yml"),
        reusable_lint,
    )?;

    let ci_v1 = r#"name: Sample CI
on:
  push:
    branches: [main]
  pull_request:
    branches: [main]
    paths: ['src/**']
    types: [opened, synchronize]
concurrency:
  group: sample-ci-${{ github.event_name }}-${{ github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
permissions:
  contents: read
jobs:
  lint:
    uses: ./.github/workflows/reusable-lint.yml
  test:
    needs: lint
    runs-on: ubuntu-latest
    strategy:
      matrix:
        profile: [fast, full]
        target: [x64, arm64]
        exclude:
          - profile: fast
            target: arm64
        include:
          - profile: extra
            target: x64
    steps:
      - uses: ./.github/actions/setup-env
      - run: cargo test --frozen
      - run: echo CANARY_STEP
"#;
    fs::write(repo.join(".github/workflows/ci.yml"), ci_v1)?;

    let release_sample = r#"name: Sample Image Release
on:
  workflow_dispatch:
  push:
    branches: [main]
    paths: [Dockerfile]
permissions:
  contents: read
  packages: write
jobs:
  image:
    strategy:
      fail-fast: false
      matrix:
        arch: [amd64]
    runs-on: [self-hosted, Linux, X64, sample-ci]
    steps:
      - run: echo CANARY_IMAGE
      - if: always() && steps.build.outputs.tag != ''
        run: echo CANARY_CLEANUP
"#;
    fs::write(
        repo.join(".github/workflows/release-sample.yml"),
        release_sample,
    )?;

    let preview = convert::convert_workflows_with_validator(
        &repo,
        &ConvertOptions::default(),
        &mut validate_turtle,
    )?;
    if preview["files"].as_array().map(Vec::len) != Some(4)
        || preview["jobs"].as_array().map(Vec::len) != Some(4)
    {
        return Err(CiOpsError::new(
            "refused",
            "unexpected sample repository graph shape",
        ));
    }
    let ci_review: BTreeSet<&str> = preview["files"][1]["review"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    if !ci_review.contains("dynamic-concurrency") {
        return Err(CiOpsError::new(
            "refused",
            "expected dynamic-concurrency diagnostic on sample ci.yml",
        ));
    }
    let rel_review: BTreeSet<&str> = preview["jobs"][2]["review"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for tag in ["self-hosted-runner", "fail-fast-false", "always-cleanup"] {
        if !rel_review.contains(tag) {
            return Err(CiOpsError::new(
                "refused",
                format!("missing {tag} diagnostic on sample release-sample.yml"),
            ));
        }
    }

    let test_rows = preview["jobs"][1]["rows"].as_array().unwrap();
    if test_rows.len() != 4 {
        return Err(CiOpsError::new(
            "refused",
            format!(
                "expected 4 matrix rows in sample test job, got {}",
                test_rows.len()
            ),
        ));
    }
    let container_profile = json!({
        "version": 1,
        "platform": "linux/amd64",
        "image": format!("example/sample-ci@sha256:{}", "a".repeat(64)),
        "tools": { "cargo": "1.100.1" },
        "inputs": ["Cargo.lock"],
        "fixtures": [],
        "fetch_refs": [],
        "checks": [{
            "check_id": "unit", "version": "1",
            "argv": ["cargo", "test", "--frozen"], "cwd": ".", "timeout": 600,
        }],
    });
    let builder_profile = json!({
        "kind": "image-builder",
        "version": 1,
        "platform": "linux/amd64",
        "runner_group": "sample-group",
        "runner_labels": ["self-hosted", "Linux", "X64", "sample-ci"],
        "recipe": "Dockerfile",
        "context": "none",
        "offline_verify": true,
        "cleanup_always": true,
        "registry": {
            "mode": "shadow",
            "target": "127.0.0.1:5000/shadow/sample-app",
            "forbidden_targets": PRODUCTION_PREFIXES,
            "credential_broker": "sample-shadow-broker",
        },
        "tools": { "python3": "3.12.3" },
        "inputs": ["Dockerfile", "build_image.py"],
        "fixtures": [],
        "fetch_refs": [],
        "checks": [{
            "check_id": "build-sample", "version": "1",
            "argv": ["python3", "-B", "build_image.py"], "cwd": ".", "timeout": 600,
        }],
    });
    let reusable_profile = json!({
        "version": 1,
        "platform": "linux/amd64",
        "image": format!("example/sample-ci@sha256:{}", "a".repeat(64)),
        "tools": { "cargo": "1.100.1" },
        "inputs": ["Cargo.lock"],
        "fixtures": [],
        "fetch_refs": [],
        "checks": [
            { "check_id": "fmt", "version": "1", "argv": ["cargo", "fmt", "--check"], "cwd": ".", "timeout": 120 },
            { "check_id": "check", "version": "1", "argv": ["cargo", "check", "--frozen"], "cwd": ".", "timeout": 300 },
        ],
    });
    let mut profs = Map::new();
    for rk in test_rows {
        profs.insert(rk.as_str().unwrap().to_owned(), container_profile.clone());
    }
    profs.insert(
        preview["jobs"][2]["rows"][0].as_str().unwrap().to_owned(),
        builder_profile,
    );
    profs.insert(
        preview["jobs"][3]["rows"][0].as_str().unwrap().to_owned(),
        reusable_profile,
    );
    let admission = json!({
        "1": {
            "events": ["push", "pull_request"],
            "push": { "branches": ["main"] },
            "pull_request": {
                "branches": ["main"],
                "paths": ["src/**"],
                "types": ["opened", "synchronize"],
                "same_repo_only": true,
            },
            "workflow_dispatch": false,
            "ref_guard": Value::Null,
            "concurrency": {
                "group": "sample-ci-${{ github.event_name }}-${{ github.ref }}",
                "cancel_in_progress": "pull_request",
            },
            "fail_fast": true,
            "permissions": { "contents": "read" },
            "shadow_isolation": false,
        },
        "2": {
            "events": ["workflow_dispatch", "push"],
            "push": { "branches": ["main"], "paths": ["Dockerfile"] },
            "workflow_dispatch": true,
            "ref_guard": "refs/heads/main",
            "concurrency": Value::Null,
            "fail_fast": false,
            "permissions": { "contents": "read", "packages": "write" },
            "shadow_isolation": true,
        },
        "3": {
            "events": ["workflow_call"],
            "workflow_dispatch": false,
            "ref_guard": "refs/heads/main",
            "concurrency": Value::Null,
            "fail_fast": true,
            "permissions": { "contents": "read" },
            "shadow_isolation": false,
        },
    });

    let p1_path = base.join("policy-v1.json");
    let v1_dir = base.join("v1");
    let policy_v1 = json!({
        "source": preview["source"],
        "profiles": profs,
        "admission": admission,
    });
    fs::write(&p1_path, serde_json::to_vec(&policy_v1)?)?;
    let v1_opts = ConvertOptions {
        policy: Some(&p1_path),
        out: Some(&v1_dir),
        ..Default::default()
    };
    let plan_v1 = convert::convert_workflows_with_validator(&repo, &v1_opts, &mut validate_turtle)?;
    let plan_v1_again =
        convert::convert_workflows_with_validator(&repo, &v1_opts, &mut validate_turtle)?;
    if plan_v1 != plan_v1_again {
        return Err(CiOpsError::new(
            "refused",
            "sample v1 conversion not idempotent",
        ));
    }
    let digest_v1 = plan_v1["digest"].as_str().unwrap().to_owned();
    let _ = convert::convert_workflows_with_validator(
        &repo,
        &ConvertOptions {
            policy: Some(&p1_path),
            out: Some(&v1_dir),
            verify: Some(&digest_v1),
            ..Default::default()
        },
        &mut validate_turtle,
    )?;
    if !plan_v1["missing"].as_array().is_some_and(Vec::is_empty) {
        return Err(CiOpsError::new(
            "refused",
            "expected empty missing list for sample repo",
        ));
    }
    if dir_contains_bytes(&v1_dir, b"CANARY")? {
        return Err(CiOpsError::new(
            "refused",
            "scalar canary leaked into v1 bundle",
        ));
    }

    // Mutate ci.yml -> v2 bundle.
    let ci_v2 = ci_v1.replace("echo CANARY_STEP", "echo CANARY_STEP_V2");
    fs::write(repo.join(".github/workflows/ci.yml"), &ci_v2)?;
    let preview_v2 = convert::convert_workflows_with_validator(
        &repo,
        &ConvertOptions::default(),
        &mut validate_turtle,
    )?;
    if preview_v2["source"] == preview["source"] {
        return Err(CiOpsError::new(
            "refused",
            "expected distinct source hash after sample workflow update",
        ));
    }
    let p2_path = base.join("policy-v2.json");
    let v2_dir = base.join("v2");
    let policy_v2 = json!({
        "source": preview_v2["source"],
        "profiles": policy_v1["profiles"],
        "admission": admission,
    });
    fs::write(&p2_path, serde_json::to_vec(&policy_v2)?)?;
    let plan_v2 = convert::convert_workflows_with_validator(
        &repo,
        &ConvertOptions {
            policy: Some(&p2_path),
            out: Some(&v2_dir),
            ..Default::default()
        },
        &mut validate_turtle,
    )?;
    let digest_v2 = plan_v2["digest"].as_str().unwrap().to_owned();
    if digest_v2 == digest_v1 {
        return Err(CiOpsError::new(
            "refused",
            "expected distinct candidate digest for sample v2 bundle",
        ));
    }
    let _ = convert::convert_workflows_with_validator(
        &repo,
        &ConvertOptions {
            policy: Some(&p2_path),
            out: Some(&v2_dir),
            verify: Some(&digest_v2),
            ..Default::default()
        },
        &mut validate_turtle,
    )?;
    if dir_contains_bytes(&v2_dir, b"CANARY")? {
        return Err(CiOpsError::new(
            "refused",
            "scalar canary leaked into v2 bundle",
        ));
    }

    // Roll back ci.yml to v1.
    fs::write(repo.join(".github/workflows/ci.yml"), ci_v1)?;
    let _ = convert::convert_workflows_with_validator(
        &repo,
        &ConvertOptions {
            policy: Some(&p1_path),
            out: Some(&v1_dir),
            verify: Some(&digest_v1),
            ..Default::default()
        },
        &mut validate_turtle,
    )?;
    let stale_v2_rejected = convert::convert_workflows_with_validator(
        &repo,
        &ConvertOptions {
            policy: Some(&p1_path),
            out: Some(&v2_dir),
            verify: Some(&digest_v1),
            ..Default::default()
        },
        &mut validate_turtle,
    )
    .is_err();
    if !stale_v2_rejected {
        return Err(CiOpsError::new(
            "refused",
            "v2 bundle unexpectedly passed verification against v1 digest",
        ));
    }

    fs::write(v1_dir.join("admission.json"), "{}")?;
    let tamper_rejected = convert::convert_workflows_with_validator(
        &repo,
        &ConvertOptions {
            policy: Some(&p1_path),
            out: Some(&v1_dir),
            verify: Some(&digest_v1),
            ..Default::default()
        },
        &mut validate_turtle,
    )
    .is_err();
    if !tamper_rejected {
        return Err(CiOpsError::new(
            "refused",
            "sample tamper check failed to reject modified admission.json",
        ));
    }

    let mut profiles_rendered: Vec<String> = plan_v1["profiles"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    profiles_rendered.sort();

    Ok(json!({
        "source_v1": plan_v1["source"],
        "source_v2": preview_v2["source"],
        "digest_v1": digest_v1,
        "digest_v2": digest_v2,
        "files_count": plan_v1["files"].as_array().unwrap().len(),
        "jobs_count": plan_v1["jobs"].as_array().unwrap().len(),
        "profiles_rendered": profiles_rendered,
        "missing": plan_v1["missing"],
        "canary_leaked": false,
        "rollback_v2_to_v1_verified": true,
        "tamper_rejected": tamper_rejected,
    }))
}

pub fn verify_sample_repo() -> CiResult<Value> {
    verify_sample_repo_with_validator(default_turtle_check)
}

/// Zero-gap rollback controller preserving branch protection and single-publisher lock.
pub struct RollbackRehearsal {
    expected_workflow_digests: BTreeMap<String, String>,
    native_required_check: String,
    original_required_checks: Vec<String>,
    expected_app_id: i64,
    active_leases: usize,
    remote_state: String,
    ambiguous_remote: bool,
    native_frozen: bool,
    native_writer_stopped: bool,
    reconciled: bool,
    workflows_restored: bool,
    original_checks_validated: bool,
    required_checks: Vec<String>,
    min_required_checks_seen: usize,
    publisher_lock_holder: String,
    uploaded_assets: BTreeSet<String>,
    published: bool,
    duplicate_publications: usize,
    duplicate_tags: usize,
    install_verified: bool,
    audit_log: Vec<Value>,
}

impl RollbackRehearsal {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        expected_workflow_digests: BTreeMap<String, String>,
        native_required_check: &str,
        original_required_checks: Vec<String>,
        expected_app_id: i64,
        active_leases: usize,
        remote_state: &str,
        ambiguous_remote: bool,
        already_uploaded: &[String],
    ) -> Self {
        let required_checks = vec![native_required_check.to_owned()];
        Self {
            expected_workflow_digests,
            native_required_check: native_required_check.to_owned(),
            original_required_checks,
            expected_app_id,
            active_leases,
            remote_state: remote_state.to_owned(),
            ambiguous_remote,
            native_frozen: false,
            native_writer_stopped: false,
            reconciled: false,
            workflows_restored: false,
            original_checks_validated: false,
            min_required_checks_seen: required_checks.len(),
            required_checks,
            publisher_lock_holder: "tix-ci".into(),
            uploaded_assets: already_uploaded.iter().cloned().collect(),
            published: false,
            duplicate_publications: 0,
            duplicate_tags: 0,
            install_verified: false,
            audit_log: Vec::new(),
        }
    }

    fn record(&mut self, step: &str) {
        self.min_required_checks_seen = self
            .min_required_checks_seen
            .min(self.required_checks.len());
        self.audit_log.push(json!({
            "step": step,
            "required_checks": self.required_checks,
            "publisher_lock_holder": self.publisher_lock_holder,
            "active_leases": self.active_leases,
            "native_frozen": self.native_frozen,
        }));
    }

    pub fn freeze_native(&mut self) {
        self.native_frozen = true;
        self.record("freeze_native");
    }

    pub fn drain_or_revoke_leases(&mut self, prove_writer_stopped: bool) -> CiResult<()> {
        if !self.native_frozen {
            return Err(CiOpsError::new(
                "rollback_refused",
                "freeze native dispatch before draining leases",
            ));
        }
        self.active_leases = 0;
        self.native_writer_stopped = prove_writer_stopped;
        self.record("drain_or_revoke_leases");
        Ok(())
    }

    pub fn reconcile_writes(
        &mut self,
        _tag_present: bool,
        _draft_present: bool,
        markers_match: bool,
    ) -> CiResult<()> {
        if !self.native_frozen {
            return Err(CiOpsError::new(
                "rollback_refused",
                "freeze native dispatch before reconciling writes",
            ));
        }
        if self.ambiguous_remote || !markers_match {
            return Err(CiOpsError::new(
                "rollback_escalation_required",
                "ambiguous remote write state; keep writes frozen and escalate",
            ));
        }
        self.reconciled = true;
        self.record("reconcile_writes");
        Ok(())
    }

    pub fn restore_actions_workflows(
        &mut self,
        actual_digests: &BTreeMap<String, String>,
    ) -> CiResult<()> {
        if !self.native_frozen {
            return Err(CiOpsError::new(
                "rollback_refused",
                "freeze native dispatch before restoring Actions workflows",
            ));
        }
        if actual_digests != &self.expected_workflow_digests {
            return Err(CiOpsError::new(
                "rollback_refused",
                "restored GitHub Actions workflow SHA-256 mismatch",
            ));
        }
        self.workflows_restored = true;
        self.record("restore_actions_workflows");
        Ok(())
    }

    pub fn add_original_required_checks(&mut self) -> CiResult<()> {
        if !self.workflows_restored {
            return Err(CiOpsError::new(
                "rollback_refused",
                "restore Actions workflows before adding original required checks",
            ));
        }
        for name in &self.original_required_checks {
            if !self.required_checks.contains(name) {
                self.required_checks.push(name.clone());
            }
        }
        self.record("add_original_required_checks");
        Ok(())
    }

    pub fn validate_original_app_checks(
        &mut self,
        observed: &[Value],
        expected_sha: &str,
    ) -> CiResult<()> {
        let mut by_name = BTreeMap::new();
        for row in observed {
            if let Some(n) = row.get("name").and_then(Value::as_str) {
                by_name.insert(n, row);
            }
        }
        for name in &self.original_required_checks {
            let row = by_name.get(name.as_str()).ok_or_else(|| {
                CiOpsError::new("rollback_refused", format!("missing original check {name}"))
            })?;
            if row["app_id"].as_i64() != Some(self.expected_app_id)
                || row["head_sha"].as_str() != Some(expected_sha)
                || row["status"].as_str() != Some("completed")
                || row["conclusion"].as_str() != Some("success")
            {
                return Err(CiOpsError::new(
                    "rollback_refused",
                    format!("original check {name} failed validation"),
                ));
            }
        }
        self.original_checks_validated = true;
        self.record("validate_original_app_checks");
        Ok(())
    }

    pub fn retire_native_required_check(&mut self) -> CiResult<()> {
        if !self.original_checks_validated {
            return Err(CiOpsError::new(
                "rollback_refused",
                "validate original App checks before retiring native requirement",
            ));
        }
        let remaining: Vec<String> = self
            .required_checks
            .iter()
            .filter(|c| c.as_str() != self.native_required_check)
            .cloned()
            .collect();
        if remaining.is_empty() {
            return Err(CiOpsError::new(
                "rollback_refused",
                "cannot retire native check when no replacement check is required",
            ));
        }
        self.required_checks = remaining;
        self.record("retire_native_required_check");
        Ok(())
    }

    pub fn transfer_publisher_lock(&mut self, new_holder: &str) -> CiResult<()> {
        if !self.native_frozen
            || self.active_leases != 0
            || !self.native_writer_stopped
            || !self.reconciled
        {
            return Err(CiOpsError::new(
                "rollback_refused",
                "preconditions not met for publisher lock transfer",
            ));
        }
        self.publisher_lock_holder = new_holder.to_owned();
        self.record("transfer_publisher_lock");
        Ok(())
    }

    pub fn resume_missing_release_work(
        &mut self,
        missing_assets: &[String],
        existing_tag_preserved: bool,
    ) -> CiResult<()> {
        if self.publisher_lock_holder != "github-actions" {
            return Err(CiOpsError::new(
                "rollback_refused",
                "github-actions must hold publisher lock before resuming",
            ));
        }
        if !existing_tag_preserved {
            self.duplicate_tags += 1;
            return Err(CiOpsError::new(
                "rollback_refused",
                "existing release tag was not preserved",
            ));
        }
        if self.published {
            self.duplicate_publications += 1;
            return Err(CiOpsError::new(
                "rollback_refused",
                "release already published",
            ));
        }
        let mut seen = BTreeSet::new();
        for asset in missing_assets {
            if self.uploaded_assets.contains(asset) || !seen.insert(asset.as_str()) {
                self.duplicate_publications += 1;
                return Err(CiOpsError::new(
                    "rollback_refused",
                    format!("asset {asset} was already uploaded"),
                ));
            }
        }
        for asset in missing_assets {
            self.uploaded_assets.insert(asset.clone());
        }
        self.published = true;
        self.record("resume_missing_release_work");
        Ok(())
    }

    pub fn verify_install(&mut self, ok: bool) -> CiResult<()> {
        if !ok {
            return Err(CiOpsError::new(
                "rollback_refused",
                "post-rollback install verification failed",
            ));
        }
        self.install_verified = true;
        self.record("verify_install");
        Ok(())
    }

    pub fn summary(&self) -> Value {
        let steps: Vec<&str> = self
            .audit_log
            .iter()
            .filter_map(|e| e["step"].as_str())
            .collect();
        json!({
            "min_required_checks_seen": self.min_required_checks_seen,
            "final_required_checks": self.required_checks,
            "publisher_lock_holder": self.publisher_lock_holder,
            "duplicate_publications": self.duplicate_publications,
            "duplicate_tags": self.duplicate_tags,
            "install_verified": self.install_verified,
            "steps_completed": steps,
            "remote_state": self.remote_state,
        })
    }
}

/// Run the deterministic zero-gap rollback rehearsal using an independent scratch restore.
pub fn rehearse_rollback(
    root: &Path,
    expected_sha: Option<&str>,
    missing_assets: Option<&[String]>,
    already_uploaded: &[String],
    remote_state: &str,
) -> CiResult<Value> {
    let root = fs::canonicalize(root)?;
    let root = root.as_path();
    let sha = match expected_sha {
        Some(s) => s.to_owned(),
        None => {
            let out = run_with_deadline(
                "git",
                &[
                    "-C".into(),
                    root.to_string_lossy().into_owned(),
                    "rev-parse".into(),
                    "HEAD".into(),
                ],
                &ProcessOptions {
                    timeout: Duration::from_secs(30),
                    ..Default::default()
                },
                None,
            )?;
            if out.status != 0 {
                return Err(CiOpsError::new("refused", "failed to resolve HEAD"));
            }
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        }
    };
    let default_missing = vec![
        "tix-x86_64-unknown-linux-gnu".to_owned(),
        "tix-agent-turn.zip".to_owned(),
    ];
    let missing = missing_assets.unwrap_or(&default_missing);

    let mut frozen_bytes = BTreeMap::new();
    let mut baseline_digests = BTreeMap::new();
    for rel in ORIGINAL_WORKFLOWS {
        let data = fs::read(root.join(rel))?;
        baseline_digests.insert(rel.to_owned(), sha256_hex(&data));
        frozen_bytes.insert(rel, data);
    }

    let tmp = tempfile::tempdir()?;
    for (rel, data) in &frozen_bytes {
        let dest = tmp.path().join(rel);
        fs::create_dir_all(dest.parent().unwrap())?;
        fs::write(&dest, data)?;
    }
    let mutated = tmp.path().join(ORIGINAL_WORKFLOWS[0]);
    let mut buf = frozen_bytes[ORIGINAL_WORKFLOWS[0]].clone();
    buf.extend_from_slice(b"\n# mutated\n");
    fs::write(&mutated, &buf)?;
    if sha256_hex(&fs::read(&mutated)?) == baseline_digests[ORIGINAL_WORKFLOWS[0]] {
        return Err(CiOpsError::new(
            "refused",
            "scratch mutation did not change digest",
        ));
    }
    fs::write(&mutated, &frozen_bytes[ORIGINAL_WORKFLOWS[0]])?;

    let mut restored_digests = BTreeMap::new();
    for rel in ORIGINAL_WORKFLOWS {
        restored_digests.insert(rel.to_owned(), sha256_hex(&fs::read(tmp.path().join(rel))?));
    }

    let mut r = RollbackRehearsal::new(
        baseline_digests,
        "Tix CI / phase-checks",
        vec!["smoke".into(), "preview".into()],
        15368,
        2,
        remote_state,
        false,
        already_uploaded,
    );
    r.freeze_native();
    r.drain_or_revoke_leases(true)?;
    r.reconcile_writes(true, true, true)?;
    r.restore_actions_workflows(&restored_digests)?;
    r.add_original_required_checks()?;
    r.validate_original_app_checks(
        &[
            json!({ "name": "smoke", "app_id": 15368, "head_sha": sha, "status": "completed", "conclusion": "success" }),
            json!({ "name": "preview", "app_id": 15368, "head_sha": sha, "status": "completed", "conclusion": "success" }),
        ],
        &sha,
    )?;
    r.retire_native_required_check()?;
    r.transfer_publisher_lock("github-actions")?;
    r.resume_missing_release_work(missing, true)?;
    r.verify_install(true)?;
    let mut summary = r.summary();
    summary["expected_sha"] = json!(sha);
    summary["missing_assets"] = json!(missing);
    Ok(summary)
}
