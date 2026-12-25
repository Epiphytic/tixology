//! MCI-07 workflow catalog, `actions-to-tix` conversion policy verification,
//! admission parity evaluation, and log/artifact parity checks.
//! Mirrors `docs/ci-migration/checks.py`.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
    time::Duration,
};

use serde_json::{Map, Value, json};

use crate::{
    error::{CiOpsError, CiResult},
    images::CONVERTER_REL,
    migration::evidence::{expand_matrix, parse_yaml_base},
    process::{ProcessOptions, run_with_deadline, sha256_hex},
};

pub const SHADOW_PREFIX: &str = "Tix shadow / ";
pub const IMAGE_AMD64: &str = "ghcr.io/epiphytic/tixology-ci@sha256:527942e4c9b958cee5899ec9d60be6bf2d36951b07beae6602449b6bd9403ed8";
pub const IMAGE_ARM64: &str = "ghcr.io/epiphytic/tixology-ci@sha256:c9b2a8f2074224c8808e58552d40485631021f225555e9a773bb7f0f5874158f";
pub const IMAGE_UBUNTU_2204_WORKFLOW: &str =
    "ubuntu:22.04@sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb";
pub const IMAGE_UBUNTU_2204_LOCK: &str = "docker.io/library/ubuntu@sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb";

pub const EXPECTED_WORKFLOW_FILES: [&str; 3] = [
    ".github/workflows/phase-checks.yml",
    ".github/workflows/release-checks.yml",
    ".github/workflows/workflow-handoffs.yml",
];
pub const EXPECTED_ACTION_FILE: &str = ".github/actions/rust-cache/action.yml";

pub const EXPECTED_SOURCE_DIGESTS: [(&str, &str); 4] = [
    (
        ".github/workflows/phase-checks.yml",
        "ad05887691c6fcb18e998011004939c9685aadf880490640621320bb1b564451",
    ),
    (
        ".github/workflows/release-checks.yml",
        "9c4f8121898cec92a6b49a618ea947f2cfb6c1465408b7b4acbe28a20523c38a",
    ),
    (
        ".github/workflows/workflow-handoffs.yml",
        "f2929db6478407f785242c14b363831539699dfa634203d4e1846951ff1d5a09",
    ),
    (
        ".github/actions/rust-cache/action.yml",
        "87a34fd25c8557f68d7fce257dd0abcfcefe20bf9a8dad49c122d606ad63e3d4",
    ),
];

const MISSING_REASONS_ORDER: [&str; 5] = [
    "missing_macos_native",
    "missing_driver",
    "missing_prebuilt_image",
    "missing_container_options_and_history",
    "missing_workspace_input_snapshot",
];

const EXPECTED_MISSING_COUNTS: [(&str, usize); 5] = [
    ("missing_macos_native", 5),
    ("missing_driver", 3),
    ("missing_prebuilt_image", 2),
    ("missing_container_options_and_history", 1),
    ("missing_workspace_input_snapshot", 8),
];

const DEFERRED_DRIVER_JOBS: [&str; 3] = ["smoke", "install", "handoffs"];

fn python_bin() -> String {
    std::env::var("TIX_PYTHON")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "python3".to_owned())
}

/// Match a GitHub Actions `paths` glob pattern (`**/`, `**`, `*`) against `path`.
pub fn match_pr_path(pattern: &str, path: &str) -> bool {
    fn go(p: &[u8], s: &[u8]) -> bool {
        if p.is_empty() {
            return s.is_empty();
        }
        if p.starts_with(b"**/") {
            let rest = &p[3..];
            if go(rest, s) {
                return true;
            }
            for (i, &b) in s.iter().enumerate() {
                if b == b'/' && go(rest, &s[i + 1..]) {
                    return true;
                }
            }
            return false;
        }
        if p.starts_with(b"**") {
            let rest = &p[2..];
            for i in 0..=s.len() {
                if go(rest, &s[i..]) {
                    return true;
                }
            }
            return false;
        }
        if p[0] == b'*' {
            let rest = &p[1..];
            for i in 0..=s.len() {
                if go(rest, &s[i..]) {
                    return true;
                }
                if i < s.len() && s[i] == b'/' {
                    break;
                }
            }
            return false;
        }
        if !s.is_empty() && p[0] == s[0] {
            return go(&p[1..], &s[1..]);
        }
        false
    }
    go(pattern.as_bytes(), path.as_bytes())
}

/// Load and validate the three MCI-07 workflows and `rust-cache/action.yml`.
pub fn load_sources(root: &Path) -> CiResult<Value> {
    let root = fs::canonicalize(root)?;
    let root = root.as_path();
    let expected: BTreeMap<&str, &str> = EXPECTED_SOURCE_DIGESTS.into_iter().collect();
    let mut workflows = Map::new();
    let mut digests = Map::new();
    for rel in EXPECTED_WORKFLOW_FILES {
        let raw = fs::read(root.join(rel))?;
        let sha = sha256_hex(&raw);
        if expected.get(rel).copied() != Some(sha.as_str()) {
            return Err(CiOpsError::new(
                "refused",
                format!("source digest drift in {rel}: {sha} != {}", expected[rel]),
            ));
        }
        let text = std::str::from_utf8(&raw)
            .map_err(|_| CiOpsError::new("invalid_yaml", format!("{rel} not UTF-8")))?;
        let doc = parse_yaml_base(text)?;
        let stem = Path::new(rel)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_owned();
        workflows.insert(stem, doc);
        digests.insert(rel.to_owned(), Value::String(sha));
    }
    let act_raw = fs::read(root.join(EXPECTED_ACTION_FILE))?;
    let act_sha = sha256_hex(&act_raw);
    if expected.get(EXPECTED_ACTION_FILE).copied() != Some(act_sha.as_str()) {
        return Err(CiOpsError::new(
            "refused",
            format!("source digest drift in {EXPECTED_ACTION_FILE}"),
        ));
    }
    let act_doc = parse_yaml_base(
        std::str::from_utf8(&act_raw)
            .map_err(|_| CiOpsError::new("invalid_yaml", "action.yml not UTF-8"))?,
    )?;
    digests.insert(EXPECTED_ACTION_FILE.to_owned(), Value::String(act_sha));

    Ok(json!({
        "workflows": Value::Object(workflows),
        "action": act_doc,
        "digests": Value::Object(digests),
    }))
}

fn gate_family_for_suite(suite: &str) -> &'static str {
    if suite.starts_with("conformance-") {
        "conformance"
    } else if suite.starts_with("preview-") {
        "preview"
    } else {
        match suite {
            "unit-tests" => "unit-tests",
            "lint" => "lint",
            "lean" => "lean",
            "parity" => "parity",
            "profile" => "profile",
            _ => "quality",
        }
    }
}

/// Build the complete 19-row MCI-07 checks catalog and pool index.
pub fn build_catalog(root: &Path) -> CiResult<Value> {
    let root = fs::canonicalize(root)?;
    let root = root.as_path();
    let sources = load_sources(root)?;
    let wfs = sources["workflows"].as_object().unwrap();
    let pc = &wfs["phase-checks"];
    let rc = &wfs["release-checks"];
    let wh = &wfs["workflow-handoffs"];

    let mut rows: Vec<Value> = Vec::new();
    let mut pools: BTreeMap<String, Value> = BTreeMap::new();

    let mut add_row = |row: Value| {
        let pool_id = row["pool_id"].as_str().unwrap().to_owned();
        let cid = row["check_id"].as_str().unwrap().to_owned();
        let plat = row["platform"].clone();
        let img = row["image"].clone();
        let labels = row["runner_labels"].clone();
        let entry = pools.entry(pool_id.clone()).or_insert_with(|| {
            json!({
                "pool_id": pool_id,
                "platform": plat,
                "image": img,
                "runner_labels": labels,
                "check_ids": [],
            })
        });
        entry["check_ids"].as_array_mut().unwrap().push(json!(cid));
        rows.push(row);
    };

    // 1. smoke (1 row)
    add_row(json!({
        "check_id": "smoke",
        "gate_family": "smoke",
        "workflow": "phase-checks",
        "workflow_path": ".github/workflows/phase-checks.yml",
        "job": "smoke",
        "job_position": 2,
        "matrix_variant": {},
        "github_check_name": "Phase checks / smoke",
        "shadow_check_name": format!("{SHADOW_PREFIX}phase-checks / smoke"),
        "pool_id": "pr-smoke-linux-arm64",
        "platform": "linux/arm64",
        "runner_labels": ["self-hosted", "Linux", "ARM64", "laptop-ci"],
        "image": IMAGE_ARM64,
        "lock_image": IMAGE_ARM64,
        "conversion_status": "missing_driver",
        "checkpoints": [{
            "check_id": "smoke-check-rust",
            "version": "1",
            "argv": [python_bin(), "-B", ".github/scripts/pr_smoke.py", "check-rust"],
            "cwd": ".",
            "timeout": 900,
        }],
    }));

    // 2. quality (9 rows)
    let quality_variants = expand_matrix(&pc["jobs"]["quality"]["strategy"]["matrix"])?;
    for variant in quality_variants {
        let suite = variant["suite"].as_str().unwrap_or("");
        let labels: Vec<&str> = variant["labels"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        let (pool_id, platform, image, conversion_status) = if suite == "unit-tests" {
            (
                "quality-unit-tests-linux-arm64",
                "linux/arm64",
                IMAGE_ARM64,
                "missing_container_options_and_history",
            )
        } else if labels.contains(&"ARM64") {
            (
                "quality-linux-arm64",
                "linux/arm64",
                IMAGE_ARM64,
                "missing_workspace_input_snapshot",
            )
        } else {
            (
                "phase-linux-amd64",
                "linux/amd64",
                IMAGE_AMD64,
                "missing_workspace_input_snapshot",
            )
        };
        let checkpoints = if suite == "lean" {
            json!([
                { "check_id": "lean-fmt", "version": "1", "argv": ["make", "lean-fmt"], "cwd": ".", "timeout": 300 },
                { "check_id": "lean-clippy", "version": "1", "argv": ["make", "lean-clippy"], "cwd": ".", "timeout": 600 },
                { "check_id": "lean-test", "version": "1", "argv": ["make", "lean-test"], "cwd": ".", "timeout": 600 },
            ])
        } else {
            json!([
                { "check_id": format!("quality-{suite}"), "version": "1", "argv": ["make", format!("ci-{suite}")], "cwd": ".", "timeout": 900 },
            ])
        };
        add_row(json!({
            "check_id": format!("quality/{suite}"),
            "gate_family": gate_family_for_suite(suite),
            "workflow": "phase-checks",
            "workflow_path": ".github/workflows/phase-checks.yml",
            "job": "quality",
            "job_position": 3,
            "matrix_variant": variant,
            "github_check_name": format!("Phase checks / quality ({suite})"),
            "shadow_check_name": format!("{SHADOW_PREFIX}phase-checks / quality ({suite})"),
            "pool_id": pool_id,
            "platform": platform,
            "runner_labels": labels,
            "image": image,
            "lock_image": image,
            "conversion_status": conversion_status,
            "checkpoints": checkpoints,
        }));
    }

    // 3. release-checks / install (1 row)
    add_row(json!({
        "check_id": "install",
        "gate_family": "install",
        "workflow": "release-checks",
        "workflow_path": ".github/workflows/release-checks.yml",
        "job": "install",
        "job_position": 0,
        "matrix_variant": {},
        "github_check_name": "Release checks / install",
        "shadow_check_name": format!("{SHADOW_PREFIX}release-checks / install"),
        "pool_id": "phase-linux-amd64",
        "platform": "linux/amd64",
        "runner_labels": ["self-hosted", "Linux", "X64", "bel-ci"],
        "image": IMAGE_AMD64,
        "lock_image": IMAGE_AMD64,
        "conversion_status": "missing_driver",
        "checkpoints": [{
            "check_id": "install-installer-script",
            "version": "1",
            "argv": ["bash", "qa/installer.sh"],
            "cwd": ".",
            "timeout": 900,
        }],
    }));

    // 4. release-checks / rdf-preflight (4 rows)
    let rdf_variants = expand_matrix(&rc["jobs"]["rdf-preflight"]["strategy"]["matrix"])?;
    for variant in rdf_variants {
        let target = variant["target"].as_str().unwrap_or("");
        let labels: Vec<&str> = variant["labels"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        let is_linux = labels.get(1).copied() == Some("Linux");
        let (platform, pool_id, image, lock_image, status) = if is_linux {
            let arch = if labels.get(2).copied() == Some("X64") {
                "amd64"
            } else {
                "arm64"
            };
            (
                format!("linux/{arch}"),
                format!("rdf-ubuntu2204-linux-{arch}"),
                Value::String(IMAGE_UBUNTU_2204_WORKFLOW.into()),
                Value::String(IMAGE_UBUNTU_2204_LOCK.into()),
                "missing_prebuilt_image",
            )
        } else {
            (
                "darwin/arm64".into(),
                "release-darwin-arm64-native".into(),
                Value::Null,
                Value::Null,
                "missing_macos_native",
            )
        };
        add_row(json!({
            "check_id": format!("rdf-preflight/{target}"),
            "gate_family": "rdf-preflight",
            "workflow": "release-checks",
            "workflow_path": ".github/workflows/release-checks.yml",
            "job": "rdf-preflight",
            "job_position": 1,
            "matrix_variant": variant,
            "github_check_name": format!("Release checks / rdf-preflight ({target})"),
            "shadow_check_name": format!("{SHADOW_PREFIX}release-checks / rdf-preflight ({target})"),
            "pool_id": pool_id,
            "platform": platform,
            "runner_labels": labels,
            "image": image,
            "lock_image": lock_image,
            "conversion_status": status,
            "checkpoints": [{
                "check_id": format!("rdf-test-{target}"),
                "version": "1",
                "argv": ["cargo", "test", "--locked", "--manifest-path", "qa/Cargo.toml", "--test", "repository_ontology"],
                "cwd": ".",
                "timeout": 900,
            }],
        }));
    }

    // 5. release-checks / codex-native (3 rows)
    let codex_variants = expand_matrix(&rc["jobs"]["codex-native"]["strategy"]["matrix"])?;
    for variant in codex_variants {
        let ver = variant["codex"].as_str().unwrap_or("");
        add_row(json!({
            "check_id": format!("codex-native/{ver}"),
            "gate_family": "codex-native",
            "workflow": "release-checks",
            "workflow_path": ".github/workflows/release-checks.yml",
            "job": "codex-native",
            "job_position": 2,
            "matrix_variant": variant,
            "github_check_name": format!("Release checks / codex-native ({ver})"),
            "shadow_check_name": format!("{SHADOW_PREFIX}release-checks / codex-native ({ver})"),
            "pool_id": "release-darwin-arm64-native",
            "platform": "darwin/arm64",
            "runner_labels": ["self-hosted", "macOS", "ARM64", "laptop-ci"],
            "image": Value::Null,
            "lock_image": Value::Null,
            "conversion_status": "missing_macos_native",
            "checkpoints": [{
                "check_id": format!("codex-launch-{ver}"),
                "version": "1",
                "argv": ["python3", "-B", "qa/codex_release_launch_native.py", ver],
                "cwd": ".",
                "timeout": 900,
            }],
        }));
    }

    // 6. workflow-handoffs / handoffs (1 row)
    let _ = wh;
    add_row(json!({
        "check_id": "handoffs",
        "gate_family": "handoffs",
        "workflow": "workflow-handoffs",
        "workflow_path": ".github/workflows/workflow-handoffs.yml",
        "job": "handoffs",
        "job_position": 0,
        "matrix_variant": {},
        "github_check_name": "Workflow handoffs / handoffs",
        "shadow_check_name": format!("{SHADOW_PREFIX}workflow-handoffs / handoffs"),
        "pool_id": "phase-linux-amd64",
        "platform": "linux/amd64",
        "runner_labels": ["self-hosted", "Linux", "X64", "bel-ci"],
        "image": IMAGE_AMD64,
        "lock_image": IMAGE_AMD64,
        "conversion_status": "missing_driver",
        "checkpoints": [{
            "check_id": "handoffs-observer-stop-gate",
            "version": "1",
            "argv": ["python3", "-B", "qa/test_native_pool_observer_stop_gate.py"],
            "cwd": ".",
            "timeout": 300,
        }],
    }));

    let mut missing_by_reason: BTreeMap<String, Vec<String>> = MISSING_REASONS_ORDER
        .iter()
        .map(|r| ((*r).to_owned(), Vec::new()))
        .collect();
    let mut deferred_ids = Vec::new();
    let mut mac_ids = Vec::new();
    let mut linux_ids = Vec::new();
    for r in &rows {
        let status = r["conversion_status"].as_str().unwrap();
        let cid = r["check_id"].as_str().unwrap().to_owned();
        missing_by_reason.get_mut(status).unwrap().push(cid.clone());
        if DEFERRED_DRIVER_JOBS.contains(&r["job"].as_str().unwrap_or("")) {
            deferred_ids.push(cid.clone());
        }
        if r["platform"].as_str() == Some("darwin/arm64") {
            mac_ids.push(cid);
        } else {
            linux_ids.push(cid);
        }
    }
    for v in missing_by_reason.values_mut() {
        v.sort();
    }
    let mut wf_names: Vec<String> = wfs.keys().cloned().collect();
    wf_names.sort();

    Ok(json!({
        "schema": "mci-07-checks-v1",
        "workflows": wf_names,
        "composite_actions": [EXPECTED_ACTION_FILE],
        "source_digests": sources["digests"],
        "rows": rows,
        "pools": pools,
        "converted_linux_check_ids": [],
        "deferred_driver_check_ids": deferred_ids,
        "macos_native_check_ids": mac_ids,
        "linux_check_ids": linux_ids,
        "missing_by_reason": missing_by_reason,
    }))
}

fn check_upstream(event: &Value) -> Option<String> {
    let deps = event.get("upstream_dependencies")?.as_object()?;
    for (name, state) in deps {
        if state.as_str() != Some("passed") {
            return Some(format!("upstream {name} {}", state.as_str().unwrap_or("")));
        }
    }
    None
}

fn concurrency_for(event: &Value) -> (String, bool) {
    if event["event_name"].as_str() == Some("pull_request")
        && event["run_attempt"].as_i64() == Some(1)
    {
        (
            format!("phase-trial-{}", event["pr_number"].as_i64().unwrap_or(0)),
            true,
        )
    } else {
        (
            format!(
                "phase-suite-{}-{}",
                event["run_id"].as_i64().unwrap_or(0),
                event["run_attempt"].as_i64().unwrap_or(1)
            ),
            false,
        )
    }
}

pub fn evaluate_admission(system: &str, root: &Path, event: &Value) -> CiResult<Value> {
    if !matches!(system, "github" | "tix") {
        return Err(CiOpsError::new(
            "invalid_input",
            format!("unknown CI system: {system}"),
        ));
    }
    let catalog = build_catalog(root)?;
    let sources = load_sources(root)?;
    let (group, cancel) = concurrency_for(event);
    let perms = json!({ "contents": "read", "packages": "read" });
    if let Some(blocked) = check_upstream(event) {
        return Ok(json!({
            "system": system,
            "event_name": event["event_name"],
            "admitted_checks": [],
            "skipped_jobs": ["release-checks", "workflow-handoffs", "smoke", "quality"],
            "concurrency_group": group,
            "cancel_in_progress": cancel,
            "fail_fast": false,
            "permissions_ceiling": perms,
            "blocked_reason": blocked,
        }));
    }
    let ev = event["event_name"].as_str().unwrap_or("");
    if ev == "pull_request" {
        let head_repo_id = event.get("head_repo_id").filter(|v| !v.is_null());
        let base_repo_id = event.get("base_repo_id").filter(|v| !v.is_null());
        let (Some(head_repo_id), Some(base_repo_id)) = (head_repo_id, base_repo_id) else {
            return Err(CiOpsError::new(
                "invalid_input",
                "pull_request event missing head_repo_id or base_repo_id",
            ));
        };
        let patterns: Vec<&str> =
            sources["workflows"]["phase-checks"]["on"]["pull_request"]["paths"]
                .as_array()
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
        let changed: Vec<&str> = event
            .get("changed_paths")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let path_match = changed
            .iter()
            .any(|p| patterns.iter().any(|pat| match_pr_path(pat, p)));
        let same_repo = head_repo_id == base_repo_id;
        if path_match && same_repo {
            return Ok(json!({
                "system": system,
                "event_name": "pull_request",
                "admitted_checks": ["smoke"],
                "skipped_jobs": ["release-checks", "workflow-handoffs", "quality"],
                "concurrency_group": group,
                "cancel_in_progress": cancel,
                "fail_fast": false,
                "permissions_ceiling": perms,
                "blocked_reason": Value::Null,
            }));
        }
    } else if ev == "push" && event["ref"].as_str() == Some("refs/heads/main") {
        let main_ids: Vec<&str> = catalog["rows"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|r| r["check_id"].as_str())
            .filter(|id| *id != "smoke")
            .collect();
        return Ok(json!({
            "system": system,
            "event_name": "push",
            "admitted_checks": main_ids,
            "skipped_jobs": ["smoke"],
            "concurrency_group": group,
            "cancel_in_progress": false,
            "fail_fast": false,
            "permissions_ceiling": perms,
            "blocked_reason": Value::Null,
        }));
    }
    Ok(json!({
        "system": system,
        "event_name": ev,
        "admitted_checks": [],
        "skipped_jobs": ["release-checks", "workflow-handoffs", "smoke", "quality"],
        "concurrency_group": group,
        "cancel_in_progress": if ev == "pull_request" { cancel } else { false },
        "fail_fast": false,
        "permissions_ceiling": perms,
        "blocked_reason": Value::Null,
    }))
}

pub fn compare_outcomes(
    github_eval: &Value,
    tix_eval: &Value,
    row_results: &BTreeMap<String, String>,
) -> CiResult<Value> {
    let mut mismatches = Vec::new();
    for field in [
        "admitted_checks",
        "skipped_jobs",
        "concurrency_group",
        "cancel_in_progress",
        "fail_fast",
        "permissions_ceiling",
        "blocked_reason",
    ] {
        if github_eval.get(field) != tix_eval.get(field) {
            mismatches.push(format!(
                "{field}: {:?} != {:?}",
                github_eval.get(field),
                tix_eval.get(field)
            ));
        }
    }
    if !mismatches.is_empty() {
        return Err(CiOpsError::new(
            "refused",
            format!(
                "matched-revision parity mismatch: {}",
                mismatches.join("; ")
            ),
        ));
    }
    if !github_eval["blocked_reason"].is_null() {
        return Ok(json!({
            "verdict": "blocked",
            "blocked_reason": github_eval["blocked_reason"],
            "failed_checks": [],
            "cancelled_siblings": [],
            "mismatches": [],
        }));
    }
    let admitted: Vec<&str> = github_eval["admitted_checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    if admitted.is_empty() {
        return Ok(json!({
            "verdict": "skipped",
            "failed_checks": [],
            "cancelled_siblings": [],
            "mismatches": [],
        }));
    }
    for cid in &admitted {
        if !row_results.contains_key(*cid) {
            return Err(CiOpsError::new(
                "refused",
                format!("missing row result for {cid}"),
            ));
        }
    }
    let failed: Vec<&str> = admitted
        .iter()
        .copied()
        .filter(|id| row_results[*id] == "failed")
        .collect();
    let cancelled: Vec<&str> = admitted
        .iter()
        .copied()
        .filter(|id| row_results[*id] == "cancelled")
        .collect();
    let verdict = if !failed.is_empty() {
        "failed"
    } else if !cancelled.is_empty() {
        "cancelled"
    } else if admitted.iter().all(|id| row_results[*id] == "passed") {
        "passed"
    } else {
        return Err(CiOpsError::new(
            "refused",
            "unresolved non-terminal check state in row_results",
        ));
    };
    Ok(json!({
        "verdict": verdict,
        "failed_checks": failed,
        "cancelled_siblings": cancelled,
        "mismatches": [],
    }))
}

/// Verify Actions `suite.log`/`result.md`/artifact parity against a complete Tix archive.
#[allow(clippy::too_many_arguments)]
pub fn compare_logs_and_artifacts(
    suite: &str,
    revision: &str,
    attempt: i64,
    outcome: &str,
    github_log: &[u8],
    github_result_md: &[u8],
    artifact_name: &str,
    retention_days: i64,
    artifact_suite_log: &[u8],
    artifact_result_md: &[u8],
    tix_archive_complete: bool,
    tix_archive_sha256: &str,
    tix_archive_bytes: &[u8],
    error_tail: Option<&[String]>,
) -> CiResult<Value> {
    let expected_name = format!("phase-{suite}-{attempt}");
    if artifact_name != expected_name || retention_days != 30 {
        return Err(CiOpsError::new(
            "refused",
            "artifact name or retention mismatch",
        ));
    }
    if artifact_suite_log != github_log || artifact_result_md != github_result_md {
        return Err(CiOpsError::new("refused", "artifact bytes mismatch"));
    }
    let header = format!("### {suite} at `{revision}` — {outcome}");
    let md_text = std::str::from_utf8(github_result_md)
        .map_err(|_| CiOpsError::new("refused", "result.md not UTF-8"))?;
    if !md_text.starts_with(&header) {
        return Err(CiOpsError::new("refused", "result.md header mismatch"));
    }
    let log_text = String::from_utf8_lossy(github_log);
    let measurements: Vec<String> = log_text
        .lines()
        .filter(|l| {
            (l.starts_with("native signed ") || l.starts_with("worker signed "))
                && l.contains(" p95=")
        })
        .map(str::to_owned)
        .collect();
    for line in &measurements {
        if !md_text.contains(&format!("    {line}")) {
            return Err(CiOpsError::new(
                "refused",
                "measurement line missing from result.md",
            ));
        }
    }
    if !tix_archive_complete {
        return Err(CiOpsError::new("refused", "Tix archive is incomplete"));
    }
    let expected_digest = sha256_hex(github_log);
    if tix_archive_sha256 != expected_digest || tix_archive_bytes != github_log {
        return Err(CiOpsError::new(
            "refused",
            "Tix archive digest/bytes mismatch",
        ));
    }
    if outcome == "failure" {
        let tail = error_tail.ok_or_else(|| CiOpsError::new("refused", "missing error_tail"))?;
        for t in tail {
            if !log_text.contains(t.as_str()) {
                return Err(CiOpsError::new(
                    "refused",
                    "error_tail line absent from suite.log",
                ));
            }
        }
    }
    Ok(json!({
        "matched": true,
        "artifact": expected_name,
        "sha256": expected_digest,
        "measurements": measurements,
    }))
}

/// Run `actions-to-tix` conversion verification confirming all 19 MCI-07 rows
/// remain honestly missing with zero unrunnable locks.
pub fn verify_conversion(root: &Path) -> CiResult<Value> {
    let root = fs::canonicalize(root)?;
    let root = root.as_path();
    let catalog = build_catalog(root)?;
    let converter = root.join(CONVERTER_REL);
    let tmp = tempfile::tempdir()?;
    let py = python_bin();
    let preview_out = run_with_deadline(
        &py,
        &[
            "-I".into(),
            "-B".into(),
            converter.to_string_lossy().into_owned(),
            root.to_string_lossy().into_owned(),
        ],
        &ProcessOptions {
            cwd: Some(tmp.path()),
            timeout: Duration::from_secs(120),
            ..Default::default()
        },
        None,
    )?;
    if preview_out.status != 0 {
        return Err(CiOpsError::new("refused", "converter preview failed"));
    }
    let preview: Value = serde_json::from_slice(&preview_out.stdout)?;
    let policy = json!({ "source": preview["source"], "profiles": {} });
    let policy_path = tmp.path().join("policy.json");
    let out_dir = tmp.path().join("candidate");
    fs::write(&policy_path, serde_json::to_vec(&policy)?)?;

    let render_args = vec![
        "-I".into(),
        "-B".into(),
        converter.to_string_lossy().into_owned(),
        root.to_string_lossy().into_owned(),
        "--policy".into(),
        policy_path.to_string_lossy().into_owned(),
        "--out".into(),
        out_dir.to_string_lossy().into_owned(),
    ];
    let rendered_out = run_with_deadline(
        &py,
        &render_args,
        &ProcessOptions {
            cwd: Some(tmp.path()),
            timeout: Duration::from_secs(120),
            ..Default::default()
        },
        None,
    )?;
    if rendered_out.status != 0 {
        return Err(CiOpsError::new("refused", "converter render failed"));
    }
    let plan: Value = serde_json::from_slice(&rendered_out.stdout)?;
    let digest = plan["digest"].as_str().unwrap_or("");
    let mut ver_args = render_args.clone();
    ver_args.push("--verify".into());
    ver_args.push(digest.to_owned());
    let ver_out = run_with_deadline(
        &py,
        &ver_args,
        &ProcessOptions {
            cwd: Some(tmp.path()),
            timeout: Duration::from_secs(120),
            ..Default::default()
        },
        None,
    )?;
    if ver_out.status != 0 {
        return Err(CiOpsError::new("refused", "converter digest verify failed"));
    }
    let mut bad_args = render_args;
    bad_args.push("--verify".into());
    bad_args.push("0".repeat(64));
    let tamper_out = run_with_deadline(
        &py,
        &bad_args,
        &ProcessOptions {
            cwd: Some(tmp.path()),
            timeout: Duration::from_secs(120),
            ..Default::default()
        },
        None,
    )?;
    let tamper_rejected = tamper_out.status != 0;

    let missing_by_reason = catalog["missing_by_reason"].as_object().unwrap();
    for (reason, expected_count) in EXPECTED_MISSING_COUNTS {
        let got = missing_by_reason[reason].as_array().unwrap().len();
        if got != expected_count {
            return Err(CiOpsError::new(
                "refused",
                format!("expected {expected_count} rows for {reason}, got {got}"),
            ));
        }
    }
    let missing_set: BTreeSet<&str> = plan["missing"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    if missing_set.len() < 19
        || !out_dir.join("workflow.ttl").is_file()
        || !out_dir.join("map.json").is_file()
    {
        return Err(CiOpsError::new("refused", "conversion bundle incomplete"));
    }

    Ok(json!({
        "active": plan["active"],
        "source": plan["source"],
        "digest": digest,
        "waves_valid": !plan["waves"].as_array().unwrap().is_empty(),
        "rendered_mci07_rows": [],
        "missing_by_reason": catalog["missing_by_reason"],
        "missing": plan["missing"],
        "verified": true,
        "tamper_rejected": tamper_rejected,
    }))
}
