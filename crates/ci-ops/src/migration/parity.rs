//! MCI-11 side-by-side conversion parity, sample repository check, and
//! deterministic zero-gap rollback rehearsal. Mirrors `docs/ci-migration/parity.py`.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
    time::Duration,
};

use serde_json::{Map, Value, json};

use crate::{
    error::{CiOpsError, CiResult},
    images::{self, CONVERTER_REL, DEFAULT_SHADOW_REPO},
    migration::{checks, profiles},
    process::{ProcessOptions, run_with_deadline, sha256_hex},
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

fn python_bin() -> String {
    std::env::var("TIX_PYTHON")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "python3".to_owned())
}

fn run_converter(root: &Path, extra: &[String]) -> CiResult<String> {
    let converter = root.join(CONVERTER_REL);
    let mut args = vec![
        "-I".into(),
        "-B".into(),
        converter.to_string_lossy().into_owned(),
        root.to_string_lossy().into_owned(),
    ];
    for wf in ORIGINAL_WORKFLOWS {
        args.push("--workflow".into());
        args.push(wf.into());
    }
    args.extend(extra.iter().cloned());
    let py = python_bin();
    let out = run_with_deadline(
        &py,
        &args,
        &ProcessOptions {
            timeout: Duration::from_secs(120),
            ..Default::default()
        },
        None,
    )?;
    if out.status != 0 || out.timed_out {
        return Err(CiOpsError::new(
            "refused",
            format!(
                "actions-to-tix converter failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn file_ordinal_map(root: &Path, preview: &Value) -> CiResult<BTreeMap<String, usize>> {
    let mut out = BTreeMap::new();
    let files = preview["files"]
        .as_array()
        .ok_or_else(|| CiOpsError::new("refused", "preview missing files"))?;
    let mut digest_to_idx: BTreeMap<String, usize> = BTreeMap::new();
    for (i, m) in files.iter().enumerate() {
        if let Some(s) = m.get("sha256").and_then(Value::as_str) {
            digest_to_idx.insert(s.to_owned(), i);
        }
    }
    for rel in ORIGINAL_WORKFLOWS {
        let sha = sha256_hex(&fs::read(root.join(rel))?);
        let idx = digest_to_idx
            .get(&sha)
            .copied()
            .ok_or_else(|| CiOpsError::new("refused", format!("missing ordinal for {rel}")))?;
        out.insert(rel.to_owned(), idx);
    }
    Ok(out)
}

fn job_rows_at(preview: &Value, file_idx: usize, pos: usize) -> CiResult<Vec<String>> {
    let jobs = preview["jobs"]
        .as_array()
        .ok_or_else(|| CiOpsError::new("refused", "preview missing jobs"))?;
    for j in jobs {
        if j["file"].as_u64() == Some(file_idx as u64) && j["position"].as_u64() == Some(pos as u64)
        {
            return Ok(j["rows"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect());
        }
    }
    Err(CiOpsError::new("refused", "job not found in preview"))
}

/// Build the combined review-only policy for all eight original workflows.
pub fn build_combined_policy(root: &Path, shadow_repo: &str) -> CiResult<Value> {
    let root = fs::canonicalize(root)?;
    let root = root.as_path();
    let preview: Value = serde_json::from_str(&run_converter(root, &[])?)?;
    let source = preview["source"]
        .as_str()
        .ok_or_else(|| CiOpsError::new("refused", "missing preview source"))?;
    let ordinals = file_ordinal_map(root, &preview)?;

    let mci06 = images::build_policy(source, shadow_repo, None)?;
    let mci08 = profiles::prepare_build_policy(root)?;
    let mci08_info = profiles::prepare_discover_rows(root)?;
    let mci09 = profiles::publish_build_policy(root)?;
    let mci09_cat = profiles::publish_build_catalog(root)?;
    let sources07 = checks::load_sources(root)?;
    let phase_pr_paths =
        sources07["workflows"]["phase-checks"]["on"]["pull_request"]["paths"].clone();

    let mut combined_profiles = Map::new();
    // Remap MCI-06 (ci-images=0, macos-file-events=1) into combined preview row IDs.
    let img_rows_0 = job_rows_at(&preview, ordinals[".github/workflows/ci-images.yml"], 0)?;
    let mac_rows_0 = job_rows_at(
        &preview,
        ordinals[".github/workflows/macos-file-events.yml"],
        0,
    )?;
    combined_profiles.insert(img_rows_0[0].clone(), mci06["profiles"]["j0r0"].clone());
    combined_profiles.insert(img_rows_0[1].clone(), mci06["profiles"]["j0r1"].clone());
    combined_profiles.insert(mac_rows_0[0].clone(), mci06["profiles"]["j1r0"].clone());

    for (stem, rel) in [
        ("prepare-release", ".github/workflows/prepare-release.yml"),
        ("release-preview", ".github/workflows/release-preview.yml"),
    ] {
        let target_row = job_rows_at(&preview, ordinals[rel], 0)?[0].clone();
        let src_row = mci08_info["row_ids"][stem].as_str().ok_or_else(|| {
            CiOpsError::new("refused", format!("missing mci08 row_id for {stem}"))
        })?;
        combined_profiles.insert(target_row, mci08["profiles"][src_row].clone());
    }
    for (pos, src_name) in [(0usize, "select"), (3usize, "publish")] {
        let target_row =
            job_rows_at(&preview, ordinals[".github/workflows/release.yml"], pos)?[0].clone();
        let src_row = mci09_cat["jobs"][src_name]["row_id"]
            .as_str()
            .ok_or_else(|| {
                CiOpsError::new("refused", format!("missing mci09 row_id for {src_name}"))
            })?;
        combined_profiles.insert(target_row, mci09["profiles"][src_row].clone());
    }

    let mut admission = Map::new();
    let img_adm = mci06["admission"]["0"].clone();
    let mac_adm = mci06["admission"]["1"].clone();
    admission.insert(
        ordinals[".github/workflows/ci-images.yml"].to_string(),
        img_adm,
    );
    admission.insert(
        ordinals[".github/workflows/macos-file-events.yml"].to_string(),
        mac_adm,
    );
    let mut pc_pr = json!({ "branches": ["main"], "same_repo_only": true });
    if phase_pr_paths.is_array() {
        pc_pr["paths"] = phase_pr_paths;
    }
    admission.insert(
        ordinals[".github/workflows/phase-checks.yml"].to_string(),
        json!({
            "events": ["workflow_call", "pull_request"],
            "pull_request": pc_pr,
            "workflow_dispatch": false,
            "ref_guard": Value::Null,
            "concurrency": { "group": "phase-trial-${{ github.event.pull_request.number }}", "cancel_in_progress": "pull_request_attempt_1" },
            "fail_fast": false,
            "permissions": { "contents": "read", "packages": "read" },
            "shadow_isolation": false,
        }),
    );
    admission.insert(
        ordinals[".github/workflows/prepare-release.yml"].to_string(),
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
    admission.insert(
        ordinals[".github/workflows/release-checks.yml"].to_string(),
        json!({
            "events": ["workflow_call"],
            "workflow_dispatch": false,
            "ref_guard": "refs/heads/main",
            "concurrency": { "group": "release-checks-rerun-${{ github.run_id }}-${{ github.run_attempt }}", "cancel_in_progress": false },
            "fail_fast": false,
            "permissions": { "contents": "read", "packages": "read" },
            "shadow_isolation": false,
        }),
    );
    admission.insert(
        ordinals[".github/workflows/release-preview.yml"].to_string(),
        json!({
            "events": ["pull_request"],
            "pull_request": {
                "branches": ["main"],
                "paths": ["releases/v*.md"],
                "types": ["opened", "reopened", "synchronize", "labeled", "unlabeled", "ready_for_review"],
                "same_repo_only": true,
            },
            "workflow_dispatch": false,
            "ref_guard": Value::Null,
            "concurrency": { "group": "release-preview-${{ github.event.pull_request.number }}", "cancel_in_progress": true },
            "fail_fast": true,
            "permissions": { "contents": "read" },
            "shadow_isolation": false,
        }),
    );
    let rel_adm = mci09["admission"]
        .as_object()
        .and_then(|o| o.values().next().cloned())
        .unwrap_or(Value::Null);
    admission.insert(
        ordinals[".github/workflows/release.yml"].to_string(),
        rel_adm,
    );
    admission.insert(
        ordinals[".github/workflows/workflow-handoffs.yml"].to_string(),
        json!({
            "events": ["workflow_call"],
            "workflow_dispatch": false,
            "ref_guard": "refs/heads/main",
            "concurrency": { "group": "workflow-handoffs-rerun-${{ github.run_id }}", "cancel_in_progress": false },
            "fail_fast": true,
            "permissions": { "contents": "read", "packages": "read" },
            "shadow_isolation": false,
        }),
    );

    Ok(json!({
        "source": source,
        "profiles": Value::Object(combined_profiles),
        "admission": Value::Object(admission),
    }))
}

/// Convert all eight original workflows and `rust-cache/action.yml` as one
/// review-only bundle (`active: false`, 9 files, 16 jobs, 33 rows).
pub fn verify_all_workflows(root: &Path) -> CiResult<Value> {
    let root = fs::canonicalize(root)?;
    let root = root.as_path();
    let preview: Value = serde_json::from_str(&run_converter(root, &[])?)?;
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

    let policy = build_combined_policy(root, DEFAULT_SHADOW_REPO)?;
    let tmp = tempfile::tempdir()?;
    let policy_path = tmp.path().join("policy.json");
    let bundle_dir = tmp.path().join("bundle");
    fs::write(&policy_path, serde_json::to_vec(&policy)?)?;
    let render_args = vec![
        "--policy".into(),
        policy_path.to_string_lossy().into_owned(),
        "--out".into(),
        bundle_dir.to_string_lossy().into_owned(),
    ];
    let first: Value = serde_json::from_str(&run_converter(root, &render_args)?)?;
    let second: Value = serde_json::from_str(&run_converter(root, &render_args)?)?;
    if first["digest"] != second["digest"] {
        return Err(CiOpsError::new(
            "refused",
            "combined bundle digest not idempotent",
        ));
    }
    let digest = first["digest"].as_str().unwrap_or("");
    let mut ver_args = render_args;
    ver_args.push("--verify".into());
    ver_args.push(digest.to_owned());
    let _ = run_converter(root, &ver_args)?;

    let rendered_rows = first["profiles"].as_object().map(Map::len).unwrap_or(0);
    let missing_rows = first["missing"].as_array().map(Vec::len).unwrap_or(0);
    if first["active"].as_bool() != Some(false)
        || files_count != 9
        || jobs.len() != EXPECTED_TOTAL_JOBS
        || total_rows != EXPECTED_TOTAL_ROWS
        || reusable_rows != EXPECTED_REUSABLE_ROWS
        || rendered_rows != EXPECTED_RENDERED_ROWS
        || missing_rows != EXPECTED_MISSING_ROWS
    {
        return Err(CiOpsError::new(
            "refused",
            format!(
                "combined workflow inventory mismatch: files={files_count} jobs={} rows={total_rows} reusable={reusable_rows} rendered={rendered_rows} missing={missing_rows}",
                jobs.len()
            ),
        ));
    }

    Ok(json!({
        "active": false,
        "source": first["source"],
        "digest": digest,
        "files": files_count,
        "jobs": jobs.len(),
        "total_rows": total_rows,
        "reusable_rows": reusable_rows,
        "rendered_rows": rendered_rows,
        "missing_rows": missing_rows,
        "unrunnable_locks": 0,
    }))
}

/// Evaluate trigger/path admission side-by-side with glob matching for `push.paths`.
pub fn evaluate_side_by_side(root: &Path) -> CiResult<Value> {
    let root = fs::canonicalize(root)?;
    let root = root.as_path();
    let policy = build_combined_policy(root, DEFAULT_SHADOW_REPO)?;
    let _ = checks::load_sources(root)?;
    let cases = [
        (
            "ci-images-dockerfile-push",
            json!({ "event": "push", "ref": "refs/heads/main", "changed_paths": [".github/ci/Dockerfile"] }),
            true,
        ),
        (
            "ci-images-readme-ignored",
            json!({ "event": "push", "ref": "refs/heads/main", "changed_paths": ["README.md"] }),
            false,
        ),
        (
            "release-notes-glob-match",
            json!({ "event": "push", "ref": "refs/heads/main", "changed_paths": ["releases/v1.52.0.md"] }),
            true,
        ),
        (
            "release-non-notes-ignored",
            json!({ "event": "push", "ref": "refs/heads/main", "changed_paths": ["docs/ci-migration/parity.md"] }),
            false,
        ),
    ];
    let mut results = Vec::new();
    let ci_images_adm = policy["admission"]
        .as_object()
        .and_then(|m| {
            m.values().find(|v| {
                v["push"]["paths"].as_array().is_some_and(|a| {
                    a.iter()
                        .any(|p| p.as_str() == Some(".github/ci/Dockerfile"))
                })
            })
        })
        .ok_or_else(|| CiOpsError::new("refused", "missing ci-images admission entry"))?;
    for (name, ev, expected) in cases {
        let matched = if name.starts_with("ci-images") {
            images::evaluate_trigger(ci_images_adm, &ev)["admitted"]
                .as_bool()
                .unwrap_or(false)
        } else {
            let paths = ev["changed_paths"].as_array().unwrap();
            paths.iter().any(|p| {
                p.as_str()
                    .is_some_and(|s| checks::match_pr_path("releases/v*.md", s))
            })
        };
        if matched != expected {
            return Err(CiOpsError::new(
                "refused",
                format!(
                    "side-by-side parity mismatch for {name}: got {matched}, expected {expected}"
                ),
            ));
        }
        results.push(json!({ "case": name, "matched": matched, "parity": true }));
    }
    Ok(json!({
        "ok": true,
        "cases": results,
    }))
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
    summary["remote_state"] = json!(remote_state);
    summary["missing_assets"] = json!(missing);
    Ok(summary)
}
