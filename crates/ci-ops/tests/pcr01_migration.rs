//! TDD tests for `images` and `migration::*` parity (`docs/ci-migration/*.py`).

use std::{collections::BTreeMap, fs, os::unix::fs::PermissionsExt, path::Path};

use serde_json::json;
use tixology_ci_ops::{
    images::{self, ImagePipelineParams},
    migration::{checks, evidence, parity, profiles, shadow_audit},
    process::sha256_hex,
};

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
}

#[test]
fn images_assert_shadow_target_blocks_ghcr_and_allows_loopback_shadow() {
    assert!(images::assert_shadow_target("ghcr.io/epiphytic/tixology-ci:amd64-aaa").is_err());
    assert!(
        images::assert_shadow_target("ghcr.io/epiphytic/tixology-ci-shadow:amd64-aaa").is_err()
    );
    assert!(images::assert_shadow_target("docker.io/library/ubuntu:22.04").is_err());
    assert!(images::assert_shadow_target("127.0.0.1:5000/shadow/tixology-ci:latest").is_err());
    assert!(images::assert_shadow_target("127.0.0.1:5000/shadow/tixology-ci@sha256:aaa").is_err());
    assert!(images::assert_shadow_target("127.0.0.1:5000/shadow/tixology-ci:amd64-aaa").is_ok());
    assert!(images::assert_shadow_target("shadow.invalid/tixology-ci:arm64-aaa").is_ok());
}

#[test]
fn images_evaluate_trigger_returns_admitted_key_matching_python() {
    let adm = json!({
        "events": ["push", "workflow_dispatch"],
        "push": { "branches": ["main"], "paths": [".github/ci/Dockerfile"] },
        "workflow_dispatch": true,
        "ref_guard": "refs/heads/main",
    });
    let ok = images::evaluate_trigger(
        &adm,
        &json!({
            "event": "push",
            "ref": "refs/heads/main",
            "changed_paths": [".github/ci/Dockerfile"],
        }),
    );
    assert_eq!(ok["admitted"], json!(true));
    assert_eq!(ok["reason"], json!(null));

    let bad = images::evaluate_trigger(
        &adm,
        &json!({
            "event": "push",
            "ref": "refs/heads/main",
            "changed_paths": ["README.md"],
        }),
    );
    assert_eq!(bad["admitted"], json!(false));
    assert_eq!(bad["reason"], json!("path_filtered"));
}

#[test]
fn images_policy_matrix_and_qualify_macos() {
    let pol = images::build_policy(&"a".repeat(64), images::DEFAULT_SHADOW_REPO, None).unwrap();
    assert_eq!(pol["profiles"]["j0r0"]["kind"], json!("image-builder"));
    assert_eq!(pol["profiles"]["j1r0"]["kind"], json!("host"));
    assert_eq!(
        pol["profiles"]["j1r0"]["checks"][0]["argv"][0],
        json!("tix")
    );

    let tmp = tempfile::tempdir().unwrap();
    let df = tmp.path().join("Dockerfile");
    fs::write(
        &df,
        format!("FROM ubuntu:22.04@sha256:{}\n", "a".repeat(64)),
    )
    .unwrap();
    let recipe_sha = images::validate_dockerfile_recipe_sha256(&df).unwrap();
    assert_eq!(recipe_sha.len(), 64);

    let bad_df = tmp.path().join("Dockerfile.tok");
    fs::write(
        &bad_df,
        format!(
            "FROM ubuntu:22.04@sha256:{}\nENV X=$GITHUB_TOKEN\n",
            "a".repeat(64)
        ),
    )
    .unwrap();
    assert!(images::validate_dockerfile_recipe_sha256(&bad_df).is_err());

    let matrix = images::run_image_matrix(
        &df,
        images::DEFAULT_SHADOW_REPO,
        tmp.path(),
        "actor",
        "SECRET_TOK",
        None,
        None,
        &mut |p: &ImagePipelineParams<'_>| {
            if p.arch == "amd64" {
                Ok(json!({ "arch": "amd64", "outcome": "passed", "recipe_sha256": recipe_sha }))
            } else {
                Err(tixology_ci_ops::CiOpsError::new("boom", "bad SECRET_TOK"))
            }
        },
    )
    .unwrap();
    assert_eq!(matrix["outcome"], json!("failed"));
    assert_eq!(matrix["fail_fast"], json!(false));
    let arm_reason = matrix["rows"]["arm64"]["reason"].as_str().unwrap();
    assert!(arm_reason.contains("[redacted]") && !arm_reason.contains("SECRET_TOK"));

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        let probe = tmp.path().join("probe.py");
        fs::write(&probe, "print('5/5 native watcher trials passed.')\n").unwrap();
        let mac = images::qualify_macos(
            repo_root(),
            None,
            Some(&probe),
            Some(false),
            std::time::Duration::from_secs(30),
            None,
        )
        .unwrap();
        assert_eq!(mac["outcome"], json!("passed"));
        assert_eq!(mac["trials_passed"], json!(5));
        assert_eq!(mac["trials_total"], json!(5));
    }
}

#[test]
fn migration_evidence_reports_and_inventory_pass_on_repo() {
    let root = repo_root();
    let hist = evidence::historical_report(root).unwrap();
    assert!(hist["jobs"].as_u64().unwrap() > 0);
    assert!(hist["unique_jobs"].as_u64().unwrap() > 0);

    let ev = evidence::evidence_report(root).unwrap();
    assert_eq!(ev["ok"], json!(true));
    assert!(ev["verified_digests"].as_object().unwrap().len() >= 5);

    let inv = evidence::source_inventory(root, evidence::DEFAULT_INVENTORY_BASE).unwrap();
    assert_eq!(inv["revision"], json!(evidence::DEFAULT_INVENTORY_BASE));
    assert_eq!(inv["jobs"].as_object().unwrap().len(), 16);
}

#[test]
fn migration_checks_catalog_profiles_parity_and_rollback_rehearsal() {
    let root = repo_root();
    let cat = checks::build_catalog(root).unwrap();
    assert_eq!(cat["rows"].as_array().unwrap().len(), 19);
    assert_eq!(
        cat["missing_by_reason"]["missing_macos_native"]
            .as_array()
            .unwrap()
            .len(),
        5
    );
    assert_eq!(
        cat["missing_by_reason"]["missing_driver"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    assert_eq!(
        cat["missing_by_reason"]["missing_prebuilt_image"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        cat["missing_by_reason"]["missing_container_options_and_history"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        cat["missing_by_reason"]["missing_workspace_input_snapshot"]
            .as_array()
            .unwrap()
            .len(),
        8
    );

    // Log/artifact parity check
    let log = b"native signed read n=100 p95=2 ms\n";
    let md =
        b"### profile at `aaa` \xe2\x80\x94 success\n\n    native signed read n=100 p95=2 ms\n";
    let cmp = checks::compare_logs_and_artifacts(
        "profile",
        "aaa",
        1,
        "success",
        log,
        md,
        "phase-profile-1",
        30,
        log,
        md,
        true,
        &sha256_hex(log),
        log,
        None,
    )
    .unwrap();
    assert_eq!(cmp["matched"], json!(true));

    // Rollback rehearsal guards + happy path
    let rb = parity::rehearse_rollback(root, None, None, &[], "partial_draft").unwrap();
    assert_eq!(rb["min_required_checks_seen"], json!(1));
    assert_eq!(rb["publisher_lock_holder"], json!("github-actions"));
    assert_eq!(rb["duplicate_publications"], json!(0));
    assert_eq!(rb["install_verified"], json!(true));

    // Escalate on ambiguous remote state
    let mut r = parity::RollbackRehearsal::new(
        BTreeMap::new(),
        "Tix CI",
        vec!["smoke".into()],
        15368,
        1,
        "ambiguous",
        true,
        &[],
    );
    r.freeze_native();
    let err = r.reconcile_writes(true, true, true).unwrap_err();
    assert_eq!(err.code, "rollback_escalation_required");

    // Prepare & publish profiles (pure discovery + catalog)
    let prep = profiles::prepare_discover_rows(root).unwrap();
    assert!(prep["row_ids"]["prepare-release"].as_str().is_some());
    assert!(prep["row_ids"]["release-preview"].as_str().is_some());

    let pub_cat = profiles::publish_build_catalog(root).unwrap();
    assert_eq!(pub_cat["rendered_rows"].as_array().unwrap().len(), 2);
    assert_eq!(pub_cat["missing_build_rows"].as_array().unwrap().len(), 4);

    let pub_ver = profiles::publish_verify_conversion(root).unwrap();
    assert_eq!(pub_ver["active"], json!(false));

    let all_ver = parity::verify_all_workflows(root).unwrap();
    assert_eq!(all_ver["active"], json!(false));
    assert_eq!(all_ver["rendered_rows"].as_array().unwrap().len(), 7);
    assert_eq!(all_ver["missing_rows"].as_array().unwrap().len(), 23);

    // Side-by-side glob parity
    let sbs = parity::evaluate_side_by_side(root).unwrap();
    assert_eq!(sbs["comparisons"], json!(128));
    assert_eq!(sbs["mismatches"], json!([]));
}

#[test]
fn shadow_audit_observations_reconcile_matches_expected_counters() {
    let pin = json!({
        "run": "r1",
        "attempt": 1,
        "job": "j1",
        "repository": "Epiphytic/tixology",
        "head": "a".repeat(40),
        "tree": "b".repeat(40),
        "plan_sha256": "c".repeat(64),
        "ticket": "t1",
        "revision": 1,
        "platform": "linux/amd64",
        "image": format!("sha256:{}", "d".repeat(64)),
    });
    let inv_line = pin.to_string();
    let out = shadow_audit::reconcile_observations(&[inv_line.as_str()], &[], &[]).unwrap();
    assert_eq!(out["expected"], json!(1));
    assert_eq!(out["missing"], json!(1));
    assert_eq!(out["invalid"], json!(0));
    assert_eq!(out["complete_chains"], json!(0));

    let tmp = tempfile::tempdir().unwrap();
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let dest = tmp.path().join("inv.jsonl");
    let sha = shadow_audit::publish_claims(&dest, &[inv_line.as_bytes().to_vec()]).unwrap();
    assert_eq!(sha.len(), 64);
    assert_eq!(fs::metadata(&dest).unwrap().permissions().mode() & 0o077, 0);
}

#[test]
fn evaluate_admission_fails_closed_on_missing_repo_ids_and_unknown_system() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();

    // Missing both head_repo_id and base_repo_id must NOT fail open to admitting smoke.
    let missing_ids = json!({
        "event_name": "pull_request",
        "pr_number": 1,
        "run_id": 1,
        "run_attempt": 1,
        "changed_paths": ["crates/cli/src/main.rs"],
    });
    assert!(
        checks::evaluate_admission("github", root, &missing_ids).is_err(),
        "missing head_repo_id/base_repo_id must fail closed"
    );

    // Null repo IDs must also fail closed.
    let null_ids = json!({
        "event_name": "pull_request",
        "pr_number": 1,
        "run_id": 1,
        "run_attempt": 1,
        "head_repo_id": serde_json::Value::Null,
        "base_repo_id": serde_json::Value::Null,
        "changed_paths": ["crates/cli/src/main.rs"],
    });
    assert!(
        checks::evaluate_admission("github", root, &null_ids).is_err(),
        "null head_repo_id/base_repo_id must fail closed"
    );

    // Unknown system must be rejected.
    let valid_pr = json!({
        "event_name": "pull_request",
        "pr_number": 1,
        "run_id": 1,
        "run_attempt": 1,
        "head_repo_id": 42,
        "base_repo_id": 42,
        "changed_paths": ["crates/cli/src/main.rs"],
    });
    assert!(
        checks::evaluate_admission("banana", root, &valid_pr).is_err(),
        "unknown system must be rejected"
    );

    // Valid fork PR with different IDs must NOT admit smoke.
    let fork_pr = json!({
        "event_name": "pull_request",
        "pr_number": 1,
        "run_id": 1,
        "run_attempt": 1,
        "head_repo_id": 99,
        "base_repo_id": 42,
        "changed_paths": ["crates/cli/src/main.rs"],
    });
    let fork_res = checks::evaluate_admission("github", root, &fork_pr).unwrap();
    assert_eq!(fork_res["admitted_checks"], json!([]));

    // Same-repo PR admits smoke for both github and tix.
    let ok_gh = checks::evaluate_admission("github", root, &valid_pr).unwrap();
    assert_eq!(ok_gh["admitted_checks"], json!(["smoke"]));
    let ok_tix = checks::evaluate_admission("tix", root, &valid_pr).unwrap();
    assert_eq!(ok_tix["admitted_checks"], json!(["smoke"]));

    // Malformed/non-object/null upstream_dependencies and non-string states must fail closed.
    for bad_deps in [
        json!(null),
        json!("failed"),
        json!(["failed"]),
        json!(123),
        json!(true),
        json!({"smoke": 123}),
        json!({"smoke": null}),
    ] {
        let mut ev = valid_pr.clone();
        ev["upstream_dependencies"] = bad_deps.clone();
        assert!(
            checks::evaluate_admission("github", root, &ev).is_err(),
            "malformed upstream_dependencies {bad_deps} must fail closed"
        );
    }

    // Absent upstream_dependencies is accepted; failing string blocks.
    assert_eq!(
        checks::evaluate_admission("github", root, &valid_pr).unwrap()["admitted_checks"],
        json!(["smoke"])
    );
    let mut failed_deps = valid_pr.clone();
    failed_deps["upstream_dependencies"] = json!({"install": "failed"});
    assert_eq!(
        checks::evaluate_admission("github", root, &failed_deps).unwrap()["blocked_reason"],
        json!("upstream install failed")
    );
}

#[test]
fn evaluate_trigger_fails_closed_when_ref_guard_missing() {
    let admission_without_guard = json!({
        "events": ["workflow_dispatch"],
        "workflow_dispatch": true,
    });
    let evil_event = json!({
        "event": "workflow_dispatch",
        "ref": "refs/heads/evil",
        "changed_paths": [],
    });
    let res = tixology_ci_ops::images::evaluate_trigger(&admission_without_guard, &evil_event);
    assert_eq!(
        res["admitted"],
        json!(false),
        "missing ref_guard must fail closed and reject refs/heads/evil"
    );
}
