//! Rust port of the offline conversion, matrix, concurrency, sample-repo, and
//! rollback-rehearsal tests from retired `docs/ci-migration/test_parity.py`.
//! Covers 8-workflow conversion (16 jobs / 33 rows / 7 rendered / 23 missing / wave / tamper),
//! 128-case side-by-side matrix, concurrency controller, sample repo v2->v1 rollback,
//! and zero-gap rollback rehearsal refusal paths.
//! Event/failure/recovery adapter drills (`Mci11EventAndFailureDrills`) remain covered by
//! `docs/ci-migration/test_{event,shadow_gate,prepare_preview,publish_migration}.py`;
//! the stale image recipe rerun drill is in `crates/ci-ops/tests/pcr05_images.rs`.

use std::{collections::BTreeMap, fs, path::Path};

use serde_json::json;
use tixology_ci_ops::{
    images::ConcurrencyController,
    migration::{parity, profiles},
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
fn all_eight_workflows_conversion_coverage() {
    let report = parity::verify_all_workflows(repo_root()).unwrap();
    assert_eq!(report["active"], json!(false));
    assert_eq!(report["workflows"].as_array().unwrap().len(), 8);
    assert_eq!(report["files_count"], json!(9));
    assert_eq!(report["jobs_count"], json!(16));
    assert_eq!(report["rows_total"], json!(33));
    assert_eq!(report["reusable_rows"], json!(3));
    assert_eq!(report["rendered_rows"].as_array().unwrap().len(), 7);
    assert_eq!(report["missing_rows"].as_array().unwrap().len(), 23);
    assert_eq!(report["waves_valid"], json!(true));
    assert_eq!(report["tamper_rejected"], json!(true));
    assert_eq!(report["unrunnable_locks"], json!(0));
    assert_eq!(
        report["missing_by_status"],
        json!({
            "MCI-07:missing_container_options_and_history": 1,
            "MCI-07:missing_driver": 3,
            "MCI-07:missing_macos_native": 5,
            "MCI-07:missing_prebuilt_image": 2,
            "MCI-07:missing_workspace_input_snapshot": 8,
            "MCI-09:missing": 4,
        })
    );
}

#[test]
fn side_by_side_128_case_event_privilege_and_check_parity() {
    let report = parity::evaluate_side_by_side(repo_root()).unwrap();
    assert_eq!(report["mismatches"], json!([]));
    assert_eq!(report["shadow_checks_disjoint"], json!(true));
    assert_eq!(report["preview_check_disjoint"], json!(true));
    assert_eq!(report["external_trigger_workflows"], json!(6));
    assert_eq!(report["workflow_call_only_workflows"], json!(2));
    assert_eq!(report["events_tested"], json!(16));
    assert_eq!(report["comparisons"], json!(128));
    assert!(
        report["rejected_by_default_pr_types"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "internal_pr_rust_labeled")
    );
    assert!(
        report["concurrency_checked_events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "internal_pr_rust_attempt_2")
    );
    for (wf, priv_entry) in report["privilege_boundaries"].as_object().unwrap() {
        assert_eq!(priv_entry["guest_tokens"], json!(false), "{wf}");
        if !priv_entry["write_scopes"].as_array().unwrap().is_empty() {
            assert_eq!(priv_entry["shadow_isolation"], json!(true), "{wf}");
        }
    }
}

#[test]
fn phase_checks_converted_concurrency_controller() {
    let mci09 = profiles::publish_build_catalog(repo_root()).unwrap();
    let specs = parity::workflow_admission_specs(&mci09["admission"]);
    let phase_adm = &specs[".github/workflows/phase-checks.yml"];
    let mut ctrl = ConcurrencyController::new();

    let (g1, c1) = parity::eval_converted_concurrency(
        phase_adm,
        &json!({ "event": "pull_request", "pr_number": 42, "run_id": 100, "run_attempt": 1 }),
    )
    .unwrap()
    .unwrap();
    assert_eq!((g1.as_str(), c1), ("phase-trial-42", true));
    let d1 = ctrl.submit(&g1, "run-1", c1);
    assert_eq!(d1.active.as_deref(), Some("run-1"));

    let (g1b, c1b) = parity::eval_converted_concurrency(
        phase_adm,
        &json!({ "event": "pull_request", "pr_number": 42, "run_id": 101, "run_attempt": 1 }),
    )
    .unwrap()
    .unwrap();
    assert_eq!((g1b.as_str(), c1b), ("phase-trial-42", true));
    let d2 = ctrl.submit(&g1b, "run-2", c1b);
    assert_eq!(d2.active.as_deref(), Some("run-2"));
    assert_eq!(d2.cancelled, vec!["run-1".to_owned()]);

    let (g2, c2) = parity::eval_converted_concurrency(
        phase_adm,
        &json!({ "event": "pull_request", "pr_number": 42, "run_id": 102, "run_attempt": 2 }),
    )
    .unwrap()
    .unwrap();
    assert_eq!((g2.as_str(), c2), ("phase-suite-102-2", false));
    let r1 = ctrl.submit(&g2, "rerun-1", c2);
    assert_eq!(r1.active.as_deref(), Some("rerun-1"));
    let r2 = ctrl.submit(&g2, "rerun-2", c2);
    assert_eq!(r2.queued, 1);
    assert!(r2.cancelled.is_empty());
}

#[test]
fn separate_sample_repo_and_bundle_rollback() {
    let report = parity::verify_sample_repo().unwrap();
    assert_eq!(report["files_count"], json!(4));
    assert_eq!(report["jobs_count"], json!(4));
    assert_eq!(report["missing"], json!([]));
    assert_ne!(report["source_v1"], report["source_v2"]);
    assert_ne!(report["digest_v1"], report["digest_v2"]);
    assert_eq!(report["canary_leaked"], json!(false));
    assert_eq!(report["rollback_v2_to_v1_verified"], json!(true));
    assert_eq!(report["tamper_rejected"], json!(true));
}

#[test]
fn zero_gap_rollback_happy_path_and_refusals() {
    let root = repo_root();
    let summary = parity::rehearse_rollback(root, None, None, &[], "partial_draft").unwrap();
    assert!(summary["min_required_checks_seen"].as_u64().unwrap() >= 1);
    assert_eq!(summary["publisher_lock_holder"], json!("github-actions"));
    assert_eq!(summary["duplicate_publications"], json!(0));
    assert_eq!(summary["duplicate_tags"], json!(0));
    assert_eq!(summary["install_verified"], json!(true));
    assert_eq!(
        summary["steps_completed"],
        json!([
            "freeze_native",
            "drain_or_revoke_leases",
            "reconcile_writes",
            "restore_actions_workflows",
            "add_original_required_checks",
            "validate_original_app_checks",
            "retire_native_required_check",
            "transfer_publisher_lock",
            "resume_missing_release_work",
            "verify_install",
        ])
    );

    let digests: BTreeMap<String, String> = parity::ORIGINAL_WORKFLOWS
        .iter()
        .map(|rel| {
            (
                (*rel).to_owned(),
                sha256_hex(&fs::read(root.join(rel)).unwrap()),
            )
        })
        .collect();

    // 1. Cannot retire native required check before validating Actions checks.
    let mut r1 = parity::RollbackRehearsal::new(
        digests.clone(),
        "Tix CI / phase-checks",
        vec!["smoke".into()],
        15368,
        0,
        "partial_draft",
        false,
        &[],
    );
    r1.freeze_native();
    assert_eq!(
        r1.retire_native_required_check().unwrap_err().code,
        "rollback_refused"
    );

    // 2. Cannot transfer publisher lock while leases remain or writer stop unproven.
    let mut r2 = parity::RollbackRehearsal::new(
        digests.clone(),
        "Tix CI / phase-checks",
        vec!["smoke".into()],
        15368,
        1,
        "partial_draft",
        false,
        &[],
    );
    r2.freeze_native();
    assert!(r2.transfer_publisher_lock("github-actions").is_err());
    r2.drain_or_revoke_leases(false).unwrap();
    assert!(r2.transfer_publisher_lock("github-actions").is_err());

    // 3. Ambiguous remote state escalates and keeps writes frozen.
    let mut r3 = parity::RollbackRehearsal::new(
        digests.clone(),
        "Tix CI / phase-checks",
        vec!["smoke".into()],
        15368,
        0,
        "ambiguous",
        true,
        &[],
    );
    r3.freeze_native();
    r3.drain_or_revoke_leases(true).unwrap();
    assert_eq!(
        r3.reconcile_writes(true, true, true).unwrap_err().code,
        "rollback_escalation_required"
    );
    assert!(r3.transfer_publisher_lock("github-actions").is_err());
    assert_eq!(r3.summary()["publisher_lock_holder"], json!("tix-ci"));

    // 4. Tampered workflow SHA-256 refuses restoration.
    let mut r4 = parity::RollbackRehearsal::new(
        digests.clone(),
        "Tix CI / phase-checks",
        vec!["smoke".into()],
        15368,
        0,
        "partial_draft",
        false,
        &[],
    );
    r4.freeze_native();
    let mut bad = digests.clone();
    bad.insert(parity::ORIGINAL_WORKFLOWS[0].to_owned(), "0".repeat(64));
    assert!(r4.restore_actions_workflows(&bad).is_err());

    // 5. Wrong head_sha on original check refuses validation.
    let mut r5 = parity::RollbackRehearsal::new(
        digests.clone(),
        "Tix CI / phase-checks",
        vec!["smoke".into()],
        15368,
        0,
        "partial_draft",
        false,
        &[],
    );
    r5.freeze_native();
    r5.drain_or_revoke_leases(true).unwrap();
    r5.reconcile_writes(true, true, true).unwrap();
    r5.restore_actions_workflows(&digests).unwrap();
    r5.add_original_required_checks().unwrap();
    assert!(
        r5.validate_original_app_checks(
            &[json!({ "name": "smoke", "app_id": 15368, "head_sha": "f".repeat(40), "status": "completed", "conclusion": "success" })],
            &"a".repeat(40),
        )
        .is_err()
    );

    // 6. Duplicate asset upload increments duplicate_publications and refuses.
    let mut r6 = parity::RollbackRehearsal::new(
        digests.clone(),
        "Tix CI / phase-checks",
        vec!["smoke".into()],
        15368,
        0,
        "partial_draft",
        false,
        &["tix-aarch64-apple-darwin".to_owned()],
    );
    r6.freeze_native();
    r6.drain_or_revoke_leases(true).unwrap();
    r6.reconcile_writes(true, true, true).unwrap();
    r6.restore_actions_workflows(&digests).unwrap();
    r6.add_original_required_checks().unwrap();
    r6.validate_original_app_checks(
        &[json!({ "name": "smoke", "app_id": 15368, "head_sha": "a".repeat(40), "status": "completed", "conclusion": "success" })],
        &"a".repeat(40),
    )
    .unwrap();
    r6.retire_native_required_check().unwrap();
    r6.transfer_publisher_lock("github-actions").unwrap();
    assert!(
        r6.resume_missing_release_work(&["tix-aarch64-apple-darwin".to_owned()], true)
            .is_err()
    );
    assert_eq!(r6.summary()["duplicate_publications"], json!(1));
    r6.resume_missing_release_work(&["tix-agent-turn.zip".to_owned()], true)
        .unwrap();
}

#[test]
fn check_wave_order_rejects_cycles_duplicates_and_missing_jobs() {
    let jobs = vec![
        json!({ "needs": [], "callee_jobs": [] }),
        json!({ "needs": [0], "callee_jobs": [] }),
    ];
    assert!(parity::check_wave_order(&jobs, &[json!([0]), json!([1])]).unwrap());
    // Reverse order rejected
    assert!(parity::check_wave_order(&jobs, &[json!([1]), json!([0])]).is_err());
    // Same wave rejected
    assert!(parity::check_wave_order(&jobs, &[json!([0, 1])]).is_err());
    // Missing job rejected
    assert!(parity::check_wave_order(&jobs, &[json!([0])]).is_err());
    // Duplicate job rejected
    assert!(parity::check_wave_order(&jobs, &[json!([0]), json!([0, 1])]).is_err());
}
