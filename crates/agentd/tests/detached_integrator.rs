use std::{fs, os::unix::fs::PermissionsExt};

use tixology_agentd::{
    detached_integrator::{
        DetachedIntegratorEnrollment, IntegratorAttemptKey, IntegratorLedger,
        IntegratorReservation, RecordedIntegratorOutcome, StepCheckpoints,
        validate_detached_integrator_grants,
    },
    review_fix::{GrantAction, TreeGrant, TreeKind},
};

fn to_npub(hex_key: &str) -> String {
    let raw: Vec<u8> = (0..hex_key.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex_key[i..i + 2], 16).unwrap())
        .collect();
    let hrp = bech32::Hrp::parse("npub").unwrap();
    bech32::encode::<bech32::Bech32>(hrp, &raw).unwrap()
}

fn pubkey_npub(byte: u8) -> String {
    let hex_pk = tixology_identity::public_key(&format!("{:064x}", byte)).unwrap();
    to_npub(&hex_pk)
}

#[test]
fn enrollment_and_grants_enforce_aaf03_three_party_and_ceiling_rules() {
    let enrollment = DetachedIntegratorEnrollment {
        id: "integrator-1".into(),
        project: "tixology".into(),
        audience: "tixology".into(),
        integrator_npub: pubkey_npub(3),
        builder_npub: pubkey_npub(1),
        reviewer_npub: pubkey_npub(2),
        capacity: 1,
        max_retries: 3,
    };
    assert!(enrollment.validate().is_ok());

    let mut dup_builder = enrollment.clone();
    dup_builder.integrator_npub = enrollment.builder_npub.clone();
    assert!(dup_builder.validate().is_err());

    let mut dup_reviewer = enrollment.clone();
    dup_reviewer.integrator_npub = enrollment.reviewer_npub.clone();
    assert!(dup_reviewer.validate().is_err());

    let valid = vec![
        TreeGrant {
            tree: TreeKind::Task,
            branch: "/task/".into(),
            actions: vec![GrantAction::Read, GrantAction::Write],
        },
        TreeGrant {
            tree: TreeKind::Spec,
            branch: "/spec/repository/".into(),
            actions: vec![GrantAction::Read, GrantAction::Write],
        },
        TreeGrant {
            tree: TreeKind::History,
            branch: "/history/repository/".into(),
            actions: vec![GrantAction::Read, GrantAction::Append],
        },
    ];
    assert!(validate_detached_integrator_grants(&valid).is_ok());

    let bad = vec![TreeGrant {
        tree: TreeKind::Task,
        branch: "/task/".into(),
        actions: vec![GrantAction::Read, GrantAction::Write, GrantAction::Approve],
    }];
    assert!(validate_detached_integrator_grants(&bad).is_err());
}

#[test]
fn integrator_ledger_persists_step_checkpoints_and_replays_idempotently() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    fs::create_dir(&state_dir).unwrap();
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();

    let ledger = IntegratorLedger::open(&state_dir, 3).unwrap();
    let key = IntegratorAttemptKey {
        task_id: "plan-1".into(),
        handoff_operation_id: "h-1".into(),
        artifact_head: "a".repeat(40),
        revision: 1,
    };
    let IntegratorReservation::Reserved {
        attempt,
        checkpoints,
    } = ledger.reserve(&key, 100).unwrap()
    else {
        panic!("expected Reserved");
    };
    assert_eq!(attempt, 1);
    assert!(checkpoints.merged_commit.is_none());

    // Save merge checkpoint, simulate failure before closeout, then re-reserve.
    let handoff = tixology_agentd::detached_integrator::StoredRevocationHandoff {
        builder_pubkey: "1".repeat(64),
        task_id: "plan-1".into(),
        closeout_merge_commit: Some("b".repeat(40)),
        handoff_operation_id: "rev-hnd-1".into(),
    };
    let cp = StepCheckpoints {
        pre_merge_base_tip: Some("0".repeat(40)),
        merged_commit: Some("b".repeat(40)),
        merge_recorded: true,
        ontology_published: true,
        closeout_operation_id: Some("cls-1".into()),
        closed_out: false,
        disposition_applied: false,
        disposition_operation_id: None,
        revocation_requested: true,
        revocation_handoff_operation_id: Some("rev-hnd-1".into()),
        revocation_handoff: Some(handoff.clone()),
        revocation_recorded: false,
        cleaned_up: false,
        cleanup_recorded: false,
    };
    ledger.update_checkpoints(&key, cp.clone(), 105).unwrap();
    ledger.record_failure(&key, "transient_503", 106).unwrap();

    let IntegratorReservation::Reserved {
        attempt: attempt2,
        checkpoints: restored,
    } = ledger.reserve(&key, 110).unwrap()
    else {
        panic!("expected Reserved on retry");
    };
    assert_eq!(attempt2, 2);
    assert_eq!(restored, cp);

    ledger
        .complete(
            &key,
            RecordedIntegratorOutcome {
                action: "closed_out".into(),
                merge_commit: Some("b".repeat(40)),
                revocation_handoff: Some(handoff.clone()),
                summary: "done".into(),
            },
            120,
        )
        .unwrap();

    match ledger.reserve(&key, 125).unwrap() {
        IntegratorReservation::AlreadyCompleted { attempt, outcome } => {
            assert_eq!(attempt, 2);
            assert_eq!(outcome.action, "closed_out");
            assert_eq!(outcome.revocation_handoff, Some(handoff.clone()));
        }
        other => panic!("expected AlreadyCompleted, got {other:?}"),
    }
    let summary = ledger.summary().unwrap();
    assert_eq!(summary.completed, 1);
    assert_eq!(summary.in_flight, 0);
    assert_eq!(summary.revocation_handoffs, vec![handoff]);
}
