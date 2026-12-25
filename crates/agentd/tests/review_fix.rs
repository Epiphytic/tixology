use std::{fs, os::unix::fs::PermissionsExt};

use tixology_agentd::review_fix::{
    AttemptKey, GrantAction, RecordedOutcome, Reservation, RetryLedger, ReviewFixEnrollment,
    TreeGrant, TreeKind, validate_review_fix_grants,
};

fn valid_npub(seed: u8) -> String {
    use bech32::{Bech32, Hrp};
    let hrp = Hrp::parse("npub").unwrap();
    let bytes = [seed; 32];
    bech32::encode::<Bech32>(hrp, &bytes).unwrap()
}

fn sample_enrollment() -> ReviewFixEnrollment {
    ReviewFixEnrollment {
        id: "review-fix-1".into(),
        project: "tixology".into(),
        audience: "tix-dev".into(),
        fixer_npub: valid_npub(1),
        reviewer_npub: valid_npub(2),
        issuer_npub: valid_npub(3),
        integrator_npub: valid_npub(4),
        capacity: 1,
        max_retries: 3,
    }
}

fn sample_key(verdict_tag: u8) -> AttemptKey {
    AttemptKey {
        task_id: "plan-abc123".into(),
        handoff_operation_id: "submit-1".into(),
        artifact_head: "a".repeat(40),
        verdict_sha256: format!("{:02x}", verdict_tag).repeat(32),
    }
}

#[test]
fn enrollment_enforces_pairwise_disjoint_signers_and_bounds() {
    let ok = sample_enrollment();
    ok.validate().expect("disjoint enrollment must validate");

    type Mutator = fn(&mut ReviewFixEnrollment);
    let bad_pairs: [(&str, Mutator); 6] = [
        ("fixer==reviewer", |e| {
            e.reviewer_npub = e.fixer_npub.clone()
        }),
        ("fixer==issuer", |e| e.issuer_npub = e.fixer_npub.clone()),
        ("fixer==integrator", |e| {
            e.integrator_npub = e.fixer_npub.clone()
        }),
        ("reviewer==integrator", |e| {
            e.integrator_npub = e.reviewer_npub.clone()
        }),
        ("reviewer==issuer", |e| {
            e.issuer_npub = e.reviewer_npub.clone()
        }),
        ("issuer==integrator", |e| {
            e.integrator_npub = e.issuer_npub.clone()
        }),
    ];
    for bad_pair in bad_pairs {
        let mut bad = sample_enrollment();
        bad_pair.1(&mut bad);
        assert!(
            bad.validate().is_err(),
            "expected enrollment failure for {}",
            bad_pair.0
        );
    }

    let mut bad_retries = sample_enrollment();
    bad_retries.max_retries = 0;
    assert!(bad_retries.validate().is_err());
    bad_retries.max_retries = 17;
    assert!(bad_retries.validate().is_err());

    let mut bad_cap = sample_enrollment();
    bad_cap.capacity = 0;
    assert!(bad_cap.validate().is_err());
}

#[test]
fn grant_ceiling_enforces_aaf01_section_3_3_strictly() {
    let valid_grants = vec![
        TreeGrant {
            tree: TreeKind::Task,
            branch: "/task/autonomous-agent-fleet-v2/".into(),
            actions: vec![GrantAction::Read, GrantAction::Claim],
        },
        TreeGrant {
            tree: TreeKind::Spec,
            branch: "/spec/repository/".into(),
            actions: vec![GrantAction::Read, GrantAction::Suggest],
        },
        TreeGrant {
            tree: TreeKind::History,
            branch: "/history/repository/".into(),
            actions: vec![GrantAction::Read],
        },
    ];
    validate_review_fix_grants(&valid_grants).expect("exact AAF-01 grants must pass");

    // Task forbidden actions and missing required actions
    for forbidden in [
        GrantAction::Write,
        GrantAction::Approve,
        GrantAction::SecretsManage,
        GrantAction::Append,
        GrantAction::Suggest,
    ] {
        let mut bad = valid_grants.clone();
        bad[0].actions.push(forbidden);
        assert!(
            validate_review_fix_grants(&bad).is_err(),
            "task must reject {forbidden:?}"
        );
    }
    let mut missing_claim = valid_grants.clone();
    missing_claim[0].actions = vec![GrantAction::Read];
    assert!(validate_review_fix_grants(&missing_claim).is_err());

    // Spec forbidden actions & non-/spec/repository/ suggest path
    for forbidden in [
        GrantAction::Write,
        GrantAction::Approve,
        GrantAction::Claim,
        GrantAction::Append,
        GrantAction::SecretsManage,
    ] {
        let mut bad = valid_grants.clone();
        bad[1].actions.push(forbidden);
        assert!(
            validate_review_fix_grants(&bad).is_err(),
            "spec must reject {forbidden:?}"
        );
    }
    let mut bad_spec_branch = valid_grants.clone();
    bad_spec_branch[1].branch = "/spec/other/".into();
    assert!(validate_review_fix_grants(&bad_spec_branch).is_err());

    // History NEVER allows SUGGEST or any mutation
    for forbidden in [
        GrantAction::Suggest,
        GrantAction::Write,
        GrantAction::Append,
        GrantAction::Claim,
        GrantAction::Approve,
        GrantAction::SecretsManage,
    ] {
        let mut bad = valid_grants.clone();
        bad[2].actions.push(forbidden);
        assert!(
            validate_review_fix_grants(&bad).is_err(),
            "history must reject {forbidden:?}"
        );
    }
}

#[test]
fn retry_ledger_enforces_private_perms_idempotency_caps_and_crash_recovery() {
    let dir = tempfile::tempdir().unwrap();
    // Default tempdir might not be 0700 on all setups
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(RetryLedger::open(dir.path(), 3).is_err());

    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let ledger = RetryLedger::open(dir.path(), 2).expect("0700 dir must open");

    // World-readable state file must be rejected
    let state_path = dir.path().join("review-fix-ledger.json");
    let k1 = sample_key(1);
    let Reservation::Reserved { attempt: a1 } = ledger.reserve(&k1, 100).unwrap() else {
        panic!("expected attempt 1 reservation");
    };
    assert_eq!(a1, 1);

    // SF1: Live local PID must NEVER be reclaimed even when work-item now_secs is
    // far in the past and elapsed time exceeds TTL.
    let real_now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert_eq!(ledger.recover_abandoned(real_now + 10_000).unwrap(), 0);

    // Remote host entry whose TTL has expired IS reclaimed without resetting retry count.
    let mut val: serde_json::Value =
        serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
    for rec in val["records"].as_object_mut().unwrap().values_mut() {
        rec["owner_host"] = serde_json::json!("other-host.invalid");
        rec["started_at"] = serde_json::json!(100);
    }
    fs::write(&state_path, serde_json::to_vec(&val).unwrap()).unwrap();
    fs::set_permissions(&state_path, fs::Permissions::from_mode(0o600)).unwrap();
    let recovered = ledger
        .recover_abandoned(100 + tixology_agentd::review_fix::DEFAULT_ABANDONED_TTL_SECS)
        .unwrap();
    assert_eq!(recovered, 1);

    // Next attempt is attempt 2 (max_retries == 2)
    let k2 = sample_key(2);
    let Reservation::Reserved { attempt: a2 } = ledger.reserve(&k2, 120).unwrap() else {
        panic!("expected attempt 2 reservation");
    };
    assert_eq!(a2, 2);

    // Complete k2
    let outcome = RecordedOutcome {
        action: "resubmitted_for_review".into(),
        resulting_head: Some("b".repeat(40)),
        summary: "Fixed review findings".into(),
    };
    ledger.complete(&k2, outcome.clone(), 130).unwrap();

    // Replay of completed k2 returns AlreadyCompleted without incrementing attempts
    let replay = ledger.reserve(&k2, 140).unwrap();
    assert_eq!(
        replay,
        Reservation::AlreadyCompleted {
            attempt: 2,
            outcome
        }
    );

    // New attempt for the same task after cap is rejected
    let k3 = sample_key(3);
    assert_eq!(
        ledger.reserve(&k3, 150).unwrap(),
        Reservation::RetryCapExceeded {
            task_id: k3.task_id.clone(),
            attempts_used: 2,
            max_retries: 2,
        }
    );

    // Corrupting state file permissions causes fail-closed refusal
    fs::set_permissions(&state_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(RetryLedger::open(dir.path(), 2).is_err());
}

#[test]
fn retry_ledger_accepts_real_69_byte_plan_ticket_ids_and_guards_completed_entries() {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let ledger = RetryLedger::open(dir.path(), 2).expect("0700 dir must open");

    // Real 69-byte plan-<64hex> ticket ID (B2)
    let real_task_id = "plan-0d08885dd38264cafc15a071e1a283223302ad46ed30d5facfa852781f79a4df";
    assert_eq!(real_task_id.len(), 69);
    let k = AttemptKey {
        task_id: real_task_id.into(),
        handoff_operation_id:
            "submit-0d08885dd38264cafc15a071e1a283223302ad46ed30d5facfa852781f79a4df".into(),
        artifact_head: "a".repeat(40),
        verdict_sha256: "b".repeat(64),
    };
    assert_eq!(
        ledger.reserve(&k, 100).unwrap(),
        Reservation::Reserved { attempt: 1 }
    );

    // Reject control chars, whitespace, and traversal in task_id
    for bad in [
        "plan-abc\n123",
        "plan-abc 123",
        "plan-../escape",
        &"x".repeat(129),
    ] {
        let bad_key = AttemptKey {
            task_id: bad.into(),
            ..k.clone()
        };
        assert!(
            ledger.reserve(&bad_key, 101).is_err(),
            "bad task_id {bad:?} must be rejected"
        );
    }

    // Complete entry, then confirm record_failure refuses to reopen it (S7)
    let outcome = RecordedOutcome {
        action: "resubmitted_for_review".into(),
        resulting_head: Some("c".repeat(40)),
        summary: "done".into(),
    };
    ledger.complete(&k, outcome.clone(), 102).unwrap();
    assert!(
        ledger.record_failure(&k, "late_error", 103).is_err(),
        "completed attempt must be immutable"
    );
    assert_eq!(
        ledger.reserve(&k, 104).unwrap(),
        Reservation::AlreadyCompleted {
            attempt: 1,
            outcome
        }
    );

    // B6: releasing an in-flight ApproveDelivery reservation does not consume retries,
    // and Fix rounds do not eat into the ApproveDelivery retry cap.
    let k_approve = AttemptKey {
        task_id: real_task_id.into(),
        handoff_operation_id: "approve-1".into(),
        artifact_head: "c".repeat(40),
        verdict_sha256: "d".repeat(64),
    };
    for poll in 0..5u64 {
        assert_eq!(
            ledger
                .reserve_in_bucket(
                    &k_approve,
                    tixology_agentd::review_fix::AttemptBucket::ApproveDelivery,
                    200 + poll
                )
                .unwrap(),
            Reservation::Reserved { attempt: 1 }
        );
        ledger.release_in_flight(&k_approve, 200 + poll).unwrap();
    }
    assert_eq!(
        ledger
            .attempts_used_in_bucket(
                real_task_id,
                tixology_agentd::review_fix::AttemptBucket::ApproveDelivery
            )
            .unwrap(),
        0
    );
}

#[test]
fn grant_ceiling_rejects_bare_task_and_double_slash_and_control_chars() {
    for bad_branch in [
        "/task/",
        "/task//",
        "/task/aaf\x01/",
        "/task/./",
        "/task/%2e%2e/",
        "/task/*/",
    ] {
        let grants = vec![TreeGrant {
            tree: TreeKind::Task,
            branch: bad_branch.into(),
            actions: vec![GrantAction::Read, GrantAction::Claim],
        }];
        assert!(
            validate_review_fix_grants(&grants).is_err(),
            "branch {bad_branch:?} must be rejected"
        );
    }
}

#[test]
fn retry_ledger_serializes_concurrent_threads_and_protects_live_inflight_owners() {
    use std::sync::Arc;
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let ledger = Arc::new(RetryLedger::open(dir.path(), 16).unwrap());

    // NS4: 8 concurrent threads reserving/completing distinct attempts must have zero lock errors.
    let mut handles = Vec::new();
    for i in 0..8u8 {
        let l = Arc::clone(&ledger);
        handles.push(std::thread::spawn(move || {
            let k = AttemptKey {
                task_id: format!("task-conc-{i}"),
                handoff_operation_id: format!("op-{i}"),
                artifact_head: format!("{:02x}", i + 1).repeat(20),
                verdict_sha256: format!("{:02x}", i + 10).repeat(32),
            };
            let res = l.reserve(&k, 1000).expect("bounded lock must succeed");
            assert_eq!(res, Reservation::Reserved { attempt: 1 });
            l.complete(
                &k,
                RecordedOutcome {
                    action: "resubmitted_for_review".into(),
                    resulting_head: None,
                    summary: "ok".into(),
                },
                1001,
            )
            .expect("complete must succeed under contention");
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(ledger.summary().unwrap().completed, 8);

    // NS3: dead owner PID on same host IS reclaimed immediately even within TTL.
    let k_dead = AttemptKey {
        task_id: "task-dead-pid".into(),
        handoff_operation_id: "op-dead".into(),
        artifact_head: "a".repeat(40),
        verdict_sha256: "b".repeat(64),
    };
    let child_pid = {
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let pid = child.id();
        let _ = child.wait().unwrap();
        pid
    };
    ledger.reserve(&k_dead, 2000).unwrap();
    let state_path = dir.path().join("review-fix-ledger.json");
    let mut json_val: serde_json::Value =
        serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
    for rec in json_val["records"].as_object_mut().unwrap().values_mut() {
        if rec["key"]["task_id"] == "task-dead-pid" {
            rec["owner_pid"] = serde_json::json!(child_pid);
        }
    }
    fs::write(&state_path, serde_json::to_vec(&json_val).unwrap()).unwrap();
    fs::set_permissions(&state_path, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(ledger.recover_abandoned(2005).unwrap(), 1);
}
