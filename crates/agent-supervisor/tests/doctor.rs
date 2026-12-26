use tixology_agent_supervisor::doctor::{
    BACKOFF_SECS, DoctorInput, ExternalFailureReason, FailureClass, HarnessBugReason,
    JournalObservation, LeaseObservation, QueueHealthObservation, SafeRecoveryAction,
    SymptomSignal, TriggerKind, WorktreeObservation, compute_error_signature, diagnose,
};

fn healthy_input() -> DoctorInput {
    DoctorInput {
        observed_at: 1_800_000_000,
        hourly_due: false,
        dwell_sla_secs: 1800,
        max_recovery_attempts: 3,
        consecutive_external_failures: 0,
        orchestrator_daemon_healthy: true,
        session_valid: true,
        credentials_valid: true,
        keychain_unlocked: true,
        queue: QueueHealthObservation {
            total_open: 2,
            ready_count: 1,
            claimed_count: 1,
            orchestrator_ingested_ready: true,
            ..Default::default()
        },
        fallback_presets: vec!["builder-alt".into()],
        ..Default::default()
    }
}

#[test]
fn healthy_delivery_path_is_strict_noop() {
    let report = diagnose(&healthy_input());
    assert!(report.healthy);
    assert!(report.triggers.is_empty());
    assert!(report.findings.is_empty());
    assert!(report.bug_proposals.is_empty());
    assert_eq!(report.backoff_secs, None);
    assert_eq!(report.actions, vec![SafeRecoveryAction::NoOpHealthy]);

    let mut hourly = healthy_input();
    hourly.hourly_due = true;
    let hourly_report = diagnose(&hourly);
    assert!(hourly_report.healthy);
    assert_eq!(hourly_report.triggers, vec![TriggerKind::HourlyTimer]);
    assert_eq!(hourly_report.actions, vec![SafeRecoveryAction::NoOpHealthy]);
}

#[test]
fn external_failures_log_and_backoff_without_filing_harness_bugs() {
    let mut input = healthy_input();
    input.consecutive_external_failures = 1;
    input.symptoms = vec![
        SymptomSignal {
            component: "claude".into(),
            code: "rate_limit".into(),
            message: "HTTP 429 quota exceeded".into(),
            http_status: Some(429),
            ..Default::default()
        },
        SymptomSignal {
            component: "github".into(),
            code: "github_outage".into(),
            message: "GitHub API unavailable".into(),
            http_status: Some(503),
            ..Default::default()
        },
        SymptomSignal {
            component: "cloudflare".into(),
            code: "cloudflare_outage".into(),
            message: "Cloudflare edge 502".into(),
            http_status: Some(502),
            ..Default::default()
        },
    ];
    input.keychain_unlocked = false;
    input.queue.human_hold_active = true;
    // External hold/outage suppresses false harness-bug filing on stalled review queue.
    input.queue.awaiting_review_count = 3;
    input.queue.max_review_dwell_secs = 7200;

    let report = diagnose(&input);
    assert!(!report.healthy);
    assert_eq!(report.harness_bug_count, 0);
    assert!(report.bug_proposals.is_empty());
    assert!(report.external_count >= 5);
    assert_eq!(report.backoff_secs, Some(BACKOFF_SECS[1]));
    assert!(report.actions.iter().any(|a| matches!(
        a,
        SafeRecoveryAction::LogAndBackoff {
            reason: ExternalFailureReason::AiProviderAuthOrQuota,
            fallback_preset: Some(p),
            operator_alert: false,
            ..
        } if p == "builder-alt"
    )));
    assert!(report.actions.iter().any(|a| matches!(
        a,
        SafeRecoveryAction::LogAndBackoff {
            reason: ExternalFailureReason::MissingOperatorSecret,
            ..
        }
    )));
    assert!(report.actions.iter().any(|a| matches!(
        a,
        SafeRecoveryAction::LogAndBackoff {
            reason: ExternalFailureReason::HumanHold,
            ..
        }
    )));
}

#[test]
fn harness_bugs_file_deduplicated_redacted_proposals() {
    let mut input = healthy_input();
    input.run_id = Some("run-wave16".into());
    input.workflow_version = Some("v1".into());
    input.symptoms = vec![
        SymptomSignal {
            component: "agent-turn".into(),
            code: "hook_protocol_error".into(),
            message: "Hook failed with TIXOLOGY_LEASE_TOKEN=deadbeef and /Users/alice/secret"
                .into(),
            task_id: Some("plan-a".into()),
            claim_generation: Some("gen-1".into()),
            receipt_ids: vec!["rcpt-1".into()],
            exit_code: Some(2),
            ..Default::default()
        },
        SymptomSignal {
            component: "reviewer".into(),
            code: "model_mismatch".into(),
            message: "Expected opus got sonnet".into(),
            task_id: Some("plan-b".into()),
            ..Default::default()
        },
    ];
    input.leases.push(LeaseObservation {
        task_id: "plan-lost".into(),
        claim_generation: Some("gen-9".into()),
        worker_exited_without_receipt: true,
        exit_code: Some(1),
        ..Default::default()
    });
    input.journal = JournalObservation {
        held_effects: 2,
        ..Default::default()
    };

    let report = diagnose(&input);
    assert!(!report.healthy);
    assert_eq!(report.external_count, 0);
    assert_eq!(report.harness_bug_count, 4);
    assert_eq!(report.bug_proposals.len(), 4);

    let hook_prop = report
        .bug_proposals
        .iter()
        .find(|p| p.reason == HarnessBugReason::HookProtocolFailure)
        .expect("hook proposal present");
    assert!(!hook_prop.description.contains("deadbeef"));
    assert!(!hook_prop.description.contains("/Users/alice"));
    assert!(hook_prop.description.contains("[REDACTED]"));
    assert!(hook_prop.description.contains("plan-a"));
    assert!(hook_prop.description.contains("gen-1"));
    assert!(hook_prop.description.contains("run-wave16"));
    assert!(hook_prop.description.contains("rcpt-1"));
    assert_eq!(hook_prop.idempotency_key.len(), "agent-doctor-".len() + 32);
}

#[test]
fn preserves_live_leases_uncertain_writes_and_dirty_or_unpushed_worktrees() {
    let mut input = healthy_input();
    input.leases = vec![
        // Live lease with live PID: MUST NOT trigger wedged lease or reconcile.
        LeaseObservation {
            task_id: "live-task".into(),
            lease_expires_at: Some(input.observed_at + 600),
            owner_pid_alive: true,
            dwell_secs: 9000,
            ..Default::default()
        },
        // Uncertain write: MUST advise receipt reconciliation, not blind retry.
        LeaseObservation {
            task_id: "uncertain-task".into(),
            claim_generation: Some("gen-u".into()),
            uncertain_write: true,
            ..Default::default()
        },
        // Expired dead-PID lease: advises orchestrator reconcile.
        LeaseObservation {
            task_id: "wedged-task".into(),
            lease_expires_at: Some(input.observed_at - 10),
            owner_pid_alive: false,
            ..Default::default()
        },
    ];
    input.worktrees = vec![
        WorktreeObservation {
            path: "/Users/alice/pool/live-wt".into(),
            is_registered_worktree: true,
            bound_to_live_slot: true,
            ..Default::default()
        },
        WorktreeObservation {
            path: "/Users/alice/pool/dirty-wt".into(),
            is_registered_worktree: true,
            is_dirty: true,
            ..Default::default()
        },
        WorktreeObservation {
            path: "/Users/alice/pool/unpushed-wt".into(),
            is_registered_worktree: true,
            unpushed_commits: 1,
            ..Default::default()
        },
        WorktreeObservation {
            path: "/Users/alice/pool/clean-orphan".into(),
            branch: Some("work/old".into()),
            is_registered_worktree: true,
            ..Default::default()
        },
    ];

    let report = diagnose(&input);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.task_ids.contains(&"live-task".to_owned()))
    );
    assert!(report.actions.iter().any(|a| matches!(
        a,
        SafeRecoveryAction::AdviseReceiptReconciliation { task_id, .. } if task_id == "uncertain-task"
    )));
    assert!(report.actions.iter().any(|a| matches!(
        a,
        SafeRecoveryAction::AdviseOrchestratorReconcile { task_id: Some(t), .. } if t == "wedged-task"
    )));
    let pruned: Vec<_> = report
        .actions
        .iter()
        .filter_map(|a| match a {
            SafeRecoveryAction::PruneSafeOrphanWorktree { path, .. } => Some(path.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(pruned, vec!["<redacted>/clean-orphan"]);
}

#[test]
fn error_signature_is_stable_across_volatile_pids_and_timestamps() {
    let cls = FailureClass::HarnessBug(HarnessBugReason::RepeatedDeterministicCrash);
    let sig1 = compute_error_signature(cls, "agentd", "crash", "worker pid=1234 ts=1000 crashed");
    let sig2 = compute_error_signature(cls, "agentd", "crash", "worker pid=9876 ts=2000 crashed");
    assert_eq!(sig1, sig2);
    assert_eq!(sig1.len(), 64);
}
