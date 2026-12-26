use tixology_agent_supervisor::doctor::{
    BACKOFF_SECS, DEFAULT_RECONCILE_GRACE_SECS, DoctorInput, ExternalFailureReason, FailureClass,
    HarnessBugReason, JournalObservation, LeaseObservation, QueueHealthObservation,
    SafeRecoveryAction, SymptomSignal, TriggerKind, WorktreeObservation, classify_symptom,
    compute_error_signature, diagnose, redact_text, sanitize_structured_id,
};

fn healthy_input() -> DoctorInput {
    DoctorInput {
        observed_at: 1_800_000_000,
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
fn default_input_matches_healthy_host_and_is_strict_noop() {
    // B1: Default() must report a healthy host (all health flags true).
    let def = DoctorInput::default();
    assert!(def.orchestrator_daemon_healthy);
    assert!(def.session_valid);
    assert!(def.credentials_valid);
    assert!(def.keychain_unlocked);
    let def_report = diagnose(&def);
    assert!(def_report.healthy);
    assert_eq!(def_report.external_count, 0);
    assert_eq!(def_report.harness_bug_count, 0);
    assert_eq!(def_report.actions, vec![SafeRecoveryAction::NoOpHealthy]);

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
fn external_failures_log_and_backoff_without_hiding_unrelated_stalls() {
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

    // S2: A human hold alone MUST NOT turn an unrelated stalled review queue
    // into `github_outage` or mask an unhealthy daemon!
    let mut scoped = healthy_input();
    scoped.queue.human_hold_active = true;
    scoped.queue.awaiting_review_count = 2;
    scoped.queue.max_review_dwell_secs = 7200;
    scoped.orchestrator_daemon_healthy = false;
    let scoped_report = diagnose(&scoped);
    let review_finding = scoped_report
        .findings
        .iter()
        .find(|f| f.code == "stalled_review_queue")
        .expect("review stall finding");
    assert_eq!(
        review_finding.classification,
        FailureClass::HarnessBug(HarnessBugReason::StalledQueueSlaBreach)
    );
    let daemon_finding = scoped_report
        .findings
        .iter()
        .find(|f| f.code == "daemon_unhealthy")
        .expect("daemon finding");
    assert_eq!(
        daemon_finding.classification,
        FailureClass::HarnessBug(HarnessBugReason::OrchestratorStuckNoProgress)
    );
}

#[test]
fn classification_uses_exact_codes_and_component_status_pairs() {
    // S1: Provider & GitHub HTTP errors -> ExternalFailure.
    for (comp, status, expected_reason) in [
        (
            "anthropic",
            529,
            ExternalFailureReason::AiProviderAuthOrQuota,
        ),
        ("openai", 500, ExternalFailureReason::AiProviderAuthOrQuota),
        ("claude", 401, ExternalFailureReason::AiProviderAuthOrQuota),
        ("github", 401, ExternalFailureReason::GitHubOutage),
        ("github", 403, ExternalFailureReason::GitHubOutage),
        ("cloudflare", 522, ExternalFailureReason::CloudflareOutage),
    ] {
        let cls = classify_symptom(&SymptomSignal {
            component: comp.into(),
            code: "http_error".into(),
            message: format!("HTTP {status}"),
            http_status: Some(status),
            ..Default::default()
        });
        assert_eq!(
            cls,
            FailureClass::ExternalFailure(expected_reason),
            "expected external for ({comp}, {status})"
        );
    }

    // S1: Internal bugs with deceptive substrings -> HarnessBug!
    for (code, msg) in [
        ("claim_unauthorized", "claim rejected unexpectedly"),
        ("commit_author_mismatch", "author header mismatch"),
        ("no_room_in_slot", "slot accounting overflow"),
        ("panic", "thread panicked while handling accredited user"),
    ] {
        let cls = classify_symptom(&SymptomSignal {
            component: "agentd".into(),
            code: code.into(),
            message: msg.into(),
            ..Default::default()
        });
        assert!(
            cls.is_harness_bug(),
            "expected harness_bug for code={code} msg={msg}, got {cls:?}"
        );
    }
}

#[test]
fn redacts_all_secret_credential_path_and_email_forms_across_all_fields() {
    let cases = [
        (
            "Authorization: Nostr eyJhbGciOiJIUzI1NiJ9abc",
            "eyJhbGciOiJIUzI1NiJ9abc",
        ),
        (
            "Authorization: Bearer secret-bearer-tok",
            "secret-bearer-tok",
        ),
        ("Authorization: Basic dXNlcjpwYXNzMTIz", "dXNlcjpwYXNzMTIz"),
        ("Basic dXNlcjpwYXNzMTIz", "dXNlcjpwYXNzMTIz"),
        (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        ),
        ("token ghp_1234567890abcdef", "ghp_1234567890abcdef"),
        ("token gho_1234567890abcdef", "gho_1234567890abcdef"),
        ("token ghu_1234567890abcdef", "ghu_1234567890abcdef"),
        ("token ghs_1234567890abcdef", "ghs_1234567890abcdef"),
        ("token ghr_1234567890abcdef", "ghr_1234567890abcdef"),
        ("token github_pat_11AAABBBCCC", "github_pat_11AAABBBCCC"),
        (
            "key nsec1qpzry9x8gf2tvdw0s3jn54khce6mua7l",
            "nsec1qpzry9x8gf2tvdw0s3jn54khce6mua7l",
        ),
        (
            "sk-ant-api03-secretvalue12345",
            "sk-ant-api03-secretvalue12345",
        ),
        (
            "sk-proj-1234567890abcdef1234",
            "sk-proj-1234567890abcdef1234",
        ),
        ("xoxb-123456-abcdef", "xoxb-123456-abcdef"),
        ("xoxp-123456-abcdef", "xoxp-123456-abcdef"),
        ("xoxa-123456-abcdef", "xoxa-123456-abcdef"),
        ("glpat-abcDEF123456", "glpat-abcDEF123456"),
        ("AIzaSyD1234567890abcdefghij", "AIzaSyD1234567890abcdefghij"),
        ("AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"),
        ("password=mySuperSecretPassword", "mySuperSecretPassword"),
        ("token=shortTok", "shortTok"),
        ("secret=topSecretVal", "topSecretVal"),
        ("api_key=myApiKey123", "myApiKey123"),
        (
            "postgres://alice:hunter2@db.internal:5432/app",
            "alice:hunter2",
        ),
        ("failed at /Users/alice/secret/key", "/Users/alice"),
        ("failed at /home/bob/.ssh/id_ed25519", "/home/bob"),
        ("failed at /root/.config/secret", "/root/.config"),
        (
            "failed at /private/var/folders/xx/tmp",
            "/private/var/folders",
        ),
        ("failed at /Volumes/Encrypted/keys", "/Volumes/Encrypted"),
        ("failed at ~/.tixology/identity.key", "~/.tixology"),
        (
            "contact alice.smith@example.org for access",
            "alice.smith@example.org",
        ),
    ];
    for (input, secret) in cases {
        let out = redact_text(input, 512);
        assert!(
            !out.contains(secret),
            "secret leaked for input `{input}` -> `{out}`"
        );
        assert!(
            out.contains("[REDACTED]"),
            "missing [REDACTED] marker for `{input}` -> `{out}`"
        );
    }

    // Structured IDs must also redact embedded tokens (B6).
    for raw_id in [
        "ghp_secretToken999999",
        "nsec1qpzry9x8gf2tvdw0s3jn54khce6mua7l",
        "sk-ant-api03-supersecret",
    ] {
        assert_eq!(sanitize_structured_id(raw_id, 128), "[REDACTED]");
    }
}

#[test]
fn harness_bugs_file_stable_idempotent_redacted_proposals() {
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
        dwell_secs: DEFAULT_RECONCILE_GRACE_SECS + 5,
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
    assert!(hook_prop.evidence_note.contains("plan-a"));
    assert!(hook_prop.evidence_note.contains("gen-1"));
    assert!(hook_prop.evidence_note.contains("run-wave16"));
    assert!(hook_prop.evidence_note.contains("rcpt-1"));
    assert_eq!(hook_prop.idempotency_key.len(), "agent-doctor-".len() + 32);

    // B5: Varying run_id / claim_generation / receipt_ids MUST produce the
    // exact same submitted `description` and `idempotency_key`.
    let mut input2 = input.clone();
    input2.run_id = Some("run-wave17".into());
    input2.symptoms[0].claim_generation = Some("gen-99".into());
    input2.symptoms[0].receipt_ids = vec!["rcpt-99".into()];
    let report2 = diagnose(&input2);
    let hook_prop2 = report2
        .bug_proposals
        .iter()
        .find(|p| p.reason == HarnessBugReason::HookProtocolFailure)
        .expect("hook proposal present");
    assert_eq!(hook_prop.idempotency_key, hook_prop2.idempotency_key);
    assert_eq!(hook_prop.description, hook_prop2.description);
}

#[test]
fn healthy_transitions_do_not_file_premature_bugs() {
    // S4: `all_tickets_blocked` requires dwell SLA; `worker_exited_without_receipt`
    // requires empty receipts AND elapsed reconciliation grace window.
    let mut input = healthy_input();
    input.queue = QueueHealthObservation {
        total_open: 3,
        blocked_count: 3,
        max_blocked_dwell_secs: 10,
        ..Default::default()
    };
    input.leases = vec![
        LeaseObservation {
            task_id: "just-exited".into(),
            worker_exited_without_receipt: true,
            dwell_secs: 5,
            ..Default::default()
        },
        LeaseObservation {
            task_id: "exited-with-receipt".into(),
            worker_exited_without_receipt: true,
            dwell_secs: 600,
            receipt_ids: vec!["rcpt-ok".into()],
            ..Default::default()
        },
    ];
    let report = diagnose(&input);
    assert!(report.healthy, "unexpected findings: {:?}", report.findings);
}

#[test]
fn preserves_live_leases_uncertain_writes_and_dirty_ignored_young_or_unpushed_worktrees() {
    let mut input = healthy_input();
    input.leases = vec![
        LeaseObservation {
            task_id: "live-task".into(),
            lease_expires_at: Some(input.observed_at + 600),
            owner_pid_alive: true,
            dwell_secs: 9000,
            ..Default::default()
        },
        LeaseObservation {
            task_id: "uncertain-task".into(),
            claim_generation: Some("gen-u".into()),
            uncertain_write: true,
            ..Default::default()
        },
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
            age_secs: 10_000,
            ..Default::default()
        },
        WorktreeObservation {
            path: "/Users/alice/pool/dirty-wt".into(),
            is_registered_worktree: true,
            is_dirty: true,
            age_secs: 10_000,
            ..Default::default()
        },
        WorktreeObservation {
            path: "/Users/alice/pool/ignored-wt".into(),
            is_registered_worktree: true,
            has_ignored_files: true,
            age_secs: 10_000,
            ..Default::default()
        },
        WorktreeObservation {
            path: "/Users/alice/pool/young-wt".into(),
            is_registered_worktree: true,
            age_secs: 60,
            ..Default::default()
        },
        WorktreeObservation {
            path: "/Users/alice/pool/unpushed-wt".into(),
            is_registered_worktree: true,
            unpushed_commits: 1,
            age_secs: 10_000,
            ..Default::default()
        },
        WorktreeObservation {
            path: "/Users/alice/pool/clean-orphan".into(),
            branch: Some("work/old".into()),
            is_registered_worktree: true,
            age_secs: 10_000,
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
fn error_signature_avoids_collisions_and_normalizes_retries_and_hex_ids() {
    let cls = FailureClass::HarnessBug(HarnessBugReason::RepeatedDeterministicCrash);
    // Stable across volatile PIDs, timestamps, retry numbers, and short hex IDs (S3).
    let sig1 = compute_error_signature(
        cls,
        "agentd",
        "crash",
        "worker pid=1234 ts=1000 retry 7 id=8f3a-11 crashed",
    );
    let sig2 = compute_error_signature(
        cls,
        "agentd",
        "crash",
        "worker pid=9876 ts=2000 retry 8 id=9b1c-22 crashed",
    );
    assert_eq!(sig1, sig2);
    assert_eq!(sig1.len(), 64);

    // Distinct bugs that share a redacted path MUST NOT collide (S3).
    let path_a = compute_error_signature(
        cls,
        "agentd",
        "hook_protocol_error",
        "reading /Users/alice/foo failed: missing field bar",
    );
    let path_b = compute_error_signature(
        cls,
        "agentd",
        "hook_protocol_error",
        "reading /Users/bob/baz failed: invalid utf8 sequence",
    );
    assert_ne!(path_a, path_b);

    // Distinct lost tickets get distinct signatures & idempotency keys (S3, B5).
    let mut input = healthy_input();
    input.leases = vec![
        LeaseObservation {
            task_id: "ticket-t1".into(),
            worker_exited_without_receipt: true,
            dwell_secs: 120,
            ..Default::default()
        },
        LeaseObservation {
            task_id: "ticket-t2".into(),
            worker_exited_without_receipt: true,
            dwell_secs: 120,
            ..Default::default()
        },
    ];
    let report = diagnose(&input);
    assert_eq!(report.bug_proposals.len(), 2);
    assert_ne!(
        report.bug_proposals[0].error_signature,
        report.bug_proposals[1].error_signature
    );
    assert_ne!(
        report.bug_proposals[0].idempotency_key,
        report.bug_proposals[1].idempotency_key
    );
}
