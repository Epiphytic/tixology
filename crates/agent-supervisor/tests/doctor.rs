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

    // S2: A queue hold alone MUST NOT turn a stalled review queue into
    // `github_outage` or mask an unhealthy daemon!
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

    // S2 remainder: single human-blocked slot MUST NOT hide `ready_not_ingested`.
    let mut hb_slot = healthy_input();
    hb_slot.queue.ready_count = 2;
    hb_slot.queue.orchestrator_ingested_ready = false;
    hb_slot.queue.max_ready_dwell_secs = 7200;
    hb_slot.symptoms.push(SymptomSignal {
        component: "supervision".into(),
        code: "human_blocked".into(),
        message: "slot-1 human blocked".into(),
        ..Default::default()
    });
    let hb_rep = diagnose(&hb_slot);
    let rni = hb_rep
        .findings
        .iter()
        .find(|f| f.code == "ready_not_ingested")
        .expect("ready_not_ingested finding");
    assert_eq!(
        rni.classification,
        FailureClass::HarnessBug(HarnessBugReason::OrchestratorStuckNoProgress)
    );
}

#[test]
fn classification_uses_exact_codes_and_component_status_pairs() {
    // S1 + V2-S2 + V2-N4: Provider & GitHub HTTP errors -> ExternalFailure.
    for (comp, status, expected_reason) in [
        (
            "anthropic",
            529,
            ExternalFailureReason::AiProviderAuthOrQuota,
        ),
        (
            "anthropic_api",
            429,
            ExternalFailureReason::AiProviderAuthOrQuota,
        ),
        (
            "claude-code",
            429,
            ExternalFailureReason::AiProviderAuthOrQuota,
        ),
        (
            "codex-cli",
            500,
            ExternalFailureReason::AiProviderAuthOrQuota,
        ),
        ("openai", 500, ExternalFailureReason::AiProviderAuthOrQuota),
        ("openai", 408, ExternalFailureReason::AiProviderAuthOrQuota),
        ("claude", 401, ExternalFailureReason::AiProviderAuthOrQuota),
        ("github", 401, ExternalFailureReason::GitHubAuthFailed),
        ("github", 403, ExternalFailureReason::GitHubAuthFailed),
        (
            "github_actions",
            401,
            ExternalFailureReason::GitHubAuthFailed,
        ),
        ("github", 503, ExternalFailureReason::GitHubOutage),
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

    // V2-S2: Component-specific external codes.
    assert_eq!(
        classify_symptom(&SymptomSignal {
            component: "openai".into(),
            code: "insufficient_quota".into(),
            ..Default::default()
        }),
        FailureClass::ExternalFailure(ExternalFailureReason::AiProviderAuthOrQuota)
    );
    assert_eq!(
        classify_symptom(&SymptomSignal {
            component: "anthropic".into(),
            code: "timeout".into(),
            ..Default::default()
        }),
        FailureClass::ExternalFailure(ExternalFailureReason::AiProviderAuthOrQuota)
    );
    assert_eq!(
        classify_symptom(&SymptomSignal {
            component: "github".into(),
            code: "timeout".into(),
            ..Default::default()
        }),
        FailureClass::ExternalFailure(ExternalFailureReason::GitHubOutage)
    );

    // V2-S2 reverse + S1 deceptive substrings -> HarnessBug!
    for (comp, code, msg) in [
        ("agentd", "connection_refused", "daemon socket unreachable"),
        ("lease", "token_expired", "local lease token expired"),
        (
            "agentd",
            "claim_unauthorized",
            "claim rejected unexpectedly",
        ),
        ("agentd", "commit_author_mismatch", "author header mismatch"),
        ("agentd", "no_room_in_slot", "slot accounting overflow"),
        (
            "agentd",
            "panic",
            "thread panicked while handling accredited user",
        ),
    ] {
        let cls = classify_symptom(&SymptomSignal {
            component: comp.into(),
            code: code.into(),
            message: msg.into(),
            ..Default::default()
        });
        assert!(
            cls.is_harness_bug(),
            "expected harness_bug for ({comp}, {code}), got {cls:?}"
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
            "Nostr eyJhbGciOiJIUzI1NiJ9abcdef123456",
            "eyJhbGciOiJIUzI1NiJ9abcdef123456",
        ),
        (
            r#"{"auth":"Nostr abcDEF1234567890+/=="}"#,
            "abcDEF1234567890+/==",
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
        ("sk_live_1234567890abcdef", "sk_live_1234567890abcdef"),
        ("npm_1234567890abcdef", "npm_1234567890abcdef"),
        ("xapp-1-A0123-456789-abcdef", "xapp-1-A0123-456789-abcdef"),
        ("xoxs-123456-abcdef", "xoxs-123456-abcdef"),
        ("xoxb-123456-abcdef", "xoxb-123456-abcdef"),
        ("xoxp-123456-abcdef", "xoxp-123456-abcdef"),
        ("xoxa-123456-abcdef", "xoxa-123456-abcdef"),
        ("glpat-abcDEF123456", "glpat-abcDEF123456"),
        ("AIzaSyD1234567890abcdefghij", "AIzaSyD1234567890abcdefghij"),
        ("AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"),
        (
            "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ),
        (
            "GITHUB_TOKEN=ghp_superSecretEnvToken",
            "ghp_superSecretEnvToken",
        ),
        (
            "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "wJalrXUtnFEMI",
        ),
        ("ANTHROPIC_API_KEY=sk-ant-secret12345", "sk-ant-secret12345"),
        ("DB_PASSWORD=verySecretDbPass", "verySecretDbPass"),
        ("client_secret=myClientSecret", "myClientSecret"),
        (
            "https://api.example.com/hook?access_token=querySecret99",
            "querySecret99",
        ),
        ("password = spacedSecretVal", "spacedSecretVal"),
        ("--token cliFlagSecret", "cliFlagSecret"),
        (
            r#"{"password": "jsonSecretPassword"}"#,
            "jsonSecretPassword",
        ),
        ("x-api-key: myHeaderApiKey99", "myHeaderApiKey99"),
        ("Cookie: session=abc123def456", "session=abc123def456"),
        ("password=mySuperSecretPassword", "mySuperSecretPassword"),
        ("token=shortTok", "shortTok"),
        ("secret=topSecretVal", "topSecretVal"),
        ("api_key=myApiKey123", "myApiKey123"),
        (
            "postgres://alice:hunter2@db.internal:5432/app",
            "alice:hunter2",
        ),
        ("postgres://alice:p/a@ss@db.internal:5432/app", "p/a@ss"),
        ("failed at /Users/alice/secret/key", "/Users/alice"),
        ("failed at file:///Users/liam/secrets.txt", "/Users/liam"),
        (
            "failed at `/Users/liam/my docs/key.pem`",
            "/Users/liam/my docs",
        ),
        ("cc -I/Users/alice/include main.c", "/Users/alice/include"),
        ("temp /var/folders/xx/yy/T/secret", "/var/folders/xx"),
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

    for raw_id in [
        "ghp_secretToken999999",
        "run-ghp_secretToken999999",
        "nsec1qpzry9x8gf2tvdw0s3jn54khce6mua7l",
        "task_nsec1qpzry9x8gf2tvdw0s3jn54khce6mua7l",
        "sk-ant-api03-supersecret",
        "job-sk-ant-api03-supersecret",
    ] {
        assert_eq!(
            sanitize_structured_id(raw_id, 128),
            "[REDACTED]",
            "leaked id: {raw_id}"
        );
    }
}

#[test]
fn harness_bugs_include_sanitized_evidence_and_normalized_bodies() {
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
    // V2-S6 / V3-B5: Dynamic evidence lives in `evidence_note` so the keyed
    // proposal `description` stays strictly stable across occurrences (zero 409).
    assert!(hook_prop.evidence_note.contains("plan-a"));
    assert!(hook_prop.evidence_note.contains("gen-1"));
    assert!(hook_prop.evidence_note.contains("run-wave16"));
    assert!(hook_prop.evidence_note.contains("rcpt-1"));
    assert!(hook_prop.evidence_note.contains("Exit code: 2"));
    assert!(!hook_prop.description.contains("run-wave16"));
    assert!(!hook_prop.description.contains("gen-1"));

    // V3-B5: Same symptom with different run_id / claim_generation / task_id
    // produces the EXACT same idempotency_key, title, and description.
    let mut occ2 = healthy_input();
    occ2.run_id = Some("run-wave17".into());
    occ2.workflow_version = Some("v2".into());
    occ2.symptoms = vec![SymptomSignal {
        component: "agent-turn".into(),
        code: "hook_protocol_error".into(),
        message: "Hook failed with TIXOLOGY_LEASE_TOKEN=othersecret and /Users/bob/other".into(),
        task_id: Some("plan-z".into()),
        claim_generation: Some("gen-99".into()),
        receipt_ids: vec!["rcpt-99".into()],
        exit_code: Some(9),
        ..Default::default()
    }];
    let occ2_rep = diagnose(&occ2);
    let occ2_prop = &occ2_rep.bug_proposals[0];
    assert_eq!(occ2_prop.idempotency_key, hook_prop.idempotency_key);
    assert_eq!(occ2_prop.title, hook_prop.title);
    assert_eq!(occ2_prop.description, hook_prop.description);
    assert!(occ2_prop.evidence_note.contains("run-wave17"));

    // V2-S3: `retry=7` and `retry=8` share BOTH the exact same key AND body!
    let mut r7 = healthy_input();
    r7.symptoms = vec![SymptomSignal {
        component: "agentd".into(),
        code: "crash".into(),
        message: "worker (pid 123) failed retry=7 attempt 3/5 took 120ms 0x7ffabc exhausted (4)"
            .into(),
        ..Default::default()
    }];
    let mut r8 = healthy_input();
    r8.symptoms = vec![SymptomSignal {
        component: "agentd".into(),
        code: "crash".into(),
        message: "worker (pid 999) failed retry=8 attempt 4/5 took 450ms 0x999def exhausted (5)"
            .into(),
        ..Default::default()
    }];
    let rep7 = diagnose(&r7);
    let rep8 = diagnose(&r8);
    assert_eq!(
        rep7.bug_proposals[0].idempotency_key,
        rep8.bug_proposals[0].idempotency_key
    );
    assert_eq!(
        rep7.bug_proposals[0].description,
        rep8.bug_proposals[0].description
    );
}

#[test]
fn healthy_transitions_and_retention_gaps() {
    let mut input = healthy_input();
    input.queue = QueueHealthObservation {
        total_open: 3,
        blocked_count: 3,
        max_blocked_dwell_secs: 10,
        ..Default::default()
    };
    input.leases = vec![
        LeaseObservation {
            task_id: "just-exited-old-hb".into(),
            worker_exited_without_receipt: true,
            dwell_secs: 900,
            exited_at: Some(input.observed_at - 5),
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
    input.worktrees.push(WorktreeObservation {
        path: "/tmp/pool/wt-young-dirty".into(),
        is_registered_worktree: true,
        is_dirty: true,
        age_secs: 5,
        ..Default::default()
    });
    input.symptoms.push(SymptomSignal {
        component: "roles".into(),
        code: "role_queue_pending".into(),
        message: "role pending briefly".into(),
        dwell_secs: Some(15),
        ..Default::default()
    });
    let report = diagnose(&input);
    assert!(report.healthy, "unexpected findings: {:?}", report.findings);

    // V2-N2: retention_gap_count > 0 emits a concrete finding.
    let mut gap_in = healthy_input();
    gap_in.journal.retention_gap_count = 2;
    let gap_rep = diagnose(&gap_in);
    assert!(!gap_rep.healthy);
    assert!(
        gap_rep
            .findings
            .iter()
            .any(|f| f.code == "capture_retention_gap")
    );
}

#[test]
fn error_signature_avoids_collisions_and_normalizes_retries_and_hex_ids() {
    let cls = FailureClass::HarnessBug(HarnessBugReason::RepeatedDeterministicCrash);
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

    // HTTP 404 vs HTTP 500 MUST NOT collide (V2-S3).
    assert_ne!(
        compute_error_signature(cls, "agentd", "http_err", "upstream returned HTTP 404"),
        compute_error_signature(cls, "agentd", "http_err", "upstream returned HTTP 500"),
    );

    // Differences past word 32 MUST NOT collide (V2-S3).
    let prefix = "word ".repeat(40);
    assert_ne!(
        compute_error_signature(cls, "agentd", "crash", &format!("{prefix}alpha")),
        compute_error_signature(cls, "agentd", "crash", &format!("{prefix}beta")),
    );

    // Distinct paths with distinct bug text MUST NOT collide.
    assert_ne!(
        compute_error_signature(
            cls,
            "agentd",
            "hook_protocol_error",
            "reading /Users/alice/foo failed: missing field bar",
        ),
        compute_error_signature(
            cls,
            "agentd",
            "hook_protocol_error",
            "reading /Users/bob/baz failed: invalid utf8 sequence",
        ),
    );
}

#[test]
fn round3_redaction_classification_signature_and_serde_regressions() {
    // V3-B4: Ordinary task IDs containing `sk-` inside a word MUST NOT be redacted.
    for safe_id in [
        "task-fix-login-flow",
        "subtask-update-docs",
        "risk-assessment-tooling",
    ] {
        assert_eq!(
            sanitize_structured_id(safe_id, 128),
            safe_id,
            "ordinary id was falsely redacted: {safe_id}"
        );
        assert_eq!(redact_text(safe_id, 128), safe_id);
    }
    // Real prefixed tokens still redact even after `-` or `_`!
    for secret_id in [
        "job-sk-ant-api03-secret123456",
        "run-ghp_1234567890abcdef",
        "sk-proj-1234567890abcdef",
    ] {
        assert_eq!(sanitize_structured_id(secret_id, 128), "[REDACTED]");
    }

    // V3-S1: New key names, escaped JSON, URL passwords with , ; ), new tokens,
    // strict 64-hex exemptions, and @{ prefix paths.
    let v3_cases = [
        ("--api-key superCliApiKey99", "superCliApiKey99"),
        ("clientSecret=myCamelClientSec", "myCamelClientSec"),
        ("accessToken=myCamelAccessTok", "myCamelAccessTok"),
        ("dbPassword=myCamelDbPassword", "myCamelDbPassword"),
        ("PGPASSWORD=pgSecretPassValue", "pgSecretPassValue"),
        ("SIGNING_KEY=mySigningKeyValue", "mySigningKeyValue"),
        ("SSH_PASSPHRASE=mySshPassPhrase", "mySshPassPhrase"),
        ("credentials=userCredsBlob123", "userCredsBlob123"),
        (
            r#"{\"password\": \"escapedJsonSecretPw\"}"#,
            "escapedJsonSecretPw",
        ),
        (r#"{\"token\": \"escapedJsonTokVal\"}"#, "escapedJsonTokVal"),
        (
            "postgres://bob:pw,with;semi)@db.internal:5432/app",
            "pw,with;semi)",
        ),
        ("hf_abcDEF1234567890", "hf_abcDEF1234567890"),
        ("glsa_abcDEF1234567890", "glsa_abcDEF1234567890"),
        ("whsec_abcDEF1234567890", "whsec_abcDEF1234567890"),
        (
            "SG.abcDEF1234567890.xyz987654321",
            "SG.abcDEF1234567890.xyz987654321",
        ),
        ("xoxe-123456-abcdef", "xoxe-123456-abcdef"),
        (
            "ncryptsec1qpzry9x8gf2tvdw0s3jn54khce6mua7l",
            "ncryptsec1qpzry9x8gf2tvdw0s3jn54khce6mua7l",
        ),
        (
            "key-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ),
        (
            "nsec_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        ),
        ("@/Users/alice/private.pem", "/Users/alice/private.pem"),
        ("{/Users/alice/config.toml}", "/Users/alice/config.toml"),
    ];
    for (input, secret) in v3_cases {
        let out = redact_text(input, 512);
        assert!(!out.contains(secret), "V3-S1 leak for `{input}` -> `{out}`");
        assert!(
            out.contains("[REDACTED]"),
            "V3-S1 missing [REDACTED] for `{input}` -> `{out}`"
        );
    }
    // Entity IDs with known prefixes (`plan-`, `bug-`, `finding-`) remain exempted.
    let hex64 = "c".repeat(64);
    for allowed_prefix in ["plan-", "bug-", "finding-"] {
        let id = format!("{allowed_prefix}{hex64}");
        assert_eq!(sanitize_structured_id(&id, 128), id);
    }

    // V3-S4: Classification gaps.
    for (comp, code, status, expected) in [
        (
            "claude",
            "authentication_error",
            None,
            FailureClass::ExternalFailure(ExternalFailureReason::AiProviderAuthOrQuota),
        ),
        (
            "claude",
            "invalid_api_key",
            None,
            FailureClass::ExternalFailure(ExternalFailureReason::AiProviderAuthOrQuota),
        ),
        (
            "openai",
            "server_error",
            None,
            FailureClass::ExternalFailure(ExternalFailureReason::AiProviderAuthOrQuota),
        ),
        (
            "openrouter",
            "rate_limit",
            Some(429),
            FailureClass::ExternalFailure(ExternalFailureReason::AiProviderAuthOrQuota),
        ),
        (
            "bedrock",
            "rate_limit",
            Some(429),
            FailureClass::ExternalFailure(ExternalFailureReason::AiProviderAuthOrQuota),
        ),
        (
            "vertex",
            "rate_limit",
            Some(429),
            FailureClass::ExternalFailure(ExternalFailureReason::AiProviderAuthOrQuota),
        ),
        (
            "cloudflare",
            "timeout",
            None,
            FailureClass::ExternalFailure(ExternalFailureReason::CloudflareOutage),
        ),
        (
            "origin",
            "timeout",
            None,
            FailureClass::ExternalFailure(ExternalFailureReason::OriginNetworkOutage),
        ),
    ] {
        assert_eq!(
            classify_symptom(&SymptomSignal {
                component: comp.into(),
                code: code.into(),
                http_status: status,
                ..Default::default()
            }),
            expected,
            "V3-S4 wrong classification for ({comp}, {code}, {status:?})"
        );
    }
    for comp in ["tix-agentd", "fleet_orchestrator"] {
        assert!(
            classify_symptom(&SymptomSignal {
                component: comp.into(),
                code: "connection_refused".into(),
                message: "connection refused".into(),
                ..Default::default()
            })
            .is_harness_bug(),
            "V3-S4 {comp} connection_refused must be HarnessBug"
        );
    }

    // V3-S5: Signatures preserve distinct codes/lines and normalize drift tokens.
    let cls = FailureClass::HarnessBug(HarnessBugReason::RepeatedDeterministicCrash);
    assert_ne!(
        compute_error_signature(cls, "agentd", "err", "HTTP/1.1 404 Not Found"),
        compute_error_signature(cls, "agentd", "err", "HTTP/1.1 500 Internal Server Error"),
    );
    assert_ne!(
        compute_error_signature(cls, "agentd", "err", "status 404"),
        compute_error_signature(cls, "agentd", "err", "status 500"),
    );
    assert_ne!(
        compute_error_signature(cls, "agentd", "err", "worker exit code 1"),
        compute_error_signature(cls, "agentd", "err", "worker exit code 137"),
    );
    assert_ne!(
        compute_error_signature(cls, "agentd", "err", "panic at main.rs line 10"),
        compute_error_signature(cls, "agentd", "err", "panic at main.rs line 99"),
    );
    assert_eq!(
        compute_error_signature(
            cls,
            "agentd",
            "err",
            "[2026-12-26T01:02:03Z] attempt #3 took 12s (3/5) port=8080 /tmp/foo/a",
        ),
        compute_error_signature(
            cls,
            "agentd",
            "err",
            "[2026-12-27T09:08:07Z] attempt #7 took 1.5s (4/5) port=9090 /tmp/bar/b",
        ),
    );
    assert_eq!(
        compute_error_signature(cls, "agentd", "err", "temp /var/folders/xx/yy/T/a"),
        compute_error_signature(cls, "agentd", "err", "temp /var/folders/zz/ww/T/b"),
    );

    // V3-N2: JSON serialization of GitHubAuthFailed matches reason_code().
    let json = serde_json::to_value(ExternalFailureReason::GitHubAuthFailed).unwrap();
    assert_eq!(json, serde_json::json!("github_auth_failed"));
    assert_eq!(
        FailureClass::ExternalFailure(ExternalFailureReason::GitHubAuthFailed).reason_code(),
        "github_auth_failed"
    );
}

#[test]
fn round4_redaction_variants_and_signature_normalizer() {
    // V4-S4: Normalized key names, doubly-escaped JSON, escaped quotes inside
    // escaped JSON values, and `]` in URL passwords.
    let cases = [
        ("authToken=myAuthTok12345", "myAuthTok12345"),
        ("apiToken=myApiTok12345", "myApiTok12345"),
        ("sessionToken=mySessTok12345", "mySessTok12345"),
        ("userPassword=myUserPass12345", "myUserPass12345"),
        ("signingKey=mySignKey12345", "mySignKey12345"),
        ("sshPassphrase=mySshPhrase12345", "mySshPhrase12345"),
        ("secretKey=mySecretKey12345", "mySecretKey12345"),
        ("secretAccessKey=mySecAccKey12345", "mySecAccKey12345"),
        ("credential=myCredBlob12345", "myCredBlob12345"),
        ("--private-key myCliPrivKey123", "myCliPrivKey123"),
        (
            r#"{\\"password\\": \\"doublyEscapedPw99\\"}"#,
            "doublyEscapedPw99",
        ),
        (
            r#"{\\\\\\\"password\\\\\\\": \\\\\\\"tripleEscapedPw99\\\\\\\"}"#,
            "tripleEscapedPw99",
        ),
        (r#"{\"password\": \"pw\\\"withQuote99\"}"#, "withQuote99"),
        (
            "postgres://alice:pw]bracket@db.internal:5432/app",
            "pw]bracket",
        ),
    ];
    for (input, secret) in cases {
        let out = redact_text(input, 512);
        assert!(!out.contains(secret), "V4-S4 leak for `{input}` -> `{out}`");
        assert!(
            out.contains("[REDACTED]"),
            "V4-S4 missing [REDACTED] for `{input}` -> `{out}`"
        );
    }

    // V6-B1: Already-redacted lowercase `[redacted]` must NOT be re-redacted
    // into `[REDACTED]]`!
    assert_eq!(
        redact_text("github_token=[redacted]", 128),
        "github_token=[redacted]"
    );
    assert_eq!(
        redact_text("GITHUB_TOKEN=[REDACTED]", 128),
        "GITHUB_TOKEN=[REDACTED]"
    );

    // V4-N1: Preserve distinct status/exit/signal codes and normalize drift tokens.
    let cls = FailureClass::HarnessBug(HarnessBugReason::RepeatedDeterministicCrash);
    assert_ne!(
        compute_error_signature(cls, "agentd", "err", "status: 404"),
        compute_error_signature(cls, "agentd", "err", "status: 500"),
    );
    assert_ne!(
        compute_error_signature(cls, "agentd", "err", "status code 404"),
        compute_error_signature(cls, "agentd", "err", "status code 500"),
    );
    assert_ne!(
        compute_error_signature(cls, "agentd", "err", "exit code: 1"),
        compute_error_signature(cls, "agentd", "err", "exit code: 137"),
    );
    assert_ne!(
        compute_error_signature(cls, "agentd", "err", "exited with code 1"),
        compute_error_signature(cls, "agentd", "err", "exited with code 137"),
    );
    assert_ne!(
        compute_error_signature(cls, "agentd", "err", "killed by signal 9"),
        compute_error_signature(cls, "agentd", "err", "killed by signal 11"),
    );
    assert_eq!(
        compute_error_signature(
            cls,
            "agentd",
            "err",
            "attempt #3: (attempt 3/5) took 1.5ms 2m at 127.0.0.1:4123 path=/private/tmp/a",
        ),
        compute_error_signature(
            cls,
            "agentd",
            "err",
            "attempt #8: (attempt 4/5) took 9.2ms 5m at 127.0.0.1:9999 path=/tmp/b",
        ),
    );
    assert_eq!(
        compute_error_signature(cls, "agentd", "err", r#"file="/private/tmp/x""#),
        compute_error_signature(cls, "agentd", "err", r#"file="/tmp/y""#),
    );
}
