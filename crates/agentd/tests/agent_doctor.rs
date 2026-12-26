use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

use tixology_agent_journal::Journal;
use tixology_agentd::{
    agent_doctor::{
        AgentDoctorEnrollment, AgentDoctorLedger, BACKOFF_SECS, DoctorDiagnosisInput,
        DoctorExternalReason, DoctorHarnessBugReason, DoctorLeaseObs, DoctorQueueObs,
        DoctorRecoveryAction, DoctorSymptomSignal, DoctorTriggerKind, SafePruneOutcome,
        diagnose_doctor_input, inspect_agent_journal_readonly, inspect_worktrees_readonly,
        safe_prune_orphan_worktree, validate_agent_doctor_grants,
    },
    manager::{Manager, render_doctor_timer},
    review_fix::{GrantAction, TreeGrant, TreeKind},
};

fn to_npub(hex_key: &str) -> String {
    let mut raw = Vec::with_capacity(hex_key.len() / 2);
    for i in (0..hex_key.len()).step_by(2) {
        raw.push(u8::from_str_radix(&hex_key[i..i + 2], 16).unwrap());
    }
    let hrp = bech32::Hrp::parse("npub").unwrap();
    bech32::encode::<bech32::Bech32>(hrp, &raw).unwrap()
}

fn pubkey(byte: u8) -> String {
    tixology_identity::public_key(&format!("{:064x}", byte)).unwrap()
}

#[test]
fn enrollment_and_grants_enforce_aaf01_section_3_7() {
    let mut roles = BTreeMap::new();
    for (name, byte) in [
        ("fleet_orchestrator", 2u8),
        ("reviewer", 3),
        ("review_fixer", 4),
        ("detached_integrator", 5),
        ("release_agent", 6),
    ] {
        roles.insert(name.to_owned(), to_npub(&pubkey(byte)));
    }
    let valid = AgentDoctorEnrollment {
        id: "doctor-1".into(),
        project: "tixology".into(),
        audience: "dev".into(),
        doctor_npub: to_npub(&pubkey(1)),
        fleet_role_npubs: roles.clone(),
        interval_seconds: 3600,
        dwell_sla_secs: 1800,
        dedup_cooldown_secs: 21_600,
        max_recovery_attempts: 3,
        investigation_branch: "/task/investigations/".into(),
        investigation_parent_id: Some("root-inv".into()),
    };
    valid.validate().expect("valid doctor enrollment");

    let mut collided = valid.clone();
    collided.doctor_npub = to_npub(&pubkey(2));
    assert!(collided.validate().is_err());

    let mut bad_branch = valid.clone();
    bad_branch.investigation_branch = "/task/delivery/".into();
    assert!(bad_branch.validate().is_err());

    let ok_grants = vec![
        TreeGrant {
            tree: TreeKind::Task,
            branch: "/task/".into(),
            actions: vec![GrantAction::Read],
        },
        TreeGrant {
            tree: TreeKind::Task,
            branch: "/task/investigations/".into(),
            actions: vec![GrantAction::Suggest],
        },
        TreeGrant {
            tree: TreeKind::Spec,
            branch: "/spec/repository/".into(),
            actions: vec![GrantAction::Read],
        },
        TreeGrant {
            tree: TreeKind::History,
            branch: "/history/repository/".into(),
            actions: vec![GrantAction::Read],
        },
    ];
    validate_agent_doctor_grants(&ok_grants).expect("valid doctor grants");

    let bad_grants = vec![TreeGrant {
        tree: TreeKind::Task,
        branch: "/task/investigations/".into(),
        actions: vec![GrantAction::Read, GrantAction::Write],
    }];
    assert!(validate_agent_doctor_grants(&bad_grants).is_err());
}

#[test]
fn readonly_journal_collector_reads_real_sqlite_journal_without_mutation() {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let db_path = dir.path().join("agent.sqlite");
    let _journal = Journal::create(&db_path, "inst-doctor", 1).unwrap();
    let obs = inspect_agent_journal_readonly(&db_path, "inst-doctor", 1, 0)
        .expect("read-only inspection succeeds");
    assert_eq!(obs.pending_effects, 0);
    assert_eq!(obs.held_effects, 0);
    assert_eq!(obs.pending_deliveries, 0);
    assert_eq!(obs.held_deliveries, 0);

    // Non-empty held counts trigger JournalHeldOperations without external error.
    let mut input = DoctorDiagnosisInput {
        observed_at: 1_800_000_000,
        journal: tixology_agentd::agent_doctor::DoctorJournalObs {
            held_effects: 1,
            ..Default::default()
        },
        ..Default::default()
    };
    let report = diagnose_doctor_input(&input);
    assert!(!report.healthy);
    assert!(
        report
            .triggers
            .contains(&DoctorTriggerKind::JournalHeldOperations)
    );
    assert_eq!(report.harness_bug_count, 1);

    // External failure suppresses false bug filing on stalled queue.
    input.journal.held_effects = 0;
    input.queue = DoctorQueueObs {
        awaiting_review_count: 2,
        max_review_dwell_secs: 7200,
        ..Default::default()
    };
    input.symptoms.push(DoctorSymptomSignal {
        component: "github".into(),
        code: "github_outage".into(),
        message: "GitHub 503".into(),
        http_status: Some(503),
        ..Default::default()
    });
    let ext_report = diagnose_doctor_input(&input);
    assert_eq!(ext_report.harness_bug_count, 0);
    assert!(ext_report.actions.iter().any(|a| matches!(
        a,
        DoctorRecoveryAction::LogAndBackoff {
            reason: DoctorExternalReason::GitHubOutage,
            backoff_secs,
            ..
        } if *backoff_secs == BACKOFF_SECS[0]
    )));
}

#[test]
fn safe_worktree_prune_enforces_containment_cleanliness_and_idempotency() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let pool = tmp.path().join("pool");
    let remote = tmp.path().join("remote.git");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&pool).unwrap();

    let git = |cwd: &Path, args: &[&str]| {
        let out = Command::new("git")
            .current_dir(cwd)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };

    git(tmp.path(), &["init", "--bare", remote.to_str().unwrap()]);
    git(&repo, &["init", "-b", "main"]);
    fs::write(repo.join("README.md"), "hello\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "init"]);
    git(
        &repo,
        &["remote", "add", "origin", remote.to_str().unwrap()],
    );
    git(&repo, &["push", "-u", "origin", "main"]);

    let wt_clean = pool.join("wt-clean");
    let wt_dirty = pool.join("wt-dirty");
    let wt_unpushed = pool.join("wt-unpushed");
    git(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "work/clean",
            wt_clean.to_str().unwrap(),
            "main",
        ],
    );
    git(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "work/dirty",
            wt_dirty.to_str().unwrap(),
            "main",
        ],
    );
    fs::write(wt_dirty.join("dirty.txt"), "wip").unwrap();
    git(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "work/unpushed",
            wt_unpushed.to_str().unwrap(),
            "main",
        ],
    );
    fs::write(wt_unpushed.join("local.txt"), "commit").unwrap();
    git(&wt_unpushed, &["add", "."]);
    git(&wt_unpushed, &["commit", "-m", "local unpushed"]);

    let mut active = std::collections::BTreeSet::new();
    active.insert(
        wt_clean
            .canonicalize()
            .unwrap()
            .to_string_lossy()
            .into_owned(),
    );

    let scanned = inspect_worktrees_readonly(&repo, &pool, &active).unwrap();
    assert_eq!(scanned.len(), 3);

    // Active-slot binding refuses prune.
    assert!(safe_prune_orphan_worktree(&repo, &pool, &wt_clean, &active, None).is_err());

    // Live PID refuses prune.
    let empty = std::collections::BTreeSet::new();
    assert!(
        safe_prune_orphan_worktree(&repo, &pool, &wt_clean, &empty, Some(std::process::id()))
            .is_err()
    );

    // Dirty and unpushed refuse prune.
    assert!(safe_prune_orphan_worktree(&repo, &pool, &wt_dirty, &empty, None).is_err());
    assert!(safe_prune_orphan_worktree(&repo, &pool, &wt_unpushed, &empty, None).is_err());

    // Outside pool_root refuses prune.
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    assert!(safe_prune_orphan_worktree(&repo, &pool, &outside, &empty, None).is_err());

    // Clean orphan prunes cleanly and second call is idempotent AlreadyAbsent.
    assert_eq!(
        safe_prune_orphan_worktree(&repo, &pool, &wt_clean, &empty, None).unwrap(),
        SafePruneOutcome::Removed
    );
    assert!(!wt_clean.exists());
    assert_eq!(
        safe_prune_orphan_worktree(&repo, &pool, &wt_clean, &empty, None).unwrap(),
        SafePruneOutcome::AlreadyAbsent
    );
}

#[test]
fn ledger_persists_privately_dedups_findings_and_redacts_telemetry() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("doctor-state");
    let mut ledger = AgentDoctorLedger::open(&state_dir).unwrap();
    let meta = fs::metadata(&state_dir).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o700);
    assert!(ledger.is_hourly_due(1000, 3600));

    let bug_input = DoctorDiagnosisInput {
        observed_at: 1000,
        hourly_due: true,
        leases: vec![DoctorLeaseObs {
            task_id: "t-lost".into(),
            worker_exited_without_receipt: true,
            ..Default::default()
        }],
        symptoms: vec![DoctorSymptomSignal {
            component: "hook".into(),
            code: "protocol_error".into(),
            message: "failed with ghp_secretToken12345 and /Users/bob/key".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let report = diagnose_doctor_input(&bug_input);
    assert_eq!(report.harness_bug_count, 2);
    assert!(
        report
            .bug_proposals
            .iter()
            .any(|p| p.reason == DoctorHarnessBugReason::HookProtocolFailure)
    );
    ledger.record_diagnosis(&report, 1000).unwrap();
    assert!(!ledger.is_hourly_due(2000, 3600));
    assert!(ledger.is_hourly_due(4600, 3600));

    let prop = &report.bug_proposals[0];
    assert!(ledger.should_file_finding(&prop.error_signature, 1000));
    ledger
        .record_filed_finding(
            &prop.error_signature,
            &prop.idempotency_key,
            "finding-abc",
            "suggest",
            &prop.title,
            &prop.component,
            "hook_protocol_failure",
            1000,
            21_600,
        )
        .unwrap();
    assert!(!ledger.should_file_finding(&prop.error_signature, 1500));
    assert!(ledger.should_file_finding(&prop.error_signature, 22_600));
    ledger
        .record_dedup_hit(&prop.error_signature, 1600)
        .unwrap();

    let status = ledger.sanitized_status(1700);
    let raw = status.to_string();
    assert!(!raw.contains("ghp_secretToken12345"));
    assert!(!raw.contains("/Users/bob"));
    assert_eq!(status["filed_findings"][0]["dedup_hits"], 1);
    assert_eq!(status["filed_findings"][0]["occurrences"], 2);

    let ledger_meta = fs::metadata(state_dir.join("agent-doctor-ledger.json")).unwrap();
    assert_eq!(ledger_meta.permissions().mode() & 0o077, 0);
}

#[test]
fn renders_dedicated_launchd_and_systemd_hourly_timers_without_crontab() {
    let root = PathBuf::from("/var/lib/tix-agentd");
    let exe = PathBuf::from("/usr/local/bin/tix-agentd");
    let plist = render_doctor_timer(Manager::Launchd, &root, &exe, 3600).unwrap();
    assert!(plist.contains("org.epiphytic.tix-agent-doctor"));
    assert!(plist.contains("<key>StartInterval</key><integer>3600</integer>"));
    assert!(plist.contains("doctor-tick"));
    assert!(!plist.contains("cron-check.py"));

    let systemd = render_doctor_timer(Manager::Systemd, &root, &exe, 3600).unwrap();
    assert!(systemd.contains("OnUnitActiveSec=3600s"));
    assert!(systemd.contains("Persistent=true"));
    assert!(systemd.contains("NoNewPrivileges=true"));
    assert!(!systemd.contains("cron-check.py"));

    assert!(render_doctor_timer(Manager::Systemd, &root, &exe, 60).is_err());
}

#[test]
fn live_daemon_ipc_supports_doctor_status_paused_and_doctor_tick_running() {
    use std::io::Write;
    use std::process::Stdio;

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    let cfg = root.join("config.json");
    fs::write(&cfg, b"{\"agents\":[]}").unwrap();
    fs::set_permissions(&cfg, fs::Permissions::from_mode(0o600)).unwrap();

    // 1. Paused daemon: `doctor-status` still responds read-only.
    let pause_marker = root.join("recovery.paused");
    fs::write(&pause_marker, b"").unwrap();
    fs::set_permissions(&pause_marker, fs::Permissions::from_mode(0o600)).unwrap();

    let wait_ready = || {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(4);
        while std::time::Instant::now() < deadline {
            if Command::new(env!("CARGO_BIN_EXE_tix-agentd"))
                .arg("--root")
                .arg(root)
                .arg("status")
                .output()
                .unwrap()
                .status
                .success()
            {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        false
    };

    let mut paused_daemon = Command::new(env!("CARGO_BIN_EXE_tix-agentd"))
        .arg("--root")
        .arg(root)
        .arg("run")
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    assert!(wait_ready(), "paused tix-agentd did not start");

    let st_paused = Command::new(env!("CARGO_BIN_EXE_tix-agentd"))
        .arg("--root")
        .arg(root)
        .arg("doctor-status")
        .output()
        .unwrap();
    assert!(
        st_paused.status.success(),
        "doctor-status while paused failed: {}",
        String::from_utf8_lossy(&st_paused.stderr)
    );
    let st_paused_json: serde_json::Value = serde_json::from_slice(&st_paused.stdout).unwrap();
    assert_eq!(st_paused_json["doctor"]["filed_findings_count"], 0);

    let stop = Command::new(env!("CARGO_BIN_EXE_tix-agentd"))
        .arg("--root")
        .arg(root)
        .arg("stop")
        .output()
        .unwrap();
    assert!(stop.status.success());
    let _ = paused_daemon.wait();

    // 2. Running daemon: `doctor-tick` evaluates stdin payload and persists ledger.
    fs::remove_file(&pause_marker).unwrap();
    let mut daemon = Command::new(env!("CARGO_BIN_EXE_tix-agentd"))
        .arg("--root")
        .arg(root)
        .arg("run")
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    assert!(wait_ready(), "running tix-agentd did not start");

    let mut tick_child = Command::new(env!("CARGO_BIN_EXE_tix-agentd"))
        .arg("--root")
        .arg(root)
        .args(["doctor-tick", "--trigger", "hourly"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let payload = serde_json::json!({
        "observed_at": 1_800_000_000,
        "symptoms": [{
            "component": "claude",
            "code": "rate_limit",
            "message": "HTTP 429 quota exceeded",
            "http_status": 429
        }]
    });
    tick_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(&serde_json::to_vec(&payload).unwrap())
        .unwrap();
    drop(tick_child.stdin.take());
    let tick_out = tick_child.wait_with_output().unwrap();
    assert!(
        tick_out.status.success(),
        "doctor-tick failed: {}",
        String::from_utf8_lossy(&tick_out.stderr)
    );
    let tick_json: serde_json::Value = serde_json::from_slice(&tick_out.stdout).unwrap();
    assert_eq!(tick_json["doctor"]["report"]["external_count"], 1);
    assert_eq!(tick_json["doctor"]["report"]["harness_bug_count"], 0);

    let st_after = Command::new(env!("CARGO_BIN_EXE_tix-agentd"))
        .arg("--root")
        .arg(root)
        .arg("doctor-status")
        .output()
        .unwrap();
    assert!(st_after.status.success());
    let st_after_json: serde_json::Value = serde_json::from_slice(&st_after.stdout).unwrap();
    assert_eq!(st_after_json["doctor"]["consecutive_external_failures"], 1);

    let stop2 = Command::new(env!("CARGO_BIN_EXE_tix-agentd"))
        .arg("--root")
        .arg(root)
        .arg("stop")
        .output()
        .unwrap();
    assert!(stop2.status.success());
    let _ = daemon.wait();
}
