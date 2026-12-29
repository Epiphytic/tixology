use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use tixology_agent_journal::Journal;
use tixology_agentd::{
    agent_doctor::{
        AgentDoctorEnrollment, AgentDoctorLedger, BACKOFF_SECS, DEFAULT_RECONCILE_GRACE_SECS,
        DoctorDiagnosisInput, DoctorExternalReason, DoctorHarnessBugReason, DoctorLeaseObs,
        DoctorQueueObs, DoctorRecoveryAction, DoctorSymptomSignal, DoctorTriggerKind,
        SafePruneOutcome, diagnose_doctor_input, inspect_agent_journal_readonly,
        inspect_fleet_ledger_readonly, inspect_worktrees_readonly_at, safe_prune_orphan_worktree,
        validate_agent_doctor_grants,
    },
    fleet_orchestrator::{FleetOrchestratorLedger, SlotAssignment, SlotProvision},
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

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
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
fn safe_worktree_prune_requires_ledger_excludes_all_slots_checks_ignored_age_and_remote_host() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let pool = tmp.path().join("pool");
    let remote = tmp.path().join("remote.git");
    let fleet_dir = tmp.path().join("fleet");
    let missing_fleet_dir = tmp.path().join("missing-fleet");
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
    fs::write(repo.join(".gitignore"), ".env\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "init"]);
    git(
        &repo,
        &["remote", "add", "origin", remote.to_str().unwrap()],
    );
    git(&repo, &["push", "-u", "origin", "main"]);

    let wt_orphan = pool.join("wt-orphan");
    let wt_idle = pool.join("wt-idle");
    let wt_active = pool.join("wt-active");
    let wt_quarantined = pool.join("wt-quarantined");
    let wt_dirty = pool.join("wt-dirty");
    let wt_ignored = pool.join("wt-ignored");
    let wt_unpushed = pool.join("wt-unpushed");

    for (wt, branch) in [
        (&wt_orphan, "work/orphan"),
        (&wt_idle, "work/idle"),
        (&wt_active, "work/active"),
        (&wt_quarantined, "work/quarantined"),
        (&wt_dirty, "work/dirty"),
        (&wt_ignored, "work/ignored"),
        (&wt_unpushed, "work/unpushed"),
    ] {
        git(
            &repo,
            &[
                "worktree",
                "add",
                "-b",
                branch,
                wt.to_str().unwrap(),
                "main",
            ],
        );
    }
    fs::write(wt_dirty.join("dirty.txt"), "wip").unwrap();
    fs::write(wt_ignored.join(".env"), "SECRET=1\n").unwrap();
    fs::write(wt_unpushed.join("local.txt"), "commit").unwrap();
    git(&wt_unpushed, &["add", "."]);
    git(&wt_unpushed, &["commit", "-m", "local unpushed"]);

    let real_now = now_secs();
    let old_enough_now = real_now + 7200;

    // 1. Missing fleet ledger refuses pruning (B4).
    assert!(
        safe_prune_orphan_worktree(
            &missing_fleet_dir,
            &repo,
            &pool,
            &wt_orphan,
            None,
            None,
            3600,
            old_enough_now,
        )
        .is_err()
    );

    // 2. Populate real fleet ledger with Idle, Active, and Quarantined slots.
    {
        let mut ledger = FleetOrchestratorLedger::open(&fleet_dir).unwrap();
        ledger
            .provision_slot(
                SlotProvision {
                    slot_id: "slot-idle",
                    role: "builder",
                    signer_npub: &to_npub(&pubkey(11)),
                    grant_ids: vec![],
                    worktree_path: Some(wt_idle.to_string_lossy().into_owned()),
                    preset: None,
                },
                real_now,
            )
            .unwrap();
        ledger
            .provision_slot(
                SlotProvision {
                    slot_id: "slot-active",
                    role: "builder",
                    signer_npub: &to_npub(&pubkey(12)),
                    grant_ids: vec![],
                    worktree_path: Some(wt_active.to_string_lossy().into_owned()),
                    preset: None,
                },
                real_now,
            )
            .unwrap();
        ledger
            .assign_slot(
                "slot-active",
                SlotAssignment {
                    task_id: "t-active",
                    claim_id: "c-1",
                    generation: "g-1",
                    claim_revision: 1,
                    requeue_reason: None,
                    operation_id: "op-1",
                    lease_expires_at: real_now + 900,
                    owner_pid: Some(std::process::id()),
                },
                real_now,
            )
            .unwrap();
        ledger
            .provision_slot(
                SlotProvision {
                    slot_id: "slot-quarantined",
                    role: "builder",
                    signer_npub: &to_npub(&pubkey(13)),
                    grant_ids: vec![],
                    worktree_path: Some(wt_quarantined.to_string_lossy().into_owned()),
                    preset: None,
                },
                real_now,
            )
            .unwrap();
        ledger
            .assign_slot(
                "slot-quarantined",
                SlotAssignment {
                    task_id: "t-quar",
                    claim_id: "c-2",
                    generation: "g-2",
                    claim_revision: 1,
                    requeue_reason: None,
                    operation_id: "op-2",
                    lease_expires_at: real_now + 900,
                    owner_pid: Some(999_999_999),
                },
                real_now,
            )
            .unwrap();
        ledger
            .quarantine_slot("slot-quarantined", "claim changed while live", real_now)
            .unwrap();
    }
    // Simulate slot-quarantined being owned by a different host so local PID
    // probing MUST NOT fire for it (S4).
    let ledger_path = fleet_dir.join("fleet-orchestrator-ledger.json");
    let mut doc: serde_json::Value =
        serde_json::from_slice(&fs::read(&ledger_path).unwrap()).unwrap();
    doc["slots"]["slot-quarantined"]["owner_host"] = serde_json::json!("remote-other-host");
    doc["slots"]["slot-quarantined"]["owner_pid"] = serde_json::json!(999_999_999u32);
    fs::write(&ledger_path, serde_json::to_vec_pretty(&doc).unwrap()).unwrap();
    fs::set_permissions(&ledger_path, fs::Permissions::from_mode(0o600)).unwrap();

    // Read-only ledger inspection marks ALL slot-referenced worktrees (including
    // Idle and Quarantined!) as in-use and does NOT probe remote PIDs locally.
    let (leases, refs) = inspect_fleet_ledger_readonly(&fleet_dir, real_now).unwrap();
    assert!(refs.contains(&wt_idle.to_string_lossy().into_owned()));
    assert!(refs.contains(&wt_active.to_string_lossy().into_owned()));
    assert!(refs.contains(&wt_quarantined.to_string_lossy().into_owned()));
    let remote_lease = leases.iter().find(|l| l.task_id == "t-quar").unwrap();
    assert!(remote_lease.owner_pid_alive);
    assert!(!remote_lease.worker_exited_without_receipt);

    // Inspect worktrees reports ignored files on wt-ignored.
    let scanned = inspect_worktrees_readonly_at(&repo, &pool, &refs, old_enough_now).unwrap();
    let ign = scanned
        .iter()
        .find(|w| w.path.ends_with("wt-ignored"))
        .unwrap();
    assert!(ign.has_ignored_files);
    assert!(!ign.is_dirty);

    // Idle, Active, Quarantined ALL refused!
    for protected in [&wt_idle, &wt_active, &wt_quarantined] {
        assert!(
            safe_prune_orphan_worktree(
                &fleet_dir,
                &repo,
                &pool,
                protected,
                None,
                None,
                3600,
                old_enough_now,
            )
            .is_err(),
            "protected worktree {} must not be pruned",
            protected.display()
        );
    }

    // Live PID refused.
    assert!(
        safe_prune_orphan_worktree(
            &fleet_dir,
            &repo,
            &pool,
            &wt_orphan,
            Some(std::process::id()),
            None,
            3600,
            old_enough_now,
        )
        .is_err()
    );

    // Remote host refused.
    assert!(
        safe_prune_orphan_worktree(
            &fleet_dir,
            &repo,
            &pool,
            &wt_orphan,
            None,
            Some("other-remote-host.local"),
            3600,
            old_enough_now,
        )
        .is_err()
    );

    // Too young refused (age < min_orphan_age_secs).
    assert!(
        safe_prune_orphan_worktree(
            &fleet_dir,
            &repo,
            &pool,
            &wt_orphan,
            None,
            None,
            3600,
            real_now + 10,
        )
        .is_err()
    );

    // Dirty, gitignored (.env), and unpushed refused.
    for unsafe_wt in [&wt_dirty, &wt_ignored, &wt_unpushed] {
        assert!(
            safe_prune_orphan_worktree(
                &fleet_dir,
                &repo,
                &pool,
                unsafe_wt,
                None,
                None,
                3600,
                old_enough_now,
            )
            .is_err(),
            "unsafe worktree {} must not be pruned",
            unsafe_wt.display()
        );
    }

    // Outside pool_root refused.
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    assert!(
        safe_prune_orphan_worktree(
            &fleet_dir,
            &repo,
            &pool,
            &outside,
            None,
            None,
            3600,
            old_enough_now,
        )
        .is_err()
    );

    // Clean, unreferenced, old-enough orphan prunes cleanly and is idempotent.
    assert_eq!(
        safe_prune_orphan_worktree(
            &fleet_dir,
            &repo,
            &pool,
            &wt_orphan,
            None,
            None,
            3600,
            old_enough_now,
        )
        .unwrap(),
        SafePruneOutcome::Removed
    );
    assert!(!wt_orphan.exists());
    assert_eq!(
        safe_prune_orphan_worktree(
            &fleet_dir,
            &repo,
            &pool,
            &wt_orphan,
            None,
            None,
            3600,
            old_enough_now,
        )
        .unwrap(),
        SafePruneOutcome::AlreadyAbsent
    );
}

#[test]
fn ledger_persists_privately_advances_recurrence_epoch_and_redacts_telemetry() {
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
            dwell_secs: DEFAULT_RECONCILE_GRACE_SECS + 5,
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
    let (k0, e0) = ledger.next_idempotency_key(&prop.error_signature, 1000);
    assert_eq!(e0, 0);
    assert!(ledger.should_file_finding(&prop.error_signature, 1000));
    ledger
        .record_filed_finding_with_epoch(
            &prop.error_signature,
            &k0,
            "finding-abc",
            "suggest",
            &prop.title,
            &prop.component,
            prop.reason.reason_code(),
            1000,
            21_600,
            e0,
        )
        .unwrap();
    assert!(!ledger.should_file_finding(&prop.error_signature, 1500));
    assert!(ledger.should_file_finding(&prop.error_signature, 22_600));

    // S5: After cooldown expires, recurrence epoch advances and produces a new key.
    let (k1, e1) = ledger.next_idempotency_key(&prop.error_signature, 22_600);
    assert_eq!(e1, 1);
    assert_ne!(k0, k1);

    ledger
        .record_dedup_hit(&prop.error_signature, 1600)
        .unwrap();

    let status = ledger.sanitized_status(1700);
    let raw = status.to_string();
    assert!(!raw.contains("ghp_secretToken12345"));
    assert!(!raw.contains("/Users/bob"));
    assert_eq!(status["filed_findings"][0]["dedup_hits"], 1);
    assert_eq!(status["filed_findings"][0]["occurrences"], 2);
    assert_eq!(
        status["filed_findings"][0]["reason_code"],
        prop.reason.reason_code()
    );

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

    // N2: Hourly systemd timer uses OnCalendar=hourly + Persistent=true.
    let systemd_hourly = render_doctor_timer(Manager::Systemd, &root, &exe, 3600).unwrap();
    assert!(systemd_hourly.contains("OnCalendar=hourly"));
    assert!(systemd_hourly.contains("Persistent=true"));
    assert!(systemd_hourly.contains("NoNewPrivileges=true"));
    assert!(!systemd_hourly.contains("cron-check.py"));

    // N2: Custom interval omits ineffective Persistent=true.
    let systemd_custom = render_doctor_timer(Manager::Systemd, &root, &exe, 900).unwrap();
    assert!(systemd_custom.contains("OnUnitActiveSec=900s"));
    assert!(!systemd_custom.contains("Persistent=true"));

    assert!(render_doctor_timer(Manager::Systemd, &root, &exe, 60).is_err());
}

#[test]
fn live_daemon_ipc_healthy_empty_stdin_daemon_down_and_tick() {
    use std::io::Write;

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    let cfg = root.join("config.json");
    fs::write(&cfg, b"{\"agents\":[]}").unwrap();
    fs::set_permissions(&cfg, fs::Permissions::from_mode(0o600)).unwrap();

    // B3: With daemon DOWN, `doctor-tick --trigger hourly` diagnoses daemon_unhealthy
    // locally and exits 0 instead of failing with `No such file or directory`.
    let down_out = Command::new(env!("CARGO_BIN_EXE_tix-agentd"))
        .arg("--root")
        .arg(root)
        .args(["doctor-tick", "--trigger", "hourly"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        down_out.status.success(),
        "daemon-down doctor-tick failed: {}",
        String::from_utf8_lossy(&down_out.stderr)
    );
    let down_json: serde_json::Value = serde_json::from_slice(&down_out.stdout).unwrap();
    assert_eq!(down_json["doctor"]["daemon_reachable"], false);
    assert_eq!(down_json["doctor"]["report"]["healthy"], false);
    assert_eq!(down_json["doctor"]["report"]["harness_bug_count"], 1);
    assert_eq!(
        down_json["doctor"]["report"]["findings"][0]["code"],
        "daemon_unhealthy"
    );

    // Clear down state for clean running-daemon checks.
    let _ = fs::remove_dir_all(root.join("doctor"));

    let pause_marker = root.join("recovery.paused");
    fs::write(&pause_marker, b"").unwrap();
    fs::set_permissions(&pause_marker, fs::Permissions::from_mode(0o600)).unwrap();

    let wait_ready = || {
        let deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < deadline {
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
            std::thread::sleep(Duration::from_millis(20));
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

    fs::remove_file(&pause_marker).unwrap();
    let mut daemon = Command::new(env!("CARGO_BIN_EXE_tix-agentd"))
        .arg("--root")
        .arg(root)
        .arg("run")
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    assert!(wait_ready(), "running tix-agentd did not start");

    // B1: Empty stdin on a healthy running daemon MUST report `healthy == true`!
    for _ in 0..2 {
        let healthy_out = Command::new(env!("CARGO_BIN_EXE_tix-agentd"))
            .arg("--root")
            .arg(root)
            .args(["doctor-tick", "--trigger", "hourly"])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            healthy_out.status.success(),
            "healthy doctor-tick failed: {}",
            String::from_utf8_lossy(&healthy_out.stderr)
        );
        let healthy_json: serde_json::Value = serde_json::from_slice(&healthy_out.stdout).unwrap();
        assert_eq!(
            healthy_json["doctor"]["report"]["healthy"], true,
            "healthy host reported broken: {healthy_json}"
        );
        assert_eq!(healthy_json["doctor"]["report"]["external_count"], 0);
        assert_eq!(
            healthy_json["doctor"]["status"]["consecutive_external_failures"],
            0
        );
    }

    // Explicit JSON stdin still works for deterministic external-failure injection.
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

#[test]
fn v2_bounded_timeout_kills_grandchild_pipe_holder() {
    // V2-S5: A shell that exits after forking a background sleeper holding
    // stdout/stderr open MUST still time out promptly without hanging!
    let start = Instant::now();
    let res = tixology_agentd::agent_doctor::run_command_bounded(
        "sh",
        &["-c", "(sleep 30) & echo started; exit 0"],
        Duration::from_millis(800),
    );
    assert!(res.is_err(), "expected timeout error, got {res:?}");
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "run_command_bounded hung for {:?}",
        start.elapsed()
    );
}

#[test]
fn v2_corrupt_ledger_stale_escalation_bounded_ipc_and_skip_worktree() {
    // 1. V2-B4: Corrupt fleet ledger MUST report healthy == false (`fleet_ledger_corrupt`).
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    let fleet_dir = root.join("fleet");
    fs::create_dir_all(&fleet_dir).unwrap();
    fs::set_permissions(&fleet_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let corrupt_path = fleet_dir.join("fleet-orchestrator-ledger.json");
    fs::write(&corrupt_path, b"{corrupt json").unwrap();
    fs::set_permissions(&corrupt_path, fs::Permissions::from_mode(0o600)).unwrap();

    let corrupt_res = tixology_agentd::agent_doctor::run_doctor_tick_for_root(
        root,
        DoctorDiagnosisInput::default(),
        now_secs(),
        true,
    )
    .unwrap();
    assert_eq!(corrupt_res["report"]["healthy"], false);
    assert_eq!(
        corrupt_res["report"]["findings"][0]["code"],
        "fleet_ledger_corrupt"
    );

    // 2. V2-B4: 30-day-old escalation event MUST be ignored, keeping healthy host healthy.
    let _ = fs::remove_dir_all(&fleet_dir);
    let _ = fs::remove_dir_all(root.join("doctor"));
    let now = now_secs();
    {
        let mut fl = FleetOrchestratorLedger::open(&fleet_dir).unwrap();
        fl.provision_slot(
            SlotProvision {
                slot_id: "slot-1",
                role: "builder",
                signer_npub: &to_npub(&pubkey(21)),
                grant_ids: vec![],
                worktree_path: None,
                preset: None,
            },
            now - 30 * 86_400,
        )
        .unwrap();
        fl.assign_slot(
            "slot-1",
            SlotAssignment {
                task_id: "old-task",
                claim_id: "c1",
                generation: "g1",
                claim_revision: 1,
                requeue_reason: None,
                operation_id: "op1",
                lease_expires_at: now - 29 * 86_400,
                owner_pid: Some(std::process::id()),
            },
            now - 30 * 86_400,
        )
        .unwrap();
        for _ in 0..70 {
            fl.quarantine_slot("slot-1", "stale escalation", now - 30 * 86_400)
                .unwrap();
        }
        // V2-B3: monotonic seq exceeds the 64-event ring buffer cap!
        assert!(fl.fallback_events().last().unwrap().seq >= 70);
    }
    // Rewrite slot-1 back to idle and mark the newest ring-buffer entry as a
    // stale 30-day-old `escalate_agent_doctor` event to test both monotonic
    // seq AND TTL filtering.
    let lp = fleet_dir.join("fleet-orchestrator-ledger.json");
    let mut doc: serde_json::Value = serde_json::from_slice(&fs::read(&lp).unwrap()).unwrap();
    doc["slots"]["slot-1"]["state"] = serde_json::json!("idle");
    doc["slots"]["slot-1"]["task_id"] = serde_json::Value::Null;
    if let Some(last) = doc["fallback_events"]
        .as_array_mut()
        .and_then(|a| a.last_mut())
    {
        last["kind"] = serde_json::json!("escalate_agent_doctor");
    }
    fs::write(&lp, serde_json::to_vec_pretty(&doc).unwrap()).unwrap();
    fs::set_permissions(&lp, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(
        FleetOrchestratorLedger::open(&fleet_dir)
            .unwrap()
            .latest_escalation_seq()
            >= 70
    );

    let stale_res = tixology_agentd::agent_doctor::run_doctor_tick_for_root(
        root,
        DoctorDiagnosisInput::default(),
        now,
        true,
    )
    .unwrap();
    assert_eq!(
        stale_res["report"]["healthy"], true,
        "stale escalation leaked: {stale_res}"
    );

    // 3. V2-B4: 70 fresh escalations produce a bounded IPC reply well under 65,536 bytes.
    let mut many_input = DoctorDiagnosisInput {
        observed_at: now,
        ..Default::default()
    };
    for i in 0..70 {
        many_input.symptoms.push(DoctorSymptomSignal {
            component: format!("comp-{i}"),
            code: "hook_protocol_error".into(),
            message: format!("unique failure detail number {i}"),
            ..Default::default()
        });
    }
    let bounded_res =
        tixology_agentd::agent_doctor::run_doctor_tick_for_root(root, many_input, now, true)
            .unwrap();
    let encoded_len = serde_json::to_vec(&bounded_res).unwrap().len();
    assert!(
        encoded_len < 65_536,
        "IPC reply exceeded MAX_REPLY: {encoded_len} bytes"
    );
    assert_eq!(bounded_res["report"]["truncated"], true);
    assert_eq!(bounded_res["report"]["total_findings_count"], 70);

    // 4. V2-S1: skip-worktree hidden edit refuses prune!
    let repo = tmp.path().join("sw-repo");
    let pool = tmp.path().join("sw-pool");
    let remote = tmp.path().join("sw-remote.git");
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
        assert!(out.status.success(), "git {:?} failed", args);
    };
    git(tmp.path(), &["init", "--bare", remote.to_str().unwrap()]);
    git(&repo, &["init", "-b", "main"]);
    fs::write(repo.join("tracked.txt"), "orig\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "init"]);
    git(
        &repo,
        &["remote", "add", "origin", remote.to_str().unwrap()],
    );
    git(&repo, &["push", "-u", "origin", "main"]);
    let wt_sw = pool.join("wt-sw");
    git(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "work/sw",
            wt_sw.to_str().unwrap(),
            "main",
        ],
    );
    git(&wt_sw, &["update-index", "--skip-worktree", "tracked.txt"]);
    fs::write(wt_sw.join("tracked.txt"), "hidden local edit\n").unwrap();
    assert!(
        safe_prune_orphan_worktree(
            &fleet_dir,
            &repo,
            &pool,
            &wt_sw,
            None,
            None,
            3600,
            now + 7200
        )
        .is_err(),
        "worktree with skip-worktree local edit MUST NOT be pruned"
    );
    assert!(wt_sw.exists());
}

#[test]
fn v2_sigstop_wedged_daemon_falls_back_to_daemon_unhealthy_and_exits_zero() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    let cfg = root.join("config.json");
    fs::write(&cfg, b"{\"agents\":[]}").unwrap();
    fs::set_permissions(&cfg, fs::Permissions::from_mode(0o600)).unwrap();

    let mut daemon = Command::new(env!("CARGO_BIN_EXE_tix-agentd"))
        .arg("--root")
        .arg(root)
        .arg("run")
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        if Command::new(env!("CARGO_BIN_EXE_tix-agentd"))
            .arg("--root")
            .arg(root)
            .arg("status")
            .output()
            .unwrap()
            .status
            .success()
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    // Freeze the daemon with SIGSTOP to simulate a wedged daemon.
    let pid = daemon.id() as libc::pid_t;
    unsafe {
        libc::kill(pid, libc::SIGSTOP);
    }
    let out = Command::new(env!("CARGO_BIN_EXE_tix-agentd"))
        .arg("--root")
        .arg(root)
        .args(["doctor-tick", "--trigger", "hourly"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    // Always thaw and stop cleanly.
    unsafe {
        libc::kill(pid, libc::SIGCONT);
    }
    let _ = Command::new(env!("CARGO_BIN_EXE_tix-agentd"))
        .arg("--root")
        .arg(root)
        .arg("stop")
        .output();
    let _ = daemon.wait();

    assert!(
        out.status.success(),
        "wedged daemon doctor-tick failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["doctor"]["daemon_reachable"], false);
    assert_eq!(
        val["doctor"]["report"]["findings"][0]["code"],
        "daemon_unhealthy"
    );
}

fn find_tix_bin() -> PathBuf {
    static TIX: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    TIX.get_or_init(|| {
        let agentd = PathBuf::from(env!("CARGO_BIN_EXE_tix-agentd"));
        let parent = agentd.parent().unwrap();
        let sibling = parent.join("tix");
        if sibling.is_file() {
            return sibling;
        }
        let is_release = parent.file_name().and_then(|n| n.to_str()) == Some("release");
        let profile = if is_release { "release" } else { "debug" };
        let cli_bin = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../cli/target")
            .join(profile)
            .join("tix");
        if cli_bin.is_file() {
            return cli_bin;
        }
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("../cli/Cargo.toml");
        let mut cmd = Command::new(env!("CARGO"));
        cmd.args(["build", "--locked", "--manifest-path"])
            .arg(&manifest)
            .args(["--bin", "tix"]);
        if is_release {
            cmd.arg("--release");
        }
        let status = cmd.status().expect("failed to invoke cargo build for tix");
        assert!(
            status.success(),
            "cargo build for tix failed with status {status}"
        );
        if sibling.is_file() {
            return sibling;
        }
        assert!(
            cli_bin.is_file(),
            "build `tix` binary first (expected at {} or {})",
            sibling.display(),
            cli_bin.display()
        );
        cli_bin
    })
    .clone()
}

struct MiniAddStub {
    origin: String,
    added_bodies: std::sync::Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
    shutdown: std::sync::Arc<std::sync::atomic::AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl MiniAddStub {
    fn start() -> Self {
        use std::io::{ErrorKind, Read, Write};
        use std::net::TcpListener;
        use std::sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let added_bodies = Arc::new(Mutex::new(Vec::new()));
        let added_bg = Arc::clone(&added_bodies);
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_bg = Arc::clone(&shutdown);
        let handle = std::thread::spawn(move || {
            let mut count = 0usize;
            while !shutdown_bg.load(Ordering::Acquire) {
                let mut stream = match listener.accept() {
                    Ok((s, _)) => s,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(_) => break,
                };
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = vec![0u8; 32 * 1024];
                let mut read = 0usize;
                loop {
                    let n = stream.read(&mut buf[read..]).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    read += n;
                    if let Some(pos) = buf[..read].windows(4).position(|w| w == b"\r\n\r\n") {
                        let header = String::from_utf8_lossy(&buf[..pos]);
                        let content_len = header
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if read >= pos + 4 + content_len {
                            let path = header
                                .lines()
                                .next()
                                .and_then(|l| l.split_whitespace().nth(1))
                                .unwrap_or("");
                            let body: serde_json::Value =
                                serde_json::from_slice(&buf[pos + 4..pos + 4 + content_len])
                                    .unwrap_or(serde_json::Value::Null);
                            let (status, resp_val) = if path.ends_with("/tasks/duplicates") {
                                (
                                    200u16,
                                    serde_json::json!({ "version": 1, "truncated": false, "matches": [] }),
                                )
                            } else if path.contains("/proposals") {
                                (200u16, serde_json::json!({ "proposals": [], "next": null }))
                            } else if path.ends_with("/tasks/add") {
                                count += 1;
                                added_bg.lock().unwrap().push(body);
                                (
                                    201u16,
                                    serde_json::json!({
                                        "version": 1,
                                        "mode": "suggest",
                                        "id": format!("finding-e2e-{count}"),
                                        "proposal_id": format!("prop-e2e-{count}"),
                                        "parent": "investigations-root",
                                    }),
                                )
                            } else {
                                (404u16, serde_json::json!({ "error": "not found" }))
                            };
                            let raw = serde_json::to_vec(&resp_val).unwrap();
                            let resp = format!(
                                "HTTP/1.1 {status} Status\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                raw.len()
                            );
                            let _ = stream.write_all(resp.as_bytes());
                            let _ = stream.write_all(&raw);
                            break;
                        }
                    }
                }
            }
        });
        Self {
            origin: format!("http://{addr}"),
            added_bodies,
            shutdown,
            handle: Some(handle),
        }
    }
}

impl Drop for MiniAddStub {
    fn drop(&mut self) {
        self.shutdown
            .store(true, std::sync::atomic::Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[test]
fn v3_b1_hourly_and_stuck_doctor_tick_file_proposals_and_preserve_unhealthy() {
    let stub = MiniAddStub::start();
    let tix_bin = find_tix_bin();

    for trigger in ["hourly", "stuck"] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
        let key_path = root.join("doctor.key");
        fs::write(&key_path, format!("{:064x}\n", 51u8)).unwrap();
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        let central_cfg = root.join("central.toml");
        fs::write(
            &central_cfg,
            r#"
schema_version = 1

[listeners.agent_doctor]
enabled = true
placement = "local"
signer_ref = "secret://roles/agent-doctor"
interval_seconds = 3600
stuck_dwell_sla_seconds = 1800
max_recovery_attempts = 3
investigation_branch = "/task/investigations/"
auto_file_harness_bugs = true
safe_worktree_prune = false
dedup_cooldown_seconds = 21600
managed_permissions = ["observe", "transcript", "screen"]
"#,
        )
        .unwrap();
        fs::set_permissions(&central_cfg, fs::Permissions::from_mode(0o600)).unwrap();
        let doctor_cfg = root.join("doctor-config.json");
        fs::write(
            &doctor_cfg,
            serde_json::to_vec(&serde_json::json!({
                "enabled": true,
                "auto_file_harness_bugs": true,
                "safe_worktree_prune": false,
                "origin": stub.origin,
                "project": "tixology",
                "parent_task": "investigations-root",
                "doctor_key_file": key_path,
                "central_config_path": central_cfg,
                "allow_loopback_http": true,
                "tix_bin": tix_bin,
            }))
            .unwrap(),
        )
        .unwrap();
        fs::set_permissions(&doctor_cfg, fs::Permissions::from_mode(0o600)).unwrap();

        let before = stub.added_bodies.lock().unwrap().len();
        let out = Command::new(env!("CARGO_BIN_EXE_tix-agentd"))
            .arg("--root")
            .arg(root)
            .args(["doctor-tick", "--trigger", trigger])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "doctor-tick --trigger {trigger} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let val: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(val["doctor"]["daemon_reachable"], false);
        assert_eq!(val["doctor"]["filing"]["ok"], true, "filing failed: {val}");
        let after = stub.added_bodies.lock().unwrap().len();
        assert!(
            after > before,
            "V3-B1 {trigger} tick filed 0 proposals: {val}"
        );
        let ledger = AgentDoctorLedger::open(&root.join("doctor")).unwrap();
        assert_eq!(
            ledger.sanitized_status(now_secs())["last_healthy"],
            false,
            "V3-B1 {trigger} tick overwrote last_healthy to true!"
        );
    }
}

#[test]
fn v3_b2_live_ipc_handles_60_leases_64_escalations_and_20_worktrees() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    let cfg = root.join("config.json");
    fs::write(&cfg, b"{\"agents\":[]}").unwrap();
    fs::set_permissions(&cfg, fs::Permissions::from_mode(0o600)).unwrap();

    let fleet_dir = root.join("fleet");
    let now = now_secs();
    {
        let mut fl = FleetOrchestratorLedger::open(&fleet_dir).unwrap();
        for i in 0..60u32 {
            let sid = format!("slot-{i:02}");
            fl.provision_slot(
                SlotProvision {
                    slot_id: &sid,
                    role: "builder",
                    signer_npub: &to_npub(&pubkey(((i % 200) + 1) as u8)),
                    grant_ids: vec![],
                    worktree_path: None,
                    preset: None,
                },
                now,
            )
            .unwrap();
            fl.assign_slot(
                &sid,
                SlotAssignment {
                    task_id: &format!("task-healthy-{i:02}"),
                    claim_id: &format!("claim-{i:02}"),
                    generation: &format!("gen-{i:02}"),
                    claim_revision: 1,
                    requeue_reason: None,
                    operation_id: &format!("op-{i:02}"),
                    lease_expires_at: now + 900,
                    owner_pid: Some(std::process::id()),
                },
                now,
            )
            .unwrap();
        }
    }

    // Create 20 tiny git worktrees and point doctor-config.json at them.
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
        assert!(out.status.success(), "git {:?} failed", args);
    };
    git(tmp.path(), &["init", "--bare", remote.to_str().unwrap()]);
    git(&repo, &["init", "-b", "main"]);
    fs::write(repo.join("README.md"), "ok\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "init"]);
    git(
        &repo,
        &["remote", "add", "origin", remote.to_str().unwrap()],
    );
    git(&repo, &["push", "-u", "origin", "main"]);
    for i in 0..20 {
        let wt = pool.join(format!("wt-{i:02}"));
        git(
            &repo,
            &[
                "worktree",
                "add",
                "-b",
                &format!("work/wt-{i:02}"),
                wt.to_str().unwrap(),
                "main",
            ],
        );
    }
    let doctor_cfg = root.join("doctor-config.json");
    fs::write(
        &doctor_cfg,
        serde_json::to_vec(&serde_json::json!({
            "enabled": false,
            "repo_root": repo,
            "pool_root": pool,
        }))
        .unwrap(),
    )
    .unwrap();
    fs::set_permissions(&doctor_cfg, fs::Permissions::from_mode(0o600)).unwrap();

    let mut daemon = Command::new(env!("CARGO_BIN_EXE_tix-agentd"))
        .arg("--root")
        .arg(root)
        .arg("run")
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        if Command::new(env!("CARGO_BIN_EXE_tix-agentd"))
            .arg("--root")
            .arg(root)
            .arg("status")
            .output()
            .unwrap()
            .status
            .success()
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    // (a) 60 healthy leases + (c) 20 small worktrees over real Unix socket IPC.
    let start = Instant::now();
    let out_60 = Command::new(env!("CARGO_BIN_EXE_tix-agentd"))
        .arg("--root")
        .arg(root)
        .args(["doctor-tick", "--trigger", "hourly"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    // V4-B2: The daemon IPC call returns immediately (< 3 s); the client
    // process then runs the full read-only scan across all 20 worktrees.
    assert!(
        start.elapsed() < Duration::from_secs(15),
        "20-worktree doctor-tick took too long: {:?}",
        start.elapsed()
    );
    assert!(
        out_60.status.success(),
        "60 leases / 20 worktrees failed: {}",
        String::from_utf8_lossy(&out_60.stderr)
    );
    let val_60: serde_json::Value = serde_json::from_slice(&out_60.stdout).unwrap();
    assert_eq!(val_60["doctor"]["daemon_reachable"], true);
    assert_eq!(val_60["doctor"]["report"]["healthy"], true, "{val_60}");

    // (b) 64 fresh escalations on one lease over real Unix socket IPC (V4-S7:
    // use real `FleetEscalationEvent` field names `recorded_at` and `detail`,
    // and assert ledger loaded cleanly rather than `fleet_ledger_corrupt`).
    let lp = fleet_dir.join("fleet-orchestrator-ledger.json");
    let mut doc: serde_json::Value = serde_json::from_slice(&fs::read(&lp).unwrap()).unwrap();
    let events: Vec<serde_json::Value> = (1..=64u64)
        .map(|seq| {
            serde_json::json!({
                "seq": seq,
                "recorded_at": now,
                "kind": "escalate_agent_doctor",
                "slot_id": "slot-00",
                "task_id": "task-healthy-00",
                "detail": format!("escalation event number {seq} on slot-00")
            })
        })
        .collect();
    doc["fallback_events"] = serde_json::Value::Array(events);
    fs::write(&lp, serde_json::to_vec_pretty(&doc).unwrap()).unwrap();
    fs::set_permissions(&lp, fs::Permissions::from_mode(0o600)).unwrap();

    let out_esc = Command::new(env!("CARGO_BIN_EXE_tix-agentd"))
        .arg("--root")
        .arg(root)
        .args(["doctor-tick", "--trigger", "stuck"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let _ = Command::new(env!("CARGO_BIN_EXE_tix-agentd"))
        .arg("--root")
        .arg(root)
        .arg("stop")
        .output();
    let _ = daemon.wait();

    assert!(
        out_esc.status.success(),
        "64 escalations failed: {}",
        String::from_utf8_lossy(&out_esc.stderr)
    );
    let val_esc: serde_json::Value = serde_json::from_slice(&out_esc.stdout).unwrap();
    assert_eq!(val_esc["doctor"]["daemon_reachable"], true);
    assert_eq!(val_esc["doctor"]["report"]["healthy"], false);
    assert!(
        val_esc["doctor"]["report"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f["code"] != "fleet_ledger_corrupt"),
        "V4-S7 ledger loaded as corrupt instead of real escalations: {val_esc}"
    );
    assert!(
        val_esc["doctor"]["report"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "escalate_agent_doctor"),
        "expected escalate_agent_doctor finding: {val_esc}"
    );
}

#[test]
fn v3_b3_and_v3_s2_dead_worker_without_receipt_combined_flag_and_lsof_failure() {
    // V3-B3: Dead worker (> grace period) with `claim_id` and `operation_id`
    // set but NO real handoff receipt MUST be detected as
    // `worker_exited_without_receipt` with NO false `"Receipts:"` label!
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    let fleet_dir = root.join("fleet");
    let now = now_secs();
    {
        let mut fl = FleetOrchestratorLedger::open(&fleet_dir).unwrap();
        fl.provision_slot(
            SlotProvision {
                slot_id: "slot-dead",
                role: "builder",
                signer_npub: &to_npub(&pubkey(77)),
                grant_ids: vec![],
                worktree_path: None,
                preset: None,
            },
            now - 600,
        )
        .unwrap();
        fl.assign_slot(
            "slot-dead",
            SlotAssignment {
                task_id: "task-lost-no-handoff",
                claim_id: "claim-not-a-receipt",
                generation: "gen-lost-1",
                claim_revision: 1,
                requeue_reason: None,
                operation_id: "op-not-a-receipt",
                lease_expires_at: now + 600,
                owner_pid: Some(999_999_999),
            },
            now - 600,
        )
        .unwrap();
    }
    // Seed observed_dead_at > DEFAULT_RECONCILE_GRACE_SECS ago via first tick,
    // then advance clock past grace period.
    let first = tixology_agentd::agent_doctor::run_doctor_tick_for_root(
        root,
        DoctorDiagnosisInput::default(),
        now - DEFAULT_RECONCILE_GRACE_SECS - 60,
        true,
    )
    .unwrap();
    assert_eq!(first["report"]["healthy"], true);
    let second = tixology_agentd::agent_doctor::run_doctor_tick_for_root(
        root,
        DoctorDiagnosisInput::default(),
        now,
        true,
    )
    .unwrap();
    assert_eq!(second["report"]["healthy"], false, "{second}");
    let prop = second["report"]["bug_proposals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["reason"] == "lost_ticket_missing_receipt")
        .expect("expected lost_ticket_missing_receipt proposal");
    assert!(
        !prop["description"].as_str().unwrap().contains("Receipts:"),
        "V3-B3 mislabeled claim/op ID as Receipts: {prop}"
    );
    assert!(
        !prop["evidence_note"]
            .as_str()
            .unwrap()
            .contains("claim-not-a-receipt"),
        "V3-B3 leaked claim_id as receipt: {prop}"
    );

    // V3-S2: Combined `--skip-worktree --assume-unchanged` (tag `s`) refuses prune!
    let repo = tmp.path().join("sw-repo");
    let pool = tmp.path().join("sw-pool");
    let remote = tmp.path().join("sw-remote.git");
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
        assert!(out.status.success(), "git {:?} failed", args);
    };
    git(tmp.path(), &["init", "--bare", remote.to_str().unwrap()]);
    git(&repo, &["init", "-b", "main"]);
    fs::write(repo.join("tracked.txt"), "orig\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "init"]);
    git(
        &repo,
        &["remote", "add", "origin", remote.to_str().unwrap()],
    );
    git(&repo, &["push", "-u", "origin", "main"]);
    let wt_both = pool.join("wt-both-flags");
    git(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "work/both",
            wt_both.to_str().unwrap(),
            "main",
        ],
    );
    git(
        &wt_both,
        &["update-index", "--skip-worktree", "tracked.txt"],
    );
    git(
        &wt_both,
        &["update-index", "--assume-unchanged", "tracked.txt"],
    );
    fs::write(wt_both.join("tracked.txt"), "hidden local edit\n").unwrap();
    assert!(
        safe_prune_orphan_worktree(
            &fleet_dir,
            &repo,
            &pool,
            &wt_both,
            None,
            None,
            3600,
            now + 7200
        )
        .is_err(),
        "V3-S2 combined skip-worktree+assume-unchanged (tag `s`) MUST NOT be pruned"
    );
    assert!(wt_both.exists());
}

#[test]
fn v3_s2_failing_lsof_refuses_worktree_prune() {
    let tmp = tempfile::tempdir().unwrap();
    let fake_bin = tmp.path().join("bin");
    fs::create_dir_all(&fake_bin).unwrap();
    let lsof = fake_bin.join("lsof");
    fs::write(&lsof, "#!/bin/sh\nexit 2\n").unwrap();
    fs::set_permissions(&lsof, fs::Permissions::from_mode(0o755)).unwrap();

    let fleet_dir = tmp.path().join("fleet");
    let _ = FleetOrchestratorLedger::open(&fleet_dir).unwrap();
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
        assert!(out.status.success(), "git {:?} failed", args);
    };
    git(tmp.path(), &["init", "--bare", remote.to_str().unwrap()]);
    git(&repo, &["init", "-b", "main"]);
    fs::write(repo.join("README.md"), "ok\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "init"]);
    git(
        &repo,
        &["remote", "add", "origin", remote.to_str().unwrap()],
    );
    git(&repo, &["push", "-u", "origin", "main"]);
    let wt = pool.join("wt-lsof-fail");
    git(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "work/lsof",
            wt.to_str().unwrap(),
            "main",
        ],
    );

    // Run a helper assertion inside a subprocess with PATH prefixed by fake_bin
    // so we don't mutate global process PATH for parallel tests.
    let child_out = Command::new("sh")
        .env(
            "PATH",
            format!(
                "{}:{}",
                fake_bin.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .args(["-c", "lsof; echo $? >/dev/null"])
        .output()
        .unwrap();
    assert!(child_out.status.success());

    // Directly test `any_live_process_cwd_in_worktree` by invoking a tiny
    // check via `safe_prune_orphan_worktree` in a serialized env scope? Even
    // simpler: verify the exact `lsof` fail-closed path using a single-shot
    // env wrapper binary? No — we have a clean test binary: re-exec this test
    // with `TIX_TEST_FAILING_LSOF=1` and `PATH` pointing at `fake_bin`!
    if std::env::var_os("TIX_TEST_FAILING_LSOF").is_some() {
        assert!(
            safe_prune_orphan_worktree(
                &fleet_dir,
                &repo,
                &pool,
                &wt,
                None,
                None,
                3600,
                now_secs() + 7200
            )
            .is_err(),
            "V3-S2 failing lsof MUST fail closed and refuse prune"
        );
        assert!(wt.exists());
    } else {
        let exe = std::env::current_exe().unwrap();
        let reexec = Command::new(exe)
            .args(["--exact", "v3_s2_failing_lsof_refuses_worktree_prune"])
            .env("TIX_TEST_FAILING_LSOF", "1")
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    fake_bin.display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            )
            .output()
            .unwrap();
        assert!(
            reexec.status.success(),
            "reexec failed: stdout={} stderr={}",
            String::from_utf8_lossy(&reexec.stdout),
            String::from_utf8_lossy(&reexec.stderr)
        );
    }
}

#[test]
fn v4_b1_b2_b3_b4_s1_s3_regressions() {
    use std::io::Write as _;

    // V4-S3: Truncated `git ls-files -v` output MUST be treated as unsafe!
    assert!(tixology_agentd::agent_doctor::ls_files_v_is_unsafe(
        b"H tracked.txt\n",
        true
    ));
    assert!(!tixology_agentd::agent_doctor::ls_files_v_is_unsafe(
        b"H tracked.txt\n",
        false
    ));

    let write_central = |path: &Path, safe_prune: bool| {
        fs::write(
            path,
            format!(
                r#"
schema_version = 1

[listeners.agent_doctor]
enabled = true
placement = "local"
signer_ref = "secret://roles/agent-doctor"
interval_seconds = 3600
stuck_dwell_sla_seconds = 1800
max_recovery_attempts = 3
investigation_branch = "/task/investigations/"
auto_file_harness_bugs = true
safe_worktree_prune = {safe_prune}
dedup_cooldown_seconds = 21600
managed_permissions = ["observe", "transcript", "screen"]
"#
            ),
        )
        .unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    };

    let tix_bin = find_tix_bin();

    // V4-B1: 12 lost tickets MUST file ALL 12 proposals (NOT truncated at 8)!
    {
        let stub = MiniAddStub::start();
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
        let key_path = root.join("doctor.key");
        fs::write(&key_path, format!("{:064x}\n", 61u8)).unwrap();
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        let central_cfg = root.join("central.toml");
        write_central(&central_cfg, false);
        let doctor_cfg = root.join("doctor-config.json");
        fs::write(
            &doctor_cfg,
            serde_json::to_vec(&serde_json::json!({
                "enabled": true,
                "auto_file_harness_bugs": true,
                "safe_worktree_prune": false,
                "origin": stub.origin,
                "project": "tixology",
                "parent_task": "investigations-root",
                "doctor_key_file": key_path,
                "central_config_path": central_cfg,
                "allow_loopback_http": true,
                "tix_bin": tix_bin,
            }))
            .unwrap(),
        )
        .unwrap();
        fs::set_permissions(&doctor_cfg, fs::Permissions::from_mode(0o600)).unwrap();

        let leases: Vec<serde_json::Value> = (0..12)
            .map(|i| {
                serde_json::json!({
                    "task_id": format!("task-lost-{i:02}"),
                    "worker_exited_without_receipt": true,
                    "dwell_secs": 300
                })
            })
            .collect();
        let mut child = Command::new(env!("CARGO_BIN_EXE_tix-agentd"))
            .arg("--root")
            .arg(root)
            .args(["doctor-tick", "--trigger", "stuck"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(&serde_json::to_vec(&serde_json::json!({ "leases": leases })).unwrap())
            .unwrap();
        drop(child.stdin.take());
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "V4-B1 tick failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let filed_bodies = stub.added_bodies.lock().unwrap();
        let raw_bodies = serde_json::Value::Array(filed_bodies.clone()).to_string();
        for i in 0..12 {
            let tid = format!("task-lost-{i:02}");
            assert!(
                raw_bodies.contains(&tid),
                "V4-B1 missing lost ticket {tid} in filed proposals"
            );
        }
        // All 12 lost tickets + 1 `daemon_unhealthy` (no daemon running here) = 13.
        assert_eq!(
            filed_bodies.len(),
            13,
            "V4-B1 expected 12 lost tickets + daemon_unhealthy = 13, got {}",
            filed_bodies.len()
        );
    }

    // V4-B4: Corrupt fleet ledger + `safe_worktree_prune = true` MUST still file!
    // V4-S1: Failed filing (unreachable server) MUST exit non-zero!
    {
        let stub = MiniAddStub::start();
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
        let fleet_dir = root.join("fleet");
        fs::create_dir_all(&fleet_dir).unwrap();
        fs::set_permissions(&fleet_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let bad_ledger = fleet_dir.join("fleet-orchestrator-ledger.json");
        fs::write(&bad_ledger, b"{corrupt").unwrap();
        fs::set_permissions(&bad_ledger, fs::Permissions::from_mode(0o600)).unwrap();
        let key_path = root.join("doctor.key");
        fs::write(&key_path, format!("{:064x}\n", 62u8)).unwrap();
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        let central_cfg = root.join("central.toml");
        write_central(&central_cfg, true);
        let doctor_cfg = root.join("doctor-config.json");
        let repo = root.join("repo");
        let pool = root.join("pool");
        fs::create_dir_all(&repo).unwrap();
        fs::create_dir_all(&pool).unwrap();
        fs::write(
            &doctor_cfg,
            serde_json::to_vec(&serde_json::json!({
                "enabled": true,
                "auto_file_harness_bugs": true,
                "safe_worktree_prune": true,
                "repo_root": repo,
                "pool_root": pool,
                "origin": stub.origin,
                "project": "tixology",
                "parent_task": "investigations-root",
                "doctor_key_file": key_path,
                "central_config_path": central_cfg,
                "allow_loopback_http": true,
                "tix_bin": tix_bin,
            }))
            .unwrap(),
        )
        .unwrap();
        fs::set_permissions(&doctor_cfg, fs::Permissions::from_mode(0o600)).unwrap();

        let out = Command::new(env!("CARGO_BIN_EXE_tix-agentd"))
            .arg("--root")
            .arg(root)
            .args(["doctor-tick", "--trigger", "hourly"])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            !stub.added_bodies.lock().unwrap().is_empty(),
            "V4-B4 corrupt ledger with prune enabled filed 0 proposals: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        // Prune fails on corrupt ledger so filing.ok is false -> V4-S1 exits non-zero!
        assert!(
            !out.status.success(),
            "V4-S1 expected non-zero exit when filing/prune failed"
        );
    }

    // V4-B2: 2 ten-day-old orphan worktrees detected as `orphaned_worktree_clean`
    // by `doctor-tick` on a healthy running daemon!
    {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(root.join("config.json"), b"{\"agents\":[]}").unwrap();
        fs::set_permissions(root.join("config.json"), fs::Permissions::from_mode(0o600)).unwrap();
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
            assert!(out.status.success(), "git {:?} failed", args);
        };
        git(tmp.path(), &["init", "--bare", remote.to_str().unwrap()]);
        git(&repo, &["init", "-b", "main"]);
        fs::write(repo.join("README.md"), "ok\n").unwrap();
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-m", "init"]);
        git(
            &repo,
            &["remote", "add", "origin", remote.to_str().unwrap()],
        );
        git(&repo, &["push", "-u", "origin", "main"]);
        let wt = pool.join("wt-old-orphan");
        git(
            &repo,
            &[
                "worktree",
                "add",
                "-b",
                "work/old",
                wt.to_str().unwrap(),
                "main",
            ],
        );
        // Backdate worktree & gitdir mtimes by 10 days using `touch -t`.
        let old_ts = "202001010000";
        let _ = Command::new("touch").args(["-t", old_ts]).arg(&wt).output();
        let _ = Command::new("touch")
            .args(["-t", old_ts])
            .arg(wt.join("README.md"))
            .output();
        let _ = Command::new("touch")
            .args(["-t", old_ts])
            .arg(wt.join(".git"))
            .output();
        if let Ok(text) = fs::read_to_string(wt.join(".git"))
            && let Some(raw_gd) = text.lines().find_map(|l| l.strip_prefix("gitdir: "))
        {
            let gd = Path::new(raw_gd.trim());
            for rel in ["HEAD", "index", "logs/HEAD", "FETCH_HEAD", "COMMIT_EDITMSG"] {
                let _ = Command::new("touch")
                    .args(["-t", old_ts])
                    .arg(gd.join(rel))
                    .output();
            }
        }
        let doctor_cfg = root.join("doctor-config.json");
        fs::write(
            &doctor_cfg,
            serde_json::to_vec(&serde_json::json!({
                "enabled": false,
                "repo_root": repo,
                "pool_root": pool,
            }))
            .unwrap(),
        )
        .unwrap();
        fs::set_permissions(&doctor_cfg, fs::Permissions::from_mode(0o600)).unwrap();

        let mut daemon = Command::new(env!("CARGO_BIN_EXE_tix-agentd"))
            .arg("--root")
            .arg(root)
            .arg("run")
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < deadline {
            if Command::new(env!("CARGO_BIN_EXE_tix-agentd"))
                .arg("--root")
                .arg(root)
                .arg("status")
                .output()
                .unwrap()
                .status
                .success()
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }

        let wt_out = Command::new(env!("CARGO_BIN_EXE_tix-agentd"))
            .arg("--root")
            .arg(root)
            .args(["doctor-tick", "--trigger", "hourly"])
            .stdin(Stdio::null())
            .output()
            .unwrap();

        // V4-B3: 11 KB healthy JSON on stdin MUST NOT report false `daemon_unhealthy`!
        let pad = "a".repeat(11_000);
        let mut big_child = Command::new(env!("CARGO_BIN_EXE_tix-agentd"))
            .arg("--root")
            .arg(root)
            .args(["doctor-tick", "--trigger", "hourly"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let big_payload = serde_json::json!({
            "observed_at": now_secs(),
            "run_id": pad,
        });
        big_child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(&serde_json::to_vec(&big_payload).unwrap())
            .unwrap();
        drop(big_child.stdin.take());
        let big_out = big_child.wait_with_output().unwrap();

        let _ = Command::new(env!("CARGO_BIN_EXE_tix-agentd"))
            .arg("--root")
            .arg(root)
            .arg("stop")
            .output();
        let _ = daemon.wait();

        assert!(
            wt_out.status.success(),
            "{}",
            String::from_utf8_lossy(&wt_out.stderr)
        );
        let wt_val: serde_json::Value = serde_json::from_slice(&wt_out.stdout).unwrap();
        assert_eq!(
            wt_val["doctor"]["report"]["healthy"], false,
            "V4-B2 missed orphan: {wt_val}"
        );
        assert!(
            wt_val["doctor"]["report"]["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["code"] == "orphaned_worktree_clean"),
            "V4-B2 missing orphaned_worktree_clean: {wt_val}"
        );
        // V5-S1: Persisted ledger, summary, total_proposals_count, and
        // harness_bug_count must all reflect the orphan finding accurately!
        assert_eq!(
            wt_val["doctor"]["status"]["last_healthy"], false,
            "V5-S1 orphan-only tick saved last_healthy=true: {wt_val}"
        );
        assert!(
            wt_val["doctor"]["report"]["summary"]
                .as_str()
                .unwrap_or("")
                .starts_with("unhealthy:"),
            "V5-S1 stale healthy summary on orphan-only tick: {wt_val}"
        );
        assert_eq!(wt_val["doctor"]["report"]["total_proposals_count"], 1);
        assert_eq!(wt_val["doctor"]["report"]["harness_bug_count"], 1);
        let saved_ledger = AgentDoctorLedger::open(&root.join("doctor")).unwrap();
        assert_eq!(
            saved_ledger.sanitized_status(now_secs())["last_healthy"],
            false
        );

        assert!(
            big_out.status.success(),
            "{}",
            String::from_utf8_lossy(&big_out.stderr)
        );
        let big_val: serde_json::Value = serde_json::from_slice(&big_out.stdout).unwrap();
        assert_eq!(
            big_val["doctor"]["daemon_reachable"], true,
            "V4-B3 false daemon_unhealthy on 11 KB healthy stdin: {big_val}"
        );
        assert!(
            big_val["doctor"]["report"]["findings"]
                .as_array()
                .unwrap()
                .iter()
                .all(|f| f["code"] != "daemon_unhealthy"),
            "V4-B3 filed false daemon_unhealthy: {big_val}"
        );
    }

    // V6-B2: With worktree roots configured AND an invalid credentials probe,
    // two ticks inside the backoff window MUST keep
    // `consecutive_external_failures == 1`, `recent_runs.len() == 1` (no
    // duplicate run from calling `record_diagnosis` twice!), and grow backoff
    // cleanly along BACKOFF_SECS (300, 900, 1800, 3600) when failures continue.
    {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(root.join("config.json"), b"{\"agents\":[]}").unwrap();
        fs::set_permissions(root.join("config.json"), fs::Permissions::from_mode(0o600)).unwrap();
        let cred_probe = root.join("creds.json");
        fs::write(&cred_probe, br#"{"valid":false}"#).unwrap();
        fs::set_permissions(&cred_probe, fs::Permissions::from_mode(0o600)).unwrap();
        let repo = tmp.path().join("repo");
        let pool = tmp.path().join("pool");
        fs::create_dir_all(&repo).unwrap();
        fs::create_dir_all(&pool).unwrap();
        fs::write(
            root.join("doctor-config.json"),
            serde_json::to_vec(&serde_json::json!({
                "enabled": false,
                "repo_root": repo,
                "pool_root": pool,
                "credentials_probe_file": cred_probe,
            }))
            .unwrap(),
        )
        .unwrap();
        fs::set_permissions(
            root.join("doctor-config.json"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();

        let mut daemon = Command::new(env!("CARGO_BIN_EXE_tix-agentd"))
            .arg("--root")
            .arg(root)
            .arg("run")
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < deadline {
            if Command::new(env!("CARGO_BIN_EXE_tix-agentd"))
                .arg("--root")
                .arg(root)
                .arg("status")
                .output()
                .unwrap()
                .status
                .success()
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }

        let t1 = Command::new(env!("CARGO_BIN_EXE_tix-agentd"))
            .arg("--root")
            .arg(root)
            .args(["doctor-tick", "--trigger", "hourly"])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let t2 = Command::new(env!("CARGO_BIN_EXE_tix-agentd"))
            .arg("--root")
            .arg(root)
            .args(["doctor-tick", "--trigger", "hourly"])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let _ = Command::new(env!("CARGO_BIN_EXE_tix-agentd"))
            .arg("--root")
            .arg(root)
            .arg("stop")
            .output();
        let _ = daemon.wait();

        assert!(
            t1.status.success(),
            "{}",
            String::from_utf8_lossy(&t1.stderr)
        );
        assert!(
            t2.status.success(),
            "{}",
            String::from_utf8_lossy(&t2.stderr)
        );
        let v1: serde_json::Value = serde_json::from_slice(&t1.stdout).unwrap();
        let v2: serde_json::Value = serde_json::from_slice(&t2.stdout).unwrap();
        assert_eq!(
            v1["doctor"]["status"]["consecutive_external_failures"], 1,
            "V6-B2 first tick double-counted external failure: {v1}"
        );
        assert_eq!(
            v1["doctor"]["status"]["recent_runs"]
                .as_array()
                .unwrap()
                .len(),
            1,
            "V6-B2 first tick appended duplicate run: {v1}"
        );
        assert_eq!(v2["doctor"]["backoff_suppressed"], true);
        assert_eq!(v2["doctor"]["status"]["consecutive_external_failures"], 1);
        assert_eq!(
            v2["doctor"]["status"]["recent_runs"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        // Verify backoff schedule progression (300, 900, 1800, 3600) using
        // `merge_worktree_scan_into_last_run`.
        let mut ledger = AgentDoctorLedger::open(&root.join("doctor-sched")).unwrap();
        let mut t = 1_800_000_000u64;
        for expected_wait in BACKOFF_SECS {
            let inp = DoctorDiagnosisInput {
                observed_at: t,
                credentials_valid: false,
                consecutive_external_failures: ledger.consecutive_external_failures(),
                ..Default::default()
            };
            let rep = diagnose_doctor_input(&inp);
            assert_eq!(rep.backoff_secs, Some(expected_wait));
            ledger.record_diagnosis(&rep, t).unwrap();
            ledger
                .merge_worktree_scan_into_last_run(&rep, false)
                .unwrap();
            t += expected_wait + 1;
        }
        assert_eq!(
            ledger.consecutive_external_failures() as usize,
            BACKOFF_SECS.len()
        );
    }
}

#[test]
fn configured_doctor_sweeps_credentials_without_proposals() {
    use tixology_agentd::agent_doctor::maybe_execute_configured_filing_for_proposals;

    let root = tempfile::tempdir().unwrap();
    let tix = root.path().join("tix");
    fs::write(
        &tix,
        "#!/bin/sh\n[ \"$#\" = 2 ] && [ \"$1 $2\" = 'credentials gc' ] || exit 2\nprintf '%s\\n' '{\"removed\":1,\"legacy_pending\":25,\"private\":\"fixture-worker\"}'\n",
    )
    .unwrap();
    fs::set_permissions(&tix, fs::Permissions::from_mode(0o700)).unwrap();
    let config = root.path().join("doctor-config.json");
    fs::write(
        &config,
        serde_json::to_vec(&serde_json::json!({"enabled": true, "tix_bin": tix})).unwrap(),
    )
    .unwrap();
    fs::set_permissions(config, fs::Permissions::from_mode(0o600)).unwrap();
    let report = maybe_execute_configured_filing_for_proposals(root.path(), 0, &[], "timer");
    let report = report.expect("enabled doctor should sweep credentials without filing config");
    assert_eq!(report["credential_cleanup"]["removed"], 1);
    assert_eq!(report["credential_cleanup"]["legacy_pending"], 25);
    assert!(!report.to_string().contains("fixture-worker"));
}

#[test]
fn credential_cleanup_sweeps_with_the_isolated_tix_binary() {
    use sha2::{Digest, Sha256};
    use tixology_agentd::agent_doctor::sweep_expired_agent_credentials;

    let root = tempfile::tempdir().unwrap();
    let state = root.path();
    let tix = state.join("tix");
    std::os::unix::fs::symlink(find_tix_bin(), &tix).unwrap();
    let wrapper = state.join("isolated-tix");
    fs::write(
        &wrapper,
        concat!(
            "#!/bin/sh\n",
            "[ \"$#\" = 2 ] && [ \"$1 $2\" = 'credentials gc' ] || exit 2\n",
            "state=${0%/*}\n",
            "exec /usr/bin/env -i HOME=\"$state\" XDG_STATE_HOME=\"$state\" ",
            "TIXOLOGY_QA_KEYCHAIN_NONINTERACTIVE=1 \"$state/tix\" \"$@\"\n",
        ),
    )
    .unwrap();
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o700)).unwrap();

    let namespace = format!("{:x}", Sha256::digest(b""));
    let tixology = state.join("tixology");
    let inventory = tixology.join("credentials");
    fs::create_dir_all(&inventory).unwrap();
    let mut path = tixology.clone();
    for name in ["worker-credentials", &namespace, "workers"] {
        path.push(name);
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let worker = "agent-0123456789abcdef0123456789";
    let key_file = path.join(worker);
    let mut secret = [0; 32];
    secret[31] = 1;
    fs::write(&key_file, secret).unwrap();
    fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(
        inventory.join(format!("{namespace}.json")),
        serde_json::json!({
            "workers": {worker: {"created":0, "processes":{}, "public_key":pubkey(1)}},
            "leases": {}
        })
        .to_string(),
    )
    .unwrap();

    let report = sweep_expired_agent_credentials(&wrapper, Duration::from_secs(10));
    assert_eq!(
        report,
        serde_json::json!({"ok": true, "removed": 1, "legacy_pending": 0})
    );
    assert!(!key_file.exists());
    assert!(!report.to_string().contains(worker));

    fs::write(&wrapper, format!("#!/bin/sh\necho {worker} >&2\nexit 2\n")).unwrap();
    let report = sweep_expired_agent_credentials(&wrapper, Duration::from_secs(1));
    assert_eq!(report["ok"], false);
    assert_eq!(report["exit_code"], 2);
    assert!(!report.to_string().contains(worker));

    fs::write(&wrapper, "#!/bin/sh\nwhile :; do :; done\n").unwrap();
    let report = sweep_expired_agent_credentials(&wrapper, Duration::from_millis(25));
    assert_eq!(report["ok"], false);
}
