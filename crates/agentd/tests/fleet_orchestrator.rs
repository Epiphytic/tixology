use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::Command,
    sync::{Arc, Mutex},
};

use bech32::{Bech32, Hrp};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_agentd::{
    detached_integrator::StoredRevocationHandoff,
    fleet_orchestrator::{
        DelegableTreeGrant, FleetDrainState, FleetOrchestratorEnrollment, FleetOrchestratorLedger,
        ReleaseNotesIntegrationItem, SignedFleetSnapshot, SignedTaskSnapshot, SlotAssignment,
        SlotProvision, SlotState, WorktreeHygieneController, sanitize_telemetry_text,
        validate_builder_slot_grants, validate_fleet_orchestrator_grants,
    },
    push_pr_broker::{
        BranchOwnershipAuthorizer, BrokerConfig, BrokerGitBackend, BrokerPrBackend,
        GitUpstreamPusher, LocalBareGitBackend, PendingAssignmentSource, PrUpsertRequest,
        PrUpsertResponse, PullMetadata, PushPrBrokerState, ReplayCache, ZeroizingSecret,
        decode_base64_strict, expected_github_rulesets, parse_github_api_ruleset, serve_http,
        validate_pushable_branch, verify_github_ruleset_policy,
    },
    review_fix::{GrantAction, TreeKind},
};
use tixology_identity::{public_key, sign};
use tokio::{net::TcpListener, sync::watch};

fn test_secret(n: u8) -> String {
    format!("{:064x}", n)
}

fn test_npub(n: u8) -> String {
    let pk_hex = public_key(&test_secret(n)).unwrap();
    let mut raw = [0u8; 32];
    for i in 0..32 {
        raw[i] = u8::from_str_radix(&pk_hex[i * 2..i * 2 + 2], 16).unwrap();
    }
    let hrp = Hrp::parse("npub").unwrap();
    bech32::encode::<Bech32>(hrp, &raw).unwrap()
}

fn private_dir(tmp: &tempfile::TempDir, name: &str) -> std::path::PathBuf {
    let p = tmp.path().join(name);
    fs::create_dir_all(&p).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
    p
}

fn sample_enrollment() -> FleetOrchestratorEnrollment {
    let mut slots = BTreeMap::new();
    slots.insert("slot-1".into(), test_npub(2));
    slots.insert("slot-2".into(), test_npub(3));
    let mut peers = BTreeMap::new();
    peers.insert("reviewer".into(), test_npub(4));
    peers.insert("review_fixer".into(), test_npub(5));
    peers.insert("detached_integrator".into(), test_npub(6));
    peers.insert("release_agent".into(), test_npub(7));
    FleetOrchestratorEnrollment {
        id: "fleet-dev".into(),
        project: "tixology".into(),
        repository: Some("epiphytic/tixology".into()),
        audience: "dev".into(),
        orchestrator_npub: test_npub(1),
        builder_slot_npubs: slots,
        peer_role_npubs: peers,
        max_recovery_attempts: 2,
        fallback_presets: vec!["builder-default".into(), "builder-alt".into()],
        dwell_sla_secs: 600,
        base_branch: "origin/main".into(),
    }
}

fn run_git(cwd: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(cwd)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn encode_b64(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = if chunk.len() > 1 {
            chunk[1] as usize
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            chunk[2] as usize
        } else {
            0
        };
        out.push(TABLE[b0 >> 2] as char);
        out.push(TABLE[((b0 & 0x03) << 4) | (b1 >> 4)] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((b1 & 0x0f) << 2) | (b2 >> 6)] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[b2 & 0x3f] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

type AnyResult<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[derive(Default)]
struct TestPrBackend {
    next_pr: Mutex<u32>,
    pulls: Mutex<BTreeMap<u32, PullMetadata>>,
}

impl BrokerPrBackend for TestPrBackend {
    fn get_pull(&self, pr_number: u32) -> AnyResult<PullMetadata> {
        self.pulls
            .lock()
            .unwrap()
            .get(&pr_number)
            .cloned()
            .ok_or_else(|| "PR not found".into())
    }

    fn upsert_pr(&self, req: &PrUpsertRequest) -> AnyResult<PrUpsertResponse> {
        let mut next = self.next_pr.lock().unwrap();
        let pr_number = req.pr_number.unwrap_or_else(|| {
            *next += 1;
            *next
        });
        self.pulls.lock().unwrap().insert(
            pr_number,
            PullMetadata {
                pr_number,
                state: "open".into(),
                head_repo_full_name: Some(req.repository.clone()),
                head_ref: req.branch.clone(),
                head_sha: req.head.clone(),
            },
        );
        Ok(PrUpsertResponse {
            pr_number,
            url: format!("https://github.com/{}/pull/{pr_number}", req.repository),
            head: req.head.clone(),
        })
    }

    fn check_required_ci(&self, pr_number: u32, head: &str) -> AnyResult<Value> {
        Ok(json!({
            "pr_number": pr_number,
            "head": head,
            "state": "pending",
            "required_checks": [],
        }))
    }
}

struct MapBranchAuth {
    owners: BTreeMap<String, String>,
}

impl BranchOwnershipAuthorizer for MapBranchAuth {
    fn authorize_branch(&self, caller_pubkey: &str, ticket: &str, _branch: &str) -> AnyResult<()> {
        if self.owners.get(ticket).map(String::as_str) == Some(caller_pubkey) {
            Ok(())
        } else {
            Err("caller does not own branch ticket".into())
        }
    }
}

struct StaticPendingSource {
    response: Mutex<Value>,
}

impl PendingAssignmentSource for StaticPendingSource {
    fn fetch_pending_assignment(
        &self,
        _project: &str,
        _listener_pubkey: &str,
        _run: &str,
    ) -> AnyResult<Value> {
        Ok(self.response.lock().unwrap().clone())
    }
}

#[test]
fn enrollment_and_grants_enforce_separation_and_ceilings() {
    let e = sample_enrollment();
    e.validate().unwrap();
    assert_eq!(e.repository_slug(), "epiphytic/tixology");

    let mut bad_repo = e.clone();
    bad_repo.repository = Some("../evil".into());
    assert!(bad_repo.validate().is_err());

    let mut bad = e.clone();
    bad.peer_role_npubs.insert("reviewer".into(), test_npub(2));
    assert!(bad.validate().is_err());

    let orch_grants = vec![
        DelegableTreeGrant {
            tree: TreeKind::Task,
            branch: "/task/".into(),
            actions: vec![GrantAction::Read, GrantAction::Claim],
            delegable: true,
        },
        DelegableTreeGrant {
            tree: TreeKind::Task,
            branch: "/task/".into(),
            actions: vec![GrantAction::Write],
            delegable: false,
        },
        DelegableTreeGrant {
            tree: TreeKind::Spec,
            branch: "/spec/repository/".into(),
            actions: vec![GrantAction::Read],
            delegable: true,
        },
        DelegableTreeGrant {
            tree: TreeKind::History,
            branch: "/history/repository/".into(),
            actions: vec![GrantAction::Read],
            delegable: true,
        },
    ];
    validate_fleet_orchestrator_grants(&orch_grants).unwrap();

    let builder_grants = vec![
        DelegableTreeGrant {
            tree: TreeKind::Task,
            branch: "/task/delivery/".into(),
            actions: vec![GrantAction::Read, GrantAction::Claim],
            delegable: false,
        },
        DelegableTreeGrant {
            tree: TreeKind::Spec,
            branch: "/spec/repository/".into(),
            actions: vec![GrantAction::Read],
            delegable: false,
        },
        DelegableTreeGrant {
            tree: TreeKind::History,
            branch: "/history/repository/".into(),
            actions: vec![GrantAction::Read],
            delegable: false,
        },
    ];
    validate_builder_slot_grants(&builder_grants).unwrap();
}

#[test]
fn telemetry_redaction_preserves_task_ids_and_scrubs_secrets_and_paths() {
    assert_eq!(sanitize_telemetry_text("task-1", 64), "task-1");
    assert_eq!(sanitize_telemetry_text("disk-full", 64), "disk-full");
    assert_eq!(sanitize_telemetry_text(&"a".repeat(40), 64), "a".repeat(40));
    assert_eq!(
        sanitize_telemetry_text("ghs_abcdef123456", 64),
        "[REDACTED]"
    );
    assert_eq!(
        sanitize_telemetry_text("gho_abcdef123456", 64),
        "[REDACTED]"
    );
    assert_eq!(
        sanitize_telemetry_text("ghp_abcdef123456", 64),
        "[REDACTED]"
    );
    assert_eq!(
        sanitize_telemetry_text("github_pat_abcdef123456", 64),
        "[REDACTED]"
    );
    assert_eq!(
        sanitize_telemetry_text("sk-proj-1234567890abcdef", 64),
        "[REDACTED]"
    );
    assert_eq!(
        sanitize_telemetry_text("AKIAIOSFODNN7EXAMPLE", 64),
        "[REDACTED]"
    );
    assert_eq!(
        sanitize_telemetry_text(&"0123456789abcdef".repeat(4), 128),
        "[REDACTED]"
    );
    assert_eq!(
        sanitize_telemetry_text("/Users/alice/secret", 64),
        "[REDACTED]"
    );
    assert_eq!(sanitize_telemetry_text("/home/bob/state", 64), "[REDACTED]");
}

#[test]
fn ledger_reconciles_idempotently_across_restart_drain_deadline_quarantine_reset_and_revocations() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = private_dir(&tmp, "fleet");
    let e = sample_enrollment();
    let slot1_pub = public_key(&test_secret(2)).unwrap();
    let slot2_pub = public_key(&test_secret(3)).unwrap();

    {
        let mut ledger = FleetOrchestratorLedger::open(&dir).unwrap();
        ledger
            .provision_slot(
                SlotProvision {
                    slot_id: "slot-1",
                    role: "builder",
                    signer_npub: &test_npub(2),
                    grant_ids: vec!["g1".into()],
                    worktree_path: None,
                    preset: Some("builder-default".into()),
                },
                1000,
            )
            .unwrap();
        ledger
            .provision_slot(
                SlotProvision {
                    slot_id: "slot-2",
                    role: "builder",
                    signer_npub: &test_npub(3),
                    grant_ids: vec!["g2".into()],
                    worktree_path: None,
                    preset: Some("builder-default".into()),
                },
                1000,
            )
            .unwrap();
        assert!(
            ledger
                .assign_slot(
                    "slot-1",
                    SlotAssignment {
                        task_id: "t-1",
                        claim_id: "c-1",
                        generation: "gen-1",
                        claim_revision: 1,
                        requeue_reason: None,
                        operation_id: "op-1",
                        lease_expires_at: 1100,
                        owner_pid: Some(999_999),
                    },
                    1000,
                )
                .unwrap()
        );
        // Duplicate exact-ID dispatch is idempotent (returns false).
        assert!(
            !ledger
                .assign_slot(
                    "slot-2",
                    SlotAssignment {
                        task_id: "t-1",
                        claim_id: "c-1b",
                        generation: "gen-1",
                        claim_revision: 1,
                        requeue_reason: None,
                        operation_id: "op-1b",
                        lease_expires_at: 1100,
                        owner_pid: None,
                    },
                    1001,
                )
                .unwrap()
        );
        // Enqueue revocation handoff (idempotent).
        let handoff = StoredRevocationHandoff {
            builder_pubkey: slot2_pub.clone(),
            task_id: "t-old".into(),
            closeout_merge_commit: Some("a".repeat(40)),
            handoff_operation_id: "rev-hnd-1".into(),
        };
        assert!(
            ledger
                .enqueue_revocation_handoff(handoff.clone(), 1002)
                .unwrap()
        );
        assert!(!ledger.enqueue_revocation_handoff(handoff, 1003).unwrap());
        assert!(
            ledger
                .enqueue_release_notes_integration(
                    ReleaseNotesIntegrationItem {
                        task_id: "rel-1".into(),
                        tag: "v1.52.0".into(),
                        pr_number: 812,
                        head_sha: "b".repeat(40),
                        review_receipt_id: "rcpt-1".into(),
                        dispatched_at: 1004,
                        completed: false,
                    },
                    1004,
                )
                .unwrap()
        );
        ledger.request_drain("planned restart", 120, 1010).unwrap();
        assert!(matches!(
            ledger.drain_state(),
            FleetDrainState::Draining { .. }
        ));
        // Cannot assign new work while draining.
        assert!(
            ledger
                .assign_slot(
                    "slot-2",
                    SlotAssignment {
                        task_id: "t-2",
                        claim_id: "c-2",
                        generation: "gen-2",
                        claim_revision: 1,
                        requeue_reason: None,
                        operation_id: "op-2",
                        lease_expires_at: 1200,
                        owner_pid: None,
                    },
                    1011,
                )
                .is_err()
        );
    }

    // Reopen ledger (simulating daemon/host restart).
    let mut ledger = FleetOrchestratorLedger::open(&dir).unwrap();
    let snap = SignedFleetSnapshot {
        tasks: vec![SignedTaskSnapshot {
            task_id: "t-1".into(),
            status: "claimed".into(),
            owner: Some(slot1_pub.clone()),
            generation: Some("gen-1".into()),
            lease_expires_at: Some(1100),
            effective_revision: Some(1),
            ..Default::default()
        }],
        revocation_handoffs: vec![],
    };
    let out1 = ledger
        .reconcile_against_signed_state(&snap, &e.fallback_presets, e.max_recovery_attempts, 1200)
        .unwrap();
    assert!(out1.changed);
    assert_eq!(out1.slots_quarantined, vec!["slot-1"]);
    assert!(out1.drain_finished);
    assert_eq!(out1.revocations_pending, vec![slot2_pub.clone()]);
    assert_eq!(
        ledger.slots()["slot-1"].preset.as_deref(),
        Some("builder-alt")
    );
    let epoch_after_first = out1.reconcile_epoch;

    // Second identical reconcile is strictly idempotent.
    let out2 = ledger
        .reconcile_against_signed_state(&snap, &e.fallback_presets, e.max_recovery_attempts, 1200)
        .unwrap();
    assert!(!out2.changed);
    assert_eq!(out2.reconcile_epoch, epoch_after_first);

    // S2: Completing worktree reset on quarantined slot returns it to Idle AND clears
    // prior dispatch key so replacement re-dispatch succeeds while preserving recovery_attempts.
    ledger.resume(1201).unwrap();
    ledger.mark_worktree_reset_done("slot-1", 1202).unwrap();
    assert_eq!(ledger.slots()["slot-1"].state, SlotState::Idle);
    assert_eq!(ledger.slots()["slot-1"].recovery_attempts, 1);
    assert!(
        ledger
            .assign_slot(
                "slot-1",
                SlotAssignment {
                    task_id: "t-1",
                    claim_id: "c-1-retry",
                    generation: "gen-2",
                    claim_revision: 1,
                    requeue_reason: None,
                    operation_id: "op-1-retry",
                    lease_expires_at: 1400,
                    owner_pid: Some(std::process::id()), // LIVE PID!
                },
                1203,
            )
            .unwrap()
    );

    // B6 + S4: Drain deadline exceeded while live PID is active retains owner_pid on quarantine!
    ledger.request_drain("deadline test", 10, 1204).unwrap();
    let out_deadline = ledger
        .reconcile_against_signed_state(&snap, &e.fallback_presets, e.max_recovery_attempts, 1500)
        .unwrap();
    assert_eq!(
        ledger.slots()["slot-1"].owner_pid,
        Some(std::process::id()),
        "live PID must be retained until confirmed dead"
    );
    assert!(ledger.mark_worktree_reset_done("slot-1", 1501).is_err());

    // Mark revocation completed idempotently; S3: release_slot refuses Revoked -> Idle.
    assert!(ledger.mark_revocation_completed("rev-hnd-1", 1502).unwrap());
    assert!(!ledger.mark_revocation_completed("rev-hnd-1", 1503).unwrap());
    assert_eq!(ledger.slots()["slot-2"].state, SlotState::Revoked);
    assert!(ledger.release_slot("slot-2", false, 1504).is_err());

    // S4: Verify drain_deadline_exceeded triggers when an active slot outlives deadline.
    let dir2 = private_dir(&tmp, "fleet-drain-deadline");
    let mut l2 = FleetOrchestratorLedger::open(&dir2).unwrap();
    l2.provision_slot(
        SlotProvision {
            slot_id: "slot-1",
            role: "builder",
            signer_npub: &test_npub(2),
            grant_ids: vec![],
            worktree_path: None,
            preset: None,
        },
        100,
    )
    .unwrap();
    l2.assign_slot(
        "slot-1",
        SlotAssignment {
            task_id: "t-live",
            claim_id: "c-live",
            generation: "g-1",
            claim_revision: 1,
            requeue_reason: None,
            operation_id: "op-live",
            lease_expires_at: 5000,
            owner_pid: Some(std::process::id()),
        },
        100,
    )
    .unwrap();
    l2.request_drain("timeout test", 30, 110).unwrap();
    let live_snap = SignedFleetSnapshot {
        tasks: vec![SignedTaskSnapshot {
            task_id: "t-live".into(),
            status: "claimed".into(),
            owner: Some(slot1_pub),
            generation: Some("g-1".into()),
            lease_expires_at: Some(5000),
            effective_revision: Some(1),
            ..Default::default()
        }],
        revocation_handoffs: vec![],
    };
    let dl_out = l2
        .reconcile_against_signed_state(&live_snap, &[], 3, 200)
        .unwrap();
    assert!(dl_out.drain_deadline_exceeded);
    let _ = out_deadline;
}

#[test]
fn worktree_hygiene_blocks_main_checkout_dirty_unpushed_and_live_pid() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let pool = tmp.path().join("pool");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&pool).unwrap();
    run_git(&repo, &["init", "-b", "main"]);
    run_git(&repo, &["config", "user.email", "test@example.com"]);
    run_git(&repo, &["config", "user.name", "Test"]);
    fs::write(repo.join("a.txt"), "v1\n").unwrap();
    run_git(&repo, &["add", "a.txt"]);
    run_git(&repo, &["commit", "-m", "init"]);
    let head = run_git(&repo, &["rev-parse", "HEAD"]);

    // Reject repo_root and traversal paths.
    assert!(WorktreeHygieneController::validate_slot_worktree_path(&pool, &repo, &repo).is_err());
    assert!(
        WorktreeHygieneController::validate_slot_worktree_path(
            &pool,
            &repo,
            &pool.join("../escape")
        )
        .is_err()
    );

    // B7: Plain directory nested inside repo (not a linked worktree) MUST be refused.
    let nested_pool = repo.join(".nested-pool");
    let fake_slot = nested_pool.join("slot-plain");
    fs::create_dir_all(&fake_slot).unwrap();
    assert!(
        WorktreeHygieneController::reset_slot_worktree(
            &repo,
            &nested_pool,
            "slot-plain",
            &fake_slot,
            "main",
            None,
        )
        .is_err()
    );

    // Clean creation works.
    let wt = pool.join("slot-1");
    let resolved =
        WorktreeHygieneController::reset_slot_worktree(&repo, &pool, "slot-1", &wt, "main", None)
            .unwrap();
    assert_eq!(resolved, head);

    // B6: Dirty worktree MUST be refused until backed up/cleaned.
    fs::write(wt.join("dirty.txt"), "junk").unwrap();
    assert!(
        WorktreeHygieneController::reset_slot_worktree(&repo, &pool, "slot-1", &wt, "main", None,)
            .is_err()
    );
    let backup_dir = tmp.path().join("backups");
    let saved = WorktreeHygieneController::backup_worktree(&wt, &backup_dir).unwrap();
    assert!(saved.is_some());
    fs::remove_file(wt.join("dirty.txt")).unwrap();

    // B6: Unpushed commit ahead of base MUST be refused.
    fs::write(wt.join("unpushed.txt"), "work").unwrap();
    run_git(&wt, &["config", "user.email", "test@example.com"]);
    run_git(&wt, &["config", "user.name", "Test"]);
    run_git(&wt, &["add", "unpushed.txt"]);
    run_git(&wt, &["commit", "-m", "unpushed"]);
    assert!(
        WorktreeHygieneController::reset_slot_worktree(&repo, &pool, "slot-1", &wt, "main", None,)
            .is_err()
    );
    // Resetting back to base externally allows clean reset.
    run_git(&wt, &["reset", "--hard", &head]);
    let resolved2 =
        WorktreeHygieneController::reset_slot_worktree(&repo, &pool, "slot-1", &wt, "main", None)
            .unwrap();
    assert_eq!(resolved2, head);

    // B6: Refuse reset while current process PID is alive.
    assert!(
        WorktreeHygieneController::reset_slot_worktree(
            &repo,
            &pool,
            "slot-1",
            &wt,
            "main",
            Some(std::process::id()),
        )
        .is_err()
    );
}

#[test]
fn push_branch_guard_base64_and_ruleset_verifier() {
    assert!(validate_pushable_branch("work/t-1").is_ok());
    assert!(validate_pushable_branch("rf/task-1").is_ok());
    assert!(validate_pushable_branch("feat/aaf-05").is_err());
    assert!(validate_pushable_branch("main").is_err());
    assert!(validate_pushable_branch("Main").is_err());
    assert!(validate_pushable_branch("refs/heads/Main").is_err());
    assert!(validate_pushable_branch("refs/tags/v1.0.0").is_err());
    assert!(validate_pushable_branch("v1.52.0").is_err());
    assert!(validate_pushable_branch("work/../main").is_err());

    assert_eq!(decode_base64_strict("aGVsbG8=").unwrap(), b"hello");
    assert_eq!(decode_base64_strict("YWJj").unwrap(), b"abc");
    assert!(decode_base64_strict("abc").is_err());
    assert!(decode_base64_strict("ab==c").is_err());

    let expected = expected_github_rulesets("epiphytic/tixology", 101, 202);
    let main_api = json!({
        "name": "main-protect",
        "target": "branch",
        "enforcement": "active",
        "conditions": { "ref_name": { "include": ["~DEFAULT_BRANCH"], "exclude": [] } },
        "bypass_actors": [{ "actor_id": 101, "actor_type": "Integration", "bypass_mode": "always" }],
        "rules": [{ "type": "pull_request" }, { "type": "non_fast_forward" }, { "type": "deletion" }]
    });
    let tag_api = json!({
        "name": "tag-protect",
        "target": "tag",
        "enforcement": "active",
        "conditions": { "ref_name": { "include": ["refs/tags/v*"], "exclude": [] } },
        "bypass_actors": [{ "actor_id": 202, "actor_type": "Integration", "bypass_mode": "always" }],
        "rules": [{ "type": "creation" }, { "type": "non_fast_forward" }, { "type": "deletion" }]
    });
    let obs = vec![
        parse_github_api_ruleset(&main_api, "main").unwrap(),
        parse_github_api_ruleset(&tag_api, "main").unwrap(),
    ];
    verify_github_ruleset_policy(&obs, &expected).unwrap();
    let mut bad = obs;
    bad[0].bypass_actors[0].actor_id = Some(999);
    assert!(verify_github_ruleset_policy(&bad, &expected).is_err());
}

#[tokio::test]
async fn push_pr_broker_enforces_b1_b2_b3_b5_s5_s6_s9() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("remote.git");
    assert!(
        Command::new("git")
            .args(["init", "--bare", bare.to_str().unwrap()])
            .status()
            .unwrap()
            .success()
    );

    let builder1_sk = test_secret(2);
    let builder1_pk = public_key(&builder1_sk).unwrap();
    let builder2_sk = test_secret(3);
    let builder2_pk = public_key(&builder2_sk).unwrap();
    let reviewer_sk = test_secret(4);
    let reviewer_pk = public_key(&reviewer_sk).unwrap();
    let issuer_sk = test_secret(9);
    let issuer_pk = public_key(&issuer_sk).unwrap();

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    // V2-2: Real Tix CI assignment timestamps are milliseconds, actor is npub1...,
    // and `binding.check` holds the check ID (`release-notes-review`) while
    // authoritative `check_kind` is `"pr_review"`.
    let now_ms = now.saturating_mul(1000);
    let valid_assignment = json!({
        "listener": "rev-1",
        "actor": test_npub(4),
        "audience": "dev",
        "generation": 1,
        "sequence": 1,
        "run": "run-1",
        "binding": {
            "project": "tixology",
            "policy_sha256": "0".repeat(64),
            "check": "release-notes-review",
            "platform": "local",
            "image": format!("sha256:{}", "0".repeat(64)),
        },
        "request_sha256": "1".repeat(64),
        "issued_at": now_ms - 5_000,
        "expires_at": now_ms + 600_000,
    });
    let pending_source = Arc::new(StaticPendingSource {
        response: Mutex::new(json!({
            "assignment": valid_assignment.clone(),
            "check_kind": "pr_review",
        })),
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    // V2-3: Pre-seed PR #999 belonging to a different branch (`work/other-task`).
    let pr_backend = Arc::new(TestPrBackend::default());
    pr_backend.pulls.lock().unwrap().insert(
        999,
        PullMetadata {
            pr_number: 999,
            state: "open".into(),
            head_repo_full_name: Some("epiphytic/tixology".into()),
            head_ref: "work/other-task".into(),
            head_sha: "c".repeat(40),
        },
    );

    let state = Arc::new(PushPrBrokerState {
        config: BrokerConfig {
            repository: "epiphytic/tixology".into(),
            expected_project: Some("tixology".into()),
            expected_audience: Some("dev".into()),
            allowed_builder_pubkeys: BTreeSet::from([builder1_pk.clone(), builder2_pk]),
            allowed_review_fixer_pubkeys: BTreeSet::new(),
            allowed_reviewer_pubkeys: BTreeSet::from([reviewer_pk.clone()]),
            forbidden_issuer_pubkeys: BTreeSet::new(),
            issuer_secret_hex: Some(ZeroizingSecret::new(issuer_sk)),
            issuer_pubkey_hex: Some(issuer_pk.clone()),
        },
        git_backend: Arc::new(LocalBareGitBackend::new(bare.clone())),
        pr_backend,
        branch_authorizer: Arc::new(MapBranchAuth {
            owners: BTreeMap::from([("t-1".into(), builder1_pk)]),
        }),
        pending_assignment_source: Some(pending_source.clone()),
        replay_cache: ReplayCache::default(),
        pr_owners: Mutex::new(BTreeMap::new()),
        base_url: base_url.clone(),
    });
    let (tx, rx) = watch::channel(false);
    let server_task = tokio::spawn(serve_http(listener, state, rx));

    let counter = Arc::new(Mutex::new(0u64));
    let raw_http = |method: &str, path: &str, body: &[u8], sk: &str| {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let url = format!("{base_url}{path}");
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let seq = {
            let mut c = counter.lock().unwrap();
            *c += 1;
            *c
        };
        let nonce = format!("n-{seq}-{ts}");
        let auth = sign(sk, &url, method, body, ts, &nonce).unwrap();
        let addr_copy = addr;
        let method_s = method.to_owned();
        let path_s = path.to_owned();
        let body_v = body.to_vec();
        async move {
            let mut s = tokio::net::TcpStream::connect(addr_copy).await.unwrap();
            let req = format!(
                "{method_s} {path_s} HTTP/1.1\r\nHost: {addr_copy}\r\nAuthorization: {auth}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body_v.len()
            );
            s.write_all(req.as_bytes()).await.unwrap();
            s.write_all(&body_v).await.unwrap();
            let mut resp = Vec::new();
            s.read_to_end(&mut resp).await.unwrap();
            let text = String::from_utf8_lossy(&resp).into_owned();
            let status: u16 = text
                .lines()
                .next()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse()
                .unwrap();
            let body_str = text.split_once("\r\n\r\n").unwrap().1;
            let val: Value = serde_json::from_str(body_str).unwrap();
            (status, val)
        }
    };

    // Unauthenticated request rejected before body read (S6).
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "POST /v1/push HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            1024 * 1024
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 401"));
    }

    // Merge unconditionally forbidden.
    let (st, _) = raw_http("POST", "/v1/pulls/1/merge", b"{}", &builder1_sk).await;
    assert_eq!(st, 403);

    // S5: Replayed NIP-98 Authorization header returns 409.
    let upsert_body = serde_json::to_vec(&json!({
        "task_id": "t-1",
        "repository": "epiphytic/tixology",
        "branch": "work/t-1",
        "head": "a".repeat(40),
        "title": "AAF-05",
        "body": "test",
    }))
    .unwrap();
    let replay_url = format!("{base_url}/v1/pulls/upsert");
    let replay_auth = sign(
        &builder1_sk,
        &replay_url,
        "POST",
        &upsert_body,
        now,
        "fixed-replay",
    )
    .unwrap();
    let send_raw_auth = |auth_hdr: String| {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let body_v = upsert_body.clone();
        async move {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            let req = format!(
                "POST /v1/pulls/upsert HTTP/1.1\r\nHost: {addr}\r\nAuthorization: {auth_hdr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body_v.len()
            );
            s.write_all(req.as_bytes()).await.unwrap();
            s.write_all(&body_v).await.unwrap();
            let mut resp = Vec::new();
            s.read_to_end(&mut resp).await.unwrap();
            String::from_utf8_lossy(&resp)
                .lines()
                .next()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse::<u16>()
                .unwrap()
        }
    };
    assert_eq!(send_raw_auth(replay_auth.clone()).await, 200);
    assert_eq!(send_raw_auth(replay_auth).await, 409);

    // B2: builder2 cannot hijack builder1's branch or pr_number 1.
    let hijack_body = serde_json::to_vec(&json!({
        "task_id": "t-1",
        "repository": "epiphytic/tixology",
        "branch": "work/t-1",
        "head": "a".repeat(40),
        "title": "hijack",
        "body": "bad",
        "pr_number": 1,
    }))
    .unwrap();
    let (st, _) = raw_http("POST", "/v1/pulls/upsert", &hijack_body, &builder2_sk).await;
    assert_eq!(st, 403);

    // B5: Reviewer gets valid issuer signature ONLY when matching pending assignment.
    let (st, val) = raw_http(
        "POST",
        "/v1/ci/sign-assignment",
        &serde_json::to_vec(&json!({ "assignment": valid_assignment })).unwrap(),
        &reviewer_sk,
    )
    .await;
    assert_eq!(st, 200, "val={val}");
    assert_eq!(val["issuer_principal"], issuer_pk);

    // V2-2: Authoritative check_kind != "pr_review" MUST fail closed (403).
    *pending_source.response.lock().unwrap() = json!({
        "assignment": valid_assignment.clone(),
        "check_kind": "command",
    });
    let (st, _) = raw_http(
        "POST",
        "/v1/ci/sign-assignment",
        &serde_json::to_vec(&json!({ "assignment": valid_assignment })).unwrap(),
        &reviewer_sk,
    )
    .await;
    assert_eq!(st, 403);
    *pending_source.response.lock().unwrap() = json!({
        "assignment": valid_assignment.clone(),
        "check_kind": "pr_review",
    });

    // B5: Forged check ID, wrong project, and excessive expiry -> 403.
    let mut forged_check = valid_assignment.clone();
    forged_check["binding"]["check"] = json!("release-build");
    let (st, _) = raw_http(
        "POST",
        "/v1/ci/sign-assignment",
        &serde_json::to_vec(&json!({ "assignment": forged_check })).unwrap(),
        &reviewer_sk,
    )
    .await;
    assert_eq!(st, 403);

    let mut forged_exp = valid_assignment.clone();
    forged_exp["expires_at"] = json!(now + 999_999);
    let (st, _) = raw_http(
        "POST",
        "/v1/ci/sign-assignment",
        &serde_json::to_vec(&json!({ "assignment": forged_exp })).unwrap(),
        &reviewer_sk,
    )
    .await;
    assert_eq!(st, 403);

    let mut forged_req = valid_assignment.clone();
    forged_req["request_sha256"] = json!("9".repeat(64));
    let (st, _) = raw_http(
        "POST",
        "/v1/ci/sign-assignment",
        &serde_json::to_vec(&json!({ "assignment": forged_req })).unwrap(),
        &reviewer_sk,
    )
    .await;
    assert_eq!(st, 403);

    // Real git bundle tests: valid push, tag smuggling (B1), force-push/stale old_head (B2),
    // symlink (S9), empty push (S9), Main case bypass (B3).
    let src_repo = tmp.path().join("src");
    fs::create_dir_all(&src_repo).unwrap();
    run_git(&src_repo, &["init", "-b", "work/t-1"]);
    run_git(&src_repo, &["config", "user.email", "test@example.com"]);
    run_git(&src_repo, &["config", "user.name", "Test"]);
    fs::write(src_repo.join("hello.txt"), "hello broker\n").unwrap();
    run_git(&src_repo, &["add", "hello.txt"]);
    run_git(&src_repo, &["commit", "-m", "broker commit"]);
    let commit_sha = run_git(&src_repo, &["rev-parse", "HEAD"]);
    run_git(&src_repo, &["tag", "v9.9.9"]);

    // B1: Multi-ref bundle carrying tag v9.9.9 MUST be rejected and tag MUST NOT appear.
    let tag_bundle_path = tmp.path().join("tag.bundle");
    run_git(
        &src_repo,
        &[
            "bundle",
            "create",
            tag_bundle_path.to_str().unwrap(),
            "refs/heads/work/t-1",
            "refs/tags/v9.9.9",
        ],
    );
    let tag_bytes = fs::read(&tag_bundle_path).unwrap();
    let (st, _) = raw_http(
        "POST",
        "/v1/push",
        &serde_json::to_vec(&json!({
            "repository": "epiphytic/tixology",
            "branch": "work/t-1",
            "expected_old_head": "0".repeat(40),
            "head": commit_sha,
            "bundle_base64": encode_b64(&tag_bytes),
            "bundle_sha256": sha256_hex(&tag_bytes),
        }))
        .unwrap(),
        &builder1_sk,
    )
    .await;
    assert_eq!(st, 422);
    assert!(
        !Command::new("git")
            .current_dir(&bare)
            .args(["rev-parse", "--verify", "refs/tags/v9.9.9"])
            .status()
            .unwrap()
            .success()
    );

    // Valid single-ref bundle push succeeds!
    let ok_bundle_path = tmp.path().join("ok.bundle");
    run_git(
        &src_repo,
        &[
            "bundle",
            "create",
            ok_bundle_path.to_str().unwrap(),
            "refs/heads/work/t-1",
        ],
    );
    let ok_bytes = fs::read(&ok_bundle_path).unwrap();
    let ok_b64 = encode_b64(&ok_bytes);
    let ok_sha = sha256_hex(&ok_bytes);

    // B2: Bogus expected_old_head rejected on create!
    let (st, _) = raw_http(
        "POST",
        "/v1/push",
        &serde_json::to_vec(&json!({
            "repository": "epiphytic/tixology",
            "branch": "work/t-1",
            "expected_old_head": "f".repeat(40),
            "head": commit_sha,
            "bundle_base64": ok_b64,
            "bundle_sha256": ok_sha,
        }))
        .unwrap(),
        &builder1_sk,
    )
    .await;
    assert_eq!(st, 422);

    // B2: builder2 cannot push to builder1's branch work/t-1.
    let (st, _) = raw_http(
        "POST",
        "/v1/push",
        &serde_json::to_vec(&json!({
            "repository": "epiphytic/tixology",
            "branch": "work/t-1",
            "expected_old_head": "0".repeat(40),
            "head": commit_sha,
            "bundle_base64": ok_b64,
            "bundle_sha256": ok_sha,
        }))
        .unwrap(),
        &builder2_sk,
    )
    .await;
    assert_eq!(st, 403);

    // Valid push by builder1 succeeds.
    let (st, val) = raw_http(
        "POST",
        "/v1/push",
        &serde_json::to_vec(&json!({
            "repository": "epiphytic/tixology",
            "branch": "work/t-1",
            "expected_old_head": "0".repeat(40),
            "head": commit_sha,
            "bundle_base64": ok_b64,
            "bundle_sha256": ok_sha,
        }))
        .unwrap(),
        &builder1_sk,
    )
    .await;
    assert_eq!(st, 200, "val={val}");
    assert_eq!(val["head"], commit_sha);
    assert_eq!(
        run_git(&bare, &["rev-parse", "refs/heads/work/t-1"]),
        commit_sha
    );

    // S9: Empty/no-op push rejected.
    let (st, _) = raw_http(
        "POST",
        "/v1/push",
        &serde_json::to_vec(&json!({
            "repository": "epiphytic/tixology",
            "branch": "work/t-1",
            "expected_old_head": commit_sha,
            "head": commit_sha,
            "bundle_base64": ok_b64,
            "bundle_sha256": ok_sha,
        }))
        .unwrap(),
        &builder1_sk,
    )
    .await;
    assert_eq!(st, 422);

    // S9: Symlink in bundle rejected.
    std::os::unix::fs::symlink("/etc/passwd", src_repo.join("bad_link")).unwrap();
    run_git(&src_repo, &["add", "bad_link"]);
    run_git(&src_repo, &["commit", "-m", "add symlink"]);
    let sym_sha = run_git(&src_repo, &["rev-parse", "HEAD"]);
    let sym_bundle_path = tmp.path().join("sym.bundle");
    run_git(
        &src_repo,
        &[
            "bundle",
            "create",
            sym_bundle_path.to_str().unwrap(),
            "refs/heads/work/t-1",
        ],
    );
    let sym_bytes = fs::read(&sym_bundle_path).unwrap();
    let (st, _) = raw_http(
        "POST",
        "/v1/push",
        &serde_json::to_vec(&json!({
            "repository": "epiphytic/tixology",
            "branch": "work/t-1",
            "expected_old_head": commit_sha,
            "head": sym_sha,
            "bundle_base64": encode_b64(&sym_bytes),
            "bundle_sha256": sha256_hex(&sym_bytes),
        }))
        .unwrap(),
        &builder1_sk,
    )
    .await;
    assert_eq!(st, 422);

    // B3: Protected branches case variants and tags -> 403.
    for protected in ["main", "Main", "MAIN", "v1.52.0", "release/1.0"] {
        let (st, _) = raw_http(
            "POST",
            "/v1/push",
            &serde_json::to_vec(&json!({
                "repository": "epiphytic/tixology",
                "branch": protected,
                "expected_old_head": "0".repeat(40),
                "head": commit_sha,
                "bundle_base64": ok_b64,
                "bundle_sha256": ok_sha,
            }))
            .unwrap(),
            &builder1_sk,
        )
        .await;
        assert_eq!(st, 403, "expected 403 for {protected}");
    }

    // V2-3: Even with an empty in-memory cache (fresh restart), builder1 cannot
    // PATCH PR #999 whose backend head.ref is `work/other-task`.
    let hijack_999 = serde_json::to_vec(&json!({
        "task_id": "t-1",
        "repository": "epiphytic/tixology",
        "branch": "work/t-1",
        "head": commit_sha,
        "title": "hijack 999",
        "body": "bad",
        "pr_number": 999,
    }))
    .unwrap();
    let (st, _) = raw_http("POST", "/v1/pulls/upsert", &hijack_999, &builder1_sk).await;
    assert_eq!(st, 403);

    // V2-7: Unenrolled key sending spoofed large-body header is rejected 401 before body read.
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "POST /v1/push HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Nostr invalid\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            128 * 1024
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 401"));
    }

    // Pre-body NIP-98 check: enrolled key with stale timestamp OR wrong URL
    // MUST be rejected 401 before buffering > 64 KiB body.
    for (auth_hdr, label) in [
        (
            sign(
                &builder1_sk,
                &format!("{base_url}/v1/push"),
                "POST",
                b"x",
                now - 300,
                "stale-big",
            )
            .unwrap(),
            "stale timestamp",
        ),
        (
            sign(
                &builder1_sk,
                &format!("{base_url}/v1/other"),
                "POST",
                b"x",
                now,
                "wrong-url-big",
            )
            .unwrap(),
            "wrong URL",
        ),
    ] {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "POST /v1/push HTTP/1.1\r\nHost: {addr}\r\nAuthorization: {auth_hdr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            128 * 1024
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        assert!(
            String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 401"),
            "expected 401 for {label}"
        );
    }

    // V2-7: Unenrolled valid NIP-98 key gets 403 (never consumes replay cache).
    let rogue_sk = test_secret(77);
    let (st, _) = raw_http("GET", "/v1/ci/issuer-principal", b"", &rogue_sk).await;
    assert_eq!(st, 403);

    tx.send(true).unwrap();
    server_task.await.unwrap().unwrap();
}

#[test]
fn v2_1_large_bundle_over_256k_ls_tree_and_v2_6_upstream_mirror_and_v2_4_remote_pushed_and_v2_9_v2_11()
 {
    let tmp = tempfile::tempdir().unwrap();

    // V2-1 + V2-6: Build a bundle with >256 KiB `ls-tree -r -z` output and mirror
    // through LocalBareGitBackend + GitUpstreamPusher into a second bare repo!
    let src = tmp.path().join("big-src");
    let broker_bare = tmp.path().join("broker.git");
    let upstream_bare = tmp.path().join("upstream.git");
    fs::create_dir_all(&src).unwrap();
    run_git(
        tmp.path(),
        &["init", "--bare", broker_bare.to_str().unwrap()],
    );
    run_git(
        tmp.path(),
        &["init", "--bare", upstream_bare.to_str().unwrap()],
    );
    run_git(&src, &["init", "-b", "work/big-1"]);
    run_git(&src, &["config", "user.email", "test@example.com"]);
    run_git(&src, &["config", "user.name", "Test"]);

    let long_dir =
        src.join("very/deep/nested/directory/structure/for/testing/pipe/buffer/deadlock");
    fs::create_dir_all(&long_dir).unwrap();
    // 2500 files * ~130 bytes per ls-tree -z entry > 325 KiB (> 64 KiB pipe buffer).
    for i in 0..2500 {
        fs::write(
            long_dir.join(format!(
                "file_{i:04}_padding_name_to_exceed_pipe_buffer.txt"
            )),
            "x",
        )
        .unwrap();
    }
    run_git(&src, &["add", "."]);
    run_git(&src, &["commit", "-m", "large tree"]);
    let big_sha = run_git(&src, &["rev-parse", "HEAD"]);
    let bundle_path = tmp.path().join("big.bundle");
    run_git(
        &src,
        &[
            "bundle",
            "create",
            bundle_path.to_str().unwrap(),
            "refs/heads/work/big-1",
        ],
    );
    let bundle_bytes = fs::read(&bundle_path).unwrap();
    let backend = LocalBareGitBackend::new(broker_bare).with_upstream_pusher(Arc::new(
        GitUpstreamPusher::new(upstream_bare.to_str().unwrap().to_owned(), None),
    ));
    let started = std::time::Instant::now();
    let res = backend
        .push_verified_bundle(
            "epiphytic/tixology",
            "work/big-1",
            &"0".repeat(40),
            &big_sha,
            &bundle_bytes,
        )
        .unwrap();
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
    assert!(res.upstream_pushed);
    assert_eq!(
        run_git(&upstream_bare, &["rev-parse", "refs/heads/work/big-1"]),
        big_sha
    );
    assert!(run_git(&upstream_bare, &["tag", "-l"]).is_empty());

    // V2-4: Worktree committed on `work/t-1` and pushed to `origin/work/t-1`
    // is NOT rejected as unpushed during `reset_slot_worktree`.
    let origin = tmp.path().join("origin.git");
    let repo = tmp.path().join("repo-v24");
    let pool = tmp.path().join("pool-v24");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&pool).unwrap();
    run_git(tmp.path(), &["init", "--bare", origin.to_str().unwrap()]);
    run_git(&repo, &["init", "-b", "main"]);
    run_git(&repo, &["config", "user.email", "test@example.com"]);
    run_git(&repo, &["config", "user.name", "Test"]);
    fs::write(repo.join("base.txt"), "base\n").unwrap();
    run_git(&repo, &["add", "base.txt"]);
    run_git(&repo, &["commit", "-m", "base"]);
    run_git(
        &repo,
        &["remote", "add", "origin", origin.to_str().unwrap()],
    );
    run_git(&repo, &["push", "origin", "main"]);

    let wt = pool.join("slot-v24");
    WorktreeHygieneController::reset_slot_worktree(
        &repo,
        &pool,
        "slot-v24",
        &wt,
        "origin/main",
        None,
    )
    .unwrap();
    run_git(&wt, &["config", "user.email", "test@example.com"]);
    run_git(&wt, &["config", "user.name", "Test"]);
    run_git(&wt, &["checkout", "-b", "work/t-1"]);
    fs::write(wt.join("done.txt"), "pushed\n").unwrap();
    run_git(&wt, &["add", "done.txt"]);
    run_git(&wt, &["commit", "-m", "feature commit"]);
    // Before push -> refused as unpushed.
    assert!(
        WorktreeHygieneController::reset_slot_worktree(
            &repo,
            &pool,
            "slot-v24",
            &wt,
            "origin/main",
            None
        )
        .is_err()
    );
    // After push to origin/work/t-1 -> allowed to reset cleanly!
    run_git(&wt, &["push", "origin", "work/t-1"]);
    run_git(&repo, &["fetch", "origin"]);
    WorktreeHygieneController::reset_slot_worktree(
        &repo,
        &pool,
        "slot-v24",
        &wt,
        "origin/main",
        None,
    )
    .unwrap();

    // V2-4: Broker-pushed branch directly into `origin.git` (WITHOUT worktree running
    // `git fetch` first) is fetched by `reset_slot_worktree` automatically!
    let wt_broker_branch = "work/t-broker";
    run_git(&wt, &["checkout", "-b", wt_broker_branch]);
    fs::write(wt.join("broker-done.txt"), "pushed via broker\n").unwrap();
    run_git(&wt, &["add", "broker-done.txt"]);
    run_git(&wt, &["commit", "-m", "broker feature commit"]);
    let broker_sha = run_git(&wt, &["rev-parse", "HEAD"]);
    let broker_bundle = tmp.path().join("broker-push.bundle");
    run_git(
        &wt,
        &[
            "bundle",
            "create",
            broker_bundle.to_str().unwrap(),
            &format!("refs/heads/{wt_broker_branch}"),
        ],
    );
    let broker_bundle_bytes = fs::read(&broker_bundle).unwrap();
    // Push directly into `origin.git` via LocalBareGitBackend (simulating broker push;
    // neither `repo` nor `wt` updates its remote tracking ref manually!).
    LocalBareGitBackend::new(origin.clone())
        .push_verified_bundle(
            "epiphytic/tixology",
            wt_broker_branch,
            &"0".repeat(40),
            &broker_sha,
            &broker_bundle_bytes,
        )
        .unwrap();
    // Reset succeeds without any manual `git fetch`!
    WorktreeHygieneController::reset_slot_worktree(
        &repo,
        &pool,
        "slot-v24",
        &wt,
        "origin/main",
        None,
    )
    .unwrap();

    // V2-9: SignedSnapshotEnvelope rejects stale `signed_at = 1`.
    let env = tixology_agentd::fleet_orchestrator::SignedSnapshotEnvelope {
        snapshot: json!({ "tasks": [], "revocation_handoffs": [] }),
        signer_pubkey: public_key(&test_secret(1)).unwrap(),
        signed_at: 1,
        signature: "0".repeat(128),
    };
    assert!(
        env.verify_and_decode(&public_key(&test_secret(1)).unwrap(), 1_798_200_000, 300)
            .is_err()
    );

    // V2-11: assign_slot refuses assigning to a slot with needs_worktree_reset == true.
    let dir = private_dir(&tmp, "ledger-v211");
    let mut ledger = FleetOrchestratorLedger::open(&dir).unwrap();
    ledger
        .provision_slot(
            SlotProvision {
                slot_id: "slot-1",
                role: "builder",
                signer_npub: &test_npub(2),
                grant_ids: vec!["g-1".into()],
                worktree_path: None,
                preset: None,
            },
            100,
        )
        .unwrap();
    assert!(
        ledger
            .assign_slot(
                "slot-1",
                SlotAssignment {
                    task_id: "t-a",
                    claim_id: "c-a",
                    generation: "g-1",
                    claim_revision: 1,
                    requeue_reason: None,
                    operation_id: "op-a",
                    lease_expires_at: 500,
                    owner_pid: None,
                },
                100,
            )
            .unwrap()
    );
    ledger.release_slot("slot-1", true, 101).unwrap();
    assert!(ledger.slots()["slot-1"].needs_worktree_reset);
    assert!(
        ledger
            .assign_slot(
                "slot-1",
                SlotAssignment {
                    task_id: "t-b",
                    claim_id: "c-b",
                    generation: "g-1",
                    claim_revision: 1,
                    requeue_reason: None,
                    operation_id: "op-b",
                    lease_expires_at: 600,
                    owner_pid: None,
                },
                102,
            )
            .is_err()
    );
    ledger.mark_worktree_reset_done("slot-1", 103).unwrap();
    assert!(
        ledger
            .assign_slot(
                "slot-1",
                SlotAssignment {
                    task_id: "t-b",
                    claim_id: "c-b",
                    generation: "g-1",
                    claim_revision: 1,
                    requeue_reason: None,
                    operation_id: "op-b",
                    lease_expires_at: 600,
                    owner_pid: None,
                },
                104,
            )
            .unwrap()
    );
}

#[test]
fn v2_6_hanging_upstream_push_times_out_kills_group_rolls_back_cleans_askpass_and_retries() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let broker_bare = tmp.path().join("broker.git");
    let upstream_bare = tmp.path().join("upstream.git");
    fs::create_dir_all(&src).unwrap();
    run_git(
        tmp.path(),
        &["init", "--bare", broker_bare.to_str().unwrap()],
    );
    run_git(
        tmp.path(),
        &["init", "--bare", upstream_bare.to_str().unwrap()],
    );
    // Create a hanging pre-receive hook that sleeps far beyond the timeout.
    let hook_path = upstream_bare.join("hooks/pre-receive");
    fs::write(&hook_path, "#!/bin/sh\nsleep 60\nexit 0\n").unwrap();
    fs::set_permissions(&hook_path, fs::Permissions::from_mode(0o755)).unwrap();

    run_git(&src, &["init", "-b", "work/hang-1"]);
    run_git(&src, &["config", "user.email", "test@example.com"]);
    run_git(&src, &["config", "user.name", "Test"]);
    fs::write(src.join("a.txt"), "first\n").unwrap();
    run_git(&src, &["add", "a.txt"]);
    run_git(&src, &["commit", "-m", "first"]);
    let sha1 = run_git(&src, &["rev-parse", "HEAD"]);
    let b1 = tmp.path().join("b1.bundle");
    run_git(
        &src,
        &[
            "bundle",
            "create",
            b1.to_str().unwrap(),
            "refs/heads/work/hang-1",
        ],
    );
    let b1_bytes = fs::read(&b1).unwrap();

    // First seed broker_bare & upstream_bare with sha1 so rollback checks a non-zero old head.
    let fast_hook_backup = tmp.path().join("pre-receive.bak");
    fs::rename(&hook_path, &fast_hook_backup).unwrap();
    let backend = LocalBareGitBackend::new(broker_bare.clone()).with_upstream_pusher(Arc::new(
        GitUpstreamPusher::new(
            upstream_bare.to_str().unwrap().to_owned(),
            Some(ZeroizingSecret::new("dummy-token".into())),
        )
        .with_timeout(std::time::Duration::from_millis(600)),
    ));
    backend
        .push_verified_bundle(
            "epiphytic/tixology",
            "work/hang-1",
            &"0".repeat(40),
            &sha1,
            &b1_bytes,
        )
        .unwrap();

    // Now install hanging hook and push sha2 -> must time out quickly, roll back to sha1,
    // and leave no tix-askpass-* temp dir behind.
    fs::rename(&fast_hook_backup, &hook_path).unwrap();
    fs::write(src.join("a.txt"), "second\n").unwrap();
    run_git(&src, &["add", "a.txt"]);
    run_git(&src, &["commit", "-m", "second"]);
    let sha2 = run_git(&src, &["rev-parse", "HEAD"]);
    let b2 = tmp.path().join("b2.bundle");
    run_git(
        &src,
        &[
            "bundle",
            "create",
            b2.to_str().unwrap(),
            "refs/heads/work/hang-1",
        ],
    );
    let b2_bytes = fs::read(&b2).unwrap();

    let tmpdir = std::env::temp_dir();
    let askpass_before: BTreeSet<String> = fs::read_dir(&tmpdir)
        .unwrap()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            name.starts_with("tix-askpass-").then_some(name)
        })
        .collect();

    let started = std::time::Instant::now();
    let err = backend
        .push_verified_bundle("epiphytic/tixology", "work/hang-1", &sha1, &sha2, &b2_bytes)
        .unwrap_err();
    assert!(
        err.to_string().contains("timed out"),
        "unexpected error: {err}"
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "timeout took too long: {:?}",
        started.elapsed()
    );
    // Local broker ref MUST be rolled back to sha1!
    assert_eq!(
        run_git(&broker_bare, &["rev-parse", "refs/heads/work/hang-1"]),
        sha1
    );
    // No leaked askpass temp dir!
    let askpass_after: BTreeSet<String> = fs::read_dir(&tmpdir)
        .unwrap()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            name.starts_with("tix-askpass-").then_some(name)
        })
        .collect();
    assert_eq!(askpass_before, askpass_after);

    // Removing hook allows retrying the exact same push cleanly!
    fs::remove_file(&hook_path).unwrap();
    let retry = backend
        .push_verified_bundle("epiphytic/tixology", "work/hang-1", &sha1, &sha2, &b2_bytes)
        .unwrap();
    assert!(retry.upstream_pushed);
    assert_eq!(
        run_git(&broker_bare, &["rev-parse", "refs/heads/work/hang-1"]),
        sha2
    );
    assert_eq!(
        run_git(&upstream_bare, &["rev-parse", "refs/heads/work/hang-1"]),
        sha2
    );
}

#[test]
fn v2_8_daemon_ipc_fleet_reconcile_pins_trusted_signer() {
    use std::io::Write;
    use std::process::Stdio;

    let tmp = tempfile::Builder::new()
        .prefix("tad-v28-")
        .tempdir_in("/tmp")
        .unwrap();
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let root = tmp.path();

    let pinned_sk = test_secret(1);
    let pinned_pk = public_key(&pinned_sk).unwrap();
    let rogue_sk = test_secret(2);
    let rogue_pk = public_key(&rogue_sk).unwrap();

    let write_cfg = |val: &Value| {
        let p = root.join("config.json");
        fs::write(&p, serde_json::to_vec(val).unwrap()).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    };
    let sign_env = |sk_hex: &str, pk_hex: &str, signed_at: u64| -> Value {
        let snap = json!({ "tasks": [], "revocation_handoffs": [] });
        let canon = serde_json::to_vec(&snap).unwrap();
        let mut h = Sha256::new();
        h.update(b"tixology/fleet-snapshot/v1\0");
        h.update(signed_at.to_be_bytes());
        h.update(&canon);
        let digest: [u8; 32] = h.finalize().into();
        let sig_hex = tixology_identity::sign_bip340_prehash(sk_hex, &digest).unwrap();
        json!({
            "snapshot": snap,
            "signer_pubkey": pk_hex,
            "signed_at": signed_at,
            "signature": sig_hex,
        })
    };

    // Start daemon WITHOUT fleet_trusted_signer -> fleet-reconcile fails closed.
    write_cfg(&json!({ "agents": [] }));
    let mut daemon = Command::new(env!("CARGO_BIN_EXE_tix-agentd"))
        .arg("--root")
        .arg(root)
        .arg("run")
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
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
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let run_reconcile = |env_val: &Value| -> std::process::Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_tix-agentd"))
            .arg("--root")
            .arg(root)
            .arg("fleet-reconcile")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&serde_json::to_vec(env_val).unwrap())
            .unwrap();
        child.wait_with_output().unwrap()
    };

    let valid_pinned = sign_env(&pinned_sk, &pinned_pk, now);
    let out_unconfigured = run_reconcile(&valid_pinned);
    assert!(
        !out_unconfigured.status.success(),
        "must fail closed when fleet_trusted_signer is unconfigured"
    );

    // Reload daemon with pinned signer + max age 300s.
    write_cfg(&json!({
        "agents": [],
        "fleet_trusted_signer": pinned_pk,
        "fleet_snapshot_max_age_secs": 300,
    }));
    let reload = Command::new(env!("CARGO_BIN_EXE_tix-agentd"))
        .arg("--root")
        .arg(root)
        .arg("reload")
        .output()
        .unwrap();
    assert!(
        reload.status.success(),
        "reload stderr: {}",
        String::from_utf8_lossy(&reload.stderr)
    );

    // Arbitrary signer key (even fresh) is rejected!
    let rogue_env = sign_env(&rogue_sk, &rogue_pk, now);
    assert!(!run_reconcile(&rogue_env).status.success());

    // Stale signed_at = 1 (even signed by pinned key) is rejected!
    let stale_env = sign_env(&pinned_sk, &pinned_pk, 1);
    assert!(!run_reconcile(&stale_env).status.success());

    // Raw IPC JSON carrying caller-supplied trusted_signer is rejected!
    {
        use std::io::BufRead;
        let sock = root.join("control.sock");
        let mut s = std::os::unix::net::UnixStream::connect(&sock).unwrap();
        let bad_req = json!({
            "command": "fleet_reconcile",
            "envelope": rogue_env,
            "trusted_signer": rogue_pk,
            "max_age_secs": 9999999999u64,
        });
        writeln!(s, "{}", serde_json::to_string(&bad_req).unwrap()).unwrap();
        let mut reader = std::io::BufReader::new(s);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(line.contains("error"), "expected error reply, got {line}");
    }

    // Valid pinned fresh envelope succeeds!
    let ok = run_reconcile(&valid_pinned);
    assert!(
        ok.status.success(),
        "valid pinned reconcile failed: {}",
        String::from_utf8_lossy(&ok.stderr)
    );

    let _ = daemon.kill();
    let _ = daemon.wait();
}
