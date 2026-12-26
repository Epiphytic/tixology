use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::Command,
    sync::Arc,
};

use bech32::{Bech32, Hrp};
use serde_json::json;
use sha2::{Digest, Sha256};
use tixology_agentd::{
    detached_integrator::StoredRevocationHandoff,
    fleet_orchestrator::{
        DelegableTreeGrant, FleetDrainState, FleetOrchestratorEnrollment,
        FleetOrchestratorLedger, ReleaseNotesIntegrationItem, SignedFleetSnapshot,
        SignedTaskSnapshot, SlotState, WorktreeHygieneController,
        validate_builder_slot_grants, validate_fleet_orchestrator_grants,
    },
    push_pr_broker::{
        BrokerConfig, LocalBareGitBackend, MemoryPrBackend, PushPrBrokerState,
        decode_base64_strict, expected_github_rulesets, serve_http, validate_pushable_branch,
        verify_github_ruleset_policy,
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

#[test]
fn enrollment_and_grants_enforce_separation_and_ceilings() {
    let e = sample_enrollment();
    e.validate().unwrap();

    let mut bad = e.clone();
    bad.peer_role_npubs
        .insert("reviewer".into(), test_npub(2));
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
fn ledger_reconciles_idempotently_across_restart_drain_and_revocations() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = private_dir(&tmp, "fleet");
    let e = sample_enrollment();
    let slot1_pub = public_key(&test_secret(2)).unwrap();
    let slot2_pub = public_key(&test_secret(3)).unwrap();

    {
        let mut ledger = FleetOrchestratorLedger::open(&dir).unwrap();
        ledger
            .provision_slot(
                "slot-1",
                "builder",
                &test_npub(2),
                vec!["g1".into()],
                None,
                Some("builder-default".into()),
                1000,
            )
            .unwrap();
        ledger
            .provision_slot(
                "slot-2",
                "builder",
                &test_npub(3),
                vec!["g2".into()],
                None,
                Some("builder-default".into()),
                1000,
            )
            .unwrap();
        assert!(
            ledger
                .assign_slot(
                    "slot-1",
                    "t-1",
                    "c-1",
                    "gen-1",
                    1,
                    None,
                    "op-1",
                    1100,
                    Some(999_999), // unlikely live PID; also lease expiry tested below
                    1000,
                )
                .unwrap()
        );
        // Duplicate exact-ID dispatch is idempotent (returns false).
        assert!(
            !ledger
                .assign_slot(
                    "slot-2",
                    "t-1",
                    "c-1b",
                    "gen-1",
                    1,
                    None,
                    "op-1b",
                    1100,
                    None,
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
        assert!(ledger.enqueue_revocation_handoff(handoff.clone(), 1002).unwrap());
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
        assert!(matches!(ledger.drain_state(), FleetDrainState::Draining { .. }));
        // Cannot assign new work while draining.
        assert!(
            ledger
                .assign_slot("slot-2", "t-2", "c-2", "gen-2", 1, None, "op-2", 1200, None, 1011)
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
            reviewer: None,
            generation: Some("gen-1".into()),
            requeue_reason: None,
            lease_expires_at: Some(1100),
            effective_revision: Some(1),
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

    // Mark revocation completed idempotently.
    assert!(ledger.mark_revocation_completed("rev-hnd-1", 1201).unwrap());
    assert!(!ledger.mark_revocation_completed("rev-hnd-1", 1202).unwrap());
    assert_eq!(ledger.slots()["slot-2"].state, SlotState::Revoked);

    // Sanitized status never contains private paths or keys.
    let status = ledger.sanitized_status(1205);
    let text = serde_json::to_string(&status).unwrap();
    assert!(!text.contains(&test_secret(2)));
    assert!(!text.contains("worktree_path"));
    assert_eq!(status["drain"]["state"], "drained");

    // Resume works cleanly.
    ledger.resume(1210).unwrap();
    assert_eq!(ledger.drain_state(), &FleetDrainState::Active);
}

#[test]
fn worktree_hygiene_resets_dirty_slot_to_base_commit() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let pool = tmp.path().join("pool");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&pool).unwrap();
    let git = |cwd: &Path, args: &[&str]| {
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
    };
    git(&repo, &["init", "-b", "main"]);
    git(&repo, &["config", "user.email", "test@example.com"]);
    git(&repo, &["config", "user.name", "Test"]);
    fs::write(repo.join("a.txt"), "v1\n").unwrap();
    git(&repo, &["add", "a.txt"]);
    git(&repo, &["commit", "-m", "init"]);
    let head = git(&repo, &["rev-parse", "HEAD"]);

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

    let wt = pool.join("slot-1");
    let resolved = WorktreeHygieneController::reset_slot_worktree(
        &repo, &pool, "slot-1", &wt, "main", None,
    )
    .unwrap();
    assert_eq!(resolved, head);
    // Dirty the worktree, then reset again.
    fs::write(wt.join("dirty.txt"), "junk").unwrap();
    fs::write(wt.join("a.txt"), "modified").unwrap();
    let resolved2 = WorktreeHygieneController::reset_slot_worktree(
        &repo, &pool, "slot-1", &wt, "main", None,
    )
    .unwrap();
    assert_eq!(resolved2, head);
    assert!(!wt.join("dirty.txt").exists());
    assert_eq!(fs::read_to_string(wt.join("a.txt")).unwrap(), "v1\n");

    // Refuse reset while current process PID is alive.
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
    assert!(validate_pushable_branch("feat/aaf-05").is_ok());
    assert!(validate_pushable_branch("rf/task-1").is_ok());
    assert!(validate_pushable_branch("main").is_err());
    assert!(validate_pushable_branch("refs/heads/main").is_err());
    assert!(validate_pushable_branch("refs/tags/v1.0.0").is_err());
    assert!(validate_pushable_branch("v1.52.0").is_err());
    assert!(validate_pushable_branch("feat/../main").is_err());

    assert_eq!(decode_base64_strict("aGVsbG8=").unwrap(), b"hello");
    assert_eq!(decode_base64_strict("YWJj").unwrap(), b"abc");
    assert!(decode_base64_strict("abc").is_err());
    assert!(decode_base64_strict("ab==c").is_err());

    let expected = expected_github_rulesets("epiphytic/tixology", 101, 202);
    verify_github_ruleset_policy(&expected, &expected).unwrap();
    let mut bad = expected.clone();
    bad[0].bypass_actor_ids = vec![999];
    assert!(verify_github_ruleset_policy(&bad, &expected).is_err());
}

#[tokio::test]
async fn push_pr_broker_enforces_role_separation_and_forbids_merges() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = tmp.path().join("remote.git");
    assert!(
        Command::new("git")
            .args(["init", "--bare", bare.to_str().unwrap()])
            .status()
            .unwrap()
            .success()
    );

    let builder_sk = test_secret(2);
    let builder_pk = public_key(&builder_sk).unwrap();
    let reviewer_sk = test_secret(4);
    let reviewer_pk = public_key(&reviewer_sk).unwrap();
    let issuer_sk = test_secret(9);
    let issuer_pk = public_key(&issuer_sk).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let state = Arc::new(PushPrBrokerState {
        config: BrokerConfig {
            repository: "epiphytic/tixology".into(),
            allowed_builder_pubkeys: BTreeSet::from([builder_pk]),
            allowed_review_fixer_pubkeys: BTreeSet::new(),
            allowed_reviewer_pubkeys: BTreeSet::from([reviewer_pk.clone()]),
            issuer_secret_hex: Some(issuer_sk),
            issuer_pubkey_hex: Some(issuer_pk.clone()),
        },
        git_backend: Arc::new(LocalBareGitBackend::new(bare)),
        pr_backend: Arc::new(MemoryPrBackend::default()),
        base_url: base_url.clone(),
    });
    let (tx, rx) = watch::channel(false);
    let server_task = tokio::spawn(serve_http(listener, state, rx));

    let raw_http = |method: &str, path: &str, body: &[u8], sk: &str| {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let url = format!("{base_url}{path}");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let _ = Sha256::default();
        let nonce = format!("n-{method}-{path}-{now}");
        let auth = sign(sk, &url, method, body, now, &nonce).unwrap();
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
            let val: serde_json::Value = serde_json::from_str(body_str).unwrap();
            (status, val)
        }
    };

    // Merge unconditionally forbidden.
    let (st, _) = raw_http("POST", "/v1/pulls/1/merge", b"{}", &builder_sk).await;
    assert_eq!(st, 403);

    // Builder can upsert PR on feature branch, forbidden on main, forbidden on issuer signing.
    let upsert_body = serde_json::to_vec(&json!({
        "task_id": "t-1",
        "repository": "epiphytic/tixology",
        "branch": "feat/aaf-05",
        "head": "a".repeat(40),
        "title": "AAF-05",
        "body": "test",
    }))
    .unwrap();
    let (st, val) = raw_http("POST", "/v1/pulls/upsert", &upsert_body, &builder_sk).await;
    assert_eq!(st, 200);
    assert_eq!(val["pr_number"], 1);

    let main_body = serde_json::to_vec(&json!({
        "task_id": "t-1",
        "repository": "epiphytic/tixology",
        "branch": "main",
        "head": "a".repeat(40),
        "title": "bad",
        "body": "bad",
    }))
    .unwrap();
    let (st, _) = raw_http("POST", "/v1/pulls/upsert", &main_body, &builder_sk).await;
    assert_eq!(st, 403);

    let (st, _) = raw_http("GET", "/v1/ci/issuer-principal", b"", &builder_sk).await;
    assert_eq!(st, 403);

    // Reviewer can fetch issuer principal and get split-custody assignment signature,
    // but cannot upsert PRs.
    let (st, val) = raw_http("GET", "/v1/ci/issuer-principal", b"", &reviewer_sk).await;
    assert_eq!(st, 200);
    assert_eq!(val["issuer_principal"], issuer_pk);

    let assign_body = serde_json::to_vec(&json!({
        "assignment": {
            "listener": "rev-1",
            "actor": reviewer_pk,
            "audience": "dev",
            "generation": 1,
            "sequence": 1,
            "run": "run-1",
            "binding": {
                "project": "tixology",
                "policy_sha256": "0".repeat(64),
                "check": "pr_review",
                "platform": "local",
                "image": format!("sha256:{}", "0".repeat(64)),
            },
            "request_sha256": "1".repeat(64),
            "issued_at": 1000,
            "expires_at": 2000,
        }
    }))
    .unwrap();
    let (st, val) = raw_http("POST", "/v1/ci/sign-assignment", &assign_body, &reviewer_sk).await;
    assert_eq!(st, 200);
    assert_eq!(val["issuer_principal"], issuer_pk);
    assert_eq!(val["issuer"]["request"]["actor"], issuer_pk);

    let (st, _) = raw_http("POST", "/v1/pulls/upsert", &upsert_body, &reviewer_sk).await;
    assert_eq!(st, 403);

    // Real git bundle POST /v1/push test loop.
    let src_repo = tmp.path().join("src");
    fs::create_dir_all(&src_repo).unwrap();
    let run_git = |cwd: &Path, args: &[&str]| {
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
    };
    run_git(&src_repo, &["init", "-b", "feat/aaf-05"]);
    run_git(&src_repo, &["config", "user.email", "test@example.com"]);
    run_git(&src_repo, &["config", "user.name", "Test"]);
    fs::write(src_repo.join("hello.txt"), "hello broker\n").unwrap();
    run_git(&src_repo, &["add", "hello.txt"]);
    run_git(&src_repo, &["commit", "-m", "broker commit"]);
    let commit_sha = run_git(&src_repo, &["rev-parse", "HEAD"]);
    let bundle_path = tmp.path().join("aaf05.bundle");
    run_git(
        &src_repo,
        &["bundle", "create", bundle_path.to_str().unwrap(), "HEAD"],
    );
    let bundle_bytes = fs::read(&bundle_path).unwrap();
    let bundle_sha256: String = Sha256::digest(&bundle_bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let encode_b64 = |data: &[u8]| -> String {
        const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
        for chunk in data.chunks(3) {
            let b0 = chunk[0] as usize;
            let b1 = if chunk.len() > 1 { chunk[1] as usize } else { 0 };
            let b2 = if chunk.len() > 2 { chunk[2] as usize } else { 0 };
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
    };
    let bundle_b64 = encode_b64(&bundle_bytes);
    let push_ok_body = serde_json::to_vec(&json!({
        "repository": "epiphytic/tixology",
        "branch": "feat/aaf-05",
        "expected_old_head": "0".repeat(40),
        "head": commit_sha,
        "bundle_base64": bundle_b64,
        "bundle_sha256": bundle_sha256,
    }))
    .unwrap();
    let (st, val) = raw_http("POST", "/v1/push", &push_ok_body, &builder_sk).await;
    assert_eq!(st, 200, "unexpected push response: {val}");
    assert_eq!(val["confirmed"], true);
    assert_eq!(val["object_stored"], true);
    assert_eq!(val["head"], commit_sha);
    let bare_head = run_git(
        &tmp.path().join("remote.git"),
        &["rev-parse", "refs/heads/feat/aaf-05"],
    );
    assert_eq!(bare_head, commit_sha);

    // Tampered bundle_sha256 -> HTTP 400.
    let bad_sha_body = serde_json::to_vec(&json!({
        "repository": "epiphytic/tixology",
        "branch": "feat/aaf-05",
        "expected_old_head": "0".repeat(40),
        "head": commit_sha,
        "bundle_base64": bundle_b64,
        "bundle_sha256": "f".repeat(64),
    }))
    .unwrap();
    let (st, _) = raw_http("POST", "/v1/push", &bad_sha_body, &builder_sk).await;
    assert_eq!(st, 400);

    // Protected branch main and release tag v1.52.0 -> HTTP 403.
    for protected in ["main", "v1.52.0"] {
        let bad_ref = serde_json::to_vec(&json!({
            "repository": "epiphytic/tixology",
            "branch": protected,
            "expected_old_head": "0".repeat(40),
            "head": commit_sha,
            "bundle_base64": bundle_b64,
            "bundle_sha256": bundle_sha256,
        }))
        .unwrap();
        let (st, _) = raw_http("POST", "/v1/push", &bad_ref, &builder_sk).await;
        assert_eq!(st, 403, "expected 403 for protected ref {protected}");
    }

    tx.send(true).unwrap();
    server_task.await.unwrap().unwrap();
}
