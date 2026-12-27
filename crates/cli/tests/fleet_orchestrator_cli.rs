use std::{fs, os::unix::fs::PermissionsExt, process::Command};

use k256::schnorr::SigningKey;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_identity::public_key;

fn tix_bin() -> &'static str {
    env!("CARGO_BIN_EXE_tix")
}

fn run_tix(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(tix_bin())
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .expect("spawn tix");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn private_dir(tmp: &tempfile::TempDir, name: &str) -> std::path::PathBuf {
    let p = tmp.path().join(name);
    fs::create_dir_all(&p).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
    p
}

fn sign_snapshot(sk_hex: &str, snapshot: &Value, signed_at: u64) -> Value {
    let sk_bytes = hex::decode(sk_hex).unwrap();
    let sk = SigningKey::from_bytes(&sk_bytes).unwrap();
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let canon = serde_json::to_vec(snapshot).unwrap();
    let mut h = Sha256::new();
    h.update(b"tixology/fleet-snapshot/v1\0");
    h.update(signed_at.to_be_bytes());
    h.update(&canon);
    let digest = h.finalize();
    let sig = sk.sign_raw(&digest, &[0u8; 32]).unwrap();
    json!({
        "snapshot": snapshot,
        "signer_pubkey": pk_hex,
        "signed_at": signed_at,
        "signature": hex::encode(sig.to_bytes()),
    })
}

fn to_npub(hex_key: &str) -> String {
    let mut raw = [0u8; 32];
    for i in 0..32 {
        raw[i] = u8::from_str_radix(&hex_key[i * 2..i * 2 + 2], 16).unwrap();
    }
    let hrp = bech32::Hrp::parse("npub").unwrap();
    bech32::encode::<bech32::Bech32>(hrp, &raw).unwrap()
}

#[test]
fn cli_fleet_resolve_verify_grants_signed_tick_serve_slots_and_rulesets() {
    let tmp = tempfile::tempdir().unwrap();
    // Checked-in .tixology/config.toml ships with fleet_orchestrator enabled.
    let cfg_path = tmp.path().join("config.toml");
    let repo_cfg = include_str!("../../../.tixology/config.toml");
    fs::write(&cfg_path, repo_cfg).unwrap();

    // Disabled config fails closed.
    let disabled_path = tmp.path().join("disabled.toml");
    fs::write(
        &disabled_path,
        repo_cfg.replace(
            "[listeners.fleet_orchestrator]\nenabled = true",
            "[listeners.fleet_orchestrator]\nenabled = false",
        ),
    )
    .unwrap();
    let (dis_code, _dis_stdout, dis_stderr) = run_tix(&[
        "pool",
        "fleet",
        "resolve",
        "--config",
        disabled_path.to_str().unwrap(),
        "--no-overlay",
    ]);
    assert_ne!(dis_code, 0);
    assert!(
        dis_stderr.contains("fleet_orchestrator_disabled"),
        "expected fleet_orchestrator_disabled, got: {dis_stderr}"
    );

    // 1. resolve
    let (code, stdout, stderr) = run_tix(&[
        "pool",
        "fleet",
        "resolve",
        "--config",
        cfg_path.to_str().unwrap(),
        "--no-overlay",
        "--builder-slots",
        "4",
    ]);
    assert_eq!(code, 0, "stderr={stderr}");
    let resolved: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(resolved["enabled"], true);
    assert_eq!(resolved["builder_slots"], 4);

    // 2. verify-grants (orchestrator valid + forbidden)
    let orch_ok = tmp.path().join("orch-ok.json");
    fs::write(
        &orch_ok,
        serde_json::to_vec(&json!([
            { "tree": "task", "branch": "/task/", "actions": ["read", "claim"], "delegable": true },
            { "tree": "task", "branch": "/task/", "actions": ["write"], "delegable": false },
            { "tree": "spec", "branch": "/spec/repository/", "actions": ["read"], "delegable": true },
            { "tree": "history", "branch": "/history/repository/", "actions": ["read"], "delegable": true }
        ]))
        .unwrap(),
    )
    .unwrap();
    let (code, _, stderr) = run_tix(&[
        "pool",
        "fleet",
        "verify-grants",
        "--role",
        "orchestrator",
        "--grants",
        orch_ok.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "stderr={stderr}");

    let orch_bad = tmp.path().join("orch-bad.json");
    fs::write(
        &orch_bad,
        serde_json::to_vec(&json!([
            { "tree": "task", "branch": "/task/", "actions": ["read", "claim", "write", "approve"], "delegable": true }
        ]))
        .unwrap(),
    )
    .unwrap();
    let (code, _, _) = run_tix(&[
        "pool",
        "fleet",
        "verify-grants",
        "--role",
        "orchestrator",
        "--grants",
        orch_bad.to_str().unwrap(),
    ]);
    assert_ne!(code, 0);

    // 3. route
    let items_path = tmp.path().join("items.json");
    fs::write(
        &items_path,
        serde_json::to_vec(&json!([
            { "task_id": "t1", "status": "ready" },
            { "task_id": "t2", "status": "requeued", "requeue_reason": "changes_requested" },
            { "task_id": "t3", "status": "requeued", "requeue_reason": "resumed" },
            { "task_id": "t4", "status": "accepted", "owner": "2".repeat(64), "reviewer": "3".repeat(64) }
        ]))
        .unwrap(),
    )
    .unwrap();
    let (code, stdout, stderr) = run_tix(&[
        "pool",
        "fleet",
        "route",
        "--items",
        items_path.to_str().unwrap(),
        "--config",
        cfg_path.to_str().unwrap(),
        "--no-overlay",
    ]);
    assert_eq!(code, 0, "stderr={stderr}");
    let routed: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(routed["actions"][0]["role"], "builder");
    assert_eq!(routed["actions"][1]["role"], "review_fixer");
    assert_eq!(routed["actions"][2]["role"], "builder");
    assert_eq!(routed["actions"][3]["role"], "detached_integrator");

    // 4. Slot lifecycle CLI subcommands + drain/status/resume/revoke-handoff
    let state_dir = private_dir(&tmp, "fleet-state");
    let builder_sk = format!("{:064x}", 2u8);
    let builder_pub = public_key(&builder_sk).unwrap();
    let builder_npub = to_npub(&builder_pub);

    let (code, _, stderr) = run_tix(&[
        "pool",
        "fleet",
        "provision-slot",
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--slot-id",
        "slot-1",
        "--role",
        "builder",
        "--signer-npub",
        &builder_npub,
    ]);
    assert_eq!(code, 0, "stderr={stderr}");

    let (code, _, stderr) = run_tix(&[
        "pool",
        "fleet",
        "heartbeat-slot",
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--slot-id",
        "slot-1",
    ]);
    assert_eq!(code, 0, "stderr={stderr}");

    let (code, _, stderr) = run_tix(&[
        "pool",
        "fleet",
        "enqueue-release-notes",
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--task-id",
        "rel-1",
        "--tag",
        "v1.53.0",
        "--pr-number",
        "813",
        "--head-sha",
        &"a".repeat(40),
        "--review-receipt-id",
        "rcpt-1",
    ]);
    assert_eq!(code, 0, "stderr={stderr}");

    let (code, stdout, stderr) = run_tix(&[
        "pool",
        "fleet",
        "drain",
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--reason",
        "test drain",
        "--timeout-secs",
        "60",
    ]);
    assert_eq!(code, 0, "stderr={stderr}");
    assert_eq!(
        serde_json::from_str::<Value>(&stdout).unwrap()["drain"]["state"],
        "drained"
    );

    let (code, stdout, stderr) = run_tix(&[
        "pool",
        "fleet",
        "resume",
        "--state-dir",
        state_dir.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "stderr={stderr}");
    assert_eq!(
        serde_json::from_str::<Value>(&stdout).unwrap()["drain"]["state"],
        "active"
    );

    // 5. B10: Unsigned plain JSON snapshot MUST be rejected; signed BIP-340 envelope succeeds!
    let orch_sk = format!("{:064x}", 1u8);
    let orch_pub = public_key(&orch_sk).unwrap();
    let plain_snap = json!({
        "tasks": [
            { "task_id": "t1", "status": "ready" },
            { "task_id": "t2", "status": "requeued", "requeue_reason": "acceptance_invalidated" }
        ],
        "revocation_handoffs": []
    });
    let unsigned_path = tmp.path().join("unsigned.json");
    fs::write(&unsigned_path, serde_json::to_vec(&plain_snap).unwrap()).unwrap();
    let (code, _, _) = run_tix(&[
        "pool",
        "fleet",
        "tick",
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--snapshot",
        unsigned_path.to_str().unwrap(),
        "--trusted-signer",
        &orch_pub,
        "--config",
        cfg_path.to_str().unwrap(),
        "--no-overlay",
    ]);
    assert_ne!(code, 0, "unsigned snapshot must be rejected");

    let signed_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let signed_env = sign_snapshot(&orch_sk, &plain_snap, signed_at);
    let snap_path = tmp.path().join("snap.json");
    fs::write(&snap_path, serde_json::to_vec(&signed_env).unwrap()).unwrap();
    let (code, stdout, stderr) = run_tix(&[
        "pool",
        "fleet",
        "tick",
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--snapshot",
        snap_path.to_str().unwrap(),
        "--trusted-signer",
        &orch_pub,
        "--config",
        cfg_path.to_str().unwrap(),
        "--no-overlay",
    ]);
    assert_eq!(code, 0, "stderr={stderr}");
    let tick_val: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(tick_val["plan"]["plugins_ready"], true);
    assert_eq!(tick_val["status"]["queue_metrics"]["ready"], 1);
    assert_eq!(
        tick_val["status"]["queue_metrics"]["requeued_review_fix"],
        1
    );

    // Bounded serve loop (--max-ticks 1).
    let (code, stdout, stderr) = run_tix(&[
        "pool",
        "fleet",
        "serve",
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--snapshot",
        snap_path.to_str().unwrap(),
        "--trusted-signer",
        &orch_pub,
        "--config",
        cfg_path.to_str().unwrap(),
        "--no-overlay",
        "--max-ticks",
        "1",
    ]);
    assert_eq!(code, 0, "stderr={stderr}");
    assert_eq!(
        serde_json::from_str::<Value>(&stdout).unwrap()["ticks_completed"],
        1
    );

    // 6. B11 / V2-5: verify-rulesets accepts real GitHub REST API JSON schema
    // including actor_type, bypass_mode, exclude, and creation rule on v* tags.
    let obs_path = tmp.path().join("rulesets.json");
    fs::write(
        &obs_path,
        serde_json::to_vec(&json!([
            {
                "name": "main-protect",
                "target": "branch",
                "enforcement": "active",
                "conditions": { "ref_name": { "include": ["~DEFAULT_BRANCH"], "exclude": [] } },
                "bypass_actors": [{ "actor_id": 101, "actor_type": "Integration", "bypass_mode": "always" }],
                "rules": [
                    { "type": "pull_request" },
                    { "type": "non_fast_forward" },
                    { "type": "deletion" }
                ]
            },
            {
                "name": "tag-protect",
                "target": "tag",
                "enforcement": "active",
                "conditions": { "ref_name": { "include": ["refs/tags/v*"], "exclude": [] } },
                "bypass_actors": [{ "actor_id": 202, "actor_type": "Integration", "bypass_mode": "always" }],
                "rules": [
                    { "type": "creation" },
                    { "type": "non_fast_forward" },
                    { "type": "deletion" }
                ]
            }
        ]))
        .unwrap(),
    )
    .unwrap();
    let (code, stdout, stderr) = run_tix(&[
        "pool",
        "fleet",
        "verify-rulesets",
        "--repository",
        "epiphytic/tixology",
        "--integrator-actor-id",
        "101",
        "--release-agent-actor-id",
        "202",
        "--observed",
        obs_path.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "stderr={stderr}");
    assert_eq!(serde_json::from_str::<Value>(&stdout).unwrap()["ok"], true);

    let (code, stdout, stderr) = run_tix(&[
        "pool",
        "fleet",
        "apply-rulesets",
        "--repository",
        "epiphytic/tixology",
        "--integrator-actor-id",
        "101",
        "--release-agent-actor-id",
        "202",
    ]);
    assert_eq!(code, 0, "stderr={stderr}");
    assert_eq!(
        serde_json::from_str::<Value>(&stdout).unwrap()["dry_run"],
        true
    );

    // V2-4: Tick with a quarantined slot whose worktree cannot be reset (live PID)
    // records reset_warnings and still exits 0 and plans ready tickets.
    let v24_state = private_dir(&tmp, "fleet-v24");
    let v24_repo = tmp.path().join("v24-repo");
    let v24_pool = tmp.path().join("v24-pool");
    fs::create_dir_all(&v24_repo).unwrap();
    fs::create_dir_all(&v24_pool).unwrap();
    let v24_wt = v24_pool.join("slot-dirty");
    fs::create_dir_all(&v24_wt).unwrap();
    let slot_sk = format!("{:064x}", 3u8);
    let slot_npub = to_npub(&public_key(&slot_sk).unwrap());
    let (code, _, stderr) = run_tix(&[
        "pool",
        "fleet",
        "provision-slot",
        "--state-dir",
        v24_state.to_str().unwrap(),
        "--slot-id",
        "slot-dirty",
        "--role",
        "builder",
        "--signer-npub",
        &slot_npub,
        "--worktree-path",
        v24_wt.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "stderr={stderr}");
    let (code, _, stderr) = run_tix(&[
        "pool",
        "fleet",
        "quarantine-slot",
        "--state-dir",
        v24_state.to_str().unwrap(),
        "--slot-id",
        "slot-dirty",
        "--reason",
        "test dirty slot",
    ]);
    assert_eq!(code, 0, "stderr={stderr}");
    let (code, stdout, stderr) = run_tix(&[
        "pool",
        "fleet",
        "tick",
        "--state-dir",
        v24_state.to_str().unwrap(),
        "--snapshot",
        snap_path.to_str().unwrap(),
        "--trusted-signer",
        &orch_pub,
        "--config",
        cfg_path.to_str().unwrap(),
        "--no-overlay",
        "--repo-root",
        v24_repo.to_str().unwrap(),
        "--pool-root",
        v24_pool.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "stderr={stderr}");
    let v24_out: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v24_out["reset_warnings"].as_array().unwrap().len(), 1);
    assert!(
        v24_out["plan"]["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["task_id"] == "t1")
    );
    // V2-4: idle_slots MUST exclude slots with needs_worktree_reset == true,
    // so ready task `t1` is planned as `deferred_capacity` (not `dispatch`).
    let t1_action = v24_out["plan"]["actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["task_id"] == "t1")
        .unwrap();
    assert_eq!(t1_action["action"], "deferred_capacity");

    // V2-4: Even an explicitly `Idle` slot with `needs_worktree_reset == true`
    // (after `assign-slot` + `release-slot --needs-reset`) MUST NOT be counted
    // as idle in `tick`!
    let v24_idle_state = private_dir(&tmp, "fleet-v24-idle");
    let (code, _, stderr) = run_tix(&[
        "pool",
        "fleet",
        "provision-slot",
        "--state-dir",
        v24_idle_state.to_str().unwrap(),
        "--slot-id",
        "slot-needs-reset",
        "--role",
        "builder",
        "--signer-npub",
        &slot_npub,
    ]);
    assert_eq!(code, 0, "stderr={stderr}");
    let (code, _, stderr) = run_tix(&[
        "pool",
        "fleet",
        "assign-slot",
        "--state-dir",
        v24_idle_state.to_str().unwrap(),
        "--slot-id",
        "slot-needs-reset",
        "--task-id",
        "t-old",
        "--claim-id",
        "c-old",
        "--generation",
        "g-1",
        "--claim-revision",
        "1",
        "--operation-id",
        "op-old",
        "--lease-expires-at",
        &(signed_at + 600).to_string(),
    ]);
    assert_eq!(code, 0, "stderr={stderr}");
    let (code, _, stderr) = run_tix(&[
        "pool",
        "fleet",
        "release-slot",
        "--state-dir",
        v24_idle_state.to_str().unwrap(),
        "--slot-id",
        "slot-needs-reset",
        "--reset-worktree",
    ]);
    assert_eq!(code, 0, "stderr={stderr}");
    let (code, stdout, stderr) = run_tix(&[
        "pool",
        "fleet",
        "tick",
        "--state-dir",
        v24_idle_state.to_str().unwrap(),
        "--snapshot",
        snap_path.to_str().unwrap(),
        "--trusted-signer",
        &orch_pub,
        "--config",
        cfg_path.to_str().unwrap(),
        "--no-overlay",
    ]);
    assert_eq!(code, 0, "stderr={stderr}");
    let v24_idle_out: Value = serde_json::from_str(&stdout).unwrap();
    let t1_idle_action = v24_idle_out["plan"]["actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["task_id"] == "t1")
        .unwrap();
    assert_eq!(t1_idle_action["action"], "deferred_capacity");

    // V2-4: `reconcile` reports per-slot reset refusals in `reset_warnings` without exiting 1.
    let (code, stdout, stderr) = run_tix(&[
        "pool",
        "fleet",
        "reconcile",
        "--state-dir",
        v24_state.to_str().unwrap(),
        "--snapshot",
        snap_path.to_str().unwrap(),
        "--trusted-signer",
        &orch_pub,
        "--config",
        cfg_path.to_str().unwrap(),
        "--no-overlay",
        "--repo-root",
        v24_repo.to_str().unwrap(),
        "--pool-root",
        v24_pool.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "stderr={stderr}");
    let v24_recon: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v24_recon["reset_warnings"].as_array().unwrap().len(), 1);

    // V2-10: Partial revocation (passing only `ga` when `ga` and `gb` are recorded)
    // MUST fail closed with exit code 2.
    let v210_state = private_dir(&tmp, "fleet-v210");
    let v210_sk = format!("{:064x}", 4u8);
    let v210_pk = public_key(&v210_sk).unwrap();
    let v210_npub = to_npub(&v210_pk);
    let (code, _, stderr) = run_tix(&[
        "pool",
        "fleet",
        "provision-slot",
        "--state-dir",
        v210_state.to_str().unwrap(),
        "--slot-id",
        "slot-two-grants",
        "--role",
        "builder",
        "--signer-npub",
        &v210_npub,
        "--grant-id",
        "ga",
        "--grant-id",
        "gb",
    ]);
    assert_eq!(code, 0, "stderr={stderr}");
    let handoff_path = tmp.path().join("handoff-v210.json");
    fs::write(
        &handoff_path,
        serde_json::to_vec(&json!({
            "builder_pubkey": v210_pk,
            "task_id": "t-v210",
            "handoff_operation_id": "ho-v210",
        }))
        .unwrap(),
    )
    .unwrap();
    let (code, _, stderr) = run_tix(&[
        "pool",
        "fleet",
        "revoke-handoff",
        "--state-dir",
        v210_state.to_str().unwrap(),
        "--handoff",
        handoff_path.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "stderr={stderr}");
    let dummy_key_file = tmp.path().join("orch-dummy.key");
    fs::write(&dummy_key_file, &orch_sk).unwrap();
    fs::set_permissions(&dummy_key_file, fs::Permissions::from_mode(0o600)).unwrap();
    let (code, _, stderr) = run_tix(&[
        "pool",
        "fleet",
        "revoke-slot",
        "--state-dir",
        v210_state.to_str().unwrap(),
        "--handoff-operation-id",
        "ho-v210",
        "--origin",
        "http://127.0.0.1:9",
        "--allow-loopback-http",
        "--orchestrator-key-file",
        dummy_key_file.to_str().unwrap(),
        "--grant-id",
        "ga",
    ]);
    assert_eq!(
        code, 2,
        "expected exit 2 for partial revoke, stderr={stderr}"
    );
    assert!(
        stderr.contains("gb"),
        "expected missing grant gb in stderr={stderr}"
    );
}
