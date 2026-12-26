use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::Command,
};

use serde_json::{Value, json};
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

#[test]
fn cli_fleet_resolve_verify_grants_route_drain_reconcile_revoke_and_rulesets() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
    let cfg_path = repo_root.join(".tixology/config.toml");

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

    // builder-slot valid
    let b_ok = tmp.path().join("b-ok.json");
    fs::write(
        &b_ok,
        serde_json::to_vec(&json!([
            { "tree": "task", "branch": "/task/delivery/", "actions": ["read", "claim"], "delegable": false }
        ]))
        .unwrap(),
    )
    .unwrap();
    let (code, _, stderr) = run_tix(&[
        "pool",
        "fleet",
        "verify-grants",
        "--role",
        "builder-slot",
        "--grants",
        b_ok.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "stderr={stderr}");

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

    // 4. drain / status / resume / reconcile / revoke-handoff / tick
    let state_dir = private_dir(&tmp, "fleet-state");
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
    let drained: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(drained["drain"]["state"], "drained");

    let (code, stdout, stderr) = run_tix(&[
        "pool",
        "fleet",
        "status",
        "--state-dir",
        state_dir.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "stderr={stderr}");
    let status: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(status["version"], 1);
    assert!(!stdout.contains("worktree_path"));
    assert!(!stdout.contains("lease_token"));

    let (code, stdout, stderr) = run_tix(&[
        "pool",
        "fleet",
        "resume",
        "--state-dir",
        state_dir.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "stderr={stderr}");
    assert_eq!(serde_json::from_str::<Value>(&stdout).unwrap()["drain"]["state"], "active");

    let builder_pub = public_key(&format!("{:064x}", 2u8)).unwrap();
    let handoff_path = tmp.path().join("handoff.json");
    fs::write(
        &handoff_path,
        serde_json::to_vec(&json!({
            "builder_pubkey": builder_pub,
            "task_id": "t-done",
            "closeout_merge_commit": "a".repeat(40),
            "handoff_operation_id": "rev-hnd-cli-1"
        }))
        .unwrap(),
    )
    .unwrap();
    let (code, stdout, stderr) = run_tix(&[
        "pool",
        "fleet",
        "revoke-handoff",
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--handoff",
        handoff_path.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "stderr={stderr}");
    assert_eq!(serde_json::from_str::<Value>(&stdout).unwrap()["enqueued"], true);
    let (code, stdout, stderr) = run_tix(&[
        "pool",
        "fleet",
        "revoke-handoff",
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--handoff",
        handoff_path.to_str().unwrap(),
        "--mark-completed",
    ]);
    assert_eq!(code, 0, "stderr={stderr}");
    let rev2: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(rev2["enqueued"], false);
    assert_eq!(rev2["completed"], true);

    let snap_path = tmp.path().join("snap.json");
    fs::write(
        &snap_path,
        serde_json::to_vec(&json!({
            "tasks": [
                { "task_id": "t1", "status": "ready" },
                { "task_id": "t2", "status": "requeued", "requeue_reason": "acceptance_invalidated" }
            ],
            "revocation_handoffs": []
        }))
        .unwrap(),
    )
    .unwrap();
    let (code, stdout, stderr) = run_tix(&[
        "pool",
        "fleet",
        "tick",
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--snapshot",
        snap_path.to_str().unwrap(),
        "--config",
        cfg_path.to_str().unwrap(),
        "--no-overlay",
    ]);
    assert_eq!(code, 0, "stderr={stderr}");
    let tick_val: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(tick_val["plan"]["plugins_ready"], true);
    assert_eq!(tick_val["status"]["queue_metrics"]["ready"], 1);
    assert_eq!(tick_val["status"]["queue_metrics"]["requeued_review_fix"], 1);

    // 5. verify-rulesets render + verify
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
    ]);
    assert_eq!(code, 0, "stderr={stderr}");
    let expected: Value = serde_json::from_str(&stdout).unwrap();
    let obs_path = tmp.path().join("rulesets.json");
    fs::write(&obs_path, serde_json::to_vec(&expected["expected"]).unwrap()).unwrap();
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
}
