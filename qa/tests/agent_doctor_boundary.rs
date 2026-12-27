//! Live-server AAF-06 Agent Doctor boundary integration test verifying:
//! - 8 pairwise disjoint BIP-340 identities (operator 1, fleet-orchestrator 2,
//!   builder 3, reviewer 4, review-fixer 5, detached-integrator 6,
//!   release-agent 7, agent-doctor 8).
//! - Agent Doctor receives strictly AAF-01 Section 3.7 grants:
//!   `/task/` `read`, `/task/investigations/` `suggest`, `/spec/repository/` `read`,
//!   `/history/repository/` `read` (all `delegable: false`).
//! - Agent Doctor CAN: read delivery task + status + list, run `POST /tasks/duplicates`,
//!   file a `SUGGEST` investigation under `/task/investigations/` via `POST /tasks/add`
//!   (HTTP 201, `mode == "suggest"`), and replay the exact `idempotency_key`
//!   idempotently returning the same finding ID.
//! - Agent Doctor is DENIED on: claiming a delivery task, `attach_to` on a delivery
//!   task, posting a comment on a delivery task, self-approving its own suggested
//!   proposal, detached-review `acquire`/`decision`/`closeout`, delegating grants,
//!   staging `/spec/repository/` imports, and appending to `/history/repository/`.
//! - Builder's active lease remains intact and untouched throughout Agent Doctor's run.

mod common;

use std::collections::BTreeSet;

use common::{Project, pubkey};
use serde_json::json;

const HEAD: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

#[test]
fn aaf06_agent_doctor_read_only_suggest_and_lease_preservation_boundaries() {
    let p = Project::new();
    p.bootstrap();

    // 8 pairwise disjoint identities.
    let ids: BTreeSet<String> = (1u8..=8).map(pubkey).collect();
    assert_eq!(ids.len(), 8);

    // Operator creates delivery task and investigations parent.
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({
            "id": "delivery-d1",
            "path": "/task/delivery/d1/",
            "title": "Delivery task under Doctor watch"
        })),
        201,
    );
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({
            "id": "investigations-root",
            "path": "/task/investigations/root/",
            "title": "Agent Doctor Investigations"
        })),
        201,
    );

    // Builder (3) gets /task/delivery/ read+claim.
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id": "builder-d1", "recipient": pubkey(3), "parent_id": "root-task",
            "branch": "/task/delivery/", "actions": ["read", "claim"], "delegable": false,
        })),
        201,
    );

    // Agent Doctor (8) gets strictly AAF-01 Section 3.7 grants (all non-delegable).
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id": "doc-task-r", "recipient": pubkey(8), "parent_id": "root-task",
            "branch": "/task/", "actions": ["read"], "delegable": false,
        })),
        201,
    );
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id": "doc-inv-suggest", "recipient": pubkey(8), "parent_id": "root-task",
            "branch": "/task/investigations/", "actions": ["suggest"], "delegable": false,
        })),
        201,
    );
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id": "doc-spec-r", "recipient": pubkey(8), "parent_id": "root-spec",
            "branch": "/spec/repository/", "actions": ["read"], "delegable": false,
        })),
        201,
    );
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id": "doc-hist-r", "recipient": pubkey(8), "parent_id": "root-history",
            "branch": "/history/repository/", "actions": ["read"], "delegable": false,
        })),
        201,
    );

    // Builder claims delivery-d1.
    let lease = p.check(
        3,
        "POST",
        "/tasks/delivery-d1/claim",
        Some(json!({ "lease_seconds": 900 })),
        200,
    );
    let orig_gen = lease["generation"].as_str().unwrap().to_owned();

    // Agent Doctor CAN read task, status, list, and run duplicates check.
    p.check(8, "GET", "/nodes/delivery-d1", None, 200);
    let status = p.check(8, "GET", "/tasks/delivery-d1/status", None, 200);
    assert_eq!(status["status"], "claimed");
    assert_eq!(status["generation"], orig_gen);
    p.check(8, "POST", "/tasks/list", Some(json!({ "limit": 20 })), 200);
    let sig = "f".repeat(64);
    let dups = p.check(
        8,
        "POST",
        "/tasks/duplicates",
        Some(json!({
            "proposed": {
                "title": "Agent Doctor: hook_protocol_failure in agent-turn",
                "document": {
                    "error_signature": sig,
                    "error_signatures": [sig],
                    "description": "Classification: harness_bug"
                }
            },
            "limit": 10,
            "include_completed": false
        })),
        200,
    );
    assert_eq!(dups["matches"].as_array().unwrap().len(), 0);

    // Agent Doctor CAN file a SUGGEST investigation under /task/investigations/.
    let payload = json!({
        "title": "Agent Doctor: hook_protocol_failure in agent-turn (ffffffffffff)",
        "description": format!("Classification: harness_bug\nError signature: {sig}\nSummary: [REDACTED]"),
        "kind": "bug",
        "parent": "investigations-root",
        "idempotency_key": "agent-doctor-ffffffffffffffffffffffffffffffff"
    });
    let created = p.check(8, "POST", "/tasks/add", Some(payload.clone()), 201);
    assert_eq!(created["mode"], "suggest");
    let finding_id = created["id"].as_str().unwrap().to_owned();
    let proposal_id = created["proposal"].as_str().map(str::to_owned);

    // Replay with the exact same idempotency_key returns the same finding ID.
    let replayed = p.check(8, "POST", "/tasks/add", Some(payload), 201);
    assert_eq!(replayed["mode"], "suggest");
    assert_eq!(replayed["id"], finding_id);

    // Agent Doctor CANNOT suggest on ordinary delivery branches.
    p.check(
        8,
        "POST",
        "/tasks/add",
        Some(json!({
            "title": "Unauthorized delivery bug",
            "description": "should fail",
            "kind": "bug",
            "parent": "delivery-d1",
            "idempotency_key": "agent-doctor-unauth-delivery-branch"
        })),
        403,
    );

    // Agent Doctor CANNOT self-approve its own suggested proposal (if proposal ID returned).
    if let Some(pid) = proposal_id {
        p.check(
            8,
            "POST",
            &format!("/proposals/{pid}/approve"),
            Some(json!({})),
            403,
        );
    }

    // Agent Doctor CANNOT claim, attach_to, comment on delivery-d1, or touch detached review.
    p.check(
        8,
        "POST",
        "/tasks/delivery-d1/claim",
        Some(json!({ "lease_seconds": 900 })),
        403,
    );
    p.check(
        8,
        "POST",
        "/tasks/add",
        Some(json!({
            "title": "Unauthorized attach",
            "description": "nope",
            "attach_to": "delivery-d1",
            "idempotency_key": "agent-doctor-unauth-attach"
        })),
        403,
    );
    p.check(
        8,
        "POST",
        "/tasks/delivery-d1/comment",
        Some(json!({ "comment": "unauthorized comment" })),
        403,
    );
    p.check(
        8,
        "POST",
        "/tasks/delivery-d1/detached-review/acquire",
        Some(json!({
            "handoff_operation_id": "op-1",
            "operation_id": "doc-acq-1",
            "lease_seconds": 900,
        })),
        403,
    );
    p.check(
        8,
        "POST",
        "/tasks/delivery-d1/detached-review/decision",
        Some(json!({
            "handoff_operation_id": "op-1",
            "operation_id": "doc-dec-1",
            "review_generation": "gen-1",
            "decision": "accepted",
            "evidence": "unauthorized",
        })),
        403,
    );
    p.check(
        8,
        "POST",
        "/tasks/delivery-d1/detached-review/closeout",
        Some(json!({
            "handoff_operation_id": "op-1",
            "operation_id": "doc-close-1",
            "artifact_head": HEAD,
            "evidence": "unauthorized",
        })),
        403,
    );

    // Agent Doctor CANNOT delegate grants, stage /spec/ imports, or append to /history/.
    p.check(
        8,
        "POST",
        "/grants",
        Some(json!({
            "id": "doc-deleg-bad", "recipient": pubkey(5), "parent_id": "doc-task-r",
            "branch": "/task/delivery/", "actions": ["read"], "delegable": false,
        })),
        403,
    );
    p.check(
        8,
        "POST",
        "/imports/rdf-stage",
        Some(json!({
            "destination": "/spec/repository/",
            "source": "aaf06-unauth-spec-prop",
            "expected_version": 0,
            "manifest": "54495852444631310000000000000000",
            "mode": "proposal",
        })),
        403,
    );
    p.check(
        8,
        "POST",
        "/nodes",
        Some(json!({ "id": "doc-hist-bad", "path": "/history/repository/bad/", "title": "Bad" })),
        403,
    );

    // Builder's active lease remains completely intact and unchanged.
    let status_after = p.check(3, "GET", "/tasks/delivery-d1/status", None, 200);
    assert_eq!(status_after["status"], "claimed");
    assert_eq!(status_after["generation"], orig_gen);
    assert_eq!(status_after["claimant"], pubkey(3));
}

#[test]
fn b5_changed_lost_ticket_and_subsequent_bugs_never_deadlock_on_409() {
    use std::{fs, os::unix::fs::PermissionsExt, process::Command};

    let p = Project::new();
    p.bootstrap();

    let (origin, project) = p.0.split_once("/projects/").expect("project URL format");

    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({
            "id": "investigations-root",
            "path": "/task/investigations/root/",
            "title": "Agent Doctor Investigations"
        })),
        201,
    );
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id": "doc-task-r", "recipient": pubkey(8), "parent_id": "root-task",
            "branch": "/task/", "actions": ["read"], "delegable": false,
        })),
        201,
    );
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id": "doc-inv-suggest", "recipient": pubkey(8), "parent_id": "root-task",
            "branch": "/task/investigations/", "actions": ["suggest"], "delegable": false,
        })),
        201,
    );

    // V2-S8: Run the ACTUAL `tix pool doctor tick` CLI binary against the live
    // native SQLite server (no hand-written payloads!).
    let tix_bin = resolve_tix_cli();

    struct TempDirGuard(std::path::PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let tmp_guard = TempDirGuard(std::env::temp_dir().join(format!(
        "tix-aaf06-b5-cli-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )));
    let tmp = &tmp_guard.0;
    let _ = fs::remove_dir_all(tmp);
    fs::create_dir_all(tmp).unwrap();
    let key_path = tmp.join("doctor.key");
    fs::write(&key_path, format!("{:064x}\n", 8u8)).unwrap();
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    let cfg_path = tmp.join("config.toml");
    fs::write(
        &cfg_path,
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
    let state_dir = tmp.join("state");
    let run_tick = |input_val: serde_json::Value, sd: &std::path::Path| -> serde_json::Value {
        let inp_path = tmp.join("input.json");
        fs::write(&inp_path, input_val.to_string()).unwrap();
        let out = Command::new(&tix_bin)
            .args(["pool", "doctor", "tick", "--state-dir"])
            .arg(sd)
            .args(["--input"])
            .arg(&inp_path)
            .args(["--config"])
            .arg(&cfg_path)
            .args([
                "--no-overlay",
                "--origin",
                origin,
                "--project",
                project,
                "--doctor-key-file",
            ])
            .arg(&key_path)
            .args([
                "--parent-task",
                "investigations-root",
                "--allow-loopback-http",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "tix pool doctor tick failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };

    // 1. Lost ticket T1 + V2-B1 secrets -> filed (suggest), ZERO secrets stored on server!
    let t1_in = json!({
        "observed_at": 1_800_000_000,
        "run_id": "run-ghp_superSecretRunToken",
        "leases": [{
            "task_id": "ticket-T1",
            "worker_exited_without_receipt": true,
            "dwell_secs": 120
        }],
        "symptoms": [{
            "component": "hook",
            "code": "hook_protocol_error",
            "message": r#"GITHUB_TOKEN=ghp_leak123 {"password": "pw_leak"} file:///Users/liam/secret"#
        }]
    });
    let r1 = run_tick(t1_in.clone(), &state_dir);
    assert_eq!(r1["filed"].as_array().unwrap().len(), 2);
    // Inspect stored proposals as Operator (1); `GET /proposals` only lists
    // proposals awaiting review by someone other than the proposer.
    let proposals = p.check(1, "GET", "/proposals", None, 200);
    assert_eq!(proposals["proposals"].as_array().unwrap().len(), 2);
    let raw_proposals = proposals.to_string();
    for leak in [
        "ghp_superSecretRunToken",
        "ghp_leak123",
        "pw_leak",
        "/Users/liam",
    ] {
        assert!(
            !raw_proposals.contains(leak),
            "V2-B1 secret leaked to server: {leak} in {raw_proposals}"
        );
    }

    // 2. V2-B2: Expire local cooldown while T1 is STILL pending -> MUST NOT
    // advance epoch or file duplicate `-r1` proposals!
    let ledger_path = state_dir.join("agent-doctor-ledger.json");
    let mut doc: serde_json::Value =
        serde_json::from_slice(&fs::read(&ledger_path).unwrap()).unwrap();
    for rec in doc["filed_findings"].as_object_mut().unwrap().values_mut() {
        rec["cooldown_until"] = json!(0);
    }
    fs::write(&ledger_path, serde_json::to_vec_pretty(&doc).unwrap()).unwrap();
    fs::set_permissions(&ledger_path, fs::Permissions::from_mode(0o600)).unwrap();

    let r2_pending = run_tick(t1_in.clone(), &state_dir);
    assert_eq!(r2_pending["filed"].as_array().unwrap().len(), 0);
    assert!(
        r2_pending["deduplicated"]
            .as_array()
            .unwrap()
            .iter()
            .all(|d| d["source"] == "remote_pending_proposal")
    );
    assert_eq!(
        p.check(1, "GET", "/proposals", None, 200)["proposals"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    // 3. T2 + unrelated new bug -> both file cleanly without 409 deadlock!
    let t2_plus_bug = json!({
        "observed_at": 1_800_000_500,
        "leases": [{
            "task_id": "ticket-T2",
            "worker_exited_without_receipt": true,
            "dwell_secs": 120
        }],
        "symptoms": [{
            "component": "reviewer",
            "code": "model_mismatch",
            "message": "expected opus got sonnet"
        }]
    });
    let r3 = run_tick(t2_plus_bug, &state_dir);
    assert_eq!(r3["filed"].as_array().unwrap().len(), 2);

    // 4. V3-B4: Losing `task-fix-login-flow` and `task-update-readme-docs`
    // MUST produce TWO distinct findings (not merged as `[REDACTED]`).
    let two_tasks = json!({
        "observed_at": 1_800_000_600,
        "leases": [
            {
                "task_id": "task-fix-login-flow",
                "worker_exited_without_receipt": true,
                "dwell_secs": 120
            },
            {
                "task_id": "task-update-readme-docs",
                "worker_exited_without_receipt": true,
                "dwell_secs": 120
            }
        ]
    });
    let r_two_tasks = run_tick(two_tasks, &state_dir);
    assert_eq!(
        r_two_tasks["filed"].as_array().unwrap().len(),
        2,
        "V3-B4 merged distinct task-* IDs: {r_two_tasks}"
    );
    let all_props = p.check(1, "GET", "/proposals", None, 200);
    let all_props_str = all_props.to_string();
    assert!(all_props_str.contains("task-fix-login-flow"));
    assert!(all_props_str.contains("task-update-readme-docs"));
    assert_eq!(all_props["proposals"].as_array().unwrap().len(), 6);

    // 5. V3-B5: Fresh state dir with T1 still pending AND changed run_id/claim_generation ->
    // stable keyed body replays idempotently with ZERO 409s and ZERO new proposals!
    let fresh_state = tmp.join("fresh-state");
    let t1_changed_ev = json!({
        "observed_at": 1_800_000_700,
        "run_id": "run-different-wave99",
        "workflow_version": "v99",
        "leases": [{
            "task_id": "ticket-T1",
            "claim_generation": "gen-99",
            "worker_exited_without_receipt": true,
            "dwell_secs": 120
        }],
        "symptoms": [{
            "component": "hook",
            "code": "hook_protocol_error",
            "message": r#"GITHUB_TOKEN=ghp_otherSecret {"password": "pw_other"} file:///Users/bob/secret"#
        }]
    });
    let r4_fresh = run_tick(t1_changed_ev, &fresh_state);
    assert_eq!(
        r4_fresh["errors"].as_array().unwrap().len(),
        0,
        "V3-B5 errors on replay with changed evidence: {r4_fresh}"
    );
    assert_eq!(
        p.check(1, "GET", "/proposals", None, 200)["proposals"]
            .as_array()
            .unwrap()
            .len(),
        6
    );
}

fn resolve_tix_cli() -> std::path::PathBuf {
    use std::path::PathBuf;
    if let Some(cli) = std::env::var_os("TIXOLOGY_TEST_CLI") {
        let cli_path = PathBuf::from(cli);
        if let Some(sibling) = cli_path.parent().map(|dir| dir.join("tix"))
            && sibling.is_file()
        {
            return sibling;
        }
        if cli_path.is_file() {
            return cli_path;
        }
    }
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("repo root")
        .to_path_buf();
    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| repo_root.join("target"));
    let tix_bin = target_dir.join("debug").join("tix");
    if tix_bin.is_file() {
        return tix_bin;
    }
    let status = std::process::Command::new("cargo")
        .current_dir(&repo_root)
        .args([
            "build",
            "--locked",
            "--manifest-path",
            "crates/cli/Cargo.toml",
            "--target-dir",
            target_dir.to_str().expect("UTF-8 target dir"),
            "--bin",
            "tix",
        ])
        .status()
        .expect("build tix CLI binary");
    assert!(status.success(), "failed to build tix CLI binary");
    assert!(
        tix_bin.is_file(),
        "build `tix` first (expected at {})",
        tix_bin.display()
    );
    tix_bin
}
