use std::{
    fs,
    io::{ErrorKind, Read, Write},
    net::TcpListener,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use serde_json::{Value, json};

fn tix_bin() -> &'static str {
    env!("CARGO_BIN_EXE_tix")
}

fn find_agentd_bin() -> PathBuf {
    static AGENTD: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    AGENTD
        .get_or_init(|| {
            let tix = PathBuf::from(tix_bin());
            let sibling = tix.parent().unwrap().join("tix-agentd");
            if !sibling.is_file() {
                let target_dir = tix.parent().unwrap().parent().unwrap();
                let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("../agentd/Cargo.toml");
                let status = Command::new(env!("CARGO"))
                    .args(["build", "--locked", "--manifest-path"])
                    .arg(&manifest)
                    .args(["--bin", "tix-agentd", "--target-dir"])
                    .arg(target_dir)
                    .status()
                    .expect("failed to invoke cargo build for tix-agentd");
                assert!(
                    status.success(),
                    "cargo build for tix-agentd failed with status {status}"
                );
            }
            assert!(
                sibling.is_file(),
                "expected tix-agentd sibling binary next to tix at {}",
                sibling.display()
            );
            sibling
        })
        .clone()
}

fn write_private_file(path: &Path, content: &str) {
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn write_enabled_config(dir: &Path) -> PathBuf {
    let path = dir.join("enabled.toml");
    write_private_file(
        &path,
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
    );
    path
}

fn to_npub(hex_key: &str) -> String {
    let raw = hex::decode(hex_key).unwrap();
    let hrp = bech32::Hrp::parse("npub").unwrap();
    bech32::encode::<bech32::Bech32>(hrp, &raw).unwrap()
}

fn pubkey(byte: u8) -> String {
    tixology_identity::public_key(&format!("{:064x}", byte)).unwrap()
}

struct StubServer {
    origin: String,
    calls: Arc<Mutex<Vec<(String, Value)>>>,
    shutdown: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl StubServer {
    fn start(
        duplicate_hit: Option<String>,
        add_mode: &'static str,
        first_add_status: u16,
        pending_proposal: Option<(String, String)>,
        max_requests: usize,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let calls_bg = Arc::clone(&calls);
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_bg = Arc::clone(&shutdown);
        let handle = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(10);
            let mut served = 0usize;
            let mut add_count = 0usize;
            while served < max_requests && !shutdown_bg.load(Ordering::Acquire) {
                if Instant::now() >= deadline {
                    break;
                }
                let mut stream = match listener.accept() {
                    Ok((s, _)) => s,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(_) => break,
                };
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                served += 1;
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
                            let req_line = header.lines().next().unwrap_or("");
                            let path = req_line.split_whitespace().nth(1).unwrap_or("");
                            let body_bytes = &buf[pos + 4..pos + 4 + content_len];
                            let body_val: Value =
                                serde_json::from_slice(body_bytes).unwrap_or(Value::Null);
                            calls_bg
                                .lock()
                                .unwrap()
                                .push((path.to_owned(), body_val.clone()));

                            let (status, raw_body, content_type) = if path
                                .ends_with("/tasks/duplicates")
                            {
                                let v = if let Some(ref existing_id) = duplicate_hit {
                                    json!({
                                        "version": 1,
                                        "truncated": false,
                                        "matches": [{
                                            "id": existing_id,
                                            "title": "Existing bug",
                                            "path": "/task/investigations/existing/",
                                            "status": "open",
                                            "score": 70,
                                            "reasons": [{ "kind": "error_signature", "weight": 70, "shared": 1 }]
                                        }]
                                    })
                                } else {
                                    json!({ "version": 1, "truncated": false, "matches": [] })
                                };
                                (200u16, serde_json::to_vec(&v).unwrap(), "application/json")
                            } else if path.ends_with("/proposals") || path.contains("/proposals?") {
                                let v = if let Some((ref pid, ref title)) = pending_proposal {
                                    json!({
                                        "proposals": [{
                                            "id": pid,
                                            "outcome": "pending",
                                            "change": {
                                                "kind": "follow_up",
                                                "title": title,
                                                "description": ""
                                            }
                                        }],
                                        "next": null
                                    })
                                } else {
                                    json!({ "proposals": [], "next": null })
                                };
                                (200u16, serde_json::to_vec(&v).unwrap(), "application/json")
                            } else if path.ends_with("/tasks/add") {
                                add_count += 1;
                                if first_add_status != 201 && add_count == 1 {
                                    if first_add_status == 500 {
                                        (
                                            500u16,
                                            b"<html>Internal Server Error</html>".to_vec(),
                                            "text/html",
                                        )
                                    } else {
                                        (
                                            first_add_status,
                                            serde_json::to_vec(&json!({ "error": "conflict" }))
                                                .unwrap(),
                                            "application/json",
                                        )
                                    }
                                } else {
                                    (
                                        201u16,
                                        serde_json::to_vec(&json!({
                                            "version": 1,
                                            "mode": add_mode,
                                            "id": format!("finding-cli-test-{add_count}"),
                                            "proposal_id": format!("prop-cli-test-{add_count}"),
                                            "parent": "investigations-root",
                                        }))
                                        .unwrap(),
                                        "application/json",
                                    )
                                }
                            } else {
                                (
                                    404u16,
                                    serde_json::to_vec(&json!({ "error": "not found" })).unwrap(),
                                    "application/json",
                                )
                            };
                            let resp = format!(
                                "HTTP/1.1 {status} Status\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                raw_body.len()
                            );
                            let _ = stream.write_all(resp.as_bytes());
                            let _ = stream.write_all(&raw_body);
                            break;
                        }
                    }
                }
            }
        });
        Self {
            origin: format!("http://{addr}"),
            calls,
            shutdown,
            handle: Some(handle),
        }
    }
}

impl Drop for StubServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[test]
fn stub_server_drop_returns_promptly_when_no_requests_sent() {
    let start = Instant::now();
    {
        let _stub = StubServer::start(None, "suggest", 201, None, 5);
    }
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "StubServer::drop hung for {:?}",
        start.elapsed()
    );
}

#[test]
fn doctor_cli_verify_grants_signers_and_executes_rendered_timer_command() {
    let dir = tempfile::tempdir().unwrap();
    let grants_path = dir.path().join("grants.json");
    write_private_file(
        &grants_path,
        &json!([
            { "tree": "task", "branch": "/task/", "actions": ["read"] },
            { "tree": "task", "branch": "/task/investigations/", "actions": ["suggest"] },
            { "tree": "spec", "branch": "/spec/repository/", "actions": ["read"] },
            { "tree": "history", "branch": "/history/repository/", "actions": ["read"] }
        ])
        .to_string(),
    );
    let out = Command::new(tix_bin())
        .args(["pool", "doctor", "verify-grants", "--grants"])
        .arg(&grants_path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let enroll_path = dir.path().join("enroll.json");
    write_private_file(
        &enroll_path,
        &json!({
            "id": "doc-1",
            "project": "tixology",
            "audience": "dev",
            "doctor_npub": to_npub(&pubkey(31)),
            "fleet_role_npubs": {
                "fleet_orchestrator": to_npub(&pubkey(32)),
                "reviewer": to_npub(&pubkey(33)),
                "review_fixer": to_npub(&pubkey(34)),
                "detached_integrator": to_npub(&pubkey(35)),
                "release_agent": to_npub(&pubkey(36))
            }
        })
        .to_string(),
    );
    let out = Command::new(tix_bin())
        .args(["pool", "doctor", "verify-signers", "--enrollment"])
        .arg(&enroll_path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let agentd_root = dir.path().join("agentd-root");
    fs::create_dir_all(&agentd_root).unwrap();
    fs::set_permissions(&agentd_root, fs::Permissions::from_mode(0o700)).unwrap();
    let agentd_bin = find_agentd_bin();

    let out = Command::new(tix_bin())
        .args([
            "pool",
            "doctor",
            "render-timer",
            "--root",
            agentd_root.to_str().unwrap(),
            "--manager",
            "systemd",
            "--interval-seconds",
            "3600",
            "--agentd-bin",
            agentd_bin.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rendered = String::from_utf8_lossy(&out.stdout);
    assert!(rendered.contains("tix-agentd"));
    assert!(rendered.contains("OnCalendar=hourly"));
    assert!(rendered.contains("Persistent=true"));
    assert!(!rendered.contains("cron-check.py"));

    let exec_line = rendered
        .lines()
        .find_map(|l| l.strip_prefix("ExecStart="))
        .expect("ExecStart line present");
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in exec_line.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ' ' if !in_quotes => {
                if !cur.is_empty() {
                    parts.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        parts.push(cur);
    }
    assert!(parts[0].ends_with("tix-agentd"));
    let run_out = Command::new(&parts[0])
        .args(&parts[1..])
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(
        run_out.status.success(),
        "{}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let run_json: Value = serde_json::from_slice(&run_out.stdout).unwrap();
    assert_eq!(
        run_json["doctor"]["report"]["findings"][0]["code"],
        "daemon_unhealthy"
    );
}

#[test]
fn doctor_tick_enforces_config_fail_closed_dedups_handles_409_and_exits_nonzero_on_error() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let key_path = dir.path().join("doctor.key");
    write_private_file(&key_path, &format!("{:064x}\n", 42u8));
    let enabled_cfg = write_enabled_config(dir.path());

    let bug_input = dir.path().join("bug.json");
    write_private_file(
        &bug_input,
        &json!({
            "observed_at": 1_800_000_100,
            "symptoms": [{
                "component": "agent-turn",
                "code": "hook_protocol_error",
                "message": "Hook broke with GITHUB_TOKEN=ghp_topsecret and file:///Users/alice/k",
                "task_id": "plan-xyz",
                "exit_code": 2
            }]
        })
        .to_string(),
    );

    // V2-B5: Missing config section (and disabled config even with --force!) MUST NOT file.
    let disabled_cfg = dir.path().join("disabled.toml");
    write_private_file(
        &disabled_cfg,
        r#"
schema_version = 1

[listeners.agent_doctor]
enabled = false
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
    );
    let dis_out = Command::new(tix_bin())
        .args(["pool", "doctor", "tick", "--state-dir"])
        .arg(&state_dir)
        .args(["--input"])
        .arg(&bug_input)
        .args(["--config"])
        .arg(&disabled_cfg)
        .args(["--no-overlay", "--force"])
        .args([
            "--origin",
            "http://127.0.0.1:9",
            "--project",
            "tixology",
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
    assert!(dis_out.status.success());
    let dis_json: Value = serde_json::from_slice(&dis_out.stdout).unwrap();
    assert_eq!(dis_json["disabled"], true);

    // V2-B5: Running without --config inside a disabled workspace is fail-closed disabled!
    let dis_ws = dir.path().join("disabled-workspace");
    fs::create_dir_all(dis_ws.join(".tixology")).unwrap();
    fs::copy(&disabled_cfg, dis_ws.join(".tixology/config.toml")).unwrap();
    let implicit_out = Command::new(tix_bin())
        .current_dir(&dis_ws)
        .args(["pool", "doctor", "tick", "--state-dir"])
        .arg(&state_dir)
        .args(["--input"])
        .arg(&bug_input)
        .args([
            "--origin",
            "http://127.0.0.1:9",
            "--project",
            "tixology",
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
    assert!(implicit_out.status.success());
    let implicit_json: Value = serde_json::from_slice(&implicit_out.stdout).unwrap();
    assert_eq!(implicit_json["disabled"], true);

    // Checked-in .tixology/config.toml now enables agent_doctor with safe_worktree_prune = true.
    let repo_cfg_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join(".tixology/config.toml");
    let repo_resolve = Command::new(tix_bin())
        .args(["pool", "doctor", "resolve", "--config"])
        .arg(&repo_cfg_path)
        .args(["--no-overlay"])
        .output()
        .unwrap();
    assert!(
        repo_resolve.status.success(),
        "expected enabled checked-in agent_doctor, got: {}",
        String::from_utf8_lossy(&repo_resolve.stderr)
    );
    let repo_resolved: Value = serde_json::from_slice(&repo_resolve.stdout).unwrap();
    assert_eq!(repo_resolved["enabled"], true);
    assert_eq!(repo_resolved["safe_worktree_prune"], true);

    // 1. External failure -> zero server calls, backoff recorded.
    let ext_input = dir.path().join("ext.json");
    write_private_file(
        &ext_input,
        &json!({
            "observed_at": 1_800_000_000,
            "symptoms": [{
                "component": "claude",
                "code": "rate_limit",
                "message": "HTTP 429 quota exceeded",
                "http_status": 429
            }]
        })
        .to_string(),
    );
    let ext_out = Command::new(tix_bin())
        .args(["pool", "doctor", "tick", "--state-dir"])
        .arg(&state_dir)
        .args(["--input"])
        .arg(&ext_input)
        .args(["--config"])
        .arg(&enabled_cfg)
        .args(["--no-overlay"])
        .args([
            "--origin",
            "http://127.0.0.1:9",
            "--project",
            "tixology",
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
        ext_out.status.success(),
        "{}",
        String::from_utf8_lossy(&ext_out.stderr)
    );
    let ext_json: Value = serde_json::from_slice(&ext_out.stdout).unwrap();
    assert_eq!(ext_json["filed"].as_array().unwrap().len(), 0);
    assert_eq!(ext_json["status"]["consecutive_external_failures"], 1);

    // 2. Harness bug -> duplicates check (miss) -> proposals check (miss) -> POST /tasks/add (redacted).
    let stub = StubServer::start(None, "suggest", 201, None, 3);
    let bug_out = Command::new(tix_bin())
        .args(["pool", "doctor", "tick", "--state-dir"])
        .arg(&state_dir)
        .args(["--input"])
        .arg(&bug_input)
        .args(["--config"])
        .arg(&enabled_cfg)
        .args(["--no-overlay"])
        .args([
            "--origin",
            &stub.origin,
            "--project",
            "tixology",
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
        bug_out.status.success(),
        "{}",
        String::from_utf8_lossy(&bug_out.stderr)
    );
    let bug_json: Value = serde_json::from_slice(&bug_out.stdout).unwrap();
    assert_eq!(bug_json["filed"].as_array().unwrap().len(), 1);
    assert_eq!(bug_json["filed"][0]["mode"], "suggest");
    assert_eq!(bug_json["filed"][0]["proposal_id"], "prop-cli-test-1");
    assert_eq!(
        bug_json["status"]["filed_findings"][0]["reason_code"],
        "hook_protocol_failure"
    );
    {
        let calls = stub.calls.lock().unwrap();
        assert_eq!(calls.len(), 3);
        let desc = calls[2].1["description"].as_str().unwrap();
        assert!(!desc.contains("ghp_topsecret"));
        assert!(!desc.contains("/Users/alice"));
        assert!(desc.contains("[REDACTED]"));
    }

    // 3. Repeat tick within cooldown -> local dedup hit, zero HTTP calls.
    let rep_out = Command::new(tix_bin())
        .args(["pool", "doctor", "tick", "--state-dir"])
        .arg(&state_dir)
        .args(["--input"])
        .arg(&bug_input)
        .args(["--config"])
        .arg(&enabled_cfg)
        .args(["--no-overlay"])
        .args([
            "--origin",
            "http://127.0.0.1:9",
            "--project",
            "tixology",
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
    assert!(rep_out.status.success());
    let rep_json: Value = serde_json::from_slice(&rep_out.stdout).unwrap();
    assert_eq!(rep_json["deduplicated"][0]["source"], "local_cooldown");

    // 4. Fresh state dir with remote duplicate match -> skips /tasks/add.
    let state_dir_2 = dir.path().join("state-2");
    let stub2 = StubServer::start(Some("finding-existing-9".into()), "suggest", 201, None, 1);
    let dup_out = Command::new(tix_bin())
        .args(["pool", "doctor", "tick", "--state-dir"])
        .arg(&state_dir_2)
        .args(["--input"])
        .arg(&bug_input)
        .args(["--config"])
        .arg(&enabled_cfg)
        .args(["--no-overlay"])
        .args([
            "--origin",
            &stub2.origin,
            "--project",
            "tixology",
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
    assert!(dup_out.status.success());
    let dup_json: Value = serde_json::from_slice(&dup_out.stdout).unwrap();
    assert_eq!(dup_json["deduplicated"][0]["source"], "remote_duplicates");

    // 5. B5: HTTP 409 on first proposal continues and files second bug.
    let state_dir_3 = dir.path().join("state-3");
    let two_bugs = dir.path().join("two-bugs.json");
    write_private_file(
        &two_bugs,
        &json!({
            "observed_at": 1_800_000_200,
            "symptoms": [
                { "component": "agent-turn", "code": "hook_protocol_error", "message": "first bug returns 409" },
                { "component": "reviewer", "code": "model_mismatch", "message": "second bug must still file" }
            ]
        })
        .to_string(),
    );
    let stub3 = StubServer::start(None, "suggest", 409, None, 6);
    let conflict_out = Command::new(tix_bin())
        .args(["pool", "doctor", "tick", "--state-dir"])
        .arg(&state_dir_3)
        .args(["--input"])
        .arg(&two_bugs)
        .args(["--config"])
        .arg(&enabled_cfg)
        .args(["--no-overlay"])
        .args([
            "--origin",
            &stub3.origin,
            "--project",
            "tixology",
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
        conflict_out.status.success(),
        "{}",
        String::from_utf8_lossy(&conflict_out.stderr)
    );
    let conflict_json: Value = serde_json::from_slice(&conflict_out.stdout).unwrap();
    assert_eq!(
        conflict_json["deduplicated"][0]["source"],
        "http_409_conflict"
    );
    assert_eq!(conflict_json["filed"].as_array().unwrap().len(), 1);

    // 6. V2-S7: Non-JSON HTTP 500 on first proposal still attempts second bug AND exits non-zero!
    let state_dir_4 = dir.path().join("state-4");
    let stub4 = StubServer::start(None, "suggest", 500, None, 6);
    let err_out = Command::new(tix_bin())
        .args(["pool", "doctor", "tick", "--state-dir"])
        .arg(&state_dir_4)
        .args(["--input"])
        .arg(&two_bugs)
        .args(["--config"])
        .arg(&enabled_cfg)
        .args(["--no-overlay"])
        .args([
            "--origin",
            &stub4.origin,
            "--project",
            "tixology",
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
        !err_out.status.success(),
        "expected non-zero exit on filing HTTP 500"
    );
    let err_json: Value = serde_json::from_slice(&err_out.stdout).unwrap();
    assert_eq!(err_json["errors"].as_array().unwrap().len(), 1);
    assert_eq!(err_json["filed"].as_array().unwrap().len(), 1);
}

#[test]
fn round3_missing_explicit_config_proposals_file_and_conflict_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let key_path = dir.path().join("doctor.key");
    write_private_file(&key_path, &format!("{:064x}\n", 43u8));
    let enabled_cfg = write_enabled_config(dir.path());
    let bug_input = dir.path().join("bug.json");
    write_private_file(
        &bug_input,
        &json!({
            "observed_at": 1_800_000_300,
            "symptoms": [{
                "component": "agent-turn",
                "code": "hook_protocol_error",
                "message": "hook failed cleanly"
            }]
        })
        .to_string(),
    );

    // V3-N1: Explicit nonexistent `--config` exits non-zero (code 2).
    let missing_cfg = dir.path().join("does-not-exist.toml");
    let missing_out = Command::new(tix_bin())
        .args(["pool", "doctor", "tick", "--state-dir"])
        .arg(&state_dir)
        .args(["--input"])
        .arg(&bug_input)
        .args(["--config"])
        .arg(&missing_cfg)
        .args([
            "--no-overlay",
            "--origin",
            "http://127.0.0.1:9",
            "--project",
            "tixology",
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
    assert_eq!(
        missing_out.status.code(),
        Some(2),
        "expected exit code 2 for missing explicit --config, got {:?}: {}",
        missing_out.status.code(),
        String::from_utf8_lossy(&missing_out.stderr)
    );

    // V3-B1: `--proposals-file` + `--skip-due-check` files proposals without
    // overwriting `last_healthy: false` in the existing ledger!
    let pre_ledger_dir = dir.path().join("pre-state");
    fs::create_dir_all(&pre_ledger_dir).unwrap();
    fs::set_permissions(&pre_ledger_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let pre_ledger = pre_ledger_dir.join("agent-doctor-ledger.json");
    write_private_file(
        &pre_ledger,
        &json!({
            "version": 1,
            "last_run_at": 1_800_000_300u64,
            "last_hourly_run_at": 1_800_000_300u64,
            "last_healthy": false,
            "consecutive_external_failures": 2,
            "backoff_until": 1_800_001_000u64,
            "filed_findings": {},
            "recent_runs": [],
            "advisories": [],
            "pruned_worktrees": [],
            "observed_dead_at": {}
        })
        .to_string(),
    );
    let props_file = dir.path().join("props.json");
    let sig = "a".repeat(64);
    write_private_file(
        &props_file,
        &json!([{
            "error_signature": sig,
            "idempotency_key": format!("agent-doctor-{}", &sig[..32]),
            "title": "Agent Doctor: hook_protocol_failure in agent-turn (aaaaaaaaaaaa)",
            "description": format!("Classification: harness_bug (hook_protocol_failure)\nComponent: agent-turn\nCode: hook_protocol_error\nError signature: {sig}\nSummary: hook failed"),
            "evidence_note": "",
            "reason": "hook_protocol_failure",
            "component": "agent-turn",
            "task_ids": []
        }])
        .to_string(),
    );
    let empty_in = dir.path().join("empty.json");
    write_private_file(&empty_in, r#"{"observed_at": 1800000300}"#);
    let stub = StubServer::start(None, "suggest", 201, None, 3);
    let pf_out = Command::new(tix_bin())
        .args(["pool", "doctor", "tick", "--state-dir"])
        .arg(&pre_ledger_dir)
        .args(["--input"])
        .arg(&empty_in)
        .args(["--proposals-file"])
        .arg(&props_file)
        .args(["--skip-due-check", "--config"])
        .arg(&enabled_cfg)
        .args([
            "--no-overlay",
            "--origin",
            &stub.origin,
            "--project",
            "tixology",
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
        pf_out.status.success(),
        "{}",
        String::from_utf8_lossy(&pf_out.stderr)
    );
    let pf_json: Value = serde_json::from_slice(&pf_out.stdout).unwrap();
    assert_eq!(pf_json["filed"].as_array().unwrap().len(), 1);
    assert_eq!(pf_json["status"]["last_healthy"], false);
    assert_eq!(pf_json["status"]["consecutive_external_failures"], 2);

    // V4-S2: After `conflict-409` cooldown expires, advance epoch and re-file
    // cleanly as `-r1` instead of silently blocking forever!
    let conflict_state = dir.path().join("conflict-state");
    let stub_c = StubServer::start(None, "suggest", 409, None, 3);
    let c1 = Command::new(tix_bin())
        .args(["pool", "doctor", "tick", "--state-dir"])
        .arg(&conflict_state)
        .args(["--input"])
        .arg(&bug_input)
        .args(["--config"])
        .arg(&enabled_cfg)
        .args([
            "--no-overlay",
            "--origin",
            &stub_c.origin,
            "--project",
            "tixology",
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
    assert!(c1.status.success());
    let c_ledger = conflict_state.join("agent-doctor-ledger.json");
    let mut doc: Value = serde_json::from_slice(&fs::read(&c_ledger).unwrap()).unwrap();
    for rec in doc["filed_findings"].as_object_mut().unwrap().values_mut() {
        rec["cooldown_until"] = json!(0);
    }
    write_private_file(&c_ledger, &doc.to_string());
    let stub_c2 = StubServer::start(None, "suggest", 201, None, 3);
    let c2 = Command::new(tix_bin())
        .args(["pool", "doctor", "tick", "--state-dir"])
        .arg(&conflict_state)
        .args(["--input"])
        .arg(&bug_input)
        .args(["--config"])
        .arg(&enabled_cfg)
        .args([
            "--no-overlay",
            "--origin",
            &stub_c2.origin,
            "--project",
            "tixology",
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
        c2.status.success(),
        "conflict-409 re-file failed: {}",
        String::from_utf8_lossy(&c2.stderr)
    );
    let c2_json: Value = serde_json::from_slice(&c2.stdout).unwrap();
    assert_eq!(c2_json["filed"].as_array().unwrap().len(), 1);
    assert!(
        c2_json["filed"][0]["idempotency_key"]
            .as_str()
            .unwrap()
            .ends_with("-r1"),
        "expected recurrence epoch -r1 after conflict cooldown: {c2_json}"
    );

    // V4-S6: Reject 3-char signature cleanly (exit 2, no panic), redact ghp_
    // token in `--proposals-file`, and reject symlink / 0666 file!
    let bad_sig_file = dir.path().join("bad-sig.json");
    write_private_file(
        &bad_sig_file,
        &json!([{
            "error_signature": "abc",
            "idempotency_key": "agent-doctor-abc",
            "title": "bad",
            "description": "bad",
            "evidence_note": "",
            "reason": "hook_protocol_failure",
            "component": "agent-turn",
            "task_ids": []
        }])
        .to_string(),
    );
    let bad_sig_out = Command::new(tix_bin())
        .args(["pool", "doctor", "tick", "--state-dir"])
        .arg(dir.path().join("bad-sig-state"))
        .args(["--input"])
        .arg(&empty_in)
        .args(["--proposals-file"])
        .arg(&bad_sig_file)
        .args(["--skip-due-check", "--config"])
        .arg(&enabled_cfg)
        .args([
            "--no-overlay",
            "--origin",
            "http://127.0.0.1:9",
            "--project",
            "tixology",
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
    assert_eq!(bad_sig_out.status.code(), Some(2));

    let world_readable = dir.path().join("world.json");
    fs::write(&world_readable, "[]").unwrap();
    fs::set_permissions(&world_readable, fs::Permissions::from_mode(0o666)).unwrap();
    let symlink_pf = dir.path().join("link.json");
    std::os::unix::fs::symlink(&world_readable, &symlink_pf).unwrap();
    for bad_path in [&world_readable, &symlink_pf] {
        let rej = Command::new(tix_bin())
            .args(["pool", "doctor", "tick", "--state-dir"])
            .arg(dir.path().join("rej-state"))
            .args(["--input"])
            .arg(&empty_in)
            .args(["--proposals-file"])
            .arg(bad_path)
            .args(["--skip-due-check", "--config"])
            .arg(&enabled_cfg)
            .args([
                "--no-overlay",
                "--origin",
                "http://127.0.0.1:9",
                "--project",
                "tixology",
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
        assert_eq!(
            rej.status.code(),
            Some(2),
            "expected exit 2 rejecting {}",
            bad_path.display()
        );
    }

    let secret_pf = dir.path().join("secret-props.json");
    let sig_b = "b".repeat(64);
    write_private_file(
        &secret_pf,
        &json!([{
            "error_signature": sig_b,
            "idempotency_key": format!("agent-doctor-{}", &sig_b[..32]),
            "title": "Leak ghp_titleSecret123456",
            "description": "Body ghp_bodySecret123456",
            "evidence_note": "Run ID: run-v4s5 ghp_evSecret123456",
            "reason": "hook_protocol_failure",
            "component": "agent-turn",
            "task_ids": []
        }])
        .to_string(),
    );
    let stub_sec = StubServer::start(None, "suggest", 201, None, 3);
    let sec_out = Command::new(tix_bin())
        .args(["pool", "doctor", "tick", "--state-dir"])
        .arg(dir.path().join("sec-state"))
        .args(["--input"])
        .arg(&empty_in)
        .args(["--proposals-file"])
        .arg(&secret_pf)
        .args(["--skip-due-check", "--config"])
        .arg(&enabled_cfg)
        .args([
            "--no-overlay",
            "--origin",
            &stub_sec.origin,
            "--project",
            "tixology",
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
        sec_out.status.success(),
        "{}",
        String::from_utf8_lossy(&sec_out.stderr)
    );
    let sec_json: Value = serde_json::from_slice(&sec_out.stdout).unwrap();
    // V4-S5: Sanitized evidence_note persisted in ledger status!
    let ev_saved = sec_json["status"]["filed_findings"][0]["evidence_note"]
        .as_str()
        .unwrap();
    assert!(ev_saved.contains("run-v4s5"));
    assert!(!ev_saved.contains("ghp_evSecret123456"));
    {
        let calls = stub_sec.calls.lock().unwrap();
        let sent = calls[2].1.to_string();
        assert!(!sent.contains("ghp_titleSecret123456"));
        assert!(!sent.contains("ghp_bodySecret123456"));
        assert!(sent.contains("[REDACTED]"));
    }

    // V5-B1 / V6-B1: Body sent via `--proposals-file` MUST be byte-for-byte
    // identical to direct `tix pool doctor tick` (preserving newlines,
    // `Error signature: <64hex>`, and zero `[REDACTED]]` double-redaction on
    // `GITHUB_TOKEN`/`DB_PASSWORD`/JSON secrets!).
    let v6_secret_bug_input = dir.path().join("v6-secret-bug.json");
    write_private_file(
        &v6_secret_bug_input,
        &json!({
            "observed_at": 1_800_000_300,
            "symptoms": [{
                "component": "agent-turn",
                "code": "hook_protocol_error",
                "message": r#"hook failed GITHUB_TOKEN=ghp_v6secret99 DB_PASSWORD=v6dbpw {"password": "v6jsonpw"}"#
            }]
        })
        .to_string(),
    );
    let stub_direct = StubServer::start(None, "suggest", 201, None, 3);
    let direct_out = Command::new(tix_bin())
        .args(["pool", "doctor", "tick", "--state-dir"])
        .arg(dir.path().join("v5-direct-state"))
        .args(["--input"])
        .arg(&v6_secret_bug_input)
        .args(["--config"])
        .arg(&enabled_cfg)
        .args([
            "--no-overlay",
            "--origin",
            &stub_direct.origin,
            "--project",
            "tixology",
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
        direct_out.status.success(),
        "{}",
        String::from_utf8_lossy(&direct_out.stderr)
    );
    let direct_json: Value = serde_json::from_slice(&direct_out.stdout).unwrap();
    let v5_props_path = dir.path().join("v5-props.json");
    write_private_file(
        &v5_props_path,
        &serde_json::to_string(&direct_json["report"]["bug_proposals"]).unwrap(),
    );
    let stub_pf = StubServer::start(None, "suggest", 201, None, 3);
    let via_pf_out = Command::new(tix_bin())
        .args(["pool", "doctor", "tick", "--state-dir"])
        .arg(dir.path().join("v5-pf-state"))
        .args(["--input"])
        .arg(&empty_in)
        .args(["--proposals-file"])
        .arg(&v5_props_path)
        .args(["--skip-due-check", "--config"])
        .arg(&enabled_cfg)
        .args([
            "--no-overlay",
            "--origin",
            &stub_pf.origin,
            "--project",
            "tixology",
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
        via_pf_out.status.success(),
        "{}",
        String::from_utf8_lossy(&via_pf_out.stderr)
    );
    let direct_desc = stub_direct.calls.lock().unwrap()[2].1["description"]
        .as_str()
        .unwrap()
        .to_owned();
    let pf_desc = stub_pf.calls.lock().unwrap()[2].1["description"]
        .as_str()
        .unwrap()
        .to_owned();
    let expected_sig = direct_json["report"]["bug_proposals"][0]["error_signature"]
        .as_str()
        .unwrap();
    assert!(
        pf_desc.contains(&format!("Error signature: {expected_sig}")),
        "V5-B1 lost error signature in --proposals-file description: {pf_desc}"
    );
    assert!(
        pf_desc.contains('\n'),
        "V5-B1 collapsed newlines: {pf_desc}"
    );
    assert!(
        !pf_desc.contains("[REDACTED]]"),
        "V6-B1 double-redacted artifact in description: {pf_desc}"
    );
    assert_eq!(
        pf_desc, direct_desc,
        "V5-B1/V6-B1 --proposals-file body diverged from direct filing body"
    );

    // V6-N1: Multi-line PEM private key block in `--proposals-file` is stripped
    // while keeping `Error signature: <64hex>`.
    let pem_sig = "d".repeat(64);
    let pem_pf = dir.path().join("pem-props.json");
    write_private_file(
        &pem_pf,
        &json!([{
            "error_signature": pem_sig,
            "idempotency_key": format!("agent-doctor-{}", &pem_sig[..32]),
            "title": "PEM test",
            "description": format!(
                "Classification: harness_bug (hook_protocol_failure)\nError signature: {pem_sig}\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsecretPEMbodyLine123\n-----END RSA PRIVATE KEY-----\nSummary: done"
            ),
            "evidence_note": "",
            "reason": "hook_protocol_failure",
            "component": "agent-turn",
            "task_ids": []
        }])
        .to_string(),
    );
    let stub_pem = StubServer::start(None, "suggest", 201, None, 3);
    let pem_out = Command::new(tix_bin())
        .args(["pool", "doctor", "tick", "--state-dir"])
        .arg(dir.path().join("v6-pem-state"))
        .args(["--input"])
        .arg(&empty_in)
        .args(["--proposals-file"])
        .arg(&pem_pf)
        .args(["--skip-due-check", "--config"])
        .arg(&enabled_cfg)
        .args([
            "--no-overlay",
            "--origin",
            &stub_pem.origin,
            "--project",
            "tixology",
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
        pem_out.status.success(),
        "{}",
        String::from_utf8_lossy(&pem_out.stderr)
    );
    let pem_desc = stub_pem.calls.lock().unwrap()[2].1["description"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(!pem_desc.contains("secretPEMbodyLine123"));
    assert!(!pem_desc.contains("BEGIN RSA PRIVATE KEY"));
    assert!(pem_desc.contains(&format!("Error signature: {pem_sig}")));
    assert!(pem_desc.contains("[REDACTED]"));

    // V3-S3: HTTP 404 on prior proposal_id clears stale pointer and re-evaluates cleanly!
    let stale404_state = dir.path().join("stale404-state");
    let stub_404_first = StubServer::start(None, "suggest", 201, None, 3);
    let s1 = Command::new(tix_bin())
        .args(["pool", "doctor", "tick", "--state-dir"])
        .arg(&stale404_state)
        .args(["--input"])
        .arg(&bug_input)
        .args(["--config"])
        .arg(&enabled_cfg)
        .args([
            "--no-overlay",
            "--origin",
            &stub_404_first.origin,
            "--project",
            "tixology",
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
    assert!(s1.status.success());
    let s_ledger = stale404_state.join("agent-doctor-ledger.json");
    let mut sdoc: Value = serde_json::from_slice(&fs::read(&s_ledger).unwrap()).unwrap();
    for rec in sdoc["filed_findings"].as_object_mut().unwrap().values_mut() {
        rec["cooldown_until"] = json!(0);
    }
    write_private_file(&s_ledger, &sdoc.to_string());
    // StubServer returns 404 for unknown GET /proposals/{id}, then 200 on
    // duplicates/proposals list, then 201 on tasks/add!
    let stub_404_next = StubServer::start(None, "suggest", 201, None, 4);
    let s2 = Command::new(tix_bin())
        .args(["pool", "doctor", "tick", "--state-dir"])
        .arg(&stale404_state)
        .args(["--input"])
        .arg(&bug_input)
        .args(["--config"])
        .arg(&enabled_cfg)
        .args([
            "--no-overlay",
            "--origin",
            &stub_404_next.origin,
            "--project",
            "tixology",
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
        s2.status.success(),
        "stale 404 wedged tick: {}",
        String::from_utf8_lossy(&s2.stderr)
    );
    let s2_json: Value = serde_json::from_slice(&s2.stdout).unwrap();
    assert_eq!(s2_json["filed"].as_array().unwrap().len(), 1);
}
