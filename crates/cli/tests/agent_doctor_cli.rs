use std::{
    fs,
    io::{Read, Write},
    net::TcpListener,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::Command,
    sync::{Arc, Mutex},
    thread,
};

use serde_json::{Value, json};

fn tix_bin() -> &'static str {
    env!("CARGO_BIN_EXE_tix")
}

fn write_private_file(path: &Path, content: &str) {
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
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
    handle: Option<thread::JoinHandle<()>>,
}

impl StubServer {
    fn start(duplicate_hit: Option<String>, add_mode: &'static str, max_requests: usize) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let calls_bg = Arc::clone(&calls);
        let handle = thread::spawn(move || {
            for _ in 0..max_requests {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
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

                            let (status, resp_body) = if path.ends_with("/tasks/duplicates") {
                                if let Some(ref existing_id) = duplicate_hit {
                                    (
                                        200,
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
                                        }),
                                    )
                                } else {
                                    (
                                        200,
                                        json!({ "version": 1, "truncated": false, "matches": [] }),
                                    )
                                }
                            } else if path.ends_with("/tasks/add") {
                                (
                                    201,
                                    json!({
                                        "version": 1,
                                        "mode": add_mode,
                                        "id": "finding-cli-test-1",
                                        "parent": "investigations-root",
                                    }),
                                )
                            } else {
                                (404, json!({ "error": "not found" }))
                            };
                            let payload = serde_json::to_vec(&resp_body).unwrap();
                            let resp = format!(
                                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                payload.len()
                            );
                            let _ = stream.write_all(resp.as_bytes());
                            let _ = stream.write_all(&payload);
                            break;
                        }
                    }
                }
            }
        });
        Self {
            origin: format!("http://{addr}"),
            calls,
            handle: Some(handle),
        }
    }
}

impl Drop for StubServer {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[test]
fn doctor_cli_verify_grants_signers_and_render_timer() {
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

    let out = Command::new(tix_bin())
        .args([
            "pool",
            "doctor",
            "render-timer",
            "--root",
            dir.path().to_str().unwrap(),
            "--manager",
            "systemd",
            "--interval-seconds",
            "3600",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rendered = String::from_utf8_lossy(&out.stdout);
    assert!(rendered.contains("OnUnitActiveSec=3600s"));
    assert!(!rendered.contains("cron-check.py"));
}

#[test]
fn doctor_tick_backs_off_external_failures_and_deduplicates_harness_bug_proposals() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let key_path = dir.path().join("doctor.key");
    write_private_file(&key_path, &format!("{:064x}\n", 42u8));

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
    assert!(ext_json["status"]["backoff_until"].as_u64().is_some());

    // 2. Harness bug -> duplicates check (miss) -> POST /tasks/add (mode=suggest, redacted).
    let bug_input = dir.path().join("bug.json");
    write_private_file(
        &bug_input,
        &json!({
            "observed_at": 1_800_000_100,
            "symptoms": [{
                "component": "agent-turn",
                "code": "hook_protocol_error",
                "message": "Hook broke with TIXOLOGY_LEASE_TOKEN=topsecret and /Users/alice/k",
                "task_id": "plan-xyz",
                "exit_code": 2
            }]
        })
        .to_string(),
    );
    let stub = StubServer::start(None, "suggest", 2);
    let bug_out = Command::new(tix_bin())
        .args(["pool", "doctor", "tick", "--state-dir"])
        .arg(&state_dir)
        .args(["--input"])
        .arg(&bug_input)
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
    {
        let calls = stub.calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].0, "/projects/tixology/tasks/duplicates");
        assert_eq!(calls[1].0, "/projects/tixology/tasks/add");
        let desc = calls[1].1["description"].as_str().unwrap();
        assert!(!desc.contains("topsecret"));
        assert!(!desc.contains("/Users/alice"));
        assert!(desc.contains("[REDACTED]"));
        assert!(calls[1].1.get("attach_to").is_none());
    }

    // 3. Repeat tick within cooldown -> local dedup hit, zero HTTP calls.
    let rep_out = Command::new(tix_bin())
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
    assert!(
        rep_out.status.success(),
        "{}",
        String::from_utf8_lossy(&rep_out.stderr)
    );
    let rep_json: Value = serde_json::from_slice(&rep_out.stdout).unwrap();
    assert_eq!(rep_json["filed"].as_array().unwrap().len(), 0);
    assert_eq!(rep_json["deduplicated"][0]["source"], "local_cooldown");

    // 4. Fresh state dir with remote duplicate match -> skips /tasks/add.
    let state_dir_2 = dir.path().join("state-2");
    let stub2 = StubServer::start(Some("finding-existing-9".into()), "suggest", 1);
    let dup_out = Command::new(tix_bin())
        .args(["pool", "doctor", "tick", "--state-dir"])
        .arg(&state_dir_2)
        .args(["--input"])
        .arg(&bug_input)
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
    assert!(
        dup_out.status.success(),
        "{}",
        String::from_utf8_lossy(&dup_out.stderr)
    );
    let dup_json: Value = serde_json::from_slice(&dup_out.stdout).unwrap();
    assert_eq!(dup_json["filed"].as_array().unwrap().len(), 0);
    assert_eq!(dup_json["deduplicated"][0]["source"], "remote_duplicates");
    assert_eq!(
        dup_json["deduplicated"][0]["existing_id"],
        "finding-existing-9"
    );
    assert_eq!(stub2.calls.lock().unwrap().len(), 1);
}
