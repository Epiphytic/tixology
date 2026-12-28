//! End-to-end tests using real executable fake CLIs (`agy`, `claude`, `codex`),
//! a real loopback OpenCode V2 HTTP server, and process-group deadline /
//! concurrent pipe-draining stress tests.

use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use tixology_plugin_harness::{
    HarnessAdapter, HarnessKind, HarnessResolvedConfig, LoopbackHttpTransport, OpenCodeSession,
    ProcessRunner, ProcessSpec, RedactedSecret, SystemHarnessBackend, SystemProcessRunner,
    codex_probe_command, parse_agy_stream_proposal, run_codex_stdio_rpc,
    validate_opencode_server_url, verify_agy_installed_hooks, verify_agy_readiness_probe,
    verify_claude_auth_status, verify_codex_worker_hooks_response,
};
use tixology_plugin_sdk::{PluginPlatform, PreflightContext, TixPlugin};

fn write_exec(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, body).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path
}

fn resolved_for(kind: HarnessKind, executable: &Path) -> HarnessResolvedConfig {
    HarnessResolvedConfig {
        harness_id: kind.as_str().to_owned(),
        executable: executable.to_string_lossy().into_owned(),
        model: "configured-model".to_owned(),
        args: Vec::new(),
        count: 1,
        orchestrator: "local".to_owned(),
        placement: "local".to_owned(),
        timeout_seconds: 5,
        profile: None,
        preset: None,
        release_pin: None,
        server_url: None,
        server_password_ref: None,
    }
}

#[test]
fn process_runner_handles_pipe_burst_and_kills_pipe_holding_grandchildren_and_timeouts() {
    let tmp = tempfile::tempdir().unwrap();
    let runner = SystemProcessRunner::default();

    // 1. >256 KiB concurrent stdout + stderr burst must never deadlock.
    let burst = write_exec(
        tmp.path(),
        "burst.sh",
        "#!/bin/sh\n\
         python3 -c 'import sys; sys.stdout.write(\"O\" * 300000); sys.stdout.flush(); sys.stderr.write(\"E\" * 300000); sys.stderr.flush()'\n",
    );
    let out = runner
        .run(&ProcessSpec::new(
            burst.to_string_lossy(),
            Duration::from_secs(5),
        ))
        .unwrap();
    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout.len(), 300_000);
    assert_eq!(out.stderr.len(), 300_000);

    // 2. Grandchild holding stdout open must not hang after parent exits AND must be killed.
    let pid_file = tmp.path().join("grandchild.pid");
    let linger = write_exec(
        tmp.path(),
        "linger.sh",
        &format!(
            "#!/bin/sh\n(sleep 30) &\necho $! > '{}'\necho done\nexit 0\n",
            pid_file.to_string_lossy()
        ),
    );
    let started = Instant::now();
    let out = runner
        .run(&ProcessSpec::new(
            linger.to_string_lossy(),
            Duration::from_secs(5),
        ))
        .unwrap();
    assert_eq!(out.exit_code, 0);
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "done");
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "runner blocked waiting on pipe-holding grandchild"
    );
    let gc_pid: i32 = fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    // Wait briefly for SIGKILL delivery to complete (treat Linux PID-1 zombies as dead).
    let mut alive = true;
    for _ in 0..20 {
        if is_process_dead_or_zombie(gc_pid) {
            alive = false;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(!alive, "pipe-holding grandchild pid {gc_pid} leaked alive");

    // 3. Timeout kills entire process group promptly.
    let hang = write_exec(tmp.path(), "hang.sh", "#!/bin/sh\nsleep 30 &\nwait\n");
    let started = Instant::now();
    let err = runner
        .run(&ProcessSpec::new(
            hang.to_string_lossy(),
            Duration::from_millis(200),
        ))
        .unwrap_err();
    assert_eq!(err.kind, tixology_plugin_sdk::PluginErrorKind::Timeout);
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[test]
fn real_fake_clis_for_agy_claude_and_codex_pass_preflight_and_rpc() {
    let tmp = tempfile::tempdir().unwrap();
    let runner = SystemProcessRunner::default();

    // Fake agy CLI (--version + readiness probe)
    let fake_agy = write_exec(
        tmp.path(),
        "fake-agy",
        "#!/bin/sh\n\
         if [ \"$1\" = \"--version\" ]; then echo 'agy 1.6.4'; exit 0; fi\n\
         echo '{\"status\":\"SUCCESS\",\"num_turns\":1,\"response\":\"READY\"}'\n",
    );
    let mut env = BTreeMap::new();
    env.insert("PATH".to_owned(), std::env::var("PATH").unwrap_or_default());
    env.insert("HOME".to_owned(), tmp.path().to_string_lossy().into_owned());
    verify_agy_readiness_probe(
        &runner,
        &fake_agy.to_string_lossy(),
        "neon",
        &env,
        Duration::from_secs(5),
    )
    .unwrap();

    let stream = concat!(
        "{\"event\":\"init\"}\n",
        "{\"event\":\"step_update\",\"step_update\":{\"step_type\":\"user_input\",\"state\":\"DONE\"}}\n",
        "{\"event\":\"step_update\",\"step_update\":{\"step_type\":\"agent_response\",\"state\":\"DONE\"}}\n",
        "{\"event\":\"result\",\"result\":{\"status\":\"SUCCESS\",\"num_turns\":1,\"response\":\"OK\"}}\n"
    );
    assert_eq!(parse_agy_stream_proposal(stream.as_bytes()).unwrap(), b"OK");

    // Installed agy hooks verification against a mock home dir.
    let repo_plugin = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("integrations/agent-turn");
    let fake_home = tmp.path().join("home");
    let inst = fake_home.join(".gemini/config/plugins/agent-turn");
    fs::create_dir_all(inst.join("scripts")).unwrap();
    fs::copy(repo_plugin.join("plugin.json"), inst.join("plugin.json")).unwrap();
    fs::copy(repo_plugin.join("hooks.json"), inst.join("hooks.json")).unwrap();
    for entry in fs::read_dir(repo_plugin.join("scripts")).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().and_then(|e| e.to_str()) == Some("py") {
            let dst = inst.join("scripts").join(p.file_name().unwrap());
            fs::copy(&p, &dst).unwrap();
            fs::set_permissions(&dst, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }
    verify_agy_installed_hooks(&repo_plugin, &fake_home).unwrap();

    // Fake claude CLI (--version + auth status pass/fail)
    let fake_claude_ok = write_exec(
        tmp.path(),
        "fake-claude-ok",
        "#!/bin/sh\n\
         if [ \"$1\" = \"--version\" ]; then echo 'claude 1.0.0'; exit 0; fi\n\
         echo '{\"loggedIn\":true,\"authMethod\":\"claude.ai\",\"apiProvider\":\"firstParty\"}'\n",
    );
    verify_claude_auth_status(
        &runner,
        &fake_claude_ok.to_string_lossy(),
        &env,
        Duration::from_secs(5),
    )
    .unwrap();

    let fake_claude_bad = write_exec(
        tmp.path(),
        "fake-claude-bad",
        "#!/bin/sh\necho '{\"loggedIn\":false,\"authMethod\":\"none\",\"apiProvider\":\"firstParty\"}'\n",
    );
    assert_eq!(
        verify_claude_auth_status(
            &runner,
            &fake_claude_bad.to_string_lossy(),
            &env,
            Duration::from_secs(5)
        )
        .unwrap_err()
        .code,
        "login_required"
    );

    // SystemHarnessBackend preflight against fake executables.
    for (kind, exe) in [
        (HarnessKind::Agy, &fake_agy),
        (HarnessKind::Claude, &fake_claude_ok),
    ] {
        let cfg = resolved_for(kind, exe);
        let m = tixology_plugin_harness::manifest(kind);
        let plugin_cfg = cfg.to_plugin_config(1, m.permissions.clone());
        let ctx = PreflightContext {
            plugin_id: m.id,
            platform: PluginPlatform::Macos,
            expected_revision: 1,
            available_secrets: Default::default(),
            granted_permissions: m.permissions,
            config: plugin_cfg,
        };
        let adapter =
            HarnessAdapter::new(kind, cfg, SystemHarnessBackend::default(), None).unwrap();
        assert!(adapter.preflight(&ctx).unwrap().ready);
    }

    // Fake codex CLI stdio JSON-RPC app-server.
    let ws = tmp.path().join("codex-ws");
    fs::create_dir_all(&ws).unwrap();
    let fake_codex = write_exec(
        tmp.path(),
        "fake-codex",
        r#"#!/usr/bin/env python3
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    mid = msg.get('id')
    method = msg.get('method')
    if mid is None:
        continue
    if method == 'initialize':
        out = {'id': mid, 'result': {'ok': True}}
    elif method == 'command/exec':
        out = {'id': mid, 'result': {'exitCode': 0}}
    else:
        out = {'id': mid, 'result': {'data': []}}
    sys.stdout.write(json.dumps(out) + '\n')
    sys.stdout.flush()
"#,
    );
    let probe = codex_probe_command(&[
        fake_codex.to_string_lossy().into_owned(),
        "exec".to_owned(),
        "--sandbox".to_owned(),
        "workspace-write".to_owned(),
        "hello".to_owned(),
    ])
    .unwrap();
    let replies = run_codex_stdio_rpc(
        &probe,
        &env,
        &ws,
        Duration::from_secs(5),
        &[
            (
                "command/exec".to_owned(),
                Some(json!({ "command": ["true"] })),
            ),
            ("hooks/list".to_owned(), Some(json!({ "cwds": [ws] }))),
        ],
    )
    .unwrap();
    assert_eq!(replies.len(), 2);
    assert_eq!(replies[0]["exitCode"], 0);

    // Build real hooks/list verification fixture matching repo plugin.
    let manifest_json: Value =
        serde_json::from_slice(&fs::read(repo_plugin.join("hooks/hooks.json")).unwrap()).unwrap();
    let mut hook_items = Vec::new();
    for (event, groups) in manifest_json["hooks"].as_object().unwrap() {
        for group in groups.as_array().unwrap() {
            for _h in group["hooks"].as_array().unwrap() {
                hook_items.push(json!({
                    "source": "plugin",
                    "pluginId": "agent-turn@tixology",
                    "enabled": true,
                    "trustStatus": "trusted",
                    "eventName": event,
                    "sourcePath": repo_plugin.join("hooks/hooks.json"),
                }));
            }
        }
    }
    let hooks_resp = json!({ "data": [{ "cwd": ws, "errors": [], "hooks": hook_items }] });
    verify_codex_worker_hooks_response(&hooks_resp, &ws, &repo_plugin, true).unwrap();
}

#[test]
fn real_loopback_opencode_v2_http_session_enforces_auth_pagination_prompt_compact_and_interrupt() {
    assert!(validate_opencode_server_url("https://example.com:4096").is_err());
    assert!(validate_opencode_server_url("http://127.0.0.1:4096/extra").is_err());

    let password = "oc_loopback_secret_canary_777";
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let step = Arc::new(AtomicUsize::new(0));
    let step_clone = step.clone();

    let server = thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut req_line = String::new();
            if reader.read_line(&mut req_line).unwrap() == 0 {
                break;
            }
            let mut content_len = 0usize;
            let mut auth_ok = false;
            loop {
                let mut h = String::new();
                reader.read_line(&mut h).unwrap();
                if h == "\r\n" || h.is_empty() {
                    break;
                }
                let lower = h.to_ascii_lowercase();
                if lower.starts_with("content-length:") {
                    content_len = lower.split(':').nth(1).unwrap().trim().parse().unwrap();
                }
                if lower.starts_with("authorization: basic ") {
                    auth_ok = true;
                }
            }
            if content_len > 0 {
                let mut body = vec![0u8; content_len];
                reader.read_exact(&mut body).unwrap();
            }
            let mut writer = stream;
            if !auth_ok {
                let _ = writer.write_all(
                    b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                continue;
            }
            let path = req_line.split_whitespace().nth(1).unwrap_or("");
            let n = step_clone.fetch_add(1, Ordering::SeqCst);
            let resp_body = match (path, n) {
                ("/api/session/ses_abc123/prompt", _) => json!({
                    "data": { "id": "msg_u1", "sessionID": "ses_abc123", "type": "user" }
                })
                .to_string(),
                ("/api/experimental/session/ses_abc123/wait", _) => String::new(),
                (p, _) if p.starts_with("/api/session/ses_abc123/message") && p.contains("order=asc") => {
                    if step_clone.load(Ordering::SeqCst) < 5 {
                        json!({
                            "data": [{ "id": "msg_u1", "type": "user" }],
                            "cursor": { "next": "cur_2" }
                        })
                        .to_string()
                    } else {
                        json!({
                            "data": [
                                { "id": "msg_u1", "type": "user" },
                                { "id": "msg_a1", "type": "assistant", "finish": "stop", "time": { "completed": 10 } },
                                { "id": "msg_i1", "type": "idle", "outcome": "succeeded" },
                                { "id": "msg_c1", "type": "compaction", "status": "completed" }
                            ],
                            "cursor": {}
                        })
                        .to_string()
                    }
                }
                (p, _) if p.starts_with("/api/session/ses_abc123/message") && p.contains("cursor=cur_2") => {
                    json!({
                        "data": [
                            { "id": "msg_a1", "type": "assistant", "finish": "stop", "time": { "completed": 10 } },
                            { "id": "msg_i1", "type": "idle", "outcome": "succeeded" }
                        ],
                        "cursor": {}
                    })
                    .to_string()
                }
                ("/api/session/ses_abc123/compact", _) => json!({
                    "data": { "id": "msg_c1", "sessionID": "ses_abc123", "type": "compaction" }
                })
                .to_string(),
                ("/api/session/ses_abc123/inbox", _) => json!({ "data": [] }).to_string(),
                ("/api/session/ses_abc123/interrupt", _) => json!({ "interrupted": true }).to_string(),
                _ => json!({}).to_string(),
            };
            let status = if resp_body.is_empty() {
                "204 No Content"
            } else {
                "200 OK"
            };
            let reply = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            let _ = writer.write_all(reply.as_bytes());
            if path == "/api/experimental/session/ses_abc123/wait" && n >= 7 {
                break;
            }
        }
    });

    let secret = RedactedSecret::new(password);
    assert!(!format!("{secret:?}").contains(password));
    let transport =
        LoopbackHttpTransport::new(&format!("http://127.0.0.1:{port}"), secret).unwrap();
    assert!(!format!("{transport:?}").contains(password));

    let mut session =
        OpenCodeSession::new("ses_abc123", transport, Duration::from_secs(5)).unwrap();
    let stop = session.prompt("hello").unwrap();
    assert_eq!(stop, "msg_u1");
    let compacted = session.compact(&stop).unwrap();
    assert_eq!(compacted, "msg_c1");
    session.interrupt().unwrap();
    server.join().unwrap();
}

#[test]
fn review_v1_fixes_rpc_write_deadline_opencode_total_timeout_and_system_probes() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();

    // Finding #9: stalled 500 KB Codex RPC write must respect the 1s deadline.
    let stalled_codex = write_exec(
        tmp.path(),
        "stalled-codex",
        "#!/usr/bin/env python3\nimport time\ntime.sleep(10)\n",
    );
    let big_payload = "x".repeat(500 * 1024);
    let started = Instant::now();
    let err = run_codex_stdio_rpc(
        &[stalled_codex.to_string_lossy().into_owned()],
        &BTreeMap::new(),
        &ws,
        Duration::from_millis(600),
        &[("big/req".to_owned(), Some(json!({ "blob": big_payload })))],
    )
    .unwrap_err();
    assert_eq!(err.kind, tixology_plugin_sdk::PluginErrorKind::Timeout);
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "Codex RPC write exceeded deadline: {:?}",
        started.elapsed()
    );

    // Finding #11: SystemHarnessBackend probes OpenCode loopback reachability and password availability.
    let unused_port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let mut oc_cfg = resolved_for(HarnessKind::Opencode, Path::new("opencode"));
    oc_cfg.server_url = Some(format!("http://127.0.0.1:{unused_port}"));
    oc_cfg.server_password_ref = Some("secret://plugins/opencode/server-password".to_owned());
    let oc_m = tixology_plugin_harness::manifest(HarnessKind::Opencode);
    let oc_plugin_cfg = oc_cfg.to_plugin_config(1, oc_m.permissions.clone());
    let oc_adapter = HarnessAdapter::new(
        HarnessKind::Opencode,
        oc_cfg,
        SystemHarnessBackend::default(),
        None,
    )
    .unwrap();
    let oc_ctx_no_secret = PreflightContext {
        plugin_id: oc_m.id.clone(),
        platform: PluginPlatform::Macos,
        expected_revision: 1,
        available_secrets: Default::default(),
        granted_permissions: oc_m.permissions.clone(),
        config: oc_plugin_cfg.clone(),
    };
    assert!(oc_adapter.preflight(&oc_ctx_no_secret).is_err());
    let mut oc_ctx_dead_server = oc_ctx_no_secret;
    oc_ctx_dead_server
        .available_secrets
        .insert("secret://plugins/opencode/server-password".to_owned());
    assert!(oc_adapter.preflight(&oc_ctx_dead_server).is_err());

    // Finding #11: SystemHarnessBackend fails Claude preflight when auth probe reports logged out.
    let fake_claude_logged_out = write_exec(
        tmp.path(),
        "fake-claude-logged-out",
        "#!/bin/sh\n\
         if [ \"$1\" = \"--version\" ]; then echo 'claude 1.0.0'; exit 0; fi\n\
         echo '{\"loggedIn\":false,\"authMethod\":\"none\",\"apiProvider\":\"firstParty\"}'\n",
    );
    let cl_cfg = resolved_for(HarnessKind::Claude, &fake_claude_logged_out);
    let cl_m = tixology_plugin_harness::manifest(HarnessKind::Claude);
    let cl_adapter = HarnessAdapter::new(
        HarnessKind::Claude,
        cl_cfg.clone(),
        SystemHarnessBackend::default(),
        None,
    )
    .unwrap();
    let cl_ctx = PreflightContext {
        plugin_id: cl_m.id,
        platform: PluginPlatform::Macos,
        expected_revision: 1,
        available_secrets: Default::default(),
        granted_permissions: cl_m.permissions.clone(),
        config: cl_cfg.to_plugin_config(1, cl_m.permissions),
    };
    assert_eq!(
        cl_adapter.preflight(&cl_ctx).unwrap_err().code,
        "login_required"
    );

    // Finding #11: SystemHarnessBackend fails Agy preflight when readiness probe fails.
    let fake_agy_bad = write_exec(
        tmp.path(),
        "fake-agy-bad",
        "#!/bin/sh\n\
         if [ \"$1\" = \"--version\" ]; then echo 'agy 1.6.4'; exit 0; fi\n\
         echo '{\"status\":\"ERROR\",\"num_turns\":1,\"response\":\"NO\"}'\n",
    );
    let agy_cfg = resolved_for(HarnessKind::Agy, &fake_agy_bad);
    let agy_m = tixology_plugin_harness::manifest(HarnessKind::Agy);
    let agy_adapter = HarnessAdapter::new(
        HarnessKind::Agy,
        agy_cfg.clone(),
        SystemHarnessBackend::default(),
        None,
    )
    .unwrap();
    let agy_ctx = PreflightContext {
        plugin_id: agy_m.id,
        platform: PluginPlatform::Macos,
        expected_revision: 1,
        available_secrets: Default::default(),
        granted_permissions: agy_m.permissions.clone(),
        config: agy_cfg.to_plugin_config(1, agy_m.permissions),
    };
    assert_eq!(
        agy_adapter.preflight(&agy_ctx).unwrap_err().code,
        "native_probe_failed"
    );

    // Finding #11: SystemHarnessBackend fails Codex preflight when hooks/list reports errors.
    let fake_codex_err = write_exec(
        tmp.path(),
        "fake-codex-err",
        r#"#!/usr/bin/env python3
import json, sys
if len(sys.argv) > 1 and sys.argv[1] == "--version":
    print("codex-cli 0.179.0")
    sys.exit(0)
for line in sys.stdin:
    msg = json.loads(line)
    mid = msg.get("id")
    if mid is None:
        continue
    if msg.get("method") == "initialize":
        out = {"id": mid, "result": {"ok": True}}
    else:
        out = {"id": mid, "result": {"data": [{"cwd": ".", "errors": ["boom"], "hooks": []}]}}
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()
"#,
    );
    let cx_cfg = resolved_for(HarnessKind::Codex, &fake_codex_err);
    let cx_m = tixology_plugin_harness::manifest(HarnessKind::Codex);
    let cx_adapter = HarnessAdapter::new(
        HarnessKind::Codex,
        cx_cfg.clone(),
        SystemHarnessBackend::default().with_probe_context(None, None, None, Some(ws.clone())),
        None,
    )
    .unwrap();
    let cx_ctx = PreflightContext {
        plugin_id: cx_m.id,
        platform: PluginPlatform::Macos,
        expected_revision: 1,
        available_secrets: Default::default(),
        granted_permissions: cx_m.permissions.clone(),
        config: cx_cfg.to_plugin_config(1, cx_m.permissions),
    };
    assert_eq!(
        cx_adapter.preflight(&cx_ctx).unwrap_err().code,
        "codex_hooks_unavailable"
    );

    // v2 Item #1: {"data": []} must NOT report ready: true when repo_plugin_dir is unset.
    let fake_codex_empty = write_exec(
        tmp.path(),
        "fake-codex-empty",
        r#"#!/usr/bin/env python3
import json, sys
if len(sys.argv) > 1 and sys.argv[1] == "--version":
    print("codex-cli 0.179.0")
    sys.exit(0)
for line in sys.stdin:
    msg = json.loads(line)
    mid = msg.get("id")
    if mid is None:
        continue
    if msg.get("method") == "initialize":
        out = {"id": mid, "result": {"ok": True}}
    else:
        out = {"id": mid, "result": {"data": []}}
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()
"#,
    );
    let cx_empty_cfg = resolved_for(HarnessKind::Codex, &fake_codex_empty);
    let cx_empty_adapter = HarnessAdapter::new(
        HarnessKind::Codex,
        cx_empty_cfg.clone(),
        SystemHarnessBackend::default().with_probe_context(None, None, None, Some(ws.clone())),
        None,
    )
    .unwrap();
    let cx_m2 = tixology_plugin_harness::manifest(HarnessKind::Codex);
    let cx_empty_ctx = PreflightContext {
        plugin_id: cx_m2.id,
        platform: PluginPlatform::Macos,
        expected_revision: 1,
        available_secrets: Default::default(),
        granted_permissions: cx_m2.permissions.clone(),
        config: cx_empty_cfg.to_plugin_config(1, cx_m2.permissions),
    };
    assert_eq!(
        cx_empty_adapter.preflight(&cx_empty_ctx).unwrap_err().code,
        "codex_hooks_unavailable"
    );

    // v3 Item: mixed trusted/untrusted/disabled agent-turn@tixology hooks must fail preflight.
    let canon_ws_mixed = fs::canonicalize(&ws).unwrap();
    let mixed_resp_json = json!({
        "data": [{
            "cwd": canon_ws_mixed,
            "errors": [],
            "hooks": [
                {
                    "source": "plugin",
                    "pluginId": "agent-turn@tixology",
                    "enabled": true,
                    "trustStatus": "trusted",
                    "eventName": "SessionStart"
                },
                {
                    "source": "plugin",
                    "pluginId": "agent-turn@tixology",
                    "enabled": true,
                    "trustStatus": "untrusted",
                    "eventName": "PreToolUse"
                },
                {
                    "source": "plugin",
                    "pluginId": "agent-turn@tixology",
                    "enabled": false,
                    "trustStatus": "trusted",
                    "eventName": "Stop"
                }
            ]
        }]
    })
    .to_string();
    let fake_codex_mixed = write_exec(
        tmp.path(),
        "fake-codex-mixed",
        &format!(
            r#"#!/usr/bin/env python3
import json, sys
if len(sys.argv) > 1 and sys.argv[1] == "--version":
    print("codex-cli 0.179.0")
    sys.exit(0)
resp = {mixed_resp_json:?}
for line in sys.stdin:
    msg = json.loads(line)
    mid = msg.get("id")
    if mid is None:
        continue
    if msg.get("method") == "initialize":
        out = {{"id": mid, "result": {{"ok": True}}}}
    else:
        out = {{"id": mid, "result": json.loads(resp)}}
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()
"#
        ),
    );
    let cx_mixed_cfg = resolved_for(HarnessKind::Codex, &fake_codex_mixed);
    let cx_mixed_adapter = HarnessAdapter::new(
        HarnessKind::Codex,
        cx_mixed_cfg.clone(),
        SystemHarnessBackend::default().with_probe_context(None, None, None, Some(ws.clone())),
        None,
    )
    .unwrap();
    let cx_m_mixed = tixology_plugin_harness::manifest(HarnessKind::Codex);
    let cx_mixed_ctx = PreflightContext {
        plugin_id: cx_m_mixed.id,
        platform: PluginPlatform::Macos,
        expected_revision: 1,
        available_secrets: Default::default(),
        granted_permissions: cx_m_mixed.permissions.clone(),
        config: cx_mixed_cfg.to_plugin_config(1, cx_m_mixed.permissions),
    };
    assert_eq!(
        cx_mixed_adapter.preflight(&cx_mixed_ctx).unwrap_err().code,
        "codex_hooks_unavailable"
    );

    // v2 Item #1: byte-identical trusted install outside repo_plugin_dir passes (exact_plugin = false).
    let repo_plugin = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("integrations/agent-turn");
    let ext_plugin = tmp.path().join("ext-agent-turn");
    fs::create_dir_all(ext_plugin.join("hooks")).unwrap();
    fs::create_dir_all(ext_plugin.join("scripts")).unwrap();
    fs::copy(
        repo_plugin.join("plugin.json"),
        ext_plugin.join("plugin.json"),
    )
    .unwrap();
    fs::copy(
        repo_plugin.join("hooks/hooks.json"),
        ext_plugin.join("hooks/hooks.json"),
    )
    .unwrap();
    for name in &tixology_plugin_harness::codex_releases_policy().required_worker_hook_scripts {
        fs::copy(
            repo_plugin.join("scripts").join(name),
            ext_plugin.join("scripts").join(name),
        )
        .unwrap();
    }
    let ext_hooks_path = ext_plugin.join("hooks/hooks.json");
    let manifest_json: Value = serde_json::from_slice(&fs::read(&ext_hooks_path).unwrap()).unwrap();
    let mut hook_items = Vec::new();
    for (event, groups) in manifest_json["hooks"].as_object().unwrap() {
        for group in groups.as_array().unwrap() {
            for _h in group["hooks"].as_array().unwrap() {
                hook_items.push(json!({
                    "source": "plugin",
                    "pluginId": "agent-turn@tixology",
                    "enabled": true,
                    "trustStatus": "trusted",
                    "eventName": event,
                    "sourcePath": ext_hooks_path,
                }));
            }
        }
    }
    let canon_ws = fs::canonicalize(&ws).unwrap();
    let hooks_resp_json = json!({
        "data": [{ "cwd": canon_ws, "errors": [], "hooks": hook_items }]
    })
    .to_string();
    let fake_codex_ext = write_exec(
        tmp.path(),
        "fake-codex-ext",
        &format!(
            r#"#!/usr/bin/env python3
import json, sys
if len(sys.argv) > 1 and sys.argv[1] == "--version":
    print("codex-cli 0.179.0")
    sys.exit(0)
resp = {hooks_resp_json:?}
for line in sys.stdin:
    msg = json.loads(line)
    mid = msg.get("id")
    if mid is None:
        continue
    if msg.get("method") == "initialize":
        out = {{"id": mid, "result": {{"ok": True}}}}
    else:
        out = {{"id": mid, "result": json.loads(resp)}}
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()
"#
        ),
    );
    let cx_ext_cfg = resolved_for(HarnessKind::Codex, &fake_codex_ext);
    let cx_ext_adapter = HarnessAdapter::new(
        HarnessKind::Codex,
        cx_ext_cfg.clone(),
        SystemHarnessBackend::default().with_probe_context(
            None,
            Some(repo_plugin),
            None,
            Some(ws.clone()),
        ),
        None,
    )
    .unwrap();
    let cx_m3 = tixology_plugin_harness::manifest(HarnessKind::Codex);
    let cx_ext_ctx = PreflightContext {
        plugin_id: cx_m3.id,
        platform: PluginPlatform::Macos,
        expected_revision: 1,
        available_secrets: Default::default(),
        granted_permissions: cx_m3.permissions.clone(),
        config: cx_ext_cfg.to_plugin_config(1, cx_m3.permissions),
    };
    assert!(cx_ext_adapter.preflight(&cx_ext_ctx).unwrap().ready);

    // v2 Item #4: OpenCode falls back to manifest default_ref when server_password_ref is unset.
    let oc_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let oc_port = oc_listener.local_addr().unwrap().port();
    let _oc_accept = thread::spawn(move || {
        let _ = oc_listener.accept();
    });
    let mut oc_def_cfg = resolved_for(HarnessKind::Opencode, Path::new("opencode"));
    oc_def_cfg.server_url = Some(format!("http://127.0.0.1:{oc_port}"));
    oc_def_cfg.server_password_ref = None;
    let oc_def_m = tixology_plugin_harness::manifest(HarnessKind::Opencode);
    let oc_def_adapter = HarnessAdapter::new(
        HarnessKind::Opencode,
        oc_def_cfg.clone(),
        SystemHarnessBackend::default(),
        None,
    )
    .unwrap();
    let oc_def_ctx = PreflightContext {
        plugin_id: oc_def_m.id,
        platform: PluginPlatform::Macos,
        expected_revision: 1,
        available_secrets: ["secret://plugins/opencode/server-password".to_owned()]
            .into_iter()
            .collect(),
        granted_permissions: oc_def_m.permissions.clone(),
        config: oc_def_cfg.to_plugin_config(1, oc_def_m.permissions),
    };
    assert!(oc_def_adapter.preflight(&oc_def_ctx).unwrap().ready);

    // Finding #19: LoopbackHttpTransport enforces total request deadline against slow trickle.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let trickle_server = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n");
            for _ in 0..20 {
                if stream.write_all(b" ").is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(80));
            }
        }
    });
    let mut transport = LoopbackHttpTransport::new(
        &format!("http://127.0.0.1:{port}"),
        RedactedSecret::new("secret"),
    )
    .unwrap();
    let started = Instant::now();
    let res = tixology_plugin_harness::OpenCodeTransport::request(
        &mut transport,
        "GET",
        "/api/session/ses_1/inbox",
        None,
        Duration::from_millis(300),
    );
    assert!(res.is_err());
    assert!(
        started.elapsed() < Duration::from_millis(900),
        "OpenCode transport exceeded total deadline: {:?}",
        started.elapsed()
    );
    let _ = trickle_server.join();
}

fn is_process_dead_or_zombie(pid: libc::pid_t) -> bool {
    let rc = unsafe { libc::kill(pid, 0) };
    if rc != 0 {
        return std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
    }
    #[cfg(target_os = "linux")]
    {
        match std::fs::read_to_string(format!("/proc/{pid}/status")) {
            Ok(status) => {
                return status
                    .lines()
                    .find_map(|line| line.strip_prefix("State:"))
                    .map(str::trim_start)
                    .is_some_and(|code| code.starts_with('Z') || code.starts_with('X'));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return true,
            Err(_) => {}
        }
    }
    false
}
