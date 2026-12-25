use std::{
    collections::HashMap,
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::Path,
    sync::Mutex,
};

static CWD_LOCK: Mutex<()> = Mutex::new(());

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::tempdir;
use tixology_turn_policy::{canonical_json_bytes, default_harness_mapping};
use tixology_turn_runtime::{
    POLICY_DENY_MESSAGE,
    assignment::{ACTIVATION_ENV, pin_session, publish_activation, session_pin},
    binding::process_start,
    dispatch::dispatch_hook,
    fs_private::write_private_exclusive,
    intake::{CONTEXT_ENV, DIGEST_ENV, HOST_ENV, run_intake_hook, startup_marker},
    ledger::{PolicyLedger, native_footprint, resolve_path_candidates},
    path_policy_hook::{initialize_policy_ledger, receipt_path, run_path_policy_hook},
};

fn chmod_0700(dir: &Path) {
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
}

fn chmod_0600(file: &Path) {
    fs::set_permissions(file, fs::Permissions::from_mode(0o600)).unwrap();
}

fn write_mock_tix(dir: &Path, body: &str) -> String {
    let path = dir.join("mock-tix");
    fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    path.to_string_lossy().into_owned()
}

fn make_brief_snapshot(ticket: &str, generation: &str, path_check: &str) -> Value {
    let payload = json!({
        "format": "execution-brief-v1",
        "project": "tixology",
        "generation": generation,
        "revision": 1,
        "task": {"id": ticket, "document": {"title": "Test"}},
        "progress": {},
        "policy": {
            "ready": true,
            "path_check": path_check,
            "requirements": [],
            "conflicts": [],
            "missing_permissions": [],
        },
        "input_revisions": {"pinned": 1},
        "rules": [],
        "references": [],
        "dependencies": [],
        "pending_changes": [],
        "workflow": {},
        "state": null,
        "review": "pending",
        "blockers": null,
        "verification": null,
    });
    let wire = canonical_json_bytes(&payload).unwrap();
    let sha = hex::encode(Sha256::digest(&wire));
    json!({
        "task": {"id": ticket},
        "revision": 1,
        "execution_brief": {
            "payload": payload,
            "sha256": sha,
        }
    })
}

#[test]
fn ledger_enforces_private_dir_and_round_trips_state() {
    let tmp = tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir(&state_dir).unwrap();
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o755)).unwrap();
    let ledger_path = state_dir.join("policy.path-policy.json");
    assert!(PolicyLedger::open(&ledger_path, "s1", true, false).is_err());

    chmod_0700(&state_dir);
    {
        let mut l = PolicyLedger::open(&ledger_path, "s1", true, false).unwrap();
        l.state.base = Some("a".repeat(40));
        l.state.tracked.push("src/lib.rs".into());
        l.commit().unwrap();
    }
    assert!(PolicyLedger::open(&ledger_path, "s2", false, false).is_err());
    {
        let l = PolicyLedger::open(&ledger_path, "s1", false, false).unwrap();
        assert_eq!(l.state.base.as_deref(), Some("a".repeat(40).as_str()));
        assert_eq!(l.state.tracked, vec!["src/lib.rs"]);
    }
}

#[test]
fn resolve_candidates_catches_symlink_escape_and_hardlinks() {
    let tmp = tempdir().unwrap();
    let ws = fs::canonicalize(tmp.path()).unwrap();
    let src = ws.join("src");
    fs::create_dir(&src).unwrap();
    let file = src.join("a.rs");
    fs::write(&file, "fn main() {}\n").unwrap();
    let outside = tempdir().unwrap();
    let outside_file = outside.path().join("secret.txt");
    fs::write(&outside_file, "secret").unwrap();
    symlink(&outside_file, ws.join("escape.txt")).unwrap();

    let (ok_paths, ok_unknown) = resolve_path_candidates(&ws, &ws, &["src/a.rs".into()]);
    assert!(!ok_unknown);
    assert!(ok_paths.contains("src/a.rs"));

    let (_, esc_unknown) = resolve_path_candidates(&ws, &ws, &["escape.txt".into()]);
    assert!(esc_unknown);

    let linked = src.join("hardlink.rs");
    fs::hard_link(&file, &linked).unwrap();
    let (_, hl_unknown) = resolve_path_candidates(&ws, &ws, &["src/a.rs".into()]);
    assert!(hl_unknown);

    let claude = default_harness_mapping("claude").unwrap();
    let evt = json!({"tool_name": "Bash", "tool_input": {"command": "cat escape.txt"}});
    assert!(native_footprint(&evt, &ws, &claude).unwrap().unknown);
}

#[test]
fn path_policy_hook_fails_closed_per_host() {
    let tmp = tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir(&state_dir).unwrap();
    chmod_0700(&state_dir);

    let mut env_agy = HashMap::new();
    env_agy.insert(
        ACTIVATION_ENV.into(),
        state_dir.join("missing.json").to_string_lossy().into(),
    );
    env_agy.insert(HOST_ENV.into(), "agy".into());
    let agy = default_harness_mapping("agy").unwrap();
    let agy_res = run_path_policy_hook(br#"{"hookEventName":"PreToolUse"}"#, &env_agy, &agy);
    assert_eq!(agy_res.exit_code, 0);
    assert_eq!(agy_res.stdout_json["decision"], "deny");
    assert_eq!(agy_res.stdout_json["reason"], POLICY_DENY_MESSAGE);

    let mut env_claude = env_agy.clone();
    env_claude.insert(HOST_ENV.into(), "claude".into());
    let claude = default_harness_mapping("claude").unwrap();
    let claude_res =
        run_path_policy_hook(br#"{"hook_event_name":"PreToolUse"}"#, &env_claude, &claude);
    assert_eq!(claude_res.exit_code, 2);
    assert_eq!(
        claude_res.stderr_message.as_deref(),
        Some(POLICY_DENY_MESSAGE)
    );
    assert_eq!(claude_res.stdout_json, json!({}));

    let mut env_empty = HashMap::new();
    env_empty.insert(HOST_ENV.into(), "claude".into());
    let noop = run_path_policy_hook(br#"{}"#, &env_empty, &claude);
    assert_eq!(noop.exit_code, 0);
    assert_eq!(noop.stdout_json, json!({}));
}

#[test]
fn full_session_start_and_pre_tool_use_lifecycle_with_mock_tix() {
    let tmp = tempdir().unwrap();
    let ws = fs::canonicalize(tmp.path().join("ws")).unwrap_or_else(|_| {
        fs::create_dir_all(tmp.path().join("ws")).unwrap();
        fs::canonicalize(tmp.path().join("ws")).unwrap()
    });
    fs::write(ws.join("ok.rs"), "pub fn ok() {}\n").unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir(&state_dir).unwrap();
    chmod_0700(&state_dir);

    let generation = "1".repeat(64);
    let claim = "2".repeat(64);
    let signer = "3".repeat(64);
    let session = "11111111-2222-3333-4444-555555555555";
    let binding_path = state_dir.join("binding.json");
    let binding = json!({
        "project": "tixology",
        "ticket": "task-1",
        "claim": claim,
        "origin": "http://127.0.0.1:9999",
        "signer": signer,
        "generation": generation,
    });
    fs::write(&binding_path, binding.to_string()).unwrap();
    chmod_0600(&binding_path);

    let snapshot = make_brief_snapshot("task-1", &generation, "path-policy-v1");
    let ctx_path = state_dir.join("context.json");
    let ctx_bytes = serde_json::to_vec(&snapshot).unwrap();
    write_private_exclusive(&ctx_path, &ctx_bytes).unwrap();
    let ctx_sha = hex::encode(Sha256::digest(&ctx_bytes));

    let mock_tix = write_mock_tix(
        &state_dir,
        r#"cat >/dev/null
printf '%s\n' '{"format":"path-policy-v1","project":"tixology","ticket":"task-1","revision":1,"ready":true,"unresolved_paths":false,"paths":["ok.rs"],"requirements":[{"kind":"test","effect":"require","test":"unit-check"}],"rules":[{"id":"r1","revision":1,"requirements":[{"kind":"test","effect":"require","test":"unit-check"}]}]}'"#,
    );

    let act_path = state_dir.join("activation.json");
    let ppid = unsafe { libc::getppid() } as u32;
    let ppid_birth = process_start(ppid).unwrap();
    let receipt = json!({
        "attempt": "a".repeat(32),
        "binding": binding,
        "binding_path": binding_path.to_string_lossy(),
        "context": ctx_path.to_string_lossy(),
        "context_sha256": ctx_sha,
        "revision": 1,
        "workflow": null,
        "host": "claude",
        "intake_snapshot": ctx_sha,
        "resume": "",
        "workspace": ws.to_string_lossy(),
        "binary": mock_tix,
        "signer_selectors": {
            "TIXOLOGY_PROFILE": null,
            "TIXOLOGY_IDENTITY_FILE": null,
            "TIXOLOGY_TURN_WORKSPACE": null,
            "TIXOLOGY_TURN_WORKSPACE_PIN": null,
        },
        "selection": ["workspace", "http://127.0.0.1:9999", "tixology", "dev", signer],
        "path_policy": true,
    });
    publish_activation(&act_path, &receipt, ppid, &ppid_birth).unwrap();
    pin_session(&session_pin(&act_path), session).unwrap();

    let mut env_map = HashMap::new();
    env_map.insert(
        "TIXOLOGY_TURN_BINDING".into(),
        binding_path.to_string_lossy().into(),
    );
    env_map.insert(CONTEXT_ENV.into(), ctx_path.to_string_lossy().into());
    env_map.insert(HOST_ENV.into(), "claude".into());
    env_map.insert(DIGEST_ENV.into(), ctx_sha);
    env_map.insert("TIXOLOGY_TURN_BINARY".into(), mock_tix.clone());
    env_map.insert(ACTIVATION_ENV.into(), act_path.to_string_lossy().into());

    // Change cwd inside test safely via a process-wide mutex.
    let _cwd_guard = CWD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let orig_cwd = std::env::current_dir().unwrap();
    std::env::set_current_dir(&ws).unwrap();

    let claude = default_harness_mapping("claude").unwrap();
    let start_evt = json!({
        "hook_event_name": "SessionStart",
        "source": "startup",
        "session_id": session,
    });
    let start_out = run_intake_hook(&start_evt, &mut env_map, false, &claude).unwrap();
    assert_eq!(start_out, json!({}));
    assert!(startup_marker(&ctx_path).is_file());

    let mut brief_payload = snapshot["execution_brief"]["payload"].clone();
    brief_payload["rules"] = json!([]);
    // Seed ledger with a fake base commit without invoking git init.
    {
        let mut ledger =
            PolicyLedger::open(&receipt_path(&binding_path), session, true, false).unwrap();
        ledger.state.base = Some("b".repeat(40));
        ledger.commit().unwrap();
    }
    let _ = initialize_policy_ledger;

    // First edit triggers obligation denial + ack command.
    let edit_evt = json!({
        "hook_event_name": "PreToolUse",
        "session_id": session,
        "tool_name": "Edit",
        "tool_input": {"file_path": "ok.rs"},
        "tool_use_id": "tu-1",
    });
    let denied = dispatch_hook(
        &serde_json::to_vec(&edit_evt).unwrap(),
        &mut env_map,
        Some("claude"),
        None,
        false,
    );
    std::env::set_current_dir(&orig_cwd).unwrap();

    assert_eq!(denied.exit_code, 0);
    assert_eq!(
        denied.stdout_json["hookSpecificOutput"]["permissionDecision"],
        "deny"
    );
    let reason = denied.stdout_json["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap();
    assert!(reason.contains("unit-check"));
}

#[test]
fn ledger_drop_does_not_persist_without_commit_and_rejects_corrupt_json() {
    let tmp = tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir(&state_dir).unwrap();
    chmod_0700(&state_dir);
    let ledger_path = state_dir.join("policy.path-policy.json");

    // #6: Dropping a brand-new ledger without commit() must NOT create the file.
    {
        let mut l = PolicyLedger::open(&ledger_path, "s1", true, false).unwrap();
        l.state.tracked.push("never-saved.rs".into());
        drop(l);
    }
    assert!(!ledger_path.exists());

    // #6: Dropping an existing ledger after mutation without commit() must leave disk unchanged.
    {
        let mut l = PolicyLedger::open(&ledger_path, "s1", true, false).unwrap();
        l.state.base = Some("a".repeat(40));
        l.commit().unwrap();
    }
    {
        let mut l = PolicyLedger::open(&ledger_path, "s1", true, false).unwrap();
        l.state.tracked.push("unsaved.rs".into());
        drop(l);
    }
    let after = PolicyLedger::open(&ledger_path, "s1", false, false).unwrap();
    assert!(after.state.tracked.is_empty());

    // #7: Corrupt ledger missing pending or with duplicate keys fails closed.
    fs::write(
        &ledger_path,
        r#"{"session":"s1","tracked":[],"announced":[]}"#,
    )
    .unwrap();
    chmod_0600(&ledger_path);
    assert!(PolicyLedger::open(&ledger_path, "s1", false, false).is_err());

    fs::write(
        &ledger_path,
        r#"{"session":"s1","session":"s2","tracked":[],"announced":[],"pending":[]}"#,
    )
    .unwrap();
    chmod_0600(&ledger_path);
    assert!(PolicyLedger::open(&ledger_path, "s1", false, false).is_err());
}

#[test]
fn dangling_symlink_escape_and_backslash_filename_handled_strictly() {
    let tmp = tempdir().unwrap();
    let ws = fs::canonicalize(tmp.path()).unwrap();
    let outside = tempdir().unwrap();
    symlink(outside.path().join("new.txt"), ws.join("dangling-out")).unwrap();
    let (p_esc, u_esc) = resolve_path_candidates(&ws, &ws, &["dangling-out".into()]);
    assert!(u_esc, "dangling symlink escaping workspace must be unknown");
    assert!(p_esc.is_empty());

    // #16: literal backslash is NOT rewritten to '/'.
    let src = ws.join("src");
    fs::create_dir(&src).unwrap();
    fs::write(ws.join(r"src\ok.rs"), "pub fn b() {}\n").unwrap();
    let (p_bs, u_bs) = resolve_path_candidates(&ws, &ws, &[r"src\ok.rs".into()]);
    assert!(!u_bs);
    assert!(p_bs.contains(r"src\ok.rs"));
    assert!(!p_bs.contains("src/ok.rs"));
}

#[test]
fn memory_hook_deduplicates_and_commit_hook_rejects_unverified_proofs() {
    let tmp = tempdir().unwrap();
    let ws = fs::canonicalize(tmp.path()).unwrap();
    let state_dir = ws.join("state");
    fs::create_dir(&state_dir).unwrap();
    chmod_0700(&state_dir);

    let generation = "1".repeat(64);
    let claim = "2".repeat(64);
    let signer = "3".repeat(64);
    let other_session = "4".repeat(64);
    let aud_session = "5".repeat(64);
    let session = "11111111-2222-3333-4444-555555555555";
    let cap = "a".repeat(64);
    let cap_bytes = hex::decode(&cap).unwrap();
    let selector = hex::encode(Sha256::digest(&cap_bytes));

    let binding_path = state_dir.join("binding.json");
    let binding = json!({
        "project": "tixology",
        "ticket": "task-1",
        "claim": claim,
        "origin": "http://127.0.0.1:9999",
        "signer": signer,
        "generation": generation,
    });
    fs::write(&binding_path, binding.to_string()).unwrap();
    chmod_0600(&binding_path);

    let snapshot = make_brief_snapshot("task-1", &generation, "path-policy-v1");
    let ctx_path = state_dir.join("context.json");
    let ctx_bytes = serde_json::to_vec(&snapshot).unwrap();
    write_private_exclusive(&ctx_path, &ctx_bytes).unwrap();
    let ctx_sha = hex::encode(Sha256::digest(&ctx_bytes));

    let mock_tix = write_mock_tix(
        &state_dir,
        &format!(
            r#"if [ "$1" = "--origin" ]; then shift 4; fi
case "$1:$2" in
  status:*) printf '%s\n' '{{"id":"task-1","status":"claimed","claimant":"{signer}","generation":"{generation}"}}' ;;
  request:GET) printf '%s\n' '{{"project":"tixology","revision":1,"pending_revision":null}}' ;;
  learn:eligible)
    cat >/dev/null
    printf '%s\n' '{{"format":"memory-delivery-eligibility-v1","session":"{aud_session}","next_cursor":null,"candidates":[{{"id":"mem-1","meaningful_revision":1,"meaningful_at":1,"origin_session":"{other_session}","revision_session":"{other_session}","criticality":"high","reason":"critical"}}]}}'
    ;;
  learn:read)
    printf '%s\n' '{{"format":"memory-v1","id":"mem-1","meaningful_revision":1,"meaningful_at":1,"published_at":1,"origin_session":"{other_session}","revision_session":"{other_session}","criticality":"high","body":"Important context","evidence":[]}}'
    ;;
  *) printf '%s\n' '{{}}' ;;
esac"#
        ),
    );
    let act_path = state_dir.join("activation.json");
    let ppid = unsafe { libc::getppid() } as u32;
    let ppid_birth = process_start(ppid).unwrap();
    let receipt = json!({
        "attempt": "a".repeat(32),
        "binding": binding,
        "binding_path": binding_path.to_string_lossy(),
        "context": ctx_path.to_string_lossy(),
        "context_sha256": ctx_sha,
        "revision": 1,
        "workflow": null,
        "host": "claude",
        "intake_snapshot": ctx_sha,
        "resume": "",
        "workspace": ws.to_string_lossy(),
        "binary": mock_tix,
        "signer_selectors": {
            "TIXOLOGY_PROFILE": null,
            "TIXOLOGY_IDENTITY_FILE": null,
            "TIXOLOGY_TURN_WORKSPACE": null,
            "TIXOLOGY_TURN_WORKSPACE_PIN": null,
        },
        "selection": ["workspace", "http://127.0.0.1:9999", "tixology", "dev", signer],
        "path_policy": false,
        "notification_selector": selector,
    });
    publish_activation(&act_path, &receipt, ppid, &ppid_birth).unwrap();
    pin_session(&session_pin(&act_path), session).unwrap();

    let xdg_state = tmp.path().join("xdg");
    let mut env_map = HashMap::new();
    env_map.insert("XDG_STATE_HOME".into(), xdg_state.to_string_lossy().into());
    env_map.insert(
        "TIXOLOGY_TURN_BINDING".into(),
        binding_path.to_string_lossy().into(),
    );
    env_map.insert(CONTEXT_ENV.into(), ctx_path.to_string_lossy().into());
    env_map.insert(HOST_ENV.into(), "claude".into());
    env_map.insert(DIGEST_ENV.into(), ctx_sha);
    env_map.insert("TIXOLOGY_TURN_BINARY".into(), mock_tix);
    env_map.insert(ACTIVATION_ENV.into(), act_path.to_string_lossy().into());
    env_map.insert(
        tixology_turn_runtime::assignment::SESSION_CAPABILITY_ENV.into(),
        cap,
    );

    let _cwd_guard = CWD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let orig_cwd = std::env::current_dir().unwrap();
    std::env::set_current_dir(&ws).unwrap();
    let claude = default_harness_mapping("claude").unwrap();
    let evt = serde_json::to_vec(&json!({
        "hook_event_name": "UserPromptSubmit",
        "session_id": session,
        "prompt": "hello",
    }))
    .unwrap();
    let first = tixology_turn_runtime::memory_hook::run_memory_hook(&evt, &env_map, &claude);
    let second = tixology_turn_runtime::memory_hook::run_memory_hook(&evt, &env_map, &claude);
    std::env::set_current_dir(&orig_cwd).unwrap();

    assert!(
        first.stdout_json["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .is_some_and(|s| s.contains("Important context")),
        "first memory call must deliver notice: {:?}",
        first.stdout_json
    );
    assert_eq!(
        second.stdout_json,
        json!({}),
        "second memory call must deduplicate via DeliveryLedger"
    );
}
