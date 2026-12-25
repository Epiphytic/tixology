//! Optional commit notification hook matching `commit-notification-hook.py`
//! and `commit_notifications.py` (never blocks tools on optional failure).

use std::{
    collections::{BTreeSet, HashMap},
    fs,
    io::Write,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_config_core::HarnessMapping;
use tixology_turn_policy::{AccessKind, COMMIT_DIFF_ARGS};

use crate::{
    HookResult, RuntimeResult, TurnRuntimeError,
    assignment::{
        ACTIVATION_ENV, SESSION_CAPABILITY_ENV, binding_from_activation, load_activation,
        logical_session_selector, validate_local,
    },
    binding::{recovery_deadline, recovery_env, tix_binary},
    fs_private::ensure_private_dir,
    ledger::{PolicyCheckParams, PolicyLedger, git_bytes, native_footprint, signed_policy_check},
    memory_hook::is_valid_notice_path,
    path_policy_hook::receipt_path,
};

pub const MAX_COMMIT_INPUT: usize = 2 * 1024 * 1024;
pub const MAX_PATHS: usize = 256;
pub const MAX_NOTICES: usize = 4;
pub const NOTICE_PATHS: usize = 12;
pub const HORIZON_SECS: i64 = 24 * 60 * 60;

fn sha_key(parts: &Value) -> String {
    let encoded = serde_json::to_vec(parts).unwrap_or_default();
    hex::encode(Sha256::digest(&encoded))
}

fn notification_state_dir(env_map: &HashMap<String, String>) -> Option<PathBuf> {
    let base = env_map
        .get("XDG_STATE_HOME")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            env_map
                .get("HOME")
                .map(|h| PathBuf::from(h).join(".local/state"))
        })?;
    let dir = base.join("tixology").join("notification-delivery");
    if dir.is_absolute() { Some(dir) } else { None }
}

fn repository_scope(workspace: &Path, origin: &str, project: &str) -> RuntimeResult<String> {
    let common_raw = git_bytes(
        workspace,
        &["rev-parse", "--path-format=absolute", "--git-common-dir"],
    )?;
    let common_path = PathBuf::from(String::from_utf8_lossy(&common_raw).trim_end_matches('\n'));
    let meta = fs::metadata(&common_path)?;
    let proj_scope = format!("{}/projects/{project}", origin.trim_end_matches('/'));
    Ok(sha_key(&json!([
        "commit-repository",
        proj_scope,
        meta.dev(),
        meta.ino()
    ])))
}

fn authorize_commit_origin(
    env_map: &HashMap<String, String>,
    mode: &str,
    scope: &str,
    items: &Value,
    deadline_ms: u64,
) -> RuntimeResult<Value> {
    let binary = tix_binary(env_map)?;
    let (cmd_env, _rem) = recovery_env(recovery_deadline(deadline_ms, env_map), env_map)?;
    let mut child = Command::new(&binary)
        .args(["learn", "commit-origin", mode])
        .envs(&cmd_env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        let body = json!({ "scope": scope, "items": items });
        stdin.write_all(serde_json::to_string(&body)?.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(TurnRuntimeError::new(
            "commit_origin_failed",
            "commit origin authorization failed",
        ));
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}

pub fn handle_commit_notification_hook(
    event: &Value,
    env_map: &HashMap<String, String>,
    mapping: &HarnessMapping,
) -> RuntimeResult<Value> {
    if env_map
        .get(SESSION_CAPABILITY_ENV)
        .is_none_or(String::is_empty)
        || env_map.get(ACTIVATION_ENV).is_none_or(String::is_empty)
    {
        return Ok(json!({}));
    }
    let Some(activation) = load_activation(env_map, false, None)? else {
        return Ok(json!({}));
    };
    let host = activation.get("host").and_then(Value::as_str).unwrap_or("");
    let Some(selector) = logical_session_selector(env_map) else {
        return Ok(json!({}));
    };
    if !matches!(host, "codex" | "claude")
        || activation
            .get("notification_selector")
            .and_then(Value::as_str)
            != Some(selector.as_str())
        || activation.get("path_policy").and_then(Value::as_bool) != Some(true)
    {
        return Ok(json!({}));
    }
    let name = event
        .get("hook_event_name")
        .and_then(Value::as_str)
        .unwrap_or("");
    let opening = name == "SessionStart";
    let (session, _) = validate_local(&activation, event, env_map, mapping, opening, false, false)?;
    let workspace = PathBuf::from(
        activation
            .get("workspace")
            .and_then(Value::as_str)
            .unwrap_or(""),
    );
    let binding = binding_from_activation(&activation)?;
    let origin = binding
        .origin
        .as_deref()
        .ok_or_else(|| TurnRuntimeError::new("missing_origin", "binding missing origin"))?;
    let scope = repository_scope(&workspace, origin, &binding.project)?;
    let Some(state_dir) = notification_state_dir(env_map) else {
        return Ok(json!({}));
    };
    if !state_dir.exists() {
        return Ok(json!({}));
    }
    if ensure_private_dir(&state_dir).is_err() {
        return Ok(json!({}));
    }
    let feed_path = state_dir.join("commit-feed.sqlite3");
    if !feed_path.is_file() {
        return Ok(json!({}));
    }
    let identity = authorize_commit_origin(env_map, "session", &scope, &json!([]), 4000)?
        .get("session")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .ok_or_else(|| TurnRuntimeError::new("missing_session", "commit origin missing session"))?;

    let conn = Connection::open(&feed_path)?;
    conn.busy_timeout(Duration::from_millis(200))?;
    let proj_scope = format!(
        "{}/projects/{}",
        origin.trim_end_matches('/'),
        binding.project
    );
    let ns = sha_key(&json!(["commit-session-namespace", proj_scope]));
    let hs = sha_key(&json!(["commit-host-session", host, session]));
    let ps = sha_key(&json!(["commit-proof-session", identity]));
    conn.execute(
        "INSERT OR IGNORE INTO commit_sessions VALUES (?1, ?2, ?3)",
        params![ns, hs, ps],
    )?;
    let pinned: Option<String> = conn
        .query_row(
            "SELECT proof_session FROM commit_sessions WHERE namespace = ?1 AND host_session = ?2",
            params![ns, hs],
            |r| r.get(0),
        )
        .optional()?;
    if pinned.as_deref() != Some(ps.as_str()) {
        return Ok(json!({}));
    }
    if opening {
        return Ok(json!({}));
    }

    let binding_path = PathBuf::from(
        activation
            .get("binding_path")
            .and_then(Value::as_str)
            .unwrap_or(""),
    );
    let receipt = receipt_path(&binding_path);
    let mut recent = Vec::new();
    if name == "PostToolUse"
        && let Some(access) = native_footprint(event, &workspace, mapping)
        && !access.unknown
    {
        recent = access
            .paths
            .into_iter()
            .filter(|p| is_valid_notice_path(p))
            .collect();
    }
    let mut active: BTreeSet<String> = recent.iter().cloned().collect();
    if receipt.is_file() {
        let mut path_ledger = PolicyLedger::open(&receipt, &session, false, false)?;
        let edits: BTreeSet<String> = path_ledger
            .state
            .tracked
            .iter()
            .filter(|p| is_valid_notice_path(p))
            .cloned()
            .collect();
        let mut reads = Vec::new();
        for p in recent
            .iter()
            .chain(path_ledger.state.commit_notice_paths.iter())
        {
            if !edits.contains(p) && !reads.contains(p) {
                if reads.len() + edits.len() >= MAX_PATHS {
                    break;
                }
                reads.push(p.clone());
            }
        }
        if reads != path_ledger.state.commit_notice_paths {
            path_ledger.state.commit_notice_paths = reads.clone();
            let _ = path_ledger.commit();
        }
        active.extend(edits);
        active.extend(reads);
    }
    if active.is_empty() || active.len() > MAX_PATHS {
        return Ok(json!({}));
    }

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let hashes: Vec<String> = active.iter().map(|p| sha_key(&json!([scope, p]))).collect();
    let placeholders = vec!["?"; hashes.len()].join(",");
    let sql = format!(
        "SELECT oid, origin, proof FROM commits
         JOIN (SELECT DISTINCT sequence FROM commit_paths WHERE path IN ({placeholders})) relevant
         USING(sequence)
         WHERE scope = ? AND created >= ?
         ORDER BY sequence"
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut params_vec: Vec<rusqlite::types::Value> = hashes
        .into_iter()
        .map(rusqlite::types::Value::Text)
        .collect();
    params_vec.push(rusqlite::types::Value::Text(scope.clone()));
    params_vec.push(rusqlite::types::Value::Integer(now_secs - HORIZON_SECS));
    let rows: Vec<(String, String, String)> = stmt
        .query_map(rusqlite::params_from_iter(params_vec), |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?
        .filter_map(Result::ok)
        .collect();
    let revision = activation
        .get("revision")
        .and_then(Value::as_u64)
        .unwrap_or(1);
    let params = PolicyCheckParams {
        binding: &binding,
        revision,
        env_map,
        event_id: None,
        include_declared_revision_paths: false,
        deadline: None,
    };
    let mut notices = Vec::new();
    for (oid, origin_session, _proof) in rows {
        if origin_session == identity || notices.len() >= MAX_NOTICES {
            continue;
        }
        let mut diff_args = vec!["git".to_string()];
        diff_args.extend(COMMIT_DIFF_ARGS.iter().map(|s| (*s).to_string()));
        diff_args.push(oid.clone());
        diff_args.push("--".to_string());
        let selected: Vec<String> = active.iter().take(NOTICE_PATHS).cloned().collect();
        let selected_set: BTreeSet<String> = selected.iter().cloned().collect();
        let Ok(perm) = signed_policy_check(&params, AccessKind::Read, &selected_set, false) else {
            continue;
        };
        if tixology_turn_policy::denied_reason(&perm, AccessKind::Read).is_some() {
            continue;
        }
        diff_args.extend(selected.iter().cloned());
        notices.push(json!({
            "oid": oid,
            "paths": selected,
            "diff": diff_args,
        }));
    }
    if notices.is_empty() {
        return Ok(json!({}));
    }
    let context = format!(
        "Related Git commits. Subject and author are Git metadata. The diff field lists command arguments.\n{}",
        serde_json::to_string(&notices)?
    );
    Ok(json!({
        "hookSpecificOutput": {
            "hookEventName": name,
            "additionalContext": context,
        }
    }))
}

pub fn run_commit_notification_hook(
    stdin_bytes: &[u8],
    env_map: &HashMap<String, String>,
    mapping: &HarnessMapping,
) -> HookResult {
    if stdin_bytes.len() > MAX_COMMIT_INPUT {
        return HookResult::ok_empty();
    }
    let Ok(event) = serde_json::from_slice::<Value>(stdin_bytes) else {
        return HookResult::ok_empty();
    };
    match handle_commit_notification_hook(&event, env_map, mapping) {
        Ok(val) => HookResult::ok_json(val),
        Err(_) => HookResult::ok_empty(),
    }
}
