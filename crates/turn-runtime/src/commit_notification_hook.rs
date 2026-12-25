//! Optional commit notification hook matching `commit-notification-hook.py`
//! and `commit_notifications.py` (never blocks tools on optional failure).

use std::{
    collections::{BTreeSet, HashMap},
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use tixology_config_core::HarnessMapping;
use tixology_turn_policy::{
    AccessKind, COMMIT_DIFF_ARGS,
    execution_brief::{is_lower_hex_40, is_lower_hex_64},
    python_json_compact_ascii,
};

use crate::{
    HookResult, RuntimeResult, TurnRuntimeError,
    assignment::{
        ACTIVATION_ENV, SESSION_CAPABILITY_ENV, binding_from_activation, load_activation,
        logical_session_selector, validate_local,
    },
    binding::{recovery_deadline, recovery_env, run_command_with_deadline, tix_binary},
    fs_private::ensure_private_dir,
    ledger::{PolicyCheckParams, PolicyLedger, git_bytes, native_footprint, signed_policy_check},
    memory_hook::{DeliveryLedger, is_valid_notice_path, notification_key, notification_state_dir},
    path_policy_hook::receipt_path,
};

pub const MAX_COMMIT_INPUT: usize = 2 * 1024 * 1024;
pub const MAX_PATHS: usize = 256;
pub const MAX_NOTICES: usize = 4;
pub const MAX_EVENTS_PER_COMMAND: usize = 64;
pub const NOTICE_PATHS: usize = 12;
pub const HORIZON_SECS: i64 = 24 * 60 * 60;

fn repository_scope(workspace: &Path, origin: &str, project: &str) -> RuntimeResult<String> {
    let common_raw = git_bytes(
        workspace,
        &["rev-parse", "--path-format=absolute", "--git-common-dir"],
    )?;
    let common_path = PathBuf::from(String::from_utf8_lossy(&common_raw).trim_end_matches('\n'));
    let meta = fs::metadata(&common_path)?;
    let proj_scope = format!("{}/projects/{project}", origin.trim_end_matches('/'));
    Ok(notification_key(&json!([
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
    deadline: Instant,
) -> RuntimeResult<Value> {
    let binary = tix_binary(env_map)?;
    let (cmd_env, _rem) = recovery_env(deadline, env_map)?;
    let body = python_json_compact_ascii(&json!({ "scope": scope, "items": items }))?;
    let mut cmd = Command::new(&binary);
    cmd.args(["learn", "commit-origin", mode]).envs(&cmd_env);
    let output = run_command_with_deadline(&mut cmd, Some(body.as_bytes()), deadline)?;
    if !output.status.success() {
        return Err(TurnRuntimeError::new(
            "commit_origin_failed",
            "commit origin authorization failed",
        ));
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}

fn is_valid_oid(oid: &str) -> bool {
    is_lower_hex_40(oid) || is_lower_hex_64(oid)
}

fn commit_projection(
    workspace: &Path,
    oid: &str,
) -> RuntimeResult<(BTreeSet<String>, String, String)> {
    if !is_valid_oid(oid) {
        return Err(TurnRuntimeError::new(
            "invalid_oid",
            "commit notification requires an exact object ID",
        ));
    }
    let raw = git_bytes(
        workspace,
        &[
            "show",
            "-s",
            "--no-notes",
            "--no-show-signature",
            "--format=%H%x00%s%x00%an%x00%P",
            oid,
            "--",
        ],
    )?;
    let trimmed = raw.strip_suffix(b"\n").unwrap_or(&raw);
    let parts: Vec<&[u8]> = trimmed.split(|&b| b == 0).collect();
    if parts.len() != 4 {
        return Err(TurnRuntimeError::new(
            "invalid_commit_projection",
            "invalid git show output",
        ));
    }
    if std::str::from_utf8(parts[0]).ok() != Some(oid) {
        return Err(TurnRuntimeError::new(
            "oid_mismatch",
            "notification object is not the expected commit",
        ));
    }
    let subject: String = String::from_utf8_lossy(parts[1])
        .chars()
        .take(200)
        .collect();
    let author: String = String::from_utf8_lossy(parts[2])
        .chars()
        .take(120)
        .collect();
    let parents_str = String::from_utf8_lossy(parts[3]);
    let first_parent = parents_str.split_whitespace().next();
    let names = match first_parent {
        Some(p) => git_bytes(
            workspace,
            &[
                "diff-tree",
                "--no-commit-id",
                "--no-ext-diff",
                "--no-textconv",
                "--no-renames",
                "--name-only",
                "-z",
                "-r",
                p,
                oid,
                "--",
            ],
        )?,
        None => git_bytes(
            workspace,
            &[
                "diff-tree",
                "--no-commit-id",
                "--no-ext-diff",
                "--no-textconv",
                "--no-renames",
                "--name-only",
                "-z",
                "-r",
                "--root",
                oid,
                "--",
            ],
        )?,
    };
    let mut paths = BTreeSet::new();
    for chunk in names.split(|&b| b == 0) {
        if !chunk.is_empty()
            && let Ok(s) = std::str::from_utf8(chunk)
            && is_valid_notice_path(s)
        {
            paths.insert(s.to_string());
        }
    }
    if paths.len() > MAX_PATHS {
        return Err(TurnRuntimeError::new(
            "commit_too_many_paths",
            "commit notification exceeded its changed path limit",
        ));
    }
    Ok((paths, subject, author))
}

fn path_available(root: &Path, rel: &str) -> bool {
    let target = root.join(rel);
    if fs::symlink_metadata(&target).is_err() {
        return true; // deleted path can remain in footprint
    }
    let Ok(resolved) = fs::canonicalize(&target) else {
        return false;
    };
    if resolved != target {
        return false;
    }
    fs::metadata(&target).is_ok_and(|m| m.file_type().is_file() && m.nlink() == 1)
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
    let workspace = fs::canonicalize(
        activation
            .get("workspace")
            .and_then(Value::as_str)
            .unwrap_or(""),
    )?;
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
    let deadline = recovery_deadline(4000, env_map);
    let identity = authorize_commit_origin(env_map, "session", &scope, &json!([]), deadline)?
        .get("session")
        .and_then(Value::as_str)
        .filter(|s| is_lower_hex_64(s))
        .map(ToOwned::to_owned)
        .ok_or_else(|| TurnRuntimeError::new("missing_session", "commit origin missing session"))?;

    let ledger = DeliveryLedger::open(&state_dir)?;
    let proj_scope = format!(
        "{}/projects/{}",
        origin.trim_end_matches('/'),
        binding.project
    );
    let audience_id = notification_key(&json!(["audience", proj_scope, identity]));

    let conn = Connection::open(&feed_path)?;
    conn.busy_timeout(Duration::from_millis(200))?;
    let ns = notification_key(&json!(["commit-session-namespace", proj_scope]));
    let hs = notification_key(&json!(["commit-host-session", host, session]));
    let ps = notification_key(&json!(["commit-proof-session", identity]));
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
    let stream_key = notification_key(&json!(["commit-notice-floor", scope]));
    let mut floor = ledger.cursor(&audience_id, &stream_key)?;
    if floor == 0 {
        let seq: i64 = conn
            .query_row(
                "SELECT seq FROM sqlite_sequence WHERE name = 'commits'",
                [],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0);
        ledger.checkpoint(&audience_id, &stream_key, 0, seq + 1)?;
        floor = ledger.cursor(&audience_id, &stream_key)?;
        if floor == 0 {
            return Ok(json!({}));
        }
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
    let hashes: Vec<String> = active
        .iter()
        .map(|p| notification_key(&json!([scope, p])))
        .collect();
    let placeholders = vec!["?"; hashes.len()].join(",");
    let sql = format!(
        "SELECT oid, origin, proof FROM commits
         JOIN (SELECT DISTINCT sequence FROM commit_paths WHERE path IN ({placeholders}) AND sequence >= ?) relevant
         USING(sequence)
         WHERE scope = ? AND created >= ?
         ORDER BY sequence"
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut params_vec: Vec<rusqlite::types::Value> = hashes
        .into_iter()
        .map(rusqlite::types::Value::Text)
        .collect();
    params_vec.push(rusqlite::types::Value::Integer(floor));
    params_vec.push(rusqlite::types::Value::Text(scope.clone()));
    params_vec.push(rusqlite::types::Value::Integer(now_secs - HORIZON_SECS));
    let rows: Vec<(String, String, String)> = stmt
        .query_map(rusqlite::params_from_iter(params_vec), |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?
        .filter_map(Result::ok)
        .collect();
    if rows.is_empty() {
        return Ok(json!({}));
    }

    // Filter to eligible rows (conflicting oid rows or pending non-self rows).
    let mut oid_counts: HashMap<&str, usize> = HashMap::new();
    let mut pending_oids: BTreeSet<String> = BTreeSet::new();
    for (oid, _, _) in &rows {
        *oid_counts.entry(oid.as_str()).or_insert(0) += 1;
        if is_valid_oid(oid) {
            let cid = notification_key(&json!(["change", proj_scope, "commit", oid, 0]));
            if ledger.is_pending(&audience_id, &cid).unwrap_or(false) {
                pending_oids.insert(oid.clone());
            }
        }
    }
    let eligible: Vec<&(String, String, String)> = rows
        .iter()
        .filter(|(oid, origin_session, _)| {
            oid_counts.get(oid.as_str()).copied().unwrap_or(0) > 1
                || (pending_oids.contains(oid) && origin_session != &identity)
        })
        .collect();
    if eligible.is_empty() {
        return Ok(json!({}));
    }

    // Verify signed commit-origin proof for every candidate row before screening/delivering.
    let mut accepted = Vec::new();
    for page in eligible.chunks(MAX_EVENTS_PER_COMMAND) {
        let items = Value::Array(
            page.iter()
                .map(|(oid, _, proof)| json!({ "oid": oid, "proof": proof }))
                .collect(),
        );
        let identities = authorize_commit_origin(env_map, "verify", &scope, &items, deadline)?;
        let Some(id_arr) = identities.as_array() else {
            return Err(TurnRuntimeError::new(
                "invalid_commit_origin_response",
                "invalid verified commit origin response",
            ));
        };
        if id_arr.len() != page.len() {
            return Err(TurnRuntimeError::new(
                "invalid_commit_origin_response",
                "invalid verified commit origin response",
            ));
        }
        for ((oid, origin_session, _), verified_val) in page.iter().zip(id_arr.iter()) {
            if let Some(verified) = verified_val.as_str()
                && verified == origin_session.as_str()
                && is_lower_hex_64(origin_session)
                && is_valid_oid(oid)
            {
                accepted.push((oid.clone(), verified.to_string()));
            }
        }
    }

    // Record verified conflicts and skip self-originated commits.
    let mut ordered = Vec::new();
    for (oid, verified) in accepted {
        let cid = notification_key(&json!(["change", proj_scope, "commit", oid, 0]));
        if ledger
            .screen(&audience_id, &identity, &cid, &verified, None)
            .unwrap_or(false)
        {
            ordered.push((oid, verified, cid));
        }
    }

    let revision = activation
        .get("revision")
        .and_then(Value::as_u64)
        .unwrap_or(1);
    let mut notices = Vec::new();
    for (oid, verified, cid) in ordered {
        if notices.len() >= MAX_NOTICES || Instant::now() >= deadline {
            break;
        }
        let Ok((paths, subject, author)) = commit_projection(&workspace, &oid) else {
            continue;
        };
        let intersect: BTreeSet<String> = paths
            .intersection(&active)
            .filter(|p| path_available(&workspace, p))
            .cloned()
            .collect();
        if intersect.is_empty() {
            continue;
        }
        let mut allowed: BTreeSet<String> = BTreeSet::new();
        let receipt = ledger.offer(&audience_id, &identity, &cid, &verified, None, |_| {
            let params = PolicyCheckParams {
                binding: &binding,
                revision,
                env_map,
                event_id: None,
                include_declared_revision_paths: false,
                deadline: Some(deadline),
            };
            if let Ok(perm) = signed_policy_check(&params, AccessKind::Read, &intersect, false)
                && tixology_turn_policy::denied_reason(&perm, AccessKind::Read).is_none()
            {
                allowed = intersect.clone();
                return true;
            }
            if intersect.len() > 1 {
                for p in &intersect {
                    if Instant::now() >= deadline {
                        break;
                    }
                    let single = BTreeSet::from([p.clone()]);
                    if let Ok(perm) = signed_policy_check(&params, AccessKind::Read, &single, false)
                        && tixology_turn_policy::denied_reason(&perm, AccessKind::Read).is_none()
                    {
                        allowed.insert(p.clone());
                    }
                }
            }
            !allowed.is_empty()
        })?;
        if let Some(rcpt) = receipt {
            let selected: Vec<String> = allowed.into_iter().take(NOTICE_PATHS).collect();
            let mut diff_args = vec!["git".to_string()];
            diff_args.extend(COMMIT_DIFF_ARGS.iter().map(|s| (*s).to_string()));
            diff_args.push(oid.clone());
            diff_args.push("--".to_string());
            diff_args.extend(selected.iter().cloned());
            notices.push(json!({
                "oid": oid,
                "subject": subject,
                "author": author,
                "paths": selected,
                "diff": diff_args,
            }));
            ledger.confirm(&audience_id, &rcpt)?;
        }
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
