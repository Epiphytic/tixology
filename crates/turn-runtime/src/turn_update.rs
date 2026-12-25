//! Durable SQLite outbox for `Stop`, comments notification, handoff preparation,
//! review readiness, completion requests, and Antigravity exit gating.
//!
//! Uses the exact same SQLite schema as `integrations/agent-turn/scripts/turn-update.py`
//! so Python and Rust invocations interoperate on the same outbox database.

use std::{
    collections::HashMap,
    fs,
    io::{BufRead, BufReader, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_config_core::HarnessMapping;
use tixology_turn_policy::execution_brief::{is_lower_hex_40, is_lower_hex_64};

use crate::{
    RuntimeResult, TurnRuntimeError,
    assignment::{
        ACTIVATION_ENV, DeliveryProof, authorize, delivery_proof, event_workspace, load_activation,
        validate_local, verify_current,
    },
    binding::{
        TurnBinding, identity_selection, process_start, read_binding, recovery_deadline,
        recovery_env, tix_binary, workspace_directory,
    },
    fs_private::{flock_exclusive_timeout, read_private_json_object, write_private_exclusive},
    intake::{CONTEXT_ENV, HOST_ENV, require_startup},
    path_policy_hook::check_bound_handoff,
};

pub const DELIVERY_LOCK_EVENTS: &[&str] = &["contended", "recovered", "exhausted"];
pub const DETACHED_ENABLED_ENV: &str = "TIXOLOGY_SUPERVISED_HANDOFF";
pub const DETACHED_PROTOCOL: &str = "detached-review-v1";
pub const STOP_POLICY_FILE: &str = "stop-recovery.json";
pub const STOP_NOTES_FILE: &str = "stop-checkpoint-notes.json";

pub fn outbox_path(binding_path: &Path) -> PathBuf {
    let mut name = binding_path.as_os_str().to_os_string();
    name.push(".sqlite3");
    PathBuf::from(name)
}

pub fn lock_path(binding_path: &Path) -> PathBuf {
    let mut name = binding_path.as_os_str().to_os_string();
    name.push(".lock");
    PathBuf::from(name)
}

pub fn exit_receipt_path(binding_path: &Path) -> PathBuf {
    binding_path.with_extension("json.exit.json")
}

fn req_str(event: &Value, key: &str) -> RuntimeResult<String> {
    match event.get(key).and_then(Value::as_str) {
        Some(v) if !v.trim().is_empty() => Ok(v.to_string()),
        _ => Err(TurnRuntimeError::new(
            "missing_field",
            format!("missing {key}"),
        )),
    }
}

/// Extract host label and deterministic `turn_id` from a host `Stop` event.
pub fn host_turn(event: &Value, managed: bool) -> RuntimeResult<Option<(&'static str, String)>> {
    if event.get("hook_event_name").and_then(Value::as_str) == Some("Stop") {
        if event.get("opencode_message_id").is_some() {
            let msg = req_str(event, "opencode_message_id")?;
            return Ok(Some(("OpenCode", format!("opencode:{msg}"))));
        }
        if event.get("turn_id").is_some() {
            let tid = req_str(event, "turn_id")?;
            return Ok(Some(("Codex", format!("codex:{tid}"))));
        }
        let session = req_str(event, "session_id")?;
        let prompt = req_str(event, "prompt_id")?;
        return Ok(Some(("Claude Code", format!("claude:{session}:{prompt}"))));
    }
    if event.get("hookEventName").and_then(Value::as_str) == Some("Stop") {
        if managed
            && ![
                "executionNum",
                "continuationActive",
                "rootConversationId",
                "terminationReason",
            ]
            .iter()
            .all(|k| event.get(*k).is_some())
        {
            return Ok(None);
        }
        let execution = event
            .get("executionNum")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let reason = event
            .get("terminationReason")
            .and_then(Value::as_str)
            .unwrap_or("NO_TOOL_CALL");
        let fully_idle = event.get("fullyIdle").and_then(Value::as_bool) == Some(true);
        let has_error = event
            .get("error")
            .is_some_and(|e| !e.is_null() && e != &Value::Bool(false) && e != "");
        let cont = event
            .get("continuationActive")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !fully_idle
            || has_error
            || cont
            || execution != 0
            || !matches!(reason, "NO_TOOL_CALL" | "TERMINAL_STEP_TYPE" | "model_stop")
        {
            return Ok(None);
        }
        let session = req_str(event, "conversationId")?;
        let root_session = event
            .get("rootConversationId")
            .and_then(Value::as_str)
            .unwrap_or(&session);
        if root_session != session {
            return Ok(None);
        }
        let transcript = PathBuf::from(req_str(event, "transcriptPath")?);
        if !transcript.is_absolute() || !transcript.is_file() {
            return Err(TurnRuntimeError::new(
                "missing_transcript",
                "Antigravity transcript is unavailable",
            ));
        }
        let reader = BufReader::new(fs::File::open(&transcript)?);
        let mut latest: Option<Value> = None;
        for line in reader.lines() {
            let l = line?;
            if l.trim().is_empty() {
                continue;
            }
            let step: Value = serde_json::from_str(&l)?;
            if step.get("type").and_then(Value::as_str) == Some("USER_INPUT") {
                latest = Some(step);
            }
        }
        let step = latest.ok_or_else(|| {
            TurnRuntimeError::new(
                "no_user_input",
                "Antigravity transcript has no user input step",
            )
        })?;
        let index = step
            .get("step_index")
            .and_then(Value::as_i64)
            .ok_or_else(|| {
                TurnRuntimeError::new(
                    "invalid_transcript",
                    "Antigravity transcript has no user input step",
                )
            })?;
        let created = req_str(&step, "created_at")?;
        return Ok(Some((
            "Antigravity",
            format!("antigravity:{session}:{index}:{created}"),
        )));
    }
    Err(TurnRuntimeError::new(
        "expected_stop_event",
        "expected a host Stop event",
    ))
}

pub fn open_outbox(binding_path: &Path) -> RuntimeResult<Connection> {
    let db_path = outbox_path(binding_path);
    let conn = Connection::open(&db_path)?;
    conn.busy_timeout(Duration::from_secs(8))?;
    Ok(conn)
}

pub fn bind_outbox(
    conn: &Connection,
    binding: &TurnBinding,
    selection: &Value,
) -> RuntimeResult<()> {
    conn.execute_batch(
        "BEGIN IMMEDIATE;
         CREATE TABLE IF NOT EXISTS binding (value TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS updates (
             turn_id TEXT PRIMARY KEY,
             payload TEXT NOT NULL,
             state TEXT,
             delivery TEXT NOT NULL DEFAULT 'pending'
         );
         CREATE TABLE IF NOT EXISTS completion_request (comment TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS handoff (payload TEXT NOT NULL, armed INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS update_trace (
             turn_id TEXT PRIMARY KEY,
             selectors TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS update_authority (
             turn_id TEXT PRIMARY KEY,
             proof TEXT NOT NULL,
             attempted INTEGER NOT NULL DEFAULT 0
         );
         CREATE TABLE IF NOT EXISTS delivery_lock_recovery (
             event TEXT PRIMARY KEY,
             count INTEGER NOT NULL
         );",
    )?;
    let identity = canonical_str(&json!([selection, binding.core_value()]))?;
    let existing: Option<String> = conn
        .query_row("SELECT value FROM binding", [], |r| r.get(0))
        .optional()?;
    match existing {
        None => {
            conn.execute("INSERT INTO binding VALUES (?1)", params![identity])?;
        }
        Some(stored) if stored != identity => {
            conn.execute_batch("ROLLBACK")?;
            return Err(TurnRuntimeError::new(
                "outbox_binding_mismatch",
                "outbox belongs to a different claim or profile",
            ));
        }
        Some(_) => {}
    }
    conn.execute_batch("COMMIT")?;
    Ok(())
}

pub fn bind_outbox_generation(
    conn: &Connection,
    binding_path: &Path,
    authorized: Option<&TurnBinding>,
) -> RuntimeResult<()> {
    let table_exists: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='assignment_generation')",
            [],
            |r| r.get(0),
        )?;
    if !table_exists && authorized.is_none() {
        return Ok(());
    }
    let current = read_binding(binding_path, true)?;
    let fingerprint = canonical_str(&current.full_value())?;
    conn.execute_batch(
        "BEGIN IMMEDIATE;
         CREATE TABLE IF NOT EXISTS assignment_generation (binding TEXT NOT NULL);",
    )?;
    let row: Option<String> = conn
        .query_row("SELECT binding FROM assignment_generation", [], |r| {
            r.get(0)
        })
        .optional()?;
    if authorized.is_some_and(|auth| auth != &current)
        || row.as_deref().is_some_and(|r| r != fingerprint)
    {
        conn.execute_batch("ROLLBACK")?;
        return Err(TurnRuntimeError::new(
            "outbox_generation_mismatch",
            "outbox generation differs from the authorized assignment",
        ));
    }
    if row.is_none() {
        conn.execute(
            "INSERT INTO assignment_generation VALUES (?1)",
            params![fingerprint],
        )?;
    }
    conn.execute_batch("COMMIT")?;
    Ok(())
}

pub fn record_agy_stop(conn: &Connection, status: &str) -> RuntimeResult<()> {
    conn.execute(
        "CREATE TABLE IF NOT EXISTS agy_stop_gate (
             singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
             status TEXT NOT NULL
         )",
        [],
    )?;
    conn.execute(
        "INSERT INTO agy_stop_gate VALUES (1, ?1)
         ON CONFLICT(singleton) DO UPDATE SET status=excluded.status WHERE excluded.status='held'",
        params![status],
    )?;
    Ok(())
}

pub fn agy_can_deliver(conn: &Connection) -> RuntimeResult<bool> {
    let present: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='agy_stop_gate')",
        [],
        |r| r.get(0),
    )?;
    if !present {
        return Ok(true);
    }
    let status: Option<String> = conn
        .query_row("SELECT status FROM agy_stop_gate", [], |r| r.get(0))
        .optional()?;
    Ok(status.as_deref() == Some("exited"))
}

pub fn accept_agy_exit(conn: &Connection) -> RuntimeResult<()> {
    let present: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='agy_stop_gate')",
        [],
        |r| r.get(0),
    )?;
    if !present {
        return Err(TurnRuntimeError::new(
            "agy_stop_unconfirmed",
            "Antigravity held because its terminal Stop or continuation is unconfirmed",
        ));
    }
    let updated = conn.execute(
        "UPDATE agy_stop_gate SET status='exited' WHERE status='awaiting_exit'",
        [],
    )?;
    if updated != 1 {
        return Err(TurnRuntimeError::new(
            "agy_stop_unconfirmed",
            "Antigravity held because its terminal Stop or continuation is unconfirmed",
        ));
    }
    Ok(())
}

pub fn verify_agy_exit(
    binding_path: &Path,
    env_map: &HashMap<String, String>,
) -> RuntimeResult<()> {
    let receipt = read_private_json_object(&exit_receipt_path(binding_path), 16 * 1024)?;
    let bound = read_binding(binding_path, true)?;
    let ppid = unsafe { libc::getppid() } as u64;
    let pid = receipt.get("pid").and_then(Value::as_u64).unwrap_or(0) as u32;
    if env_map.get(HOST_ENV).map(String::as_str) != Some("agy")
        || receipt.get("supervisor_pid").and_then(Value::as_u64) != Some(ppid)
        || receipt.get("binding") != Some(&bound.full_value())
        || receipt.get("state").and_then(Value::as_str) != Some("review_required")
        || receipt.get("exit_status").and_then(Value::as_i64) != Some(0)
        || process_start(pid).as_deref() != Some("")
    {
        return Err(TurnRuntimeError::new(
            "unverified_agy_exit",
            "Antigravity Stop requires a verified clean supervisor exit",
        ));
    }
    Ok(())
}

pub fn request_completion(conn: &Connection, comment: &str) -> RuntimeResult<()> {
    conn.execute_batch("BEGIN IMMEDIATE;")?;
    let has_handoff: bool =
        conn.query_row("SELECT EXISTS(SELECT 1 FROM handoff)", [], |r| r.get(0))?;
    if has_handoff {
        conn.execute_batch("ROLLBACK")?;
        return Err(TurnRuntimeError::new(
            "handoff_conflict",
            "completion and detached handoff cannot share a claim",
        ));
    }
    let has_state: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM updates WHERE state IS NOT NULL)",
        [],
        |r| r.get(0),
    )?;
    if has_state {
        conn.execute_batch("ROLLBACK")?;
        return Err(TurnRuntimeError::new(
            "state_conflict",
            "a state transition was already recorded for this binding",
        ));
    }
    let existing: Option<String> = conn
        .query_row("SELECT comment FROM completion_request", [], |r| r.get(0))
        .optional()?;
    match existing {
        None => {
            conn.execute(
                "INSERT INTO completion_request VALUES (?1)",
                params![comment],
            )?;
        }
        Some(prev) if prev != comment => {
            conn.execute_batch("ROLLBACK")?;
            return Err(TurnRuntimeError::new(
                "completion_conflict",
                "a different completion is already prepared for this binding",
            ));
        }
        Some(_) => {}
    }
    conn.execute_batch("COMMIT")?;
    Ok(())
}

pub fn enqueue_turn(
    conn: &Connection,
    binding: &TurnBinding,
    host: &str,
    turn_id: &str,
    env_map: &HashMap<String, String>,
    proof: Option<&DeliveryProof>,
) -> RuntimeResult<()> {
    let mut comment = env_map
        .get("TIXOLOGY_TURN_COMMENT")
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| format!("{host} turn finished."));
    let mut state: Option<String> = None;

    conn.execute_batch("BEGIN IMMEDIATE;")?;
    let exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM updates WHERE turn_id = ?1)",
        params![turn_id],
        |r| r.get(0),
    )?;
    if exists {
        conn.execute_batch("COMMIT")?;
        return Ok(());
    }
    let prepared: Option<String> = conn
        .query_row("SELECT comment FROM completion_request", [], |r| r.get(0))
        .optional()?;
    if let Some(comp) = prepared {
        comment = comp;
        state = Some("completed".to_string());
        conn.execute("DELETE FROM completion_request", [])?;
    } else {
        let has_state: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM updates WHERE state IS NOT NULL)",
            [],
            |r| r.get(0),
        )?;
        if !has_state {
            state = env_map
                .get("TIXOLOGY_TURN_STATE")
                .filter(|s| !s.is_empty())
                .cloned();
        }
    }
    let mut payload = json!({
        "project": binding.project,
        "ticket": binding.ticket,
        "claim": binding.claim,
        "turn_id": turn_id,
        "comment": comment,
    });
    if let Some(ref st) = state {
        payload["state"] = json!(st);
        if let Some(rev_str) = env_map.get("TIXOLOGY_TURN_REVISION") {
            let rev: u64 = rev_str.parse().map_err(|_| {
                TurnRuntimeError::new(
                    "invalid_revision",
                    "TIXOLOGY_TURN_REVISION must be positive",
                )
            })?;
            if rev < 1 {
                conn.execute_batch("ROLLBACK")?;
                return Err(TurnRuntimeError::new(
                    "invalid_revision",
                    "TIXOLOGY_TURN_REVISION must be positive",
                ));
            }
            payload["revision"] = json!(rev);
        }
    }
    conn.execute(
        "INSERT INTO updates (turn_id, payload, state) VALUES (?1, ?2, ?3)",
        params![turn_id, serde_json::to_string(&payload)?, state],
    )?;
    if let Some(p) = proof {
        let proof_json = canonical_str(&serde_json::to_value(p)?)?;
        conn.execute(
            "INSERT INTO update_authority (turn_id, proof) VALUES (?1, ?2)",
            params![turn_id, proof_json],
        )?;
    }
    conn.execute_batch("COMMIT")?;
    Ok(())
}

fn record_lock_event(conn: &Connection, event: &str) {
    let _ = conn.execute(
        "INSERT INTO delivery_lock_recovery (event, count) VALUES (?1, 1)
         ON CONFLICT(event) DO UPDATE SET count = count + 1",
        params![event],
    );
}

pub fn deliver_pending(
    conn: &Connection,
    binding_path: &Path,
    env_map: &HashMap<String, String>,
    deadline: Instant,
) -> RuntimeResult<u8> {
    let lock_file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(lock_path(binding_path))?;
    let mut contended = false;
    let mut delay = Duration::from_millis(25);
    loop {
        match flock_exclusive_timeout(&lock_file, Duration::from_millis(0)) {
            Ok(()) => {
                if contended {
                    record_lock_event(conn, "recovered");
                }
                break;
            }
            Err(_) => {
                if !contended {
                    record_lock_event(conn, "contended");
                    contended = true;
                }
                let now = Instant::now();
                if now >= deadline {
                    record_lock_event(conn, "exhausted");
                    eprintln!("Another hook is delivering. This update is pending.");
                    return Ok(1);
                }
                thread::sleep(delay.min(deadline - now));
                delay = (delay * 2).min(Duration::from_millis(200));
            }
        }
    }

    type PendingUpdateRow = (String, String, Option<String>, Option<String>, i64);
    let binary = tix_binary(env_map)?;
    let mut rejected = false;
    loop {
        let row: Option<PendingUpdateRow> = conn
            .query_row(
                "SELECT updates.turn_id, payload, state, proof, COALESCE(attempted, 0)
                 FROM updates
                 LEFT JOIN update_authority ON updates.turn_id = update_authority.turn_id
                 WHERE delivery = 'pending'
                 ORDER BY updates.rowid
                 LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        let Some((turn_id, payload, state, encoded_proof, attempted)) = row else {
            return Ok(u8::from(rejected));
        };
        if let Some(ref proof_raw) = encoded_proof {
            let proof: DeliveryProof = serde_json::from_str(proof_raw)?;
            let check_dl = deadline.min(recovery_deadline(3000, env_map));
            if let Err(err) = verify_current(&proof, binding_path, env_map, check_dl, false) {
                if err.code == "stale_assignment" {
                    let _ = attempted;
                    conn.execute(
                        "UPDATE updates SET delivery = 'rejected' WHERE turn_id = ?1",
                        params![turn_id],
                    )?;
                    rejected = true;
                    eprintln!("tix rejected a turn update: {err}.");
                    continue;
                }
                eprintln!("Signed assignment check unavailable. Tix turn update remains pending.");
                return Ok(1);
            }
            if attempted == 0 {
                conn.execute(
                    "UPDATE update_authority SET attempted = 1 WHERE turn_id = ?1",
                    params![turn_id],
                )?;
            }
        }
        let Ok((cmd_env, _rem)) = recovery_env(deadline, env_map) else {
            eprintln!("tix turn update remains pending. Run the hook with retry.");
            return Ok(1);
        };
        let mut cmd = Command::new(&binary);
        cmd.args(["turn-update", "--stdin"])
            .envs(&cmd_env)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(ws) = workspace_directory(env_map)? {
            cmd.current_dir(ws);
        }
        let status_code = cmd.spawn().and_then(|mut child| {
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(payload.as_bytes())?;
            }
            child.wait()
        });
        let delivery = match status_code.ok().and_then(|s| s.code()) {
            Some(0) => "accepted",
            Some(1 | 2) => {
                rejected = true;
                eprintln!("tix rejected a turn update. Run the hook with status.");
                "rejected"
            }
            _ => {
                eprintln!("tix turn update remains pending. Run the hook with retry.");
                return Ok(1);
            }
        };
        conn.execute(
            "UPDATE updates SET delivery = ?1 WHERE turn_id = ?2",
            params![delivery, turn_id],
        )?;
        if delivery == "accepted" && state.as_deref() == Some("completed") {
            let _ = Command::new(&binary)
                .args(["credentials", "gc"])
                .envs(env_map)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

pub fn notify_comments(
    conn: &Connection,
    binding: &TurnBinding,
    event: &Value,
    env_map: &HashMap<String, String>,
    deadline: Instant,
) -> RuntimeResult<Value> {
    conn.execute_batch(
        "BEGIN IMMEDIATE;
         CREATE TABLE IF NOT EXISTS comment_feed (cursor INTEGER, checked REAL);",
    )?;
    let row: Option<(i64, f64)> = conn
        .query_row("SELECT cursor, checked FROM comment_feed", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?;
    let (after, checked) = row.unwrap_or((0, 0.0));
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0);
    if now - checked >= 0.0 && now - checked < 3.0 {
        conn.execute_batch("COMMIT")?;
        return Ok(json!({}));
    }
    let binary = tix_binary(env_map)?;
    let (cmd_env, _rem) = recovery_env(deadline, env_map)?;
    let mut cmd = Command::new(&binary);
    cmd.args([
        "comments",
        &binding.ticket,
        "--after",
        &after.to_string(),
        "--project",
        &binding.project,
    ])
    .envs(&cmd_env)
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    if let Some(ws) = workspace_directory(env_map)? {
        cmd.current_dir(ws);
    }
    let output = match cmd.output() {
        Ok(o) => o,
        Err(_) => {
            conn.execute_batch("COMMIT")?;
            return Ok(json!({}));
        }
    };
    if output.status.code() == Some(3) {
        conn.execute_batch("COMMIT")?;
        return Ok(json!({}));
    }
    if !output.status.success() {
        conn.execute_batch("ROLLBACK")?;
        return Err(TurnRuntimeError::new(
            "comments_failed",
            "could not check ticket comments",
        ));
    }
    let page: Value = serde_json::from_slice(&output.stdout)?;
    let cursor = page
        .get("cursor")
        .and_then(Value::as_i64)
        .filter(|&c| c >= after)
        .ok_or_else(|| TurnRuntimeError::new("invalid_cursor", "invalid comment cursor"))?;
    conn.execute("DELETE FROM comment_feed", [])?;
    conn.execute(
        "INSERT INTO comment_feed VALUES (?1, ?2)",
        params![cursor, now],
    )?;
    conn.execute_batch("COMMIT")?;
    let count = page
        .get("updates")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter(|u| u.get("kind").and_then(Value::as_str) == Some("comment"))
                .count()
        })
        .unwrap_or(0);
    if count == 0 {
        return Ok(json!({}));
    }
    let notice = format!(
        "{count} new informational comment(s) on this ticket. Read them with tix comments {} --after {after}.",
        binding.ticket
    );
    if event.get("hookEventName").and_then(Value::as_str) == Some("PreInvocation") {
        Ok(json!({ "injectSteps": [{ "systemMessage": { "systemMessage": notice } }] }))
    } else {
        Ok(json!({
            "hookSpecificOutput": {
                "hookEventName": "PostToolUse",
                "additionalContext": notice,
            }
        }))
    }
}

pub fn prepare_handoff(
    binding_path: &Path,
    binding: &TurnBinding,
    context: &Value,
    mode: &str,
    selector: Option<&str>,
    evidence: Option<&str>,
) -> RuntimeResult<String> {
    let is_submit = mode == "prepare-review-handoff";
    let field = if is_submit {
        "artifact_head"
    } else {
        "next_owner"
    };
    let sel = selector.unwrap_or("");
    let sel_ok = if is_submit {
        is_lower_hex_40(sel)
    } else {
        is_lower_hex_64(sel)
    };
    let ev = evidence.unwrap_or("").trim();
    if !sel_ok || ev.is_empty() {
        return Err(TurnRuntimeError::new(
            "invalid_handoff",
            "handoff requires an exact selector and non-empty evidence",
        ));
    }
    if ev.len() > 16_384 {
        return Err(TurnRuntimeError::new(
            "evidence_too_large",
            "handoff evidence exceeds the comment limit",
        ));
    }
    let revision = context
        .get("revision")
        .and_then(Value::as_u64)
        .filter(|&r| r >= 1)
        .ok_or_else(|| {
            TurnRuntimeError::new(
                "handoff_mismatch",
                "handoff context does not match the bound ticket revision",
            )
        })?;
    if context
        .get("task")
        .and_then(Value::as_object)
        .and_then(|t| t.get("id"))
        .and_then(Value::as_str)
        != Some(binding.ticket.as_str())
    {
        return Err(TurnRuntimeError::new(
            "handoff_mismatch",
            "handoff context does not match the bound ticket revision",
        ));
    }
    let mut payload = json!({
        "project": binding.project,
        "ticket": binding.ticket,
        "claim": binding.claim,
        "generation": binding.generation,
        "protocol": DETACHED_PROTOCOL,
        "action": if is_submit { "submit" } else { "hold" },
        "revision": revision,
        "evidence": ev,
    });
    payload[field] = json!(sel);
    let encoded = canonical_str(&payload)?;
    let op_id = hex::encode(Sha256::digest(encoded.as_bytes()));
    payload["operation_id"] = json!(op_id);
    let final_encoded = canonical_str(&payload)?;

    let conn = open_outbox(binding_path)?;
    conn.execute_batch(
        "BEGIN IMMEDIATE;
         CREATE TABLE IF NOT EXISTS updates (turn_id TEXT PRIMARY KEY, payload TEXT NOT NULL, state TEXT, delivery TEXT NOT NULL DEFAULT 'pending');
         CREATE TABLE IF NOT EXISTS completion_request (comment TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS handoff (payload TEXT NOT NULL, armed INTEGER NOT NULL);",
    )?;
    let has_comp: bool =
        conn.query_row("SELECT EXISTS(SELECT 1 FROM completion_request)", [], |r| {
            r.get(0)
        })?;
    let has_state: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM updates WHERE state IS NOT NULL)",
        [],
        |r| r.get(0),
    )?;
    if has_comp || has_state {
        conn.execute_batch("ROLLBACK")?;
        return Err(TurnRuntimeError::new(
            "handoff_conflict",
            "completion and detached handoff cannot share a claim",
        ));
    }
    let row: Option<(String, i64)> = conn
        .query_row("SELECT payload, armed FROM handoff", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?;
    match row {
        None => {
            conn.execute("INSERT INTO handoff VALUES (?1, 0)", params![final_encoded])?;
        }
        Some((existing, _)) if existing != final_encoded => {
            conn.execute_batch("ROLLBACK")?;
            return Err(TurnRuntimeError::new(
                "handoff_conflict",
                "a different detached handoff is already prepared",
            ));
        }
        Some(_) => {}
    }
    conn.execute_batch("COMMIT")?;
    Ok(op_id)
}

pub fn prepare_checkpoint_notes(
    binding_path: &Path,
    proof: &DeliveryProof,
    notes: &Value,
) -> RuntimeResult<()> {
    let policy =
        read_private_json_object(&binding_path.with_file_name(STOP_POLICY_FILE), 16 * 1024)?;
    if policy.get("binding") != Some(&proof.binding.full_value())
        || policy.get("revision").and_then(Value::as_u64) != Some(proof.revision)
    {
        return Err(TurnRuntimeError::new(
            "checkpoint_mismatch",
            "checkpoint notes differ from the authorized assignment",
        ));
    }
    let required = [
        "accepted_work",
        "remaining_objectives",
        "tests",
        "evidence",
        "blockers",
        "ontology",
        "next_action",
    ];
    let obj = notes.as_object().ok_or_else(|| {
        TurnRuntimeError::new("invalid_notes", "checkpoint notes must be a JSON object")
    })?;
    if obj.len() != required.len()
        || !required.iter().all(|k| {
            obj.get(*k)
                .and_then(Value::as_str)
                .is_some_and(|s| s.len() <= 512)
        })
        || ["accepted_work", "remaining_objectives", "next_action"]
            .iter()
            .any(|k| {
                obj.get(*k)
                    .and_then(Value::as_str)
                    .is_none_or(|s| s.trim().is_empty())
            })
    {
        return Err(TurnRuntimeError::new(
            "invalid_notes",
            "provide bounded checkpoint notes for accepted work, remaining objectives and next action",
        ));
    }
    let head = policy
        .get("original")
        .and_then(|o| o.get("head"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let body = json!({
        "attempt": proof.attempt,
        "head": head,
        "notes": notes,
    });
    write_private_exclusive(
        &binding_path.with_file_name(STOP_NOTES_FILE),
        canonical_str(&body)?.as_bytes(),
    )
}

pub fn canonical_str(value: &Value) -> RuntimeResult<String> {
    let bytes = tixology_turn_policy::canonical_json_bytes(value)
        .or_else(|_| serde_json::to_vec(value).map_err(TurnRuntimeError::from))?;
    String::from_utf8(bytes)
        .map_err(|_| TurnRuntimeError::new("serialization_error", "invalid UTF-8 JSON"))
}

pub struct TurnUpdateRequest<'a> {
    pub mode: &'a str,
    pub comment: Option<&'a str>,
    pub evidence: Option<&'a str>,
    pub assigned_hook: bool,
    pub stdin_bytes: &'a [u8],
}

/// Execute any of the 12 `turn-update` modes matching `turn-update.py`.
pub fn run_turn_update(
    req: &TurnUpdateRequest<'_>,
    env_map: &mut HashMap<String, String>,
    mapping: &HarnessMapping,
) -> RuntimeResult<(String, u8)> {
    let deadline = if req.mode == "comments" {
        recovery_deadline(4000, env_map)
    } else {
        recovery_deadline(15_000, env_map)
    };
    let mut activation: Option<Value> = None;
    let mut authorized: Option<TurnBinding> = None;
    let mut proof: Option<DeliveryProof> = None;
    let mut event_opt: Option<Value> = None;

    if req.assigned_hook {
        if !matches!(req.mode, "stop" | "comments") {
            return Err(TurnRuntimeError::with_exit(
                "invalid_args",
                "assigned hook must be stop or comments",
                2,
            ));
        }
        if env_map.get(ACTIVATION_ENV).is_none_or(String::is_empty) {
            return Ok(("{}".to_string(), 0));
        }
        let evt: Value = serde_json::from_slice(req.stdin_bytes)?;
        let ws = event_workspace(&evt, env_map)?;
        let Some(act) = load_activation(env_map, false, ws.as_deref())? else {
            return Ok(("{}".to_string(), 0));
        };
        if req.mode == "stop" {
            let is_opencode_evt = evt.get("opencode_message_id").is_some();
            if is_opencode_evt != (act.get("host").and_then(Value::as_str) == Some("opencode")) {
                return Err(TurnRuntimeError::new(
                    "host_mismatch",
                    "Stop event host differs from the authorized assignment",
                ));
            }
            validate_local(&act, &evt, env_map, mapping, false, false, false)?;
            let p = delivery_proof(&act)?;
            authorized = Some(p.binding.clone());
            proof = Some(p);
        } else {
            match authorize(&act, &evt, env_map, mapping, Some(deadline), false, false) {
                Ok(b) => authorized = Some(b),
                Err(_) => return Ok(("{}".to_string(), 0)),
            }
        }
        activation = Some(act);
        event_opt = Some(evt);
    }

    if req.mode == "prepare-checkpoint" {
        let Some(act) = load_activation(env_map, false, None)? else {
            return Err(TurnRuntimeError::new(
                "missing_activation",
                "checkpoint requires an assigned supervised host",
            ));
        };
        let bp = PathBuf::from(
            act.get("binding_path")
                .and_then(Value::as_str)
                .unwrap_or(""),
        );
        let p = delivery_proof(&act)?;
        verify_current(&p, &bp, env_map, recovery_deadline(15_000, env_map), false)?;
        if req.stdin_bytes.len() > 8192 {
            return Err(TurnRuntimeError::new(
                "notes_too_large",
                "checkpoint notes exceed 8 KiB",
            ));
        }
        let notes: Value = serde_json::from_slice(req.stdin_bytes)?;
        prepare_checkpoint_notes(&bp, &p, &notes)?;
        return Ok((json!({ "prepared": true }).to_string(), 0));
    }

    let Some(selected) = env_map.get("TIXOLOGY_TURN_BINDING").cloned() else {
        if matches!(req.mode, "stop" | "comments") {
            return Ok(("{}".to_string(), 0));
        }
        return Err(TurnRuntimeError::new(
            "missing_binding",
            "set TIXOLOGY_TURN_BINDING",
        ));
    };
    let binding_path = PathBuf::from(&selected);
    if !binding_path.is_absolute() {
        return Err(TurnRuntimeError::new(
            "non_absolute_binding",
            "TIXOLOGY_TURN_BINDING must be an absolute path",
        ));
    }
    let agy_deferred = req.mode == "stop"
        && activation
            .as_ref()
            .is_some_and(|a| a.get("host").and_then(Value::as_str) == Some("agy"))
        && binding_path.with_file_name(STOP_POLICY_FILE).exists();
    if req.mode == "confirm-agy-exit" {
        verify_agy_exit(&binding_path, env_map)?;
    }

    let turn = if req.mode == "stop" {
        require_startup(env_map)?;
        let evt = match event_opt {
            Some(e) => e,
            None => serde_json::from_slice(req.stdin_bytes)?,
        };
        let t = host_turn(&evt, activation.is_some())?;
        if t.is_none() {
            if agy_deferred
                && (evt.get("fullyIdle").and_then(Value::as_bool) == Some(true)
                    || evt.get("continuationActive").and_then(Value::as_bool) == Some(true))
            {
                let conn = open_outbox(&binding_path)?;
                record_agy_stop(&conn, "held")?;
            }
            return Ok(("{}".to_string(), 0));
        }
        event_opt = Some(evt);
        t
    } else {
        None
    };

    if let Some(ref auth) = authorized
        && read_binding(&binding_path, true)? != *auth
    {
        return Err(TurnRuntimeError::new(
            "binding_changed",
            "assignment binding changed before the host action",
        ));
    }
    let binding = if let Some(ref auth) = authorized {
        auth.clone()
    } else {
        read_binding(
            &binding_path,
            matches!(req.mode, "review-ready" | "review-status"),
        )?
    };
    let selection = if let Some(ref act) = activation {
        act.get("selection").cloned().ok_or_else(|| {
            TurnRuntimeError::new("missing_selection", "activation missing selection")
        })?
    } else {
        identity_selection(
            Some(&binding.project),
            env_map,
            if req.mode == "comments" {
                Some(deadline)
            } else {
                None
            },
        )?
    };

    let conn = open_outbox(&binding_path)?;
    bind_outbox(&conn, &binding, &selection)?;
    if matches!(req.mode, "stop" | "comments" | "retry") {
        bind_outbox_generation(&conn, &binding_path, authorized.as_ref())?;
    }

    match req.mode {
        "comments" => {
            let evt = match event_opt {
                Some(e) => e,
                None => serde_json::from_slice(req.stdin_bytes)?,
            };
            let out = notify_comments(&conn, &binding, &evt, env_map, deadline)?;
            Ok((out.to_string(), 0))
        }
        "prepare-review-handoff" | "prepare-hold-handoff" => {
            if env_map.get(DETACHED_ENABLED_ENV).map(String::as_str) != Some("1") {
                return Err(TurnRuntimeError::new(
                    "detached_required",
                    "detached handoff requires a supervised worker",
                ));
            }
            let ctx_path = env_map
                .get(CONTEXT_ENV)
                .ok_or_else(|| TurnRuntimeError::new("missing_context", "missing claim context"))?;
            let ctx: Value = serde_json::from_slice(&fs::read(ctx_path)?)?;
            if req.mode == "prepare-review-handoff" {
                check_bound_handoff(&binding_path, env_map, req.comment, None)?;
            }
            let op_id = prepare_handoff(
                &binding_path,
                &read_binding(&binding_path, true)?,
                &ctx,
                req.mode,
                req.comment,
                req.evidence,
            )?;
            Ok((
                json!({ "prepared": true, "operation_id": op_id }).to_string(),
                0,
            ))
        }
        "prepare-completion" => {
            let comment = req
                .comment
                .filter(|c| !c.trim().is_empty())
                .ok_or_else(|| {
                    TurnRuntimeError::new(
                        "missing_comment",
                        "prepare-completion requires a non-empty comment",
                    )
                })?;
            check_bound_handoff(&binding_path, env_map, None, None)?;
            request_completion(&conn, comment)?;
            Ok(("{}".to_string(), 0))
        }
        "recovery-status" => {
            let mut counts: HashMap<String, i64> = HashMap::new();
            let mut stmt = conn.prepare("SELECT event, count FROM delivery_lock_recovery")?;
            let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
            for row in rows {
                let (ev, c) = row?;
                counts.insert(ev, c);
            }
            let mut out = serde_json::Map::new();
            for ev in DELIVERY_LOCK_EVENTS {
                out.insert(
                    (*ev).to_string(),
                    json!(counts.get(*ev).copied().unwrap_or(0)),
                );
            }
            Ok((
                json!({ "delivery_lock": Value::Object(out) }).to_string(),
                0,
            ))
        }
        "status" => {
            let mut stmt =
                conn.prepare("SELECT turn_id, state, delivery FROM updates ORDER BY rowid")?;
            let rows = stmt.query_map([], |r| {
                Ok(json!({
                    "turn_id": r.get::<_, String>(0)?,
                    "state": r.get::<_, Option<String>>(1)?,
                    "delivery": r.get::<_, String>(2)?,
                }))
            })?;
            let list: Vec<Value> = rows.collect::<Result<_, _>>()?;
            Ok((Value::Array(list).to_string(), 0))
        }
        "review-status" => {
            let turn_id = req.comment.unwrap_or("");
            let valid = turn_id
                .strip_prefix("review-ready:")
                .is_some_and(is_lower_hex_64);
            if !valid {
                return Err(TurnRuntimeError::new(
                    "invalid_review_turn",
                    "review-status requires a readiness turn ID",
                ));
            }
            let binary = tix_binary(env_map)?;
            let route = format!("/tasks/{}/review-readiness/{turn_id}", binding.ticket);
            let output = Command::new(&binary)
                .args(["request", "GET", &route, "--project", &binding.project])
                .envs(env_map)
                .output()?;
            if !output.status.success() {
                return Err(TurnRuntimeError::new(
                    "review_status_failed",
                    "failed to read review readiness status",
                ));
            }
            let status: Value = serde_json::from_slice(&output.stdout)?;
            Ok((status.to_string(), 0))
        }
        "stop" => {
            let has_comp: bool =
                conn.query_row("SELECT EXISTS(SELECT 1 FROM completion_request)", [], |r| {
                    r.get(0)
                })?;
            if has_comp {
                check_bound_handoff(&binding_path, env_map, None, None)?;
            }
            if agy_deferred {
                record_agy_stop(&conn, "awaiting_exit")?;
            }
            let (host, turn_id) = turn.unwrap();
            enqueue_turn(&conn, &binding, host, &turn_id, env_map, proof.as_ref())?;
            if agy_deferred {
                return Ok(("{}".to_string(), 0));
            }
            let code = deliver_pending(&conn, &binding_path, env_map, deadline)?;
            Ok((
                if code == 0 {
                    "{}".to_string()
                } else {
                    String::new()
                },
                code,
            ))
        }
        "confirm-agy-exit" => {
            accept_agy_exit(&conn)?;
            if !agy_can_deliver(&conn)? {
                return Err(TurnRuntimeError::new(
                    "agy_stop_unconfirmed",
                    "Antigravity Stop is awaiting a verified clean exit",
                ));
            }
            let code = deliver_pending(&conn, &binding_path, env_map, deadline)?;
            Ok((String::new(), code))
        }
        "retry" => {
            if !agy_can_deliver(&conn)? {
                return Err(TurnRuntimeError::new(
                    "agy_stop_unconfirmed",
                    "Antigravity Stop is awaiting a verified clean exit",
                ));
            }
            let code = deliver_pending(&conn, &binding_path, env_map, deadline)?;
            Ok((String::new(), code))
        }
        "review-ready" => {
            if env_map.get(DETACHED_ENABLED_ENV).map(String::as_str) == Some("1") {
                let ctx_path = env_map.get(CONTEXT_ENV).ok_or_else(|| {
                    TurnRuntimeError::new("missing_context", "missing claim context")
                })?;
                let ctx: Value = serde_json::from_slice(&fs::read(ctx_path)?)?;
                check_bound_handoff(&binding_path, env_map, req.comment, None)?;
                let op_id = prepare_handoff(
                    &binding_path,
                    &read_binding(&binding_path, true)?,
                    &ctx,
                    "prepare-review-handoff",
                    req.comment,
                    req.evidence,
                )?;
                return Ok((
                    json!({ "prepared": true, "operation_id": op_id }).to_string(),
                    0,
                ));
            }
            let artifact = req.comment.unwrap_or("");
            let evidence = req.evidence.unwrap_or("").trim();
            if !is_lower_hex_40(artifact) || evidence.is_empty() {
                return Err(TurnRuntimeError::new(
                    "invalid_review_ready",
                    "review-ready requires a full Git SHA and verification evidence",
                ));
            }
            let generation = binding.generation.as_deref().unwrap_or("");
            if !is_lower_hex_64(generation) {
                return Err(TurnRuntimeError::new(
                    "missing_generation",
                    "review-ready requires a generation-bound claim",
                ));
            }
            let ctx_path = env_map
                .get(CONTEXT_ENV)
                .ok_or_else(|| TurnRuntimeError::new("missing_context", "missing claim context"))?;
            let ctx: Value = serde_json::from_slice(&fs::read(ctx_path)?)?;
            let rev = ctx
                .get("revision")
                .and_then(Value::as_u64)
                .ok_or_else(|| TurnRuntimeError::new("missing_revision", "missing revision"))?;
            let comment = format!(
                "READY FOR REVIEW\nReady for independent implementation review\n{artifact}\n\
                 Claim generation: {generation}\nTicket revision: {rev}\n{evidence}"
            );
            let turn_id = format!(
                "review-ready:{}",
                hex::encode(Sha256::digest(comment.as_bytes()))
            );
            let payload = json!({
                "project": binding.project,
                "ticket": binding.ticket,
                "claim": binding.claim,
                "turn_id": turn_id,
                "state": "in_progress",
                "comment": comment,
                "revision": rev,
                "review_ready": {
                    "artifact_head": artifact,
                    "generation": generation,
                }
            });
            let binary = tix_binary(env_map)?;
            let mut child = Command::new(&binary)
                .args(["turn-update", "--stdin", "--project", &binding.project])
                .envs(env_map)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(serde_json::to_string(&payload)?.as_bytes())?;
            }
            let output = child.wait_with_output()?;
            if !output.status.success() {
                return Err(TurnRuntimeError::new(
                    "review_ready_failed",
                    "failed to publish review readiness",
                ));
            }
            let receipt: Value = serde_json::from_slice(&output.stdout)?;
            Ok((receipt.to_string(), 0))
        }
        other => Err(TurnRuntimeError::with_exit(
            "invalid_mode",
            format!("unsupported turn-update mode: {other}"),
            2,
        )),
    }
}
