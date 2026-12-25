//! Durable SQLite outbox for `Stop`, comments notification, handoff preparation,
//! review readiness, completion requests, and Antigravity exit gating.
//!
//! Uses the exact same SQLite schema as `integrations/agent-turn/scripts/turn-update.py`
//! so Python and Rust invocations interoperate on the same outbox database.

use std::{
    collections::HashMap,
    fs::{self, OpenOptions},
    io::{BufRead, BufReader, Read},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        net::UnixStream,
    },
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_config_core::HarnessMapping;
use tixology_turn_policy::{
    execution_brief::{is_lower_hex_32, is_lower_hex_40, is_lower_hex_64},
    parse_unique_json, python_json_compact_ascii, python_json_dumps,
};

use crate::{
    RuntimeResult, TurnRuntimeError,
    assignment::{
        ACTIVATION_ENV, DeliveryProof, authorize, delivery_proof, event_workspace, load_activation,
        signed_read, validate_local, verify_current,
    },
    binding::{
        TurnBinding, identity_selection, process_start, read_binding, recovery_deadline,
        recovery_env, run_command_with_deadline, run_command_with_timeout, tix_binary,
        workspace_directory,
    },
    fs_private::{
        ensure_private_dir, flock_exclusive_timeout, read_private_json_object,
        write_private_exclusive,
    },
    intake::{CONTEXT_ENV, HOST_ENV, require_startup},
    path_policy_hook::check_bound_handoff,
};

pub const DELIVERY_LOCK_EVENTS: &[&str] = &["contended", "recovered", "exhausted"];
pub const DETACHED_ENABLED_ENV: &str = "TIXOLOGY_SUPERVISED_HANDOFF";
pub const DETACHED_PROTOCOL: &str = "detached-review-v1";
pub const RECOVERY_ATTEMPT_ENV: &str = "TIXOLOGY_REVIEW_RECOVERY_ATTEMPT";
pub const STOP_POLICY_FILE: &str = "stop-recovery.json";
pub const STOP_NOTES_FILE: &str = "stop-checkpoint-notes.json";
const STATUS_TOTAL_SECONDS: u64 = 25;
const STATUS_MAX_PAGES: usize = 1000;
const MAX_RECEIPT_PAGES: usize = 1000;
const TRACE_PREFIX: &str = "TIXOLOGY_TRACE_";
const TRACE_HOST_ENV: &str = "TIXOLOGY_TURN_TRACE_HOST";
const TRACE_PROJECT_ENV: &str = "TIXOLOGY_TURN_TRACE_PROJECT";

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
    // Pre-create with mode 0600 matching Python's os.umask(0o077).
    let _file = OpenOptions::new()
        .create(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&db_path)?;
    let conn = Connection::open(&db_path)?;
    conn.busy_timeout(Duration::from_secs(8))?;
    Ok(conn)
}

fn ensure_outbox_tables(conn: &Connection) -> RuntimeResult<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS binding (value TEXT NOT NULL);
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
    Ok(())
}

/// Bind outbox and return `Ok(Some(stored))` if an existing binding mismatches.
fn bind_outbox_checked(
    conn: &Connection,
    binding: &TurnBinding,
    selection: &Value,
) -> RuntimeResult<Option<String>> {
    conn.execute_batch("BEGIN IMMEDIATE;")?;
    if let Err(err) = ensure_outbox_tables(conn) {
        let _ = conn.execute_batch("ROLLBACK");
        return Err(err);
    }
    let expected_val = json!([selection, binding.core_value()]);
    let identity = python_json_dumps(&expected_val)?;
    let existing: Option<String> = conn
        .query_row("SELECT value FROM binding", [], |r| r.get(0))
        .optional()?;
    match existing {
        None => {
            conn.execute("INSERT INTO binding VALUES (?1)", params![identity])?;
        }
        Some(stored) => {
            let matches = stored == identity
                || parse_unique_json(&stored).ok().as_ref() == Some(&expected_val);
            if !matches {
                conn.execute_batch("ROLLBACK")?;
                return Ok(Some(stored));
            }
        }
    }
    conn.execute_batch("COMMIT")?;
    Ok(None)
}

pub fn bind_outbox(
    conn: &Connection,
    binding: &TurnBinding,
    selection: &Value,
) -> RuntimeResult<()> {
    if bind_outbox_checked(conn, binding, selection)?.is_some() {
        return Err(TurnRuntimeError::new(
            "outbox_binding_mismatch",
            "outbox belongs to a different claim or profile",
        ));
    }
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
    let expected_val = current.full_value();
    let fingerprint = python_json_dumps(&expected_val)?;
    conn.execute_batch(
        "BEGIN IMMEDIATE;
         CREATE TABLE IF NOT EXISTS assignment_generation (binding TEXT NOT NULL);",
    )?;
    let row: Option<String> = conn
        .query_row("SELECT binding FROM assignment_generation", [], |r| {
            r.get(0)
        })
        .optional()?;
    let row_matches = row.as_deref().is_none_or(|r| {
        r == fingerprint || parse_unique_json(r).ok().as_ref() == Some(&expected_val)
    });
    if authorized.is_some_and(|auth| auth != &current) || !row_matches {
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

fn verify_outbox_reconcile_status(
    conn: &Connection,
    binding_path: &Path,
    binding: &TurnBinding,
    selection: &Value,
    stored_raw: &str,
    env_map: &HashMap<String, String>,
) -> RuntimeResult<Value> {
    let mismatch = || {
        TurnRuntimeError::new(
            "outbox_binding_mismatch",
            "outbox belongs to a different claim or profile",
        )
    };
    let stored: Value = parse_unique_json(stored_raw).map_err(|_| mismatch())?;
    let Some(arr) = stored.as_array() else {
        return Err(mismatch());
    };
    if arr.len() != 2 {
        return Err(mismatch());
    }
    let old_selection = &arr[0];
    let old_binding = &arr[1];
    let sel_arr = selection.as_array().ok_or_else(mismatch)?;
    let old_sel_arr = old_selection.as_array().ok_or_else(mismatch)?;
    if sel_arr.first().and_then(Value::as_str) != Some("pointer")
        || sel_arr.len() < 4
        || old_binding != &binding.core_value()
        || old_sel_arr.len() != 2
        || old_sel_arr[0].as_str() != Some("profile")
        || old_sel_arr[1].as_str().is_none_or(|s| s.trim().is_empty())
    {
        return Err(mismatch());
    }
    let bound = read_binding(binding_path, true)?;
    let ticket_ok = !bound.ticket.is_empty()
        && bound.ticket.len() <= 128
        && bound
            .ticket
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if bound.core_value() != binding.core_value()
        || !ticket_ok
        || bound.origin.as_deref().is_none_or(str::is_empty)
        || bound.generation.as_deref().is_none_or(str::is_empty)
        || bound.signer.as_deref() != sel_arr[3].as_str()
        || env_map
            .get("TIXOLOGY_ORIGIN")
            .is_some_and(|v| Some(v.as_str()) != bound.origin.as_deref())
        || env_map
            .get("TIXOLOGY_PROJECT")
            .is_some_and(|v| v != &bound.project)
    {
        return Err(mismatch());
    }
    let origin = bound.origin.as_deref().unwrap();
    let signer = bound.signer.as_deref().unwrap();
    let generation = bound.generation.as_deref().unwrap();
    let total_deadline = Instant::now() + Duration::from_secs(STATUS_TOTAL_SECONDS);
    let binary = tix_binary(env_map)?;

    let verify_cmd = |args: &[&str]| -> RuntimeResult<String> {
        let dl = recovery_deadline(15_000, env_map).min(total_deadline);
        let (cmd_env, _rem) = recovery_env(dl, env_map)?;
        let mut cmd = Command::new(&binary);
        cmd.args(["--origin", origin, "--project", &bound.project])
            .args(args)
            .envs(&cmd_env);
        let output = run_command_with_deadline(&mut cmd, None, dl)?;
        if !output.status.success() {
            return Err(TurnRuntimeError::new(
                "reconcile_failed",
                "could not verify the retained outbox with the selected signer",
            ));
        }
        String::from_utf8(output.stdout).map_err(|_| {
            TurnRuntimeError::new("invalid_output", "signer command returned invalid UTF-8")
        })
    };

    let verify_generation = || -> RuntimeResult<()> {
        let current: Value = parse_unique_json(&verify_cmd(&["status", &bound.ticket])?)?;
        if current.get("id").and_then(Value::as_str) != Some(bound.ticket.as_str())
            || current.get("status").and_then(Value::as_str) != Some("claimed")
            || current.get("claimant").and_then(Value::as_str) != Some(signer)
            || current.get("generation").and_then(Value::as_str) != Some(generation)
        {
            return Err(mismatch());
        }
        Ok(())
    };

    conn.execute_batch("BEGIN;")?;
    let mut stmt =
        conn.prepare("SELECT turn_id, state, delivery, payload FROM updates ORDER BY rowid")?;
    let rows: Vec<(String, Option<String>, String, String)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
        .collect::<Result<_, _>>()?;
    drop(stmt);
    let has_comp: bool =
        conn.query_row("SELECT EXISTS(SELECT 1 FROM completion_request)", [], |r| {
            r.get(0)
        })?;
    let has_armed: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM handoff WHERE armed != 0)",
        [],
        |r| r.get(0),
    )?;
    if rows.is_empty() || has_comp || has_armed {
        let _ = conn.execute_batch("ROLLBACK");
        return Err(TurnRuntimeError::new(
            "ineligible_outbox",
            "retained outbox has no informational evidence or has a release intent",
        ));
    }
    let mut expected: HashMap<String, String> = HashMap::new();
    for (turn_id, state, delivery, encoded) in &rows {
        let payload: Value = parse_unique_json(encoded).map_err(|_| {
            TurnRuntimeError::new(
                "ineligible_outbox",
                "retained outbox has an ineligible turn update",
            )
        })?;
        let comment = req_str(&payload, "comment")?;
        let expected_payload = json!({
            "project": binding.project,
            "ticket": binding.ticket,
            "claim": binding.claim,
            "turn_id": turn_id,
            "comment": comment,
        });
        if state.is_some() || delivery != "accepted" || payload != expected_payload {
            let _ = conn.execute_batch("ROLLBACK");
            return Err(TurnRuntimeError::new(
                "ineligible_outbox",
                "retained outbox has an ineligible turn update",
            ));
        }
        expected.insert(turn_id.clone(), comment);
    }

    verify_cmd(&["session", "check"])?;
    if verify_cmd(&["pubkey"])?.trim() != signer {
        let _ = conn.execute_batch("ROLLBACK");
        return Err(mismatch());
    }
    verify_generation()?;
    let intake_route = format!("/tasks/{}/intake", bound.ticket);
    let intake: Value = parse_unique_json(&verify_cmd(&["request", "GET", &intake_route])?)?;
    if intake.get("project").and_then(Value::as_str) != Some(bound.project.as_str())
        || intake.get("ticket").and_then(Value::as_str) != Some(bound.ticket.as_str())
        || intake.get("claim_id").and_then(Value::as_str) != Some(bound.claim.as_str())
    {
        let _ = conn.execute_batch("ROLLBACK");
        return Err(mismatch());
    }

    let mut after: i64 = 0;
    for _ in 0..STATUS_MAX_PAGES {
        if expected.is_empty() {
            break;
        }
        let after_str = after.to_string();
        let page: Value = parse_unique_json(&verify_cmd(&[
            "comments",
            &bound.ticket,
            "--after",
            &after_str,
        ])?)?;
        let Some(updates) = page.get("updates").and_then(Value::as_array) else {
            let _ = conn.execute_batch("ROLLBACK");
            return Err(TurnRuntimeError::new(
                "reconcile_failed",
                "signed receipts do not match every retained turn update",
            ));
        };
        for receipt in updates {
            let Some(tid) = receipt.get("turn_id").and_then(Value::as_str) else {
                continue;
            };
            if let Some(expected_comment) = expected.get(tid)
                && receipt.get("kind").and_then(Value::as_str) == Some("turn_update")
                && receipt.get("task_id").and_then(Value::as_str) == Some(bound.ticket.as_str())
                && receipt.get("owner").and_then(Value::as_str) == Some(signer)
                && receipt.get("claim_id").and_then(Value::as_str) == Some(bound.claim.as_str())
                && receipt.get("state").is_some_and(Value::is_null)
                && receipt.get("review_ready").is_none()
                && receipt.get("comment").and_then(Value::as_str) == Some(expected_comment.as_str())
            {
                expected.remove(tid);
            }
        }
        if expected.is_empty() {
            break;
        }
        match page.get("next_cursor") {
            Some(Value::Null) | None => break,
            Some(Value::Number(n)) => {
                let Some(next) = n.as_i64() else {
                    break;
                };
                if next <= after || page.get("cursor").and_then(Value::as_i64) != Some(next) {
                    break;
                }
                after = next;
            }
            Some(_) => break,
        }
    }
    if !expected.is_empty() {
        let _ = conn.execute_batch("ROLLBACK");
        return Err(TurnRuntimeError::new(
            "reconcile_failed",
            "signed receipts do not match every retained turn update",
        ));
    }
    verify_generation()?;
    conn.execute_batch("COMMIT")?;
    let out: Vec<Value> = rows
        .into_iter()
        .map(|(turn_id, state, delivery, _)| {
            json!({
                "turn_id": turn_id,
                "state": state,
                "delivery": delivery,
            })
        })
        .collect();
    Ok(Value::Array(out))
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

fn checkout_fingerprint(workspace: &Path, original: Option<&Value>) -> RuntimeResult<Value> {
    let ws = fs::canonicalize(workspace)?;
    let run_git = |args: &[&str]| -> RuntimeResult<String> {
        let mut cmd = Command::new("git");
        cmd.args(["--no-optional-locks", "-c", "core.fsmonitor=false"])
            .args(args)
            .current_dir(&ws);
        for (k, _) in std::env::vars_os() {
            if k.to_string_lossy().starts_with("GIT_") {
                cmd.env_remove(k);
            }
        }
        cmd.env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_GRAFT_FILE", "/dev/null");
        let output = run_command_with_timeout(&mut cmd, None, Duration::from_secs(3))?;
        if !output.status.success() {
            return Err(TurnRuntimeError::new("git_failed", "git command failed"));
        }
        Ok(String::from_utf8_lossy(&output.stdout)
            .trim_end_matches('\n')
            .to_string())
    };
    let top = fs::canonicalize(run_git(&["rev-parse", "--show-toplevel"])?)?;
    if top != ws {
        return Err(TurnRuntimeError::new(
            "not_worktree_root",
            "Stop recovery requires the assigned Git worktree root",
        ));
    }
    let dirty = run_git(&[
        "status",
        "--porcelain=v1",
        "--untracked-files=all",
        "--ignored=matching",
        "--ignore-submodules=none",
    ])?;
    if !dirty.is_empty() {
        return Err(TurnRuntimeError::new(
            "dirty_checkout",
            "Stop recovery requires a clean checkout",
        ));
    }
    let branch = run_git(&["symbolic-ref", "HEAD"])?;
    let head = run_git(&["rev-parse", "--verify", "HEAD^{commit}"])?;
    if !branch.starts_with("refs/heads/") || !(is_lower_hex_40(&head) || is_lower_hex_64(&head)) {
        return Err(TurnRuntimeError::new(
            "invalid_branch",
            "Stop recovery requires an exact branch and commit",
        ));
    }
    let tree = run_git(&["rev-parse", "--verify", "HEAD^{tree}"])?;
    if let Some(orig) = original {
        let baseline = orig.get("head").and_then(Value::as_str).unwrap_or("");
        let orig_tree = orig.get("tree").and_then(Value::as_str).unwrap_or("");
        if !(is_lower_hex_40(baseline) || is_lower_hex_64(baseline)) || tree == orig_tree {
            return Err(TurnRuntimeError::new(
                "tree_unchanged",
                "Stop checkpoint did not advance the assigned tree",
            ));
        }
        run_git(&["merge-base", "--is-ancestor", baseline, &head])?;
    }
    let meta = fs::metadata(&ws)?;
    Ok(json!({
        "workspace": ws.to_string_lossy(),
        "device": meta.dev(),
        "inode": meta.ino(),
        "branch": branch,
        "head": head,
        "tree": tree,
    }))
}

fn stop_supervisor_freeze(
    conn: &Connection,
    binding_path: &Path,
    turn_id: &str,
    proof: &DeliveryProof,
    workspace: Option<PathBuf>,
) -> RuntimeResult<Option<String>> {
    let policy_path = binding_path.with_file_name(STOP_POLICY_FILE);
    let policy = match read_private_json_object(&policy_path, 16 * 1024) {
        Ok(p) => p,
        Err(err) if err.code == "io_error" && !policy_path.exists() => return Ok(None),
        Err(err) => return Err(err),
    };
    let expected_wf = match proof.workflow {
        Some(ref w) => serde_json::to_value(w)?,
        None => Value::Null,
    };
    if policy.get("binding") != Some(&proof.binding.full_value())
        || policy.get("revision").and_then(Value::as_u64) != Some(proof.revision)
        || policy.get("workflow").unwrap_or(&Value::Null) != &expected_wf
    {
        return Err(TurnRuntimeError::new(
            "checkpoint_mismatch",
            "Stop checkpoint differs from the authorized assignment",
        ));
    }
    let Some(original) = policy.get("original") else {
        return Ok(None);
    };
    let notes_path = binding_path.with_file_name(STOP_NOTES_FILE);
    let Ok(notes) = read_private_json_object(&notes_path, 16 * 1024) else {
        return Ok(None);
    };
    let Some(orig_ws_str) = original.get("workspace").and_then(Value::as_str) else {
        return Ok(None);
    };
    let root = PathBuf::from(orig_ws_str);
    if let Some(ws) = workspace
        && fs::canonicalize(&ws).ok().as_deref() != Some(root.as_path())
    {
        return Ok(None);
    }
    let Ok(work) = checkout_fingerprint(&root, Some(original)) else {
        return Ok(None);
    };
    if notes.get("attempt").and_then(Value::as_str) != Some(proof.attempt.as_str())
        || notes.get("head") != work.get("head")
        || work.get("head") == original.get("head")
        || ["workspace", "device", "inode", "branch"]
            .iter()
            .any(|k| work.get(*k) != original.get(*k))
    {
        return Ok(None);
    }
    let Some(notes_body) = notes.get("notes") else {
        return Ok(None);
    };
    let policy_sha = hex::encode(Sha256::digest(
        python_json_compact_ascii(&policy)?.as_bytes(),
    ));
    let checkpoint = json!({
        "turn_id": turn_id,
        "proof": serde_json::to_value(proof)?,
        "policy_sha256": policy_sha,
        "work": work,
        "notes": notes_body,
        "budget": { "restarts_used": 0, "restarts_limit": 1 },
    });
    let encoded_cp = python_json_compact_ascii(&checkpoint)?;
    let digest = hex::encode(Sha256::digest(encoded_cp.as_bytes()));
    conn.execute(
        "CREATE TABLE IF NOT EXISTS stop_checkpoints (
             turn_id TEXT PRIMARY KEY,
             checkpoint TEXT NOT NULL
         )",
        [],
    )?;
    conn.execute(
        "INSERT INTO stop_checkpoints VALUES (?1, ?2)",
        params![turn_id, encoded_cp],
    )?;
    Ok(Some(digest))
}

fn stop_supervisor_signed_receipt(
    proof: &DeliveryProof,
    payload: &Value,
    env_map: &HashMap<String, String>,
    deadline: Instant,
) -> RuntimeResult<bool> {
    let binding = &proof.binding;
    let turn_id = req_str(payload, "turn_id")?;
    let comment = req_str(payload, "comment")?;
    let expected_state = payload.get("state").cloned().unwrap_or(Value::Null);
    let mut cursor: i64 = 0;
    for _ in 0..MAX_RECEIPT_PAGES {
        let cursor_str = cursor.to_string();
        let page = signed_read(
            proof,
            env_map,
            deadline,
            &["comments", &binding.ticket, "--after", &cursor_str],
            None,
        )?;
        let updates = page
            .get("updates")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                TurnRuntimeError::new("invalid_receipt", "invalid signed turn receipt page")
            })?;
        for row in updates {
            let row_state = row.get("state").cloned().unwrap_or(Value::Null);
            if row.get("kind").and_then(Value::as_str) == Some("turn_update")
                && row.get("task_id").and_then(Value::as_str) == Some(binding.ticket.as_str())
                && row.get("claim_id").and_then(Value::as_str) == Some(binding.claim.as_str())
                && row.get("owner").and_then(Value::as_str) == binding.signer.as_deref()
                && row.get("turn_id").and_then(Value::as_str) == Some(turn_id.as_str())
                && row.get("comment").and_then(Value::as_str) == Some(comment.as_str())
                && row_state == expected_state
                && row.get("review_ready").is_none()
            {
                if let Some(expected_rev) = payload.get("revision")
                    && row.get("revision") != Some(expected_rev)
                {
                    return Err(TurnRuntimeError::new(
                        "receipt_revision_mismatch",
                        "signed turn receipt cannot prove the original revision",
                    ));
                }
                return Ok(true);
            }
        }
        match page.get("next_cursor") {
            Some(Value::Null) | None => return Ok(false),
            Some(Value::Number(n)) => {
                let after = n.as_i64().ok_or_else(|| {
                    TurnRuntimeError::new("invalid_cursor", "invalid signed turn receipt cursor")
                })?;
                if after <= cursor || page.get("cursor").and_then(Value::as_i64) != Some(after) {
                    return Err(TurnRuntimeError::new(
                        "invalid_cursor",
                        "invalid signed turn receipt cursor",
                    ));
                }
                cursor = after;
            }
            Some(_) => {
                return Err(TurnRuntimeError::new(
                    "invalid_cursor",
                    "invalid signed turn receipt cursor",
                ));
            }
        }
    }
    Err(TurnRuntimeError::new(
        "receipt_scan_limit",
        "signed turn receipt scan limit reached",
    ))
}

fn saved_trace_selectors(
    event: &Value,
    env_map: &HashMap<String, String>,
    binding: &TurnBinding,
) -> Option<Value> {
    let host = env_map.get(TRACE_HOST_ENV)?;
    let project = env_map.get(TRACE_PROJECT_ENV)?;
    if !matches!(host.as_str(), "codex" | "claude")
        || project != &binding.project
        || env_map.get("TIXOLOGY_TRACE_TICKET_ID").map(String::as_str)
            != Some(binding.ticket.as_str())
    {
        return None;
    }
    let session = event
        .get("session_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 128)?;
    let turn_field = if host == "codex" {
        "turn_id"
    } else {
        "prompt_id"
    };
    let turn = event
        .get(turn_field)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 128)?;
    let mut selectors = serde_json::Map::new();
    for key in [
        TRACE_PROJECT_ENV,
        TRACE_HOST_ENV,
        "TIXOLOGY_TRACE_RUN_ID",
        "TIXOLOGY_TRACE_PARENT_ID",
        "TIXOLOGY_TRACE_TICKET_ID",
        "TIXOLOGY_TRACE_CLAIM_ID",
        "TIXOLOGY_TRACE_REVISION",
        "TIXOLOGY_TRACE_PHASE",
    ] {
        if let Some(val) = env_map.get(key) {
            selectors.insert(key.to_string(), json!(val));
        }
    }
    selectors.insert(
        format!("{TRACE_PREFIX}SESSION_ID"),
        json!(hex::encode(Sha256::digest(
            format!("{host}:session_id:{session}").as_bytes(),
        ))),
    );
    selectors.insert(
        format!("{TRACE_PREFIX}TURN_ID"),
        json!(hex::encode(Sha256::digest(
            format!("{host}:{turn_field}:{turn}").as_bytes(),
        ))),
    );
    Some(Value::Object(selectors))
}

fn delivery_environment(
    base_env: &HashMap<String, String>,
    selectors_json: Option<&str>,
) -> HashMap<String, String> {
    let mut env: HashMap<String, String> = base_env
        .iter()
        .filter(|(k, _)| {
            !k.starts_with(TRACE_PREFIX)
                && k.as_str() != TRACE_PROJECT_ENV
                && k.as_str() != TRACE_HOST_ENV
        })
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    if let Some(raw) = selectors_json
        && let Ok(Value::Object(map)) = parse_unique_json(raw)
    {
        for (k, v) in map {
            if let Some(s) = v.as_str() {
                env.insert(k, s.to_string());
            }
        }
    }
    env
}

fn record_trace_deliveries(
    binary: &str,
    observations: &[(&str, HashMap<String, String>)],
    deadline: Instant,
) {
    let total = deadline.min(Instant::now() + Duration::from_secs(2));
    for (kind, obs_env) in observations {
        let Some(project) = obs_env.get(TRACE_PROJECT_ENV) else {
            continue;
        };
        let remaining = total.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            eprintln!("Tixology trace collector could not record an observation.");
            return;
        }
        let host = obs_env
            .get(TRACE_HOST_ENV)
            .map(String::as_str)
            .unwrap_or("unknown");
        let dl = Instant::now() + remaining;
        let Ok((cmd_env, _)) = recovery_env(dl, obs_env) else {
            eprintln!("Tixology trace collector could not record an observation.");
            return;
        };
        let mut cmd = Command::new(binary);
        cmd.args([
            "--project",
            project,
            "trace",
            "record",
            kind,
            "--host",
            host,
            "--coverage",
            "partial",
        ])
        .envs(&cmd_env);
        if let Ok(Some(ws)) = workspace_directory(obs_env) {
            cmd.current_dir(ws);
        }
        if !run_command_with_deadline(&mut cmd, None, dl).is_ok_and(|o| o.status.success()) {
            eprintln!("Tixology trace collector could not record an observation.");
        }
    }
}

fn activity_receipt_matches(receipt: &Value, payload: &Value) -> bool {
    if payload.get("events").is_none() {
        let Some(binding) = receipt.get("binding").and_then(Value::as_object) else {
            return false;
        };
        let Some(obj) = payload.as_object() else {
            return false;
        };
        return obj.iter().all(|(k, v)| binding.get(k) == Some(v));
    }
    let (Some(returned), Some(submitted)) = (
        receipt.get("receipts").and_then(Value::as_array),
        payload.get("events").and_then(Value::as_array),
    ) else {
        return false;
    };
    returned.len() == submitted.len()
        && returned.iter().zip(submitted.iter()).all(|(r, e)| {
            r.get("event_id") == e.get("event_id")
                && r.get("cursor")
                    .and_then(Value::as_str)
                    .is_some_and(is_lower_hex_32)
        })
}

fn verify_private_file(path: &Path) -> RuntimeResult<()> {
    let parent = path
        .parent()
        .ok_or_else(|| TurnRuntimeError::new("invalid_path", "private file has no parent"))?;
    ensure_private_dir(parent)?;
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_file()
        || meta.uid() != crate::fs_private::current_uid()
        || meta.mode() & 0o077 != 0
    {
        return Err(TurnRuntimeError::new(
            "insecure_file",
            "activity outbox file is not private and user-owned",
        ));
    }
    Ok(())
}

fn request_file_watcher_flush(path: Option<&str>, deadline: Instant) -> Option<bool> {
    let sock_path = path.filter(|s| !s.is_empty())?;
    let cap = deadline.min(Instant::now() + Duration::from_millis(1600));
    let rem = cap.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return None;
    }
    let mut stream = UnixStream::connect(sock_path).ok()?;
    let read_rem = cap
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(1));
    stream.set_read_timeout(Some(read_rem)).ok()?;
    let mut buf = [0u8; 1];
    if stream.read(&mut buf).ok()? != 1 {
        return None;
    }
    match buf[0] {
        b'1' => Some(true),
        b'0' => Some(false),
        _ => None,
    }
}

fn record_activity_gap(conn: &Connection, run_id: &str) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let event_id = uuid::Uuid::new_v4().simple().to_string();
    let body = json!({
        "run_id": run_id,
        "events": [{
            "event_id": event_id,
            "observed_at": now,
            "type": "coverage_gap",
            "version": 1,
            "payload": {
                "count": 1,
                "reason": "unavailable",
                "from": now,
                "to": now,
            }
        }]
    });
    let _ = conn.execute(
        "INSERT INTO queue (run, kind, body, observed_at, delivery, reason)
         SELECT id, 'coverage_gap', ?2, ?3,
                CASE WHEN registration_error IS NULL THEN 'pending' ELSE 'undelivered' END,
                registration_error
         FROM runs WHERE id = ?1",
        params![run_id, body.to_string(), now],
    );
}

fn parse_activity_service_code(stderr: &str) -> Option<(String, String)> {
    let mut lines = stderr.lines();
    let status_line = lines.find(|l| l.contains("HTTP "))?;
    let http_code = status_line
        .split("HTTP ")
        .nth(1)
        .and_then(|s| s.get(..3))
        .filter(|s| s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit()))?
        .to_string();
    let rest: String = lines.collect::<Vec<_>>().join("\n");
    let code = serde_json::from_str::<Value>(&rest)
        .ok()
        .and_then(|v| v.get("code").and_then(Value::as_str).map(ToOwned::to_owned))
        .filter(|c| {
            c.strip_prefix("action_").is_some_and(|r| {
                !r.is_empty()
                    && r.len() <= 50
                    && r.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
            })
        })
        .unwrap_or_else(|| format!("http_{http_code}"));
    Some((http_code, code))
}

fn flush_bound_activity(binary: &str, env_map: &HashMap<String, String>, outer_deadline: Instant) {
    let deadline = outer_deadline.min(Instant::now() + Duration::from_secs(2));
    let has_session = env_map
        .get("TIXOLOGY_SESSION_SOCKET")
        .is_some_and(|s| !s.is_empty())
        && env_map
            .get("TIXOLOGY_SESSION_CAPABILITY")
            .is_some_and(|s| !s.is_empty());
    let (Some(run_id), Some(worktree)) = (
        env_map
            .get("TIXOLOGY_ACTIVITY_RUN")
            .filter(|s| !s.is_empty()),
        env_map
            .get("TIXOLOGY_ACTIVITY_WORKTREE")
            .filter(|s| is_lower_hex_32(s)),
    ) else {
        return;
    };
    if !has_session {
        return;
    }
    let Some(base) = env_map
        .get("XDG_STATE_HOME")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            env_map
                .get("HOME")
                .map(|h| PathBuf::from(h).join(".local/state"))
        })
    else {
        return;
    };
    let db_path = base
        .join("tixology")
        .join("action-outbox")
        .join(format!("{worktree}.sqlite3"));
    if !db_path.is_file() {
        return;
    }
    let result = (|| -> RuntimeResult<()> {
        verify_private_file(&db_path)?;
        let conn = Connection::open(&db_path)?;
        conn.busy_timeout(Duration::from_millis(100))?;
        let target: Option<(String, String, String)> = conn
            .query_row(
                "SELECT origin, signer, project FROM runs WHERE id = ?1",
                params![run_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((origin, signer, project)) = target else {
            return Ok(());
        };
        let pub_dl = deadline.min(Instant::now() + Duration::from_millis(500));
        let (pub_env, _) = recovery_env(pub_dl, env_map)?;
        let mut pub_cmd = Command::new(binary);
        pub_cmd.args(["pubkey"]).envs(&pub_env);
        if let Some(ws) = workspace_directory(env_map)? {
            pub_cmd.current_dir(ws);
        }
        let pub_out = run_command_with_deadline(&mut pub_cmd, None, pub_dl)?;
        if !pub_out.status.success() || String::from_utf8_lossy(&pub_out.stdout).trim() != signer {
            return Ok(());
        }
        if let Some(control) = env_map.get("TIXOLOGY_ACTIVITY_FILE_CONTROL") {
            let rem = deadline.saturating_duration_since(Instant::now());
            let fence_dl = deadline
                .checked_sub((rem / 3).min(Duration::from_millis(500)))
                .unwrap_or(deadline);
            if request_file_watcher_flush(Some(control.as_str()), fence_dl).is_none() {
                record_activity_gap(&conn, run_id);
            }
        }
        let act_lock_path = db_path.with_extension("lock");
        let lock_file = crate::fs_private::open_private_rw(&act_lock_path)?;
        let rem = deadline.saturating_duration_since(Instant::now());
        if flock_exclusive_timeout(&lock_file, rem).is_err() {
            return Ok(());
        }
        loop {
            if Instant::now() >= deadline {
                return Ok(());
            }
            let row: Option<(i64, String, String, String)> = conn
                .query_row(
                    "SELECT sequence, kind, body, runs.task FROM queue
                     JOIN runs ON runs.id = queue.run
                     WHERE delivery = 'pending' AND origin = ?1 AND signer = ?2
                       AND project = ?3 AND queue.run = ?4
                     ORDER BY sequence LIMIT 1",
                    params![origin, signer, project, run_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?;
            let Some((sequence, kind, body_str, task)) = row else {
                return Ok(());
            };
            let route = if kind == "registration" {
                format!("/tasks/{task}/actions/runs")
            } else {
                format!("/tasks/{task}/actions")
            };
            let payload: Value = parse_unique_json(&body_str)?;
            let Ok((cmd_env, _)) = recovery_env(deadline, env_map) else {
                return Ok(());
            };
            let mut cmd = Command::new(binary);
            cmd.args([
                "--origin",
                &origin,
                "--project",
                &project,
                "request",
                "POST",
                &route,
                "--json",
                "-",
            ])
            .envs(&cmd_env);
            if let Some(ws) = workspace_directory(env_map)? {
                cmd.current_dir(ws);
            }
            let (delivery, reason): (&str, Option<String>) =
                match run_command_with_deadline(&mut cmd, Some(body_str.as_bytes()), deadline) {
                    Ok(out) if out.status.success() => {
                        match serde_json::from_slice::<Value>(&out.stdout) {
                            Ok(receipt) if activity_receipt_matches(&receipt, &payload) => {
                                ("accepted", None)
                            }
                            _ => ("pending", Some("invalid_receipt".to_string())),
                        }
                    }
                    Ok(out) => {
                        let stderr = String::from_utf8_lossy(&out.stderr);
                        if let Some((http_code, code)) = parse_activity_service_code(&stderr) {
                            if code == "action_signed_event_consumed"
                                || matches!(http_code.as_str(), "408" | "425" | "429")
                            {
                                ("pending", Some(code))
                            } else if matches!(
                                http_code.as_str(),
                                "400" | "403" | "404" | "409" | "410" | "413" | "422"
                            ) {
                                ("undelivered", Some(code))
                            } else {
                                (
                                    "pending",
                                    Some("transport_or_session_unavailable".to_string()),
                                )
                            }
                        } else {
                            (
                                "pending",
                                Some("transport_or_session_unavailable".to_string()),
                            )
                        }
                    }
                    Err(_) => ("pending", Some("transport_unavailable".to_string())),
                };
            conn.execute(
                "UPDATE queue SET delivery = ?1, reason = ?2 WHERE sequence = ?3 AND run = ?4",
                params![delivery, reason, sequence, run_id],
            )?;
            if delivery == "undelivered" && kind == "registration" {
                conn.execute(
                    "UPDATE runs SET registration_error = ?1 WHERE id = ?2",
                    params![reason, run_id],
                )?;
                conn.execute(
                    "UPDATE queue SET delivery = 'undelivered', reason = ?1 WHERE run = ?2 AND delivery = 'pending'",
                    params![reason, run_id],
                )?;
            }
            if delivery == "pending" {
                return Ok(());
            }
        }
    })();
    if result.is_err() {
        eprintln!("Tixology activity delivery is pending.");
    }
}

struct EnqueueOptions<'a> {
    proof: Option<&'a DeliveryProof>,
    supervisor_path: Option<&'a Path>,
    trace_selectors: Option<&'a Value>,
}

fn enqueue_turn_with_supervisor(
    conn: &Connection,
    binding: &TurnBinding,
    host: &str,
    turn_id: &str,
    env_map: &HashMap<String, String>,
    opts: EnqueueOptions<'_>,
) -> RuntimeResult<()> {
    let EnqueueOptions {
        proof,
        supervisor_path,
        trace_selectors,
    } = opts;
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
    if state.is_none()
        && let (Some(sup_path), Some(p)) = (supervisor_path, proof)
    {
        let ws = workspace_directory(env_map).unwrap_or(None);
        match stop_supervisor_freeze(conn, sup_path, turn_id, p, ws) {
            Ok(Some(digest)) => {
                comment.push_str(&format!(" [checkpoint {digest}]"));
            }
            Ok(None) => {}
            Err(err) => {
                let _ = conn.execute_batch("ROLLBACK");
                return Err(err);
            }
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
                let _ = conn.execute_batch("ROLLBACK");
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
        let proof_json = python_json_dumps(&serde_json::to_value(p)?)?;
        conn.execute(
            "INSERT INTO update_authority (turn_id, proof) VALUES (?1, ?2)",
            params![turn_id, proof_json],
        )?;
    }
    if state.is_none()
        && let Some(attempt) = env_map.get(RECOVERY_ATTEMPT_ENV).filter(|s| !s.is_empty())
    {
        let has_rr: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='review_replacement')",
            [],
            |r| r.get(0),
        )?;
        if has_rr {
            conn.execute(
                "UPDATE review_replacement SET stop_turn=?1 WHERE attempt=?2 AND payload IS NOT NULL",
                params![turn_id, attempt],
            )?;
        }
    }
    if let Some(sel) = trace_selectors {
        conn.execute(
            "INSERT INTO update_trace VALUES (?1, ?2)",
            params![turn_id, serde_json::to_string(sel)?],
        )?;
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
    enqueue_turn_with_supervisor(
        conn,
        binding,
        host,
        turn_id,
        env_map,
        EnqueueOptions {
            proof,
            supervisor_path: None,
            trace_selectors: None,
        },
    )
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

    type PendingUpdateRow = (
        String,
        String,
        Option<String>,
        Option<String>,
        i64,
        Option<String>,
    );
    let binary = tix_binary(env_map)?;
    let mut rejected = false;
    let mut observations: Vec<(&'static str, HashMap<String, String>)> = Vec::new();
    let is_retry = env_map.get("TIXOLOGY_TURN_RETRY").map(String::as_str) == Some("1");
    loop {
        let row: Option<PendingUpdateRow> = conn
            .query_row(
                "SELECT updates.turn_id, payload, state, proof, COALESCE(attempted, 0), selectors
                 FROM updates
                 LEFT JOIN update_authority ON updates.turn_id = update_authority.turn_id
                 LEFT JOIN update_trace ON updates.turn_id = update_trace.turn_id
                 WHERE delivery = 'pending'
                 ORDER BY updates.rowid
                 LIMIT 1",
                [],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()?;
        let Some((turn_id, payload, state, encoded_proof, attempted, selectors)) = row else {
            drop(lock_file);
            record_trace_deliveries(&binary, &observations, deadline);
            return Ok(u8::from(rejected));
        };
        let delivery_env = delivery_environment(env_map, selectors.as_deref());
        if let Some(ref proof_raw) = encoded_proof {
            let proof: DeliveryProof = serde_json::from_str(proof_raw)?;
            let check_dl = deadline.min(recovery_deadline(3000, &delivery_env));
            if let Err(err) = verify_current(&proof, binding_path, &delivery_env, check_dl, false) {
                if err.code == "stale_assignment" {
                    let landed = if attempted != 0 {
                        let parsed_payload: Value = serde_json::from_str(&payload)?;
                        match stop_supervisor_signed_receipt(
                            &proof,
                            &parsed_payload,
                            &delivery_env,
                            deadline,
                        ) {
                            Ok(found) => found,
                            Err(_) => {
                                eprintln!(
                                    "tix turn receipt remains pending. Run the hook with retry."
                                );
                                drop(lock_file);
                                record_trace_deliveries(&binary, &observations, deadline);
                                return Ok(1);
                            }
                        }
                    } else {
                        false
                    };
                    conn.execute(
                        "UPDATE updates SET delivery = ?1 WHERE turn_id = ?2",
                        params![if landed { "accepted" } else { "rejected" }, turn_id],
                    )?;
                    if !landed {
                        rejected = true;
                        eprintln!("tix rejected a turn update: {err}.");
                    } else if selectors.is_some() && state.as_deref() == Some("completed") {
                        observations.push(("completion", delivery_env));
                    }
                    continue;
                }
                eprintln!("Signed assignment check unavailable. Tix turn update remains pending.");
                drop(lock_file);
                record_trace_deliveries(&binary, &observations, deadline);
                return Ok(1);
            }
            if is_retry && selectors.is_some() {
                observations.push(("retry", delivery_env.clone()));
            }
            if state.as_deref() == Some("completed") {
                flush_bound_activity(&binary, &delivery_env, deadline);
            }
            if attempted == 0 {
                conn.execute(
                    "UPDATE update_authority SET attempted = 1 WHERE turn_id = ?1",
                    params![turn_id],
                )?;
            }
        } else {
            if is_retry && selectors.is_some() {
                observations.push(("retry", delivery_env.clone()));
            }
            if state.as_deref() == Some("completed") {
                flush_bound_activity(&binary, &delivery_env, deadline);
            }
        }
        let Ok((cmd_env, _rem)) = recovery_env(deadline, &delivery_env) else {
            eprintln!("tix turn update remains pending. Run the hook with retry.");
            drop(lock_file);
            record_trace_deliveries(&binary, &observations, deadline);
            return Ok(1);
        };
        let mut cmd = Command::new(&binary);
        cmd.args(["turn-update", "--stdin"]).envs(&cmd_env);
        if let Some(ws) = workspace_directory(&delivery_env)? {
            cmd.current_dir(ws);
        }
        let output = run_command_with_deadline(&mut cmd, Some(payload.as_bytes()), deadline);
        let delivery = match output.ok().and_then(|o| o.status.code()) {
            Some(0) => "accepted",
            Some(1 | 2) => {
                rejected = true;
                eprintln!("tix rejected a turn update. Run the hook with status.");
                "rejected"
            }
            _ => {
                eprintln!("tix turn update remains pending. Run the hook with retry.");
                drop(lock_file);
                record_trace_deliveries(&binary, &observations, deadline);
                return Ok(1);
            }
        };
        conn.execute(
            "UPDATE updates SET delivery = ?1 WHERE turn_id = ?2",
            params![delivery, turn_id],
        )?;
        if delivery == "accepted" && state.as_deref() == Some("completed") {
            if selectors.is_some() {
                observations.push(("completion", delivery_env.clone()));
            }
            let gc_dl = deadline.min(Instant::now() + Duration::from_secs(4));
            if let Ok((gc_env, _)) = recovery_env(gc_dl, &delivery_env) {
                let mut gc_cmd = Command::new(&binary);
                gc_cmd.args(["credentials", "gc"]).envs(&gc_env);
                let _ = run_command_with_deadline(&mut gc_cmd, None, gc_dl);
            }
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
    .envs(&cmd_env);
    if let Some(ws) = workspace_directory(env_map)? {
        cmd.current_dir(ws);
    }
    let output = match run_command_with_deadline(&mut cmd, None, deadline) {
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

fn create_checkpoint_bundle(
    archive: &Path,
    workspace: &Path,
    binding: &TurnBinding,
    head_override: Option<&str>,
    limit: u64,
) -> RuntimeResult<String> {
    if !archive.is_absolute() || !(1024..=1024 * 1024 * 1024).contains(&limit) {
        return Err(TurnRuntimeError::new(
            "invalid_checkpoint_archive",
            "invalid shared checkpoint archive or size limit",
        ));
    }
    let archive_canon = fs::canonicalize(archive)?;
    ensure_private_dir(&archive_canon)?;
    let generation = binding.generation.as_deref().unwrap_or("");
    let ticket_ok = !binding.ticket.is_empty()
        && binding.ticket.len() <= 128
        && binding
            .ticket
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if !ticket_ok || !is_lower_hex_64(generation) {
        return Err(TurnRuntimeError::new(
            "invalid_checkpoint_identity",
            "invalid claim identity for checkpoint archive",
        ));
    }
    let run_git_env = |cwd: &Path,
                       args: &[&str],
                       capped: bool,
                       custom_env: Option<&HashMap<String, String>>|
     -> RuntimeResult<String> {
        let mut cmd = Command::new("git");
        cmd.args(args).current_dir(cwd);
        if let Some(env_map) = custom_env {
            cmd.env_clear().envs(env_map);
        }
        if capped {
            use std::os::unix::process::CommandExt;
            let fsize = limit;
            unsafe {
                cmd.pre_exec(move || {
                    let rl = libc::rlimit {
                        rlim_cur: fsize,
                        rlim_max: fsize,
                    };
                    if libc::setrlimit(libc::RLIMIT_FSIZE, &rl) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        let out = run_command_with_timeout(&mut cmd, None, Duration::from_secs(30))?;
        if !out.status.success() {
            return Err(TurnRuntimeError::new(
                "checkpoint_git_failed",
                "could not create or verify the exact Git checkpoint within its limit",
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    };
    let run_git = |cwd: &Path, args: &[&str]| run_git_env(cwd, args, false, None);
    if !run_git(workspace, &["--no-optional-locks", "status", "--porcelain"])?.is_empty() {
        return Err(TurnRuntimeError::new(
            "dirty_worktree",
            "checkpoint handoff requires a clean worktree",
        ));
    }
    let head = match head_override {
        Some(h) => h.to_string(),
        None => run_git(workspace, &["rev-parse", "HEAD"])?,
    };
    if !is_lower_hex_40(&head) || run_git(workspace, &["cat-file", "-t", &head])? != "commit" {
        return Err(TurnRuntimeError::new(
            "invalid_checkpoint_head",
            "checkpoint requires an exact Git commit",
        ));
    }
    let local_vars: Vec<String> = run_git(workspace, &["rev-parse", "--local-env-vars"])?
        .lines()
        .map(ToOwned::to_owned)
        .collect();
    let mut isolated_env: HashMap<String, String> = crate::binding::env_snapshot()
        .into_iter()
        .filter(|(k, _)| !local_vars.contains(k))
        .collect();
    isolated_env.insert("GIT_CONFIG_NOSYSTEM".to_string(), "1".to_string());
    isolated_env.insert("GIT_CONFIG_GLOBAL".to_string(), "/dev/null".to_string());

    let mut dir = archive_canon;
    for seg in [binding.ticket.as_str(), generation] {
        dir = dir.join(seg);
        if !dir.exists() {
            fs::create_dir(&dir)?;
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        }
        ensure_private_dir(&dir)?;
    }
    let bundle = dir.join(format!("{head}.bundle"));
    let init_bare = [
        "init",
        "--bare",
        "--quiet",
        "--template=",
        "--object-format=sha1",
    ];
    if !bundle.exists() {
        let objects = run_git(
            workspace,
            &[
                "rev-parse",
                "--path-format=absolute",
                "--git-path",
                "objects",
            ],
        )?;
        let temp = tempfile::Builder::new()
            .prefix(".checkpoint-")
            .tempdir_in(&dir)?;
        let repo = temp.path().join("git");
        let repo_str = repo.to_string_lossy().into_owned();
        let ref_name = "refs/tixology/handoff/checkpoint";
        run_git_env(
            temp.path(),
            &[
                init_bare[0],
                init_bare[1],
                init_bare[2],
                init_bare[3],
                init_bare[4],
                &repo_str,
            ],
            false,
            Some(&isolated_env),
        )?;
        std::os::unix::fs::symlink(&objects, repo.join("source-objects"))?;
        fs::write(repo.join("objects/info/alternates"), "../source-objects\n")?;
        run_git_env(
            &repo,
            &["update-ref", ref_name, &head],
            false,
            Some(&isolated_env),
        )?;
        let draft = temp.path().join("checkpoint.bundle");
        let draft_str = draft.to_string_lossy().into_owned();
        run_git_env(
            &repo,
            &["bundle", "create", &draft_str, ref_name],
            true,
            Some(&isolated_env),
        )?;
        run_git_env(
            &repo,
            &["bundle", "verify", &draft_str],
            false,
            Some(&isolated_env),
        )?;
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&draft, fs::Permissions::from_mode(0o600))?;
        let _ = fs::hard_link(&draft, &bundle);
    }
    let meta = fs::symlink_metadata(&bundle)?;
    if !meta.file_type().is_file()
        || meta.uid() != crate::fs_private::current_uid()
        || meta.mode() & 0o077 != 0
        || meta.len() == 0
        || meta.len() > limit
    {
        return Err(TurnRuntimeError::new(
            "unsafe_checkpoint_bundle",
            "checkpoint bundle is unsafe or exceeds its limit",
        ));
    }
    let bundle_str = bundle.to_string_lossy().into_owned();
    let refs: Vec<String> = run_git(workspace, &["bundle", "list-heads", &bundle_str])?
        .lines()
        .map(ToOwned::to_owned)
        .collect();
    if refs.len() != 1 || refs[0].split_whitespace().next() != Some(head.as_str()) {
        return Err(TurnRuntimeError::new(
            "invalid_checkpoint_bundle",
            "checkpoint bundle does not contain exactly the selected head",
        ));
    }
    // Always independently verify and unbundle into a fresh isolated bare repo.
    let verify_tmp = tempfile::Builder::new()
        .prefix(".verify-")
        .tempdir_in(&dir)?;
    run_git_env(verify_tmp.path(), &init_bare, false, Some(&isolated_env))?;
    run_git_env(
        verify_tmp.path(),
        &["bundle", "verify", &bundle_str],
        false,
        Some(&isolated_env),
    )?;
    run_git_env(
        verify_tmp.path(),
        &["bundle", "unbundle", &bundle_str],
        false,
        Some(&isolated_env),
    )?;
    if run_git_env(
        verify_tmp.path(),
        &["cat-file", "-t", &head],
        false,
        Some(&isolated_env),
    )? != "commit"
    {
        return Err(TurnRuntimeError::new(
            "invalid_checkpoint_bundle",
            "checkpoint cannot be independently restored",
        ));
    }
    let bytes = fs::read(&bundle)?;
    let digest = hex::encode(Sha256::digest(&bytes));
    Ok(format!(
        "Verified shared Git checkpoint: {} (head {head}, SHA-256 {digest}).",
        bundle.display()
    ))
}

pub struct HandoffEnv<'a> {
    pub env_map: &'a HashMap<String, String>,
    pub workspace: Option<&'a Path>,
}

pub fn prepare_handoff_with_env(
    binding_path: &Path,
    binding: &TurnBinding,
    context: &Value,
    mode: &str,
    selector: Option<&str>,
    evidence: Option<&str>,
    handoff_env: HandoffEnv<'_>,
) -> RuntimeResult<String> {
    let HandoffEnv { env_map, workspace } = handoff_env;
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
    let mut ev = evidence.unwrap_or("").trim().to_string();
    if !sel_ok || ev.is_empty() {
        return Err(TurnRuntimeError::new(
            "invalid_handoff",
            "handoff requires an exact selector and non-empty evidence",
        ));
    }
    let recovery = context.get("review_recovery").filter(|v| !v.is_null());
    if let Some(rec) = recovery {
        let original = req_str(rec, "operation_id")?;
        ev.push_str(&format!(
            "\nReplacement for rejected detached review operation {original}."
        ));
    }
    if let Some(archive_str) = env_map
        .get("TIXOLOGY_HANDOFF_CHECKPOINTS")
        .filter(|s| !s.is_empty())
    {
        let limit: u64 = env_map
            .get("TIXOLOGY_HANDOFF_CHECKPOINT_MAX_BYTES")
            .and_then(|s| s.parse().ok())
            .unwrap_or(256 * 1024 * 1024);
        let ws_path = match workspace {
            Some(p) => p.to_path_buf(),
            None => std::env::current_dir()?,
        };
        let summary = create_checkpoint_bundle(
            Path::new(archive_str),
            &ws_path,
            binding,
            if is_submit { Some(sel) } else { None },
            limit,
        )?;
        ev.push('\n');
        ev.push_str(&summary);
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
    // Use Python ensure_ascii=True compact sorted-key encoding so non-ASCII
    // evidence yields the exact same SHA-256 operation_id as Python.
    let encoded = python_json_compact_ascii(&payload)?;
    let op_id = hex::encode(Sha256::digest(encoded.as_bytes()));
    payload["operation_id"] = json!(op_id);
    let final_encoded = python_json_compact_ascii(&payload)?;

    let conn = open_outbox(binding_path)?;
    conn.execute_batch("BEGIN IMMEDIATE;")?;
    if let Err(err) = ensure_outbox_tables(&conn) {
        let _ = conn.execute_batch("ROLLBACK");
        return Err(err);
    }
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
    if let Some(rec) = recovery {
        let rec_op = req_str(rec, "operation_id")?;
        let rec_head = req_str(rec, "artifact_head")?;
        let armed_matches = row.as_ref().is_some_and(|(existing, armed)| {
            *armed == 1
                && parse_unique_json(existing)
                    .ok()
                    .and_then(|v| {
                        v.get("operation_id")
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned)
                    })
                    .as_deref()
                    == Some(rec_op.as_str())
        });
        if !is_submit || sel != rec_head || !armed_matches {
            conn.execute_batch("ROLLBACK")?;
            return Err(TurnRuntimeError::new(
                "review_recovery_mismatch",
                "prepare the exact authorized replacement review head",
            ));
        }
        let attempt = env_map
            .get(RECOVERY_ATTEMPT_ENV)
            .map(String::as_str)
            .unwrap_or("");
        let has_rr: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='review_replacement')",
            [],
            |r| r.get(0),
        )?;
        let staged: Option<Option<String>> = if has_rr {
            conn.query_row(
                "SELECT payload FROM review_replacement WHERE attempt=?1",
                params![attempt],
                |r| r.get(0),
            )
            .optional()?
        } else {
            None
        };
        match staged {
            None => {
                conn.execute_batch("ROLLBACK")?;
                return Err(TurnRuntimeError::new(
                    "recovery_ended",
                    "this review recovery attempt has ended",
                ));
            }
            Some(None) => {
                conn.execute(
                    "UPDATE review_replacement SET payload=?1 WHERE attempt=?2",
                    params![final_encoded, attempt],
                )?;
            }
            Some(Some(prev)) if prev != final_encoded => {
                conn.execute_batch("ROLLBACK")?;
                return Err(TurnRuntimeError::new(
                    "handoff_conflict",
                    "a different replacement review is already prepared",
                ));
            }
            Some(Some(_)) => {}
        }
    } else {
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
    }
    conn.execute_batch("COMMIT")?;
    Ok(op_id)
}

pub fn prepare_handoff(
    binding_path: &Path,
    binding: &TurnBinding,
    context: &Value,
    mode: &str,
    selector: Option<&str>,
    evidence: Option<&str>,
) -> RuntimeResult<String> {
    let empty_env = HashMap::new();
    prepare_handoff_with_env(
        binding_path,
        binding,
        context,
        mode,
        selector,
        evidence,
        HandoffEnv {
            env_map: &empty_env,
            workspace: None,
        },
    )
}

pub fn prepare_checkpoint_notes(
    binding_path: &Path,
    proof: &DeliveryProof,
    notes: &Value,
) -> RuntimeResult<()> {
    let policy =
        read_private_json_object(&binding_path.with_file_name(STOP_POLICY_FILE), 16 * 1024)?;
    let expected_wf = match proof.workflow {
        Some(ref w) => serde_json::to_value(w)?,
        None => Value::Null,
    };
    if policy.get("binding") != Some(&proof.binding.full_value())
        || policy.get("revision").and_then(Value::as_u64) != Some(proof.revision)
        || policy.get("workflow").unwrap_or(&Value::Null) != &expected_wf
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
    let head = match policy
        .get("original")
        .and_then(|o| o.get("workspace"))
        .and_then(Value::as_str)
    {
        Some(ws_str) => {
            let orig = policy.get("original");
            checkout_fingerprint(Path::new(ws_str), orig)?
                .get("head")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string()
        }
        None => policy
            .get("original")
            .and_then(|o| o.get("head"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
    };
    let body = json!({
        "attempt": proof.attempt,
        "head": head,
        "notes": notes,
    });
    write_private_exclusive(
        &binding_path.with_file_name(STOP_NOTES_FILE),
        python_json_compact_ascii(&body)?.as_bytes(),
    )
}

fn signed_review_call(
    binding: &TurnBinding,
    env_map: &HashMap<String, String>,
    deadline: Instant,
    args: &[&str],
    payload: Option<&[u8]>,
) -> RuntimeResult<String> {
    let binary = tix_binary(env_map)?;
    let (cmd_env, _rem) = recovery_env(deadline, env_map)?;
    let mut cmd = Command::new(&binary);
    cmd.args(args)
        .args(["--project", &binding.project])
        .envs(&cmd_env);
    if let Some(ws) = workspace_directory(env_map)? {
        cmd.current_dir(ws);
    }
    let output = run_command_with_deadline(&mut cmd, payload, deadline)?;
    if !output.status.success() {
        let code = output.status.code().unwrap_or(1);
        return Err(TurnRuntimeError::new(
            "signed_review_call_failed",
            format!(
                "tix {} failed (exit {code})",
                args.first().copied().unwrap_or("")
            ),
        ));
    }
    String::from_utf8(output.stdout).map_err(|_| {
        TurnRuntimeError::new(
            "invalid_output",
            "signed review call returned invalid UTF-8",
        )
    })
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
                Err(err) if err.code == "timeout" || err.exit_code == 3 => {
                    return Ok(("{}".to_string(), 0));
                }
                Err(err) => return Err(err),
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

    if matches!(req.mode, "review-ready" | "review-status") {
        if req.mode == "review-ready" {
            if env_map.get(DETACHED_ENABLED_ENV).map(String::as_str) == Some("1") {
                let conn = open_outbox(&binding_path)?;
                if bind_outbox_checked(&conn, &binding, &selection)?.is_some() {
                    return Err(TurnRuntimeError::new(
                        "outbox_binding_mismatch",
                        "outbox belongs to a different claim or profile",
                    ));
                }
                let ctx_path = env_map.get(CONTEXT_ENV).ok_or_else(|| {
                    TurnRuntimeError::new("missing_context", "missing claim context")
                })?;
                let ctx: Value = parse_unique_json(&fs::read_to_string(ctx_path)?)?;
                check_bound_handoff(&binding_path, env_map, req.comment, None)?;
                let ws_dir = workspace_directory(env_map)?;
                let op_id = prepare_handoff_with_env(
                    &binding_path,
                    &read_binding(&binding_path, true)?,
                    &ctx,
                    "prepare-review-handoff",
                    req.comment,
                    req.evidence,
                    HandoffEnv {
                        env_map,
                        workspace: ws_dir.as_deref(),
                    },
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
            let ctx: Value = parse_unique_json(&fs::read_to_string(ctx_path)?)?;
            let rev = ctx
                .get("revision")
                .and_then(Value::as_u64)
                .filter(|&r| r >= 1)
                .ok_or_else(|| {
                    TurnRuntimeError::new(
                        "context_mismatch",
                        "claim context does not match the turn binding",
                    )
                })?;
            if ctx
                .get("task")
                .and_then(Value::as_object)
                .and_then(|t| t.get("id"))
                .and_then(Value::as_str)
                != Some(binding.ticket.as_str())
                || ctx
                    .get("generation")
                    .and_then(Value::as_str)
                    .is_some_and(|g| g != generation)
                || ctx
                    .get("claim_id")
                    .and_then(Value::as_str)
                    .is_some_and(|c| c != binding.claim)
            {
                return Err(TurnRuntimeError::new(
                    "context_mismatch",
                    "claim context does not match the turn binding",
                ));
            }
            let comment = format!(
                "READY FOR REVIEW\nReady for independent implementation review\n{artifact}\n\
                 Claim generation: {generation}\nTicket revision: {rev}\n{evidence}"
            );
            if comment.len() > 16_384 {
                return Err(TurnRuntimeError::new(
                    "comment_too_large",
                    "review readiness exceeds the comment limit",
                ));
            }
            let owner = signed_review_call(&binding, env_map, deadline, &["pubkey"], None)?
                .trim()
                .to_string();
            let status: Value = parse_unique_json(&signed_review_call(
                &binding,
                env_map,
                deadline,
                &["status", &binding.ticket],
                None,
            )?)?;
            if owner.is_empty()
                || status.get("id").and_then(Value::as_str) != Some(binding.ticket.as_str())
                || status.get("status").and_then(Value::as_str) != Some("claimed")
                || status.get("claimant").and_then(Value::as_str) != Some(owner.as_str())
                || binding.signer.as_deref().unwrap_or(owner.as_str()) != owner
                || status.get("generation").and_then(Value::as_str) != Some(generation)
            {
                return Err(TurnRuntimeError::new(
                    "stale_claim",
                    "the bound claim is no longer current for this signer",
                ));
            }
            let intake_route = format!("/tasks/{}/intake", binding.ticket);
            let intake: Value = parse_unique_json(&signed_review_call(
                &binding,
                env_map,
                deadline,
                &["request", "GET", &intake_route],
                None,
            )?)?;
            if intake.get("project").and_then(Value::as_str) != Some(binding.project.as_str())
                || intake.get("ticket").and_then(Value::as_str) != Some(binding.ticket.as_str())
                || intake.get("claim_id").and_then(Value::as_str) != Some(binding.claim.as_str())
                || intake.get("revision").and_then(Value::as_u64) != Some(rev)
            {
                return Err(TurnRuntimeError::new(
                    "intake_mismatch",
                    "signed intake does not match the bound claim revision",
                ));
            }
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
            let encoded_payload = serde_json::to_vec(&payload)?;
            let receipt: Value = parse_unique_json(&signed_review_call(
                &binding,
                env_map,
                deadline,
                &["turn-update", "--stdin"],
                Some(&encoded_payload),
            )?)?;
            let expected = json!({
                "task_id": binding.ticket,
                "claim_id": binding.claim,
                "turn_id": turn_id,
                "state": "in_progress",
            });
            if receipt != expected {
                return Err(TurnRuntimeError::new(
                    "receipt_mismatch",
                    "review readiness receipt does not match the bound claim",
                ));
            }
            return Ok((expected.to_string(), 0));
        }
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
        let owner = signed_review_call(&binding, env_map, deadline, &["pubkey"], None)?
            .trim()
            .to_string();
        let route = format!("/tasks/{}/review-readiness/{turn_id}", binding.ticket);
        let status: Value = parse_unique_json(&signed_review_call(
            &binding,
            env_map,
            deadline,
            &["request", "GET", &route],
            None,
        )?)?;
        if owner.is_empty()
            || status.get("owner").and_then(Value::as_str) != Some(owner.as_str())
            || binding.signer.as_deref().unwrap_or(owner.as_str()) != owner
            || status.get("task_id").and_then(Value::as_str) != Some(binding.ticket.as_str())
            || status.get("claim_id").and_then(Value::as_str) != Some(binding.claim.as_str())
            || binding.generation.as_deref().is_none_or(str::is_empty)
            || status.get("generation").and_then(Value::as_str) != binding.generation.as_deref()
            || status.get("turn_id").and_then(Value::as_str) != Some(turn_id)
            || status.get("current").and_then(Value::as_bool) != Some(true)
        {
            return Err(TurnRuntimeError::new(
                "review_status_mismatch",
                "signed review status does not match the current bound claim",
            ));
        }
        return Ok((status.to_string(), 0));
    }

    let conn = open_outbox(&binding_path)?;
    if let Some(stored) = bind_outbox_checked(&conn, &binding, &selection)? {
        if req.mode == "status" {
            let reconciled = verify_outbox_reconcile_status(
                &conn,
                &binding_path,
                &binding,
                &selection,
                &stored,
                env_map,
            )?;
            return Ok((reconciled.to_string(), 0));
        }
        return Err(TurnRuntimeError::new(
            "outbox_binding_mismatch",
            "outbox belongs to a different claim or profile",
        ));
    }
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
            let ws_dir = workspace_directory(env_map)?;
            let op_id = prepare_handoff_with_env(
                &binding_path,
                &read_binding(&binding_path, true)?,
                &ctx,
                req.mode,
                req.comment,
                req.evidence,
                HandoffEnv {
                    env_map,
                    workspace: ws_dir.as_deref(),
                },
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
        "review-status" | "review-ready" => unreachable!("handled before opening outbox"),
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
            let selectors = event_opt
                .as_ref()
                .and_then(|e| saved_trace_selectors(e, env_map, &binding));
            enqueue_turn_with_supervisor(
                &conn,
                &binding,
                host,
                &turn_id,
                env_map,
                EnqueueOptions {
                    proof: proof.as_ref(),
                    supervisor_path: Some(&binding_path),
                    trace_selectors: selectors.as_ref(),
                },
            )?;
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
            let mut retry_env = env_map.clone();
            retry_env.insert("TIXOLOGY_TURN_RETRY".to_string(), "1".to_string());
            let code = deliver_pending(&conn, &binding_path, &retry_env, deadline)?;
            Ok((String::new(), code))
        }
        other => Err(TurnRuntimeError::with_exit(
            "invalid_mode",
            format!("unsupported turn-update mode: {other}"),
            2,
        )),
    }
}
