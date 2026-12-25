//! Execution trace hook matching `integrations/agent-turn/scripts/trace-hook.py`
//! and `trace_context.py`.

use std::{
    collections::HashMap,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

use rusqlite::{Connection, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_config_core::HarnessMapping;

use crate::{
    HookResult, RuntimeResult,
    assignment::{authorize, load_activation},
    binding::{read_binding, tix_binary, workspace_directory},
};

pub const TRACE_PREFIX: &str = "TIXOLOGY_TRACE_";
pub const TRACE_HOST_ENV: &str = "TIXOLOGY_TURN_TRACE_HOST";
pub const TRACE_PROJECT_ENV: &str = "TIXOLOGY_TURN_TRACE_PROJECT";
pub const MAX_TRACE_EVENT_BYTES: usize = 1024 * 1024;
const SUPPORTED_HOSTS: &[&str] = &["codex", "claude"];

pub fn trace_db_path(binding_path: &Path) -> PathBuf {
    let mut name = binding_path.as_os_str().to_os_string();
    name.push(".trace.sqlite3");
    PathBuf::from(name)
}

fn new_turn(env_map: &HashMap<String, String>, binding_path: &Path) -> RuntimeResult<bool> {
    let session = env_map
        .get("TIXOLOGY_TRACE_SESSION_ID")
        .map(String::as_str)
        .unwrap_or("");
    let turn = env_map
        .get("TIXOLOGY_TRACE_TURN_ID")
        .map(String::as_str)
        .unwrap_or("");
    let conn = Connection::open(trace_db_path(binding_path))?;
    conn.busy_timeout(Duration::from_secs(1))?;
    conn.execute(
        "CREATE TABLE IF NOT EXISTS prompt_turns (session TEXT, turn TEXT, PRIMARY KEY(session, turn))",
        [],
    )?;
    let changed = conn.execute(
        "INSERT OR IGNORE INTO prompt_turns VALUES (?1, ?2)",
        params![session, turn],
    )?;
    Ok(changed == 1)
}

fn event_environment(
    event: &Value,
    env_map: &HashMap<String, String>,
    needs_turn: bool,
) -> Option<HashMap<String, String>> {
    let host = env_map.get(TRACE_HOST_ENV)?;
    if !SUPPORTED_HOSTS.contains(&host.as_str()) || !env_map.contains_key(TRACE_PROJECT_ENV) {
        return None;
    }
    let mut out = env_map.clone();
    let session = event
        .get("session_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 128)?;
    out.insert(
        format!("{TRACE_PREFIX}SESSION_ID"),
        hex::encode(Sha256::digest(
            format!("{host}:session_id:{session}").as_bytes(),
        )),
    );
    if needs_turn {
        let field = if host == "codex" {
            "turn_id"
        } else {
            "prompt_id"
        };
        let turn = event
            .get(field)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && s.len() <= 128)?;
        out.insert(
            format!("{TRACE_PREFIX}TURN_ID"),
            hex::encode(Sha256::digest(format!("{host}:{field}:{turn}").as_bytes())),
        );
    }
    Some(out)
}

fn record_trace(
    kind: &str,
    env_map: &HashMap<String, String>,
    coverage: Option<&str>,
    role: Option<&str>,
    payload: Option<&str>,
) {
    let Some(project) = env_map.get(TRACE_PROJECT_ENV) else {
        return;
    };
    let Ok(binary) = tix_binary(env_map) else {
        eprintln!("Tixology trace collector could not record an observation.");
        return;
    };
    let host = env_map
        .get(TRACE_HOST_ENV)
        .map(String::as_str)
        .unwrap_or("unknown");
    let mut args = vec![
        "--project",
        project,
        "trace",
        "record",
        kind,
        "--host",
        host,
    ];
    if let Some(c) = coverage {
        args.push("--coverage");
        args.push(c);
    }
    if let Some(r) = role {
        args.push("--role");
        args.push(r);
    }
    let mut cmd = Command::new(&binary);
    cmd.args(&args)
        .envs(env_map)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Ok(Some(ws)) = workspace_directory(env_map) {
        cmd.current_dir(ws);
    }
    let ok = cmd
        .spawn()
        .and_then(|mut child| {
            if let Some(p) = payload
                && let Some(mut stdin) = child.stdin.take()
            {
                stdin.write_all(p.as_bytes())?;
            }
            child.wait()
        })
        .is_ok_and(|s| s.success());
    if !ok {
        eprintln!("Tixology trace collector could not record an observation.");
    }
}

pub fn run_trace_hook(
    stdin_bytes: &[u8],
    env_map: &mut HashMap<String, String>,
    assigned_hook: bool,
    mapping: &HarnessMapping,
) -> HookResult {
    let activation = if assigned_hook {
        match load_activation(env_map, false, None) {
            Ok(a) => a,
            Err(err) => {
                return HookResult::fail(
                    1,
                    format!("Tixology rejected the assigned trace hook: {err}."),
                );
            }
        }
    } else {
        None
    };
    if assigned_hook && activation.is_none() {
        return HookResult::ok_empty();
    }
    let tracing = env_map.contains_key(TRACE_PROJECT_ENV)
        && env_map
            .get(TRACE_HOST_ENV)
            .is_some_and(|h| SUPPORTED_HOSTS.contains(&h.as_str()));
    let brief = activation
        .as_ref()
        .is_some_and(|a| a.get("brief_startup").and_then(Value::as_bool) == Some(true));
    if !tracing && !brief {
        return HookResult::ok_empty();
    }
    if stdin_bytes.len() > MAX_TRACE_EVENT_BYTES {
        if activation.is_some() {
            return HookResult::fail(
                if brief { 2 } else { 1 },
                "Tixology rejected the assigned trace hook: assigned trace event exceeds size limit.",
            );
        }
        record_trace("gap", env_map, Some("unavailable"), None, None);
        return HookResult::ok_empty();
    }
    let event: Value = match serde_json::from_slice(stdin_bytes) {
        Ok(v) => v,
        Err(err) => {
            if activation.is_some() {
                return HookResult::fail(
                    if brief { 2 } else { 1 },
                    format!("Tixology rejected the assigned trace hook: {err}."),
                );
            }
            eprintln!("Tixology trace collector could not record an observation.");
            return HookResult::ok_empty();
        }
    };
    let name = event
        .get("hook_event_name")
        .and_then(Value::as_str)
        .unwrap_or("");
    if brief && name == "SessionStart" {
        return HookResult::ok_empty();
    }
    if let Some(ref act) = activation
        && let Err(err) = authorize(
            act,
            &event,
            env_map,
            mapping,
            None,
            false,
            name == "UserPromptSubmit",
        )
    {
        return HookResult::fail(
            if brief { 2 } else { 1 },
            format!("Tixology rejected the assigned trace hook: {err}."),
        );
    }
    if !tracing {
        return HookResult::ok_empty();
    }
    let Some(bp_str) = env_map.get("TIXOLOGY_TURN_BINDING") else {
        eprintln!("Tixology trace collector could not record an observation.");
        return HookResult::ok_empty();
    };
    let binding_path = Path::new(bp_str);
    let Ok(binding) = read_binding(binding_path, false) else {
        eprintln!("Tixology trace collector could not record an observation.");
        return HookResult::ok_empty();
    };
    if Some(binding.project.as_str()) != env_map.get(TRACE_PROJECT_ENV).map(String::as_str)
        || Some(binding.ticket.as_str())
            != env_map.get("TIXOLOGY_TRACE_TICKET_ID").map(String::as_str)
    {
        eprintln!("Tixology trace collector could not record an observation.");
        return HookResult::ok_empty();
    }
    match name {
        "UserPromptSubmit" => match event_environment(&event, env_map, true) {
            None => record_trace("gap", env_map, Some("unavailable"), None, None),
            Some(trace_env) => {
                if let Some(prompt) = event.get("prompt").and_then(Value::as_str)
                    && !prompt.is_empty()
                    && new_turn(&trace_env, binding_path).unwrap_or(false)
                {
                    record_trace(
                        "prompt",
                        &trace_env,
                        Some("partial"),
                        Some("user"),
                        Some(prompt),
                    );
                }
                record_trace("gap", &trace_env, Some("unavailable"), None, None);
            }
        },
        "SessionStart"
            if activation.is_none()
                && event.get("source").and_then(Value::as_str) == Some("resume") =>
        {
            match event_environment(&event, env_map, false) {
                Some(trace_env) => record_trace("resume", &trace_env, Some("partial"), None, None),
                None => record_trace("gap", env_map, Some("unavailable"), None, None),
            }
        }
        "SubagentStart" => {
            let trace_env = event_environment(&event, env_map, true)
                .or_else(|| event_environment(&event, env_map, false));
            match trace_env {
                Some(te) => record_trace("gap", &te, Some("unavailable"), None, None),
                None => record_trace("gap", env_map, Some("unavailable"), None, None),
            }
        }
        _ => {}
    }
    HookResult::ok_json(json!({}))
}
