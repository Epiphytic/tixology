//! Externalized harness mapping resolution and unified hook event dispatch.

use std::{collections::HashMap, fs, path::Path};

use serde_json::Value;
use tixology_config_core::{HarnessMapping, validate_harness_mapping_json};
use tixology_turn_policy::{default_harness_mapping, resolve_hook_event};

use crate::{
    HookResult, RuntimeResult, TurnRuntimeError,
    commit_notification_hook::run_commit_notification_hook,
    intake::{HOST_ENV, run_intake_hook},
    memory_hook::run_memory_hook,
    path_policy_hook::run_path_policy_hook,
    trace_hook::run_trace_hook,
    turn_update::{TurnUpdateRequest, run_turn_update},
};

/// Load a validated `HarnessMapping` from `<schemas_dir>/harness-mappings/v1/<harness>.json`
/// when available, falling back to the embedded schema snapshot.
pub fn load_harness_mapping(
    harness_id: &str,
    schemas_dir: Option<&Path>,
) -> RuntimeResult<HarnessMapping> {
    if let Some(dir) = schemas_dir {
        let candidate = dir
            .join("harness-mappings")
            .join("v1")
            .join(format!("{harness_id}.json"));
        if candidate.is_file() {
            let raw = fs::read_to_string(&candidate)?;
            return validate_harness_mapping_json(&raw)
                .map_err(|err| TurnRuntimeError::new(err.code, err.message));
        }
    }
    default_harness_mapping(harness_id).map_err(Into::into)
}

/// Detect the harness ID from an explicit override, `TIXOLOGY_INTAKE_HOST`, or payload shape.
pub fn detect_harness<'a>(
    explicit: Option<&'a str>,
    env_map: &'a HashMap<String, String>,
    event: Option<&Value>,
) -> &'a str {
    if let Some(h) = explicit
        && !h.is_empty()
    {
        return h;
    }
    if let Some(h) = env_map.get(HOST_ENV)
        && !h.is_empty()
    {
        return h.as_str();
    }
    if let Some(evt) = event {
        if evt.get("hookEventName").is_some() || evt.get("toolCall").is_some() {
            return "agy";
        }
        if evt.get("opencode_message_id").is_some() || evt.get("type").is_some() {
            return "opencode";
        }
        if evt.get("turn_id").is_some() {
            return "codex";
        }
    }
    "claude"
}

/// Dispatch an incoming hook payload to the appropriate runtime handler based on
/// the externalized harness event mapping.
pub fn dispatch_hook(
    stdin_bytes: &[u8],
    env_map: &mut HashMap<String, String>,
    harness_override: Option<&str>,
    schemas_dir: Option<&Path>,
    assigned_hook: bool,
) -> HookResult {
    let event: Value = match serde_json::from_slice(stdin_bytes) {
        Ok(v) => v,
        Err(err) => return HookResult::fail(1, format!("invalid hook payload: {err}")),
    };
    let harness = detect_harness(harness_override, env_map, Some(&event)).to_string();
    let mapping = match load_harness_mapping(&harness, schemas_dir) {
        Ok(m) => m,
        Err(err) => return HookResult::fail(1, err.message),
    };
    let canonical = match resolve_hook_event(&mapping, &event) {
        Ok(n) => n.canonical_event,
        Err(err) => return HookResult::fail(1, err.message),
    };
    match canonical.as_str() {
        "SessionStart" => match run_intake_hook(&event, env_map, assigned_hook, &mapping) {
            Ok(val) => HookResult::ok_json(val),
            Err(err) => HookResult::fail(
                err.exit_code,
                format!("Tixology could not load the host's intake context: {err}."),
            ),
        },
        "PreToolUse" => run_path_policy_hook(stdin_bytes, env_map, &mapping),
        "PostToolUse" | "PreInvocation" => {
            let mem = run_memory_hook(stdin_bytes, env_map, &mapping);
            if mem.stdout_json != serde_json::json!({}) {
                return mem;
            }
            let notice = run_commit_notification_hook(stdin_bytes, env_map, &mapping);
            if notice.stdout_json != serde_json::json!({}) {
                return notice;
            }
            let req = TurnUpdateRequest {
                mode: "comments",
                comment: None,
                evidence: None,
                assigned_hook,
                stdin_bytes,
            };
            match run_turn_update(&req, env_map, &mapping) {
                Ok((out, code)) => HookResult {
                    stdout_json: serde_json::from_str(&out)
                        .unwrap_or_else(|_| serde_json::json!({})),
                    stderr_message: None,
                    exit_code: code,
                },
                Err(err) => HookResult::fail(err.exit_code, format!("tix turn hook: {err}")),
            }
        }
        "UserPromptSubmit" | "SubagentStart" => {
            run_trace_hook(stdin_bytes, env_map, assigned_hook, &mapping)
        }
        "Stop" => {
            let req = TurnUpdateRequest {
                mode: "stop",
                comment: None,
                evidence: None,
                assigned_hook,
                stdin_bytes,
            };
            match run_turn_update(&req, env_map, &mapping) {
                Ok((out, code)) => HookResult {
                    stdout_json: serde_json::from_str(&out)
                        .unwrap_or_else(|_| serde_json::json!({})),
                    stderr_message: None,
                    exit_code: code,
                },
                Err(err) => HookResult::fail(err.exit_code, format!("tix turn hook: {err}")),
            }
        }
        other => HookResult::fail(1, format!("unsupported canonical hook event: {other}")),
    }
}
