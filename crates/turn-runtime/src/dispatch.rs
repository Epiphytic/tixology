//! Externalized harness mapping resolution and unified hook event dispatch.

use std::{
    collections::HashMap,
    fs,
    panic::{AssertUnwindSafe, catch_unwind},
    path::Path,
};

use serde_json::Value;
use tixology_config_core::{HarnessMapping, validate_harness_mapping_json};
use tixology_turn_policy::{default_harness_mapping, parse_unique_json, resolve_hook_event};

use crate::{
    HookResult, POLICY_DENY_MESSAGE, RuntimeResult, TurnRuntimeError,
    assignment::ACTIVATION_ENV,
    commit_notification_hook::run_commit_notification_hook,
    intake::{HOST_ENV, run_intake_hook},
    memory_hook::run_memory_hook,
    path_policy_hook::{MANAGED_POLICY_ENV, MAX_EVENT_BYTES, run_path_policy_hook},
    trace_hook::run_trace_hook,
    turn_update::{TurnUpdateRequest, run_turn_update},
};

/// Return true when a hook activation or managed policy file requires fail-closed enforcement.
pub fn policy_enforced(env_map: &HashMap<String, String>) -> bool {
    env_map.get(ACTIVATION_ENV).is_some_and(|v| !v.is_empty())
        || env_map.contains_key(MANAGED_POLICY_ENV)
}

/// Emit the host-appropriate fail-closed denial response.
pub fn fail_closed_result(agy: bool, message: &str) -> HookResult {
    if agy {
        HookResult::agy_deny(message)
    } else {
        HookResult::fail(2, message)
    }
}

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

fn dispatch_hook_inner(
    stdin_bytes: &[u8],
    env_map: &mut HashMap<String, String>,
    harness_override: Option<&str>,
    schemas_dir: Option<&Path>,
    assigned_hook: bool,
) -> HookResult {
    let enforced = policy_enforced(env_map) || crate::binding::raw_env_has_non_utf8_enforcement();
    let agy_hint =
        harness_override == Some("agy") || env_map.get(HOST_ENV).map(String::as_str) == Some("agy");
    if crate::binding::raw_env_has_non_utf8_enforcement() {
        return fail_closed_result(agy_hint, POLICY_DENY_MESSAGE);
    }
    let early_fail = |msg: String| {
        if enforced {
            fail_closed_result(agy_hint, POLICY_DENY_MESSAGE)
        } else {
            HookResult::fail(1, msg)
        }
    };

    if stdin_bytes.len() > MAX_EVENT_BYTES {
        return early_fail("hook payload exceeds maximum size".to_string());
    }
    let text = match std::str::from_utf8(stdin_bytes) {
        Ok(s) => s,
        Err(err) => return early_fail(format!("invalid hook payload UTF-8: {err}")),
    };
    let event: Value = match parse_unique_json(text) {
        Ok(v) => v,
        Err(err) => return early_fail(format!("invalid hook payload: {err}")),
    };
    let harness = detect_harness(harness_override, env_map, Some(&event)).to_string();
    let is_agy = harness == "agy" || agy_hint;
    let mapped_fail = |msg: String| {
        if enforced {
            fail_closed_result(is_agy, POLICY_DENY_MESSAGE)
        } else {
            HookResult::fail(1, msg)
        }
    };
    let mapping = match load_harness_mapping(&harness, schemas_dir) {
        Ok(m) => m,
        Err(err) => return mapped_fail(err.message),
    };
    let canonical = match resolve_hook_event(&mapping, &event) {
        Ok(n) => n.canonical_event,
        Err(err) => return mapped_fail(err.message),
    };
    match canonical.as_str() {
        "SessionStart" => {
            let source = event.get("source").and_then(Value::as_str);
            let managed_role = env_map.contains_key(MANAGED_POLICY_ENV);
            if managed_role || (enforced && matches!(source, Some("compact" | "clear"))) {
                return run_path_policy_hook(stdin_bytes, env_map, &mapping);
            }
            match run_intake_hook(&event, env_map, assigned_hook, &mapping) {
                Ok(val) => HookResult::ok_json(val),
                Err(err) => {
                    if enforced {
                        fail_closed_result(is_agy, POLICY_DENY_MESSAGE)
                    } else {
                        HookResult::fail(
                            err.exit_code,
                            format!("Tixology could not load the host's intake context: {err}."),
                        )
                    }
                }
            }
        }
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
        other => mapped_fail(format!("unsupported canonical hook event: {other}")),
    }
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
    let enforced = policy_enforced(env_map) || crate::binding::raw_env_has_non_utf8_enforcement();
    let agy_hint =
        harness_override == Some("agy") || env_map.get(HOST_ENV).map(String::as_str) == Some("agy");
    if crate::binding::raw_env_has_non_utf8_enforcement() {
        return fail_closed_result(agy_hint, POLICY_DENY_MESSAGE);
    }
    match catch_unwind(AssertUnwindSafe(|| {
        dispatch_hook_inner(
            stdin_bytes,
            env_map,
            harness_override,
            schemas_dir,
            assigned_hook,
        )
    })) {
        Ok(res) => res,
        Err(_) => {
            if enforced {
                fail_closed_result(agy_hint, POLICY_DENY_MESSAGE)
            } else {
                HookResult::fail(2, POLICY_DENY_MESSAGE)
            }
        }
    }
}
