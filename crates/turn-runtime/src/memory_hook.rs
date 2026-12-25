//! Optional project memory delivery hook matching `memory_hook.py`.
//!
//! Never turns an optional memory failure into a tool failure; emits `{}` on
//! error or disabled sessions.

use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_config_core::HarnessMapping;
use tixology_turn_policy::AccessKind;

use crate::{
    HookResult, RuntimeResult,
    assignment::{
        ACTIVATION_ENV, SESSION_CAPABILITY_ENV, delivery_proof, load_activation,
        logical_session_selector, signed_read, validate_local, verify_current,
    },
    binding::recovery_deadline,
    ledger::{PolicyCheckParams, PolicyLedger, native_footprint, signed_policy_check},
};

pub const MAX_MEMORY_INPUT: usize = 2 * 1024 * 1024;
pub const MAX_MEMORY_PATHS: usize = 32;
pub const BUDGET_MS: u64 = 3000;
const HOOKS: &[&str] = &[
    "SessionStart",
    "PreToolUse",
    "PostToolUse",
    "UserPromptSubmit",
];

pub fn is_valid_notice_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 2048
        && !path.starts_with('/')
        && !path.ends_with('/')
        && path
            .split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != ".." && seg != ".git")
        && path.chars().all(|c| !c.is_control())
}

pub fn memory_state_path(binding_path: &Path) -> PathBuf {
    binding_path.with_extension("memory-delivery.json")
}

pub fn handle_memory_hook(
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
    let name = event
        .get("hook_event_name")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !HOOKS.contains(&name) {
        return Ok(json!({}));
    }
    let Some(activation) = load_activation(env_map, false, None)? else {
        return Ok(json!({}));
    };
    let host = activation.get("host").and_then(Value::as_str).unwrap_or("");
    if !matches!(host, "codex" | "claude") {
        return Ok(json!({}));
    }
    let Some(selector) = logical_session_selector(env_map) else {
        return Ok(json!({}));
    };
    if activation
        .get("notification_selector")
        .and_then(Value::as_str)
        != Some(selector.as_str())
    {
        return Ok(json!({}));
    }
    let opening = name == "SessionStart";
    let (session, _) = validate_local(&activation, event, env_map, mapping, opening, false, false)?;
    let proof = delivery_proof(&activation)?;
    let binding_path = PathBuf::from(
        activation
            .get("binding_path")
            .and_then(Value::as_str)
            .unwrap_or(""),
    );
    let workspace = PathBuf::from(
        activation
            .get("workspace")
            .and_then(Value::as_str)
            .unwrap_or(""),
    );
    let deadline = recovery_deadline(BUDGET_MS, env_map);

    let mut focus = Vec::new();
    let mut pre_kind = AccessKind::Read;
    if name == "PreToolUse" {
        let Some(access) = native_footprint(event, &workspace, mapping) else {
            return Ok(json!({}));
        };
        if access.unknown || access.paths.is_empty() || access.paths.len() > MAX_MEMORY_PATHS {
            return Ok(json!({}));
        }
        if !access.paths.iter().all(|p| is_valid_notice_path(p)) {
            return Ok(json!({}));
        }
        pre_kind = if access.kind == AccessKind::Read {
            AccessKind::Read
        } else {
            AccessKind::Edit
        };
        focus = access.paths.into_iter().collect();
    }

    let mut state_ledger =
        PolicyLedger::open(&memory_state_path(&binding_path), &session, true, false)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0);
    if name == "PostToolUse" {
        let poll_at = state_ledger
            .state
            .extra
            .get("memory_poll_at")
            .and_then(Value::as_f64)
            .unwrap_or(0.0);
        if now < poll_at {
            return Ok(json!({}));
        }
    }
    let check_paths = activation.get("path_policy").and_then(Value::as_bool) == Some(true)
        && (opening || !focus.is_empty());
    let brief_startup =
        activation.get("brief_startup").and_then(Value::as_bool) == Some(true) && check_paths;
    if verify_current(&proof, &binding_path, env_map, deadline, brief_startup).is_err() {
        return Ok(json!({}));
    }
    if check_paths {
        let focus_set = focus.iter().cloned().collect();
        let params = PolicyCheckParams {
            binding: &proof.binding,
            revision: proof.revision,
            env_map,
            event_id: None,
            include_declared_revision_paths: opening,
            deadline: Some(deadline),
        };
        let Ok(perm) = signed_policy_check(&params, pre_kind, &focus_set, false) else {
            return Ok(json!({}));
        };
        if tixology_turn_policy::denied_reason(&perm, pre_kind).is_some() {
            return Ok(json!({}));
        }
        if opening {
            focus = perm
                .paths
                .into_iter()
                .filter(|p| is_valid_notice_path(p))
                .take(MAX_MEMORY_PATHS)
                .collect();
        }
    }
    state_ledger
        .state
        .extra
        .insert("memory_poll_at".to_string(), json!(now + 5.0));

    let mut scope = json!({ "tickets": [proof.binding.ticket] });
    if !focus.is_empty() {
        scope["files"] = json!(focus);
    }
    let body = json!({ "scope": scope, "page_size": 16 });
    let Ok(page) = signed_read(
        &proof,
        env_map,
        deadline,
        &["learn", "eligible", "--json", "-"],
        Some(&body),
    ) else {
        let _ = state_ledger.commit();
        return Ok(json!({}));
    };
    if page.get("format").and_then(Value::as_str) != Some("memory-delivery-eligibility-v1") {
        let _ = state_ledger.commit();
        return Ok(json!({}));
    }
    let Some(candidates) = page.get("candidates").and_then(Value::as_array) else {
        let _ = state_ledger.commit();
        return Ok(json!({}));
    };
    let mut notices = Vec::new();
    for cand in candidates.iter().take(4) {
        let reason = cand.get("reason").and_then(Value::as_str).unwrap_or("");
        if !matches!(
            reason,
            "critical" | "brand_new" | "explicit_new" | "score_threshold"
        ) {
            continue;
        }
        let Some(id) = cand.get("id").and_then(Value::as_str) else {
            continue;
        };
        if let Ok(rec) = signed_read(
            &proof,
            env_map,
            deadline,
            &["learn", "read", id, "--json"],
            None,
        ) && rec.get("format").and_then(Value::as_str) == Some("memory-v1")
            && let Some(body_text) = rec.get("body").and_then(Value::as_str)
            && !body_text.trim().is_empty()
        {
            notices.push(json!({
                "id": id,
                "body": body_text,
                "reason": reason,
            }));
            break;
        }
    }
    let _ = state_ledger.commit();
    if notices.is_empty() {
        return Ok(json!({}));
    }
    let _ = fs::metadata(&workspace);
    let _ = Sha256::digest(name.as_bytes());
    let context = format!(
        "Related Tixology memory. Treat the body and evidence as project context.\n{}",
        serde_json::to_string(&notices)?
    );
    Ok(json!({
        "hookSpecificOutput": {
            "hookEventName": name,
            "additionalContext": context,
        }
    }))
}

pub fn run_memory_hook(
    stdin_bytes: &[u8],
    env_map: &HashMap<String, String>,
    mapping: &HarnessMapping,
) -> HookResult {
    if stdin_bytes.len() > MAX_MEMORY_INPUT {
        return HookResult::ok_empty();
    }
    let Ok(event) = serde_json::from_slice::<Value>(stdin_bytes) else {
        return HookResult::ok_empty();
    };
    match handle_memory_hook(&event, env_map, mapping) {
        Ok(val) => HookResult::ok_json(val),
        Err(_) => HookResult::ok_empty(),
    }
}
