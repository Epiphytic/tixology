//! Externalized hook bundle rendering and unified hook dispatch delegation.

use std::{
    collections::{BTreeMap, HashMap},
    path::Path,
};

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tixology_config_core::mappings::HarnessMapping;
use tixology_plugin_sdk::{HookBundle, PluginConfig, PluginError, PluginErrorKind};
use tixology_turn_runtime::{HookResult, dispatch::dispatch_hook};

use crate::HarnessKind;

/// Render the deterministic host-native hook configuration bundle strictly from
/// the externalized `HarnessMapping` events, matchers, and timeouts.
pub fn render_hook_bundle(
    kind: HarnessKind,
    mapping: &HarnessMapping,
    config: &PluginConfig,
) -> Result<HookBundle, PluginError> {
    if mapping.harness_id != kind.as_str() {
        return Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "harness_mapping_mismatch",
            "harness event mapping does not match plugin harness id",
        ));
    }
    let config_timeout = config
        .values
        .get("timeout_seconds")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok());

    let mut files = BTreeMap::new();
    match kind {
        HarnessKind::Agy => {
            let mut events = Map::new();
            for (canonical, spec) in &mapping.events {
                if !spec.supported {
                    continue;
                }
                let timeout = spec
                    .timeout_seconds
                    .min(config_timeout.unwrap_or(spec.timeout_seconds));
                let command = agy_hook_command(canonical);
                let handler = json!({
                    "type": "command",
                    "command": command,
                    "timeout": timeout,
                });
                let entry = if let Some(matcher) = &spec.matcher {
                    json!([{ "matcher": matcher, "hooks": [handler] }])
                } else {
                    json!([handler])
                };
                events.insert(spec.host_event.clone(), entry);
            }
            let doc = json!({ "tixology-turn": Value::Object(events) });
            files.insert(
                "hooks.json".to_owned(),
                serde_json::to_string_pretty(&doc).map_err(|_| {
                    PluginError::new(
                        PluginErrorKind::InvalidConfig,
                        "hook_serialize_error",
                        "failed to serialize agy hooks.json",
                    )
                })?,
            );
        }
        HarnessKind::Claude | HarnessKind::Codex => {
            let mut events = Map::new();
            for (canonical, spec) in &mapping.events {
                if !spec.supported {
                    continue;
                }
                let timeout = spec
                    .timeout_seconds
                    .min(config_timeout.unwrap_or(spec.timeout_seconds));
                let mut handlers = Vec::new();
                for (subcmd, status_msg) in claude_codex_hook_commands(canonical) {
                    handlers.push(json!({
                        "type": "command",
                        "command": subcmd,
                        "timeout": timeout,
                        "statusMessage": status_msg,
                    }));
                }
                let mut group = Map::new();
                if let Some(matcher) = &spec.matcher {
                    group.insert("matcher".to_owned(), Value::String(matcher.clone()));
                }
                group.insert("hooks".to_owned(), Value::Array(handlers));
                events.insert(
                    spec.host_event.clone(),
                    Value::Array(vec![Value::Object(group)]),
                );
            }
            let doc = json!({ "hooks": Value::Object(events) });
            files.insert(
                "hooks/hooks.json".to_owned(),
                serde_json::to_string_pretty(&doc).map_err(|_| {
                    PluginError::new(
                        PluginErrorKind::InvalidConfig,
                        "hook_serialize_error",
                        "failed to serialize hooks/hooks.json",
                    )
                })?,
            );
        }
        HarnessKind::Opencode => {
            let mut events = Map::new();
            for (canonical, spec) in &mapping.events {
                if !spec.supported {
                    continue;
                }
                let timeout = spec
                    .timeout_seconds
                    .min(config_timeout.unwrap_or(spec.timeout_seconds));
                events.insert(
                    canonical.clone(),
                    json!({
                        "endpoint": spec.host_event,
                        "timeout": timeout,
                        "envelope_format": mapping.hook_envelope_format,
                    }),
                );
            }
            let doc = json!({
                "harness_id": kind.as_str(),
                "format": mapping.hook_envelope_format,
                "events": Value::Object(events),
            });
            files.insert(
                "hooks/opencode-v2.json".to_owned(),
                serde_json::to_string_pretty(&doc).map_err(|_| {
                    PluginError::new(
                        PluginErrorKind::InvalidConfig,
                        "hook_serialize_error",
                        "failed to serialize opencode hook bundle",
                    )
                })?,
            );
        }
    }

    let mut hasher = Sha256::new();
    hasher.update(mapping.hook_envelope_format.as_bytes());
    hasher.update(b"\0");
    for (name, content) in &files {
        hasher.update(name.as_bytes());
        hasher.update(b"\0");
        hasher.update(content.as_bytes());
        hasher.update(b"\0");
    }
    let digest_sha256 = hex::encode(hasher.finalize());

    Ok(HookBundle {
        format: mapping.hook_envelope_format.clone(),
        files,
        digest_sha256,
    })
}

fn agy_hook_command(canonical: &str) -> &'static str {
    match canonical {
        "SessionStart" => "tix turn hook intake --harness agy --assigned-hook",
        "PreInvocation" => "tix turn update comments --harness agy --assigned-hook",
        "PreToolUse" => "tix turn hook path-policy --harness agy",
        "Stop" => "tix turn update stop --harness agy --assigned-hook",
        _ => "tix turn hook dispatch --harness agy",
    }
}

fn claude_codex_hook_commands(canonical: &str) -> Vec<(&'static str, &'static str)> {
    match canonical {
        "SessionStart" => vec![
            (
                "tix turn hook trace --assigned-hook",
                "Tix: Record the session start",
            ),
            (
                "tix turn hook intake --assigned-hook",
                "Tix: Load the claimed tix context",
            ),
            (
                "tix turn hook path-policy",
                "Tix: Restore signed path policy",
            ),
        ],
        "UserPromptSubmit" => vec![
            (
                "tix turn hook trace --assigned-hook",
                "Tix: Record prompt activity",
            ),
            (
                "tix turn hook memory",
                "Tix: Check project memory before responding",
            ),
        ],
        "SubagentStart" => vec![(
            "tix turn hook trace --assigned-hook",
            "Tix: Record the subagent start",
        )],
        "PreToolUse" => vec![("tix turn hook path-policy", "Tix: Check signed path policy")],
        "PostToolUse" => vec![
            (
                "tix turn update comments --assigned-hook",
                "Tix: Check for new tix comments",
            ),
            ("tix turn hook memory", "Tix: Check for new project memory"),
        ],
        "Stop" => vec![(
            "tix turn update stop --assigned-hook",
            "Tix: Record the turn outcome",
        )],
        _ => vec![("tix turn hook dispatch", "Tix: Dispatch lifecycle hook")],
    }
}

/// Delegate hook enforcement directly to `tixology-turn-runtime` with no duplicated policy logic.
pub fn dispatch_harness_hook(
    kind: HarnessKind,
    stdin_bytes: &[u8],
    env_map: &mut HashMap<String, String>,
    schemas_dir: Option<&Path>,
    assigned_hook: bool,
) -> HookResult {
    dispatch_hook(
        stdin_bytes,
        env_map,
        Some(kind.as_str()),
        schemas_dir,
        assigned_hook,
    )
}
