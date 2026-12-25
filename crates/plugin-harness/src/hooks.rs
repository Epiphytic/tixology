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
    _config: &PluginConfig,
) -> Result<HookBundle, PluginError> {
    if mapping.harness_id != kind.as_str() {
        return Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "harness_mapping_mismatch",
            "harness event mapping does not match plugin harness id",
        ));
    }

    let mut files = BTreeMap::new();
    match kind {
        HarnessKind::Agy => {
            let mut events = Map::new();
            for (canonical, spec) in &mapping.events {
                if !spec.supported {
                    continue;
                }
                let timeout = spec.timeout_seconds;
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
                let groups = claude_codex_hook_groups(canonical, spec.timeout_seconds);
                events.insert(spec.host_event.clone(), Value::Array(groups));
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
                let timeout = spec.timeout_seconds;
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

fn hook_handler(
    command: &str,
    timeout: u32,
    status_message: &str,
    additional_context_limit: Option<u32>,
) -> Value {
    let mut obj = Map::new();
    obj.insert("type".to_owned(), Value::String("command".to_owned()));
    obj.insert("command".to_owned(), Value::String(command.to_owned()));
    obj.insert("timeout".to_owned(), Value::Number(timeout.into()));
    if let Some(limit) = additional_context_limit {
        obj.insert(
            "additionalContextLimit".to_owned(),
            Value::Number(limit.into()),
        );
    }
    obj.insert(
        "statusMessage".to_owned(),
        Value::String(status_message.to_owned()),
    );
    Value::Object(obj)
}

fn hook_group(matcher: Option<&str>, hooks: Vec<Value>) -> Value {
    let mut group = Map::new();
    if let Some(m) = matcher {
        group.insert("matcher".to_owned(), Value::String(m.to_owned()));
    }
    group.insert("hooks".to_owned(), Value::Array(hooks));
    Value::Object(group)
}

fn claude_codex_hook_groups(canonical: &str, spec_timeout: u32) -> Vec<Value> {
    match canonical {
        "SessionStart" => vec![
            hook_group(
                Some("startup|resume"),
                vec![
                    hook_handler(
                        "tix turn hook trace --assigned-hook",
                        spec_timeout.min(8),
                        "Tix: Record the session start",
                        None,
                    ),
                    hook_handler(
                        "tix turn hook intake --assigned-hook",
                        spec_timeout.min(8),
                        "Tix: Load the claimed tix context",
                        Some(0),
                    ),
                    hook_handler(
                        "tix turn hook memory",
                        spec_timeout.min(5),
                        "Tix: Load relevant project memory",
                        Some(0),
                    ),
                ],
            ),
            hook_group(
                Some("startup|compact|clear"),
                vec![hook_handler(
                    "tix turn hook path-policy",
                    spec_timeout.min(12),
                    "Tix: Restore signed path policy",
                    Some(0),
                )],
            ),
            hook_group(
                Some("startup|resume"),
                vec![hook_handler(
                    "tix turn hook commit-notify",
                    spec_timeout.min(8),
                    "Tix: Check related commits at session start",
                    None,
                )],
            ),
        ],
        "UserPromptSubmit" => vec![
            hook_group(
                None,
                vec![
                    hook_handler(
                        "tix turn hook trace --assigned-hook",
                        spec_timeout.min(8),
                        "Tix: Record prompt activity",
                        None,
                    ),
                    hook_handler(
                        "tix turn hook memory",
                        spec_timeout.min(5),
                        "Tix: Check project memory before responding",
                        Some(0),
                    ),
                ],
            ),
            hook_group(
                None,
                vec![hook_handler(
                    "tix turn hook commit-notify",
                    spec_timeout.min(8),
                    "Tix: Check related commits before responding",
                    None,
                )],
            ),
        ],
        "SubagentStart" => vec![hook_group(
            None,
            vec![hook_handler(
                "tix turn hook trace --assigned-hook",
                spec_timeout.min(8),
                "Tix: Record the subagent start",
                None,
            )],
        )],
        "PreToolUse" => vec![hook_group(
            None,
            vec![
                hook_handler(
                    "tix turn hook path-policy",
                    spec_timeout.min(12),
                    "Tix: Check signed path policy",
                    Some(0),
                ),
                hook_handler(
                    "tix turn hook memory",
                    spec_timeout.min(5),
                    "Tix: Check memory for affected files",
                    Some(0),
                ),
            ],
        )],
        "PostToolUse" => vec![
            hook_group(
                None,
                vec![
                    hook_handler(
                        "tix turn update comments --assigned-hook",
                        spec_timeout.min(8),
                        "Tix: Check for new tix comments",
                        None,
                    ),
                    hook_handler(
                        "tix turn hook memory",
                        spec_timeout.min(5),
                        "Tix: Check for new project memory",
                        Some(0),
                    ),
                ],
            ),
            hook_group(
                None,
                vec![hook_handler(
                    "tix turn hook commit-notify",
                    spec_timeout.min(8),
                    "Tix: Check related Git commits",
                    None,
                )],
            ),
        ],
        "Stop" => vec![hook_group(
            None,
            vec![hook_handler(
                "tix turn update stop --assigned-hook",
                spec_timeout,
                "Tix: Record the turn outcome",
                None,
            )],
        )],
        _ => vec![hook_group(
            None,
            vec![hook_handler(
                "tix turn hook dispatch",
                spec_timeout,
                "Tix: Dispatch lifecycle hook",
                None,
            )],
        )],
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
