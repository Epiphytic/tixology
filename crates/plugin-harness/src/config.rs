//! Central configuration resolution for all four coding harness plugins.
//!
//! Every model, argument list, worker count, orchestrator, placement target,
//! executable, and timeout is resolved strictly from central configuration
//! (`.tixology/config.toml` + host overlay + external `HarnessMapping` schema)
//! with zero hardcoded harness defaults.

use std::{collections::BTreeMap, path::Path};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tixology_config_core::{
    model::CentralConfig,
    placement::resolve_effective_placement,
    validate::{
        check_secret_hygiene_args, check_secret_hygiene_entry, check_secret_hygiene_string,
        has_errors, validate_secret_ref,
    },
};
use tixology_plugin_sdk::{
    PluginConfig, PluginError, PluginErrorKind, PluginPermissions,
    schema_subset::validate_object_against_schema, validate::secret_ref_within_scope,
};
use tixology_turn_runtime::dispatch::load_harness_mapping;

use crate::{HarnessKind, preflight::validate_opencode_server_url};

pub const VALID_ORCHESTRATORS: &[&str] = &[
    "native-pool",
    "local",
    "devcontainer",
    "localvm",
    "kubernetes",
    "gcp",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessResolvedConfig {
    pub harness_id: String,
    pub executable: String,
    pub model: String,
    #[serde(default)]
    pub args: Vec<String>,
    pub count: u32,
    pub orchestrator: String,
    pub placement: String,
    pub timeout_seconds: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_pin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_password_ref: Option<String>,
}

impl HarnessResolvedConfig {
    pub fn kind(&self) -> Result<HarnessKind, PluginError> {
        HarnessKind::parse(&self.harness_id)
    }

    pub fn to_plugin_config(
        &self,
        revision: u64,
        granted_permissions: PluginPermissions,
    ) -> PluginConfig {
        let mut values = Map::new();
        values.insert(
            "executable".to_owned(),
            Value::String(self.executable.clone()),
        );
        values.insert("model".to_owned(), Value::String(self.model.clone()));
        values.insert(
            "args".to_owned(),
            Value::Array(self.args.iter().cloned().map(Value::String).collect()),
        );
        values.insert("count".to_owned(), Value::Number(self.count.into()));
        values.insert(
            "orchestrator".to_owned(),
            Value::String(self.orchestrator.clone()),
        );
        if let Some(preset) = &self.preset {
            values.insert("preset".to_owned(), Value::String(preset.clone()));
        }
        values.insert(
            "timeout_seconds".to_owned(),
            Value::Number(self.timeout_seconds.into()),
        );
        if let Some(pin) = &self.release_pin {
            values.insert("release_pin".to_owned(), Value::String(pin.clone()));
        }
        if let Some(url) = &self.server_url {
            values.insert("server_url".to_owned(), Value::String(url.clone()));
        }
        let mut secret_refs = BTreeMap::new();
        if let Some(pw_ref) = &self.server_password_ref {
            values.insert(
                "server_password_ref".to_owned(),
                Value::String(pw_ref.clone()),
            );
            secret_refs.insert("server_password_ref".to_owned(), pw_ref.clone());
        }
        PluginConfig {
            plugin_id: self.harness_id.clone(),
            revision,
            values,
            secret_refs,
            granted_permissions,
        }
    }
}

pub fn is_valid_release_pin(pin: &str) -> bool {
    let Some((sha, digest)) = pin.split_once(':') else {
        return false;
    };
    sha.len() == 40
        && sha
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && digest.len() == 64
        && digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Validate a harness plugin config map against the embedded `schema.json` and
/// extra type/hygiene invariants (never echoing secret canary values).
pub fn validate_harness_config_values(
    kind: HarnessKind,
    values: &Map<String, Value>,
) -> Result<(), PluginError> {
    let schema = crate::plugin_schema(kind);
    let manifest = crate::manifest(kind);
    let mut diags = Vec::new();

    for (idx, (k, v)) in values.iter().enumerate() {
        check_secret_hygiene_entry("values", k, idx, v, &mut diags);
    }
    validate_object_against_schema("values", values, &schema, &mut diags);

    if let Some(args_val) = values.get("args") {
        let Some(arr) = args_val.as_array() else {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_harness_args",
                "harness args must be an array of strings",
            ));
        };
        let mut parsed_args = Vec::with_capacity(arr.len());
        for item in arr {
            let Some(s) = item.as_str() else {
                return Err(PluginError::new(
                    PluginErrorKind::InvalidConfig,
                    "invalid_harness_args",
                    "every harness arg must be a string",
                ));
            };
            if s.is_empty() || s.len() > 512 {
                return Err(PluginError::new(
                    PluginErrorKind::InvalidConfig,
                    "invalid_harness_args",
                    "harness arg length must be between 1 and 512 characters",
                ));
            }
            parsed_args.push(s.to_owned());
        }
        check_secret_hygiene_args("values.args", &parsed_args, &mut diags);
    }

    if let Some(exec_val) = values.get("executable").and_then(Value::as_str) {
        if exec_val.trim().is_empty() || exec_val.contains('\0') {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_harness_executable",
                "harness executable must be non-empty and must not contain NUL bytes",
            ));
        }
        check_secret_hygiene_string("values.executable", exec_val, &mut diags);
    }

    if let Some(model_val) = values.get("model").and_then(Value::as_str) {
        if model_val.trim().is_empty() {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_harness_model",
                "harness model must not be blank",
            ));
        }
        check_secret_hygiene_string("values.model", model_val, &mut diags);
    }

    if let Some(pin_val) = values.get("release_pin") {
        let Some(pin) = pin_val.as_str() else {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_release_pin",
                "codex release_pin must be a string",
            ));
        };
        if kind != HarnessKind::Codex || !is_valid_release_pin(pin) {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_release_pin",
                "codex release_pin must be <40-hex-commit>:<64-hex-manifest-sha256>",
            ));
        }
    }

    if let Some(url_val) = values.get("server_url") {
        let Some(url_str) = url_val.as_str() else {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_server_url",
                "opencode server_url must be a string",
            ));
        };
        if kind != HarnessKind::Opencode {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_server_url",
                "server_url is only valid for opencode",
            ));
        }
        validate_opencode_server_url(url_str)?;
    }

    if let Some(pw_val) = values.get("server_password_ref") {
        let Some(pw_ref) = pw_val.as_str() else {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_secret_ref",
                "opencode server_password_ref must be a secret:// string",
            ));
        };
        if kind != HarnessKind::Opencode || !validate_secret_ref(pw_ref) {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_secret_ref",
                "opencode server_password_ref must be a valid secret:// reference",
            ));
        }
        if !manifest
            .permissions
            .secret_scopes
            .iter()
            .any(|scope| secret_ref_within_scope(pw_ref, scope))
        {
            return Err(PluginError::new(
                PluginErrorKind::PermissionDenied,
                "permission_denied",
                "server_password_ref is outside opencode declared secret scopes",
            ));
        }
    }

    if has_errors(&diags) {
        return Err(PluginError::with_diagnostics(
            PluginErrorKind::InvalidConfig,
            "invalid_config",
            "harness plugin configuration failed validation",
            diags,
        ));
    }
    Ok(())
}

/// Resolve a complete `HarnessResolvedConfig` strictly from `CentralConfig` and
/// the externalized `HarnessMapping` schema (no hardcoded model/arg/count/orchestrator defaults).
pub fn resolve_harness_config(
    central: &CentralConfig,
    harness_id: Option<&str>,
    profile: Option<&str>,
    preset: Option<&str>,
    schemas_dir: Option<&Path>,
) -> Result<HarnessResolvedConfig, PluginError> {
    let selected_profile = match profile {
        Some(name) => Some(central.agents.profiles.get(name).ok_or_else(|| {
            PluginError::new(
                PluginErrorKind::NotFound,
                "unknown_agent_profile",
                "requested agent profile is not defined in central configuration",
            )
        })?),
        None => None,
    };

    let selected_preset_by_arg = match preset {
        Some(name) => Some((
            name,
            central.agents.presets.get(name).ok_or_else(|| {
                PluginError::new(
                    PluginErrorKind::NotFound,
                    "unknown_agent_preset",
                    "requested model/arg preset is not defined in central configuration",
                )
            })?,
        )),
        None => None,
    };

    let effective_harness_str = match harness_id {
        Some(id) => id,
        None => match selected_profile {
            Some(p) => p.harness.as_str(),
            None => match selected_preset_by_arg {
                Some((_, pr)) => pr.harness.as_str(),
                None => central.agents.default_harness.as_str(),
            },
        },
    };
    let kind = HarnessKind::parse(effective_harness_str)?;

    if let Some(p) = selected_profile
        && p.harness != kind.as_str()
    {
        return Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "profile_harness_mismatch",
            "selected agent profile belongs to a different harness",
        ));
    }

    let plugin_settings = central
        .plugins
        .settings
        .get(kind.as_str())
        .map(|m| {
            m.iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect::<Map<String, Value>>()
        })
        .unwrap_or_default();
    if !plugin_settings.is_empty() {
        validate_harness_config_values(kind, &plugin_settings)?;
    }

    let settings_preset_name = plugin_settings.get("preset").and_then(Value::as_str);
    let selected_preset_by_settings = match settings_preset_name {
        Some(name) => Some((
            name,
            central.agents.presets.get(name).ok_or_else(|| {
                PluginError::new(
                    PluginErrorKind::NotFound,
                    "unknown_agent_preset",
                    "plugin settings reference an unknown preset in central configuration",
                )
            })?,
        )),
        None => None,
    };

    let profile_preset_name = selected_profile.and_then(|p| p.preset.as_deref());
    let effective_preset_entry = match selected_preset_by_arg {
        Some((name, pr)) => Some((name, pr)),
        None => match selected_preset_by_settings {
            Some((name, pr)) => Some((name, pr)),
            None => match profile_preset_name {
                Some(name) => Some((
                    name,
                    central.agents.presets.get(name).ok_or_else(|| {
                        PluginError::new(
                            PluginErrorKind::NotFound,
                            "unknown_agent_preset",
                            "agent profile references an unknown preset in central configuration",
                        )
                    })?,
                )),
                None => None,
            },
        },
    };
    if let Some((_, pr)) = effective_preset_entry
        && pr.harness != kind.as_str()
    {
        return Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "preset_harness_mismatch",
            "selected preset belongs to a different harness",
        ));
    }

    let mapping = load_harness_mapping(kind.as_str(), schemas_dir).map_err(|err| {
        PluginError::new(
            PluginErrorKind::InvalidConfig,
            err.code,
            format!("failed to load harness mapping: {}", err.message),
        )
    })?;

    // Precedence: plugins.settings.<id> > explicit preset arg > plugins.settings.<id>.preset > profile > profile preset > central preset > central defaults.
    let explicit_preset_val = selected_preset_by_arg.map(|(_, pr)| pr);
    let settings_preset_val = selected_preset_by_settings.map(|(_, pr)| pr);
    let effective_preset_val = effective_preset_entry.map(|(_, pr)| pr);

    let executable = plugin_settings
        .get("executable")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| mapping.executable.clone());

    let model = plugin_settings
        .get("model")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| explicit_preset_val.map(|pr| pr.model.clone()))
        .or_else(|| settings_preset_val.map(|pr| pr.model.clone()))
        .or_else(|| selected_profile.map(|p| p.model.clone()))
        .or_else(|| effective_preset_val.map(|pr| pr.model.clone()))
        .or_else(|| {
            central
                .agents
                .presets
                .values()
                .find(|pr| pr.harness == kind.as_str())
                .map(|pr| pr.model.clone())
        })
        .or_else(|| {
            central
                .agents
                .profiles
                .values()
                .find(|p| p.harness == kind.as_str())
                .map(|p| p.model.clone())
        })
        .or_else(|| {
            if central.listeners.review.harness == kind.as_str() {
                central.listeners.review.model.clone()
            } else {
                None
            }
        })
        .or_else(|| mapping.model_presets.values().next().map(|m| m.model.clone()))
        .ok_or_else(|| {
            PluginError::new(
                PluginErrorKind::InvalidConfig,
                "missing_harness_model",
                "no model is configured for this harness in central configuration or harness mapping",
            )
        })?;

    let args = if let Some(arr) = plugin_settings.get("args").and_then(Value::as_array) {
        arr.iter()
            .map(|v| v.as_str().expect("validated above").to_owned())
            .collect()
    } else if let Some(pr) = explicit_preset_val {
        pr.args.clone()
    } else if let Some(pr) = settings_preset_val {
        pr.args.clone()
    } else if let Some(p) = selected_profile {
        if !p.args.is_empty() {
            p.args.clone()
        } else if let Some(pr) = effective_preset_val {
            pr.args.clone()
        } else {
            mapping.default_args.clone()
        }
    } else if let Some(pr) = effective_preset_val {
        pr.args.clone()
    } else if central.listeners.review.harness == kind.as_str()
        && !central.listeners.review.args.is_empty()
    {
        central.listeners.review.args.clone()
    } else {
        mapping.default_args.clone()
    };

    let count = plugin_settings
        .get("count")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .or_else(|| selected_profile.and_then(|p| p.count))
        .unwrap_or(central.agents.default_count);
    if count == 0 || count > central.agents.max_count {
        return Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_worker_count",
            format!(
                "harness worker count ({count}) must be between 1 and agents.max_count ({})",
                central.agents.max_count
            ),
        ));
    }

    let orchestrator = plugin_settings
        .get("orchestrator")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| selected_profile.map(|p| p.orchestrator.clone()))
        .unwrap_or_else(|| central.agents.default_orchestrator.clone());
    if !VALID_ORCHESTRATORS.contains(&orchestrator.as_str()) {
        return Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_orchestrator",
            "orchestrator is not a supported central configuration orchestrator",
        ));
    }

    let placement = resolve_effective_placement(
        &central.placement,
        selected_profile.and_then(|p| p.placement.as_deref()),
    )
    .map_err(PluginError::from)?
    .target;

    let manifest = crate::manifest(kind);
    let timeout_seconds = plugin_settings
        .get("timeout_seconds")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(manifest.lifecycle.preflight_timeout_seconds);

    let release_pin = plugin_settings
        .get("release_pin")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let server_url = plugin_settings
        .get("server_url")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let server_password_ref = plugin_settings
        .get("server_password_ref")
        .and_then(Value::as_str)
        .map(str::to_owned);

    let resolved = HarnessResolvedConfig {
        harness_id: kind.as_str().to_owned(),
        executable,
        model,
        args,
        count,
        orchestrator,
        placement,
        timeout_seconds,
        profile: profile.map(str::to_owned),
        preset: effective_preset_entry.map(|(name, _)| name.to_owned()),
        release_pin,
        server_url,
        server_password_ref,
    };
    let tmp = resolved.to_plugin_config(1, manifest.permissions);
    validate_harness_config_values(kind, &tmp.values)?;
    Ok(resolved)
}
