//! External versioned harness mappings and runtime profiles validation.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::{
    SUPPORTED_SCHEMA_VERSION,
    error::{ConfigDiagnostic, ConfigError, DiagnosticSeverity, sanitize_serde_error},
    model::CentralConfig,
    parse::parse_json_unique,
    validate::{
        VALID_HARNESSES, check_secret_hygiene_args, is_valid_image_digest, is_valid_k8s_namespace,
        validate_secret_ref,
    },
};

const VALID_ENVELOPE_FORMATS: &[&str] = &["agy", "claude", "codex", "opencode-v2"];
const VALID_CLOUD_PROVIDERS: &[&str] = &["gcp", "cloudflare"];
const VALID_SANDBOX_KINDS: &[&str] = &["devcontainer", "localvm", "kubernetes"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessMapping {
    pub schema_version: u32,
    pub harness_id: String,
    pub display_name: String,
    pub executable: String,
    pub hook_envelope_format: String,
    pub event_field: String,
    pub events: BTreeMap<String, HarnessEventSpec>,
    pub tools: HarnessToolsSpec,
    #[serde(default)]
    pub default_args: Vec<String>,
    #[serde(default)]
    pub model_presets: BTreeMap<String, HarnessModelPreset>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessEventSpec {
    pub host_event: String,
    pub timeout_seconds: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matcher: Option<String>,
    pub supported: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessToolsSpec {
    pub shell_tools: Vec<String>,
    pub patch_tools: Vec<String>,
    pub exact_read_keys: BTreeMap<String, String>,
    pub exact_edit_keys: BTreeMap<String, String>,
    pub search_read_keys: BTreeMap<String, SearchKeySpec>,
    pub no_repository_access: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchKeySpec {
    pub path_key: String,
    pub optional: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessModelPreset {
    pub model: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeProfiles {
    pub schema_version: u32,
    pub model_presets: BTreeMap<String, RuntimeModelPreset>,
    pub cloud_profiles: BTreeMap<String, RuntimeCloudProfile>,
    pub sandbox_profiles: BTreeMap<String, RuntimeSandboxProfile>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeModelPreset {
    pub harness: String,
    pub model: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeCloudProfile {
    pub provider: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_name: Option<String>,
    pub secret_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeSandboxProfile {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpus: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pids_limit: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

pub fn validate_harness_mapping_json(raw: &str) -> Result<HarnessMapping, ConfigError> {
    let value = parse_json_unique(raw)?;
    let mapping: HarnessMapping = serde_json::from_value(value)
        .map_err(|err| ConfigError::new("schema_error", sanitize_serde_error(&err)))?;

    let mut diags = Vec::new();
    if mapping.schema_version != SUPPORTED_SCHEMA_VERSION {
        diags.push(ConfigDiagnostic::error(
            "unsupported_schema_version",
            "schema_version",
            format!(
                "unsupported schema_version {}; expected {SUPPORTED_SCHEMA_VERSION}",
                mapping.schema_version
            ),
        ));
    }
    if !VALID_HARNESSES.contains(&mapping.harness_id.as_str()) {
        diags.push(ConfigDiagnostic::error(
            "invalid_harness",
            "harness_id",
            "unknown harness_id",
        ));
    }
    if !VALID_ENVELOPE_FORMATS.contains(&mapping.hook_envelope_format.as_str()) {
        diags.push(ConfigDiagnostic::error(
            "invalid_envelope_format",
            "hook_envelope_format",
            "unknown hook_envelope_format",
        ));
    }
    if mapping.display_name.trim().is_empty() {
        diags.push(ConfigDiagnostic::error(
            "empty_field",
            "display_name",
            "display_name must not be empty",
        ));
    }
    if mapping.executable.trim().is_empty() {
        diags.push(ConfigDiagnostic::error(
            "empty_field",
            "executable",
            "executable must not be empty",
        ));
    }
    if mapping.event_field.trim().is_empty() {
        diags.push(ConfigDiagnostic::error(
            "empty_field",
            "event_field",
            "event_field must not be empty",
        ));
    }
    if mapping.events.is_empty() {
        diags.push(ConfigDiagnostic::error(
            "empty_events",
            "events",
            "harness mapping must declare at least one event",
        ));
    }
    for (idx, (event_name, spec)) in mapping.events.iter().enumerate() {
        let safe_event = crate::validate::redact_key_name(event_name, idx);
        let base = format!("events.{safe_event}");
        if spec.host_event.trim().is_empty() {
            diags.push(ConfigDiagnostic::error(
                "empty_field",
                format!("{base}.host_event"),
                "host_event must not be empty",
            ));
        }
        if spec.timeout_seconds == 0 || spec.timeout_seconds > 300 {
            diags.push(ConfigDiagnostic::error(
                "invalid_timeout",
                format!("{base}.timeout_seconds"),
                format!(
                    "timeout_seconds must be within 1..=300, got {}",
                    spec.timeout_seconds
                ),
            ));
        }
    }
    let has_any_tool = !mapping.tools.shell_tools.is_empty()
        || !mapping.tools.patch_tools.is_empty()
        || !mapping.tools.exact_read_keys.is_empty()
        || !mapping.tools.exact_edit_keys.is_empty()
        || !mapping.tools.search_read_keys.is_empty();
    if !has_any_tool {
        diags.push(ConfigDiagnostic::error(
            "empty_tools",
            "tools",
            "harness mapping must declare at least one tool table entry",
        ));
    }
    check_secret_hygiene_args("default_args", &mapping.default_args, &mut diags);
    for (idx, (name, preset)) in mapping.model_presets.iter().enumerate() {
        let safe_name = crate::validate::redact_key_name(name, idx);
        check_secret_hygiene_args(
            &format!("model_presets.{safe_name}.args"),
            &preset.args,
            &mut diags,
        );
    }

    if !diags.is_empty() {
        return Err(ConfigError::with_diagnostics(
            "validation_error",
            "harness mapping failed validation",
            diags,
        ));
    }
    Ok(mapping)
}

pub fn validate_runtime_profiles_json(raw: &str) -> Result<RuntimeProfiles, ConfigError> {
    let value = parse_json_unique(raw)?;
    let profiles: RuntimeProfiles = serde_json::from_value(value)
        .map_err(|err| ConfigError::new("schema_error", sanitize_serde_error(&err)))?;

    let mut diags = Vec::new();
    if profiles.schema_version != SUPPORTED_SCHEMA_VERSION {
        diags.push(ConfigDiagnostic::error(
            "unsupported_schema_version",
            "schema_version",
            format!(
                "unsupported schema_version {}; expected {SUPPORTED_SCHEMA_VERSION}",
                profiles.schema_version
            ),
        ));
    }

    for (idx, (name, preset)) in profiles.model_presets.iter().enumerate() {
        let safe_name = crate::validate::redact_key_name(name, idx);
        let base = format!("model_presets.{safe_name}");
        if !VALID_HARNESSES.contains(&preset.harness.as_str()) {
            diags.push(ConfigDiagnostic::error(
                "invalid_harness",
                format!("{base}.harness"),
                "unknown harness",
            ));
        }
        if preset.model.trim().is_empty() {
            diags.push(ConfigDiagnostic::error(
                "empty_model",
                format!("{base}.model"),
                "preset model must not be empty",
            ));
        }
        check_secret_hygiene_args(&format!("{base}.args"), &preset.args, &mut diags);
    }

    for (idx, (name, cloud)) in profiles.cloud_profiles.iter().enumerate() {
        let safe_name = crate::validate::redact_key_name(name, idx);
        let base = format!("cloud_profiles.{safe_name}");
        if !VALID_CLOUD_PROVIDERS.contains(&cloud.provider.as_str()) {
            diags.push(ConfigDiagnostic::error(
                "invalid_cloud_provider",
                format!("{base}.provider"),
                "unknown cloud provider",
            ));
        }
        if !validate_secret_ref(&cloud.secret_ref) {
            diags.push(ConfigDiagnostic::error(
                "invalid_secret_ref",
                format!("{base}.secret_ref"),
                "secret reference field must match secret://<segment>(/<segment>)*",
            ));
        }
    }

    for (idx, (name, sb)) in profiles.sandbox_profiles.iter().enumerate() {
        let safe_name = crate::validate::redact_key_name(name, idx);
        let base = format!("sandbox_profiles.{safe_name}");
        if !VALID_SANDBOX_KINDS.contains(&sb.kind.as_str()) {
            diags.push(ConfigDiagnostic::error(
                "invalid_sandbox_kind",
                format!("{base}.kind"),
                "unknown sandbox kind",
            ));
        }
        if let Some(ref digest) = sb.image_digest
            && !is_valid_image_digest(digest)
        {
            diags.push(ConfigDiagnostic::error(
                "invalid_image_digest",
                format!("{base}.image_digest"),
                "image_digest must be 'sha256:placeholder' or 'sha256:<64 lowercase hex chars>'",
            ));
        }
        if let Some(ref ns) = sb.namespace
            && !is_valid_k8s_namespace(ns)
        {
            diags.push(ConfigDiagnostic::error(
                "invalid_kubernetes_namespace",
                format!("{base}.namespace"),
                "invalid Kubernetes namespace",
            ));
        }
        if let Some(cpus) = sb.cpus
            && (!cpus.is_finite() || cpus <= 0.0 || cpus > 128.0)
        {
            diags.push(ConfigDiagnostic::error(
                "invalid_cpus",
                format!("{base}.cpus"),
                "cpus must be finite and within (0, 128]",
            ));
        }
        if let Some(pids) = sb.pids_limit
            && (pids == 0 || pids > 65536)
        {
            diags.push(ConfigDiagnostic::error(
                "invalid_pids_limit",
                format!("{base}.pids_limit"),
                "pids_limit must be within 1..=65536",
            ));
        }
    }

    if !diags.is_empty() {
        return Err(ConfigError::with_diagnostics(
            "validation_error",
            "runtime profiles failed validation",
            diags,
        ));
    }
    Ok(profiles)
}

pub fn validate_config_with_externals(
    config: &CentralConfig,
    profiles: Option<&RuntimeProfiles>,
    mappings: &[HarnessMapping],
) -> Vec<ConfigDiagnostic> {
    let mut diags = Vec::new();
    let known_harnesses: BTreeSet<&str> = mappings.iter().map(|m| m.harness_id.as_str()).collect();

    if !mappings.is_empty() {
        if !known_harnesses.contains(config.agents.default_harness.as_str()) {
            diags.push(ConfigDiagnostic::error(
                "missing_harness_mapping",
                "agents.default_harness",
                format!(
                    "no harness mapping loaded for '{}'",
                    config.agents.default_harness
                ),
            ));
        }
        if !known_harnesses.contains(config.listeners.review.harness.as_str()) {
            diags.push(ConfigDiagnostic::error(
                "missing_harness_mapping",
                "listeners.review.harness",
                format!(
                    "no harness mapping loaded for '{}'",
                    config.listeners.review.harness
                ),
            ));
        }
    }

    for (idx, (name, profile)) in config.agents.profiles.iter().enumerate() {
        let safe_name = crate::validate::redact_key_name(name, idx);
        let base = format!("agents.profiles.{safe_name}");
        if let Some(ref preset_name) = profile.preset {
            let in_inline = config.agents.presets.contains_key(preset_name);
            let in_ext = profiles.is_some_and(|ext| ext.model_presets.contains_key(preset_name));
            if profiles.is_some() {
                if !in_inline && !in_ext {
                    diags.push(ConfigDiagnostic::error(
                        "unknown_preset",
                        format!("{base}.preset"),
                        format!("preset '{preset_name}' not found in config or runtime profiles"),
                    ));
                }
            } else if !in_inline {
                let path = format!("{base}.preset");
                let message = format!("preset '{preset_name}' not found in config");
                diags.push(if config.agents.presets.is_empty() {
                    ConfigDiagnostic::warning("unknown_preset", path, message)
                } else {
                    ConfigDiagnostic::error("unknown_preset", path, message)
                });
            }
        }
        if let Some(ref cp) = profile.cloud_profile {
            let in_inline = config.clouds.gcp.profiles.contains_key(cp)
                || config.clouds.cloudflare.profiles.contains_key(cp);
            let in_ext = profiles.is_some_and(|ext| ext.cloud_profiles.contains_key(cp));
            if !in_inline && !in_ext {
                let path = format!("{base}.cloud_profile");
                diags.push(if profiles.is_some() {
                    ConfigDiagnostic::error(
                        "unknown_cloud_profile",
                        path,
                        format!("cloud_profile '{cp}' not found in config or runtime profiles"),
                    )
                } else {
                    ConfigDiagnostic::warning(
                        "unknown_cloud_profile",
                        path,
                        format!("cloud_profile '{cp}' not found in config"),
                    )
                });
            }
        }
        if let Some(ref sp) = profile.sandbox_profile {
            let in_inline = config.sandboxes.devcontainer.profiles.contains_key(sp)
                || config.sandboxes.localvm.profiles.contains_key(sp)
                || config.sandboxes.kubernetes.profiles.contains_key(sp);
            let in_ext = profiles.is_some_and(|ext| ext.sandbox_profiles.contains_key(sp));
            if !in_inline && !in_ext {
                let path = format!("{base}.sandbox_profile");
                diags.push(if profiles.is_some() {
                    ConfigDiagnostic::error(
                        "unknown_sandbox_profile",
                        path,
                        format!("sandbox_profile '{sp}' not found in config or runtime profiles"),
                    )
                } else {
                    ConfigDiagnostic::warning(
                        "unknown_sandbox_profile",
                        path,
                        format!("sandbox_profile '{sp}' not found in config"),
                    )
                });
            }
        }
    }

    diags.sort();
    diags.retain(|d| {
        d.severity == DiagnosticSeverity::Error || d.severity == DiagnosticSeverity::Warning
    });
    diags
}
