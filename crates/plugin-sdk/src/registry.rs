//! Plugin registry, startup validation against `CentralConfig` and host
//! permission ceilings, and deterministic registry projections.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tixology_config_core::{
    ConfigDiagnostic,
    model::CentralConfig,
    validate::{check_secret_hygiene_value, has_errors, validate_secret_ref},
};

use crate::{
    error::{PluginError, PluginErrorKind},
    manifest::{
        FilesystemPermission, NetworkPermission, PluginKind, PluginManifest, PluginPlatform,
        manifest_digest_sha256,
    },
    validate::validate_manifest,
};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PluginRegistration {
    pub manifest: PluginManifest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_schema: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisteredPluginSummary {
    pub id: String,
    pub kind: PluginKind,
    pub version: String,
    pub manifest_digest: String,
    pub capabilities: Vec<String>,
    pub platforms: Vec<PluginPlatform>,
    pub config_section: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryProjection {
    pub plugin_count: usize,
    pub plugins: Vec<RegisteredPluginSummary>,
    pub registry_digest_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "mode", content = "values", rename_all = "snake_case")]
pub enum EnvAllowlist {
    #[default]
    All,
    Allow(BTreeSet<String>),
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "mode", content = "values", rename_all = "snake_case")]
pub enum SecretScopeAllowlist {
    #[default]
    All,
    Prefixes(BTreeSet<String>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionCeiling {
    pub filesystem: FilesystemPermission,
    pub network: NetworkPermission,
    pub process_exec: bool,
    #[serde(default)]
    pub env_read: EnvAllowlist,
    #[serde(default)]
    pub secret_scopes: SecretScopeAllowlist,
}

impl Default for PermissionCeiling {
    fn default() -> Self {
        Self {
            filesystem: FilesystemPermission::HostScoped,
            network: NetworkPermission::Outbound,
            process_exec: true,
            env_read: EnvAllowlist::All,
            secret_scopes: SecretScopeAllowlist::All,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupPolicy {
    pub platform: PluginPlatform,
    pub permission_ceiling: PermissionCeiling,
    #[serde(default)]
    pub require_enabled_registered: bool,
    #[serde(default)]
    pub available_secrets: Option<BTreeSet<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupValidationReport {
    pub valid: bool,
    pub enabled_plugins: Vec<String>,
    pub validated_plugins: Vec<String>,
    pub registry_digest_sha256: String,
    pub diagnostics: Vec<ConfigDiagnostic>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PluginRegistry {
    registrations: BTreeMap<String, PluginRegistration>,
}

impl PluginRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.registrations.len()
    }

    pub fn is_empty(&self) -> bool {
        self.registrations.is_empty()
    }

    pub fn get(&self, id: &str) -> Option<&PluginRegistration> {
        self.registrations.get(id)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&String, &PluginRegistration)> {
        self.registrations.iter()
    }

    pub fn register(
        &mut self,
        manifest: PluginManifest,
        plugin_schema: Option<Value>,
    ) -> Result<(), PluginError> {
        let diagnostics = validate_manifest(&manifest);
        if has_errors(&diagnostics) {
            return Err(PluginError::with_diagnostics(
                PluginErrorKind::InvalidManifest,
                "invalid_manifest",
                "cannot register invalid plugin manifest",
                diagnostics,
            ));
        }
        if self.registrations.contains_key(&manifest.id) {
            return Err(PluginError::new(
                PluginErrorKind::InvalidManifest,
                "duplicate_plugin_id",
                format!("plugin '{}' is already registered", manifest.id),
            ));
        }
        if let Some(schema) = &plugin_schema
            && !schema.is_object()
        {
            return Err(PluginError::new(
                PluginErrorKind::InvalidManifest,
                "invalid_plugin_schema",
                "plugin schema must be a JSON object",
            ));
        }
        let id = manifest.id.clone();
        self.registrations.insert(
            id,
            PluginRegistration {
                manifest,
                plugin_schema,
            },
        );
        Ok(())
    }

    pub fn projection(&self) -> RegistryProjection {
        let plugins: Vec<RegisteredPluginSummary> = self
            .registrations
            .values()
            .map(|reg| RegisteredPluginSummary {
                id: reg.manifest.id.clone(),
                kind: reg.manifest.kind,
                version: reg.manifest.version.clone(),
                manifest_digest: manifest_digest_sha256(&reg.manifest),
                capabilities: reg.manifest.capabilities.clone(),
                platforms: reg.manifest.platforms.clone(),
                config_section: reg.manifest.config.section.clone(),
            })
            .collect();
        let bytes = serde_json::to_vec(&plugins).unwrap_or_default();
        let registry_digest_sha256 = hex::encode(Sha256::digest(&bytes));
        RegistryProjection {
            plugin_count: plugins.len(),
            plugins,
            registry_digest_sha256,
        }
    }

    pub fn validate_startup(
        &self,
        central_config: &CentralConfig,
        policy: &StartupPolicy,
    ) -> Result<StartupValidationReport, PluginError> {
        let mut diagnostics = Vec::new();
        let config_json = serde_json::to_value(central_config).map_err(|_| {
            PluginError::new(
                PluginErrorKind::InvalidConfig,
                "serialization_error",
                "failed to serialize central configuration",
            )
        })?;

        let enabled: BTreeSet<String> = central_config.plugins.enabled.iter().cloned().collect();

        if policy.require_enabled_registered {
            for id in &enabled {
                if !self.registrations.contains_key(id) {
                    diagnostics.push(ConfigDiagnostic::error(
                        "plugin_not_registered",
                        format!("plugins.enabled.{id}"),
                        format!("enabled plugin '{id}' is not registered"),
                    ));
                }
            }
        }

        let mut validated_plugins = Vec::new();
        for (id, reg) in &self.registrations {
            let manifest = &reg.manifest;
            let base = format!("plugins.{id}");

            let manifest_diags = validate_manifest(manifest);
            for mut d in manifest_diags {
                d.path = if d.path.is_empty() {
                    base.clone()
                } else {
                    format!("{base}.{}", d.path)
                };
                diagnostics.push(d);
            }

            if !manifest.platforms.contains(&policy.platform) {
                diagnostics.push(ConfigDiagnostic::error(
                    "unsupported_platform",
                    format!("{base}.platforms"),
                    format!(
                        "plugin '{id}' does not support platform '{}'",
                        policy.platform.as_str()
                    ),
                ));
            }

            check_permission_ceiling(
                &base,
                manifest,
                &policy.permission_ceiling,
                &mut diagnostics,
            );

            let section_value = lookup_json_path(&config_json, &manifest.config.section);
            let is_enabled = enabled.contains(id);

            match section_value {
                Some(Value::Object(map)) => {
                    for req_key in &manifest.config.required_keys {
                        if lookup_map_path(map, req_key).is_none() {
                            diagnostics.push(ConfigDiagnostic::error(
                                "missing_required_config_key",
                                format!("{}.{req_key}", manifest.config.section),
                                format!("plugin '{id}' requires config key '{req_key}'"),
                            ));
                        }
                    }

                    for binding in &manifest.config.secret_refs {
                        let resolved = lookup_map_path(map, &binding.config_key)
                            .and_then(Value::as_str)
                            .or(binding.default_ref.as_deref());
                        check_secret_binding(
                            &manifest.config.section,
                            id,
                            binding.config_key.as_str(),
                            binding.required,
                            resolved,
                            policy.available_secrets.as_ref(),
                            &mut diagnostics,
                        );
                    }

                    if let Some(schema) = &reg.plugin_schema {
                        validate_object_against_schema(
                            &manifest.config.section,
                            map,
                            schema,
                            &mut diagnostics,
                        );
                    }
                }
                Some(other) => {
                    diagnostics.push(ConfigDiagnostic::error(
                        "invalid_config_section_type",
                        manifest.config.section.clone(),
                        format!("plugin '{id}' config section must be a table/object"),
                    ));
                    check_secret_hygiene_value(&manifest.config.section, other, &mut diagnostics);
                }
                None => {
                    if !manifest.config.required_keys.is_empty() && is_enabled {
                        diagnostics.push(ConfigDiagnostic::error(
                            "missing_config_section",
                            manifest.config.section.clone(),
                            format!(
                                "enabled plugin '{id}' is missing required config section '{}'",
                                manifest.config.section
                            ),
                        ));
                    }
                    for binding in &manifest.config.secret_refs {
                        check_secret_binding(
                            &manifest.config.section,
                            id,
                            binding.config_key.as_str(),
                            binding.required && is_enabled,
                            binding.default_ref.as_deref(),
                            policy.available_secrets.as_ref(),
                            &mut diagnostics,
                        );
                    }
                }
            }

            if let Some(settings) = central_config.plugins.settings.get(id) {
                for (k, v) in settings {
                    check_secret_hygiene_value(
                        &format!("plugins.settings.{id}.{k}"),
                        v,
                        &mut diagnostics,
                    );
                }
            }

            validated_plugins.push(id.clone());
        }

        diagnostics.sort();
        let valid = !has_errors(&diagnostics);
        let projection = self.projection();
        let report = StartupValidationReport {
            valid,
            enabled_plugins: enabled.into_iter().collect(),
            validated_plugins,
            registry_digest_sha256: projection.registry_digest_sha256,
            diagnostics,
        };
        if valid {
            Ok(report)
        } else {
            let kind = classify_startup_error(&report.diagnostics);
            Err(PluginError::with_diagnostics(
                kind,
                "startup_validation_failed",
                "plugin registry startup validation failed",
                report.diagnostics,
            ))
        }
    }
}

fn classify_startup_error(diagnostics: &[ConfigDiagnostic]) -> PluginErrorKind {
    if diagnostics.iter().any(|d| d.code == "permission_denied") {
        PluginErrorKind::PermissionDenied
    } else if diagnostics
        .iter()
        .any(|d| d.code == "missing_secret_ref" || d.code == "invalid_secret_ref")
    {
        PluginErrorKind::MissingSecretRef
    } else if diagnostics
        .iter()
        .any(|d| d.code == "plugin_not_registered")
    {
        PluginErrorKind::NotFound
    } else {
        PluginErrorKind::InvalidConfig
    }
}

fn check_permission_ceiling(
    base: &str,
    manifest: &PluginManifest,
    ceiling: &PermissionCeiling,
    out: &mut Vec<ConfigDiagnostic>,
) {
    if manifest.permissions.filesystem > ceiling.filesystem {
        out.push(ConfigDiagnostic::error(
            "permission_denied",
            format!("{base}.permissions.filesystem"),
            "plugin filesystem permission exceeds host policy ceiling",
        ));
    }
    if manifest.permissions.network > ceiling.network {
        out.push(ConfigDiagnostic::error(
            "permission_denied",
            format!("{base}.permissions.network"),
            "plugin network permission exceeds host policy ceiling",
        ));
    }
    if manifest.permissions.process_exec && !ceiling.process_exec {
        out.push(ConfigDiagnostic::error(
            "permission_denied",
            format!("{base}.permissions.process_exec"),
            "plugin process_exec permission is denied by host policy ceiling",
        ));
    }
    if let EnvAllowlist::Allow(allowed_env) = &ceiling.env_read {
        for (idx, var) in manifest.permissions.env_read.iter().enumerate() {
            if !allowed_env.contains(var) {
                out.push(ConfigDiagnostic::error(
                    "permission_denied",
                    format!("{base}.permissions.env_read[{idx}]"),
                    "plugin requested environment variable denied by host policy",
                ));
            }
        }
    }
    if let SecretScopeAllowlist::Prefixes(allowed_prefixes) = &ceiling.secret_scopes {
        for (idx, scope) in manifest.permissions.secret_scopes.iter().enumerate() {
            let permitted = allowed_prefixes.iter().any(|prefix| {
                scope == prefix
                    || scope
                        .strip_prefix(prefix.as_str())
                        .is_some_and(|rest| rest.starts_with('/'))
            });
            if !permitted {
                out.push(ConfigDiagnostic::error(
                    "permission_denied",
                    format!("{base}.permissions.secret_scopes[{idx}]"),
                    "plugin requested secret scope denied by host policy",
                ));
            }
        }
    }
}

fn check_secret_binding(
    section: &str,
    plugin_id: &str,
    config_key: &str,
    required: bool,
    resolved: Option<&str>,
    available_secrets: Option<&BTreeSet<String>>,
    out: &mut Vec<ConfigDiagnostic>,
) {
    let path = format!("{section}.{config_key}");
    match resolved {
        Some(secret_ref) => {
            if !validate_secret_ref(secret_ref) {
                out.push(ConfigDiagnostic::error(
                    "invalid_secret_ref",
                    path,
                    format!("plugin '{plugin_id}' secret reference must match secret://<segment>(/<segment>)*"),
                ));
            } else if let Some(available) = available_secrets
                && required
                && !available.contains(secret_ref)
            {
                out.push(ConfigDiagnostic::error(
                    "missing_secret_ref",
                    path,
                    format!("plugin '{plugin_id}' required secret reference is unavailable"),
                ));
            }
        }
        None if required => {
            out.push(ConfigDiagnostic::error(
                "missing_secret_ref",
                path,
                format!("plugin '{plugin_id}' required secret reference is missing"),
            ));
        }
        None => {}
    }
}

fn lookup_json_path<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    let mut current = root;
    for segment in path.split('.') {
        current = current.as_object()?.get(segment)?;
    }
    Some(current)
}

fn lookup_map_path<'a>(root: &'a serde_json::Map<String, Value>, path: &str) -> Option<&'a Value> {
    let mut iter = path.split('.');
    let first = iter.next()?;
    let mut current = root.get(first)?;
    for segment in iter {
        current = current.as_object()?.get(segment)?;
    }
    Some(current)
}

fn validate_object_against_schema(
    base_path: &str,
    obj: &serde_json::Map<String, Value>,
    schema: &Value,
    out: &mut Vec<ConfigDiagnostic>,
) {
    let Some(schema_obj) = schema.as_object() else {
        return;
    };
    if let Some(required) = schema_obj.get("required").and_then(Value::as_array) {
        for req in required.iter().filter_map(Value::as_str) {
            if !obj.contains_key(req) {
                out.push(ConfigDiagnostic::error(
                    "missing_required_config_key",
                    format!("{base_path}.{req}"),
                    "config key is required by plugin schema.json",
                ));
            }
        }
    }
    let properties = schema_obj.get("properties").and_then(Value::as_object);
    let forbid_additional = schema_obj
        .get("additionalProperties")
        .and_then(Value::as_bool)
        == Some(false);
    if forbid_additional {
        for key in obj.keys() {
            let allowed = properties.is_some_and(|props| props.contains_key(key));
            if !allowed {
                out.push(ConfigDiagnostic::error(
                    "unknown_plugin_config_key",
                    format!("{base_path}.{key}"),
                    "unexpected config key rejected by plugin schema.json",
                ));
            }
        }
    }
    if let Some(props) = properties {
        for (key, value) in obj {
            if let Some(prop_schema) = props.get(key).and_then(Value::as_object)
                && let Some(expected_type) = prop_schema.get("type").and_then(Value::as_str)
                && !json_matches_type(value, expected_type)
            {
                out.push(ConfigDiagnostic::error(
                    "invalid_plugin_config_type",
                    format!("{base_path}.{key}"),
                    format!("config value must have JSON type '{expected_type}'"),
                ));
            }
        }
    }
}

fn json_matches_type(value: &Value, expected: &str) -> bool {
    match expected {
        "string" => value.is_string(),
        "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
        "number" => value.is_number(),
        "boolean" => value.is_boolean(),
        "array" => value.is_array(),
        "object" => value.is_object(),
        "null" => value.is_null(),
        _ => true,
    }
}
