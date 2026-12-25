//! Uniform v1 plugin manifest model, validated `SecretRef`, and parsers.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use tixology_config_core::{
    error::sanitize_serde_error,
    parse::{parse_json_unique, parse_toml_to_value},
    validate::{has_errors, validate_secret_ref},
};

use crate::{
    error::{PluginError, PluginErrorKind},
    validate::validate_manifest,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginKind {
    Harness,
    Cloud,
    Sandbox,
    Bridge,
}

impl PluginKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Harness => "harness",
            Self::Cloud => "cloud",
            Self::Sandbox => "sandbox",
            Self::Bridge => "bridge",
        }
    }

    pub fn parse_str(value: &str) -> Option<Self> {
        match value {
            "harness" => Some(Self::Harness),
            "cloud" => Some(Self::Cloud),
            "sandbox" => Some(Self::Sandbox),
            "bridge" => Some(Self::Bridge),
            _ => None,
        }
    }
}

impl fmt::Display for PluginKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginPlatform {
    Macos,
    Linux,
    Windows,
    Wasm32,
}

impl PluginPlatform {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Macos => "macos",
            Self::Linux => "linux",
            Self::Windows => "windows",
            Self::Wasm32 => "wasm32",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionMode {
    InProcess,
    Subprocess,
    Wasm,
}

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum FilesystemPermission {
    #[default]
    None,
    WorkspaceRead,
    WorkspaceWrite,
    HostScoped,
}

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum NetworkPermission {
    #[default]
    None,
    Loopback,
    Outbound,
}

/// Validated `secret://...` reference that refuses inline secrets at parse time
/// without echoing rejected input values.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SecretRef(String);

impl SecretRef {
    pub fn parse(raw: &str) -> Result<Self, PluginError> {
        if validate_secret_ref(raw) {
            Ok(Self(raw.to_owned()))
        } else {
            Err(PluginError::new(
                PluginErrorKind::MissingSecretRef,
                "invalid_secret_ref",
                "secret reference must match secret://<segment>(/<segment>)*",
            ))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for SecretRef {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SecretRef {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        if validate_secret_ref(&raw) {
            Ok(Self(raw))
        } else {
            Err(serde::de::Error::custom(
                "secret reference must match secret://<segment>(/<segment>)*",
            ))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginEntrypoint {
    #[serde(rename = "crate")]
    pub crate_name: String,
    pub symbol: String,
    pub execution_mode: ExecutionMode,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginPermissions {
    pub filesystem: FilesystemPermission,
    pub network: NetworkPermission,
    pub process_exec: bool,
    pub env_read: Vec<String>,
    pub secret_scopes: Vec<String>,
}

fn deserialize_present_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    String::deserialize(deserializer).map(Some)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretRefBinding {
    pub config_key: String,
    pub required: bool,
    #[serde(
        default,
        deserialize_with = "deserialize_present_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub default_ref: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginConfigBinding {
    pub section: String,
    pub required_keys: Vec<String>,
    pub optional_keys: Vec<String>,
    pub secret_refs: Vec<SecretRefBinding>,
    #[serde(
        default,
        deserialize_with = "deserialize_present_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub schema_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginLifecycle {
    pub preflight_timeout_seconds: u32,
    pub shutdown_timeout_seconds: u32,
    pub supports_replay_idempotency: bool,
    pub supports_health_check: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginManifest {
    pub schema_version: u32,
    pub id: String,
    pub kind: PluginKind,
    pub version: String,
    pub display_name: String,
    pub description: String,
    pub entrypoint: PluginEntrypoint,
    pub platforms: Vec<PluginPlatform>,
    pub capabilities: Vec<String>,
    pub permissions: PluginPermissions,
    pub config: PluginConfigBinding,
    pub lifecycle: PluginLifecycle,
    #[serde(
        default,
        deserialize_with = "deserialize_present_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub skill_path: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_present_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub mappings_dir: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_present_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub conformance_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ontology_capabilities: Vec<String>,
}

pub fn parse_manifest_toml(input: &str) -> Result<PluginManifest, PluginError> {
    let value = parse_toml_to_value(input).map_err(|err| {
        PluginError::with_diagnostics(
            PluginErrorKind::InvalidManifest,
            err.code,
            err.message,
            err.diagnostics,
        )
    })?;
    parse_manifest_value(value)
}

pub fn parse_manifest_json(input: &str) -> Result<PluginManifest, PluginError> {
    let value = parse_json_unique(input).map_err(|err| {
        PluginError::with_diagnostics(
            PluginErrorKind::InvalidManifest,
            err.code,
            err.message,
            err.diagnostics,
        )
    })?;
    parse_manifest_value(value)
}

fn parse_manifest_value(value: serde_json::Value) -> Result<PluginManifest, PluginError> {
    let manifest: PluginManifest = serde_json::from_value(value).map_err(|err| {
        PluginError::new(
            PluginErrorKind::InvalidManifest,
            "schema_error",
            sanitize_serde_error(&err),
        )
    })?;
    let diagnostics = validate_manifest(&manifest);
    if has_errors(&diagnostics) {
        return Err(PluginError::with_diagnostics(
            PluginErrorKind::InvalidManifest,
            "invalid_manifest",
            "plugin manifest failed validation",
            diagnostics,
        ));
    }
    Ok(manifest)
}

/// Computes the deterministic SHA-256 hex digest of a canonical manifest JSON.
pub fn manifest_digest_sha256(manifest: &PluginManifest) -> String {
    let bytes = serde_json::to_vec(manifest).unwrap_or_default();
    let digest = Sha256::digest(&bytes);
    hex::encode(digest)
}
