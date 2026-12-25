//! Core plugin lifecycle and kind-specific Rust trait contracts matching
//! `docs/architecture/rust-cli-platform-v2.md`.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tixology_config_core::{
    ConfigDiagnostic,
    validate::{check_secret_hygiene_string, check_secret_hygiene_value},
};

use crate::{
    error::{PluginError, PluginErrorKind},
    manifest::{PluginKind, PluginManifest, PluginPermissions, PluginPlatform, SecretRef},
};

pub type HarnessEventMapping = tixology_config_core::mappings::HarnessMapping;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PluginConfig {
    pub plugin_id: String,
    pub revision: u64,
    #[serde(default)]
    pub values: serde_json::Map<String, Value>,
    #[serde(default)]
    pub secret_refs: BTreeMap<String, String>,
    pub granted_permissions: PluginPermissions,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PreflightContext {
    pub plugin_id: String,
    pub platform: PluginPlatform,
    pub expected_revision: u64,
    #[serde(default)]
    pub available_secrets: BTreeSet<String>,
    pub granted_permissions: PluginPermissions,
    pub config: PluginConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightCheck {
    pub name: String,
    pub passed: bool,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightReport {
    pub plugin_id: String,
    pub ready: bool,
    pub revision: u64,
    pub checks: Vec<PreflightCheck>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthState {
    Healthy,
    Degraded,
    Unhealthy,
    Stopped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthStatus {
    pub state: HealthState,
    pub message: String,
    pub active_handles: usize,
    pub revision: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookBundle {
    pub format: String,
    pub files: BTreeMap<String, String>,
    pub digest_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnLaunchSpec {
    pub delivery_id: String,
    pub revision: u64,
    pub role: String,
    pub model: String,
    #[serde(default)]
    pub args: Vec<String>,
    pub workspace_path: String,
    #[serde(default)]
    pub env_refs: BTreeMap<String, SecretRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchPlan {
    pub delivery_id: String,
    pub executable: String,
    pub args: Vec<String>,
    pub env_refs: BTreeMap<String, String>,
    pub replayed: bool,
    pub digest_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlacementRequest {
    pub request_id: String,
    pub revision: u64,
    pub target_placement: String,
    #[serde(default)]
    pub required_capabilities: BTreeSet<String>,
    #[serde(default)]
    pub secret_refs: Vec<SecretRef>,
    pub requested_permissions: PluginPermissions,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlacementSpec {
    pub request_id: String,
    pub provider_id: String,
    pub placement: String,
    pub region: String,
    pub endpoint: String,
    pub config_digest: String,
    pub replayed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretReadiness {
    pub ready: bool,
    pub present: Vec<String>,
    pub missing: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxSpec {
    pub operation_id: String,
    pub revision: u64,
    pub profile: String,
    pub image_digest: String,
    pub workspace_path: String,
    pub requested_permissions: PluginPermissions,
    #[serde(default)]
    pub secret_refs: Vec<SecretRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxHandle {
    pub handle_id: String,
    pub operation_id: String,
    pub plugin_id: String,
    pub revision: u64,
    pub replayed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandSpec {
    pub command_id: String,
    pub revision: u64,
    pub argv: Vec<String>,
    pub timeout_seconds: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecReceipt {
    pub command_id: String,
    pub exit_code: i32,
    pub stdout_digest: String,
    pub stderr_digest: String,
    pub replayed: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BridgeEnvelope {
    pub delivery_id: String,
    pub revision: u64,
    pub source: String,
    pub event_type: String,
    pub sequence: u64,
    pub payload_digest: String,
    #[serde(default)]
    pub payload: Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BridgeStatus {
    Accepted,
    DuplicateIgnored,
    Refused,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeDisposition {
    pub delivery_id: String,
    pub status: BridgeStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<String>,
    pub effects_applied: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProviderEvidence {
    pub plugin_id: String,
    pub plugin_kind: PluginKind,
    pub plugin_version: String,
    pub config_digest: String,
    pub source_commit: String,
    #[serde(default)]
    pub invocation_metadata: BTreeMap<String, Value>,
    pub outcome: String,
}

impl ProviderEvidence {
    pub fn digest_sha256(&self) -> String {
        let bytes = serde_json::to_vec(self).unwrap_or_default();
        hex::encode(Sha256::digest(&bytes))
    }

    pub fn validate(&self) -> Result<(), PluginError> {
        let mut diags: Vec<ConfigDiagnostic> = Vec::new();
        check_secret_hygiene_string("plugin_id", &self.plugin_id, &mut diags);
        check_secret_hygiene_string("plugin_version", &self.plugin_version, &mut diags);
        check_secret_hygiene_string("config_digest", &self.config_digest, &mut diags);
        check_secret_hygiene_string("source_commit", &self.source_commit, &mut diags);
        check_secret_hygiene_string("outcome", &self.outcome, &mut diags);
        for (k, v) in &self.invocation_metadata {
            check_secret_hygiene_value(&format!("invocation_metadata.{k}"), v, &mut diags);
        }
        if diags.is_empty() {
            Ok(())
        } else {
            Err(PluginError::with_diagnostics(
                PluginErrorKind::InvalidConfig,
                "inline_secret_forbidden",
                "provider evidence contains forbidden inline secret material",
                diags,
            ))
        }
    }
}

pub trait TixPlugin {
    fn manifest(&self) -> &PluginManifest;
    fn validate_config(&self, config: &PluginConfig) -> Result<(), PluginError>;
    fn preflight(&self, ctx: &PreflightContext) -> Result<PreflightReport, PluginError>;
    fn health(&self) -> HealthStatus;
    fn shutdown(&mut self) -> Result<(), PluginError>;
}

pub trait HarnessPlugin: TixPlugin {
    fn event_mapping(&self) -> &HarnessEventMapping;
    fn render_hook_config(&self, config: &PluginConfig) -> Result<HookBundle, PluginError>;
    fn launch_command(&self, spec: &TurnLaunchSpec) -> Result<LaunchPlan, PluginError>;
}

pub trait CloudPlugin: TixPlugin {
    fn resolve_placement(&self, req: &PlacementRequest) -> Result<PlacementSpec, PluginError>;
    fn check_secret_refs(&self, refs: &[SecretRef]) -> Result<SecretReadiness, PluginError>;
}

pub trait SandboxPlugin: TixPlugin {
    fn prepare(&mut self, spec: &SandboxSpec) -> Result<SandboxHandle, PluginError>;
    fn exec(
        &mut self,
        handle: &SandboxHandle,
        cmd: &CommandSpec,
    ) -> Result<ExecReceipt, PluginError>;
    fn teardown(&mut self, handle: &SandboxHandle) -> Result<(), PluginError>;
    /// Remove a previously persisted sandbox guest by handle or container ID
    /// after restart, without requiring in-memory `prepare` handle state.
    fn teardown_by_id(&mut self, handle_id: &str) -> Result<(), PluginError> {
        let _ = handle_id;
        Err(PluginError::new(
            PluginErrorKind::Lifecycle,
            "teardown_by_id_unsupported",
            "sandbox plugin does not support restart-safe teardown by handle id",
        ))
    }
}

pub trait BridgePlugin: TixPlugin {
    fn ingest(&mut self, event: &BridgeEnvelope) -> Result<BridgeDisposition, PluginError>;
    fn checkpoint(&self) -> Result<Option<String>, PluginError>;
}
