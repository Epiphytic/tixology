//! Unified LocalVM sandbox plugin composing `tixology-agent-localvm` and
//! `tixology-agent-provider` behind `tixology-plugin-sdk` and
//! `tixology-config-core`.

pub mod adapter;
pub mod config;

use serde_json::Value;
use tixology_plugin_sdk::{
    PluginError, PluginManifest, PluginRegistry, manifest::parse_manifest_toml,
};

pub use adapter::{
    LocalVmExecBackend, LocalVmExecOutput, LocalVmGuestExec, LocalVmPlugin, LocalVmSession,
    LocalVmSessionBackend, LocalVmWorkloadParams, MockLocalVmExecBackend, build_localvm_definition,
    validate_release_agent_localvm_isolation,
};
pub use config::{LocalVmResolvedConfig, resolve_localvm_config};

pub const MANIFEST_TOML: &str = include_str!("../../../plugins/sandbox/localvm/plugin.toml");
pub const SCHEMA_JSON: &str = include_str!("../../../plugins/sandbox/localvm/schema.json");

pub fn manifest() -> PluginManifest {
    parse_manifest_toml(MANIFEST_TOML).expect("embedded localvm plugin manifest must be valid")
}

pub fn plugin_schema() -> Value {
    serde_json::from_str(SCHEMA_JSON).expect("embedded localvm plugin schema must be valid JSON")
}

pub fn register_plugin(registry: &mut PluginRegistry) -> Result<(), PluginError> {
    registry.register(manifest(), Some(plugin_schema()))
}
