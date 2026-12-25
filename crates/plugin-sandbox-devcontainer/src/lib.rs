//! Unified DevContainer/Podman sandbox plugin migrating worker launch,
//! SSH receipts, subscription runner placement, and CI prebuild profiles
//! behind `tixology-plugin-sdk` and `tixology-config-core`.

pub mod adapter;
pub mod config;
pub mod launch;
pub mod prebuild;
pub mod receipt;
pub mod subscription;

use serde_json::Value;
use tixology_plugin_sdk::{
    PluginError, PluginManifest, PluginRegistry, manifest::parse_manifest_toml,
};

pub use adapter::DevcontainerPlugin;
pub use config::{
    DevcontainerResolvedConfig, resolve_devcontainer_config,
    validate_release_agent_devcontainer_profile,
};
pub use launch::{MockPodmanBackend, PodmanBackend, SystemPodmanBackend};

pub const MANIFEST_TOML: &str = include_str!("../../../plugins/sandbox/devcontainer/plugin.toml");
pub const SCHEMA_JSON: &str = include_str!("../../../plugins/sandbox/devcontainer/schema.json");

pub fn manifest() -> PluginManifest {
    parse_manifest_toml(MANIFEST_TOML).expect("embedded devcontainer plugin manifest must be valid")
}

pub fn plugin_schema() -> Value {
    serde_json::from_str(SCHEMA_JSON)
        .expect("embedded devcontainer plugin schema must be valid JSON")
}

pub fn register_plugin(registry: &mut PluginRegistry) -> Result<(), PluginError> {
    registry.register(manifest(), Some(plugin_schema()))
}
