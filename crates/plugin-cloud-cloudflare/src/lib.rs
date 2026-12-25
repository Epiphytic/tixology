//! Unified Cloudflare cloud plugin migrating credential onboarding,
//! discovery, write-budget analytics, and dashboard bundling behind
//! `tixology-plugin-sdk` and `tixology-config-core`.

pub mod adapter;
pub mod bundle_dashboard;
pub mod config;
pub mod credentials;
pub mod discovery;
pub mod write_budget;

use serde_json::Value;
use tixology_plugin_sdk::{
    PluginError, PluginManifest, PluginRegistry, manifest::parse_manifest_toml,
};

pub use adapter::CloudflarePlugin;
pub use config::{CloudflareResolvedConfig, resolve_cloudflare_config};

pub const MANIFEST_TOML: &str = include_str!("../../../plugins/cloud/cloudflare/plugin.toml");
pub const SCHEMA_JSON: &str = include_str!("../../../plugins/cloud/cloudflare/schema.json");

pub fn manifest() -> PluginManifest {
    parse_manifest_toml(MANIFEST_TOML).expect("embedded Cloudflare plugin manifest must be valid")
}

pub fn plugin_schema() -> Value {
    serde_json::from_str(SCHEMA_JSON).expect("embedded Cloudflare plugin schema must be valid JSON")
}

pub fn register_plugin(registry: &mut PluginRegistry) -> Result<(), PluginError> {
    registry.register(manifest(), Some(plugin_schema()))
}
