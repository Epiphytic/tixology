//! Unified GCP cloud plugin composing `tixology-agent-cloud` and
//! `tixology-agent-provider` behind `tixology-plugin-sdk` traits and
//! `tixology-config-core` central configuration.

pub mod adapter;
pub mod config;

use serde_json::Value;
use tixology_plugin_sdk::{
    PluginError, PluginErrorKind, PluginManifest, PluginRegistry, manifest::parse_manifest_toml,
};

pub use adapter::{GcpComputeSession, GcpPlugin, GcpWorkloadParams, build_cloud_definition};
pub use config::{
    GcpCanaryInputs, GcpCanaryPlan, GcpResolvedConfig, ValidatedGcpCanary, build_gcp_canary_plan,
    is_default_compute_sa, is_prod_project_id, resolve_gcp_config, validate_gcp_canary_config,
    validate_gcp_dev_target, validate_gcp_project_id, validate_image_digest,
    validate_provisioning_sa, validate_subnetwork_name,
};

pub const MANIFEST_TOML: &str = include_str!("../../../plugins/cloud/gcp/plugin.toml");
pub const SCHEMA_JSON: &str = include_str!("../../../plugins/cloud/gcp/schema.json");

pub fn manifest() -> PluginManifest {
    parse_manifest_toml(MANIFEST_TOML).expect("embedded GCP plugin manifest must be valid")
}

pub fn plugin_schema() -> Value {
    serde_json::from_str(SCHEMA_JSON).expect("embedded GCP plugin schema must be valid JSON")
}

pub fn register_plugin(registry: &mut PluginRegistry) -> Result<(), PluginError> {
    let m = manifest();
    let schema = plugin_schema();
    registry.register(m, Some(schema)).map_err(|err| {
        if err.kind == PluginErrorKind::InvalidManifest {
            err
        } else {
            PluginError::new(err.kind, err.code, err.message)
        }
    })
}
