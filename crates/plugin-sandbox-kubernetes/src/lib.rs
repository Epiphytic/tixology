//! Unified Kubernetes sandbox plugin composing `tixology-agent-kubernetes`
//! and `tixology-agent-provider` behind `tixology-plugin-sdk` and
//! `tixology-config-core`.

pub mod adapter;
pub mod config;

use serde_json::Value;
use tixology_plugin_sdk::{
    PluginError, PluginManifest, PluginRegistry, manifest::parse_manifest_toml,
};

pub use adapter::{
    KubernetesExecOutput, KubernetesPlugin, KubernetesPodExec, KubernetesSandboxBackend,
    KubernetesSession, KubernetesSessionBackend, KubernetesWorkloadParams,
    MockKubernetesSandboxBackend, build_kubernetes_definition,
    build_release_agent_network_policy_spec,
};
pub use config::{KubernetesResolvedConfig, resolve_kubernetes_config};

pub const MANIFEST_TOML: &str = include_str!("../../../plugins/sandbox/kubernetes/plugin.toml");
pub const SCHEMA_JSON: &str = include_str!("../../../plugins/sandbox/kubernetes/schema.json");

pub fn manifest() -> PluginManifest {
    parse_manifest_toml(MANIFEST_TOML).expect("embedded kubernetes plugin manifest must be valid")
}

pub fn plugin_schema() -> Value {
    serde_json::from_str(SCHEMA_JSON).expect("embedded kubernetes plugin schema must be valid JSON")
}

pub fn register_plugin(registry: &mut PluginRegistry) -> Result<(), PluginError> {
    registry.register(manifest(), Some(plugin_schema()))
}
