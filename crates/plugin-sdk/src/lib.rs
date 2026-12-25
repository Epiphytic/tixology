//! Unified plugin manifest schema, trait contracts, startup registry validation,
//! and reusable conformance harness for Tixology plugins.
//!
//! Default features are pure Rust and compile for `wasm32-unknown-unknown` so
//! `crates/dashboard-web` shares identical manifest validation and error
//! envelopes with `crates/cli`. Native filesystem loading lives behind the
//! `native` feature.

pub mod conformance;
pub mod error;
pub mod manifest;
pub mod registry;
pub mod schema_contract;
pub mod schema_subset;
pub mod traits;
pub mod validate;
pub mod wasm_api;

#[cfg(feature = "native")]
pub mod native;

pub const SUPPORTED_MANIFEST_SCHEMA_VERSION: u32 = 1;
pub const MAX_WASM_PAYLOAD_BYTES: usize = tixology_config_core::MAX_WASM_PAYLOAD_BYTES;
pub const MAX_MANIFEST_FILE_BYTES: usize = tixology_config_core::MAX_CONFIG_FILE_BYTES;

pub const PLUGIN_MANIFEST_SCHEMA_JSON: &str =
    include_str!("../../../schemas/plugin-manifest/v1/schema.json");

pub use conformance::{
    BridgeConformanceFixture, CloudConformanceFixture, ConformanceCaseResult, ConformanceFault,
    ConformanceFixtureManifest, ConformanceHooks, ConformanceReport, ConformanceScenario,
    HarnessConformanceFixture, SandboxConformanceFixture, assert_conformance_passed,
    run_bridge_conformance, run_cloud_conformance, run_harness_conformance,
    run_sandbox_conformance,
};
pub use error::{PluginError, PluginErrorKind};
pub use manifest::{
    ExecutionMode, FilesystemPermission, NetworkPermission, PluginConfigBinding, PluginEntrypoint,
    PluginKind, PluginLifecycle, PluginManifest, PluginPermissions, PluginPlatform, SecretRef,
    SecretRefBinding, manifest_digest_sha256, parse_manifest_json, parse_manifest_toml,
};
pub use registry::{
    EnvAllowlist, PermissionCeiling, PluginRegistration, PluginRegistry, RegisteredPluginSummary,
    RegistryProjection, SecretScopeAllowlist, StartupPolicy, StartupValidationReport,
};
pub use traits::{
    BridgeDisposition, BridgeEnvelope, BridgePlugin, BridgeStatus, CloudPlugin, CommandSpec,
    ExecReceipt, HarnessEventMapping, HarnessPlugin, HealthState, HealthStatus, HookBundle,
    LaunchPlan, PlacementRequest, PlacementSpec, PluginConfig, PreflightCheck, PreflightContext,
    PreflightReport, ProviderEvidence, SandboxHandle, SandboxPlugin, SandboxSpec, SecretReadiness,
    TixPlugin, TurnLaunchSpec,
};
pub use validate::{
    is_safe_relative_path, is_valid_capability_id, is_valid_semver, secret_ref_within_scope,
    validate_manifest, validate_plugin_config,
};
