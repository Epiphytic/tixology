//! Central configuration schema, precedence merge, placement admission,
//! external mapping validation, and canonical projection crate for Tixology.
//!
//! Default features are pure Rust and compile for `wasm32-unknown-unknown` so
//! `crates/dashboard-web` shares identical validation and error envelopes with
//! `crates/cli`. Native filesystem helpers live behind the `native` feature.

pub mod error;
pub mod mappings;
pub mod merge;
pub mod model;
pub mod parse;
pub mod placement;
pub mod projection;
pub mod schema_contract;
pub mod validate;
pub mod wasm_api;

#[cfg(feature = "native")]
pub mod native;

pub const SUPPORTED_SCHEMA_VERSION: u32 = 1;
pub const MAX_WASM_PAYLOAD_BYTES: usize = 65_536;
pub const MAX_CONFIG_FILE_BYTES: usize = 256 * 1024;
pub const MAX_NESTING_DEPTH: usize = 32;

pub const CENTRAL_CONFIG_SCHEMA_JSON: &str =
    include_str!("../../../schemas/central-config/v1/schema.json");
pub const HARNESS_MAPPING_SCHEMA_JSON: &str =
    include_str!("../../../schemas/harness-mappings/v1/schema.json");
pub const RUNTIME_PROFILES_SCHEMA_JSON: &str =
    include_str!("../../../schemas/profiles/v1/schema.json");

pub use error::{ConfigDiagnostic, ConfigError, DiagnosticSeverity};
pub use mappings::{
    HarnessEventSpec, HarnessMapping, HarnessToolsSpec, RuntimeCloudProfile, RuntimeProfiles,
    RuntimeSandboxProfile, SearchKeySpec, validate_config_with_externals,
    validate_harness_mapping_json, validate_runtime_profiles_json,
};
pub use merge::{ConfigSource, ResolvedConfig, resolve_central_config};
pub use model::{
    AgentDoctorListenerConfig, AgentProfile, AgentsConfig, CentralConfig, CiListenerConfig,
    CliOverrides, CloudflareCloudConfig, CloudflareProfileOverride, CloudsConfig,
    DetachedIntegratorListenerConfig, DevcontainerProfileOverride, DevcontainerSandboxConfig,
    FleetOrchestratorListenerConfig, GcpCloudConfig, GcpProfileOverride, KubernetesProfileOverride,
    KubernetesSandboxConfig, ListenersConfig, LocalVmProfileOverride, LocalVmSandboxConfig,
    ModelArgPreset, PlacementConfig, PluginsConfig, PoolConfig, ReleaseAgentListenerConfig,
    ReviewFixListenerConfig, ReviewListenerConfig, SandboxesConfig, SearchConfig,
    SearchImproverConfig, SearchTelemetryConfig,
};
pub use placement::{
    EffectivePlacement, LocalPlacementClaim, LocalPlacementPolicy, LocalPlacementRequest,
    PlacementDecision, admit_local_placement, resolve_effective_placement,
};
pub use projection::{ConfigProjection, PlacementSummary, project_resolved_config};
pub use validate::{
    has_errors, validate_central_config, validate_native_builder_capacity, validate_secret_ref,
};
