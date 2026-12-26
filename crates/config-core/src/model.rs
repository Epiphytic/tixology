//! Typed central configuration model with strict unknown-field rejection and
//! deterministic `BTreeMap` ordering for canonical JSON output.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::SUPPORTED_SCHEMA_VERSION;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CentralConfig {
    pub schema_version: u32,
    pub agents: AgentsConfig,
    pub placement: PlacementConfig,
    pub clouds: CloudsConfig,
    pub sandboxes: SandboxesConfig,
    pub listeners: ListenersConfig,
    pub plugins: PluginsConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool: Option<PoolConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search: Option<SearchConfig>,
}

impl Default for CentralConfig {
    fn default() -> Self {
        Self {
            schema_version: SUPPORTED_SCHEMA_VERSION,
            agents: AgentsConfig::default(),
            placement: PlacementConfig::default(),
            clouds: CloudsConfig::default(),
            sandboxes: SandboxesConfig::default(),
            listeners: ListenersConfig::default(),
            plugins: PluginsConfig::default(),
            pool: Some(PoolConfig::default()),
            search: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentsConfig {
    pub default_harness: String,
    pub default_count: u32,
    pub max_count: u32,
    pub default_orchestrator: String,
    #[serde(default)]
    pub profiles: BTreeMap<String, AgentProfile>,
    #[serde(default)]
    pub presets: BTreeMap<String, ModelArgPreset>,
}

impl Default for AgentsConfig {
    fn default() -> Self {
        Self {
            default_harness: "codex".into(),
            default_count: 1,
            max_count: 8,
            default_orchestrator: "native-pool".into(),
            profiles: BTreeMap::new(),
            presets: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentProfile {
    pub harness: String,
    pub model: String,
    #[serde(default)]
    pub args: Vec<String>,
    pub orchestrator: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placement: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelArgPreset {
    pub harness: String,
    pub model: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementConfig {
    pub default: String,
    pub allowed: Vec<String>,
    #[serde(default = "default_local_allowed_providers")]
    pub local_allowed_providers: Vec<String>,
}

fn default_local_allowed_providers() -> Vec<String> {
    vec!["codex".into(), "claude".into(), "antigravity".into()]
}

impl Default for PlacementConfig {
    fn default() -> Self {
        Self {
            default: "local".into(),
            allowed: vec![
                "local".into(),
                "devcontainer".into(),
                "localvm".into(),
                "kubernetes".into(),
                "gcp".into(),
            ],
            local_allowed_providers: default_local_allowed_providers(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct CloudsConfig {
    pub gcp: GcpCloudConfig,
    pub cloudflare: CloudflareCloudConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GcpCloudConfig {
    pub enabled: bool,
    pub project_id: String,
    pub region: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection: Option<String>,
    pub secret_ref: String,
    #[serde(default)]
    pub profiles: BTreeMap<String, GcpProfileOverride>,
}

impl Default for GcpCloudConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            project_id: "placeholder-project".into(),
            region: "us-central1".into(),
            zone: None,
            connection: None,
            secret_ref: "secret://clouds/gcp/default".into(),
            profiles: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct GcpProfileOverride {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_ref: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudflareCloudConfig {
    pub enabled: bool,
    pub account_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_name: Option<String>,
    #[serde(default)]
    pub profiles: BTreeMap<String, CloudflareProfileOverride>,
}

impl Default for CloudflareCloudConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            account_ref: "secret://clouds/cloudflare/account".into(),
            worker_name: None,
            profiles: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct CloudflareProfileOverride {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct SandboxesConfig {
    pub devcontainer: DevcontainerSandboxConfig,
    pub localvm: LocalVmSandboxConfig,
    pub kubernetes: KubernetesSandboxConfig,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevcontainerSandboxConfig {
    pub image_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpus: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pids_limit: Option<u32>,
    #[serde(default)]
    pub profiles: BTreeMap<String, DevcontainerProfileOverride>,
}

impl Default for DevcontainerSandboxConfig {
    fn default() -> Self {
        Self {
            image_digest: "sha256:placeholder".into(),
            network: None,
            memory: None,
            cpus: None,
            pids_limit: None,
            profiles: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct DevcontainerProfileOverride {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpus: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pids_limit: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalVmSandboxConfig {
    pub profile: String,
    #[serde(default)]
    pub profiles: BTreeMap<String, LocalVmProfileOverride>,
}

impl Default for LocalVmSandboxConfig {
    fn default() -> Self {
        Self {
            profile: "default".into(),
            profiles: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct LocalVmProfileOverride {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KubernetesSandboxConfig {
    pub namespace: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    #[serde(default)]
    pub profiles: BTreeMap<String, KubernetesProfileOverride>,
}

impl Default for KubernetesSandboxConfig {
    fn default() -> Self {
        Self {
            namespace: "tix-workers".into(),
            context: None,
            profiles: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct KubernetesProfileOverride {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ListenersConfig {
    pub ci: CiListenerConfig,
    pub review: ReviewListenerConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_fix: Option<ReviewFixListenerConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detached_integrator: Option<DetachedIntegratorListenerConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_agent: Option<ReleaseAgentListenerConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fleet_orchestrator: Option<FleetOrchestratorListenerConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_doctor: Option<AgentDoctorListenerConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CiListenerConfig {
    pub enabled: bool,
    pub max_slots: u32,
    pub placement: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub orchestrator: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_ref: Option<String>,
}

impl Default for CiListenerConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_slots: 1,
            placement: "devcontainer".into(),
            harness: None,
            orchestrator: None,
            signer_ref: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewListenerConfig {
    pub enabled: bool,
    pub harness: String,
    pub mode: String,
    pub placement: String,
    pub signer_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_slots: Option<u32>,
}

impl Default for ReviewListenerConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            harness: "claude".into(),
            mode: "auto".into(),
            placement: "local".into(),
            signer_ref: "secret://roles/reviewer".into(),
            model: None,
            args: Vec::new(),
            max_slots: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewFixListenerConfig {
    pub enabled: bool,
    pub harness: String,
    pub placement: String,
    pub signer_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_slots: Option<u32>,
    #[serde(default = "default_review_fix_max_retries")]
    pub max_retries: u32,
    #[serde(default = "default_review_fix_base_branch")]
    pub base_branch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broker_endpoint: Option<String>,
}

fn default_review_fix_max_retries() -> u32 {
    3
}

fn default_review_fix_base_branch() -> String {
    "origin/main".into()
}

impl Default for ReviewFixListenerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            harness: "codex".into(),
            placement: "local".into(),
            signer_ref: "secret://roles/review-fixer".into(),
            model: None,
            args: Vec::new(),
            max_slots: Some(1),
            max_retries: default_review_fix_max_retries(),
            base_branch: default_review_fix_base_branch(),
            broker_endpoint: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetachedIntegratorListenerConfig {
    pub enabled: bool,
    pub placement: String,
    pub signer_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_slots: Option<u32>,
    #[serde(default = "default_detached_integrator_max_retries")]
    pub max_retries: u32,
    #[serde(default = "default_detached_integrator_base_branch")]
    pub base_branch: String,
    #[serde(default = "default_detached_integrator_merge_strategy")]
    pub merge_strategy: String,
    #[serde(default = "default_true")]
    pub publish_ontology_on_merge: bool,
    #[serde(default = "default_true")]
    pub revoke_builder_on_closeout: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge_endpoint: Option<String>,
}

fn default_detached_integrator_max_retries() -> u32 {
    3
}

fn default_detached_integrator_base_branch() -> String {
    "origin/main".into()
}

fn default_detached_integrator_merge_strategy() -> String {
    "squash".into()
}

impl Default for DetachedIntegratorListenerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            placement: "local".into(),
            signer_ref: "secret://roles/detached-integrator".into(),
            max_slots: Some(1),
            max_retries: default_detached_integrator_max_retries(),
            base_branch: default_detached_integrator_base_branch(),
            merge_strategy: default_detached_integrator_merge_strategy(),
            publish_ontology_on_merge: true,
            revoke_builder_on_closeout: true,
            merge_endpoint: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseAgentListenerConfig {
    pub enabled: bool,
    pub placement: String,
    pub network_isolation_mode: String,
    pub signer_ref: String,
    pub tag_key_ref: String,
    #[serde(default = "default_release_mode")]
    pub release_mode: String,
    #[serde(default = "default_release_repository")]
    pub repository: String,
    #[serde(default = "default_release_repository_id")]
    pub repository_id: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_slots: Option<u32>,
    #[serde(default = "default_release_agent_max_retries")]
    pub max_retries: u32,
    #[serde(default = "default_release_agent_base_branch")]
    pub base_branch: String,
    #[serde(default = "default_release_egress_allowlist")]
    pub egress_allowlist: Vec<String>,
    #[serde(default = "default_true")]
    pub verify_local_cli_install: bool,
    #[serde(default)]
    pub allow_production_deploy: bool,
}

fn default_release_mode() -> String {
    "shadow".into()
}

fn default_release_repository() -> String {
    "shadow/tixology-rehearsal".into()
}

fn default_release_repository_id() -> i64 {
    1
}

fn default_release_agent_max_retries() -> u32 {
    3
}

fn default_release_agent_base_branch() -> String {
    "origin/main".into()
}

fn default_release_egress_allowlist() -> Vec<String> {
    vec![
        "https://api.github.com".into(),
        "https://uploads.github.com".into(),
        "https://github.com".into(),
        "https://tix.dev.epiphytic.org".into(),
    ]
}

impl Default for ReleaseAgentListenerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            placement: "localvm".into(),
            network_isolation_mode: "localvm-isolated".into(),
            signer_ref: "secret://roles/release-agent".into(),
            tag_key_ref: "secret://roles/release-agent/tag-signing".into(),
            release_mode: default_release_mode(),
            repository: "shadow/tixology-rehearsal".into(),
            repository_id: 1,
            max_slots: Some(1),
            max_retries: default_release_agent_max_retries(),
            base_branch: default_release_agent_base_branch(),
            egress_allowlist: default_release_egress_allowlist(),
            verify_local_cli_install: true,
            allow_production_deploy: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetOrchestratorListenerConfig {
    pub enabled: bool,
    pub placement: String,
    pub signer_ref: String,
    #[serde(default = "default_fleet_base_branch")]
    pub base_branch: String,
    #[serde(default = "default_fleet_builder_slots")]
    pub builder_slots: u32,
    #[serde(default = "default_fleet_slot_lease_seconds")]
    pub slot_lease_seconds: u64,
    #[serde(default = "default_fleet_poll_interval_seconds")]
    pub poll_interval_seconds: u64,
    #[serde(default = "default_fleet_drain_timeout_seconds")]
    pub drain_timeout_seconds: u64,
    #[serde(default = "default_fleet_max_recovery_attempts")]
    pub max_recovery_attempts: u32,
    #[serde(default)]
    pub fallback_presets: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broker_bind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github_repository: Option<String>,
    #[serde(default = "default_true")]
    pub enforce_github_rulesets: bool,
    #[serde(default = "default_true")]
    pub release_notes_delegated_ci_approval: bool,
}

fn default_fleet_base_branch() -> String {
    "origin/main".into()
}

fn default_fleet_builder_slots() -> u32 {
    3
}

fn default_fleet_slot_lease_seconds() -> u64 {
    900
}

fn default_fleet_poll_interval_seconds() -> u64 {
    15
}

fn default_fleet_drain_timeout_seconds() -> u64 {
    300
}

fn default_fleet_max_recovery_attempts() -> u32 {
    3
}

impl Default for FleetOrchestratorListenerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            placement: "local".into(),
            signer_ref: "secret://roles/fleet-orchestrator".into(),
            base_branch: default_fleet_base_branch(),
            builder_slots: default_fleet_builder_slots(),
            slot_lease_seconds: default_fleet_slot_lease_seconds(),
            poll_interval_seconds: default_fleet_poll_interval_seconds(),
            drain_timeout_seconds: default_fleet_drain_timeout_seconds(),
            max_recovery_attempts: default_fleet_max_recovery_attempts(),
            fallback_presets: Vec::new(),
            broker_bind: None,
            github_repository: None,
            enforce_github_rulesets: true,
            release_notes_delegated_ci_approval: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentDoctorListenerConfig {
    pub enabled: bool,
    pub placement: String,
    pub signer_ref: String,
    #[serde(default = "default_doctor_interval_seconds")]
    pub interval_seconds: u64,
    #[serde(default = "default_doctor_stuck_dwell_sla_seconds")]
    pub stuck_dwell_sla_seconds: u64,
    #[serde(default = "default_doctor_max_recovery_attempts")]
    pub max_recovery_attempts: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub investigation_parent_id: Option<String>,
    #[serde(default = "default_doctor_investigation_branch")]
    pub investigation_branch: String,
    #[serde(default = "default_true")]
    pub auto_file_harness_bugs: bool,
    #[serde(default)]
    pub safe_worktree_prune: bool,
    #[serde(default = "default_doctor_dedup_cooldown_seconds")]
    pub dedup_cooldown_seconds: u64,
    #[serde(default = "default_doctor_managed_permissions")]
    pub managed_permissions: Vec<String>,
}

fn default_doctor_interval_seconds() -> u64 {
    3600
}

fn default_doctor_stuck_dwell_sla_seconds() -> u64 {
    1800
}

fn default_doctor_max_recovery_attempts() -> u32 {
    3
}

fn default_doctor_investigation_branch() -> String {
    "/task/investigations/".into()
}

fn default_doctor_dedup_cooldown_seconds() -> u64 {
    21_600
}

fn default_doctor_managed_permissions() -> Vec<String> {
    vec!["observe".into(), "transcript".into(), "screen".into()]
}

impl Default for AgentDoctorListenerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            placement: "local".into(),
            signer_ref: "secret://roles/agent-doctor".into(),
            interval_seconds: default_doctor_interval_seconds(),
            stuck_dwell_sla_seconds: default_doctor_stuck_dwell_sla_seconds(),
            max_recovery_attempts: default_doctor_max_recovery_attempts(),
            investigation_parent_id: None,
            investigation_branch: default_doctor_investigation_branch(),
            auto_file_harness_bugs: true,
            safe_worktree_prune: false,
            dedup_cooldown_seconds: default_doctor_dedup_cooldown_seconds(),
            managed_permissions: default_doctor_managed_permissions(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginsConfig {
    pub enabled: Vec<String>,
    #[serde(default)]
    pub settings: BTreeMap<String, BTreeMap<String, Value>>,
}

impl Default for PluginsConfig {
    fn default() -> Self {
        Self {
            enabled: vec![
                "agy".into(),
                "claude".into(),
                "codex".into(),
                "opencode".into(),
                "cloudflare".into(),
                "devcontainer".into(),
                "github-events".into(),
            ],
            settings: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolConfig {
    #[serde(default = "default_builder_capacity")]
    pub builder_capacity: u32,
    #[serde(default = "default_true")]
    pub require_private_slot_mode: bool,
}

fn default_builder_capacity() -> u32 {
    3
}

fn default_true() -> bool {
    true
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            builder_capacity: default_builder_capacity(),
            require_private_slot_mode: default_true(),
        }
    }
}

/// Compatibility representation of `.tixology/code-search.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchConfig {
    pub version: u32,
    pub telemetry: SearchTelemetryConfig,
    pub improver: SearchImproverConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchTelemetryConfig {
    pub enabled: bool,
    pub max_events: u64,
    pub max_bytes: u64,
    pub top_k_logged: u32,
    pub refinement_window_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchImproverConfig {
    pub enabled: bool,
    pub interval_seconds: u64,
    pub no_improvement_threshold: u32,
    pub benchmark_json_path: String,
    pub benchmark_md_path: String,
    pub min_telemetry_events: u64,
    pub max_tickets_per_run: u32,
}

/// Highest-precedence overrides passed explicitly via CLI flags or callers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct CliOverrides {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_harness: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placement: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gcp_project: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_harness: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_placement: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ci_placement: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ci_max_slots: Option<u32>,
}
