//! Canonical Rust type contract metadata for `schemas/central-config/v1/schema.json`.
//!
//! Unit tests in this module verify that every contract object's `properties`
//! match `serde_json::to_value` of a fully populated `CentralConfig` and that
//! every object rejects unknown fields under `#[serde(deny_unknown_fields)]`.
//! Enum and required-key parity against the checked-in JSON schema are enforced
//! by `workflow-lean`'s `check_central_schema_parity`.

use crate::{
    SUPPORTED_SCHEMA_VERSION,
    validate::{
        VALID_DOCTOR_MANAGED_PERMISSIONS, VALID_HARNESSES, VALID_LOCAL_PROVIDERS,
        VALID_MERGE_STRATEGIES, VALID_ORCHESTRATORS, VALID_PLACEMENTS, VALID_RELEASE_MODES,
        VALID_RELEASE_NETWORK_ISOLATION_MODES, VALID_REVIEW_MODES,
    },
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchemaObjectContract {
    pub path: &'static str,
    pub properties: &'static [&'static str],
    pub required: &'static [&'static str],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchemaEnumContract {
    pub name: &'static str,
    pub values: &'static [&'static str],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchemaConstContract {
    pub path: &'static str,
    pub value: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchemaTypeContract {
    pub path: &'static str,
    pub json_type: &'static str,
    pub minimum: Option<i64>,
    pub maximum: Option<i64>,
    pub exclusive_minimum: Option<i64>,
    pub exclusive_maximum: Option<i64>,
}

impl SchemaTypeContract {
    pub const fn typed(path: &'static str, json_type: &'static str) -> Self {
        Self {
            path,
            json_type,
            minimum: None,
            maximum: None,
            exclusive_minimum: None,
            exclusive_maximum: None,
        }
    }

    pub const fn int_range(path: &'static str, min: i64, max: i64) -> Self {
        Self {
            path,
            json_type: "integer",
            minimum: Some(min),
            maximum: Some(max),
            exclusive_minimum: None,
            exclusive_maximum: None,
        }
    }

    pub const fn num_gt_max(path: &'static str, ex_min: i64, max: i64) -> Self {
        Self {
            path,
            json_type: "number",
            minimum: None,
            maximum: Some(max),
            exclusive_minimum: Some(ex_min),
            exclusive_maximum: None,
        }
    }
}

pub const CENTRAL_CONFIG_OBJECTS: &[SchemaObjectContract] = &[
    SchemaObjectContract {
        path: "",
        properties: &[
            "schema_version",
            "agents",
            "placement",
            "clouds",
            "sandboxes",
            "listeners",
            "plugins",
            "pool",
            "search",
        ],
        required: &[
            "schema_version",
            "agents",
            "placement",
            "clouds",
            "sandboxes",
            "listeners",
            "plugins",
        ],
    },
    SchemaObjectContract {
        path: "agents",
        properties: &[
            "default_harness",
            "default_count",
            "max_count",
            "default_orchestrator",
            "profiles",
            "presets",
        ],
        required: &[
            "default_harness",
            "default_count",
            "max_count",
            "default_orchestrator",
        ],
    },
    SchemaObjectContract {
        path: "agents.profiles.*",
        properties: &[
            "harness",
            "model",
            "args",
            "orchestrator",
            "count",
            "placement",
            "cloud_profile",
            "sandbox_profile",
            "preset",
        ],
        required: &["harness", "model", "args", "orchestrator"],
    },
    SchemaObjectContract {
        path: "agents.presets.*",
        properties: &["harness", "model", "args", "description"],
        required: &["harness", "model", "args"],
    },
    SchemaObjectContract {
        path: "placement",
        properties: &["default", "allowed", "local_allowed_providers"],
        required: &["default", "allowed"],
    },
    SchemaObjectContract {
        path: "clouds",
        properties: &["gcp", "cloudflare"],
        required: &["gcp", "cloudflare"],
    },
    SchemaObjectContract {
        path: "clouds.gcp",
        properties: &[
            "enabled",
            "project_id",
            "region",
            "zone",
            "connection",
            "secret_ref",
            "profiles",
        ],
        required: &["enabled", "project_id", "region", "secret_ref"],
    },
    SchemaObjectContract {
        path: "clouds.gcp.profiles.*",
        properties: &["project_id", "region", "zone", "connection", "secret_ref"],
        required: &[],
    },
    SchemaObjectContract {
        path: "clouds.cloudflare",
        properties: &["enabled", "account_ref", "worker_name", "profiles"],
        required: &["enabled", "account_ref"],
    },
    SchemaObjectContract {
        path: "clouds.cloudflare.profiles.*",
        properties: &["account_ref", "worker_name"],
        required: &[],
    },
    SchemaObjectContract {
        path: "sandboxes",
        properties: &["devcontainer", "localvm", "kubernetes"],
        required: &["devcontainer", "localvm", "kubernetes"],
    },
    SchemaObjectContract {
        path: "sandboxes.devcontainer",
        properties: &[
            "image_digest",
            "network",
            "memory",
            "cpus",
            "pids_limit",
            "profiles",
        ],
        required: &["image_digest"],
    },
    SchemaObjectContract {
        path: "sandboxes.devcontainer.profiles.*",
        properties: &["image_digest", "network", "memory", "cpus", "pids_limit"],
        required: &[],
    },
    SchemaObjectContract {
        path: "sandboxes.localvm",
        properties: &["profile", "profiles"],
        required: &["profile"],
    },
    SchemaObjectContract {
        path: "sandboxes.localvm.profiles.*",
        properties: &["profile"],
        required: &[],
    },
    SchemaObjectContract {
        path: "sandboxes.kubernetes",
        properties: &["namespace", "context", "profiles"],
        required: &["namespace"],
    },
    SchemaObjectContract {
        path: "sandboxes.kubernetes.profiles.*",
        properties: &["namespace", "context"],
        required: &[],
    },
    SchemaObjectContract {
        path: "listeners",
        properties: &[
            "ci",
            "review",
            "review_fix",
            "detached_integrator",
            "release_agent",
            "fleet_orchestrator",
            "agent_doctor",
        ],
        required: &["ci", "review"],
    },
    SchemaObjectContract {
        path: "listeners.ci",
        properties: &[
            "enabled",
            "max_slots",
            "placement",
            "harness",
            "orchestrator",
            "signer_ref",
        ],
        required: &["enabled", "max_slots", "placement"],
    },
    SchemaObjectContract {
        path: "listeners.review",
        properties: &[
            "enabled",
            "harness",
            "mode",
            "placement",
            "signer_ref",
            "model",
            "args",
            "max_slots",
        ],
        required: &["enabled", "harness", "mode", "placement", "signer_ref"],
    },
    SchemaObjectContract {
        path: "listeners.review_fix",
        properties: &[
            "enabled",
            "harness",
            "placement",
            "signer_ref",
            "model",
            "args",
            "max_slots",
            "max_retries",
            "base_branch",
            "broker_endpoint",
        ],
        required: &["enabled", "harness", "placement", "signer_ref"],
    },
    SchemaObjectContract {
        path: "listeners.detached_integrator",
        properties: &[
            "enabled",
            "placement",
            "signer_ref",
            "max_slots",
            "max_retries",
            "base_branch",
            "merge_strategy",
            "publish_ontology_on_merge",
            "revoke_builder_on_closeout",
            "merge_endpoint",
        ],
        required: &["enabled", "placement", "signer_ref"],
    },
    SchemaObjectContract {
        path: "listeners.release_agent",
        properties: &[
            "enabled",
            "placement",
            "network_isolation_mode",
            "signer_ref",
            "tag_key_ref",
            "release_mode",
            "repository",
            "repository_id",
            "max_slots",
            "max_retries",
            "base_branch",
            "egress_allowlist",
            "verify_local_cli_install",
            "allow_production_deploy",
        ],
        required: &[
            "enabled",
            "placement",
            "network_isolation_mode",
            "signer_ref",
            "tag_key_ref",
        ],
    },
    SchemaObjectContract {
        path: "listeners.fleet_orchestrator",
        properties: &[
            "enabled",
            "placement",
            "signer_ref",
            "base_branch",
            "builder_slots",
            "slot_lease_seconds",
            "poll_interval_seconds",
            "drain_timeout_seconds",
            "max_recovery_attempts",
            "fallback_presets",
            "broker_bind",
            "github_repository",
            "enforce_github_rulesets",
            "release_notes_delegated_ci_approval",
        ],
        required: &["enabled", "placement", "signer_ref"],
    },
    SchemaObjectContract {
        path: "listeners.agent_doctor",
        properties: &[
            "enabled",
            "placement",
            "signer_ref",
            "interval_seconds",
            "stuck_dwell_sla_seconds",
            "max_recovery_attempts",
            "investigation_parent_id",
            "investigation_branch",
            "auto_file_harness_bugs",
            "safe_worktree_prune",
            "dedup_cooldown_seconds",
            "managed_permissions",
        ],
        required: &["enabled", "placement", "signer_ref"],
    },
    SchemaObjectContract {
        path: "plugins",
        properties: &["enabled", "settings"],
        required: &["enabled"],
    },
    SchemaObjectContract {
        path: "pool",
        properties: &["builder_capacity", "require_private_slot_mode"],
        required: &[],
    },
    SchemaObjectContract {
        path: "search",
        properties: &["version", "telemetry", "improver"],
        required: &["version", "telemetry", "improver"],
    },
    SchemaObjectContract {
        path: "search.telemetry",
        properties: &[
            "enabled",
            "max_events",
            "max_bytes",
            "top_k_logged",
            "refinement_window_secs",
        ],
        required: &[
            "enabled",
            "max_events",
            "max_bytes",
            "top_k_logged",
            "refinement_window_secs",
        ],
    },
    SchemaObjectContract {
        path: "search.improver",
        properties: &[
            "enabled",
            "interval_seconds",
            "no_improvement_threshold",
            "benchmark_json_path",
            "benchmark_md_path",
            "min_telemetry_events",
            "max_tickets_per_run",
        ],
        required: &[
            "enabled",
            "interval_seconds",
            "no_improvement_threshold",
            "benchmark_json_path",
            "benchmark_md_path",
            "min_telemetry_events",
            "max_tickets_per_run",
        ],
    },
];

pub const CENTRAL_CONFIG_ENUMS: &[SchemaEnumContract] = &[
    SchemaEnumContract {
        name: "$defs/harnessId",
        values: VALID_HARNESSES,
    },
    SchemaEnumContract {
        name: "$defs/orchestratorId",
        values: VALID_ORCHESTRATORS,
    },
    SchemaEnumContract {
        name: "$defs/placementTarget",
        values: VALID_PLACEMENTS,
    },
    SchemaEnumContract {
        name: "placement.local_allowed_providers[]",
        values: VALID_LOCAL_PROVIDERS,
    },
    SchemaEnumContract {
        name: "listeners.review.mode",
        values: VALID_REVIEW_MODES,
    },
    SchemaEnumContract {
        name: "listeners.detached_integrator.merge_strategy",
        values: VALID_MERGE_STRATEGIES,
    },
    SchemaEnumContract {
        name: "listeners.release_agent.network_isolation_mode",
        values: VALID_RELEASE_NETWORK_ISOLATION_MODES,
    },
    SchemaEnumContract {
        name: "listeners.release_agent.release_mode",
        values: VALID_RELEASE_MODES,
    },
    SchemaEnumContract {
        name: "listeners.agent_doctor.managed_permissions[]",
        values: VALID_DOCTOR_MANAGED_PERMISSIONS,
    },
];

pub const CENTRAL_CONFIG_CONSTS: &[SchemaConstContract] = &[
    SchemaConstContract {
        path: "schema_version",
        value: SUPPORTED_SCHEMA_VERSION as u64,
    },
    SchemaConstContract {
        path: "search.version",
        value: SUPPORTED_SCHEMA_VERSION as u64,
    },
];

pub const CENTRAL_CONFIG_TYPES: &[SchemaTypeContract] = &[
    SchemaTypeContract::typed("agents", "object"),
    SchemaTypeContract::typed("agents.default_harness", "string"),
    SchemaTypeContract::int_range("agents.default_count", 1, 64),
    SchemaTypeContract::int_range("agents.max_count", 1, 64),
    SchemaTypeContract::typed("agents.default_orchestrator", "string"),
    SchemaTypeContract::typed("agents.profiles", "object"),
    SchemaTypeContract::typed("agents.profiles.*.harness", "string"),
    SchemaTypeContract::typed("agents.profiles.*.model", "string"),
    SchemaTypeContract::typed("agents.profiles.*.args", "array"),
    SchemaTypeContract::typed("agents.profiles.*.orchestrator", "string"),
    SchemaTypeContract::int_range("agents.profiles.*.count", 1, 64),
    SchemaTypeContract::typed("agents.profiles.*.placement", "string"),
    SchemaTypeContract::typed("agents.profiles.*.cloud_profile", "string"),
    SchemaTypeContract::typed("agents.profiles.*.sandbox_profile", "string"),
    SchemaTypeContract::typed("agents.profiles.*.preset", "string"),
    SchemaTypeContract::typed("agents.presets", "object"),
    SchemaTypeContract::typed("agents.presets.*.harness", "string"),
    SchemaTypeContract::typed("agents.presets.*.model", "string"),
    SchemaTypeContract::typed("agents.presets.*.args", "array"),
    SchemaTypeContract::typed("agents.presets.*.description", "string"),
    SchemaTypeContract::typed("placement", "object"),
    SchemaTypeContract::typed("placement.default", "string"),
    SchemaTypeContract::typed("placement.allowed", "array"),
    SchemaTypeContract::typed("placement.local_allowed_providers", "array"),
    SchemaTypeContract::typed("clouds", "object"),
    SchemaTypeContract::typed("clouds.gcp", "object"),
    SchemaTypeContract::typed("clouds.gcp.enabled", "boolean"),
    SchemaTypeContract::typed("clouds.gcp.project_id", "string"),
    SchemaTypeContract::typed("clouds.gcp.region", "string"),
    SchemaTypeContract::typed("clouds.gcp.zone", "string"),
    SchemaTypeContract::typed("clouds.gcp.connection", "string"),
    SchemaTypeContract::typed("clouds.gcp.secret_ref", "string"),
    SchemaTypeContract::typed("clouds.gcp.profiles", "object"),
    SchemaTypeContract::typed("clouds.gcp.profiles.*.project_id", "string"),
    SchemaTypeContract::typed("clouds.gcp.profiles.*.region", "string"),
    SchemaTypeContract::typed("clouds.gcp.profiles.*.zone", "string"),
    SchemaTypeContract::typed("clouds.gcp.profiles.*.connection", "string"),
    SchemaTypeContract::typed("clouds.gcp.profiles.*.secret_ref", "string"),
    SchemaTypeContract::typed("clouds.cloudflare", "object"),
    SchemaTypeContract::typed("clouds.cloudflare.enabled", "boolean"),
    SchemaTypeContract::typed("clouds.cloudflare.account_ref", "string"),
    SchemaTypeContract::typed("clouds.cloudflare.worker_name", "string"),
    SchemaTypeContract::typed("clouds.cloudflare.profiles", "object"),
    SchemaTypeContract::typed("clouds.cloudflare.profiles.*.account_ref", "string"),
    SchemaTypeContract::typed("clouds.cloudflare.profiles.*.worker_name", "string"),
    SchemaTypeContract::typed("sandboxes", "object"),
    SchemaTypeContract::typed("sandboxes.devcontainer", "object"),
    SchemaTypeContract::typed("sandboxes.devcontainer.image_digest", "string"),
    SchemaTypeContract::typed("sandboxes.devcontainer.network", "string"),
    SchemaTypeContract::typed("sandboxes.devcontainer.memory", "string"),
    SchemaTypeContract::num_gt_max("sandboxes.devcontainer.cpus", 0, 128),
    SchemaTypeContract::int_range("sandboxes.devcontainer.pids_limit", 1, 65536),
    SchemaTypeContract::typed("sandboxes.devcontainer.profiles", "object"),
    SchemaTypeContract::typed("sandboxes.devcontainer.profiles.*.image_digest", "string"),
    SchemaTypeContract::typed("sandboxes.devcontainer.profiles.*.network", "string"),
    SchemaTypeContract::typed("sandboxes.devcontainer.profiles.*.memory", "string"),
    SchemaTypeContract::num_gt_max("sandboxes.devcontainer.profiles.*.cpus", 0, 128),
    SchemaTypeContract::int_range("sandboxes.devcontainer.profiles.*.pids_limit", 1, 65536),
    SchemaTypeContract::typed("sandboxes.localvm", "object"),
    SchemaTypeContract::typed("sandboxes.localvm.profile", "string"),
    SchemaTypeContract::typed("sandboxes.localvm.profiles", "object"),
    SchemaTypeContract::typed("sandboxes.localvm.profiles.*.profile", "string"),
    SchemaTypeContract::typed("sandboxes.kubernetes", "object"),
    SchemaTypeContract::typed("sandboxes.kubernetes.namespace", "string"),
    SchemaTypeContract::typed("sandboxes.kubernetes.context", "string"),
    SchemaTypeContract::typed("sandboxes.kubernetes.profiles", "object"),
    SchemaTypeContract::typed("sandboxes.kubernetes.profiles.*.namespace", "string"),
    SchemaTypeContract::typed("sandboxes.kubernetes.profiles.*.context", "string"),
    SchemaTypeContract::typed("listeners", "object"),
    SchemaTypeContract::typed("listeners.ci", "object"),
    SchemaTypeContract::typed("listeners.ci.enabled", "boolean"),
    SchemaTypeContract::int_range("listeners.ci.max_slots", 1, 64),
    SchemaTypeContract::typed("listeners.ci.placement", "string"),
    SchemaTypeContract::typed("listeners.ci.harness", "string"),
    SchemaTypeContract::typed("listeners.ci.orchestrator", "string"),
    SchemaTypeContract::typed("listeners.ci.signer_ref", "string"),
    SchemaTypeContract::typed("listeners.review", "object"),
    SchemaTypeContract::typed("listeners.review.enabled", "boolean"),
    SchemaTypeContract::typed("listeners.review.harness", "string"),
    SchemaTypeContract::typed("listeners.review.mode", "string"),
    SchemaTypeContract::typed("listeners.review.placement", "string"),
    SchemaTypeContract::typed("listeners.review.signer_ref", "string"),
    SchemaTypeContract::typed("listeners.review.model", "string"),
    SchemaTypeContract::typed("listeners.review.args", "array"),
    SchemaTypeContract::int_range("listeners.review.max_slots", 1, 64),
    SchemaTypeContract::typed("listeners.review_fix", "object"),
    SchemaTypeContract::typed("listeners.review_fix.enabled", "boolean"),
    SchemaTypeContract::typed("listeners.review_fix.harness", "string"),
    SchemaTypeContract::typed("listeners.review_fix.placement", "string"),
    SchemaTypeContract::typed("listeners.review_fix.signer_ref", "string"),
    SchemaTypeContract::typed("listeners.review_fix.model", "string"),
    SchemaTypeContract::typed("listeners.review_fix.args", "array"),
    SchemaTypeContract::int_range("listeners.review_fix.max_slots", 1, 64),
    SchemaTypeContract::int_range("listeners.review_fix.max_retries", 1, 16),
    SchemaTypeContract::typed("listeners.review_fix.base_branch", "string"),
    SchemaTypeContract::typed("listeners.review_fix.broker_endpoint", "string"),
    SchemaTypeContract::typed("listeners.detached_integrator", "object"),
    SchemaTypeContract::typed("listeners.detached_integrator.enabled", "boolean"),
    SchemaTypeContract::typed("listeners.detached_integrator.placement", "string"),
    SchemaTypeContract::typed("listeners.detached_integrator.signer_ref", "string"),
    SchemaTypeContract::int_range("listeners.detached_integrator.max_slots", 1, 64),
    SchemaTypeContract::int_range("listeners.detached_integrator.max_retries", 1, 16),
    SchemaTypeContract::typed("listeners.detached_integrator.base_branch", "string"),
    SchemaTypeContract::typed("listeners.detached_integrator.merge_strategy", "string"),
    SchemaTypeContract::typed(
        "listeners.detached_integrator.publish_ontology_on_merge",
        "boolean",
    ),
    SchemaTypeContract::typed(
        "listeners.detached_integrator.revoke_builder_on_closeout",
        "boolean",
    ),
    SchemaTypeContract::typed("listeners.detached_integrator.merge_endpoint", "string"),
    SchemaTypeContract::typed("listeners.release_agent", "object"),
    SchemaTypeContract::typed("listeners.release_agent.enabled", "boolean"),
    SchemaTypeContract::typed("listeners.release_agent.placement", "string"),
    SchemaTypeContract::typed("listeners.release_agent.network_isolation_mode", "string"),
    SchemaTypeContract::typed("listeners.release_agent.signer_ref", "string"),
    SchemaTypeContract::typed("listeners.release_agent.tag_key_ref", "string"),
    SchemaTypeContract::typed("listeners.release_agent.release_mode", "string"),
    SchemaTypeContract::typed("listeners.release_agent.repository", "string"),
    SchemaTypeContract::int_range("listeners.release_agent.repository_id", 1, i64::MAX),
    SchemaTypeContract::int_range("listeners.release_agent.max_slots", 1, 64),
    SchemaTypeContract::int_range("listeners.release_agent.max_retries", 1, 16),
    SchemaTypeContract::typed("listeners.release_agent.base_branch", "string"),
    SchemaTypeContract::typed("listeners.release_agent.egress_allowlist", "array"),
    SchemaTypeContract::typed(
        "listeners.release_agent.verify_local_cli_install",
        "boolean",
    ),
    SchemaTypeContract::typed("listeners.release_agent.allow_production_deploy", "boolean"),
    SchemaTypeContract::typed("listeners.fleet_orchestrator", "object"),
    SchemaTypeContract::typed("listeners.fleet_orchestrator.enabled", "boolean"),
    SchemaTypeContract::typed("listeners.fleet_orchestrator.placement", "string"),
    SchemaTypeContract::typed("listeners.fleet_orchestrator.signer_ref", "string"),
    SchemaTypeContract::typed("listeners.fleet_orchestrator.base_branch", "string"),
    SchemaTypeContract::int_range("listeners.fleet_orchestrator.builder_slots", 1, 64),
    SchemaTypeContract::int_range("listeners.fleet_orchestrator.slot_lease_seconds", 60, 3600),
    SchemaTypeContract::int_range("listeners.fleet_orchestrator.poll_interval_seconds", 1, 300),
    SchemaTypeContract::int_range(
        "listeners.fleet_orchestrator.drain_timeout_seconds",
        10,
        3600,
    ),
    SchemaTypeContract::int_range("listeners.fleet_orchestrator.max_recovery_attempts", 1, 16),
    SchemaTypeContract::typed("listeners.fleet_orchestrator.fallback_presets", "array"),
    SchemaTypeContract::typed("listeners.fleet_orchestrator.broker_bind", "string"),
    SchemaTypeContract::typed("listeners.fleet_orchestrator.github_repository", "string"),
    SchemaTypeContract::typed(
        "listeners.fleet_orchestrator.enforce_github_rulesets",
        "boolean",
    ),
    SchemaTypeContract::typed(
        "listeners.fleet_orchestrator.release_notes_delegated_ci_approval",
        "boolean",
    ),
    SchemaTypeContract::typed("listeners.agent_doctor", "object"),
    SchemaTypeContract::typed("listeners.agent_doctor.enabled", "boolean"),
    SchemaTypeContract::typed("listeners.agent_doctor.placement", "string"),
    SchemaTypeContract::typed("listeners.agent_doctor.signer_ref", "string"),
    SchemaTypeContract::int_range("listeners.agent_doctor.interval_seconds", 300, 86_400),
    SchemaTypeContract::int_range("listeners.agent_doctor.stuck_dwell_sla_seconds", 60, 86_400),
    SchemaTypeContract::int_range("listeners.agent_doctor.max_recovery_attempts", 1, 16),
    SchemaTypeContract::typed("listeners.agent_doctor.investigation_parent_id", "string"),
    SchemaTypeContract::typed("listeners.agent_doctor.investigation_branch", "string"),
    SchemaTypeContract::typed("listeners.agent_doctor.auto_file_harness_bugs", "boolean"),
    SchemaTypeContract::typed("listeners.agent_doctor.safe_worktree_prune", "boolean"),
    SchemaTypeContract::int_range("listeners.agent_doctor.dedup_cooldown_seconds", 60, 604_800),
    SchemaTypeContract::typed("listeners.agent_doctor.managed_permissions", "array"),
    SchemaTypeContract::typed("plugins", "object"),
    SchemaTypeContract::typed("plugins.enabled", "array"),
    SchemaTypeContract::typed("plugins.settings", "object"),
    SchemaTypeContract::typed("pool", "object"),
    SchemaTypeContract::int_range("pool.builder_capacity", 1, 64),
    SchemaTypeContract::typed("pool.require_private_slot_mode", "boolean"),
    SchemaTypeContract::typed("search", "object"),
    SchemaTypeContract::typed("search.telemetry", "object"),
    SchemaTypeContract::typed("search.telemetry.enabled", "boolean"),
    SchemaTypeContract::int_range("search.telemetry.max_events", 1, 100_000),
    SchemaTypeContract::int_range("search.telemetry.max_bytes", 1024, 104_857_600),
    SchemaTypeContract::int_range("search.telemetry.top_k_logged", 1, 100),
    SchemaTypeContract::int_range("search.telemetry.refinement_window_secs", 1, 3600),
    SchemaTypeContract::typed("search.improver", "object"),
    SchemaTypeContract::typed("search.improver.enabled", "boolean"),
    SchemaTypeContract::int_range("search.improver.interval_seconds", 60, 604_800),
    SchemaTypeContract::int_range("search.improver.no_improvement_threshold", 1, 100),
    SchemaTypeContract::typed("search.improver.benchmark_json_path", "string"),
    SchemaTypeContract::typed("search.improver.benchmark_md_path", "string"),
    SchemaTypeContract::int_range("search.improver.min_telemetry_events", 1, 100_000),
    SchemaTypeContract::int_range("search.improver.max_tickets_per_run", 1, 20),
];

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use serde_json::Value;

    use super::*;
    use crate::model::{
        AgentDoctorListenerConfig, AgentProfile, AgentsConfig, CentralConfig, CiListenerConfig,
        CloudflareCloudConfig, CloudflareProfileOverride, CloudsConfig,
        DetachedIntegratorListenerConfig, DevcontainerProfileOverride, DevcontainerSandboxConfig,
        FleetOrchestratorListenerConfig, GcpCloudConfig, GcpProfileOverride,
        KubernetesProfileOverride, KubernetesSandboxConfig, ListenersConfig,
        LocalVmProfileOverride, LocalVmSandboxConfig, ModelArgPreset, PlacementConfig,
        PluginsConfig, PoolConfig, ReleaseAgentListenerConfig, ReviewFixListenerConfig,
        ReviewListenerConfig, SandboxesConfig, SearchConfig, SearchImproverConfig,
        SearchTelemetryConfig,
    };

    fn populated_central_config() -> CentralConfig {
        let mut profiles = BTreeMap::new();
        profiles.insert(
            "p".into(),
            AgentProfile {
                harness: "codex".into(),
                model: "m".into(),
                args: vec!["--flag".into()],
                orchestrator: "native-pool".into(),
                count: Some(1),
                placement: Some("local".into()),
                cloud_profile: Some("c".into()),
                sandbox_profile: Some("s".into()),
                preset: Some("pr".into()),
            },
        );
        let mut presets = BTreeMap::new();
        presets.insert(
            "pr".into(),
            ModelArgPreset {
                harness: "codex".into(),
                model: "m".into(),
                args: vec![],
                description: Some("d".into()),
            },
        );
        let mut gcp_profiles = BTreeMap::new();
        gcp_profiles.insert(
            "g".into(),
            GcpProfileOverride {
                project_id: Some("proj-123".into()),
                region: Some("us-central1".into()),
                zone: Some("us-central1-a".into()),
                connection: Some("tix-conn".into()),
                secret_ref: Some("secret://clouds/gcp/g".into()),
            },
        );
        let mut cf_profiles = BTreeMap::new();
        cf_profiles.insert(
            "cf".into(),
            CloudflareProfileOverride {
                account_ref: Some("secret://clouds/cloudflare/cf".into()),
                worker_name: Some("w".into()),
            },
        );
        let mut dc_profiles = BTreeMap::new();
        dc_profiles.insert(
            "dc".into(),
            DevcontainerProfileOverride {
                image_digest: Some("sha256:placeholder".into()),
                network: Some("none".into()),
                memory: Some("4g".into()),
                cpus: Some(2.0),
                pids_limit: Some(256),
            },
        );
        let mut vm_profiles = BTreeMap::new();
        vm_profiles.insert(
            "vm".into(),
            LocalVmProfileOverride {
                profile: Some("default".into()),
            },
        );
        let mut k8s_profiles = BTreeMap::new();
        k8s_profiles.insert(
            "k8s".into(),
            KubernetesProfileOverride {
                namespace: Some("tix-workers".into()),
                context: Some("ctx".into()),
            },
        );

        CentralConfig {
            schema_version: SUPPORTED_SCHEMA_VERSION,
            agents: AgentsConfig {
                default_harness: "codex".into(),
                default_count: 1,
                max_count: 8,
                default_orchestrator: "native-pool".into(),
                profiles,
                presets,
            },
            placement: PlacementConfig::default(),
            clouds: CloudsConfig {
                gcp: GcpCloudConfig {
                    enabled: false,
                    project_id: "placeholder-project".into(),
                    region: "us-central1".into(),
                    zone: Some("us-central1-a".into()),
                    connection: Some("tix-conn".into()),
                    secret_ref: "secret://clouds/gcp/default".into(),
                    profiles: gcp_profiles,
                },
                cloudflare: CloudflareCloudConfig {
                    enabled: true,
                    account_ref: "secret://clouds/cloudflare/account".into(),
                    worker_name: Some("w".into()),
                    profiles: cf_profiles,
                },
            },
            sandboxes: SandboxesConfig {
                devcontainer: DevcontainerSandboxConfig {
                    image_digest: "sha256:placeholder".into(),
                    network: Some("none".into()),
                    memory: Some("4g".into()),
                    cpus: Some(2.0),
                    pids_limit: Some(512),
                    profiles: dc_profiles,
                },
                localvm: LocalVmSandboxConfig {
                    profile: "default".into(),
                    profiles: vm_profiles,
                },
                kubernetes: KubernetesSandboxConfig {
                    namespace: "tix-workers".into(),
                    context: Some("ctx".into()),
                    profiles: k8s_profiles,
                },
            },
            listeners: ListenersConfig {
                ci: CiListenerConfig {
                    enabled: true,
                    max_slots: 1,
                    placement: "devcontainer".into(),
                    harness: Some("codex".into()),
                    orchestrator: Some("devcontainer".into()),
                    signer_ref: Some("secret://roles/ci".into()),
                },
                review: ReviewListenerConfig {
                    enabled: true,
                    harness: "claude".into(),
                    mode: "auto".into(),
                    placement: "local".into(),
                    signer_ref: "secret://roles/reviewer".into(),
                    model: Some("opus".into()),
                    args: vec![],
                    max_slots: Some(1),
                },
                review_fix: Some(ReviewFixListenerConfig {
                    enabled: true,
                    harness: "codex".into(),
                    placement: "local".into(),
                    signer_ref: "secret://roles/review-fixer".into(),
                    model: Some("gpt-5".into()),
                    args: vec![],
                    max_slots: Some(1),
                    max_retries: 3,
                    base_branch: "origin/main".into(),
                    broker_endpoint: Some("https://broker.example/rpc".into()),
                }),
                detached_integrator: Some(DetachedIntegratorListenerConfig {
                    enabled: true,
                    placement: "local".into(),
                    signer_ref: "secret://roles/detached-integrator".into(),
                    max_slots: Some(1),
                    max_retries: 3,
                    base_branch: "origin/main".into(),
                    merge_strategy: "squash".into(),
                    publish_ontology_on_merge: true,
                    revoke_builder_on_closeout: true,
                    merge_endpoint: Some("https://merge.example/rpc".into()),
                }),
                release_agent: Some(ReleaseAgentListenerConfig::default()),
                fleet_orchestrator: Some(FleetOrchestratorListenerConfig {
                    broker_bind: Some("http://127.0.0.1:9911".into()),
                    github_repository: Some("epiphytic/tixology".into()),
                    ..FleetOrchestratorListenerConfig::default()
                }),
                agent_doctor: Some(AgentDoctorListenerConfig {
                    investigation_parent_id: Some("investigations-root".into()),
                    ..AgentDoctorListenerConfig::default()
                }),
            },
            plugins: PluginsConfig::default(),
            pool: Some(PoolConfig::default()),
            search: Some(SearchConfig {
                version: SUPPORTED_SCHEMA_VERSION,
                telemetry: SearchTelemetryConfig {
                    enabled: true,
                    max_events: 100,
                    max_bytes: 4096,
                    top_k_logged: 10,
                    refinement_window_secs: 60,
                },
                improver: SearchImproverConfig {
                    enabled: false,
                    interval_seconds: 300,
                    no_improvement_threshold: 3,
                    benchmark_json_path: "a.json".into(),
                    benchmark_md_path: "a.md".into(),
                    min_telemetry_events: 10,
                    max_tickets_per_run: 2,
                },
            }),
        }
    }

    fn value_at<'a>(root: &'a Value, path: &str) -> &'a Value {
        if path.is_empty() {
            return root;
        }
        let mut cur = root;
        for seg in path.split('.') {
            if seg == "*" {
                cur = cur.as_object().unwrap().values().next().unwrap();
            } else {
                cur = cur.get(seg).unwrap();
            }
        }
        cur
    }

    #[test]
    fn central_config_contract_matches_serde_struct_fields_and_roundtrips() {
        let populated = populated_central_config();
        let json = serde_json::to_value(&populated).unwrap();
        let decoded: CentralConfig = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(decoded, populated);

        for obj in CENTRAL_CONFIG_OBJECTS {
            let actual_keys: BTreeSet<&str> = value_at(&json, obj.path)
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            let contract_keys: BTreeSet<&str> = obj.properties.iter().copied().collect();
            assert_eq!(
                actual_keys, contract_keys,
                "field mismatch between Rust struct and contract at '{}'",
                obj.path
            );

            // Adding an unknown field must be rejected by #[serde(deny_unknown_fields)].
            let mut mutated = json.clone();
            let target = if obj.path.is_empty() {
                mutated.as_object_mut().unwrap()
            } else {
                let mut cur = &mut mutated;
                for seg in obj.path.split('.') {
                    if seg == "*" {
                        cur = cur.as_object_mut().unwrap().values_mut().next().unwrap();
                    } else {
                        cur = cur.get_mut(seg).unwrap();
                    }
                }
                cur.as_object_mut().unwrap()
            };
            target.insert("__contract_unknown_field__".into(), Value::Bool(true));
            assert!(
                serde_json::from_value::<CentralConfig>(mutated).is_err(),
                "expected unknown field rejection at '{}'",
                obj.path
            );
        }
    }

    #[test]
    fn every_central_config_object_property_has_type_or_const_contract() {
        let covered: BTreeSet<&str> = CENTRAL_CONFIG_TYPES
            .iter()
            .map(|t| t.path)
            .chain(CENTRAL_CONFIG_CONSTS.iter().map(|c| c.path))
            .collect();
        let mut expected = BTreeSet::new();
        for obj in CENTRAL_CONFIG_OBJECTS {
            for prop in obj.properties {
                let full = if obj.path.is_empty() {
                    (*prop).to_owned()
                } else {
                    format!("{}.{prop}", obj.path)
                };
                assert!(
                    covered.contains(full.as_str()),
                    "missing CENTRAL_CONFIG_TYPES/CONSTS entry for '{full}'"
                );
                expected.insert(full);
            }
        }
        assert_eq!(covered.len(), expected.len(), "stale extra contract entry");
    }
}
