//! Uniform Layer 3 coding harness plugin crate covering Antigravity (`agy`),
//! Claude Code (`claude`), OpenAI Codex CLI (`codex`), and OpenCode V2 (`opencode`).
//!
//! Composes `tixology-config-core`, `tixology-plugin-sdk`, `tixology-turn-policy`,
//! and `tixology-turn-runtime` behind the uniform `HarnessPlugin` contract without
//! duplicating policy evaluation or hardcoding model/argument/count/orchestrator defaults.

pub mod adapter;
pub mod codex_release;
pub mod config;
pub mod hooks;
pub mod opencode;
pub mod preflight;
pub mod process;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tixology_plugin_sdk::{
    PluginError, PluginErrorKind, PluginManifest, PluginRegistry, manifest::parse_manifest_toml,
};

pub use adapter::{HarnessAdapter, HarnessBackend, MockHarnessBackend, SystemHarnessBackend};
pub use codex_release::{
    CodexLaunchRequest, CodexLaunchSelection, CodexMode, CodexReleaseAnchor, CodexReleaseRecord,
    CodexReleasesPolicy, CodexScope, LaunchSelection, MockProcessInspector, ProcessIdentity,
    ProcessInspector, SystemProcessInspector, codex_inventory_lock, embedded_codex_releases_policy,
    marketplace_guard, parse_codex_mode, select_codex_launch, verify_trusted_hooks,
};
pub use config::{HarnessResolvedConfig, resolve_harness_config, validate_harness_config_values};
pub use hooks::{dispatch_harness_hook, render_hook_bundle};
pub use opencode::{
    EXIT_UNCONFIRMED, LoopbackHttpTransport, MockOpenCodeTransport, OpenCodeError, OpenCodeSession,
    OpenCodeTransport, RedactedSecret,
};
pub use preflight::{
    AGY_ORCHESTRATOR_MODEL, HarnessDoctorClass, HarnessDoctorDiagnostic,
    classify_harness_probe_result, codex_invocation, codex_manual_probe_command,
    codex_probe_command, parse_agy_stream_proposal, run_agy_orchestrator_turn,
    run_agy_readiness_probe, run_claude_native_turn, run_codex_stdio_rpc,
    validate_agy_readiness_model, validate_claude_opus_model, validate_opencode_server_url,
    verify_agy_installed_hooks, verify_agy_readiness_probe, verify_claude_auth_status,
    verify_codex_worker_hooks_response,
};
pub use process::{
    FakeProcessRunner, MAX_PROCESS_OUTPUT_BYTES, ProcessOutput, ProcessRunner, ProcessSpec,
    SystemProcessRunner,
};

pub const AGY_MANIFEST_TOML: &str = include_str!("../../../plugins/harness/agy/plugin.toml");
pub const AGY_SCHEMA_JSON: &str = include_str!("../../../plugins/harness/agy/schema.json");
pub const CLAUDE_MANIFEST_TOML: &str = include_str!("../../../plugins/harness/claude/plugin.toml");
pub const CLAUDE_SCHEMA_JSON: &str = include_str!("../../../plugins/harness/claude/schema.json");
pub const CODEX_MANIFEST_TOML: &str = include_str!("../../../plugins/harness/codex/plugin.toml");
pub const CODEX_SCHEMA_JSON: &str = include_str!("../../../plugins/harness/codex/schema.json");
pub const OPENCODE_MANIFEST_TOML: &str =
    include_str!("../../../plugins/harness/opencode/plugin.toml");
pub const OPENCODE_SCHEMA_JSON: &str =
    include_str!("../../../plugins/harness/opencode/schema.json");
pub const CODEX_RELEASES_POLICY_JSON: &str =
    include_str!("../../../schemas/plugins/codex-releases.v1.json");

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HarnessKind {
    Agy,
    Claude,
    Codex,
    Opencode,
}

impl HarnessKind {
    pub const ALL: [Self; 4] = [Self::Agy, Self::Claude, Self::Codex, Self::Opencode];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Agy => "agy",
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Opencode => "opencode",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, PluginError> {
        match raw {
            "agy" => Ok(Self::Agy),
            "claude" => Ok(Self::Claude),
            "codex" => Ok(Self::Codex),
            "opencode" => Ok(Self::Opencode),
            _ => Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "unknown_harness",
                "expected harness id agy, claude, codex, or opencode",
            )),
        }
    }

    pub fn manifest_toml(self) -> &'static str {
        match self {
            Self::Agy => AGY_MANIFEST_TOML,
            Self::Claude => CLAUDE_MANIFEST_TOML,
            Self::Codex => CODEX_MANIFEST_TOML,
            Self::Opencode => OPENCODE_MANIFEST_TOML,
        }
    }

    pub fn schema_json(self) -> &'static str {
        match self {
            Self::Agy => AGY_SCHEMA_JSON,
            Self::Claude => CLAUDE_SCHEMA_JSON,
            Self::Codex => CODEX_SCHEMA_JSON,
            Self::Opencode => OPENCODE_SCHEMA_JSON,
        }
    }
}

pub fn manifest(kind: HarnessKind) -> PluginManifest {
    parse_manifest_toml(kind.manifest_toml())
        .expect("embedded harness plugin manifest must be valid")
}

pub fn plugin_schema(kind: HarnessKind) -> Value {
    serde_json::from_str(kind.schema_json())
        .expect("embedded harness plugin schema must be valid JSON")
}

pub fn codex_releases_policy() -> CodexReleasesPolicy {
    embedded_codex_releases_policy()
}

pub fn register_agy_plugin(registry: &mut PluginRegistry) -> Result<(), PluginError> {
    registry.register(
        manifest(HarnessKind::Agy),
        Some(plugin_schema(HarnessKind::Agy)),
    )
}

pub fn register_claude_plugin(registry: &mut PluginRegistry) -> Result<(), PluginError> {
    registry.register(
        manifest(HarnessKind::Claude),
        Some(plugin_schema(HarnessKind::Claude)),
    )
}

pub fn register_codex_plugin(registry: &mut PluginRegistry) -> Result<(), PluginError> {
    registry.register(
        manifest(HarnessKind::Codex),
        Some(plugin_schema(HarnessKind::Codex)),
    )
}

pub fn register_opencode_plugin(registry: &mut PluginRegistry) -> Result<(), PluginError> {
    registry.register(
        manifest(HarnessKind::Opencode),
        Some(plugin_schema(HarnessKind::Opencode)),
    )
}

pub fn register_all_harness_plugins(registry: &mut PluginRegistry) -> Result<(), PluginError> {
    register_agy_plugin(registry)?;
    register_claude_plugin(registry)?;
    register_codex_plugin(registry)?;
    register_opencode_plugin(registry)?;
    Ok(())
}
