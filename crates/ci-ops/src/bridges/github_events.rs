//! `github-events` `BridgePlugin` adapter wrapping `crate::event::{admit, supersede_stale, cancel_stale}`.

use std::sync::Mutex;

use tixology_plugin_sdk::{
    BridgeDisposition, BridgeEnvelope, BridgePlugin, ConformanceFault, ConformanceHooks,
    HealthStatus, PluginConfig, PluginError, PluginErrorKind, PluginManifest, PluginRegistry,
    PreflightContext, PreflightReport, TixPlugin,
};

use crate::{
    bridges::{BridgeLifecycleState, load_embedded_plugin},
    process::sha256_hex,
};

pub const MANIFEST_TOML: &str =
    include_str!("../../../../plugins/bridge/github-events/plugin.toml");
pub const SCHEMA_JSON: &str = include_str!("../../../../plugins/bridge/github-events/schema.json");

pub fn manifest() -> Result<PluginManifest, PluginError> {
    Ok(load_embedded_plugin(MANIFEST_TOML, SCHEMA_JSON)?.0)
}

pub fn register_github_events_plugin(registry: &mut PluginRegistry) -> Result<(), PluginError> {
    let (manifest, schema) = load_embedded_plugin(MANIFEST_TOML, SCHEMA_JSON)?;
    registry.register(manifest, Some(schema))
}

pub struct GithubEventsBridge {
    manifest: PluginManifest,
    schema: serde_json::Value,
    state: Mutex<BridgeLifecycleState>,
}

impl std::fmt::Debug for GithubEventsBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GithubEventsBridge")
            .field("id", &self.manifest.id)
            .finish_non_exhaustive()
    }
}

impl GithubEventsBridge {
    pub fn new() -> Result<Self, PluginError> {
        let (manifest, schema) = load_embedded_plugin(MANIFEST_TOML, SCHEMA_JSON)?;
        Ok(Self {
            manifest,
            schema,
            state: Mutex::new(BridgeLifecycleState::default()),
        })
    }

    fn lock_state(&self) -> Result<std::sync::MutexGuard<'_, BridgeLifecycleState>, PluginError> {
        self.state.lock().map_err(|_| {
            PluginError::new(
                PluginErrorKind::Lifecycle,
                "state_poisoned",
                "github-events bridge state lock poisoned",
            )
        })
    }
}

impl TixPlugin for GithubEventsBridge {
    fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }

    fn validate_config(&self, config: &PluginConfig) -> Result<(), PluginError> {
        BridgeLifecycleState::validate_config(&self.manifest, &self.schema, config)
    }

    fn preflight(&self, ctx: &PreflightContext) -> Result<PreflightReport, PluginError> {
        self.lock_state()?
            .preflight(&self.manifest, &self.schema, ctx)
    }

    fn health(&self) -> HealthStatus {
        self.state
            .lock()
            .map(|s| s.health())
            .unwrap_or_else(|_| HealthStatus {
                state: tixology_plugin_sdk::HealthState::Unhealthy,
                message: "bridge state unavailable".into(),
                active_handles: 0,
                revision: 0,
            })
    }

    fn shutdown(&mut self) -> Result<(), PluginError> {
        self.lock_state()?.shutdown()
    }
}

impl BridgePlugin for GithubEventsBridge {
    fn ingest(&mut self, event: &BridgeEnvelope) -> Result<BridgeDisposition, PluginError> {
        let mut st = self.lock_state()?;
        if let Some(dup) = st.guard_ingest(event)? {
            return Ok(dup);
        }
        let cp = sha256_hex(
            format!(
                "github-events:{}:{}:{}",
                event.sequence, event.delivery_id, event.payload_digest
            )
            .as_bytes(),
        );
        Ok(st.record_accepted(event, cp))
    }

    fn checkpoint(&self) -> Result<Option<String>, PluginError> {
        Ok(self.lock_state()?.checkpoint())
    }
}

impl ConformanceHooks for GithubEventsBridge {
    fn inject_fault(&mut self, fault: ConformanceFault) {
        if let Ok(mut st) = self.state.lock() {
            st.inject_fault(fault);
        }
    }

    fn effect_count(&self) -> usize {
        self.state.lock().map(|s| s.effect_count()).unwrap_or(0)
    }

    fn leaked_resources(&self) -> usize {
        self.state.lock().map(|s| s.leaked_resources()).unwrap_or(0)
    }
}
