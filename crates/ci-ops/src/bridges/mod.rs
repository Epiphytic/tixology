//! Unified `BridgePlugin` adapters living inside Layer 2 `crates/ci-ops`
//! (`github-events`, `beads-sync`, `queue-watcher`).

pub mod beads_sync;
pub mod github_events;
pub mod queue_watcher;

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use tixology_config_core::validate::has_errors;
use tixology_plugin_sdk::{
    BridgeDisposition, BridgeEnvelope, BridgeStatus, ConformanceFault, HealthState, HealthStatus,
    PluginConfig, PluginError, PluginErrorKind, PluginManifest, PluginRegistry, PreflightCheck,
    PreflightContext, PreflightReport,
    manifest::parse_manifest_toml,
    schema_subset::validate_object_against_schema,
    validate::{permissions_within, validate_plugin_config},
};

pub fn register_all_bridge_plugins(registry: &mut PluginRegistry) -> Result<(), PluginError> {
    github_events::register_github_events_plugin(registry)?;
    beads_sync::register_beads_sync_plugin(registry)?;
    queue_watcher::register_queue_watcher_plugin(registry)?;
    Ok(())
}

pub(crate) fn load_embedded_plugin(
    manifest_toml: &str,
    schema_json: &str,
) -> Result<(PluginManifest, Value), PluginError> {
    let manifest = parse_manifest_toml(manifest_toml)?;
    let schema: Value = serde_json::from_str(schema_json).map_err(|_| {
        PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_plugin_schema",
            "embedded bridge plugin schema is not valid JSON",
        )
    })?;
    Ok((manifest, schema))
}

/// Shared interior lifecycle state enforcing stored preflight revision/config,
/// permission ceilings, required secret references, clean shutdown, fault
/// injection, and delivery deduplication without echoing secret values.
pub(crate) struct BridgeLifecycleState {
    health: HealthState,
    preflight_done: bool,
    shutdown_done: bool,
    revision: u64,
    stored_config: Option<BTreeMap<String, Value>>,
    available_secrets: BTreeSet<String>,
    pending_fault: ConformanceFault,
    effects: usize,
    seen_deliveries: BTreeMap<String, BridgeDisposition>,
    last_checkpoint: Option<String>,
    active_handles: usize,
}

impl Default for BridgeLifecycleState {
    fn default() -> Self {
        Self {
            health: HealthState::Healthy,
            preflight_done: false,
            shutdown_done: false,
            revision: 0,
            stored_config: None,
            available_secrets: BTreeSet::new(),
            pending_fault: ConformanceFault::None,
            effects: 0,
            seen_deliveries: BTreeMap::new(),
            last_checkpoint: None,
            active_handles: 0,
        }
    }
}

impl std::fmt::Debug for BridgeLifecycleState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BridgeLifecycleState")
            .field("health", &self.health)
            .field("preflight_done", &self.preflight_done)
            .field("shutdown_done", &self.shutdown_done)
            .field("revision", &self.revision)
            .field("effects", &self.effects)
            .field("seen_deliveries", &self.seen_deliveries.len())
            .field("active_handles", &self.active_handles)
            .finish_non_exhaustive()
    }
}

impl BridgeLifecycleState {
    pub fn validate_config(
        manifest: &PluginManifest,
        schema: &Value,
        config: &PluginConfig,
    ) -> Result<(), PluginError> {
        let mut diags = validate_plugin_config(manifest, config);
        validate_object_against_schema(
            &manifest.config.section,
            &config.values,
            schema,
            &mut diags,
        );
        if has_errors(&diags) {
            return Err(PluginError::with_diagnostics(
                PluginErrorKind::InvalidConfig,
                "invalid_config",
                "bridge plugin configuration failed validation",
                diags,
            ));
        }
        Ok(())
    }

    pub fn preflight(
        &mut self,
        manifest: &PluginManifest,
        schema: &Value,
        ctx: &PreflightContext,
    ) -> Result<PreflightReport, PluginError> {
        if ctx.plugin_id != manifest.id {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "plugin_id_mismatch",
                "preflight context plugin_id does not match manifest",
            ));
        }
        if !manifest.platforms.contains(&ctx.platform) {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "unsupported_platform",
                "bridge plugin does not support requested platform",
            ));
        }
        if ctx.config.revision != ctx.expected_revision {
            return Err(PluginError::new(
                PluginErrorKind::StaleRevision,
                "stale_revision",
                "bridge plugin config revision does not match expected revision",
            ));
        }
        if !permissions_within(&manifest.permissions, &ctx.granted_permissions)
            || !permissions_within(&manifest.permissions, &ctx.config.granted_permissions)
        {
            return Err(PluginError::new(
                PluginErrorKind::PermissionDenied,
                "permission_denied",
                "granted permissions do not satisfy bridge manifest requirements",
            ));
        }
        Self::validate_config(manifest, schema, &ctx.config)?;

        let mut checks = vec![PreflightCheck {
            name: "manifest_and_config".into(),
            passed: true,
            message: "manifest and config validated".into(),
        }];
        for binding in &manifest.config.secret_refs {
            let resolved = ctx
                .config
                .secret_refs
                .get(&binding.config_key)
                .map(String::as_str)
                .or(binding.default_ref.as_deref());
            if binding.required {
                let Some(secret_ref) = resolved else {
                    return Err(PluginError::new(
                        PluginErrorKind::MissingSecretRef,
                        "missing_secret_ref",
                        "required bridge secret reference is missing",
                    ));
                };
                if !ctx.available_secrets.contains(secret_ref) {
                    return Err(PluginError::new(
                        PluginErrorKind::MissingSecretRef,
                        "missing_secret_ref",
                        "required bridge secret reference is unavailable",
                    ));
                }
            }
        }
        checks.push(PreflightCheck {
            name: "secret_refs".into(),
            passed: true,
            message: "required secret references available".into(),
        });

        self.preflight_done = true;
        self.shutdown_done = false;
        self.health = HealthState::Healthy;
        self.revision = ctx.expected_revision;
        self.stored_config = Some(ctx.config.values.clone().into_iter().collect());
        self.available_secrets = ctx.available_secrets.clone();
        Ok(PreflightReport {
            plugin_id: manifest.id.clone(),
            ready: true,
            revision: ctx.expected_revision,
            checks,
        })
    }

    pub fn health(&self) -> HealthStatus {
        HealthStatus {
            state: self.health,
            message: match self.health {
                HealthState::Healthy => "bridge ready".into(),
                HealthState::Degraded => "bridge degraded".into(),
                HealthState::Unhealthy => "bridge unhealthy".into(),
                HealthState::Stopped => "bridge stopped".into(),
            },
            active_handles: self.active_handles,
            revision: self.revision,
        }
    }

    pub fn shutdown(&mut self) -> Result<(), PluginError> {
        self.shutdown_done = true;
        self.preflight_done = false;
        self.health = HealthState::Stopped;
        self.active_handles = 0;
        self.pending_fault = ConformanceFault::None;
        self.stored_config = None;
        self.available_secrets.clear();
        Ok(())
    }

    pub fn inject_fault(&mut self, fault: ConformanceFault) {
        self.pending_fault = fault;
    }

    pub fn effect_count(&self) -> usize {
        self.effects
    }

    pub fn leaked_resources(&self) -> usize {
        self.active_handles
    }

    pub fn checkpoint(&self) -> Option<String> {
        self.last_checkpoint.clone()
    }

    pub fn take_fault(&mut self) -> Result<(), PluginError> {
        match std::mem::replace(&mut self.pending_fault, ConformanceFault::None) {
            ConformanceFault::None => Ok(()),
            ConformanceFault::DisconnectNext => Err(PluginError::retryable(
                PluginErrorKind::Disconnected,
                "disconnected",
                "bridge transport disconnected",
            )),
            ConformanceFault::TimeoutNext => Err(PluginError::retryable(
                PluginErrorKind::Timeout,
                "timeout",
                "bridge operation timed out",
            )),
        }
    }

    pub fn guard_ingest(
        &mut self,
        event: &BridgeEnvelope,
    ) -> Result<Option<BridgeDisposition>, PluginError> {
        if self.shutdown_done {
            return Err(PluginError::new(
                PluginErrorKind::Lifecycle,
                "bridge_stopped",
                "bridge plugin has been shut down",
            ));
        }
        if !self.preflight_done {
            return Err(PluginError::new(
                PluginErrorKind::Lifecycle,
                "preflight_required",
                "bridge plugin requires successful preflight before ingest",
            ));
        }
        if event.revision != self.revision {
            return Err(PluginError::new(
                PluginErrorKind::StaleRevision,
                "stale_revision",
                "bridge envelope revision does not match preflighted revision",
            ));
        }
        self.take_fault()?;
        if let Some(prev) = self.seen_deliveries.get(&event.delivery_id) {
            let mut dup = prev.clone();
            dup.status = BridgeStatus::DuplicateIgnored;
            dup.effects_applied = 0;
            return Ok(Some(dup));
        }
        Ok(None)
    }

    pub fn record_accepted(
        &mut self,
        event: &BridgeEnvelope,
        checkpoint: String,
    ) -> BridgeDisposition {
        self.effects += 1;
        self.last_checkpoint = Some(checkpoint.clone());
        let disp = BridgeDisposition {
            delivery_id: event.delivery_id.clone(),
            status: BridgeStatus::Accepted,
            checkpoint: Some(checkpoint),
            effects_applied: 1,
        };
        self.seen_deliveries
            .insert(event.delivery_id.clone(), disp.clone());
        disp
    }
}
