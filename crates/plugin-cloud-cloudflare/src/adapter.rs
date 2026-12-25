//! Cloudflare `CloudPlugin` adapter implementing `TixPlugin`, `CloudPlugin`,
//! and `ConformanceHooks`.

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
};

use serde_json::Value;
use sha2::{Digest, Sha256};
use tixology_config_core::validate::{has_errors, validate_secret_ref};
use tixology_plugin_sdk::{
    CloudPlugin, ConformanceFault, ConformanceHooks, HealthState, HealthStatus, PlacementRequest,
    PlacementSpec, PluginConfig, PluginError, PluginErrorKind, PluginManifest, PreflightCheck,
    PreflightContext, PreflightReport, ProviderEvidence, SecretReadiness, SecretRef, TixPlugin,
    validate::{secret_ref_within_scope, validate_plugin_config},
};

use crate::config::{CloudflareResolvedConfig, validate_cloudflare_fields};

struct CloudflareState {
    health: HealthState,
    preflight_done: bool,
    enabled: bool,
    revision: u64,
    available_secrets: BTreeSet<String>,
    pending_fault: ConformanceFault,
    effects: usize,
    placements: BTreeMap<(u64, String), PlacementSpec>,
    config_digest: String,
    worker_name: Option<String>,
}

pub struct CloudflarePlugin {
    manifest: PluginManifest,
    state: RefCell<CloudflareState>,
}

impl CloudflarePlugin {
    pub fn new(resolved: CloudflareResolvedConfig) -> Result<Self, PluginError> {
        let manifest = crate::manifest();
        let cfg = resolved.to_plugin_config(0, manifest.permissions.clone());
        let diags = validate_plugin_config(&manifest, &cfg);
        if has_errors(&diags) {
            return Err(PluginError::with_diagnostics(
                PluginErrorKind::InvalidConfig,
                "invalid_config",
                "Cloudflare plugin configuration failed manifest validation",
                diags,
            ));
        }
        validate_cloudflare_fields(&cfg.values)?;
        let config_digest = compute_config_digest(&cfg);
        Ok(Self {
            manifest,
            state: RefCell::new(CloudflareState {
                health: HealthState::Healthy,
                preflight_done: false,
                enabled: resolved.enabled,
                revision: 0,
                available_secrets: BTreeSet::new(),
                pending_fault: ConformanceFault::None,
                effects: 0,
                placements: BTreeMap::new(),
                config_digest,
                worker_name: resolved.worker_name,
            }),
        })
    }

    pub fn from_central_config(
        central: &tixology_config_core::model::CentralConfig,
        profile: Option<&str>,
    ) -> Result<Self, PluginError> {
        let resolved = crate::config::resolve_cloudflare_config(central, profile)?;
        Self::new(resolved)
    }

    pub fn provider_evidence(&self, source_commit: &str, outcome: &str) -> ProviderEvidence {
        let st = self.state.borrow();
        let mut invocation_metadata = BTreeMap::new();
        if let Some(worker) = &st.worker_name {
            invocation_metadata.insert("worker_name".to_owned(), Value::String(worker.clone()));
        }
        ProviderEvidence {
            plugin_id: self.manifest.id.clone(),
            plugin_kind: self.manifest.kind,
            plugin_version: self.manifest.version.clone(),
            config_digest: st.config_digest.clone(),
            source_commit: source_commit.to_owned(),
            invocation_metadata,
            outcome: outcome.to_owned(),
        }
    }

    fn take_fault(st: &mut CloudflareState) -> Result<(), PluginError> {
        let fault = std::mem::replace(&mut st.pending_fault, ConformanceFault::None);
        match fault {
            ConformanceFault::None => Ok(()),
            ConformanceFault::DisconnectNext => Err(PluginError::retryable(
                PluginErrorKind::Disconnected,
                "disconnected",
                "Cloudflare transport disconnected",
            )),
            ConformanceFault::TimeoutNext => Err(PluginError::retryable(
                PluginErrorKind::Timeout,
                "timeout",
                "Cloudflare request timed out",
            )),
        }
    }
}

fn compute_config_digest(config: &PluginConfig) -> String {
    let bytes = serde_json::to_vec(&config.values).unwrap_or_default();
    hex::encode(Sha256::digest(&bytes))
}

impl TixPlugin for CloudflarePlugin {
    fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }

    fn validate_config(&self, config: &PluginConfig) -> Result<(), PluginError> {
        let diags = validate_plugin_config(&self.manifest, config);
        if has_errors(&diags) {
            return Err(PluginError::with_diagnostics(
                PluginErrorKind::InvalidConfig,
                "invalid_config",
                "Cloudflare plugin configuration failed validation",
                diags,
            ));
        }
        validate_cloudflare_fields(&config.values)
    }

    fn preflight(&self, ctx: &PreflightContext) -> Result<PreflightReport, PluginError> {
        if ctx.config.revision != ctx.expected_revision {
            return Err(PluginError::new(
                PluginErrorKind::StaleRevision,
                "stale_revision",
                "Cloudflare configuration revision does not match expected revision",
            ));
        }
        if !self.manifest.platforms.contains(&ctx.platform) {
            return Err(PluginError::new(
                PluginErrorKind::PreflightFailed,
                "unsupported_platform",
                "Cloudflare plugin does not support requested platform",
            ));
        }

        let mut perm_cfg = ctx.config.clone();
        perm_cfg.granted_permissions = ctx.granted_permissions.clone();
        let perm_diags = validate_plugin_config(&self.manifest, &perm_cfg);
        if perm_diags.iter().any(|d| d.code == "permission_denied") {
            return Err(PluginError::new(
                PluginErrorKind::PermissionDenied,
                "permission_denied",
                "granted permissions do not satisfy Cloudflare plugin requirements",
            ));
        }

        self.validate_config(&perm_cfg)?;

        let mut checks = Vec::new();
        for binding in &self.manifest.config.secret_refs {
            let bound = ctx
                .config
                .secret_refs
                .get(&binding.config_key)
                .map(String::as_str)
                .or(binding.default_ref.as_deref());
            match bound {
                Some(ref_str) => {
                    if !validate_secret_ref(ref_str) {
                        return Err(PluginError::new(
                            PluginErrorKind::InvalidConfig,
                            "invalid_secret_ref",
                            "Cloudflare secret binding is malformed",
                        ));
                    }
                    if binding.required && !ctx.available_secrets.contains(ref_str) {
                        return Err(PluginError::new(
                            PluginErrorKind::MissingSecretRef,
                            "missing_secret_ref",
                            "required Cloudflare secret reference is unavailable",
                        ));
                    }
                    checks.push(PreflightCheck {
                        name: format!("secret_ref.{}", binding.config_key),
                        passed: true,
                        message: "secret reference is available".to_owned(),
                    });
                }
                None if binding.required => {
                    return Err(PluginError::new(
                        PluginErrorKind::MissingSecretRef,
                        "missing_secret_ref",
                        "required Cloudflare secret reference is missing",
                    ));
                }
                None => {}
            }
        }

        let new_digest = compute_config_digest(&ctx.config);
        let new_enabled = ctx
            .config
            .values
            .get("enabled")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let mut st = self.state.borrow_mut();
        if st.revision != ctx.expected_revision || st.config_digest != new_digest {
            st.placements.clear();
        }
        st.preflight_done = true;
        st.enabled = new_enabled;
        st.revision = ctx.expected_revision;
        st.available_secrets = ctx.available_secrets.clone();
        st.config_digest = new_digest;
        st.worker_name = ctx
            .config
            .values
            .get("worker_name")
            .and_then(Value::as_str)
            .map(str::to_owned);
        st.health = HealthState::Healthy;

        checks.push(PreflightCheck {
            name: "config.valid".to_owned(),
            passed: true,
            message: "Cloudflare configuration validated".to_owned(),
        });

        Ok(PreflightReport {
            plugin_id: self.manifest.id.clone(),
            ready: true,
            revision: ctx.expected_revision,
            checks,
        })
    }

    fn health(&self) -> HealthStatus {
        let st = self.state.borrow();
        HealthStatus {
            state: st.health,
            message: match st.health {
                HealthState::Healthy => "ready".to_owned(),
                HealthState::Degraded => "degraded".to_owned(),
                HealthState::Unhealthy => "unhealthy".to_owned(),
                HealthState::Stopped => "stopped".to_owned(),
            },
            active_handles: 0,
            revision: st.revision,
        }
    }

    fn shutdown(&mut self) -> Result<(), PluginError> {
        let st = self.state.get_mut();
        st.placements.clear();
        st.available_secrets.clear();
        st.pending_fault = ConformanceFault::None;
        st.health = HealthState::Stopped;
        Ok(())
    }
}

impl CloudPlugin for CloudflarePlugin {
    fn resolve_placement(&self, req: &PlacementRequest) -> Result<PlacementSpec, PluginError> {
        let mut st = self.state.borrow_mut();
        if st.health == HealthState::Stopped {
            return Err(PluginError::new(
                PluginErrorKind::Lifecycle,
                "plugin_stopped",
                "Cloudflare plugin is stopped",
            ));
        }
        if !st.preflight_done {
            return Err(PluginError::new(
                PluginErrorKind::PreflightFailed,
                "preflight_required",
                "Cloudflare plugin requires preflight before resolving placement",
            ));
        }
        if !st.enabled {
            return Err(PluginError::new(
                PluginErrorKind::PermissionDenied,
                "plugin_disabled",
                "Cloudflare plugin is disabled in central configuration",
            ));
        }
        if req.revision != st.revision {
            return Err(PluginError::new(
                PluginErrorKind::StaleRevision,
                "stale_revision",
                "placement request revision does not match active Cloudflare revision",
            ));
        }
        if req.target_placement != "cloudflare" {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "placement_target_mismatch",
                "Cloudflare plugin only resolves placement target 'cloudflare'",
            ));
        }
        for cap in &req.required_capabilities {
            if !self.manifest.capabilities.contains(cap) {
                return Err(PluginError::new(
                    PluginErrorKind::PermissionDenied,
                    "unsupported_capability",
                    "requested capability is not provided by Cloudflare plugin",
                ));
            }
        }
        for sr in &req.secret_refs {
            if !self
                .manifest
                .permissions
                .secret_scopes
                .iter()
                .any(|scope| secret_ref_within_scope(sr.as_str(), scope))
            {
                return Err(PluginError::new(
                    PluginErrorKind::PermissionDenied,
                    "permission_denied",
                    "requested secret reference is outside Cloudflare plugin secret scope",
                ));
            }
            if !st.available_secrets.contains(sr.as_str()) {
                return Err(PluginError::new(
                    PluginErrorKind::MissingSecretRef,
                    "missing_secret_ref",
                    "requested Cloudflare secret reference is unavailable",
                ));
            }
        }

        Self::take_fault(&mut st)?;

        let cache_key = (req.revision, req.request_id.clone());
        if let Some(existing) = st.placements.get(&cache_key) {
            let mut replayed = existing.clone();
            replayed.replayed = true;
            return Ok(replayed);
        }

        let endpoint = match &st.worker_name {
            Some(w) => {
                if !crate::config::is_valid_worker_name(w) {
                    return Err(PluginError::new(
                        PluginErrorKind::InvalidConfig,
                        "invalid_cloudflare_worker_name",
                        "clouds.cloudflare.worker_name is not DNS-label safe",
                    ));
                }
                format!("https://api.cloudflare.com/client/v4/workers/scripts/{w}")
            }
            None => "https://api.cloudflare.com/client/v4".to_owned(),
        };

        let spec = PlacementSpec {
            request_id: req.request_id.clone(),
            provider_id: self.manifest.id.clone(),
            placement: "cloudflare".to_owned(),
            region: "global".to_owned(),
            endpoint,
            config_digest: st.config_digest.clone(),
            replayed: false,
        };
        st.placements.insert(cache_key, spec.clone());
        st.effects += 1;
        Ok(spec)
    }

    fn check_secret_refs(&self, refs: &[SecretRef]) -> Result<SecretReadiness, PluginError> {
        let st = self.state.borrow();
        let mut present = Vec::new();
        let mut missing = Vec::new();
        for sr in refs {
            if !validate_secret_ref(sr.as_str()) {
                return Err(PluginError::new(
                    PluginErrorKind::InvalidConfig,
                    "invalid_secret_ref",
                    "secret reference is malformed",
                ));
            }
            if !self
                .manifest
                .permissions
                .secret_scopes
                .iter()
                .any(|scope| secret_ref_within_scope(sr.as_str(), scope))
            {
                return Err(PluginError::new(
                    PluginErrorKind::PermissionDenied,
                    "permission_denied",
                    "secret reference is outside Cloudflare plugin secret scope",
                ));
            }
            if st.available_secrets.contains(sr.as_str()) {
                present.push(sr.as_str().to_owned());
            } else {
                missing.push(sr.as_str().to_owned());
            }
        }
        Ok(SecretReadiness {
            ready: missing.is_empty(),
            present,
            missing,
        })
    }
}

impl ConformanceHooks for CloudflarePlugin {
    fn inject_fault(&mut self, fault: ConformanceFault) {
        self.state.get_mut().pending_fault = fault;
    }

    fn effect_count(&self) -> usize {
        self.state.borrow().effects
    }

    fn leaked_resources(&self) -> usize {
        let st = self.state.borrow();
        if st.health == HealthState::Stopped {
            st.placements.len() + st.available_secrets.len()
        } else {
            0
        }
    }
}
