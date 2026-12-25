//! GCP `CloudPlugin` adapter composing `tixology-agent-cloud` and
//! `tixology-agent-provider`.

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
};

use serde_json::Value;
use sha2::{Digest, Sha256};
use tixology_agent_cloud::{
    Cloud, Definition,
    gcp::{Compute, ComputeTransport},
};
use tixology_agent_provider::{Adapter, EffectRequest, Observation};
use tixology_config_core::validate::{has_errors, validate_secret_ref};
use tixology_plugin_sdk::{
    CloudPlugin, ConformanceFault, ConformanceHooks, HealthState, HealthStatus, PlacementRequest,
    PlacementSpec, PluginConfig, PluginError, PluginErrorKind, PluginManifest, PreflightCheck,
    PreflightContext, PreflightReport, ProviderEvidence, SecretReadiness, SecretRef, TixPlugin,
    manifest::manifest_digest_sha256,
    validate::{secret_ref_within_scope, validate_plugin_config},
};

use crate::config::{GcpResolvedConfig, validate_gcp_fields};

#[derive(Debug, Clone)]
pub struct GcpWorkloadParams {
    pub image_id: String,
    pub image_name: String,
    pub subnetwork: String,
    pub public_debian_image: bool,
    pub machines: BTreeMap<u32, String>,
    pub extra_capabilities: BTreeSet<String>,
    pub unit_cost: u64,
    pub max_instance_cost: u64,
    pub max_total_cost: u64,
    pub max_concurrency: u32,
    pub provision_until_ms: u64,
    pub instance_expiry_ms: u64,
}

pub fn build_cloud_definition(
    cfg: &GcpResolvedConfig,
    params: &GcpWorkloadParams,
) -> Result<Definition, PluginError> {
    let zone = cfg.zone.as_deref().ok_or_else(|| {
        PluginError::new(
            PluginErrorKind::InvalidConfig,
            "missing_gcp_zone",
            "clouds.gcp.zone is required to build a Compute Engine definition",
        )
    })?;
    let mut capabilities = params.extra_capabilities.clone();
    capabilities.insert(format!("gcp-image-{}", params.image_name));
    capabilities.insert(format!("gcp-zone-{zone}"));
    capabilities.insert(format!("gcp-subnetwork-{}", params.subnetwork));
    if params.public_debian_image {
        capabilities.insert("gcp-debian-cloud".to_owned());
    }
    let def = Definition {
        provider: "gcp".to_owned(),
        account: cfg.project_id.clone(),
        image: params.image_id.clone(),
        region: cfg.region.clone(),
        machines: params.machines.clone(),
        capabilities,
        unit_cost: params.unit_cost,
        max_instance_cost: params.max_instance_cost,
        max_total_cost: params.max_total_cost,
        max_concurrency: params.max_concurrency,
        provision_until_ms: params.provision_until_ms,
        instance_expiry_ms: params.instance_expiry_ms,
        resize: false,
    };
    def.digest().map_err(|_| {
        PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_gcp_definition",
            "GCP cloud definition failed agent-cloud validation",
        )
    })?;
    Ok(def)
}

pub struct GcpComputeSession<T: ComputeTransport> {
    inner: Cloud<Compute<T>>,
    config_digest: String,
}

impl<T: ComputeTransport> GcpComputeSession<T> {
    pub fn new(
        cfg: &GcpResolvedConfig,
        params: &GcpWorkloadParams,
        transport: T,
    ) -> Result<Self, PluginError> {
        let def = build_cloud_definition(cfg, params)?;
        let zone = cfg.zone.as_deref().ok_or_else(|| {
            PluginError::new(
                PluginErrorKind::InvalidConfig,
                "missing_gcp_zone",
                "clouds.gcp.zone is required for GcpComputeSession",
            )
        })?;
        let compute =
            Compute::new(def.clone(), zone, &params.subnetwork, transport).map_err(|_| {
                PluginError::new(
                    PluginErrorKind::InvalidConfig,
                    "invalid_gcp_compute",
                    "failed to initialize Compute Engine adapter",
                )
            })?;
        let inner = Cloud::new(def, compute).map_err(|_| {
            PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_gcp_cloud",
                "failed to initialize agent-cloud wrapper",
            )
        })?;
        let config_digest = manifest_digest_sha256(&crate::manifest());
        Ok(Self {
            inner,
            config_digest,
        })
    }

    pub fn provider_name(&self) -> &str {
        self.inner.provider()
    }

    pub fn definition_digest(&self) -> [u8; 32] {
        self.inner.definition()
    }

    pub fn accepts(&self, request: &EffectRequest) -> bool {
        self.inner.accepts(request)
    }

    pub fn apply(&mut self, request: &EffectRequest) -> Option<Observation> {
        self.inner.apply(request)
    }

    pub fn observe(&mut self, request: &EffectRequest) -> Option<Observation> {
        self.inner.observe(request)
    }

    pub fn into_compute(self) -> Compute<T> {
        self.inner.into_api()
    }

    pub fn provider_evidence(&self, source_commit: &str, outcome: &str) -> ProviderEvidence {
        let m = crate::manifest();
        let mut invocation_metadata = BTreeMap::new();
        invocation_metadata.insert(
            "provider".to_owned(),
            Value::String(self.inner.provider().to_owned()),
        );
        invocation_metadata.insert(
            "definition_digest".to_owned(),
            Value::String(hex::encode(self.inner.definition())),
        );
        ProviderEvidence {
            plugin_id: m.id,
            plugin_kind: m.kind,
            plugin_version: m.version,
            config_digest: self.config_digest.clone(),
            source_commit: source_commit.to_owned(),
            invocation_metadata,
            outcome: outcome.to_owned(),
        }
    }
}

struct GcpState {
    health: HealthState,
    revision: u64,
    available_secrets: BTreeSet<String>,
    pending_fault: ConformanceFault,
    effects: usize,
    placements: BTreeMap<String, PlacementSpec>,
    config_digest: String,
    region: String,
    project_id: String,
    connection: Option<String>,
}

pub struct GcpPlugin {
    manifest: PluginManifest,
    state: RefCell<GcpState>,
}

impl GcpPlugin {
    pub fn new(resolved: GcpResolvedConfig) -> Result<Self, PluginError> {
        let manifest = crate::manifest();
        let cfg = resolved.to_plugin_config(0, manifest.permissions.clone());
        let diags = validate_plugin_config(&manifest, &cfg);
        if has_errors(&diags) {
            return Err(PluginError::with_diagnostics(
                PluginErrorKind::InvalidConfig,
                "invalid_config",
                "GCP plugin configuration failed manifest validation",
                diags,
            ));
        }
        validate_gcp_fields(&cfg.values)?;
        let config_digest = compute_config_digest(&cfg);
        Ok(Self {
            manifest,
            state: RefCell::new(GcpState {
                health: HealthState::Healthy,
                revision: 0,
                available_secrets: BTreeSet::new(),
                pending_fault: ConformanceFault::None,
                effects: 0,
                placements: BTreeMap::new(),
                config_digest,
                region: resolved.region,
                project_id: resolved.project_id,
                connection: resolved.connection,
            }),
        })
    }

    pub fn from_central_config(
        central: &tixology_config_core::model::CentralConfig,
        profile: Option<&str>,
    ) -> Result<Self, PluginError> {
        let resolved = crate::config::resolve_gcp_config(central, profile)?;
        Self::new(resolved)
    }

    pub fn provider_evidence(&self, source_commit: &str, outcome: &str) -> ProviderEvidence {
        let st = self.state.borrow();
        let mut invocation_metadata = BTreeMap::new();
        invocation_metadata.insert("region".to_owned(), Value::String(st.region.clone()));
        invocation_metadata.insert(
            "project_id".to_owned(),
            Value::String(st.project_id.clone()),
        );
        if let Some(conn) = &st.connection {
            invocation_metadata.insert("connection".to_owned(), Value::String(conn.clone()));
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

    fn take_fault(st: &mut GcpState) -> Result<(), PluginError> {
        let fault = std::mem::replace(&mut st.pending_fault, ConformanceFault::None);
        match fault {
            ConformanceFault::None => Ok(()),
            ConformanceFault::DisconnectNext => Err(PluginError::retryable(
                PluginErrorKind::Disconnected,
                "disconnected",
                "GCP transport disconnected",
            )),
            ConformanceFault::TimeoutNext => Err(PluginError::retryable(
                PluginErrorKind::Timeout,
                "timeout",
                "GCP request timed out",
            )),
        }
    }
}

fn compute_config_digest(config: &PluginConfig) -> String {
    let bytes = serde_json::to_vec(&config.values).unwrap_or_default();
    hex::encode(Sha256::digest(&bytes))
}

impl TixPlugin for GcpPlugin {
    fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }

    fn validate_config(&self, config: &PluginConfig) -> Result<(), PluginError> {
        let diags = validate_plugin_config(&self.manifest, config);
        if has_errors(&diags) {
            return Err(PluginError::with_diagnostics(
                PluginErrorKind::InvalidConfig,
                "invalid_config",
                "GCP plugin configuration failed validation",
                diags,
            ));
        }
        validate_gcp_fields(&config.values)
    }

    fn preflight(&self, ctx: &PreflightContext) -> Result<PreflightReport, PluginError> {
        if ctx.config.revision != ctx.expected_revision {
            return Err(PluginError::new(
                PluginErrorKind::StaleRevision,
                "stale_revision",
                "GCP configuration revision does not match expected revision",
            ));
        }
        if !self.manifest.platforms.contains(&ctx.platform) {
            return Err(PluginError::new(
                PluginErrorKind::PreflightFailed,
                "unsupported_platform",
                "GCP plugin does not support requested platform",
            ));
        }

        let mut perm_cfg = ctx.config.clone();
        perm_cfg.granted_permissions = ctx.granted_permissions.clone();
        let perm_diags = validate_plugin_config(&self.manifest, &perm_cfg);
        if perm_diags.iter().any(|d| d.code == "permission_denied") {
            return Err(PluginError::new(
                PluginErrorKind::PermissionDenied,
                "permission_denied",
                "granted permissions do not satisfy GCP plugin requirements",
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
                            "GCP secret binding is malformed",
                        ));
                    }
                    if binding.required && !ctx.available_secrets.contains(ref_str) {
                        return Err(PluginError::new(
                            PluginErrorKind::MissingSecretRef,
                            "missing_secret_ref",
                            "required GCP secret reference is unavailable",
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
                        "required GCP secret reference is missing",
                    ));
                }
                None => {}
            }
        }

        let mut st = self.state.borrow_mut();
        st.revision = ctx.expected_revision;
        st.available_secrets = ctx.available_secrets.clone();
        st.config_digest = compute_config_digest(&ctx.config);
        if let Some(region) = ctx.config.values.get("region").and_then(Value::as_str) {
            st.region = region.to_owned();
        }
        if let Some(project) = ctx.config.values.get("project_id").and_then(Value::as_str) {
            st.project_id = project.to_owned();
        }
        st.connection = ctx
            .config
            .values
            .get("connection")
            .and_then(Value::as_str)
            .map(str::to_owned);
        st.health = HealthState::Healthy;

        checks.push(PreflightCheck {
            name: "config.valid".to_owned(),
            passed: true,
            message: "GCP configuration validated".to_owned(),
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

impl CloudPlugin for GcpPlugin {
    fn resolve_placement(&self, req: &PlacementRequest) -> Result<PlacementSpec, PluginError> {
        let mut st = self.state.borrow_mut();
        if st.health == HealthState::Stopped {
            return Err(PluginError::new(
                PluginErrorKind::Lifecycle,
                "plugin_stopped",
                "GCP plugin is stopped",
            ));
        }
        if req.revision != st.revision {
            return Err(PluginError::new(
                PluginErrorKind::StaleRevision,
                "stale_revision",
                "placement request revision does not match active GCP revision",
            ));
        }
        if req.target_placement != "gcp" {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "placement_target_mismatch",
                "GCP plugin only resolves placement target 'gcp'",
            ));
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
                    "requested secret reference is outside GCP plugin secret scope",
                ));
            }
            if !st.available_secrets.contains(sr.as_str()) {
                return Err(PluginError::new(
                    PluginErrorKind::MissingSecretRef,
                    "missing_secret_ref",
                    "requested GCP secret reference is unavailable",
                ));
            }
        }

        Self::take_fault(&mut st)?;

        if let Some(existing) = st.placements.get(&req.request_id) {
            let mut replayed = existing.clone();
            replayed.replayed = true;
            return Ok(replayed);
        }

        let endpoint = st
            .connection
            .as_ref()
            .map(|conn| format!("ssh://{conn}"))
            .unwrap_or_else(|| {
                format!(
                    "https://compute.googleapis.com/compute/v1/projects/{}",
                    st.project_id
                )
            });

        let spec = PlacementSpec {
            request_id: req.request_id.clone(),
            provider_id: self.manifest.id.clone(),
            placement: "gcp".to_owned(),
            region: st.region.clone(),
            endpoint,
            config_digest: st.config_digest.clone(),
            replayed: false,
        };
        st.placements.insert(req.request_id.clone(), spec.clone());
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
                    "secret reference is outside GCP plugin secret scope",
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

impl ConformanceHooks for GcpPlugin {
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
