//! LocalVM `SandboxPlugin` adapter composing `tixology-agent-localvm` and
//! `tixology-agent-provider`.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};

use serde_json::Value;
use sha2::{Digest, Sha256};
use tixology_agent_localvm::{Definition, Hypervisor, LocalVm, Mount, Network};
use tixology_agent_provider::{Adapter, EffectRequest, Observation};
use tixology_config_core::validate::{has_errors, validate_secret_ref};
use tixology_plugin_sdk::{
    CommandSpec, ConformanceFault, ConformanceHooks, ExecReceipt, HealthState, HealthStatus,
    PluginConfig, PluginError, PluginErrorKind, PluginManifest, PreflightCheck, PreflightContext,
    PreflightReport, ProviderEvidence, SandboxHandle, SandboxPlugin, SandboxSpec, TixPlugin,
    manifest::manifest_digest_sha256,
    validate::{secret_ref_within_scope, validate_plugin_config},
};

use crate::config::{LocalVmResolvedConfig, validate_localvm_fields};

#[derive(Debug, Clone)]
pub struct LocalVmWorkloadParams {
    pub host: String,
    pub image: PathBuf,
    pub image_sha256: [u8; 32],
    pub export_root: Option<PathBuf>,
    pub mounts: Vec<Mount>,
    pub network: Network,
    pub disk_mib: u32,
    pub memory_mib: u32,
    pub vcpus: u32,
    pub capabilities: BTreeSet<String>,
    pub cost: u64,
    pub max_cost: u64,
    pub max_concurrency: u32,
    pub provision_until_ms: u64,
    pub guest_expiry_ms: u64,
}

pub fn build_localvm_definition(
    cfg: &LocalVmResolvedConfig,
    params: &LocalVmWorkloadParams,
) -> Result<Definition, PluginError> {
    let mut capabilities = params.capabilities.clone();
    capabilities.insert(format!("localvm-profile-{}", cfg.profile));
    let def = Definition {
        provider: "localvm".to_owned(),
        host: params.host.clone(),
        image: params.image.clone(),
        image_sha256: params.image_sha256,
        export_root: params.export_root.clone(),
        mounts: params.mounts.clone(),
        network: params.network.clone(),
        disk_mib: params.disk_mib,
        memory_mib: params.memory_mib,
        vcpus: params.vcpus,
        capabilities,
        cost: params.cost,
        max_cost: params.max_cost,
        max_concurrency: params.max_concurrency,
        provision_until_ms: params.provision_until_ms,
        guest_expiry_ms: params.guest_expiry_ms,
    };
    def.digest().map_err(|_| {
        PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_localvm_definition",
            "localvm definition failed agent-localvm validation",
        )
    })?;
    Ok(def)
}

pub struct LocalVmSession<H: Hypervisor> {
    inner: LocalVm<H>,
    config_digest: String,
}

impl<H: Hypervisor> LocalVmSession<H> {
    pub fn open(
        cfg: &LocalVmResolvedConfig,
        params: &LocalVmWorkloadParams,
        hypervisor: H,
    ) -> Result<Self, PluginError> {
        let def = build_localvm_definition(cfg, params)?;
        let inner = LocalVm::open(def, hypervisor).map_err(|_| {
            PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_localvm_open",
                "failed to open agent-localvm adapter",
            )
        })?;
        Ok(Self {
            inner,
            config_digest: manifest_digest_sha256(&crate::manifest()),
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

    pub fn into_hypervisor(self) -> H {
        self.inner.into_hypervisor()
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalVmExecOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

pub trait LocalVmExecBackend {
    fn boot_guest(
        &mut self,
        operation_id: &str,
        profile: &str,
        image_digest: &str,
    ) -> Result<String, PluginError>;
    fn exec_guest(
        &mut self,
        guest_id: &str,
        command_id: &str,
        argv: &[String],
    ) -> Result<LocalVmExecOutput, PluginError>;
    fn dispose_guest(&mut self, guest_id: &str) -> Result<(), PluginError>;
}

#[derive(Debug, Default)]
pub struct MockLocalVmExecBackend {
    guests: BTreeSet<String>,
    pub disposed: Vec<String>,
}

impl MockLocalVmExecBackend {
    pub fn active_count(&self) -> usize {
        self.guests.len()
    }
}

impl LocalVmExecBackend for MockLocalVmExecBackend {
    fn boot_guest(
        &mut self,
        operation_id: &str,
        profile: &str,
        image_digest: &str,
    ) -> Result<String, PluginError> {
        let id = hex::encode(
            Sha256::new()
                .chain_update(operation_id.as_bytes())
                .chain_update(profile.as_bytes())
                .chain_update(image_digest.as_bytes())
                .finalize(),
        );
        self.guests.insert(id.clone());
        Ok(id)
    }

    fn exec_guest(
        &mut self,
        guest_id: &str,
        command_id: &str,
        argv: &[String],
    ) -> Result<LocalVmExecOutput, PluginError> {
        if !self.guests.contains(guest_id) {
            return Err(PluginError::new(
                PluginErrorKind::NotFound,
                "guest_not_found",
                "local VM guest is not active",
            ));
        }
        Ok(LocalVmExecOutput {
            exit_code: 0,
            stdout: format!("{command_id}:{}", argv.join(" ")).into_bytes(),
            stderr: Vec::new(),
        })
    }

    fn dispose_guest(&mut self, guest_id: &str) -> Result<(), PluginError> {
        self.guests.remove(guest_id);
        self.disposed.push(guest_id.to_owned());
        Ok(())
    }
}

pub struct LocalVmPlugin<B: LocalVmExecBackend> {
    manifest: PluginManifest,
    config: LocalVmResolvedConfig,
    backend: B,
    health: HealthState,
    revision: u64,
    pending_fault: ConformanceFault,
    effects: usize,
    handles: BTreeMap<String, (SandboxHandle, String)>,
    exec_cache: BTreeMap<String, ExecReceipt>,
    config_digest: String,
}

impl LocalVmPlugin<MockLocalVmExecBackend> {
    pub fn with_mock_backend(resolved: LocalVmResolvedConfig) -> Result<Self, PluginError> {
        Self::new(resolved, MockLocalVmExecBackend::default())
    }
}

impl<B: LocalVmExecBackend> LocalVmPlugin<B> {
    pub fn new(resolved: LocalVmResolvedConfig, backend: B) -> Result<Self, PluginError> {
        let manifest = crate::manifest();
        let cfg = resolved.to_plugin_config(0, manifest.permissions.clone());
        let diags = validate_plugin_config(&manifest, &cfg);
        if has_errors(&diags) {
            return Err(PluginError::with_diagnostics(
                PluginErrorKind::InvalidConfig,
                "invalid_config",
                "localvm plugin configuration failed manifest validation",
                diags,
            ));
        }
        validate_localvm_fields(&cfg.values)?;
        let config_digest = hex::encode(Sha256::digest(
            serde_json::to_vec(&cfg.values).unwrap_or_default(),
        ));
        Ok(Self {
            manifest,
            config: resolved,
            backend,
            health: HealthState::Healthy,
            revision: 0,
            pending_fault: ConformanceFault::None,
            effects: 0,
            handles: BTreeMap::new(),
            exec_cache: BTreeMap::new(),
            config_digest,
        })
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub fn provider_evidence(&self, source_commit: &str, outcome: &str) -> ProviderEvidence {
        let mut invocation_metadata = BTreeMap::new();
        invocation_metadata.insert(
            "profile".to_owned(),
            Value::String(self.config.profile.clone()),
        );
        ProviderEvidence {
            plugin_id: self.manifest.id.clone(),
            plugin_kind: self.manifest.kind,
            plugin_version: self.manifest.version.clone(),
            config_digest: self.config_digest.clone(),
            source_commit: source_commit.to_owned(),
            invocation_metadata,
            outcome: outcome.to_owned(),
        }
    }

    fn take_fault(&mut self) -> Result<(), PluginError> {
        let fault = std::mem::replace(&mut self.pending_fault, ConformanceFault::None);
        match fault {
            ConformanceFault::None => Ok(()),
            ConformanceFault::DisconnectNext => Err(PluginError::retryable(
                PluginErrorKind::Disconnected,
                "disconnected",
                "localvm hypervisor disconnected",
            )),
            ConformanceFault::TimeoutNext => Err(PluginError::retryable(
                PluginErrorKind::Timeout,
                "timeout",
                "localvm operation timed out",
            )),
        }
    }
}

impl<B: LocalVmExecBackend> TixPlugin for LocalVmPlugin<B> {
    fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }

    fn validate_config(&self, config: &PluginConfig) -> Result<(), PluginError> {
        let diags = validate_plugin_config(&self.manifest, config);
        if has_errors(&diags) {
            return Err(PluginError::with_diagnostics(
                PluginErrorKind::InvalidConfig,
                "invalid_config",
                "localvm plugin configuration failed validation",
                diags,
            ));
        }
        validate_localvm_fields(&config.values)
    }

    fn preflight(&self, ctx: &PreflightContext) -> Result<PreflightReport, PluginError> {
        if ctx.config.revision != ctx.expected_revision {
            return Err(PluginError::new(
                PluginErrorKind::StaleRevision,
                "stale_revision",
                "localvm configuration revision does not match expected revision",
            ));
        }
        if !self.manifest.platforms.contains(&ctx.platform) {
            return Err(PluginError::new(
                PluginErrorKind::PreflightFailed,
                "unsupported_platform",
                "localvm plugin does not support requested platform",
            ));
        }
        let mut perm_cfg = ctx.config.clone();
        perm_cfg.granted_permissions = ctx.granted_permissions.clone();
        let perm_diags = validate_plugin_config(&self.manifest, &perm_cfg);
        if perm_diags.iter().any(|d| d.code == "permission_denied") {
            return Err(PluginError::new(
                PluginErrorKind::PermissionDenied,
                "permission_denied",
                "granted permissions do not satisfy localvm plugin requirements",
            ));
        }
        self.validate_config(&perm_cfg)?;
        Ok(PreflightReport {
            plugin_id: self.manifest.id.clone(),
            ready: true,
            revision: ctx.expected_revision,
            checks: vec![PreflightCheck {
                name: "config.valid".to_owned(),
                passed: true,
                message: "localvm configuration validated".to_owned(),
            }],
        })
    }

    fn health(&self) -> HealthStatus {
        HealthStatus {
            state: self.health,
            message: match self.health {
                HealthState::Healthy => "ready".to_owned(),
                HealthState::Degraded => "degraded".to_owned(),
                HealthState::Unhealthy => "unhealthy".to_owned(),
                HealthState::Stopped => "stopped".to_owned(),
            },
            active_handles: self.handles.len(),
            revision: self.revision,
        }
    }

    fn shutdown(&mut self) -> Result<(), PluginError> {
        let gids: Vec<String> = self.handles.values().map(|(_, gid)| gid.clone()).collect();
        for gid in gids {
            self.backend.dispose_guest(&gid)?;
        }
        self.handles.clear();
        self.exec_cache.clear();
        self.pending_fault = ConformanceFault::None;
        self.health = HealthState::Stopped;
        Ok(())
    }
}

impl<B: LocalVmExecBackend> SandboxPlugin for LocalVmPlugin<B> {
    fn prepare(&mut self, spec: &SandboxSpec) -> Result<SandboxHandle, PluginError> {
        if self.health == HealthState::Stopped {
            return Err(PluginError::new(
                PluginErrorKind::Lifecycle,
                "plugin_stopped",
                "localvm plugin is stopped",
            ));
        }
        for sr in &spec.secret_refs {
            if !validate_secret_ref(sr.as_str()) {
                return Err(PluginError::new(
                    PluginErrorKind::InvalidConfig,
                    "invalid_secret_ref",
                    "localvm secret reference is malformed",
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
                    "localvm secret reference is outside declared scopes",
                ));
            }
        }

        self.take_fault()?;

        if let Some((existing, _)) = self.handles.get(&spec.operation_id) {
            let mut replayed = existing.clone();
            replayed.replayed = true;
            return Ok(replayed);
        }

        let guest_id =
            self.backend
                .boot_guest(&spec.operation_id, &spec.profile, &spec.image_digest)?;
        let handle = SandboxHandle {
            handle_id: format!("vm-{}", &guest_id[..16]),
            operation_id: spec.operation_id.clone(),
            plugin_id: self.manifest.id.clone(),
            revision: spec.revision,
            replayed: false,
        };
        self.revision = spec.revision;
        self.handles
            .insert(spec.operation_id.clone(), (handle.clone(), guest_id));
        self.effects += 1;
        Ok(handle)
    }

    fn exec(
        &mut self,
        handle: &SandboxHandle,
        cmd: &CommandSpec,
    ) -> Result<ExecReceipt, PluginError> {
        let (_, guest_id) = self
            .handles
            .get(&handle.operation_id)
            .filter(|(h, _)| h.handle_id == handle.handle_id)
            .ok_or_else(|| {
                PluginError::new(
                    PluginErrorKind::NotFound,
                    "invalid_sandbox_handle",
                    "localvm handle is unknown or already disposed",
                )
            })?
            .clone();
        if let Some(existing) = self.exec_cache.get(&cmd.command_id) {
            let mut replayed = existing.clone();
            replayed.replayed = true;
            return Ok(replayed);
        }
        let output = self
            .backend
            .exec_guest(&guest_id, &cmd.command_id, &cmd.argv)?;
        let receipt = ExecReceipt {
            command_id: cmd.command_id.clone(),
            exit_code: output.exit_code,
            stdout_digest: hex::encode(Sha256::digest(&output.stdout)),
            stderr_digest: hex::encode(Sha256::digest(&output.stderr)),
            replayed: false,
        };
        self.exec_cache
            .insert(cmd.command_id.clone(), receipt.clone());
        Ok(receipt)
    }

    fn teardown(&mut self, handle: &SandboxHandle) -> Result<(), PluginError> {
        let Some((existing, guest_id)) = self.handles.remove(&handle.operation_id) else {
            return Err(PluginError::new(
                PluginErrorKind::NotFound,
                "invalid_sandbox_handle",
                "localvm handle is unknown or already disposed",
            ));
        };
        if existing.handle_id != handle.handle_id {
            self.handles
                .insert(handle.operation_id.clone(), (existing, guest_id));
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "sandbox_handle_mismatch",
                "localvm handle ID does not match active operation",
            ));
        }
        self.backend.dispose_guest(&guest_id)
    }
}

impl<B: LocalVmExecBackend> ConformanceHooks for LocalVmPlugin<B> {
    fn inject_fault(&mut self, fault: ConformanceFault) {
        self.pending_fault = fault;
    }

    fn effect_count(&self) -> usize {
        self.effects
    }

    fn leaked_resources(&self) -> usize {
        if self.health == HealthState::Stopped {
            self.handles.len() + self.exec_cache.len()
        } else {
            0
        }
    }
}
