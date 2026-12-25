//! Kubernetes `SandboxPlugin` adapter composing `tixology-agent-kubernetes`
//! and `tixology-agent-provider`.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use sha2::{Digest, Sha256};
use tixology_agent_kubernetes::{Definition, Kubernetes, KubernetesApi, ScopeApi};
use tixology_agent_provider::{Adapter, EffectRequest, Observation};
use tixology_config_core::validate::{has_errors, validate_secret_ref};
use tixology_plugin_sdk::{
    CommandSpec, ConformanceFault, ConformanceHooks, ExecReceipt, HealthState, HealthStatus,
    PluginConfig, PluginError, PluginErrorKind, PluginManifest, PreflightCheck, PreflightContext,
    PreflightReport, ProviderEvidence, SandboxHandle, SandboxPlugin, SandboxSpec, TixPlugin,
    manifest::manifest_digest_sha256,
    validate::{secret_ref_within_scope, validate_plugin_config},
};

use crate::config::{KubernetesResolvedConfig, validate_kubernetes_fields};

#[derive(Debug, Clone)]
pub struct KubernetesWorkloadParams {
    pub project: String,
    pub operator: String,
    pub cluster: String,
    pub worker_account: String,
    pub controller_account: String,
    pub image: String,
    pub cpu_millis_per_unit: u32,
    pub memory_mib_per_unit: u32,
    pub storage_mib_per_unit: u32,
    pub max_units: u32,
    pub max_concurrency: u32,
    pub unit_cost: u64,
    pub max_cost: u64,
    pub max_active_seconds: u32,
    pub provision_until_ms: u64,
    pub capabilities: BTreeSet<String>,
}

pub fn build_kubernetes_definition(
    cfg: &KubernetesResolvedConfig,
    params: &KubernetesWorkloadParams,
) -> Result<Definition, PluginError> {
    let def = Definition {
        provider: "kubernetes".to_owned(),
        project: params.project.clone(),
        operator: params.operator.clone(),
        cluster: params.cluster.clone(),
        namespace: cfg.namespace.clone(),
        worker_account: params.worker_account.clone(),
        controller_account: params.controller_account.clone(),
        image: params.image.clone(),
        cpu_millis_per_unit: params.cpu_millis_per_unit,
        memory_mib_per_unit: params.memory_mib_per_unit,
        storage_mib_per_unit: params.storage_mib_per_unit,
        max_units: params.max_units,
        max_concurrency: params.max_concurrency,
        unit_cost: params.unit_cost,
        max_cost: params.max_cost,
        max_active_seconds: params.max_active_seconds,
        provision_until_ms: params.provision_until_ms,
        capabilities: params.capabilities.clone(),
    };
    def.digest().map_err(|_| {
        PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_kubernetes_definition",
            "kubernetes definition failed agent-kubernetes validation",
        )
    })?;
    Ok(def)
}

pub struct KubernetesSession<A: KubernetesApi, S: ScopeApi> {
    inner: Kubernetes<A, S>,
    config_digest: String,
}

impl<A: KubernetesApi, S: ScopeApi> KubernetesSession<A, S> {
    pub fn new(
        cfg: &KubernetesResolvedConfig,
        params: &KubernetesWorkloadParams,
        api: A,
        scopes: S,
    ) -> Result<Self, PluginError> {
        let def = build_kubernetes_definition(cfg, params)?;
        let pin = def.digest().map_err(|_| {
            PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_kubernetes_definition",
                "failed to digest kubernetes workload definition",
            )
        })?;
        let inner = Kubernetes::new(def, pin, api, scopes).map_err(|_| {
            PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_kubernetes_session",
                "failed to initialize agent-kubernetes adapter",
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

    pub fn into_transports(self) -> (A, S) {
        self.inner.into_transports()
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
pub struct KubernetesExecOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

pub trait KubernetesSandboxBackend {
    fn create_pod(
        &mut self,
        operation_id: &str,
        namespace: &str,
        image_digest: &str,
    ) -> Result<String, PluginError>;
    fn exec_pod(
        &mut self,
        pod_uid: &str,
        command_id: &str,
        argv: &[String],
    ) -> Result<KubernetesExecOutput, PluginError>;
    fn delete_pod(&mut self, pod_uid: &str) -> Result<(), PluginError>;
}

#[derive(Debug, Default)]
pub struct MockKubernetesSandboxBackend {
    pods: BTreeSet<String>,
    pub deleted: Vec<String>,
}

impl MockKubernetesSandboxBackend {
    pub fn active_count(&self) -> usize {
        self.pods.len()
    }
}

impl KubernetesSandboxBackend for MockKubernetesSandboxBackend {
    fn create_pod(
        &mut self,
        operation_id: &str,
        namespace: &str,
        image_digest: &str,
    ) -> Result<String, PluginError> {
        let uid = hex::encode(
            Sha256::new()
                .chain_update(operation_id.as_bytes())
                .chain_update(namespace.as_bytes())
                .chain_update(image_digest.as_bytes())
                .finalize(),
        );
        self.pods.insert(uid.clone());
        Ok(uid)
    }

    fn exec_pod(
        &mut self,
        pod_uid: &str,
        command_id: &str,
        argv: &[String],
    ) -> Result<KubernetesExecOutput, PluginError> {
        if !self.pods.contains(pod_uid) {
            return Err(PluginError::new(
                PluginErrorKind::NotFound,
                "pod_not_found",
                "kubernetes worker pod is not active",
            ));
        }
        Ok(KubernetesExecOutput {
            exit_code: 0,
            stdout: format!("{command_id}:{}", argv.join(" ")).into_bytes(),
            stderr: Vec::new(),
        })
    }

    fn delete_pod(&mut self, pod_uid: &str) -> Result<(), PluginError> {
        self.pods.remove(pod_uid);
        self.deleted.push(pod_uid.to_owned());
        Ok(())
    }
}

pub struct KubernetesPlugin<B: KubernetesSandboxBackend> {
    manifest: PluginManifest,
    config: KubernetesResolvedConfig,
    backend: B,
    health: HealthState,
    revision: u64,
    pending_fault: ConformanceFault,
    effects: usize,
    handles: BTreeMap<String, (SandboxHandle, String)>,
    exec_cache: BTreeMap<String, ExecReceipt>,
    config_digest: String,
}

impl KubernetesPlugin<MockKubernetesSandboxBackend> {
    pub fn with_mock_backend(resolved: KubernetesResolvedConfig) -> Result<Self, PluginError> {
        Self::new(resolved, MockKubernetesSandboxBackend::default())
    }
}

impl<B: KubernetesSandboxBackend> KubernetesPlugin<B> {
    pub fn new(resolved: KubernetesResolvedConfig, backend: B) -> Result<Self, PluginError> {
        let manifest = crate::manifest();
        let cfg = resolved.to_plugin_config(0, manifest.permissions.clone());
        let diags = validate_plugin_config(&manifest, &cfg);
        if has_errors(&diags) {
            return Err(PluginError::with_diagnostics(
                PluginErrorKind::InvalidConfig,
                "invalid_config",
                "kubernetes plugin configuration failed manifest validation",
                diags,
            ));
        }
        validate_kubernetes_fields(&cfg.values)?;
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
            "namespace".to_owned(),
            Value::String(self.config.namespace.clone()),
        );
        if let Some(ctx) = &self.config.context {
            invocation_metadata.insert("context".to_owned(), Value::String(ctx.clone()));
        }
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
                "kubernetes API disconnected",
            )),
            ConformanceFault::TimeoutNext => Err(PluginError::retryable(
                PluginErrorKind::Timeout,
                "timeout",
                "kubernetes API request timed out",
            )),
        }
    }
}

impl<B: KubernetesSandboxBackend> TixPlugin for KubernetesPlugin<B> {
    fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }

    fn validate_config(&self, config: &PluginConfig) -> Result<(), PluginError> {
        let diags = validate_plugin_config(&self.manifest, config);
        if has_errors(&diags) {
            return Err(PluginError::with_diagnostics(
                PluginErrorKind::InvalidConfig,
                "invalid_config",
                "kubernetes plugin configuration failed validation",
                diags,
            ));
        }
        validate_kubernetes_fields(&config.values)
    }

    fn preflight(&self, ctx: &PreflightContext) -> Result<PreflightReport, PluginError> {
        if ctx.config.revision != ctx.expected_revision {
            return Err(PluginError::new(
                PluginErrorKind::StaleRevision,
                "stale_revision",
                "kubernetes configuration revision does not match expected revision",
            ));
        }
        if !self.manifest.platforms.contains(&ctx.platform) {
            return Err(PluginError::new(
                PluginErrorKind::PreflightFailed,
                "unsupported_platform",
                "kubernetes plugin does not support requested platform",
            ));
        }
        let mut perm_cfg = ctx.config.clone();
        perm_cfg.granted_permissions = ctx.granted_permissions.clone();
        let perm_diags = validate_plugin_config(&self.manifest, &perm_cfg);
        if perm_diags.iter().any(|d| d.code == "permission_denied") {
            return Err(PluginError::new(
                PluginErrorKind::PermissionDenied,
                "permission_denied",
                "granted permissions do not satisfy kubernetes plugin requirements",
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
                message: "kubernetes configuration validated".to_owned(),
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
        let uids: Vec<String> = self.handles.values().map(|(_, uid)| uid.clone()).collect();
        for uid in uids {
            self.backend.delete_pod(&uid)?;
        }
        self.handles.clear();
        self.exec_cache.clear();
        self.pending_fault = ConformanceFault::None;
        self.health = HealthState::Stopped;
        Ok(())
    }
}

impl<B: KubernetesSandboxBackend> SandboxPlugin for KubernetesPlugin<B> {
    fn prepare(&mut self, spec: &SandboxSpec) -> Result<SandboxHandle, PluginError> {
        if self.health == HealthState::Stopped {
            return Err(PluginError::new(
                PluginErrorKind::Lifecycle,
                "plugin_stopped",
                "kubernetes plugin is stopped",
            ));
        }
        for sr in &spec.secret_refs {
            if !validate_secret_ref(sr.as_str()) {
                return Err(PluginError::new(
                    PluginErrorKind::InvalidConfig,
                    "invalid_secret_ref",
                    "kubernetes secret reference is malformed",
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
                    "kubernetes secret reference is outside declared scopes",
                ));
            }
        }

        self.take_fault()?;

        if let Some((existing, _)) = self.handles.get(&spec.operation_id) {
            let mut replayed = existing.clone();
            replayed.replayed = true;
            return Ok(replayed);
        }

        let pod_uid = self.backend.create_pod(
            &spec.operation_id,
            &self.config.namespace,
            &spec.image_digest,
        )?;
        let handle = SandboxHandle {
            handle_id: format!("k8s-{}", &pod_uid[..16]),
            operation_id: spec.operation_id.clone(),
            plugin_id: self.manifest.id.clone(),
            revision: spec.revision,
            replayed: false,
        };
        self.revision = spec.revision;
        self.handles
            .insert(spec.operation_id.clone(), (handle.clone(), pod_uid));
        self.effects += 1;
        Ok(handle)
    }

    fn exec(
        &mut self,
        handle: &SandboxHandle,
        cmd: &CommandSpec,
    ) -> Result<ExecReceipt, PluginError> {
        let (_, pod_uid) = self
            .handles
            .get(&handle.operation_id)
            .filter(|(h, _)| h.handle_id == handle.handle_id)
            .ok_or_else(|| {
                PluginError::new(
                    PluginErrorKind::NotFound,
                    "invalid_sandbox_handle",
                    "kubernetes handle is unknown or already deleted",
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
            .exec_pod(&pod_uid, &cmd.command_id, &cmd.argv)?;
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
        let Some((existing, pod_uid)) = self.handles.remove(&handle.operation_id) else {
            return Err(PluginError::new(
                PluginErrorKind::NotFound,
                "invalid_sandbox_handle",
                "kubernetes handle is unknown or already deleted",
            ));
        };
        if existing.handle_id != handle.handle_id {
            self.handles
                .insert(handle.operation_id.clone(), (existing, pod_uid));
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "sandbox_handle_mismatch",
                "kubernetes handle ID does not match active operation",
            ));
        }
        self.backend.delete_pod(&pod_uid)
    }
}

impl<B: KubernetesSandboxBackend> ConformanceHooks for KubernetesPlugin<B> {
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
