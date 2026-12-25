//! Kubernetes `SandboxPlugin` adapter composing `tixology-agent-kubernetes`
//! and `tixology-agent-provider`.

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use serde_json::Value;
use sha2::{Digest, Sha256};
use tixology_agent_kubernetes::{Definition, Kubernetes, KubernetesApi, ScopeApi};
use tixology_agent_provider::{Adapter, Effect, EffectRequest, Fence, Observation, Resource};
use tixology_config_core::validate::{has_errors, validate_secret_ref};
use tixology_plugin_sdk::{
    CommandSpec, ConformanceFault, ConformanceHooks, ExecReceipt, HealthState, HealthStatus,
    PluginConfig, PluginError, PluginErrorKind, PluginManifest, PluginPermissions, PreflightCheck,
    PreflightContext, PreflightReport, ProviderEvidence, SandboxHandle, SandboxPlugin, SandboxSpec,
    TixPlugin,
    validate::{secret_ref_within_scope, validate_plugin_config},
};

use crate::config::{KubernetesResolvedConfig, validate_kubernetes_fields};

fn is_valid_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_valid_pinned_image_digest(digest: &str) -> bool {
    digest.strip_prefix("sha256:").is_some_and(is_valid_hex64)
}

fn is_valid_profile_name(profile: &str) -> bool {
    let bytes = profile.as_bytes();
    (1..=63).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'.' | b'_' | b'-'))
}

fn is_valid_backend_id(id: &str) -> bool {
    id.len() >= 16
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn permissions_within(requested: &PluginPermissions, allowed: &PluginPermissions) -> bool {
    requested.filesystem <= allowed.filesystem
        && requested.network <= allowed.network
        && (!requested.process_exec || allowed.process_exec)
        && requested
            .env_read
            .iter()
            .all(|k| allowed.env_read.contains(k))
        && requested.secret_scopes.iter().all(|req_scope| {
            allowed
                .secret_scopes
                .iter()
                .any(|allow_scope| secret_ref_within_scope(req_scope, allow_scope))
        })
}

/// Per-workload runtime parameters validated through `tixology-agent-kubernetes`
/// `Definition::digest()`.
///
/// Central configuration (`schemas/central-config/v1/schema.json`) pins the
/// `namespace` and optional `context`; ephemeral workload parameters (project,
/// operator, cluster, service accounts, image, resource bounds, cost,
/// concurrency, expiry) are caller-supplied and validated against the resolved
/// central config when creating a `KubernetesSession`.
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
        let resolved_cfg = cfg.to_plugin_config(0, crate::manifest().permissions);
        let config_digest = hex::encode(Sha256::digest(
            serde_json::to_vec(&resolved_cfg.values).unwrap_or_default(),
        ));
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
        timeout_seconds: u32,
    ) -> Result<KubernetesExecOutput, PluginError>;
    fn delete_pod(&mut self, pod_uid: &str) -> Result<(), PluginError>;
}

/// Pod command transport composed alongside `KubernetesSession<A, S>` when
/// executing inside a worker pod managed by `tixology-agent-kubernetes`.
pub trait KubernetesPodExec {
    fn exec_pod(
        &mut self,
        pod_uid: &str,
        command_id: &str,
        argv: &[String],
        timeout_seconds: u32,
    ) -> Result<KubernetesExecOutput, PluginError>;
}

/// Real `KubernetesSandboxBackend` routing pod lifecycle (`create`/`delete`)
/// directly through `KubernetesSession<A, S>`
/// (`tixology-agent-kubernetes::Kubernetes<A, S>` +
/// `tixology-agent-provider::Adapter`).
pub struct KubernetesSessionBackend<A: KubernetesApi, S: ScopeApi, E: KubernetesPodExec> {
    session: KubernetesSession<A, S>,
    pod_exec: E,
    project: String,
    host_key: String,
    generation: u64,
    now_ms: u64,
    pods: BTreeMap<String, (Fence, Resource)>,
}

impl<A: KubernetesApi, S: ScopeApi, E: KubernetesPodExec> KubernetesSessionBackend<A, S, E> {
    pub fn new(
        session: KubernetesSession<A, S>,
        pod_exec: E,
        project: String,
        host_key: String,
        generation: u64,
        now_ms: u64,
    ) -> Self {
        Self {
            session,
            pod_exec,
            project,
            host_key,
            generation,
            now_ms,
            pods: BTreeMap::new(),
        }
    }

    pub fn session(&self) -> &KubernetesSession<A, S> {
        &self.session
    }

    pub fn active_count(&self) -> usize {
        self.pods.len()
    }

    fn operation_digest(operation_id: &str) -> String {
        hex::encode(
            Sha256::new()
                .chain_update(b"tixology/kubernetes/operation/v1\0")
                .chain_update(operation_id.as_bytes())
                .finalize(),
        )
    }

    fn make_fence(&self, operation_id: &str) -> Fence {
        let token: [u8; 32] = Sha256::new()
            .chain_update(b"tixology/kubernetes/fence/v1\0")
            .chain_update(operation_id.as_bytes())
            .finalize()
            .into();
        Fence {
            project: self.project.clone(),
            provider: self.session.provider_name().to_owned(),
            generation: self.generation,
            shortage: operation_id.to_owned(),
            definition: self.session.definition_digest(),
            token,
            host_key: self.host_key.clone(),
        }
    }
}

impl<A: KubernetesApi, S: ScopeApi, E: KubernetesPodExec> KubernetesSandboxBackend
    for KubernetesSessionBackend<A, S, E>
{
    fn create_pod(
        &mut self,
        operation_id: &str,
        _namespace: &str,
        _image_digest: &str,
    ) -> Result<String, PluginError> {
        let fence = self.make_fence(operation_id);
        let op_hex = Self::operation_digest(operation_id);
        let req = EffectRequest {
            fence: fence.clone(),
            effect: Effect::Create { units: 1 },
            operation: op_hex,
            resource: None,
            inspection: None,
            now_ms: self.now_ms,
            timeout: Duration::from_secs(5),
        };
        if !self.session.accepts(&req) {
            return Err(PluginError::new(
                PluginErrorKind::PreflightFailed,
                "kubernetes_request_rejected",
                "agent-kubernetes session rejected create EffectRequest",
            ));
        }
        let obs = self.session.apply(&req).ok_or_else(|| {
            PluginError::new(
                PluginErrorKind::Lifecycle,
                "kubernetes_create_failed",
                "agent-kubernetes API did not return a create observation",
            )
        })?;
        let resource = match obs.presence {
            tixology_agent_provider::Presence::Present(r)
            | tixology_agent_provider::Presence::Drained(r) => r,
            tixology_agent_provider::Presence::Absent => {
                return Err(PluginError::new(
                    PluginErrorKind::Lifecycle,
                    "kubernetes_create_missing_resource",
                    "agent-kubernetes observation did not include a pod resource",
                ));
            }
        };
        let uid = resource.id.clone();
        self.pods.insert(uid.clone(), (fence, resource));
        Ok(uid)
    }

    fn exec_pod(
        &mut self,
        pod_uid: &str,
        command_id: &str,
        argv: &[String],
        timeout_seconds: u32,
    ) -> Result<KubernetesExecOutput, PluginError> {
        if !self.pods.contains_key(pod_uid) {
            return Err(PluginError::new(
                PluginErrorKind::NotFound,
                "pod_not_found",
                "kubernetes worker pod is not active",
            ));
        }
        self.pod_exec
            .exec_pod(pod_uid, command_id, argv, timeout_seconds)
    }

    fn delete_pod(&mut self, pod_uid: &str) -> Result<(), PluginError> {
        let Some((fence, resource)) = self.pods.get(pod_uid).cloned() else {
            return Err(PluginError::new(
                PluginErrorKind::NotFound,
                "pod_not_found",
                "kubernetes worker pod is not active",
            ));
        };
        let op_hex = Self::operation_digest(&format!("delete-{pod_uid}"));
        let req = EffectRequest {
            fence,
            effect: Effect::Destroy,
            operation: op_hex,
            resource: Some(resource),
            inspection: None,
            now_ms: self.now_ms,
            timeout: Duration::from_secs(5),
        };
        if !self.session.accepts(&req) {
            return Err(PluginError::new(
                PluginErrorKind::Lifecycle,
                "kubernetes_delete_rejected",
                "agent-kubernetes session rejected destroy EffectRequest",
            ));
        }
        let obs = self.session.apply(&req).ok_or_else(|| {
            PluginError::new(
                PluginErrorKind::Lifecycle,
                "kubernetes_delete_failed",
                "agent-kubernetes API did not confirm pod deletion",
            )
        })?;
        if obs.presence != tixology_agent_provider::Presence::Absent {
            return Err(PluginError::retryable(
                PluginErrorKind::Lifecycle,
                "kubernetes_delete_pending",
                "agent-kubernetes pod is not yet confirmed absent",
            ));
        }
        self.pods.remove(pod_uid);
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct MockKubernetesSandboxBackend {
    pods: BTreeSet<String>,
    pub deleted: Vec<String>,
    pub exec_timeouts: Vec<u32>,
    pub exec_calls: Vec<(String, String, Vec<String>)>,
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
        timeout_seconds: u32,
    ) -> Result<KubernetesExecOutput, PluginError> {
        if !self.pods.contains(pod_uid) {
            return Err(PluginError::new(
                PluginErrorKind::NotFound,
                "pod_not_found",
                "kubernetes worker pod is not active",
            ));
        }
        self.exec_timeouts.push(timeout_seconds);
        self.exec_calls
            .push((pod_uid.to_owned(), command_id.to_owned(), argv.to_vec()));
        let exit_code = if argv.first().map(String::as_str) == Some("false") {
            1
        } else {
            0
        };
        Ok(KubernetesExecOutput {
            exit_code,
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

#[derive(Clone)]
struct ApprovedState {
    revision: u64,
    namespace: String,
    context: Option<String>,
    profile: String,
    config_digest: String,
    available_secrets: BTreeSet<String>,
    granted_permissions: PluginPermissions,
}

pub struct KubernetesPlugin<B: KubernetesSandboxBackend> {
    manifest: PluginManifest,
    config: KubernetesResolvedConfig,
    backend: B,
    health: HealthState,
    approved: RefCell<Option<ApprovedState>>,
    pending_fault: ConformanceFault,
    effects: usize,
    handles: BTreeMap<String, (SandboxHandle, String)>,
    exec_cache: BTreeMap<(String, String), (Vec<String>, ExecReceipt)>,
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
            approved: RefCell::new(None),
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

    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    pub fn provider_evidence(&self, source_commit: &str, outcome: &str) -> ProviderEvidence {
        let (cfg_digest, namespace, context) = match self.approved.borrow().as_ref() {
            Some(ap) => (
                ap.config_digest.clone(),
                ap.namespace.clone(),
                ap.context.clone(),
            ),
            None => (
                self.config_digest.clone(),
                self.config.namespace.clone(),
                self.config.context.clone(),
            ),
        };
        let mut invocation_metadata = BTreeMap::new();
        invocation_metadata.insert("namespace".to_owned(), Value::String(namespace));
        if let Some(ctx) = context {
            invocation_metadata.insert("context".to_owned(), Value::String(ctx));
        }
        ProviderEvidence {
            plugin_id: self.manifest.id.clone(),
            plugin_kind: self.manifest.kind,
            plugin_version: self.manifest.version.clone(),
            config_digest: cfg_digest,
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

    fn require_approved(&self, revision: u64) -> Result<ApprovedState, PluginError> {
        let approved = self.approved.borrow().clone().ok_or_else(|| {
            PluginError::new(
                PluginErrorKind::PreflightFailed,
                "preflight_required",
                "kubernetes plugin requires preflight before lifecycle operations",
            )
        })?;
        if revision != approved.revision {
            return Err(PluginError::new(
                PluginErrorKind::StaleRevision,
                "stale_revision",
                "request revision does not match approved preflight revision",
            ));
        }
        Ok(approved)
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

        let approved_ns = ctx
            .config
            .values
            .get("namespace")
            .and_then(Value::as_str)
            .unwrap_or(&self.config.namespace)
            .to_owned();
        let approved_ctx = ctx
            .config
            .values
            .get("context")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let approved_profile = self
            .config
            .profile
            .clone()
            .unwrap_or_else(|| "default".to_owned());
        let config_digest = hex::encode(Sha256::digest(
            serde_json::to_vec(&ctx.config.values).unwrap_or_default(),
        ));
        *self.approved.borrow_mut() = Some(ApprovedState {
            revision: ctx.expected_revision,
            namespace: approved_ns,
            context: approved_ctx,
            profile: approved_profile,
            config_digest,
            available_secrets: ctx.available_secrets.clone(),
            granted_permissions: ctx.granted_permissions.clone(),
        });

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
        let revision = self
            .approved
            .borrow()
            .as_ref()
            .map(|a| a.revision)
            .unwrap_or(0);
        HealthStatus {
            state: self.health,
            message: match self.health {
                HealthState::Healthy => "ready".to_owned(),
                HealthState::Degraded => "degraded".to_owned(),
                HealthState::Unhealthy => "unhealthy".to_owned(),
                HealthState::Stopped => "stopped".to_owned(),
            },
            active_handles: self.handles.len(),
            revision,
        }
    }

    fn shutdown(&mut self) -> Result<(), PluginError> {
        let entries: Vec<(String, String, String)> = self
            .handles
            .iter()
            .map(|(op_id, (h, uid))| (op_id.clone(), h.handle_id.clone(), uid.clone()))
            .collect();
        let mut errors = Vec::new();
        for (op_id, handle_id, uid) in entries {
            match self.backend.delete_pod(&uid) {
                Ok(()) => {
                    self.handles.remove(&op_id);
                    self.exec_cache.retain(|(hid, _), _| hid != &handle_id);
                }
                Err(err) => {
                    errors.push(format!("{op_id}: {}", err.code));
                }
            }
        }
        self.pending_fault = ConformanceFault::None;
        if let Some(approved) = self.approved.get_mut() {
            approved.available_secrets.clear();
        }
        self.health = HealthState::Stopped;
        if errors.is_empty() {
            Ok(())
        } else {
            Err(PluginError::new(
                PluginErrorKind::Lifecycle,
                "shutdown_incomplete",
                format!(
                    "failed to delete {} pod(s): {}",
                    errors.len(),
                    errors.join("; ")
                ),
            ))
        }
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
        let approved = self.require_approved(spec.revision)?;

        if !is_valid_profile_name(&spec.profile) {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_profile",
                "kubernetes profile name is invalid",
            ));
        }
        if spec.profile != approved.profile {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "profile_mismatch",
                "kubernetes profile does not match centrally configured profile",
            ));
        }
        if !is_valid_pinned_image_digest(&spec.image_digest) {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_image_digest",
                "kubernetes image_digest must be a valid sha256:<64-hex> digest",
            ));
        }
        if !permissions_within(&spec.requested_permissions, &self.manifest.permissions)
            || !permissions_within(&spec.requested_permissions, &approved.granted_permissions)
        {
            return Err(PluginError::new(
                PluginErrorKind::PermissionDenied,
                "permission_denied",
                "requested kubernetes permissions exceed manifest or granted permissions",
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
            if !approved.available_secrets.contains(sr.as_str()) {
                return Err(PluginError::new(
                    PluginErrorKind::MissingSecretRef,
                    "missing_secret_ref",
                    "requested kubernetes secret reference is unavailable",
                ));
            }
        }

        self.take_fault()?;

        if let Some((existing, _)) = self.handles.get(&spec.operation_id) {
            let mut replayed = existing.clone();
            replayed.replayed = true;
            return Ok(replayed);
        }

        let pod_uid =
            self.backend
                .create_pod(&spec.operation_id, &approved.namespace, &spec.image_digest)?;
        if !is_valid_backend_id(&pod_uid) {
            let _ = self.backend.delete_pod(&pod_uid);
            return Err(PluginError::new(
                PluginErrorKind::Lifecycle,
                "invalid_pod_uid",
                "backend returned a malformed or too-short pod UID",
            ));
        }
        let handle = SandboxHandle {
            handle_id: format!("k8s-{pod_uid}"),
            operation_id: spec.operation_id.clone(),
            plugin_id: self.manifest.id.clone(),
            revision: spec.revision,
            replayed: false,
        };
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
        let _approved = self.require_approved(handle.revision)?;
        if cmd.revision != handle.revision {
            return Err(PluginError::new(
                PluginErrorKind::StaleRevision,
                "stale_revision",
                "command revision does not match approved kubernetes revision",
            ));
        }
        if cmd.timeout_seconds == 0 {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_timeout",
                "command timeout_seconds must be greater than zero",
            ));
        }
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

        let cache_key = (handle.handle_id.clone(), cmd.command_id.clone());
        if let Some((cached_argv, existing)) = self.exec_cache.get(&cache_key) {
            if cached_argv != &cmd.argv {
                return Err(PluginError::new(
                    PluginErrorKind::InvalidConfig,
                    "exec_idempotency_conflict",
                    "command_id was already executed in this pod with different argv",
                ));
            }
            let mut replayed = existing.clone();
            replayed.replayed = true;
            return Ok(replayed);
        }
        let output =
            self.backend
                .exec_pod(&pod_uid, &cmd.command_id, &cmd.argv, cmd.timeout_seconds)?;
        let receipt = ExecReceipt {
            command_id: cmd.command_id.clone(),
            exit_code: output.exit_code,
            stdout_digest: hex::encode(Sha256::digest(&output.stdout)),
            stderr_digest: hex::encode(Sha256::digest(&output.stderr)),
            replayed: false,
        };
        self.exec_cache
            .insert(cache_key, (cmd.argv.clone(), receipt.clone()));
        Ok(receipt)
    }

    fn teardown(&mut self, handle: &SandboxHandle) -> Result<(), PluginError> {
        let _approved = self.require_approved(handle.revision)?;
        let (existing_id, pod_uid) = match self.handles.get(&handle.operation_id) {
            Some((existing, uid)) => (existing.handle_id.clone(), uid.clone()),
            None => {
                return Err(PluginError::new(
                    PluginErrorKind::NotFound,
                    "invalid_sandbox_handle",
                    "kubernetes handle is unknown or already deleted",
                ));
            }
        };
        if existing_id != handle.handle_id {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "sandbox_handle_mismatch",
                "kubernetes handle ID does not match active operation",
            ));
        }
        self.backend.delete_pod(&pod_uid)?;
        self.handles.remove(&handle.operation_id);
        self.exec_cache
            .retain(|(hid, _), _| hid != &handle.handle_id);
        Ok(())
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
        self.handles.len()
    }
}
