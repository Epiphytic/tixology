//! Kubernetes `SandboxPlugin` adapter composing `tixology-agent-kubernetes`
//! and `tixology-agent-provider`.

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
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
    namespace: String,
    image_digest: String,
}

fn extract_image_digest(image: &str) -> String {
    if let Some((_, digest)) = image.rsplit_once('@') {
        digest.to_owned()
    } else {
        image.to_owned()
    }
}

impl<A: KubernetesApi, S: ScopeApi> KubernetesSession<A, S> {
    pub fn new(
        cfg: &KubernetesResolvedConfig,
        params: &KubernetesWorkloadParams,
        api: A,
        scopes: S,
    ) -> Result<Self, PluginError> {
        let def = build_kubernetes_definition(cfg, params)?;
        let image_digest = extract_image_digest(&def.image);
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
            namespace: cfg.namespace.clone(),
            image_digest,
        })
    }

    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    pub fn image_digest(&self) -> &str {
        &self.image_digest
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
    fn expected_image_digest(&self) -> Option<&str> {
        None
    }
    fn expected_namespace(&self) -> Option<&str> {
        None
    }
    /// Apply the required `networking.k8s.io/v1` `NetworkPolicy` before
    /// creating a release-agent pod. Defaults to fail-closed refusal so
    /// backends without NetworkPolicy enforcement cannot silently skip it.
    fn apply_network_policy(
        &mut self,
        _namespace: &str,
        _policy: &Value,
    ) -> Result<(), PluginError> {
        Err(PluginError::new(
            PluginErrorKind::Lifecycle,
            "network_policy_enforcement_unavailable",
            "kubernetes backend does not support NetworkPolicy enforcement for release profile",
        ))
    }
    fn create_pod(
        &mut self,
        operation_id: &str,
        namespace: &str,
        image_digest: &str,
    ) -> Result<String, PluginError>;
    /// Reconcile an uncertain pod create by observing `operation_id`.
    fn reconcile_create(&mut self, _operation_id: &str) -> Result<Option<String>, PluginError> {
        Ok(None)
    }
    fn exec_pod(
        &mut self,
        pod_uid: &str,
        command_id: &str,
        argv: &[String],
        timeout_seconds: u32,
    ) -> Result<KubernetesExecOutput, PluginError>;
    fn delete_pod(&mut self, pod_uid: &str) -> Result<(), PluginError>;
}

/// Pod command, stop, and scope-revocation transport composed alongside
/// `KubernetesSession<A, S>` when executing inside a worker pod managed by
/// `tixology-agent-kubernetes`.
pub trait KubernetesPodExec {
    fn exec_pod(
        &mut self,
        pod_uid: &str,
        command_id: &str,
        argv: &[String],
        timeout_seconds: u32,
    ) -> Result<KubernetesExecOutput, PluginError>;
    /// Stop execution inside the pod before `agent-kubernetes` deletion checks
    /// `pod.execution_stopped` and `Terminated`/`Evicted`.
    fn stop_pod(&mut self, _pod_uid: &str, _timeout_seconds: u32) -> Result<(), PluginError> {
        Ok(())
    }
    /// Revoke the pod's broker scope before `agent-kubernetes` deletion checks
    /// `ScopeState::Revoked`.
    fn revoke_pod_scope(
        &mut self,
        _pod_uid: &str,
        _timeout_seconds: u32,
    ) -> Result<(), PluginError> {
        Ok(())
    }
}

fn system_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Real `KubernetesSandboxBackend` routing pod lifecycle (`create`/`observe`/
/// `stop`/`revoke`/`delete`) directly through `KubernetesSession<A, S>`
/// (`tixology-agent-kubernetes::Kubernetes<A, S>` +
/// `tixology-agent-provider::Adapter`).
pub struct KubernetesSessionBackend<A: KubernetesApi, S: ScopeApi, E: KubernetesPodExec> {
    session: KubernetesSession<A, S>,
    pod_exec: E,
    project: String,
    host_key: String,
    generation: u64,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    pods: BTreeMap<String, (Fence, Resource)>,
    pending_ops: BTreeMap<String, Fence>,
}

impl<A: KubernetesApi, S: ScopeApi, E: KubernetesPodExec> KubernetesSessionBackend<A, S, E> {
    pub fn new(
        session: KubernetesSession<A, S>,
        pod_exec: E,
        project: String,
        host_key: String,
        generation: u64,
    ) -> Self {
        Self::with_clock(
            session,
            pod_exec,
            project,
            host_key,
            generation,
            Arc::new(system_now_ms),
        )
    }

    pub fn with_clock(
        session: KubernetesSession<A, S>,
        pod_exec: E,
        project: String,
        host_key: String,
        generation: u64,
        clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    ) -> Self {
        Self {
            session,
            pod_exec,
            project,
            host_key,
            generation,
            clock,
            pods: BTreeMap::new(),
            pending_ops: BTreeMap::new(),
        }
    }

    pub fn session(&self) -> &KubernetesSession<A, S> {
        &self.session
    }

    pub fn active_count(&self) -> usize {
        self.pods.len()
    }

    fn now_ms(&self) -> u64 {
        (self.clock)()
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
    fn expected_image_digest(&self) -> Option<&str> {
        Some(self.session.image_digest())
    }

    fn expected_namespace(&self) -> Option<&str> {
        Some(self.session.namespace())
    }

    fn create_pod(
        &mut self,
        operation_id: &str,
        namespace: &str,
        image_digest: &str,
    ) -> Result<String, PluginError> {
        if namespace != self.session.namespace() {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "namespace_mismatch",
                "requested kubernetes namespace does not match bound session definition",
            ));
        }
        if image_digest != self.session.image_digest() {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "image_digest_mismatch",
                "requested kubernetes image_digest does not match bound session definition",
            ));
        }
        let fence = self.make_fence(operation_id);
        let op_hex = Self::operation_digest(operation_id);
        let req = EffectRequest {
            fence: fence.clone(),
            effect: Effect::Create { units: 1 },
            operation: op_hex,
            resource: None,
            inspection: None,
            now_ms: self.now_ms(),
            timeout: Duration::from_secs(5),
        };
        if !self.session.accepts(&req) {
            return Err(PluginError::new(
                PluginErrorKind::PreflightFailed,
                "kubernetes_request_rejected",
                "agent-kubernetes session rejected create EffectRequest",
            ));
        }
        self.pending_ops
            .insert(operation_id.to_owned(), fence.clone());
        let Some(obs) = self.session.apply(&req) else {
            return Err(PluginError::retryable(
                PluginErrorKind::Timeout,
                "kubernetes_create_failed",
                "agent-kubernetes API did not return a create observation",
            ));
        };
        let resource = match obs.presence {
            tixology_agent_provider::Presence::Present(r)
            | tixology_agent_provider::Presence::Drained(r) => r,
            tixology_agent_provider::Presence::Absent => {
                self.pending_ops.remove(operation_id);
                return Err(PluginError::new(
                    PluginErrorKind::Lifecycle,
                    "kubernetes_create_missing_resource",
                    "agent-kubernetes observation did not include a pod resource",
                ));
            }
        };
        let uid = resource.id.clone();
        self.pending_ops.remove(operation_id);
        self.pods.insert(uid.clone(), (fence, resource));
        Ok(uid)
    }

    fn reconcile_create(&mut self, operation_id: &str) -> Result<Option<String>, PluginError> {
        let fence = self
            .pending_ops
            .get(operation_id)
            .cloned()
            .unwrap_or_else(|| self.make_fence(operation_id));
        let op_hex = Self::operation_digest(operation_id);
        let req = EffectRequest {
            fence: fence.clone(),
            effect: Effect::Create { units: 1 },
            operation: op_hex,
            resource: None,
            inspection: None,
            now_ms: self.now_ms(),
            timeout: Duration::from_secs(5),
        };
        let Some(obs) = self.session.observe(&req) else {
            return Err(PluginError::new(
                PluginErrorKind::Lifecycle,
                "kubernetes_reconcile_failed",
                "agent-kubernetes observe did not return a definitive state",
            ));
        };
        match obs.presence {
            tixology_agent_provider::Presence::Present(r)
            | tixology_agent_provider::Presence::Drained(r) => {
                let uid = r.id.clone();
                self.pending_ops.remove(operation_id);
                self.pods.insert(uid.clone(), (fence, r));
                Ok(Some(uid))
            }
            tixology_agent_provider::Presence::Absent => {
                self.pending_ops.remove(operation_id);
                Ok(None)
            }
        }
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
        // Attempt stop and scope revocation, but still invoke agent-kubernetes
        // Destroy so an already-gone pod (e.g., lost delete reply) reconciles cleanly.
        let stop_err = self.pod_exec.stop_pod(pod_uid, 30).err();
        let revoke_err = self.pod_exec.revoke_pod_scope(pod_uid, 30).err();
        let op_hex = Self::operation_digest(&format!("delete-{pod_uid}"));
        let req = EffectRequest {
            fence,
            effect: Effect::Destroy,
            operation: op_hex,
            resource: Some(resource),
            inspection: None,
            now_ms: self.now_ms(),
            timeout: Duration::from_secs(5),
        };
        if !self.session.accepts(&req) {
            return Err(stop_err.or(revoke_err).unwrap_or_else(|| {
                PluginError::new(
                    PluginErrorKind::Lifecycle,
                    "kubernetes_delete_rejected",
                    "agent-kubernetes session rejected destroy EffectRequest",
                )
            }));
        }
        let obs = match self.session.apply(&req) {
            Some(obs) => obs,
            None => {
                return Err(stop_err.or(revoke_err).unwrap_or_else(|| {
                    PluginError::new(
                        PluginErrorKind::Lifecycle,
                        "kubernetes_delete_failed",
                        "agent-kubernetes API did not confirm pod deletion",
                    )
                }));
            }
        };
        if obs.presence != tixology_agent_provider::Presence::Absent {
            return Err(stop_err.or(revoke_err).unwrap_or_else(|| {
                PluginError::retryable(
                    PluginErrorKind::Lifecycle,
                    "kubernetes_delete_pending",
                    "agent-kubernetes pod is not yet confirmed absent",
                )
            }));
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
    pub support_network_policy: bool,
    pub fail_network_policy: bool,
    pub applied_policies: Vec<(String, Value)>,
    pub event_log: Vec<String>,
}

impl MockKubernetesSandboxBackend {
    pub fn active_count(&self) -> usize {
        self.pods.len()
    }
}

impl KubernetesSandboxBackend for MockKubernetesSandboxBackend {
    fn apply_network_policy(&mut self, namespace: &str, policy: &Value) -> Result<(), PluginError> {
        if !self.support_network_policy {
            return Err(PluginError::new(
                PluginErrorKind::Lifecycle,
                "network_policy_enforcement_unavailable",
                "mock backend configured without NetworkPolicy enforcement",
            ));
        }
        if self.fail_network_policy {
            return Err(PluginError::new(
                PluginErrorKind::Lifecycle,
                "network_policy_apply_failed",
                "mock backend failed applying NetworkPolicy",
            ));
        }
        self.event_log.push("apply_network_policy".into());
        self.applied_policies
            .push((namespace.to_owned(), policy.clone()));
        Ok(())
    }

    fn create_pod(
        &mut self,
        operation_id: &str,
        namespace: &str,
        image_digest: &str,
    ) -> Result<String, PluginError> {
        self.event_log.push("create_pod".into());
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
struct ActivePod {
    handle: SandboxHandle,
    pod_uid: String,
    image_digest: String,
    profile: String,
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
    handles: BTreeMap<String, ActivePod>,
    uncertain_creates: BTreeSet<String>,
    exec_cache: BTreeMap<(String, String), (Vec<String>, ExecReceipt)>,
    unknown_execs: BTreeSet<(String, String)>,
    config_digest: String,
    release_egress_allowlist: Vec<String>,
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
            uncertain_creates: BTreeSet::new(),
            exec_cache: BTreeMap::new(),
            unknown_execs: BTreeSet::new(),
            config_digest,
            release_egress_allowlist: Vec::new(),
        })
    }

    /// Attach an explicit origin-only egress allowlist required when preparing
    /// pods under the `"release"` profile (AAF-04).
    pub fn with_release_egress_allowlist(mut self, allowlist: Vec<String>) -> Self {
        self.release_egress_allowlist = allowlist;
        self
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
            .map(|(op_id, active)| {
                (
                    op_id.clone(),
                    active.handle.handle_id.clone(),
                    active.pod_uid.clone(),
                )
            })
            .collect();
        let mut errors = Vec::new();
        for (op_id, handle_id, uid) in entries {
            match self.backend.delete_pod(&uid) {
                Ok(()) => {
                    self.handles.remove(&op_id);
                    self.exec_cache.retain(|(hid, _), _| hid != &handle_id);
                    self.unknown_execs.retain(|(hid, _)| hid != &handle_id);
                }
                Err(err) => {
                    errors.push(format!("{op_id}: {}", err.code));
                }
            }
        }
        let uncertain: Vec<String> = self.uncertain_creates.iter().cloned().collect();
        for op_id in uncertain {
            match self.backend.reconcile_create(&op_id) {
                Ok(Some(uid)) => match self.backend.delete_pod(&uid) {
                    Ok(()) => {
                        self.uncertain_creates.remove(&op_id);
                    }
                    Err(err) => {
                        errors.push(format!("{op_id} (reconciled): {}", err.code));
                    }
                },
                Ok(None) => {
                    self.uncertain_creates.remove(&op_id);
                }
                Err(err) => {
                    errors.push(format!("{op_id} (reconcile): {}", err.code));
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
        let release_network_policy = if spec.profile == "release" {
            Some(build_release_agent_network_policy_spec(
                &approved.namespace,
                &self.release_egress_allowlist,
            )?)
        } else {
            None
        };
        if let Some(expected_ns) = self.backend.expected_namespace()
            && approved.namespace != expected_ns
        {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "namespace_mismatch",
                "approved kubernetes namespace does not match bound session definition",
            ));
        }
        if let Some(expected_img) = self.backend.expected_image_digest()
            && spec.image_digest != expected_img
        {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "image_digest_mismatch",
                "requested kubernetes image_digest does not match bound session definition",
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

        if let Some(existing) = self.handles.get(&spec.operation_id) {
            if existing.handle.revision != spec.revision {
                return Err(PluginError::new(
                    PluginErrorKind::StaleRevision,
                    "stale_revision",
                    "existing kubernetes pod for operation_id was created at a different revision",
                ));
            }
            if existing.image_digest != spec.image_digest || existing.profile != spec.profile {
                return Err(PluginError::new(
                    PluginErrorKind::InvalidConfig,
                    "sandbox_spec_mismatch",
                    "existing kubernetes pod for operation_id does not match requested image or profile",
                ));
            }
            let mut replayed = existing.handle.clone();
            replayed.replayed = true;
            return Ok(replayed);
        }

        if self.uncertain_creates.contains(&spec.operation_id) {
            match self.backend.reconcile_create(&spec.operation_id) {
                Ok(Some(uid)) => {
                    if self.backend.delete_pod(&uid).is_ok() {
                        self.uncertain_creates.remove(&spec.operation_id);
                    } else {
                        return Err(PluginError::new(
                            PluginErrorKind::Lifecycle,
                            "create_outcome_unknown",
                            "orphaned pod from prior failed create could not be deleted",
                        ));
                    }
                }
                Ok(None) => {
                    self.uncertain_creates.remove(&spec.operation_id);
                }
                Err(_) => {
                    return Err(PluginError::new(
                        PluginErrorKind::Lifecycle,
                        "create_outcome_unknown",
                        "prior create outcome is still unknown and could not be reconciled",
                    ));
                }
            }
        }

        if let Some(policy) = &release_network_policy {
            self.backend
                .apply_network_policy(&approved.namespace, policy)?;
        }

        let pod_uid = match self.backend.create_pod(
            &spec.operation_id,
            &approved.namespace,
            &spec.image_digest,
        ) {
            Ok(uid) => uid,
            Err(orig_err) => {
                if orig_err.retryable || orig_err.kind == PluginErrorKind::Timeout {
                    match self.backend.reconcile_create(&spec.operation_id) {
                        Ok(Some(uid)) => {
                            if self.backend.delete_pod(&uid).is_err() {
                                self.uncertain_creates.insert(spec.operation_id.clone());
                                return Err(PluginError::new(
                                    PluginErrorKind::Lifecycle,
                                    "create_outcome_unknown",
                                    "timed-out create started a pod that could not be deleted",
                                ));
                            }
                        }
                        Ok(None) => {}
                        Err(_) => {
                            self.uncertain_creates.insert(spec.operation_id.clone());
                            return Err(PluginError::new(
                                PluginErrorKind::Lifecycle,
                                "create_outcome_unknown",
                                "timed-out create could not be reconciled; pod state is unknown",
                            ));
                        }
                    }
                }
                return Err(orig_err);
            }
        };
        if !is_valid_backend_id(&pod_uid) {
            if let Err(cleanup_err) = self.backend.delete_pod(&pod_uid) {
                self.uncertain_creates.insert(spec.operation_id.clone());
                return Err(PluginError::new(
                    PluginErrorKind::Lifecycle,
                    "invalid_pod_uid_leak",
                    format!(
                        "backend returned a malformed pod UID and cleanup failed: {}",
                        cleanup_err.code
                    ),
                ));
            }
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
        self.handles.insert(
            spec.operation_id.clone(),
            ActivePod {
                handle: handle.clone(),
                pod_uid,
                image_digest: spec.image_digest.clone(),
                profile: spec.profile.clone(),
            },
        );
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
        let pod_uid = self
            .handles
            .get(&handle.operation_id)
            .filter(|a| a.handle.handle_id == handle.handle_id)
            .map(|a| a.pod_uid.clone())
            .ok_or_else(|| {
                PluginError::new(
                    PluginErrorKind::NotFound,
                    "invalid_sandbox_handle",
                    "kubernetes handle is unknown or already deleted",
                )
            })?;

        let cache_key = (handle.handle_id.clone(), cmd.command_id.clone());
        if self.unknown_execs.contains(&cache_key) {
            return Err(PluginError::new(
                PluginErrorKind::Timeout,
                "exec_outcome_unknown",
                "prior execution of command_id timed out; outcome is unknown so blind retry is refused",
            ));
        }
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
            match self
                .backend
                .exec_pod(&pod_uid, &cmd.command_id, &cmd.argv, cmd.timeout_seconds)
            {
                Ok(out) => out,
                Err(err) => {
                    if err.kind == PluginErrorKind::Timeout || err.code == "exec_outcome_unknown" {
                        self.unknown_execs.insert(cache_key);
                    }
                    return Err(err);
                }
            };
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
        if self.approved.borrow().is_none() {
            return Err(PluginError::new(
                PluginErrorKind::PreflightFailed,
                "preflight_required",
                "kubernetes plugin requires preflight before teardown",
            ));
        }
        let (existing_handle, pod_uid) = match self.handles.get(&handle.operation_id) {
            Some(active) => (active.handle.clone(), active.pod_uid.clone()),
            None => {
                return Err(PluginError::new(
                    PluginErrorKind::NotFound,
                    "invalid_sandbox_handle",
                    "kubernetes handle is unknown or already deleted",
                ));
            }
        };
        if existing_handle.handle_id != handle.handle_id {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "sandbox_handle_mismatch",
                "kubernetes handle ID does not match active operation",
            ));
        }
        if handle.revision != existing_handle.revision {
            return Err(PluginError::new(
                PluginErrorKind::StaleRevision,
                "stale_revision",
                "teardown handle revision does not match the handle's recorded revision",
            ));
        }
        self.backend.delete_pod(&pod_uid)?;
        self.handles.remove(&handle.operation_id);
        self.exec_cache
            .retain(|(hid, _), _| hid != &handle.handle_id);
        self.unknown_execs
            .retain(|(hid, _)| hid != &handle.handle_id);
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
        self.handles.len() + self.uncertain_creates.len()
    }
}

/// Build a deterministic `networking.k8s.io/v1` `NetworkPolicy` manifest for
/// an Isolated Release Agent namespace (AAF-04).
///
/// Rejects shared namespaces (`default`, `kube-system`, `tix-workers`) and
/// requires valid origin-only `egress_allowlist` entries. Denies all ingress
/// and permits only DNS egress plus annotated allowlisted origins.
pub fn build_release_agent_network_policy_spec(
    namespace: &str,
    egress_allowlist: &[String],
) -> Result<Value, PluginError> {
    if !tixology_config_core::validate::is_valid_k8s_namespace(namespace) {
        return Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_kubernetes_namespace",
            "release-agent kubernetes namespace is invalid",
        ));
    }
    if matches!(namespace, "default" | "kube-system" | "tix-workers") {
        return Err(PluginError::new(
            PluginErrorKind::PermissionDenied,
            "shared_release_namespace_forbidden",
            "release-agent must run in a dedicated namespace, not default, kube-system, or tix-workers",
        ));
    }
    if egress_allowlist.is_empty()
        || !egress_allowlist
            .iter()
            .all(|o| tixology_config_core::validate::is_valid_release_egress_origin(o))
    {
        return Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_release_egress_allowlist",
            "release-agent kubernetes NetworkPolicy requires valid origin-only egress_allowlist entries",
        ));
    }
    let mut sorted_origins: Vec<String> = egress_allowlist.to_vec();
    sorted_origins.sort();
    sorted_origins.dedup();
    Ok(serde_json::json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": "tix-release-agent-egress",
            "namespace": namespace,
            "annotations": {
                "tixology.org/egress-allowlist": serde_json::to_string(&sorted_origins)
                    .unwrap_or_else(|_| "[]".into()),
            },
        },
        "spec": {
            "podSelector": {
                "matchLabels": {
                    "tixology.org/role": "release-agent",
                },
            },
            "policyTypes": ["Ingress", "Egress"],
            "ingress": [],
            "egress": [
                {
                    "to": [
                        {
                            "namespaceSelector": {
                                "matchLabels": {
                                    "kubernetes.io/metadata.name": "kube-system",
                                },
                            },
                            "podSelector": {
                                "matchLabels": {
                                    "k8s-app": "kube-dns",
                                },
                            },
                        },
                    ],
                    "ports": [
                        { "protocol": "UDP", "port": 53 },
                        { "protocol": "TCP", "port": 53 },
                    ],
                },
                {
                    "to": [
                        {
                            "podSelector": {
                                "matchLabels": {
                                    "tixology.org/role": "release-egress-proxy",
                                },
                            },
                        },
                    ],
                    "ports": [
                        { "protocol": "TCP", "port": 3128 },
                    ],
                },
            ],
        },
    }))
}

#[cfg(test)]
mod release_agent_tests {
    use super::*;

    #[test]
    fn release_agent_k8s_network_policy_rejects_shared_namespaces_and_bad_egress() {
        let allow = vec![
            "https://uploads.github.com".to_owned(),
            "https://api.github.com".to_owned(),
        ];
        let policy = build_release_agent_network_policy_spec("tix-release", &allow)
            .expect("dedicated namespace policy must succeed");
        assert_eq!(policy["kind"], "NetworkPolicy");
        assert_eq!(policy["metadata"]["namespace"], "tix-release");
        assert_eq!(policy["spec"]["ingress"], serde_json::json!([]));
        assert_eq!(
            policy["spec"]["policyTypes"],
            serde_json::json!(["Ingress", "Egress"])
        );
        let ann = policy["metadata"]["annotations"]["tixology.org/egress-allowlist"]
            .as_str()
            .unwrap();
        assert_eq!(
            ann,
            r#"["https://api.github.com","https://uploads.github.com"]"#
        );
        let egress = policy["spec"]["egress"].as_array().unwrap();
        assert_eq!(egress.len(), 2);
        assert_eq!(
            egress[0]["to"][0]["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"],
            "kube-system"
        );
        assert_eq!(
            egress[0]["to"][0]["podSelector"]["matchLabels"]["k8s-app"],
            "kube-dns"
        );
        assert_eq!(
            egress[1]["to"][0]["podSelector"]["matchLabels"]["tixology.org/role"],
            "release-egress-proxy"
        );
        assert_eq!(egress[1]["ports"][0]["protocol"], "TCP");
        assert_eq!(egress[1]["ports"][0]["port"], 3128);

        for shared in ["default", "kube-system", "tix-workers"] {
            assert!(
                build_release_agent_network_policy_spec(shared, &allow).is_err(),
                "shared namespace {shared} must be rejected"
            );
        }
        assert!(build_release_agent_network_policy_spec("tix-release", &[]).is_err());
        assert!(
            build_release_agent_network_policy_spec(
                "tix-release",
                &["https://api.github.com/extra".into()],
            )
            .is_err()
        );
    }

    #[test]
    fn kubernetes_prepare_enforces_release_policy_when_profile_is_release() {
        let cfg = KubernetesResolvedConfig {
            namespace: "default".into(),
            context: None,
            profile: Some("release".into()),
        };
        let mut plugin = KubernetesPlugin::with_mock_backend(cfg.clone())
            .unwrap()
            .with_release_egress_allowlist(vec!["https://api.github.com".into()]);
        let manifest = crate::manifest();
        let pcfg = cfg.to_plugin_config(1, manifest.permissions.clone());
        plugin
            .preflight(&PreflightContext {
                plugin_id: manifest.id.clone(),
                config: pcfg,
                expected_revision: 1,
                available_secrets: BTreeSet::new(),
                granted_permissions: manifest.permissions.clone(),
                platform: tixology_plugin_sdk::PluginPlatform::Linux,
            })
            .unwrap();
        let err = plugin
            .prepare(&SandboxSpec {
                operation_id: "op-rel-1".into(),
                profile: "release".into(),
                image_digest: format!("sha256:{}", "a".repeat(64)),
                revision: 1,
                workspace_path: "/tmp/work".into(),
                requested_permissions: manifest.permissions,
                secret_refs: Vec::new(),
            })
            .unwrap_err();
        assert_eq!(err.code, "shared_release_namespace_forbidden");
    }

    #[test]
    fn kubernetes_prepare_applies_network_policy_before_pod_creation_and_fails_closed() {
        let cfg = KubernetesResolvedConfig {
            namespace: "tix-release".into(),
            context: None,
            profile: Some("release".into()),
        };
        let manifest = crate::manifest();
        let make_plugin = |support: bool, fail: bool| {
            let backend = MockKubernetesSandboxBackend {
                support_network_policy: support,
                fail_network_policy: fail,
                ..Default::default()
            };
            let plugin = KubernetesPlugin::new(cfg.clone(), backend)
                .unwrap()
                .with_release_egress_allowlist(vec!["https://api.github.com".into()]);
            let pcfg = cfg.to_plugin_config(1, manifest.permissions.clone());
            plugin
                .preflight(&PreflightContext {
                    plugin_id: manifest.id.clone(),
                    config: pcfg,
                    expected_revision: 1,
                    available_secrets: BTreeSet::new(),
                    granted_permissions: manifest.permissions.clone(),
                    platform: tixology_plugin_sdk::PluginPlatform::Linux,
                })
                .unwrap();
            plugin
        };
        let spec = SandboxSpec {
            operation_id: "op-rel-np-1".into(),
            profile: "release".into(),
            image_digest: format!("sha256:{}", "a".repeat(64)),
            revision: 1,
            workspace_path: "/tmp/work".into(),
            requested_permissions: manifest.permissions.clone(),
            secret_refs: Vec::new(),
        };

        // Unsupported backend refuses before creating any pod.
        let mut unsupported = make_plugin(false, false);
        let err = unsupported.prepare(&spec).unwrap_err();
        assert_eq!(err.code, "network_policy_enforcement_unavailable");
        assert_eq!(unsupported.backend().active_count(), 0);

        // Failing apply refuses before creating any pod.
        let mut failing = make_plugin(true, true);
        let err = failing.prepare(&spec).unwrap_err();
        assert_eq!(err.code, "network_policy_apply_failed");
        assert_eq!(failing.backend().active_count(), 0);

        // Compliant backend applies NetworkPolicy strictly before create_pod.
        let mut compliant = make_plugin(true, false);
        let _handle = compliant.prepare(&spec).unwrap();
        assert_eq!(compliant.backend().active_count(), 1);
        assert_eq!(compliant.backend().applied_policies.len(), 1);
        assert_eq!(
            compliant.backend().event_log,
            vec!["apply_network_policy", "create_pod"]
        );
    }
}
