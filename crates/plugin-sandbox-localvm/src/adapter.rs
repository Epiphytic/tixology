//! LocalVM `SandboxPlugin` adapter composing `tixology-agent-localvm` and
//! `tixology-agent-provider`.

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde_json::Value;
use sha2::{Digest, Sha256};
use tixology_agent_localvm::{Definition, Hypervisor, LocalVm, Mount, Network};
use tixology_agent_provider::{Adapter, Effect, EffectRequest, Fence, Observation, Resource};
use tixology_config_core::validate::{has_errors, validate_secret_ref};
use tixology_plugin_sdk::{
    CommandSpec, ConformanceFault, ConformanceHooks, ExecReceipt, HealthState, HealthStatus,
    PluginConfig, PluginError, PluginErrorKind, PluginManifest, PluginPermissions, PreflightCheck,
    PreflightContext, PreflightReport, ProviderEvidence, SandboxHandle, SandboxPlugin, SandboxSpec,
    TixPlugin,
    validate::{secret_ref_within_scope, validate_plugin_config},
};

use crate::config::{LocalVmResolvedConfig, is_valid_profile_id, validate_localvm_fields};

fn is_valid_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_valid_pinned_image_digest(digest: &str) -> bool {
    digest.strip_prefix("sha256:").is_some_and(is_valid_hex64)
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

/// Per-workload runtime parameters validated through `tixology-agent-localvm`
/// `Definition::digest()`.
///
/// Central configuration (`schemas/central-config/v1/schema.json`) pins the
/// `localvm` profile name; ephemeral workload parameters (image path/digest,
/// mounts, network, disk/memory/vcpu bounds, cost, concurrency, expiry) are
/// caller-supplied and validated against the resolved central config when
/// opening a `LocalVmSession`.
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
    profile: String,
    image_digest: String,
}

impl<H: Hypervisor> LocalVmSession<H> {
    pub fn open(
        cfg: &LocalVmResolvedConfig,
        params: &LocalVmWorkloadParams,
        hypervisor: H,
    ) -> Result<Self, PluginError> {
        if cfg.profile == "release" {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "release_egress_allowlist_required",
                "release profile LocalVmSession must use open_release_agent with an explicit egress allowlist",
            ));
        }
        Self::open_inner(cfg, params, hypervisor)
    }

    /// Open a LocalVM session for the Isolated Release Agent, enforcing strict
    /// network and mount allowlist isolation before creating the guest (AAF-04).
    pub fn open_release_agent(
        cfg: &LocalVmResolvedConfig,
        params: &LocalVmWorkloadParams,
        egress_allowlist: &[String],
        hypervisor: H,
    ) -> Result<Self, PluginError> {
        validate_release_agent_localvm_isolation(params, egress_allowlist)?;
        Self::open_inner(cfg, params, hypervisor)
    }

    fn open_inner(
        cfg: &LocalVmResolvedConfig,
        params: &LocalVmWorkloadParams,
        hypervisor: H,
    ) -> Result<Self, PluginError> {
        let def = build_localvm_definition(cfg, params)?;
        let image_digest = format!("sha256:{}", hex::encode(def.image_sha256));
        let inner = LocalVm::open(def, hypervisor).map_err(|_| {
            PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_localvm_open",
                "failed to open agent-localvm adapter",
            )
        })?;
        let resolved_cfg = cfg.to_plugin_config(0, crate::manifest().permissions);
        let config_digest = hex::encode(Sha256::digest(
            serde_json::to_vec(&resolved_cfg.values).unwrap_or_default(),
        ));
        Ok(Self {
            inner,
            config_digest,
            profile: cfg.profile.clone(),
            image_digest,
        })
    }

    /// Snapshot the reviewed image and explicit exports prior to guest creation.
    pub fn prepare(&mut self) -> Result<(), PluginError> {
        self.inner.prepare().map_err(|err| {
            PluginError::new(
                PluginErrorKind::InvalidConfig,
                "localvm_prepare_failed",
                format!("agent-localvm material preparation failed: {err}"),
            )
        })
    }

    pub fn profile(&self) -> &str {
        &self.profile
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
    fn expected_image_digest(&self) -> Option<&str> {
        None
    }
    fn expected_profile(&self) -> Option<&str> {
        None
    }
    fn boot_guest(
        &mut self,
        operation_id: &str,
        profile: &str,
        image_digest: &str,
    ) -> Result<String, PluginError>;
    /// Reconcile an uncertain guest create by observing `operation_id`.
    fn reconcile_create(&mut self, _operation_id: &str) -> Result<Option<String>, PluginError> {
        Ok(None)
    }
    fn exec_guest(
        &mut self,
        guest_id: &str,
        command_id: &str,
        argv: &[String],
        timeout_seconds: u32,
    ) -> Result<LocalVmExecOutput, PluginError>;
    fn dispose_guest(&mut self, guest_id: &str) -> Result<(), PluginError>;
}

/// Guest command and drain transport composed alongside `LocalVmSession<H>`
/// when executing inside a VM created and destroyed via `tixology-agent-localvm`.
pub trait LocalVmGuestExec {
    fn exec_guest(
        &mut self,
        guest_id: &str,
        command_id: &str,
        argv: &[String],
        timeout_seconds: u32,
    ) -> Result<LocalVmExecOutput, PluginError>;
    /// Drain the guest before `agent-localvm` disposal checks `guest.drained`.
    fn drain_guest(&mut self, _guest_id: &str, _timeout_seconds: u32) -> Result<(), PluginError> {
        Ok(())
    }
}

fn system_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Real `LocalVmExecBackend` routing guest lifecycle (`prepare`/`create`/
/// `observe`/`drain`/`destroy`) directly through `LocalVmSession<H>`
/// (`tixology-agent-localvm::LocalVm<H>` + `tixology-agent-provider::Adapter`).
pub struct LocalVmSessionBackend<H: Hypervisor, E: LocalVmGuestExec> {
    session: LocalVmSession<H>,
    guest_exec: E,
    project: String,
    host_key: String,
    generation: u64,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    boot_timeout: Duration,
    prepared: bool,
    guests: BTreeMap<String, (Fence, Resource)>,
    pending_ops: BTreeMap<String, Fence>,
    op_to_guest: BTreeMap<String, String>,
}

impl<H: Hypervisor, E: LocalVmGuestExec> LocalVmSessionBackend<H, E> {
    pub fn new(
        session: LocalVmSession<H>,
        guest_exec: E,
        project: String,
        host_key: String,
        generation: u64,
    ) -> Self {
        Self::with_clock(
            session,
            guest_exec,
            project,
            host_key,
            generation,
            Arc::new(system_now_ms),
        )
    }

    pub fn with_clock(
        session: LocalVmSession<H>,
        guest_exec: E,
        project: String,
        host_key: String,
        generation: u64,
        clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    ) -> Self {
        Self {
            session,
            guest_exec,
            project,
            host_key,
            generation,
            clock,
            boot_timeout: Duration::from_secs(60),
            prepared: false,
            guests: BTreeMap::new(),
            pending_ops: BTreeMap::new(),
            op_to_guest: BTreeMap::new(),
        }
    }

    /// Configure the per-create boot timeout passed to `agent-localvm`.
    pub fn with_boot_timeout(mut self, timeout: Duration) -> Self {
        self.boot_timeout = timeout;
        self
    }

    pub fn session(&self) -> &LocalVmSession<H> {
        &self.session
    }

    pub fn active_count(&self) -> usize {
        self.guests.len()
    }

    fn now_ms(&self) -> u64 {
        (self.clock)()
    }

    fn make_fence(&self, operation_id: &str) -> Fence {
        let token: [u8; 32] = Sha256::new()
            .chain_update(b"tixology/localvm/fence/v1\0")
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

impl<H: Hypervisor, E: LocalVmGuestExec> LocalVmExecBackend for LocalVmSessionBackend<H, E> {
    fn expected_image_digest(&self) -> Option<&str> {
        Some(self.session.image_digest())
    }

    fn expected_profile(&self) -> Option<&str> {
        Some(self.session.profile())
    }

    fn boot_guest(
        &mut self,
        operation_id: &str,
        profile: &str,
        image_digest: &str,
    ) -> Result<String, PluginError> {
        if profile != self.session.profile() {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "profile_mismatch",
                "requested localvm profile does not match bound session definition",
            ));
        }
        if image_digest != self.session.image_digest() {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "image_digest_mismatch",
                "requested localvm image_digest does not match bound session definition",
            ));
        }
        if !self.prepared {
            self.session.prepare()?;
            self.prepared = true;
        }
        let fence = self.make_fence(operation_id);
        let req = EffectRequest {
            fence: fence.clone(),
            effect: Effect::Create { units: 1 },
            operation: operation_id.to_owned(),
            resource: None,
            inspection: None,
            now_ms: self.now_ms(),
            timeout: self.boot_timeout,
        };
        if !self.session.accepts(&req) {
            return Err(PluginError::new(
                PluginErrorKind::PreflightFailed,
                "localvm_request_rejected",
                "agent-localvm session rejected create EffectRequest",
            ));
        }
        self.pending_ops
            .insert(operation_id.to_owned(), fence.clone());
        let Some(obs) = self.session.apply(&req) else {
            return Err(PluginError::retryable(
                PluginErrorKind::Timeout,
                "localvm_create_failed",
                "agent-localvm hypervisor did not return a create observation",
            ));
        };
        let resource = match obs.presence {
            tixology_agent_provider::Presence::Present(r)
            | tixology_agent_provider::Presence::Drained(r) => r,
            tixology_agent_provider::Presence::Absent => {
                self.pending_ops.remove(operation_id);
                return Err(PluginError::new(
                    PluginErrorKind::Lifecycle,
                    "localvm_create_missing_resource",
                    "agent-localvm observation did not include a guest resource",
                ));
            }
        };
        let id = resource.id.clone();
        self.pending_ops.remove(operation_id);
        self.op_to_guest.insert(operation_id.to_owned(), id.clone());
        self.guests.insert(id.clone(), (fence, resource));
        Ok(id)
    }

    fn reconcile_create(&mut self, operation_id: &str) -> Result<Option<String>, PluginError> {
        // Return any already-tracked orphan guest directly so retries after a
        // failed dispose do not depend on agent-localvm's boot_ready create lookup.
        if let Some(known_id) = self.op_to_guest.get(operation_id)
            && self.guests.contains_key(known_id)
        {
            return Ok(Some(known_id.clone()));
        }
        let fence = self
            .pending_ops
            .get(operation_id)
            .cloned()
            .unwrap_or_else(|| self.make_fence(operation_id));
        let req = EffectRequest {
            fence: fence.clone(),
            effect: Effect::Create { units: 1 },
            operation: operation_id.to_owned(),
            resource: None,
            inspection: None,
            now_ms: self.now_ms(),
            timeout: self.boot_timeout,
        };
        let Some(obs) = self.session.observe(&req) else {
            return Err(PluginError::new(
                PluginErrorKind::Lifecycle,
                "localvm_reconcile_failed",
                "agent-localvm observe did not return a definitive state",
            ));
        };
        match obs.presence {
            tixology_agent_provider::Presence::Present(r)
            | tixology_agent_provider::Presence::Drained(r) => {
                let id = r.id.clone();
                self.pending_ops.remove(operation_id);
                self.op_to_guest.insert(operation_id.to_owned(), id.clone());
                self.guests.insert(id.clone(), (fence, r));
                Ok(Some(id))
            }
            tixology_agent_provider::Presence::Absent => {
                self.pending_ops.remove(operation_id);
                Ok(None)
            }
        }
    }

    fn exec_guest(
        &mut self,
        guest_id: &str,
        command_id: &str,
        argv: &[String],
        timeout_seconds: u32,
    ) -> Result<LocalVmExecOutput, PluginError> {
        if !self.guests.contains_key(guest_id) {
            return Err(PluginError::new(
                PluginErrorKind::NotFound,
                "guest_not_found",
                "local VM guest is not active",
            ));
        }
        self.guest_exec
            .exec_guest(guest_id, command_id, argv, timeout_seconds)
    }

    fn dispose_guest(&mut self, guest_id: &str) -> Result<(), PluginError> {
        let Some((fence, resource)) = self.guests.get(guest_id).cloned() else {
            return Err(PluginError::new(
                PluginErrorKind::NotFound,
                "guest_not_found",
                "local VM guest is not active",
            ));
        };
        // Attempt drain, but still invoke agent-localvm Destroy even if drain
        // failed so an already-gone guest (e.g., lost delete reply) reconciles cleanly.
        let drain_err = self.guest_exec.drain_guest(guest_id, 30).err();
        let op = format!("dispose-{guest_id}");
        let req = EffectRequest {
            fence,
            effect: Effect::Destroy,
            operation: op,
            resource: Some(resource),
            inspection: None,
            now_ms: self.now_ms(),
            timeout: Duration::from_secs(5),
        };
        if !self.session.accepts(&req) {
            return Err(drain_err.unwrap_or_else(|| {
                PluginError::new(
                    PluginErrorKind::Lifecycle,
                    "localvm_dispose_rejected",
                    "agent-localvm session rejected destroy EffectRequest",
                )
            }));
        }
        let obs = match self.session.apply(&req) {
            Some(obs) => obs,
            None => {
                return Err(drain_err.unwrap_or_else(|| {
                    PluginError::new(
                        PluginErrorKind::Lifecycle,
                        "localvm_dispose_failed",
                        "agent-localvm hypervisor did not confirm guest disposal",
                    )
                }));
            }
        };
        if obs.presence != tixology_agent_provider::Presence::Absent {
            return Err(drain_err.unwrap_or_else(|| {
                PluginError::retryable(
                    PluginErrorKind::Lifecycle,
                    "localvm_dispose_pending",
                    "agent-localvm guest is not yet confirmed absent",
                )
            }));
        }
        self.guests.remove(guest_id);
        self.op_to_guest.retain(|_, gid| gid != guest_id);
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct MockLocalVmExecBackend {
    guests: BTreeSet<String>,
    pub disposed: Vec<String>,
    pub exec_timeouts: Vec<u32>,
    pub exec_calls: Vec<(String, String, Vec<String>)>,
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
        timeout_seconds: u32,
    ) -> Result<LocalVmExecOutput, PluginError> {
        if !self.guests.contains(guest_id) {
            return Err(PluginError::new(
                PluginErrorKind::NotFound,
                "guest_not_found",
                "local VM guest is not active",
            ));
        }
        self.exec_timeouts.push(timeout_seconds);
        self.exec_calls
            .push((guest_id.to_owned(), command_id.to_owned(), argv.to_vec()));
        let exit_code = if argv.first().map(String::as_str) == Some("false") {
            1
        } else {
            0
        };
        Ok(LocalVmExecOutput {
            exit_code,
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

#[derive(Clone)]
struct ActiveGuest {
    handle: SandboxHandle,
    guest_id: String,
    image_digest: String,
    profile: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum UncertainCreateReason {
    /// A timed-out create whose reconcile was inconclusive; if a later retry
    /// matches the exact revision, image digest, and profile, adopt it instead
    /// of destroying it.
    TimeoutAdoptable {
        revision: u64,
        image_digest: String,
        profile: String,
    },
    /// A malformed ID or failed cleanup that must always be disposed.
    MustDispose,
}

#[derive(Clone)]
struct ApprovedState {
    revision: u64,
    profile: String,
    config_digest: String,
    available_secrets: BTreeSet<String>,
    granted_permissions: PluginPermissions,
}

pub struct LocalVmPlugin<B: LocalVmExecBackend> {
    manifest: PluginManifest,
    config: LocalVmResolvedConfig,
    backend: B,
    health: HealthState,
    approved: RefCell<Option<ApprovedState>>,
    pending_fault: ConformanceFault,
    effects: usize,
    handles: BTreeMap<String, ActiveGuest>,
    uncertain_creates: BTreeMap<String, UncertainCreateReason>,
    exec_cache: BTreeMap<(String, String), (Vec<String>, ExecReceipt)>,
    unknown_execs: BTreeSet<(String, String)>,
    config_digest: String,
    release_egress_allowlist: Vec<String>,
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
            approved: RefCell::new(None),
            pending_fault: ConformanceFault::None,
            effects: 0,
            handles: BTreeMap::new(),
            uncertain_creates: BTreeMap::new(),
            exec_cache: BTreeMap::new(),
            unknown_execs: BTreeSet::new(),
            config_digest,
            release_egress_allowlist: Vec::new(),
        })
    }

    /// Attach an explicit origin-only egress allowlist required when preparing
    /// guests under the `"release"` profile (AAF-04).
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
        let (cfg_digest, profile) = match self.approved.borrow().as_ref() {
            Some(ap) => (ap.config_digest.clone(), ap.profile.clone()),
            None => (self.config_digest.clone(), self.config.profile.clone()),
        };
        let mut invocation_metadata = BTreeMap::new();
        invocation_metadata.insert("profile".to_owned(), Value::String(profile));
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
                "localvm hypervisor disconnected",
            )),
            ConformanceFault::TimeoutNext => Err(PluginError::retryable(
                PluginErrorKind::Timeout,
                "timeout",
                "localvm operation timed out",
            )),
        }
    }

    fn require_approved(&self, revision: u64) -> Result<ApprovedState, PluginError> {
        let approved = self.approved.borrow().clone().ok_or_else(|| {
            PluginError::new(
                PluginErrorKind::PreflightFailed,
                "preflight_required",
                "localvm plugin requires preflight before lifecycle operations",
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

        let approved_profile = ctx
            .config
            .values
            .get("profile")
            .and_then(Value::as_str)
            .unwrap_or(&self.config.profile)
            .to_owned();
        let config_digest = hex::encode(Sha256::digest(
            serde_json::to_vec(&ctx.config.values).unwrap_or_default(),
        ));
        *self.approved.borrow_mut() = Some(ApprovedState {
            revision: ctx.expected_revision,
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
                message: "localvm configuration validated".to_owned(),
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
                    active.guest_id.clone(),
                )
            })
            .collect();
        let mut errors = Vec::new();
        for (op_id, handle_id, gid) in entries {
            match self.backend.dispose_guest(&gid) {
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
        let uncertain: Vec<String> = self.uncertain_creates.keys().cloned().collect();
        for op_id in uncertain {
            match self.backend.reconcile_create(&op_id) {
                Ok(Some(gid)) => match self.backend.dispose_guest(&gid) {
                    Ok(()) => {
                        self.uncertain_creates.remove(&op_id);
                    }
                    Err(err) => {
                        self.uncertain_creates
                            .insert(op_id.clone(), UncertainCreateReason::MustDispose);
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
                    "failed to dispose {} guest(s): {}",
                    errors.len(),
                    errors.join("; ")
                ),
            ))
        }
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
        let approved = self.require_approved(spec.revision)?;

        if !is_valid_profile_id(&spec.profile) {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_localvm_profile",
                "localvm profile name is invalid",
            ));
        }
        if spec.profile != approved.profile {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "profile_mismatch",
                "localvm profile does not match centrally configured profile",
            ));
        }
        if !is_valid_pinned_image_digest(&spec.image_digest) {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_image_digest",
                "localvm image_digest must be a valid sha256:<64-hex> digest",
            ));
        }
        if spec.profile == "release"
            && (self.release_egress_allowlist.is_empty()
                || !self
                    .release_egress_allowlist
                    .iter()
                    .all(|o| tixology_config_core::validate::is_valid_release_egress_origin(o)))
        {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_release_egress_allowlist",
                "release-agent localvm prepare requires valid origin-only egress_allowlist entries",
            ));
        }
        if let Some(expected_img) = self.backend.expected_image_digest()
            && spec.image_digest != expected_img
        {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "image_digest_mismatch",
                "requested localvm image_digest does not match bound session definition",
            ));
        }
        if let Some(expected_prof) = self.backend.expected_profile()
            && spec.profile != expected_prof
        {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "profile_mismatch",
                "requested localvm profile does not match bound session definition",
            ));
        }
        if !permissions_within(&spec.requested_permissions, &self.manifest.permissions)
            || !permissions_within(&spec.requested_permissions, &approved.granted_permissions)
        {
            return Err(PluginError::new(
                PluginErrorKind::PermissionDenied,
                "permission_denied",
                "requested localvm permissions exceed manifest or granted permissions",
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
            if !approved.available_secrets.contains(sr.as_str()) {
                return Err(PluginError::new(
                    PluginErrorKind::MissingSecretRef,
                    "missing_secret_ref",
                    "requested localvm secret reference is unavailable",
                ));
            }
        }

        self.take_fault()?;

        if let Some(existing) = self.handles.get(&spec.operation_id) {
            if existing.handle.revision != spec.revision {
                return Err(PluginError::new(
                    PluginErrorKind::StaleRevision,
                    "stale_revision",
                    "existing localvm guest for operation_id was created at a different revision",
                ));
            }
            if existing.image_digest != spec.image_digest || existing.profile != spec.profile {
                return Err(PluginError::new(
                    PluginErrorKind::InvalidConfig,
                    "sandbox_spec_mismatch",
                    "existing localvm guest for operation_id does not match requested image or profile",
                ));
            }
            let mut replayed = existing.handle.clone();
            replayed.replayed = true;
            return Ok(replayed);
        }

        if let Some(reason) = self.uncertain_creates.get(&spec.operation_id).cloned() {
            match self.backend.reconcile_create(&spec.operation_id) {
                Ok(Some(gid)) => {
                    let can_adopt = matches!(
                        &reason,
                        UncertainCreateReason::TimeoutAdoptable {
                            revision,
                            image_digest,
                            profile,
                        } if *revision == spec.revision
                            && *image_digest == spec.image_digest
                            && *profile == spec.profile
                    ) && is_valid_backend_id(&gid);
                    if can_adopt {
                        self.uncertain_creates.remove(&spec.operation_id);
                        let handle = SandboxHandle {
                            handle_id: format!("vm-{gid}"),
                            operation_id: spec.operation_id.clone(),
                            plugin_id: self.manifest.id.clone(),
                            revision: spec.revision,
                            replayed: false,
                        };
                        self.handles.insert(
                            spec.operation_id.clone(),
                            ActiveGuest {
                                handle: handle.clone(),
                                guest_id: gid,
                                image_digest: spec.image_digest.clone(),
                                profile: spec.profile.clone(),
                            },
                        );
                        self.effects += 1;
                        return Ok(handle);
                    }
                    if self.backend.dispose_guest(&gid).is_ok() {
                        self.uncertain_creates.remove(&spec.operation_id);
                    } else {
                        self.uncertain_creates.insert(
                            spec.operation_id.clone(),
                            UncertainCreateReason::MustDispose,
                        );
                        return Err(PluginError::new(
                            PluginErrorKind::Lifecycle,
                            "create_outcome_unknown",
                            "orphaned guest from prior failed create could not be disposed",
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

        let guest_id = match self.backend.boot_guest(
            &spec.operation_id,
            &approved.profile,
            &spec.image_digest,
        ) {
            Ok(gid) => gid,
            Err(orig_err) => {
                if orig_err.retryable || orig_err.kind == PluginErrorKind::Timeout {
                    match self.backend.reconcile_create(&spec.operation_id) {
                        Ok(Some(gid)) => {
                            if orig_err.kind == PluginErrorKind::Timeout
                                && is_valid_backend_id(&gid)
                            {
                                // Slow boot completed after create timed out: adopt the
                                // matching ready guest instead of destroying it.
                                gid
                            } else if self.backend.dispose_guest(&gid).is_err() {
                                self.uncertain_creates.insert(
                                    spec.operation_id.clone(),
                                    UncertainCreateReason::MustDispose,
                                );
                                return Err(PluginError::new(
                                    PluginErrorKind::Lifecycle,
                                    "create_outcome_unknown",
                                    "timed-out create booted a guest that could not be disposed",
                                ));
                            } else {
                                return Err(orig_err);
                            }
                        }
                        Ok(None) => return Err(orig_err),
                        Err(_) => {
                            let reason = if orig_err.kind == PluginErrorKind::Timeout {
                                UncertainCreateReason::TimeoutAdoptable {
                                    revision: spec.revision,
                                    image_digest: spec.image_digest.clone(),
                                    profile: spec.profile.clone(),
                                }
                            } else {
                                UncertainCreateReason::MustDispose
                            };
                            self.uncertain_creates
                                .insert(spec.operation_id.clone(), reason);
                            return Err(PluginError::new(
                                PluginErrorKind::Lifecycle,
                                "create_outcome_unknown",
                                "timed-out create could not be reconciled; guest state is unknown",
                            ));
                        }
                    }
                } else {
                    return Err(orig_err);
                }
            }
        };
        if !is_valid_backend_id(&guest_id) {
            if let Err(cleanup_err) = self.backend.dispose_guest(&guest_id) {
                self.uncertain_creates.insert(
                    spec.operation_id.clone(),
                    UncertainCreateReason::MustDispose,
                );
                return Err(PluginError::new(
                    PluginErrorKind::Lifecycle,
                    "invalid_guest_id_leak",
                    format!(
                        "backend returned a malformed guest ID and cleanup failed: {}",
                        cleanup_err.code
                    ),
                ));
            }
            return Err(PluginError::new(
                PluginErrorKind::Lifecycle,
                "invalid_guest_id",
                "backend returned a malformed or too-short guest ID",
            ));
        }
        let handle = SandboxHandle {
            handle_id: format!("vm-{guest_id}"),
            operation_id: spec.operation_id.clone(),
            plugin_id: self.manifest.id.clone(),
            revision: spec.revision,
            replayed: false,
        };
        self.handles.insert(
            spec.operation_id.clone(),
            ActiveGuest {
                handle: handle.clone(),
                guest_id,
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
                "command revision does not match approved localvm revision",
            ));
        }
        if cmd.timeout_seconds == 0 {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_timeout",
                "command timeout_seconds must be greater than zero",
            ));
        }
        let guest_id = self
            .handles
            .get(&handle.operation_id)
            .filter(|a| a.handle.handle_id == handle.handle_id)
            .map(|a| a.guest_id.clone())
            .ok_or_else(|| {
                PluginError::new(
                    PluginErrorKind::NotFound,
                    "invalid_sandbox_handle",
                    "localvm handle is unknown or already disposed",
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
                    "command_id was already executed in this guest with different argv",
                ));
            }
            let mut replayed = existing.clone();
            replayed.replayed = true;
            return Ok(replayed);
        }
        let output = match self.backend.exec_guest(
            &guest_id,
            &cmd.command_id,
            &cmd.argv,
            cmd.timeout_seconds,
        ) {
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
                "localvm plugin requires preflight before teardown",
            ));
        }
        let (existing_handle, guest_id) = match self.handles.get(&handle.operation_id) {
            Some(active) => (active.handle.clone(), active.guest_id.clone()),
            None => {
                return Err(PluginError::new(
                    PluginErrorKind::NotFound,
                    "invalid_sandbox_handle",
                    "localvm handle is unknown or already disposed",
                ));
            }
        };
        if existing_handle.handle_id != handle.handle_id {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "sandbox_handle_mismatch",
                "localvm handle ID does not match active operation",
            ));
        }
        if handle.revision != existing_handle.revision {
            return Err(PluginError::new(
                PluginErrorKind::StaleRevision,
                "stale_revision",
                "teardown handle revision does not match the handle's recorded revision",
            ));
        }
        self.backend.dispose_guest(&guest_id)?;
        self.handles.remove(&handle.operation_id);
        self.exec_cache
            .retain(|(hid, _), _| hid != &handle.handle_id);
        self.unknown_execs
            .retain(|(hid, _)| hid != &handle.handle_id);
        Ok(())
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
        self.handles.len() + self.uncertain_creates.len()
    }
}

/// Validate a LocalVM workload definition for Isolated Release Agent execution (AAF-04).
///
/// Requires a non-empty validated origin-only egress allowlist, an isolated or
/// disconnected guest network segment, and rejects mounts exposing sensitive
/// host state (`.git`, `.ssh`, `.gnupg`, `.codex`, keychains, or shared worktrees).
pub fn validate_release_agent_localvm_isolation(
    params: &LocalVmWorkloadParams,
    egress_allowlist: &[String],
) -> Result<(), PluginError> {
    if egress_allowlist.is_empty()
        || !egress_allowlist
            .iter()
            .all(|o| tixology_config_core::validate::is_valid_release_egress_origin(o))
    {
        return Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_release_egress_allowlist",
            "release-agent localvm requires valid origin-only egress_allowlist entries",
        ));
    }
    match &params.network {
        Network::Disconnected => {}
        Network::Isolated { segment } => {
            if segment.trim().is_empty() {
                return Err(PluginError::new(
                    PluginErrorKind::InvalidConfig,
                    "invalid_release_network",
                    "release-agent localvm isolated segment name must not be empty",
                ));
            }
        }
        Network::TrustedNat => {
            return Err(PluginError::new(
                PluginErrorKind::PermissionDenied,
                "unisolated_release_network",
                "release-agent localvm must use Disconnected or Isolated network, not TrustedNat",
            ));
        }
    }
    const RELEASE_MOUNT_PREFIX: &str = "/mnt/tix/release-inputs/";
    const FORBIDDEN_MOUNT_TOKENS: &[&str] = &[
        ".aws",
        ".config",
        ".netrc",
        "docker.sock",
        ".git",
        ".ssh",
        ".gnupg",
        ".codex",
        ".kube",
        ".npmrc",
        "keychain",
        "worktree",
        "build-pool",
        "credentials",
    ];
    for mount in &params.mounts {
        if mount.sha256 == [0u8; 32] {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_release_mount_digest",
                "release-agent localvm mount requires a non-zero sha256 pin",
            ));
        }
        let src_raw = mount.source.as_str();
        let tgt_raw = mount.target.as_str();
        let invalid_chars = |s: &str| {
            s.is_empty()
                || s.contains('\0')
                || s.chars().any(|c| c.is_control() || c.is_whitespace())
        };
        if invalid_chars(src_raw) || invalid_chars(tgt_raw) {
            return Err(PluginError::new(
                PluginErrorKind::PermissionDenied,
                "forbidden_release_mount",
                "release-agent localvm mount path is empty or contains invalid characters",
            ));
        }
        let Some(rel_target) = tgt_raw.strip_prefix(RELEASE_MOUNT_PREFIX) else {
            return Err(PluginError::new(
                PluginErrorKind::PermissionDenied,
                "forbidden_release_mount",
                "release-agent localvm mount target must be under /mnt/tix/release-inputs/",
            ));
        };
        if rel_target.is_empty()
            || rel_target.contains("//")
            || rel_target.ends_with('/')
            || src_raw.contains("..")
            || tgt_raw.contains("..")
            || src_raw
                .split('/')
                .any(|seg| seg.is_empty() || seg == "." || seg == ".." || seg.starts_with('.'))
            || rel_target
                .split('/')
                .any(|seg| seg.is_empty() || seg == "." || seg == ".." || seg.starts_with('.'))
        {
            return Err(PluginError::new(
                PluginErrorKind::PermissionDenied,
                "forbidden_release_mount",
                "release-agent localvm mount must not use traversal, dotfiles, or empty segments",
            ));
        }
        let src = src_raw.to_ascii_lowercase();
        let tgt = tgt_raw.to_ascii_lowercase();
        if FORBIDDEN_MOUNT_TOKENS
            .iter()
            .any(|tok| src.contains(tok) || tgt.contains(tok))
        {
            return Err(PluginError::new(
                PluginErrorKind::PermissionDenied,
                "forbidden_release_mount",
                "release-agent localvm mount must not expose host VCS, credential, or builder directories",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod release_agent_tests {
    use super::*;

    fn sample_params(network: Network, mounts: Vec<Mount>) -> LocalVmWorkloadParams {
        LocalVmWorkloadParams {
            host: "release-host-1".into(),
            image: PathBuf::from("/var/lib/tix/release.img"),
            image_sha256: [0x11; 32],
            export_root: None,
            mounts,
            network,
            disk_mib: 4096,
            memory_mib: 2048,
            vcpus: 2,
            capabilities: BTreeSet::new(),
            cost: 1,
            max_cost: 10,
            max_concurrency: 1,
            provision_until_ms: 10_000,
            guest_expiry_ms: 20_000,
        }
    }

    #[test]
    fn release_agent_localvm_isolation_enforces_network_and_mount_hygiene() {
        let allow = vec!["https://api.github.com".to_owned()];
        let isolated = sample_params(
            Network::Isolated {
                segment: "tix-release-egress".into(),
            },
            vec![Mount {
                source: "release-manifest.json".into(),
                target: "/mnt/tix/release-inputs/release-manifest.json".into(),
                sha256: [0x22; 32],
            }],
        );
        assert!(validate_release_agent_localvm_isolation(&isolated, &allow).is_ok());

        let disc = sample_params(Network::Disconnected, vec![]);
        assert!(validate_release_agent_localvm_isolation(&disc, &allow).is_ok());

        let nat = sample_params(Network::TrustedNat, vec![]);
        assert!(validate_release_agent_localvm_isolation(&nat, &allow).is_err());

        for bad_src in [
            ".ssh-config",
            ".aws",
            ".config",
            ".netrc",
            "docker.sock",
            ".kube",
            ".npmrc",
            "credentials.json",
            "builder-worktree.tar",
            "id.keychain",
            "repo.git",
            "../escape",
            ".hidden",
        ] {
            let bad = sample_params(
                Network::Disconnected,
                vec![Mount {
                    source: bad_src.into(),
                    target: "/mnt/tix/release-inputs/in".into(),
                    sha256: [0x33; 32],
                }],
            );
            assert!(
                validate_release_agent_localvm_isolation(&bad, &allow).is_err(),
                "expected rejection for mount source {bad_src}"
            );
        }

        // Reject targets outside the strict allowlist prefix and zero sha256 pins.
        let outside = sample_params(
            Network::Disconnected,
            vec![Mount {
                source: "release-manifest.json".into(),
                target: "/mnt/tix/release-manifest.json".into(),
                sha256: [0x22; 32],
            }],
        );
        assert!(validate_release_agent_localvm_isolation(&outside, &allow).is_err());

        let zero_pin = sample_params(
            Network::Disconnected,
            vec![Mount {
                source: "release-manifest.json".into(),
                target: "/mnt/tix/release-inputs/release-manifest.json".into(),
                sha256: [0u8; 32],
            }],
        );
        assert!(validate_release_agent_localvm_isolation(&zero_pin, &allow).is_err());

        assert!(validate_release_agent_localvm_isolation(&disc, &[]).is_err());
    }
}
