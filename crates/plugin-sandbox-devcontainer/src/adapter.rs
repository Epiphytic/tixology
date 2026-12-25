//! DevContainer/Podman `SandboxPlugin` adapter composing `PodmanBackend`,
//! `tixology-plugin-sdk`, and `tixology-config-core`.

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
};

use serde_json::Value;
use sha2::{Digest, Sha256};
use tixology_config_core::validate::{has_errors, validate_secret_ref};
use tixology_plugin_sdk::{
    CommandSpec, ConformanceFault, ConformanceHooks, ExecReceipt, HealthState, HealthStatus,
    PluginConfig, PluginError, PluginErrorKind, PluginManifest, PluginPermissions, PreflightCheck,
    PreflightContext, PreflightReport, ProviderEvidence, SandboxHandle, SandboxPlugin, SandboxSpec,
    TixPlugin,
    manifest::NetworkPermission,
    validate::{secret_ref_within_scope, validate_plugin_config},
};

use crate::{
    config::{
        DevcontainerResolvedConfig, network_mode_allowed_for_permission,
        validate_devcontainer_fields, validate_resource_limits,
    },
    launch::{MockPodmanBackend, PodmanBackend, SystemPodmanBackend, build_container_run_argv},
};

#[derive(Clone)]
struct ActiveSandbox {
    handle: SandboxHandle,
    container_id: String,
    image_digest: String,
    profile: String,
}

#[derive(Clone)]
struct ApprovedState {
    revision: u64,
    config: DevcontainerResolvedConfig,
    config_digest: String,
    available_secrets: BTreeSet<String>,
    granted_permissions: PluginPermissions,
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

fn is_valid_profile_name(profile: &str) -> bool {
    let bytes = profile.as_bytes();
    (1..=63).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'.' | b'_' | b'-'))
}

fn is_valid_backend_id(id: &str) -> bool {
    id.len() >= 16 && id.bytes().all(|b| b.is_ascii_alphanumeric())
}

pub struct DevcontainerPlugin<B: PodmanBackend> {
    manifest: PluginManifest,
    config: DevcontainerResolvedConfig,
    backend: B,
    health: HealthState,
    approved: RefCell<Option<ApprovedState>>,
    pending_fault: ConformanceFault,
    effects: usize,
    handles: BTreeMap<String, ActiveSandbox>,
    uncertain_creates: BTreeSet<String>,
    exec_cache: BTreeMap<(String, String), (Vec<String>, ExecReceipt)>,
    unknown_execs: BTreeSet<(String, String)>,
    config_digest: String,
    release_egress_allowlist: Vec<String>,
}

impl DevcontainerPlugin<SystemPodmanBackend> {
    pub fn with_system_podman(resolved: DevcontainerResolvedConfig) -> Result<Self, PluginError> {
        Self::new(resolved, SystemPodmanBackend::default())
    }
}

impl DevcontainerPlugin<MockPodmanBackend> {
    pub fn with_mock_backend(resolved: DevcontainerResolvedConfig) -> Result<Self, PluginError> {
        Self::new(resolved, MockPodmanBackend::default())
    }
}

impl<B: PodmanBackend> DevcontainerPlugin<B> {
    pub fn new(resolved: DevcontainerResolvedConfig, backend: B) -> Result<Self, PluginError> {
        let manifest = crate::manifest();
        let cfg = resolved.to_plugin_config(0, manifest.permissions.clone());
        let diags = validate_plugin_config(&manifest, &cfg);
        if has_errors(&diags) {
            return Err(PluginError::with_diagnostics(
                PluginErrorKind::InvalidConfig,
                "invalid_config",
                "devcontainer plugin configuration failed manifest validation",
                diags,
            ));
        }
        validate_devcontainer_fields(&cfg.values)?;
        let config_digest = compute_config_digest(&cfg);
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
    /// containers under the `"release"` profile (AAF-04).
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
        let (cfg_digest, image_digest, mem, pids) = match self.approved.borrow().as_ref() {
            Some(ap) => (
                ap.config_digest.clone(),
                ap.config.image_digest.clone(),
                ap.config.memory.clone(),
                ap.config.pids_limit,
            ),
            None => (
                self.config_digest.clone(),
                self.config.image_digest.clone(),
                self.config.memory.clone(),
                self.config.pids_limit,
            ),
        };
        let mut invocation_metadata = BTreeMap::new();
        invocation_metadata.insert("image_digest".to_owned(), Value::String(image_digest));
        if let Some(mem) = mem {
            invocation_metadata.insert("memory".to_owned(), Value::String(mem));
        }
        if let Some(pids) = pids {
            invocation_metadata.insert("pids_limit".to_owned(), Value::Number(pids.into()));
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
                "Podman connection disconnected",
            )),
            ConformanceFault::TimeoutNext => Err(PluginError::retryable(
                PluginErrorKind::Timeout,
                "timeout",
                "Podman operation timed out",
            )),
        }
    }

    fn require_approved(&self, revision: u64) -> Result<ApprovedState, PluginError> {
        let approved = self.approved.borrow().clone().ok_or_else(|| {
            PluginError::new(
                PluginErrorKind::PreflightFailed,
                "preflight_required",
                "devcontainer plugin requires preflight before lifecycle operations",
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

fn compute_config_digest(config: &PluginConfig) -> String {
    let bytes = serde_json::to_vec(&config.values).unwrap_or_default();
    hex::encode(Sha256::digest(&bytes))
}

impl<B: PodmanBackend> TixPlugin for DevcontainerPlugin<B> {
    fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }

    fn validate_config(&self, config: &PluginConfig) -> Result<(), PluginError> {
        let diags = validate_plugin_config(&self.manifest, config);
        if has_errors(&diags) {
            return Err(PluginError::with_diagnostics(
                PluginErrorKind::InvalidConfig,
                "invalid_config",
                "devcontainer plugin configuration failed validation",
                diags,
            ));
        }
        validate_devcontainer_fields(&config.values)
    }

    fn preflight(&self, ctx: &PreflightContext) -> Result<PreflightReport, PluginError> {
        if ctx.config.revision != ctx.expected_revision {
            return Err(PluginError::new(
                PluginErrorKind::StaleRevision,
                "stale_revision",
                "devcontainer configuration revision does not match expected revision",
            ));
        }
        if !self.manifest.platforms.contains(&ctx.platform) {
            return Err(PluginError::new(
                PluginErrorKind::PreflightFailed,
                "unsupported_platform",
                "devcontainer plugin does not support requested platform",
            ));
        }
        let mut perm_cfg = ctx.config.clone();
        perm_cfg.granted_permissions = ctx.granted_permissions.clone();
        let perm_diags = validate_plugin_config(&self.manifest, &perm_cfg);
        if perm_diags.iter().any(|d| d.code == "permission_denied") {
            return Err(PluginError::new(
                PluginErrorKind::PermissionDenied,
                "permission_denied",
                "granted permissions do not satisfy devcontainer plugin requirements",
            ));
        }
        self.validate_config(&perm_cfg)?;

        let approved_cfg = DevcontainerResolvedConfig {
            image_digest: ctx
                .config
                .values
                .get("image_digest")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| self.config.image_digest.clone()),
            network: ctx
                .config
                .values
                .get("network")
                .and_then(Value::as_str)
                .map(str::to_owned),
            memory: ctx
                .config
                .values
                .get("memory")
                .and_then(Value::as_str)
                .map(str::to_owned),
            cpus: ctx.config.values.get("cpus").and_then(Value::as_f64),
            pids_limit: ctx
                .config
                .values
                .get("pids_limit")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok()),
            profile: self.config.profile.clone(),
        };
        validate_resource_limits(&approved_cfg)?;
        if let Some(net) = &approved_cfg.network
            && !network_mode_allowed_for_permission(net, ctx.granted_permissions.network)
        {
            return Err(PluginError::new(
                PluginErrorKind::PermissionDenied,
                "network_permission_exceeded",
                "configured devcontainer network mode exceeds granted network permission",
            ));
        }
        let digest = compute_config_digest(&ctx.config);
        *self.approved.borrow_mut() = Some(ApprovedState {
            revision: ctx.expected_revision,
            config: approved_cfg,
            config_digest: digest,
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
                message: "devcontainer configuration validated".to_owned(),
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
                    active.container_id.clone(),
                )
            })
            .collect();
        let mut errors = Vec::new();
        for (op_id, handle_id, cid) in entries {
            match self.backend.remove_container(&cid) {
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
                Ok(Some(cid)) => match self.backend.remove_container(&cid) {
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
                    "failed to remove {} container(s): {}",
                    errors.len(),
                    errors.join("; ")
                ),
            ))
        }
    }
}

impl<B: PodmanBackend> SandboxPlugin for DevcontainerPlugin<B> {
    fn prepare(&mut self, spec: &SandboxSpec) -> Result<SandboxHandle, PluginError> {
        if self.health == HealthState::Stopped {
            return Err(PluginError::new(
                PluginErrorKind::Lifecycle,
                "plugin_stopped",
                "devcontainer plugin is stopped",
            ));
        }
        let approved = self.require_approved(spec.revision)?;

        if !is_valid_profile_name(&spec.profile) {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_profile",
                "sandbox profile name is invalid",
            ));
        }
        let expected_profile = approved.config.profile.as_deref().unwrap_or("default");
        if spec.profile != expected_profile {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "profile_mismatch",
                "sandbox profile does not match centrally configured profile",
            ));
        }
        if spec.profile == "release" {
            crate::config::validate_release_agent_devcontainer_profile(
                &approved.config,
                &self.release_egress_allowlist,
            )?;
        }
        if spec.image_digest == "sha256:placeholder" {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "placeholder_image_digest",
                "devcontainer image_digest must not be sha256:placeholder at launch",
            ));
        }
        if spec.image_digest != approved.config.image_digest {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "image_digest_mismatch",
                "sandbox image_digest does not match centrally pinned image_digest",
            ));
        }
        if !permissions_within(&spec.requested_permissions, &self.manifest.permissions)
            || !permissions_within(&spec.requested_permissions, &approved.granted_permissions)
        {
            return Err(PluginError::new(
                PluginErrorKind::PermissionDenied,
                "permission_denied",
                "requested sandbox permissions exceed manifest or granted permissions",
            ));
        }
        let offline = spec.requested_permissions.network == NetworkPermission::None
            || approved.config.network.as_deref() == Some("none");
        let effective_network = if offline {
            "none"
        } else {
            approved.config.network.as_deref().unwrap_or("none")
        };
        if !network_mode_allowed_for_permission(
            effective_network,
            spec.requested_permissions.network,
        ) || !network_mode_allowed_for_permission(
            effective_network,
            approved.granted_permissions.network,
        ) {
            return Err(PluginError::new(
                PluginErrorKind::PermissionDenied,
                "network_permission_exceeded",
                "configured devcontainer network mode exceeds requested or granted network permission",
            ));
        }
        for sr in &spec.secret_refs {
            if !validate_secret_ref(sr.as_str()) {
                return Err(PluginError::new(
                    PluginErrorKind::InvalidConfig,
                    "invalid_secret_ref",
                    "sandbox secret reference is malformed",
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
                    "sandbox secret reference is outside declared scopes",
                ));
            }
            if !approved.available_secrets.contains(sr.as_str()) {
                return Err(PluginError::new(
                    PluginErrorKind::MissingSecretRef,
                    "missing_secret_ref",
                    "requested sandbox secret reference is unavailable",
                ));
            }
        }

        self.take_fault()?;

        if let Some(existing) = self.handles.get(&spec.operation_id) {
            if existing.handle.revision != spec.revision {
                return Err(PluginError::new(
                    PluginErrorKind::StaleRevision,
                    "stale_revision",
                    "existing sandbox for operation_id was created at a different revision",
                ));
            }
            if existing.image_digest != spec.image_digest || existing.profile != spec.profile {
                return Err(PluginError::new(
                    PluginErrorKind::InvalidConfig,
                    "sandbox_spec_mismatch",
                    "existing sandbox for operation_id does not match requested image or profile",
                ));
            }
            let mut replayed = existing.handle.clone();
            replayed.replayed = true;
            return Ok(replayed);
        }

        if self.uncertain_creates.contains(&spec.operation_id) {
            match self.backend.reconcile_create(&spec.operation_id) {
                Ok(Some(cid)) => {
                    if self.backend.remove_container(&cid).is_ok() {
                        self.uncertain_creates.remove(&spec.operation_id);
                    } else {
                        return Err(PluginError::new(
                            PluginErrorKind::Lifecycle,
                            "create_outcome_unknown",
                            "orphaned container from prior failed create could not be removed",
                        ));
                    }
                }
                Ok(None) => {
                    // Keep in uncertain_creates so a delayed remote create is
                    // still rechecked on subsequent retries and shutdown.
                    return Err(PluginError::new(
                        PluginErrorKind::Lifecycle,
                        "create_outcome_unknown",
                        "prior timed-out create is still uncertain; refusing duplicate launch until resolved or shut down",
                    ));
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

        let image_hex = approved
            .config
            .image_digest
            .strip_prefix("sha256:")
            .unwrap_or(&approved.config.image_digest);
        let argv = build_container_run_argv(image_hex, &approved.config, offline)?;
        let container_id = match self
            .backend
            .start_container(&spec.operation_id, image_hex, &argv)
        {
            Ok(cid) => cid,
            Err(orig_err) => {
                // Reconcile after ANY start_container failure once invoked, so a
                // container created before a failure or empty-ID reply is cleaned up.
                let is_uncertain = orig_err.kind == PluginErrorKind::Timeout
                    || orig_err.code == "empty_container_id_uncertain";
                match self.backend.reconcile_create(&spec.operation_id) {
                    Ok(Some(cid)) => {
                        if self.backend.remove_container(&cid).is_err() {
                            self.uncertain_creates.insert(spec.operation_id.clone());
                            return Err(PluginError::new(
                                PluginErrorKind::Lifecycle,
                                "create_outcome_unknown",
                                "failed create started a container that could not be removed",
                            ));
                        }
                    }
                    Ok(None) => {
                        if is_uncertain {
                            // Keep uncertain after timeout/empty-ID because a remote
                            // create may still complete slightly later.
                            self.uncertain_creates.insert(spec.operation_id.clone());
                        }
                    }
                    Err(_) => {
                        self.uncertain_creates.insert(spec.operation_id.clone());
                        return Err(PluginError::new(
                            PluginErrorKind::Lifecycle,
                            "create_outcome_unknown",
                            "failed create could not be reconciled; container state is unknown",
                        ));
                    }
                }
                return Err(orig_err);
            }
        };

        if !is_valid_backend_id(&container_id) {
            if let Err(cleanup_err) = self.backend.remove_container(&container_id) {
                self.uncertain_creates.insert(spec.operation_id.clone());
                return Err(PluginError::new(
                    PluginErrorKind::Lifecycle,
                    "invalid_container_id_leak",
                    format!(
                        "backend returned a malformed container ID and cleanup failed: {}",
                        cleanup_err.code
                    ),
                ));
            }
            return Err(PluginError::new(
                PluginErrorKind::Lifecycle,
                "invalid_container_id",
                "backend returned a malformed or too-short container ID",
            ));
        }
        let handle = SandboxHandle {
            handle_id: format!("dc-{container_id}"),
            operation_id: spec.operation_id.clone(),
            plugin_id: self.manifest.id.clone(),
            revision: spec.revision,
            replayed: false,
        };
        self.handles.insert(
            spec.operation_id.clone(),
            ActiveSandbox {
                handle: handle.clone(),
                container_id,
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
                "command revision does not match approved sandbox revision",
            ));
        }
        if cmd.timeout_seconds == 0 {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_timeout",
                "command timeout_seconds must be greater than zero",
            ));
        }
        let container_id = self
            .handles
            .get(&handle.operation_id)
            .filter(|a| a.handle.handle_id == handle.handle_id)
            .map(|a| a.container_id.clone())
            .ok_or_else(|| {
                PluginError::new(
                    PluginErrorKind::NotFound,
                    "invalid_sandbox_handle",
                    "sandbox handle is unknown or already torn down",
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
                    "command_id was already executed in this sandbox with different argv",
                ));
            }
            let mut replayed = existing.clone();
            replayed.replayed = true;
            return Ok(replayed);
        }

        let output = match self.backend.exec_in_container(
            &container_id,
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
                "devcontainer plugin requires preflight before teardown",
            ));
        }
        let (existing_handle, container_id) = match self.handles.get(&handle.operation_id) {
            Some(active) => (active.handle.clone(), active.container_id.clone()),
            None => {
                return Err(PluginError::new(
                    PluginErrorKind::NotFound,
                    "invalid_sandbox_handle",
                    "sandbox handle is unknown or already torn down",
                ));
            }
        };
        if existing_handle.handle_id != handle.handle_id {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "sandbox_handle_mismatch",
                "sandbox handle ID does not match active operation",
            ));
        }
        // Validate against the handle's own stored revision so advancing the
        // approved revision never strands live sandboxes.
        if handle.revision != existing_handle.revision {
            return Err(PluginError::new(
                PluginErrorKind::StaleRevision,
                "stale_revision",
                "teardown handle revision does not match the handle's recorded revision",
            ));
        }
        self.backend.remove_container(&container_id)?;
        self.handles.remove(&handle.operation_id);
        self.exec_cache
            .retain(|(hid, _), _| hid != &handle.handle_id);
        self.unknown_execs
            .retain(|(hid, _)| hid != &handle.handle_id);
        Ok(())
    }

    fn teardown_by_id(&mut self, handle_id: &str) -> Result<(), PluginError> {
        let cid = handle_id.strip_prefix("dc-").unwrap_or(handle_id);
        if cid.is_empty()
            || cid.starts_with('-')
            || cid
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_container_id",
                "container handle ID is unsafe to remove",
            ));
        }
        match self.backend.remove_container(cid) {
            Ok(()) => {}
            Err(err) => {
                let msg = err.message.to_ascii_lowercase();
                if err.kind == PluginErrorKind::NotFound
                    || msg.contains("no such container")
                    || msg.contains("no such object")
                    || msg.contains("no container with name or id")
                {
                    // Container is already gone; treat recovery teardown as idempotent.
                } else {
                    return Err(err);
                }
            }
        }
        self.handles
            .retain(|_, active| active.handle.handle_id != handle_id && active.container_id != cid);
        self.exec_cache.retain(|(hid, _), _| hid != handle_id);
        self.unknown_execs.retain(|(hid, _)| hid != handle_id);
        Ok(())
    }
}

impl<B: PodmanBackend> ConformanceHooks for DevcontainerPlugin<B> {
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

#[cfg(test)]
mod release_agent_prepare_tests {
    use super::*;

    #[test]
    fn devcontainer_prepare_enforces_release_profile_isolation() {
        let cfg = DevcontainerResolvedConfig {
            image_digest: "sha256:placeholder".into(),
            network: Some("none".into()),
            memory: Some("4g".into()),
            cpus: Some(2.0),
            pids_limit: Some(256),
            profile: Some("release".into()),
        };
        let mut plugin = DevcontainerPlugin::with_mock_backend(cfg.clone())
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
                operation_id: "op-rel-dc-1".into(),
                profile: "release".into(),
                image_digest: "sha256:placeholder".into(),
                revision: 1,
                workspace_path: "/tmp/work".into(),
                requested_permissions: manifest.permissions,
                secret_refs: Vec::new(),
            })
            .unwrap_err();
        assert_eq!(err.code, "invalid_release_image_digest");
    }
}
