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
    validate::{secret_ref_within_scope, validate_plugin_config},
};

use crate::{
    config::{DevcontainerResolvedConfig, validate_devcontainer_fields},
    launch::{MockPodmanBackend, PodmanBackend, SystemPodmanBackend, build_container_run_argv},
};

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
    handles: BTreeMap<String, (SandboxHandle, String)>,
    exec_cache: BTreeMap<(String, String), (Vec<String>, ExecReceipt)>,
    config_digest: String,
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
            .map(|(op_id, (h, cid))| (op_id.clone(), h.handle_id.clone(), cid.clone()))
            .collect();
        let mut errors = Vec::new();
        for (op_id, handle_id, cid) in entries {
            match self.backend.remove_container(&cid) {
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

        if let Some((existing, _)) = self.handles.get(&spec.operation_id) {
            let mut replayed = existing.clone();
            replayed.replayed = true;
            return Ok(replayed);
        }

        let image_hex = approved
            .config
            .image_digest
            .strip_prefix("sha256:")
            .unwrap_or(&approved.config.image_digest);
        let offline = approved.config.network.as_deref() == Some("none");
        let argv = build_container_run_argv(image_hex, &approved.config, offline)?;
        let container_id = self
            .backend
            .start_container(&spec.operation_id, image_hex, &argv)?;

        if !is_valid_backend_id(&container_id) {
            let _ = self.backend.remove_container(&container_id);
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
        self.handles
            .insert(spec.operation_id.clone(), (handle.clone(), container_id));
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
        let (_, container_id) = self
            .handles
            .get(&handle.operation_id)
            .filter(|(h, _)| h.handle_id == handle.handle_id)
            .ok_or_else(|| {
                PluginError::new(
                    PluginErrorKind::NotFound,
                    "invalid_sandbox_handle",
                    "sandbox handle is unknown or already torn down",
                )
            })?
            .clone();

        let cache_key = (handle.handle_id.clone(), cmd.command_id.clone());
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

        let output = self.backend.exec_in_container(
            &container_id,
            &cmd.command_id,
            &cmd.argv,
            cmd.timeout_seconds,
        )?;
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
        let (existing_id, container_id) = match self.handles.get(&handle.operation_id) {
            Some((existing, cid)) => (existing.handle_id.clone(), cid.clone()),
            None => {
                return Err(PluginError::new(
                    PluginErrorKind::NotFound,
                    "invalid_sandbox_handle",
                    "sandbox handle is unknown or already torn down",
                ));
            }
        };
        if existing_id != handle.handle_id {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "sandbox_handle_mismatch",
                "sandbox handle ID does not match active operation",
            ));
        }
        self.backend.remove_container(&container_id)?;
        self.handles.remove(&handle.operation_id);
        self.exec_cache
            .retain(|(hid, _), _| hid != &handle.handle_id);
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
        self.handles.len()
    }
}
