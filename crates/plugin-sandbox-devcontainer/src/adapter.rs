//! DevContainer/Podman `SandboxPlugin` adapter composing `PodmanBackend`,
//! `tixology-plugin-sdk`, and `tixology-config-core`.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use sha2::{Digest, Sha256};
use tixology_config_core::validate::{has_errors, validate_secret_ref};
use tixology_plugin_sdk::{
    CommandSpec, ConformanceFault, ConformanceHooks, ExecReceipt, HealthState, HealthStatus,
    PluginConfig, PluginError, PluginErrorKind, PluginManifest, PreflightCheck, PreflightContext,
    PreflightReport, ProviderEvidence, SandboxHandle, SandboxPlugin, SandboxSpec, TixPlugin,
    validate::{secret_ref_within_scope, validate_plugin_config},
};

use crate::{
    config::{DevcontainerResolvedConfig, validate_devcontainer_fields},
    launch::{MockPodmanBackend, PodmanBackend, build_container_run_argv},
};

pub struct DevcontainerPlugin<B: PodmanBackend> {
    manifest: PluginManifest,
    config: DevcontainerResolvedConfig,
    backend: B,
    health: HealthState,
    revision: u64,
    available_secrets: BTreeSet<String>,
    pending_fault: ConformanceFault,
    effects: usize,
    handles: BTreeMap<String, (SandboxHandle, String)>,
    exec_cache: BTreeMap<String, ExecReceipt>,
    config_digest: String,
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
            revision: 0,
            available_secrets: BTreeSet::new(),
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
            "image_digest".to_owned(),
            Value::String(self.config.image_digest.clone()),
        );
        if let Some(mem) = &self.config.memory {
            invocation_metadata.insert("memory".to_owned(), Value::String(mem.clone()));
        }
        if let Some(pids) = self.config.pids_limit {
            invocation_metadata.insert("pids_limit".to_owned(), Value::Number(pids.into()));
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
                "Podman connection disconnected",
            )),
            ConformanceFault::TimeoutNext => Err(PluginError::retryable(
                PluginErrorKind::Timeout,
                "timeout",
                "Podman operation timed out",
            )),
        }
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
        let cids: Vec<String> = self.handles.values().map(|(_, cid)| cid.clone()).collect();
        for cid in cids {
            self.backend.remove_container(&cid)?;
        }
        self.handles.clear();
        self.exec_cache.clear();
        self.available_secrets.clear();
        self.pending_fault = ConformanceFault::None;
        self.health = HealthState::Stopped;
        Ok(())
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
        }

        self.take_fault()?;

        if let Some((existing, _)) = self.handles.get(&spec.operation_id) {
            let mut replayed = existing.clone();
            replayed.replayed = true;
            return Ok(replayed);
        }

        let image_hex = spec
            .image_digest
            .strip_prefix("sha256:")
            .unwrap_or(&spec.image_digest);
        let offline = self.config.network.as_deref() == Some("none");
        let argv = build_container_run_argv(image_hex, &self.config, offline)?;
        let container_id = self
            .backend
            .start_container(&spec.operation_id, image_hex, &argv)?;

        let handle = SandboxHandle {
            handle_id: format!("dc-{}", &container_id[..16]),
            operation_id: spec.operation_id.clone(),
            plugin_id: self.manifest.id.clone(),
            revision: spec.revision,
            replayed: false,
        };
        self.revision = spec.revision;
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

        if let Some(existing) = self.exec_cache.get(&cmd.command_id) {
            let mut replayed = existing.clone();
            replayed.replayed = true;
            return Ok(replayed);
        }

        let output = self
            .backend
            .exec_in_container(&container_id, &cmd.command_id, &cmd.argv)?;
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
        let Some((existing, container_id)) = self.handles.remove(&handle.operation_id) else {
            return Err(PluginError::new(
                PluginErrorKind::NotFound,
                "invalid_sandbox_handle",
                "sandbox handle is unknown or already torn down",
            ));
        };
        if existing.handle_id != handle.handle_id {
            self.handles
                .insert(handle.operation_id.clone(), (existing, container_id));
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "sandbox_handle_mismatch",
                "sandbox handle ID does not match active operation",
            ));
        }
        self.backend.remove_container(&container_id)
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
        if self.health == HealthState::Stopped {
            self.handles.len() + self.exec_cache.len()
        } else {
            0
        }
    }
}
