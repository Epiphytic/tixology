use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use serde_json::json;
use tixology_config_core::mappings::validate_harness_mapping_json;
use tixology_plugin_sdk::{
    BridgeConformanceFixture, BridgeDisposition, BridgeEnvelope, BridgePlugin, BridgeStatus,
    CloudConformanceFixture, CloudPlugin, CommandSpec, ConformanceFault, ConformanceHooks,
    ConformanceScenario, ExecReceipt, ExecutionMode, FilesystemPermission,
    HarnessConformanceFixture, HarnessEventMapping, HarnessPlugin, HealthState, HealthStatus,
    HookBundle, LaunchPlan, NetworkPermission, PlacementRequest, PlacementSpec, PluginConfig,
    PluginConfigBinding, PluginEntrypoint, PluginError, PluginErrorKind, PluginKind,
    PluginLifecycle, PluginManifest, PluginPermissions, PluginPlatform, PreflightCheck,
    PreflightContext, PreflightReport, ProviderEvidence, SandboxConformanceFixture, SandboxHandle,
    SandboxPlugin, SandboxSpec, SecretReadiness, SecretRef, SecretRefBinding, TixPlugin,
    TurnLaunchSpec, assert_conformance_passed, run_bridge_conformance, run_cloud_conformance,
    run_harness_conformance, run_sandbox_conformance, validate_plugin_config,
};

const CANARY: &str = "ghp_CONFORMANCE_SECRET_CANARY_123456";

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
}

fn base_manifest(id: &str, kind: PluginKind, primary_cap: &str) -> PluginManifest {
    PluginManifest {
        schema_version: 1,
        id: id.to_owned(),
        kind,
        version: "0.1.0".to_owned(),
        display_name: format!("Reference {kind}"),
        description: "Reference mock plugin for SDK conformance testing.".to_owned(),
        entrypoint: PluginEntrypoint {
            crate_name: format!("tixology-plugin-{id}"),
            symbol: "register".to_owned(),
            execution_mode: ExecutionMode::InProcess,
        },
        platforms: vec![PluginPlatform::Macos, PluginPlatform::Linux],
        capabilities: vec![primary_cap.to_owned(), "lifecycle.health".to_owned()],
        permissions: PluginPermissions {
            filesystem: FilesystemPermission::WorkspaceRead,
            network: NetworkPermission::Loopback,
            process_exec: false,
            env_read: vec!["HOME".to_owned()],
            secret_scopes: vec![format!("secret://plugins/{id}")],
        },
        config: PluginConfigBinding {
            section: format!("plugins.settings.{id}"),
            required_keys: vec!["mode".to_owned()],
            optional_keys: Vec::new(),
            secret_refs: vec![SecretRefBinding {
                config_key: "token_ref".to_owned(),
                required: true,
                default_ref: Some(format!("secret://plugins/{id}/token")),
            }],
            schema_path: None,
        },
        lifecycle: PluginLifecycle {
            preflight_timeout_seconds: 10,
            shutdown_timeout_seconds: 10,
            supports_replay_idempotency: true,
            supports_health_check: true,
        },
        skill_path: None,
        mappings_dir: None,
        conformance_dir: None,
        ontology_capabilities: vec!["tx:unifiedPluginArchitectureSdk".to_owned()],
    }
}

fn base_config_and_ctx(manifest: &PluginManifest) -> (PluginConfig, PreflightContext) {
    let mut values = serde_json::Map::new();
    values.insert("mode".to_owned(), json!("test"));
    let mut secret_refs = BTreeMap::new();
    secret_refs.insert(
        "token_ref".to_owned(),
        format!("secret://plugins/{}/token", manifest.id),
    );
    let config = PluginConfig {
        plugin_id: manifest.id.clone(),
        revision: 3,
        values,
        secret_refs: secret_refs.clone(),
        granted_permissions: manifest.permissions.clone(),
    };
    let available_secrets: BTreeSet<String> = secret_refs.values().cloned().collect();
    let ctx = PreflightContext {
        plugin_id: manifest.id.clone(),
        platform: PluginPlatform::Macos,
        expected_revision: 3,
        available_secrets,
        granted_permissions: manifest.permissions.clone(),
        config: config.clone(),
    };
    (config, ctx)
}

#[derive(Default)]
struct FaultBugFlags {
    allow_stale_revision: bool,
    allow_missing_secret: bool,
    allow_missing_permissions: bool,
    duplicate_replay_effect: bool,
    leak_resource_on_shutdown: bool,
    echo_secret_in_error: bool,
    echo_secret_in_error_code: bool,
    wrong_active_handles_after_shutdown: Option<usize>,
    noop_teardown: bool,
    corrupt_operation_id: bool,
    corrupt_command_id: bool,
    corrupt_delivery_id: bool,
    corrupt_request_id: bool,
    corrupt_plugin_id: bool,
    corrupt_revision: bool,
    refuse_empty_secret_store_when_optional: bool,
}

struct MockState {
    manifest: PluginManifest,
    health: HealthState,
    pending_fault: ConformanceFault,
    effects: usize,
    leaked: usize,
    seen_ids: BTreeSet<String>,
    handles: BTreeSet<String>,
    checkpoint: Option<String>,
    bugs: FaultBugFlags,
}

impl MockState {
    fn new(manifest: PluginManifest, bugs: FaultBugFlags) -> Self {
        Self {
            manifest,
            health: HealthState::Healthy,
            pending_fault: ConformanceFault::None,
            effects: 0,
            leaked: 0,
            seen_ids: BTreeSet::new(),
            handles: BTreeSet::new(),
            checkpoint: None,
            bugs,
        }
    }

    fn take_fault(&mut self) -> Result<(), PluginError> {
        let fault = std::mem::replace(&mut self.pending_fault, ConformanceFault::None);
        match fault {
            ConformanceFault::None => Ok(()),
            ConformanceFault::DisconnectNext => Err(PluginError::retryable(
                PluginErrorKind::Disconnected,
                "disconnected",
                "simulated disconnect",
            )),
            ConformanceFault::TimeoutNext => Err(PluginError::retryable(
                PluginErrorKind::Timeout,
                "timeout",
                "simulated timeout",
            )),
        }
    }

    fn validate_cfg(&self, config: &PluginConfig) -> Result<(), PluginError> {
        if self.bugs.echo_secret_in_error_code
            && let Some(val) = config.values.get("inline_token").and_then(|v| v.as_str())
        {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                format!("bad_{val}"),
                "rejected value",
            ));
        }
        if self.bugs.echo_secret_in_error
            && let Some(val) = config.values.get("inline_token").and_then(|v| v.as_str())
        {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "bad_secret",
                format!("rejected value {val}"),
            ));
        }
        let diags = validate_plugin_config(&self.manifest, config);
        if diags.is_empty() {
            Ok(())
        } else {
            Err(PluginError::with_diagnostics(
                PluginErrorKind::InvalidConfig,
                "invalid_config",
                "plugin configuration failed validation",
                diags,
            ))
        }
    }

    fn preflight(&self, ctx: &PreflightContext) -> Result<PreflightReport, PluginError> {
        if !self.bugs.allow_stale_revision && ctx.config.revision != ctx.expected_revision {
            return Err(PluginError::new(
                PluginErrorKind::StaleRevision,
                "stale_revision",
                "configuration revision does not match expected revision",
            ));
        }
        if !self.bugs.allow_missing_permissions {
            let mut perm_cfg = ctx.config.clone();
            perm_cfg.granted_permissions = ctx.granted_permissions.clone();
            let diags = validate_plugin_config(&self.manifest, &perm_cfg);
            if diags.iter().any(|d| d.code == "permission_denied") {
                return Err(PluginError::new(
                    PluginErrorKind::PermissionDenied,
                    "permission_denied",
                    "granted permissions are insufficient",
                ));
            }
        }
        if self.bugs.refuse_empty_secret_store_when_optional && ctx.available_secrets.is_empty() {
            return Err(PluginError::new(
                PluginErrorKind::MissingSecretRef,
                "missing_secret_ref",
                "wrongly refused optional secret plugin with empty store",
            ));
        }
        if !self.bugs.allow_missing_secret {
            for binding in &self.manifest.config.secret_refs {
                if binding.required {
                    let bound = ctx
                        .config
                        .secret_refs
                        .get(&binding.config_key)
                        .map(String::as_str)
                        .or(binding.default_ref.as_deref());
                    let present = bound.is_some_and(|r| ctx.available_secrets.contains(r));
                    if !present {
                        return Err(PluginError::new(
                            PluginErrorKind::MissingSecretRef,
                            "missing_secret_ref",
                            "required secret reference is unavailable",
                        ));
                    }
                }
            }
        }
        Ok(PreflightReport {
            plugin_id: if self.bugs.corrupt_plugin_id {
                "wrong-plugin".to_owned()
            } else {
                self.manifest.id.clone()
            },
            ready: true,
            revision: if self.bugs.corrupt_revision {
                ctx.expected_revision + 99
            } else {
                ctx.expected_revision
            },
            checks: vec![PreflightCheck {
                name: "ready".to_owned(),
                passed: true,
                message: "all checks passed".to_owned(),
            }],
        })
    }

    fn health(&self) -> HealthStatus {
        let active_handles = if self.health == HealthState::Stopped {
            self.bugs
                .wrong_active_handles_after_shutdown
                .unwrap_or(self.handles.len())
        } else {
            self.handles.len()
        };
        HealthStatus {
            state: self.health,
            message: "ok".to_owned(),
            active_handles,
            revision: 3,
        }
    }

    fn shutdown(&mut self) -> Result<(), PluginError> {
        if self.bugs.leak_resource_on_shutdown {
            self.leaked = self.handles.len().max(1);
        } else {
            self.handles.clear();
            self.leaked = 0;
        }
        self.health = HealthState::Stopped;
        Ok(())
    }
}

struct CellHarnessPlugin {
    state: std::cell::RefCell<MockState>,
    mapping: HarnessEventMapping,
    manifest: PluginManifest,
}

impl TixPlugin for CellHarnessPlugin {
    fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }
    fn validate_config(&self, config: &PluginConfig) -> Result<(), PluginError> {
        self.state.borrow().validate_cfg(config)
    }
    fn preflight(&self, ctx: &PreflightContext) -> Result<PreflightReport, PluginError> {
        self.state.borrow().preflight(ctx)
    }
    fn health(&self) -> HealthStatus {
        self.state.borrow().health()
    }
    fn shutdown(&mut self) -> Result<(), PluginError> {
        self.state.borrow_mut().shutdown()
    }
}

impl ConformanceHooks for CellHarnessPlugin {
    fn inject_fault(&mut self, fault: ConformanceFault) {
        self.state.borrow_mut().pending_fault = fault;
    }
    fn effect_count(&self) -> usize {
        self.state.borrow().effects
    }
    fn leaked_resources(&self) -> usize {
        self.state.borrow().leaked
    }
}

impl HarnessPlugin for CellHarnessPlugin {
    fn event_mapping(&self) -> &HarnessEventMapping {
        &self.mapping
    }
    fn render_hook_config(&self, _config: &PluginConfig) -> Result<HookBundle, PluginError> {
        let mut files = BTreeMap::new();
        files.insert("hooks.json".to_owned(), "{}".to_owned());
        Ok(HookBundle {
            format: self.mapping.hook_envelope_format.clone(),
            files,
            digest_sha256: "deadbeef".to_owned(),
        })
    }
    fn launch_command(&self, spec: &TurnLaunchSpec) -> Result<LaunchPlan, PluginError> {
        let mut st = self.state.borrow_mut();
        st.take_fault()?;
        let is_new = st.seen_ids.insert(spec.delivery_id.clone());
        let replayed = !is_new;
        if is_new || st.bugs.duplicate_replay_effect {
            st.effects += 1;
        }
        Ok(LaunchPlan {
            delivery_id: if st.bugs.corrupt_delivery_id {
                "wrong-delivery".to_owned()
            } else {
                spec.delivery_id.clone()
            },
            executable: self.mapping.executable.clone(),
            args: spec.args.clone(),
            env_refs: BTreeMap::new(),
            replayed,
            digest_sha256: "plan-digest".to_owned(),
        })
    }
}

struct CellCloudPlugin {
    state: std::cell::RefCell<MockState>,
    manifest: PluginManifest,
    available: BTreeSet<String>,
}

impl TixPlugin for CellCloudPlugin {
    fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }
    fn validate_config(&self, config: &PluginConfig) -> Result<(), PluginError> {
        self.state.borrow().validate_cfg(config)
    }
    fn preflight(&self, ctx: &PreflightContext) -> Result<PreflightReport, PluginError> {
        self.state.borrow().preflight(ctx)
    }
    fn health(&self) -> HealthStatus {
        self.state.borrow().health()
    }
    fn shutdown(&mut self) -> Result<(), PluginError> {
        self.state.borrow_mut().shutdown()
    }
}

impl ConformanceHooks for CellCloudPlugin {
    fn inject_fault(&mut self, fault: ConformanceFault) {
        self.state.borrow_mut().pending_fault = fault;
    }
    fn effect_count(&self) -> usize {
        self.state.borrow().effects
    }
    fn leaked_resources(&self) -> usize {
        self.state.borrow().leaked
    }
}

impl CloudPlugin for CellCloudPlugin {
    fn resolve_placement(&self, req: &PlacementRequest) -> Result<PlacementSpec, PluginError> {
        let mut st = self.state.borrow_mut();
        st.take_fault()?;
        let is_new = st.seen_ids.insert(req.request_id.clone());
        let replayed = !is_new;
        if is_new || st.bugs.duplicate_replay_effect {
            st.effects += 1;
        }
        Ok(PlacementSpec {
            request_id: if st.bugs.corrupt_request_id {
                "wrong-request".to_owned()
            } else {
                req.request_id.clone()
            },
            provider_id: self.manifest.id.clone(),
            placement: req.target_placement.clone(),
            region: "us-central1".to_owned(),
            endpoint: "https://example.invalid".to_owned(),
            config_digest: "cfg-digest".to_owned(),
            replayed,
        })
    }
    fn check_secret_refs(&self, refs: &[SecretRef]) -> Result<SecretReadiness, PluginError> {
        let mut present = Vec::new();
        let mut missing = Vec::new();
        for r in refs {
            if self.available.contains(r.as_str()) {
                present.push(r.as_str().to_owned());
            } else {
                missing.push(r.as_str().to_owned());
            }
        }
        Ok(SecretReadiness {
            ready: missing.is_empty(),
            present,
            missing,
        })
    }
}

struct ReferenceSandboxPlugin {
    state: MockState,
}

impl TixPlugin for ReferenceSandboxPlugin {
    fn manifest(&self) -> &PluginManifest {
        &self.state.manifest
    }
    fn validate_config(&self, config: &PluginConfig) -> Result<(), PluginError> {
        self.state.validate_cfg(config)
    }
    fn preflight(&self, ctx: &PreflightContext) -> Result<PreflightReport, PluginError> {
        self.state.preflight(ctx)
    }
    fn health(&self) -> HealthStatus {
        self.state.health()
    }
    fn shutdown(&mut self) -> Result<(), PluginError> {
        self.state.shutdown()
    }
}

impl ConformanceHooks for ReferenceSandboxPlugin {
    fn inject_fault(&mut self, fault: ConformanceFault) {
        self.state.pending_fault = fault;
    }
    fn effect_count(&self) -> usize {
        self.state.effects
    }
    fn leaked_resources(&self) -> usize {
        self.state.leaked
    }
}

impl SandboxPlugin for ReferenceSandboxPlugin {
    fn prepare(&mut self, spec: &SandboxSpec) -> Result<SandboxHandle, PluginError> {
        self.state.take_fault()?;
        let is_new = self.state.seen_ids.insert(spec.operation_id.clone());
        let replayed = !is_new;
        if is_new || self.state.bugs.duplicate_replay_effect {
            self.state.effects += 1;
        }
        let handle_id = format!("sbx-{}", spec.operation_id);
        self.state.handles.insert(handle_id.clone());
        Ok(SandboxHandle {
            handle_id,
            operation_id: if self.state.bugs.corrupt_operation_id {
                "wrong-op".to_owned()
            } else {
                spec.operation_id.clone()
            },
            plugin_id: if self.state.bugs.corrupt_plugin_id {
                "wrong-plugin".to_owned()
            } else {
                self.state.manifest.id.clone()
            },
            revision: if self.state.bugs.corrupt_revision {
                spec.revision + 42
            } else {
                spec.revision
            },
            replayed,
        })
    }
    fn exec(
        &mut self,
        handle: &SandboxHandle,
        cmd: &CommandSpec,
    ) -> Result<ExecReceipt, PluginError> {
        if !self.state.handles.contains(&handle.handle_id) {
            return Err(PluginError::new(
                PluginErrorKind::NotFound,
                "unknown_handle",
                "sandbox handle not found",
            ));
        }
        Ok(ExecReceipt {
            command_id: if self.state.bugs.corrupt_command_id {
                "wrong-cmd".to_owned()
            } else {
                cmd.command_id.clone()
            },
            exit_code: 0,
            stdout_digest: "out".to_owned(),
            stderr_digest: "err".to_owned(),
            replayed: false,
        })
    }
    fn teardown(&mut self, handle: &SandboxHandle) -> Result<(), PluginError> {
        if !self.state.bugs.leak_resource_on_shutdown && !self.state.bugs.noop_teardown {
            self.state.handles.remove(&handle.handle_id);
        }
        Ok(())
    }
}

struct ReferenceBridgePlugin {
    state: MockState,
}

impl TixPlugin for ReferenceBridgePlugin {
    fn manifest(&self) -> &PluginManifest {
        &self.state.manifest
    }
    fn validate_config(&self, config: &PluginConfig) -> Result<(), PluginError> {
        self.state.validate_cfg(config)
    }
    fn preflight(&self, ctx: &PreflightContext) -> Result<PreflightReport, PluginError> {
        self.state.preflight(ctx)
    }
    fn health(&self) -> HealthStatus {
        self.state.health()
    }
    fn shutdown(&mut self) -> Result<(), PluginError> {
        self.state.shutdown()
    }
}

impl ConformanceHooks for ReferenceBridgePlugin {
    fn inject_fault(&mut self, fault: ConformanceFault) {
        self.state.pending_fault = fault;
    }
    fn effect_count(&self) -> usize {
        self.state.effects
    }
    fn leaked_resources(&self) -> usize {
        self.state.leaked
    }
}

impl BridgePlugin for ReferenceBridgePlugin {
    fn ingest(&mut self, event: &BridgeEnvelope) -> Result<BridgeDisposition, PluginError> {
        self.state.take_fault()?;
        let is_new = self.state.seen_ids.insert(event.delivery_id.clone());
        let status = if is_new {
            self.state.effects += 1;
            self.state.checkpoint = Some(format!("seq:{}", event.sequence));
            BridgeStatus::Accepted
        } else {
            if self.state.bugs.duplicate_replay_effect {
                self.state.effects += 1;
            }
            BridgeStatus::DuplicateIgnored
        };
        Ok(BridgeDisposition {
            delivery_id: if self.state.bugs.corrupt_delivery_id {
                "wrong-delivery".to_owned()
            } else {
                event.delivery_id.clone()
            },
            status,
            checkpoint: self.state.checkpoint.clone(),
            effects_applied: usize::from(is_new),
        })
    }
    fn checkpoint(&self) -> Result<Option<String>, PluginError> {
        Ok(self.state.checkpoint.clone())
    }
}

fn load_claude_mapping() -> HarnessEventMapping {
    let raw = std::fs::read_to_string(repo_root().join("schemas/harness-mappings/v1/claude.json"))
        .unwrap();
    validate_harness_mapping_json(&raw).unwrap()
}

#[test]
fn all_four_plugin_kinds_pass_shared_conformance_suite() {
    // Harness
    let h_manifest = base_manifest("claude", PluginKind::Harness, "harness.execute");
    let (h_cfg, h_ctx) = base_config_and_ctx(&h_manifest);
    let mut harness = CellHarnessPlugin {
        state: std::cell::RefCell::new(MockState::new(h_manifest.clone(), Default::default())),
        mapping: load_claude_mapping(),
        manifest: h_manifest,
    };
    let h_report = run_harness_conformance(
        &mut harness,
        &HarnessConformanceFixture {
            valid_config: h_cfg,
            preflight_context: h_ctx,
            launch_spec: TurnLaunchSpec {
                delivery_id: "del-1".to_owned(),
                revision: 3,
                role: "builder".to_owned(),
                model: "opus".to_owned(),
                args: vec![],
                workspace_path: "/workspace".to_owned(),
                env_refs: BTreeMap::new(),
            },
            secret_canary: CANARY.to_owned(),
        },
    );
    assert_conformance_passed(&h_report).unwrap();
    assert_eq!(h_report.results.len(), 8);

    // Cloud
    let c_manifest = base_manifest("gcp", PluginKind::Cloud, "cloud.provision");
    let (c_cfg, c_ctx) = base_config_and_ctx(&c_manifest);
    let mut cloud = CellCloudPlugin {
        state: std::cell::RefCell::new(MockState::new(c_manifest.clone(), Default::default())),
        manifest: c_manifest,
        available: c_ctx.available_secrets.clone(),
    };
    let cloud_perms = cloud.manifest().permissions.clone();
    let c_report = run_cloud_conformance(
        &mut cloud,
        &CloudConformanceFixture {
            valid_config: c_cfg,
            preflight_context: c_ctx,
            placement_request: PlacementRequest {
                request_id: "req-1".to_owned(),
                revision: 3,
                target_placement: "gcp".to_owned(),
                required_capabilities: BTreeSet::new(),
                secret_refs: vec![SecretRef::parse("secret://plugins/gcp/token").unwrap()],
                requested_permissions: cloud_perms,
            },
            required_secret_refs: vec![SecretRef::parse("secret://plugins/gcp/token").unwrap()],
            secret_canary: CANARY.to_owned(),
        },
    );
    assert_conformance_passed(&c_report).unwrap();

    // Sandbox
    let s_manifest = base_manifest("devcontainer", PluginKind::Sandbox, "sandbox.exec");
    let (s_cfg, s_ctx) = base_config_and_ctx(&s_manifest);
    let mut sandbox = ReferenceSandboxPlugin {
        state: MockState::new(s_manifest, Default::default()),
    };
    let sandbox_perms = sandbox.manifest().permissions.clone();
    let s_report = run_sandbox_conformance(
        &mut sandbox,
        &SandboxConformanceFixture {
            valid_config: s_cfg,
            preflight_context: s_ctx,
            sandbox_spec: SandboxSpec {
                operation_id: "op-1".to_owned(),
                revision: 3,
                profile: "default".to_owned(),
                image_digest: "sha256:placeholder".to_owned(),
                workspace_path: "/workspace".to_owned(),
                requested_permissions: sandbox_perms,
                secret_refs: vec![],
            },
            command_spec: CommandSpec {
                command_id: "cmd-1".to_owned(),
                revision: 3,
                argv: vec!["true".to_owned()],
                timeout_seconds: 10,
            },
            secret_canary: CANARY.to_owned(),
        },
    );
    assert_conformance_passed(&s_report).unwrap();

    // Bridge
    let b_manifest = base_manifest("github-events", PluginKind::Bridge, "bridge.ingest");
    let (b_cfg, b_ctx) = base_config_and_ctx(&b_manifest);
    let mut bridge = ReferenceBridgePlugin {
        state: MockState::new(b_manifest, Default::default()),
    };
    let b_report = run_bridge_conformance(
        &mut bridge,
        &BridgeConformanceFixture {
            valid_config: b_cfg,
            preflight_context: b_ctx,
            envelope: BridgeEnvelope {
                delivery_id: "evt-1".to_owned(),
                revision: 3,
                source: "github".to_owned(),
                event_type: "pull_request".to_owned(),
                sequence: 42,
                payload_digest: "deadbeef".to_owned(),
                payload: json!({"action": "opened"}),
            },
            secret_canary: CANARY.to_owned(),
        },
    );
    assert_conformance_passed(&b_report).unwrap();

    // ProviderEvidence rejects inline secrets and computes deterministic digest.
    let mut ev = ProviderEvidence {
        plugin_id: "claude".to_owned(),
        plugin_kind: PluginKind::Harness,
        plugin_version: "0.1.0".to_owned(),
        config_digest: "cfg".to_owned(),
        source_commit: "abc".to_owned(),
        invocation_metadata: BTreeMap::new(),
        outcome: "approve".to_owned(),
    };
    ev.validate().unwrap();
    assert_eq!(ev.digest_sha256().len(), 64);
    ev.invocation_metadata
        .insert("api_key".to_owned(), json!(CANARY));
    let ev_err = ev.validate().unwrap_err();
    assert!(!serde_json::to_string(&ev_err).unwrap().contains(CANARY));
}

#[test]
fn broken_plugins_fail_exact_conformance_scenarios() {
    let run_with_bugs = |bugs: FaultBugFlags| {
        let m = base_manifest("broken-bridge", PluginKind::Bridge, "bridge.ingest");
        let (cfg, ctx) = base_config_and_ctx(&m);
        let mut bridge = ReferenceBridgePlugin {
            state: MockState::new(m, bugs),
        };
        run_bridge_conformance(
            &mut bridge,
            &BridgeConformanceFixture {
                valid_config: cfg,
                preflight_context: ctx,
                envelope: BridgeEnvelope {
                    delivery_id: "evt-bug".to_owned(),
                    revision: 3,
                    source: "github".to_owned(),
                    event_type: "push".to_owned(),
                    sequence: 1,
                    payload_digest: "dig".to_owned(),
                    payload: json!({}),
                },
                secret_canary: CANARY.to_owned(),
            },
        )
    };

    let cases = [
        (
            FaultBugFlags {
                duplicate_replay_effect: true,
                ..Default::default()
            },
            ConformanceScenario::DisconnectTimeoutAndReplay,
        ),
        (
            FaultBugFlags {
                leak_resource_on_shutdown: true,
                ..Default::default()
            },
            ConformanceScenario::DeterministicCleanup,
        ),
        (
            FaultBugFlags {
                allow_stale_revision: true,
                ..Default::default()
            },
            ConformanceScenario::RefusalStaleRevision,
        ),
        (
            FaultBugFlags {
                allow_missing_secret: true,
                ..Default::default()
            },
            ConformanceScenario::RefusalMissingSecretRef,
        ),
        (
            FaultBugFlags {
                allow_missing_permissions: true,
                ..Default::default()
            },
            ConformanceScenario::RefusalInvalidPermissions,
        ),
        (
            FaultBugFlags {
                echo_secret_in_error: true,
                ..Default::default()
            },
            ConformanceScenario::ConfigValidation,
        ),
        (
            FaultBugFlags {
                echo_secret_in_error_code: true,
                ..Default::default()
            },
            ConformanceScenario::ConfigValidation,
        ),
        (
            FaultBugFlags {
                wrong_active_handles_after_shutdown: Some(2),
                ..Default::default()
            },
            ConformanceScenario::DeterministicCleanup,
        ),
        (
            FaultBugFlags {
                corrupt_delivery_id: true,
                ..Default::default()
            },
            ConformanceScenario::DisconnectTimeoutAndReplay,
        ),
    ];

    for (bugs, expected_failed) in cases {
        let report = run_with_bugs(bugs);
        assert!(!report.passed);
        assert!(
            report
                .results
                .iter()
                .any(|r| r.scenario == expected_failed && !r.passed),
            "expected {expected_failed:?} to fail, got {:?}",
            report.results
        );
    }
}

#[test]
fn b5_optional_and_no_secret_plugins_pass_with_empty_secret_store() {
    // Template plugin has only an optional secret binding (required = false).
    let raw = std::fs::read_to_string(repo_root().join("plugins/_template/plugin.toml")).unwrap();
    let template_manifest = tixology_plugin_sdk::parse_manifest_toml(&raw).unwrap();
    let mut cfg = PluginConfig {
        plugin_id: template_manifest.id.clone(),
        revision: 3,
        values: serde_json::Map::from_iter([("mode".to_owned(), json!("demo"))]),
        secret_refs: BTreeMap::new(),
        granted_permissions: template_manifest.permissions.clone(),
    };
    let mut ctx = PreflightContext {
        plugin_id: template_manifest.id.clone(),
        platform: PluginPlatform::Macos,
        expected_revision: 3,
        available_secrets: BTreeSet::new(),
        granted_permissions: template_manifest.permissions.clone(),
        config: cfg.clone(),
    };

    let mut plugin = CellHarnessPlugin {
        state: std::cell::RefCell::new(MockState::new(
            template_manifest.clone(),
            Default::default(),
        )),
        mapping: load_claude_mapping(),
        manifest: template_manifest.clone(),
    };
    let report = run_harness_conformance(
        &mut plugin,
        &HarnessConformanceFixture {
            valid_config: cfg.clone(),
            preflight_context: ctx.clone(),
            launch_spec: TurnLaunchSpec {
                delivery_id: "del-opt".to_owned(),
                revision: 3,
                role: "builder".to_owned(),
                model: "opus".to_owned(),
                args: vec![],
                workspace_path: "/workspace".to_owned(),
                env_refs: BTreeMap::new(),
            },
            secret_canary: CANARY.to_owned(),
        },
    );
    assert_conformance_passed(&report).unwrap();

    // Optional-secret plugin that wrongly refuses empty store must fail RefusalMissingSecretRef.
    let mut bad_plugin = CellHarnessPlugin {
        state: std::cell::RefCell::new(MockState::new(
            template_manifest.clone(),
            FaultBugFlags {
                refuse_empty_secret_store_when_optional: true,
                ..Default::default()
            },
        )),
        mapping: load_claude_mapping(),
        manifest: template_manifest,
    };
    let bad_report = run_harness_conformance(
        &mut bad_plugin,
        &HarnessConformanceFixture {
            valid_config: cfg.clone(),
            preflight_context: ctx.clone(),
            launch_spec: TurnLaunchSpec {
                delivery_id: "del-opt-bad".to_owned(),
                revision: 3,
                role: "builder".to_owned(),
                model: "opus".to_owned(),
                args: vec![],
                workspace_path: "/workspace".to_owned(),
                env_refs: BTreeMap::new(),
            },
            secret_canary: CANARY.to_owned(),
        },
    );
    assert!(!bad_report.passed);
    assert!(
        bad_report
            .results
            .iter()
            .any(|r| r.scenario == ConformanceScenario::RefusalMissingSecretRef && !r.passed)
    );

    // No-secret plugin (secret_refs = []) also passes all 8 scenarios.
    let mut no_secret_manifest = base_manifest("no-secret", PluginKind::Bridge, "bridge.ingest");
    no_secret_manifest.permissions.secret_scopes.clear();
    no_secret_manifest.config.secret_refs.clear();
    cfg.plugin_id = no_secret_manifest.id.clone();
    cfg.granted_permissions = no_secret_manifest.permissions.clone();
    ctx.plugin_id = no_secret_manifest.id.clone();
    ctx.granted_permissions = no_secret_manifest.permissions.clone();
    ctx.config = cfg.clone();
    let mut bridge = ReferenceBridgePlugin {
        state: MockState::new(no_secret_manifest, Default::default()),
    };
    let bridge_report = run_bridge_conformance(
        &mut bridge,
        &BridgeConformanceFixture {
            valid_config: cfg,
            preflight_context: ctx,
            envelope: BridgeEnvelope {
                delivery_id: "evt-nosecret".to_owned(),
                revision: 3,
                source: "local".to_owned(),
                event_type: "tick".to_owned(),
                sequence: 1,
                payload_digest: "d".to_owned(),
                payload: json!({}),
            },
            secret_canary: CANARY.to_owned(),
        },
    );
    assert_conformance_passed(&bridge_report).unwrap();
}

#[test]
fn b6_negative_mutants_fail_across_all_four_plugin_kinds() {
    // Harness mutants: wrong kind, wrong delivery_id, active_handles = 2
    let run_harness = |m: PluginManifest, bugs: FaultBugFlags| {
        let (cfg, ctx) = base_config_and_ctx(&m);
        let mut p = CellHarnessPlugin {
            state: std::cell::RefCell::new(MockState::new(m, bugs)),
            mapping: load_claude_mapping(),
            manifest: base_manifest("h-mut", PluginKind::Harness, "harness.execute"),
        };
        p.manifest = p.state.borrow().manifest.clone();
        run_harness_conformance(
            &mut p,
            &HarnessConformanceFixture {
                valid_config: cfg,
                preflight_context: ctx,
                launch_spec: TurnLaunchSpec {
                    delivery_id: "del-h".to_owned(),
                    revision: 3,
                    role: "b".to_owned(),
                    model: "m".to_owned(),
                    args: vec![],
                    workspace_path: "/w".to_owned(),
                    env_refs: BTreeMap::new(),
                },
                secret_canary: CANARY.to_owned(),
            },
        )
    };
    let h_wrong_kind = run_harness(
        base_manifest("h-wrong", PluginKind::Cloud, "cloud.provision"),
        Default::default(),
    );
    assert!(
        h_wrong_kind
            .results
            .iter()
            .any(|r| r.scenario == ConformanceScenario::ManifestValidation && !r.passed)
    );
    let h_bad_del = run_harness(
        base_manifest("h-del", PluginKind::Harness, "harness.execute"),
        FaultBugFlags {
            corrupt_delivery_id: true,
            ..Default::default()
        },
    );
    assert!(
        h_bad_del
            .results
            .iter()
            .any(|r| r.scenario == ConformanceScenario::DisconnectTimeoutAndReplay && !r.passed)
    );
    let h_active = run_harness(
        base_manifest("h-act", PluginKind::Harness, "harness.execute"),
        FaultBugFlags {
            wrong_active_handles_after_shutdown: Some(2),
            ..Default::default()
        },
    );
    assert!(
        h_active
            .results
            .iter()
            .any(|r| r.scenario == ConformanceScenario::DeterministicCleanup && !r.passed)
    );

    // Cloud mutants: wrong kind, wrong request_id, active_handles = 2
    let run_cloud = |m: PluginManifest, bugs: FaultBugFlags| {
        let (cfg, ctx) = base_config_and_ctx(&m);
        let perms = m.permissions.clone();
        let avail = ctx.available_secrets.clone();
        let tok = format!("secret://plugins/{}/token", m.id);
        let mut p = CellCloudPlugin {
            state: std::cell::RefCell::new(MockState::new(m.clone(), bugs)),
            manifest: m,
            available: avail,
        };
        run_cloud_conformance(
            &mut p,
            &CloudConformanceFixture {
                valid_config: cfg,
                preflight_context: ctx,
                placement_request: PlacementRequest {
                    request_id: "req-c".to_owned(),
                    revision: 3,
                    target_placement: "gcp".to_owned(),
                    required_capabilities: BTreeSet::new(),
                    secret_refs: vec![SecretRef::parse(&tok).unwrap()],
                    requested_permissions: perms,
                },
                required_secret_refs: vec![SecretRef::parse(&tok).unwrap()],
                secret_canary: CANARY.to_owned(),
            },
        )
    };
    assert!(
        run_cloud(
            base_manifest("c-wrong", PluginKind::Bridge, "bridge.ingest"),
            Default::default()
        )
        .results
        .iter()
        .any(|r| r.scenario == ConformanceScenario::ManifestValidation && !r.passed)
    );
    assert!(
        run_cloud(
            base_manifest("c-req", PluginKind::Cloud, "cloud.provision"),
            FaultBugFlags {
                corrupt_request_id: true,
                ..Default::default()
            }
        )
        .results
        .iter()
        .any(|r| r.scenario == ConformanceScenario::DisconnectTimeoutAndReplay && !r.passed)
    );
    assert!(
        run_cloud(
            base_manifest("c-act", PluginKind::Cloud, "cloud.provision"),
            FaultBugFlags {
                wrong_active_handles_after_shutdown: Some(2),
                ..Default::default()
            }
        )
        .results
        .iter()
        .any(|r| r.scenario == ConformanceScenario::DeterministicCleanup && !r.passed)
    );

    // Sandbox mutants: wrong kind, no-op teardown, wrong operation_id/command_id/plugin_id/revision, active_handles = 2
    let run_sandbox = |m: PluginManifest, bugs: FaultBugFlags| {
        let (cfg, ctx) = base_config_and_ctx(&m);
        let perms = m.permissions.clone();
        let mut p = ReferenceSandboxPlugin {
            state: MockState::new(m, bugs),
        };
        run_sandbox_conformance(
            &mut p,
            &SandboxConformanceFixture {
                valid_config: cfg,
                preflight_context: ctx,
                sandbox_spec: SandboxSpec {
                    operation_id: "op-s".to_owned(),
                    revision: 3,
                    profile: "default".to_owned(),
                    image_digest: "sha256:placeholder".to_owned(),
                    workspace_path: "/w".to_owned(),
                    requested_permissions: perms,
                    secret_refs: vec![],
                },
                command_spec: CommandSpec {
                    command_id: "cmd-s".to_owned(),
                    revision: 3,
                    argv: vec!["true".to_owned()],
                    timeout_seconds: 10,
                },
                secret_canary: CANARY.to_owned(),
            },
        )
    };
    let sandbox_mutants = [
        (
            base_manifest("s-wrong", PluginKind::Harness, "harness.execute"),
            FaultBugFlags::default(),
            ConformanceScenario::ManifestValidation,
        ),
        (
            base_manifest("s-noop", PluginKind::Sandbox, "sandbox.exec"),
            FaultBugFlags {
                noop_teardown: true,
                ..Default::default()
            },
            ConformanceScenario::HappyPathLifecycle,
        ),
        (
            base_manifest("s-op", PluginKind::Sandbox, "sandbox.exec"),
            FaultBugFlags {
                corrupt_operation_id: true,
                ..Default::default()
            },
            ConformanceScenario::HappyPathLifecycle,
        ),
        (
            base_manifest("s-cmd", PluginKind::Sandbox, "sandbox.exec"),
            FaultBugFlags {
                corrupt_command_id: true,
                ..Default::default()
            },
            ConformanceScenario::HappyPathLifecycle,
        ),
        (
            base_manifest("s-pid", PluginKind::Sandbox, "sandbox.exec"),
            FaultBugFlags {
                corrupt_plugin_id: true,
                ..Default::default()
            },
            ConformanceScenario::HappyPathLifecycle,
        ),
        (
            base_manifest("s-rev", PluginKind::Sandbox, "sandbox.exec"),
            FaultBugFlags {
                corrupt_revision: true,
                ..Default::default()
            },
            ConformanceScenario::HappyPathLifecycle,
        ),
        (
            base_manifest("s-act", PluginKind::Sandbox, "sandbox.exec"),
            FaultBugFlags {
                wrong_active_handles_after_shutdown: Some(2),
                ..Default::default()
            },
            ConformanceScenario::DeterministicCleanup,
        ),
    ];
    for (m, bugs, expected) in sandbox_mutants {
        let rep = run_sandbox(m, bugs);
        assert!(
            rep.results
                .iter()
                .any(|r| r.scenario == expected && !r.passed),
            "sandbox mutant expected {expected:?} to fail, got {:?}",
            rep.results
        );
    }

    // Bridge wrong kind mutant
    let b_wrong = {
        let m = base_manifest("b-wrong", PluginKind::Sandbox, "sandbox.exec");
        let (cfg, ctx) = base_config_and_ctx(&m);
        let mut p = ReferenceBridgePlugin {
            state: MockState::new(m, Default::default()),
        };
        run_bridge_conformance(
            &mut p,
            &BridgeConformanceFixture {
                valid_config: cfg,
                preflight_context: ctx,
                envelope: BridgeEnvelope {
                    delivery_id: "evt-w".to_owned(),
                    revision: 3,
                    source: "gh".to_owned(),
                    event_type: "push".to_owned(),
                    sequence: 1,
                    payload_digest: "d".to_owned(),
                    payload: json!({}),
                },
                secret_canary: CANARY.to_owned(),
            },
        )
    };
    assert!(
        b_wrong
            .results
            .iter()
            .any(|r| r.scenario == ConformanceScenario::ManifestValidation && !r.passed)
    );
}
