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
            plugin_id: self.manifest.id.clone(),
            ready: true,
            revision: ctx.expected_revision,
            checks: vec![PreflightCheck {
                name: "ready".to_owned(),
                passed: true,
                message: "all checks passed".to_owned(),
            }],
        })
    }

    fn health(&self) -> HealthStatus {
        HealthStatus {
            state: self.health,
            message: "ok".to_owned(),
            active_handles: self.handles.len(),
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
            delivery_id: spec.delivery_id.clone(),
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
            request_id: req.request_id.clone(),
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
            operation_id: spec.operation_id.clone(),
            plugin_id: self.state.manifest.id.clone(),
            revision: spec.revision,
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
            command_id: cmd.command_id.clone(),
            exit_code: 0,
            stdout_digest: "out".to_owned(),
            stderr_digest: "err".to_owned(),
            replayed: false,
        })
    }
    fn teardown(&mut self, handle: &SandboxHandle) -> Result<(), PluginError> {
        if !self.state.bugs.leak_resource_on_shutdown {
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
            delivery_id: event.delivery_id.clone(),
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
