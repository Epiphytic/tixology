use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use tixology_agent_localvm::{
    Guest, Hypervisor, Isolation, Lookup, Network, Observation as VmObservation, lima_vz_config,
};
use tixology_agent_provider::{Effect, EffectRequest, Fence};
use tixology_config_core::{CliOverrides, resolve_central_config};
use tixology_plugin_sandbox_localvm::{
    LocalVmPlugin, LocalVmResolvedConfig, LocalVmSession, LocalVmWorkloadParams, manifest,
    register_plugin, resolve_localvm_config,
};
use tixology_plugin_sdk::{
    CommandSpec, PluginPlatform, PluginRegistry, PreflightContext, SandboxConformanceFixture,
    SandboxSpec, StartupPolicy, assert_conformance_passed, run_sandbox_conformance,
};

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
}

#[test]
fn localvm_plugin_passes_8_scenario_conformance_suite() {
    let m = manifest();
    let resolved = LocalVmResolvedConfig {
        profile: "default".to_owned(),
        selected_profile_key: None,
    };
    let mut plugin =
        LocalVmPlugin::with_mock_backend(resolved.clone()).expect("valid localvm plugin");
    let config = resolved.to_plugin_config(4, m.permissions.clone());
    let fixture = SandboxConformanceFixture {
        valid_config: config.clone(),
        preflight_context: PreflightContext {
            plugin_id: m.id.clone(),
            platform: PluginPlatform::Macos,
            expected_revision: 4,
            available_secrets: BTreeSet::new(),
            granted_permissions: m.permissions.clone(),
            config,
        },
        sandbox_spec: SandboxSpec {
            operation_id: "op-vm-1".to_owned(),
            revision: 4,
            profile: "default".to_owned(),
            image_digest: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                .to_owned(),
            workspace_path: "/tmp/work".to_owned(),
            requested_permissions: m.permissions.clone(),
            secret_refs: Vec::new(),
        },
        command_spec: CommandSpec {
            command_id: "cmd-vm-1".to_owned(),
            revision: 4,
            argv: vec!["uname".to_owned(), "-a".to_owned()],
            timeout_seconds: 30,
        },
        secret_canary: "localvm_CANARY_TOKEN_112233".to_owned(),
    };

    let report = run_sandbox_conformance(&mut plugin, &fixture);
    assert_conformance_passed(&report).expect("localvm conformance must pass");
    assert_eq!(report.results.len(), 8);
    assert_eq!(plugin.backend().active_count(), 0);
}

struct MockHypervisor;

impl Hypervisor for MockHypervisor {
    fn create(
        &mut self,
        _request: &tixology_agent_localvm::Boot<'_>,
        _deadline: Instant,
    ) -> Option<VmObservation> {
        None
    }

    fn lookup(&mut self, _request: &Lookup, _deadline: Instant) -> Option<VmObservation> {
        None
    }

    fn dispose(
        &mut self,
        _expected: &Guest,
        _operation: &str,
        _deadline: Instant,
    ) -> Option<VmObservation> {
        None
    }
}

#[test]
fn composes_agent_localvm_session_and_lima_vz_config() {
    let raw = r#"
schema_version = 1
[sandboxes.localvm]
profile = "base"
[sandboxes.localvm.profiles.isolated]
profile = "isolated-v2"
"#;
    let central = resolve_central_config(Some(raw), None, &CliOverrides::default()).unwrap();
    let cfg = resolve_localvm_config(&central.config, Some("isolated")).unwrap();
    assert_eq!(cfg.profile, "isolated-v2");

    let params = LocalVmWorkloadParams {
        host: "mac-studio-01".to_owned(),
        image: PathBuf::from("/private/images/base.qcow2"),
        image_sha256: [7; 32],
        export_root: None,
        mounts: Vec::new(),
        network: Network::Disconnected,
        disk_mib: 8192,
        memory_mib: 2048,
        vcpus: 2,
        capabilities: BTreeSet::new(),
        cost: 1,
        max_cost: 4,
        max_concurrency: 2,
        provision_until_ms: 1_700_000_000_000,
        guest_expiry_ms: 1_700_003_600_000,
    };
    let session = LocalVmSession::open(&cfg, &params, MockHypervisor).unwrap();
    assert_eq!(session.provider_name(), "localvm");
    let ev1 = session.provider_evidence("4b891018", "ready");
    ev1.validate().unwrap();
    let other_cfg = LocalVmResolvedConfig {
        profile: "other-profile".to_owned(),
        selected_profile_key: None,
    };
    let other_session = LocalVmSession::open(&other_cfg, &params, MockHypervisor).unwrap();
    assert_ne!(
        ev1.config_digest,
        other_session
            .provider_evidence("4b891018", "ready")
            .config_digest
    );

    let bad_req = EffectRequest {
        fence: Fence {
            project: "tixology".to_owned(),
            provider: "other".to_owned(),
            generation: 1,
            shortage: "s1".to_owned(),
            definition: [0; 32],
            token: [1; 32],
            host_key: "h1".to_owned(),
        },
        effect: Effect::Create { units: 1 },
        operation: "op-1".to_owned(),
        resource: None,
        inspection: None,
        now_ms: 1_699_999_000_000,
        timeout: Duration::from_secs(1),
    };
    assert!(!session.accepts(&bad_req));

    let isolation = Isolation {
        image_sha256: [7; 32],
        mounts: Vec::new(),
        network: Network::TrustedNat,
        disk_mib: 8192,
        memory_mib: 2048,
        vcpus: 2,
        expires_at_ms: 1_700_003_600_000,
    };
    let lima = lima_vz_config(Path::new("/private/images/base.qcow2"), &isolation).unwrap();
    assert_eq!(lima["vmType"], "vz");
}

#[derive(Default)]
struct FlakyVmBackend {
    guests: BTreeSet<String>,
    fail_dispose: BTreeSet<String>,
    short_id: Option<String>,
    exec_timeouts: Vec<u32>,
    dispose_attempts: Vec<String>,
}

impl tixology_plugin_sandbox_localvm::LocalVmExecBackend for FlakyVmBackend {
    fn boot_guest(
        &mut self,
        operation_id: &str,
        _profile: &str,
        _image_digest: &str,
    ) -> Result<String, tixology_plugin_sdk::PluginError> {
        let id = self
            .short_id
            .take()
            .unwrap_or_else(|| format!("{operation_id:0>32}"));
        self.guests.insert(id.clone());
        Ok(id)
    }

    fn exec_guest(
        &mut self,
        guest_id: &str,
        _command_id: &str,
        argv: &[String],
        timeout_seconds: u32,
    ) -> Result<tixology_plugin_sandbox_localvm::LocalVmExecOutput, tixology_plugin_sdk::PluginError>
    {
        self.exec_timeouts.push(timeout_seconds);
        if !self.guests.contains(guest_id) {
            return Err(tixology_plugin_sdk::PluginError::new(
                tixology_plugin_sdk::PluginErrorKind::NotFound,
                "guest_not_found",
                "missing",
            ));
        }
        Ok(tixology_plugin_sandbox_localvm::LocalVmExecOutput {
            exit_code: if argv.first().map(String::as_str) == Some("false") {
                1
            } else {
                0
            },
            stdout: Vec::new(),
            stderr: Vec::new(),
        })
    }

    fn dispose_guest(&mut self, guest_id: &str) -> Result<(), tixology_plugin_sdk::PluginError> {
        self.dispose_attempts.push(guest_id.to_owned());
        if self.fail_dispose.remove(guest_id) {
            return Err(tixology_plugin_sdk::PluginError::retryable(
                tixology_plugin_sdk::PluginErrorKind::Timeout,
                "dispose_timeout",
                "transient timeout",
            ));
        }
        self.guests.remove(guest_id);
        Ok(())
    }
}

#[test]
fn localvm_negative_conformance_revision_pinning_cleanup_isolation_and_timeout() {
    use tixology_plugin_sdk::{ConformanceHooks, SandboxPlugin, TixPlugin};

    let m = manifest();
    let resolved = LocalVmResolvedConfig {
        profile: "pinned".to_owned(),
        selected_profile_key: None,
    };
    let mut plugin = LocalVmPlugin::new(resolved.clone(), FlakyVmBackend::default()).unwrap();
    let spec = SandboxSpec {
        operation_id: "vm1".to_owned(),
        revision: 4,
        profile: "pinned".to_owned(),
        image_digest: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            .to_owned(),
        workspace_path: "/tmp/work".to_owned(),
        requested_permissions: m.permissions.clone(),
        secret_refs: Vec::new(),
    };
    assert_eq!(
        plugin.prepare(&spec).unwrap_err().code,
        "preflight_required"
    );

    plugin
        .preflight(&PreflightContext {
            plugin_id: m.id.clone(),
            platform: PluginPlatform::Macos,
            expected_revision: 4,
            available_secrets: BTreeSet::new(),
            granted_permissions: m.permissions.clone(),
            config: resolved.to_plugin_config(4, m.permissions.clone()),
        })
        .unwrap();

    // Revision, profile, and image bypass must fail closed.
    let mut stale = spec.clone();
    stale.revision = 1;
    assert_eq!(plugin.prepare(&stale).unwrap_err().code, "stale_revision");
    let mut bad_prof = spec.clone();
    bad_prof.profile = "other".to_owned();
    assert_eq!(
        plugin.prepare(&bad_prof).unwrap_err().code,
        "profile_mismatch"
    );
    let mut bad_img = spec.clone();
    bad_img.image_digest = "--garbage".to_owned();
    assert_eq!(
        plugin.prepare(&bad_img).unwrap_err().code,
        "invalid_image_digest"
    );

    // Short backend ID must clean up without panicking.
    plugin.backend_mut().short_id = Some("tiny".to_owned());
    assert_eq!(plugin.prepare(&spec).unwrap_err().code, "invalid_guest_id");
    assert!(plugin.backend().guests.is_empty());

    // Cross-sandbox command_id isolation, changed argv conflict, and timeout forwarding.
    let h1 = plugin.prepare(&spec).unwrap();
    let mut spec2 = spec.clone();
    spec2.operation_id = "vm2".to_owned();
    let h2 = plugin.prepare(&spec2).unwrap();
    let cmd1 = CommandSpec {
        command_id: "c1".to_owned(),
        revision: 4,
        argv: vec!["true".to_owned()],
        timeout_seconds: 12,
    };
    assert_eq!(plugin.exec(&h1, &cmd1).unwrap().exit_code, 0);
    let cmd2 = CommandSpec {
        argv: vec!["false".to_owned()],
        timeout_seconds: 19,
        ..cmd1.clone()
    };
    assert_eq!(
        plugin.exec(&h1, &cmd2).unwrap_err().code,
        "exec_idempotency_conflict"
    );
    assert_eq!(plugin.exec(&h2, &cmd2).unwrap().exit_code, 1);
    assert_eq!(plugin.backend().exec_timeouts, vec![12, 19]);

    // Failed teardown retains handle; shutdown attempts every handle and reports remaining leaks.
    let id1 = format!("{:0>32}", h1.operation_id);
    let id2 = format!("{:0>32}", h2.operation_id);
    plugin.backend_mut().fail_dispose.insert(id1.clone());
    assert_eq!(plugin.teardown(&h1).unwrap_err().code, "dispose_timeout");
    assert_eq!(plugin.leaked_resources(), 2);
    plugin.backend_mut().fail_dispose.insert(id1);
    assert_eq!(plugin.shutdown().unwrap_err().code, "shutdown_incomplete");
    assert!(plugin.backend().dispose_attempts.contains(&id2));
    assert_eq!(plugin.leaked_resources(), 1);
}

#[test]
fn registry_validates_localvm_plugin_against_repository_central_config() {
    let mut registry = PluginRegistry::new();
    register_plugin(&mut registry).unwrap();

    let raw = std::fs::read_to_string(repo_root().join(".tixology/config.toml")).unwrap();
    let cfg = resolve_central_config(Some(&raw), None, &CliOverrides::default()).unwrap();
    let policy = StartupPolicy {
        platform: PluginPlatform::Macos,
        permission_ceiling: Default::default(),
        require_enabled_registered: false,
        available_secrets: None,
    };
    let report = registry.validate_startup(&cfg.config, &policy).unwrap();
    assert!(report.valid);
    assert!(report.validated_plugins.contains(&"localvm".to_owned()));
}
