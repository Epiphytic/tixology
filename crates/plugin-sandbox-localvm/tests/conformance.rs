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
    session
        .provider_evidence("4b891018", "ready")
        .validate()
        .unwrap();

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
