use std::{
    collections::BTreeSet,
    path::Path,
    time::{Duration, Instant},
};

use tixology_agent_kubernetes::{
    CreatePod, DeletePod, KubernetesApi, Lookup, Revoke, ScopeApi, ScopeEvidence,
    Snapshot as K8sSnapshot, Worker,
};
use tixology_agent_provider::{Effect, EffectRequest, Fence};
use tixology_config_core::{CliOverrides, resolve_central_config};
use tixology_plugin_sandbox_kubernetes::{
    KubernetesPlugin, KubernetesResolvedConfig, KubernetesSession, KubernetesWorkloadParams,
    manifest, register_plugin, resolve_kubernetes_config,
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
fn kubernetes_plugin_passes_8_scenario_conformance_suite() {
    let m = manifest();
    let resolved = KubernetesResolvedConfig {
        namespace: "tix-workers".to_owned(),
        context: Some("dev-cluster".to_owned()),
        profile: None,
    };
    let mut plugin =
        KubernetesPlugin::with_mock_backend(resolved.clone()).expect("valid kubernetes plugin");
    let config = resolved.to_plugin_config(6, m.permissions.clone());
    let fixture = SandboxConformanceFixture {
        valid_config: config.clone(),
        preflight_context: PreflightContext {
            plugin_id: m.id.clone(),
            platform: PluginPlatform::Macos,
            expected_revision: 6,
            available_secrets: BTreeSet::new(),
            granted_permissions: m.permissions.clone(),
            config,
        },
        sandbox_spec: SandboxSpec {
            operation_id: "op-k8s-1".to_owned(),
            revision: 6,
            profile: "default".to_owned(),
            image_digest: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                .to_owned(),
            workspace_path: "/work".to_owned(),
            requested_permissions: m.permissions.clone(),
            secret_refs: Vec::new(),
        },
        command_spec: CommandSpec {
            command_id: "cmd-k8s-1".to_owned(),
            revision: 6,
            argv: vec!["cargo".to_owned(), "--version".to_owned()],
            timeout_seconds: 30,
        },
        secret_canary: "k8s_CANARY_TOKEN_445566".to_owned(),
    };

    let report = run_sandbox_conformance(&mut plugin, &fixture);
    assert_conformance_passed(&report).expect("kubernetes conformance must pass");
    assert_eq!(report.results.len(), 8);
    assert_eq!(plugin.backend().active_count(), 0);
}

struct MockK8sApi {
    cluster: String,
}

impl KubernetesApi for MockK8sApi {
    fn cluster(&self) -> &str {
        &self.cluster
    }

    fn create(&mut self, _request: &CreatePod, _deadline: Instant) -> Option<K8sSnapshot> {
        None
    }

    fn lookup(&mut self, _request: &Lookup, _deadline: Instant) -> Option<K8sSnapshot> {
        None
    }

    fn delete(&mut self, _request: &DeletePod, _deadline: Instant) -> Option<K8sSnapshot> {
        None
    }
}

struct MockScopeApi;

impl ScopeApi for MockScopeApi {
    fn inspect(&mut self, _worker: &Worker, _deadline: Instant) -> Option<ScopeEvidence> {
        None
    }

    fn revoke(&mut self, _request: &Revoke, _deadline: Instant) -> Option<ScopeEvidence> {
        None
    }
}

#[test]
fn composes_agent_kubernetes_session_and_resolves_profiles() {
    let raw = r#"
schema_version = 1
[sandboxes.kubernetes]
namespace = "tix-base"
[sandboxes.kubernetes.profiles.staging]
namespace = "tix-staging"
context = "gke-staging"
"#;
    let central = resolve_central_config(Some(raw), None, &CliOverrides::default()).unwrap();
    let cfg = resolve_kubernetes_config(&central.config, Some("staging")).unwrap();
    assert_eq!(cfg.namespace, "tix-staging");
    assert_eq!(cfg.context.as_deref(), Some("gke-staging"));

    let params = KubernetesWorkloadParams {
        project: "tixology".to_owned(),
        operator: "a".repeat(64),
        cluster: "cluster-1".to_owned(),
        worker_account: "tix-worker".to_owned(),
        controller_account: "tix-controller".to_owned(),
        image: "ghcr.io/epiphytic/tix-worker@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned(),
        cpu_millis_per_unit: 1000,
        memory_mib_per_unit: 1024,
        storage_mib_per_unit: 2048,
        max_units: 4,
        max_concurrency: 2,
        unit_cost: 5,
        max_cost: 20,
        max_active_seconds: 1800,
        provision_until_ms: 1_700_000_000_000,
        capabilities: BTreeSet::new(),
    };
    let session = KubernetesSession::new(
        &cfg,
        &params,
        MockK8sApi {
            cluster: "cluster-1".to_owned(),
        },
        MockScopeApi,
    )
    .unwrap();
    assert_eq!(session.provider_name(), "kubernetes");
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
            host_key: "b".repeat(64),
        },
        effect: Effect::Create { units: 1 },
        operation: "0".repeat(64),
        resource: None,
        inspection: None,
        now_ms: 1_699_999_000_000,
        timeout: Duration::from_secs(1),
    };
    assert!(!session.accepts(&bad_req));
}

#[test]
fn registry_validates_kubernetes_plugin_against_repository_central_config() {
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
    assert!(report.validated_plugins.contains(&"kubernetes".to_owned()));
}
