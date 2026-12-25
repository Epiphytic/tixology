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
    let ev1 = session.provider_evidence("4b891018", "ready");
    ev1.validate().unwrap();
    let other_cfg = KubernetesResolvedConfig {
        namespace: "tix-other".to_owned(),
        context: None,
        profile: None,
    };
    let other_session = KubernetesSession::new(
        &other_cfg,
        &params,
        MockK8sApi {
            cluster: "cluster-1".to_owned(),
        },
        MockScopeApi,
    )
    .unwrap();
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

#[derive(Default)]
struct FlakyK8sBackend {
    pods: BTreeSet<String>,
    fail_delete: BTreeSet<String>,
    short_id: Option<String>,
    exec_timeouts: Vec<u32>,
    delete_attempts: Vec<String>,
}

impl tixology_plugin_sandbox_kubernetes::KubernetesSandboxBackend for FlakyK8sBackend {
    fn create_pod(
        &mut self,
        operation_id: &str,
        _namespace: &str,
        _image_digest: &str,
    ) -> Result<String, tixology_plugin_sdk::PluginError> {
        let id = self
            .short_id
            .take()
            .unwrap_or_else(|| format!("{operation_id:0>32}"));
        self.pods.insert(id.clone());
        Ok(id)
    }

    fn exec_pod(
        &mut self,
        pod_uid: &str,
        _command_id: &str,
        argv: &[String],
        timeout_seconds: u32,
    ) -> Result<
        tixology_plugin_sandbox_kubernetes::KubernetesExecOutput,
        tixology_plugin_sdk::PluginError,
    > {
        self.exec_timeouts.push(timeout_seconds);
        if !self.pods.contains(pod_uid) {
            return Err(tixology_plugin_sdk::PluginError::new(
                tixology_plugin_sdk::PluginErrorKind::NotFound,
                "pod_not_found",
                "missing",
            ));
        }
        Ok(tixology_plugin_sandbox_kubernetes::KubernetesExecOutput {
            exit_code: if argv.first().map(String::as_str) == Some("false") {
                1
            } else {
                0
            },
            stdout: Vec::new(),
            stderr: Vec::new(),
        })
    }

    fn delete_pod(&mut self, pod_uid: &str) -> Result<(), tixology_plugin_sdk::PluginError> {
        self.delete_attempts.push(pod_uid.to_owned());
        if self.fail_delete.remove(pod_uid) {
            return Err(tixology_plugin_sdk::PluginError::retryable(
                tixology_plugin_sdk::PluginErrorKind::Timeout,
                "delete_timeout",
                "transient timeout",
            ));
        }
        self.pods.remove(pod_uid);
        Ok(())
    }
}

#[test]
fn kubernetes_negative_conformance_revision_pinning_cleanup_isolation_and_timeout() {
    use tixology_plugin_sdk::{ConformanceHooks, SandboxPlugin, TixPlugin};

    let m = manifest();
    let resolved = KubernetesResolvedConfig {
        namespace: "tix-workers".to_owned(),
        context: Some("dev-cluster".to_owned()),
        profile: None,
    };
    let mut plugin = KubernetesPlugin::new(resolved.clone(), FlakyK8sBackend::default()).unwrap();
    let spec = SandboxSpec {
        operation_id: "k1".to_owned(),
        revision: 6,
        profile: "default".to_owned(),
        image_digest: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            .to_owned(),
        workspace_path: "/work".to_owned(),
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
            expected_revision: 6,
            available_secrets: BTreeSet::new(),
            granted_permissions: m.permissions.clone(),
            config: resolved.to_plugin_config(6, m.permissions.clone()),
        })
        .unwrap();

    // Unpinned/evil images and mismatched revisions must fail closed.
    let mut evil_img = spec.clone();
    evil_img.image_digest = "evil/img:latest".to_owned();
    assert_eq!(
        plugin.prepare(&evil_img).unwrap_err().code,
        "invalid_image_digest"
    );
    let mut stale = spec.clone();
    stale.revision = 1;
    assert_eq!(plugin.prepare(&stale).unwrap_err().code, "stale_revision");

    // Short pod UID must clean up without panicking.
    plugin.backend_mut().short_id = Some("short".to_owned());
    assert_eq!(plugin.prepare(&spec).unwrap_err().code, "invalid_pod_uid");
    assert!(plugin.backend().pods.is_empty());

    // Cross-sandbox command_id isolation, changed argv conflict, and timeout forwarding.
    let h1 = plugin.prepare(&spec).unwrap();
    let mut spec2 = spec.clone();
    spec2.operation_id = "k2".to_owned();
    let h2 = plugin.prepare(&spec2).unwrap();
    let cmd1 = CommandSpec {
        command_id: "cmd".to_owned(),
        revision: 6,
        argv: vec!["true".to_owned()],
        timeout_seconds: 15,
    };
    assert_eq!(plugin.exec(&h1, &cmd1).unwrap().exit_code, 0);
    let cmd2 = CommandSpec {
        argv: vec!["false".to_owned()],
        timeout_seconds: 25,
        ..cmd1.clone()
    };
    assert_eq!(
        plugin.exec(&h1, &cmd2).unwrap_err().code,
        "exec_idempotency_conflict"
    );
    assert_eq!(plugin.exec(&h2, &cmd2).unwrap().exit_code, 1);
    assert_eq!(plugin.backend().exec_timeouts, vec![15, 25]);

    // Failed teardown retains handle; shutdown attempts every handle and reports remaining leaks.
    let id1 = format!("{:0>32}", h1.operation_id);
    let id2 = format!("{:0>32}", h2.operation_id);
    plugin.backend_mut().fail_delete.insert(id1.clone());
    assert_eq!(plugin.teardown(&h1).unwrap_err().code, "delete_timeout");
    assert_eq!(plugin.leaked_resources(), 2);
    plugin.backend_mut().fail_delete.insert(id1);
    assert_eq!(plugin.shutdown().unwrap_err().code, "shutdown_incomplete");
    assert!(plugin.backend().delete_attempts.contains(&id2));
    assert_eq!(plugin.leaked_resources(), 1);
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
