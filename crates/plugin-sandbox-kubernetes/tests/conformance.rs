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
        operator: "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798".to_owned(),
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

#[derive(Clone, Default)]
struct StubK8sState {
    pods: std::sync::Arc<
        std::sync::Mutex<std::collections::BTreeMap<String, tixology_agent_kubernetes::Pod>>,
    >,
    scopes: std::sync::Arc<
        std::sync::Mutex<std::collections::BTreeMap<String, tixology_agent_kubernetes::ScopeState>>,
    >,
    create_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    drop_next_create_reply: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

struct StubK8sApi {
    cluster: String,
    state: StubK8sState,
}

impl KubernetesApi for StubK8sApi {
    fn cluster(&self) -> &str {
        &self.cluster
    }

    fn create(&mut self, request: &CreatePod, _deadline: Instant) -> Option<K8sSnapshot> {
        self.state
            .create_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let uid = format!("pod-{}", &request.lookup.operation[..24]);
        let pod = tixology_agent_kubernetes::Pod {
            worker: Worker {
                address: request.lookup.address.clone(),
                owner: request.lookup.owner.clone(),
                uid: uid.clone(),
                units: request.lookup.units,
            },
            create_operation: request.lookup.operation.clone(),
            resource_version: "1".to_owned(),
            status: tixology_agent_kubernetes::PodStatus::Ready,
            execution_stopped: false,
            manifest: request.manifest.clone(),
        };
        self.state
            .pods
            .lock()
            .unwrap()
            .insert(uid.clone(), pod.clone());
        self.state.scopes.lock().unwrap().insert(
            uid,
            tixology_agent_kubernetes::ScopeState::Enabled {
                grant: "grant-1".to_owned(),
                expires_at: 2_000_000_000_000,
                claim: None,
            },
        );
        if self
            .state
            .drop_next_create_reply
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return None;
        }
        Some(K8sSnapshot {
            lookup: request.lookup.clone(),
            evidence: tixology_agent_kubernetes::Evidence::Pod(Box::new(pod)),
        })
    }

    fn lookup(&mut self, request: &Lookup, _deadline: Instant) -> Option<K8sSnapshot> {
        let pods = self.state.pods.lock().unwrap();
        let found = if let Some(uid) = &request.uid {
            pods.get(uid).cloned()
        } else {
            pods.values()
                .find(|p| p.create_operation == request.operation)
                .cloned()
        };
        let evidence = match found {
            Some(p) => tixology_agent_kubernetes::Evidence::Pod(Box::new(p)),
            None => match &request.uid {
                Some(uid) => tixology_agent_kubernetes::Evidence::Gone { uid: uid.clone() },
                None => tixology_agent_kubernetes::Evidence::NeverCreated,
            },
        };
        Some(K8sSnapshot {
            lookup: request.clone(),
            evidence,
        })
    }

    fn delete(&mut self, request: &DeletePod, _deadline: Instant) -> Option<K8sSnapshot> {
        self.state.pods.lock().unwrap().remove(&request.uid);
        Some(K8sSnapshot {
            lookup: request.lookup.clone(),
            evidence: tixology_agent_kubernetes::Evidence::Gone {
                uid: request.uid.clone(),
            },
        })
    }
}

struct StubScopeApi {
    state: StubK8sState,
}

impl ScopeApi for StubScopeApi {
    fn inspect(&mut self, worker: &Worker, _deadline: Instant) -> Option<ScopeEvidence> {
        let state = self
            .state
            .scopes
            .lock()
            .unwrap()
            .get(&worker.uid)
            .cloned()
            .unwrap_or(tixology_agent_kubernetes::ScopeState::Revoked);
        Some(ScopeEvidence {
            worker: worker.clone(),
            state,
        })
    }

    fn revoke(&mut self, request: &Revoke, _deadline: Instant) -> Option<ScopeEvidence> {
        self.state.scopes.lock().unwrap().insert(
            request.retirement.worker.uid.clone(),
            tixology_agent_kubernetes::ScopeState::Revoked,
        );
        Some(ScopeEvidence {
            worker: request.retirement.worker.clone(),
            state: tixology_agent_kubernetes::ScopeState::Revoked,
        })
    }
}

struct StubPodExec {
    state: StubK8sState,
    fail_stop: bool,
    fail_revoke: bool,
}

impl tixology_plugin_sandbox_kubernetes::KubernetesPodExec for StubPodExec {
    fn exec_pod(
        &mut self,
        _pod_uid: &str,
        command_id: &str,
        argv: &[String],
        _timeout_seconds: u32,
    ) -> Result<
        tixology_plugin_sandbox_kubernetes::KubernetesExecOutput,
        tixology_plugin_sdk::PluginError,
    > {
        Ok(tixology_plugin_sandbox_kubernetes::KubernetesExecOutput {
            exit_code: 0,
            stdout: format!("{command_id}:{}", argv.join(" ")).into_bytes(),
            stderr: Vec::new(),
        })
    }

    fn stop_pod(
        &mut self,
        pod_uid: &str,
        _timeout_seconds: u32,
    ) -> Result<(), tixology_plugin_sdk::PluginError> {
        if self.fail_stop {
            return Err(tixology_plugin_sdk::PluginError::new(
                tixology_plugin_sdk::PluginErrorKind::Io,
                "stop_failed",
                "pod already gone",
            ));
        }
        if let Some(pod) = self.state.pods.lock().unwrap().get_mut(pod_uid) {
            pod.execution_stopped = true;
            pod.status = tixology_agent_kubernetes::PodStatus::Terminated;
        }
        Ok(())
    }

    fn revoke_pod_scope(
        &mut self,
        pod_uid: &str,
        _timeout_seconds: u32,
    ) -> Result<(), tixology_plugin_sdk::PluginError> {
        if self.fail_revoke {
            return Err(tixology_plugin_sdk::PluginError::new(
                tixology_plugin_sdk::PluginErrorKind::Io,
                "revoke_failed",
                "scope already revoked",
            ));
        }
        self.state.scopes.lock().unwrap().insert(
            pod_uid.to_owned(),
            tixology_agent_kubernetes::ScopeState::Revoked,
        );
        Ok(())
    }
}

#[test]
fn kubernetes_session_backend_end_to_end_stop_revoke_mismatch_reconcile_and_clock() {
    use std::sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    };
    use tixology_plugin_sandbox_kubernetes::KubernetesSessionBackend;
    use tixology_plugin_sdk::{ConformanceHooks, SandboxPlugin, TixPlugin};

    let img_digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let cfg = KubernetesResolvedConfig {
        namespace: "tix-workers".to_owned(),
        context: Some("dev-cluster".to_owned()),
        profile: None,
    };
    let params = KubernetesWorkloadParams {
        project: "tixology".to_owned(),
        operator: "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798".to_owned(),
        cluster: "cluster-1".to_owned(),
        worker_account: "tix-worker".to_owned(),
        controller_account: "tix-controller".to_owned(),
        image: format!("ghcr.io/epiphytic/tix-worker@{img_digest}"),
        cpu_millis_per_unit: 1000,
        memory_mib_per_unit: 1024,
        storage_mib_per_unit: 2048,
        max_units: 4,
        max_concurrency: 2,
        unit_cost: 5,
        max_cost: 20,
        max_active_seconds: 1800,
        provision_until_ms: 1_700_000_010_000,
        capabilities: BTreeSet::new(),
    };

    let state = StubK8sState::default();
    let clock_val = Arc::new(AtomicU64::new(1_700_000_000_000));
    let clock_ref = clock_val.clone();
    let session = KubernetesSession::new(
        &cfg,
        &params,
        StubK8sApi {
            cluster: "cluster-1".to_owned(),
            state: state.clone(),
        },
        StubScopeApi {
            state: state.clone(),
        },
    )
    .unwrap();
    let backend = KubernetesSessionBackend::with_clock(
        session,
        StubPodExec {
            state: state.clone(),
            fail_stop: false,
            fail_revoke: false,
        },
        "tixology".to_owned(),
        "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5".to_owned(),
        1,
        Arc::new(move || clock_ref.load(Ordering::SeqCst)),
    );
    let mut plugin = KubernetesPlugin::new(cfg.clone(), backend).unwrap();
    let m = manifest();

    // Namespace mismatch fails closed with zero API calls.
    let wrong_ns = KubernetesResolvedConfig {
        namespace: "ns-b".to_owned(),
        ..cfg.clone()
    };
    plugin
        .preflight(&PreflightContext {
            plugin_id: m.id.clone(),
            platform: PluginPlatform::Macos,
            expected_revision: 1,
            available_secrets: BTreeSet::new(),
            granted_permissions: m.permissions.clone(),
            config: wrong_ns.to_plugin_config(1, m.permissions.clone()),
        })
        .unwrap();
    let spec = SandboxSpec {
        operation_id: "e2e-k8s-01".to_owned(),
        revision: 1,
        profile: "default".to_owned(),
        image_digest: img_digest.to_owned(),
        workspace_path: "/work".to_owned(),
        requested_permissions: m.permissions.clone(),
        secret_refs: Vec::new(),
    };
    assert_eq!(
        plugin.prepare(&spec).unwrap_err().code,
        "namespace_mismatch"
    );
    assert_eq!(state.create_calls.load(Ordering::SeqCst), 0);

    // Preflight with matching namespace; image mismatch fails closed.
    plugin
        .preflight(&PreflightContext {
            plugin_id: m.id.clone(),
            platform: PluginPlatform::Macos,
            expected_revision: 2,
            available_secrets: BTreeSet::new(),
            granted_permissions: m.permissions.clone(),
            config: cfg.to_plugin_config(2, m.permissions.clone()),
        })
        .unwrap();
    let spec = SandboxSpec {
        revision: 2,
        ..spec
    };
    assert_eq!(
        plugin
            .prepare(&SandboxSpec {
                image_digest: format!("sha256:{}", "2".repeat(64)),
                ..spec.clone()
            })
            .unwrap_err()
            .code,
        "image_digest_mismatch"
    );
    assert_eq!(state.create_calls.load(Ordering::SeqCst), 0);

    // End-to-end prepare -> exec -> stop -> revoke -> delete succeeds with 0 leaks.
    let h = plugin.prepare(&spec).unwrap();
    assert_eq!(state.create_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        plugin
            .exec(
                &h,
                &CommandSpec {
                    command_id: "cmd-1".to_owned(),
                    revision: 2,
                    argv: vec!["cargo".to_owned()],
                    timeout_seconds: 10,
                },
            )
            .unwrap()
            .exit_code,
        0
    );
    plugin.teardown(&h).unwrap();
    assert_eq!(plugin.leaked_resources(), 0);
    assert!(state.pods.lock().unwrap().is_empty());

    // Lost create reply reconciles and deletes orphan pod.
    state.drop_next_create_reply.store(true, Ordering::SeqCst);
    assert_eq!(
        plugin
            .prepare(&SandboxSpec {
                operation_id: "e2e-k8s-lost".to_owned(),
                ..spec.clone()
            })
            .unwrap_err()
            .code,
        "kubernetes_create_failed"
    );
    assert!(state.pods.lock().unwrap().is_empty());
    assert_eq!(plugin.leaked_resources(), 0);

    // Revision advancing 2 -> 3 rejects replay while old handle still tears down cleanly.
    let h_rev2 = plugin
        .prepare(&SandboxSpec {
            operation_id: "e2e-k8s-rev".to_owned(),
            ..spec.clone()
        })
        .unwrap();
    plugin
        .preflight(&PreflightContext {
            plugin_id: m.id.clone(),
            platform: PluginPlatform::Macos,
            expected_revision: 3,
            available_secrets: BTreeSet::new(),
            granted_permissions: m.permissions.clone(),
            config: cfg.to_plugin_config(3, m.permissions.clone()),
        })
        .unwrap();
    assert_eq!(
        plugin
            .prepare(&SandboxSpec {
                operation_id: "e2e-k8s-rev".to_owned(),
                revision: 3,
                ..spec.clone()
            })
            .unwrap_err()
            .code,
        "stale_revision"
    );
    plugin.teardown(&h_rev2).unwrap();
    assert_eq!(plugin.leaked_resources(), 0);

    // Advancing injected clock past provision_until_ms rejects new creates.
    clock_val.store(1_700_000_015_000, Ordering::SeqCst);
    assert_eq!(
        plugin
            .prepare(&SandboxSpec {
                operation_id: "e2e-k8s-late".to_owned(),
                revision: 3,
                ..spec.clone()
            })
            .unwrap_err()
            .code,
        "kubernetes_request_rejected"
    );

    // Retryable exec Timeout must STILL be treated as unknown (no blind retry).
    struct RetryTimeoutK8s {
        inner: FlakyK8sBackend,
        calls: usize,
    }
    impl tixology_plugin_sandbox_kubernetes::KubernetesSandboxBackend for RetryTimeoutK8s {
        fn create_pod(
            &mut self,
            op: &str,
            ns: &str,
            img: &str,
        ) -> Result<String, tixology_plugin_sdk::PluginError> {
            self.inner.create_pod(op, ns, img)
        }
        fn exec_pod(
            &mut self,
            _uid: &str,
            _cid: &str,
            _argv: &[String],
            _to: u32,
        ) -> Result<
            tixology_plugin_sandbox_kubernetes::KubernetesExecOutput,
            tixology_plugin_sdk::PluginError,
        > {
            self.calls += 1;
            Err(tixology_plugin_sdk::PluginError::retryable(
                tixology_plugin_sdk::PluginErrorKind::Timeout,
                "k8s_timeout",
                "retryable timeout",
            ))
        }
        fn delete_pod(&mut self, uid: &str) -> Result<(), tixology_plugin_sdk::PluginError> {
            self.inner.delete_pod(uid)
        }
    }
    let mut rt_plugin = KubernetesPlugin::new(
        cfg.clone(),
        RetryTimeoutK8s {
            inner: FlakyK8sBackend::default(),
            calls: 0,
        },
    )
    .unwrap();
    rt_plugin
        .preflight(&PreflightContext {
            plugin_id: m.id.clone(),
            platform: PluginPlatform::Macos,
            expected_revision: 3,
            available_secrets: BTreeSet::new(),
            granted_permissions: m.permissions.clone(),
            config: cfg.to_plugin_config(3, m.permissions.clone()),
        })
        .unwrap();
    let rt_h = rt_plugin
        .prepare(&SandboxSpec {
            revision: 3,
            ..spec.clone()
        })
        .unwrap();
    let rt_cmd = CommandSpec {
        command_id: "rt-k8s-1".to_owned(),
        revision: 3,
        argv: vec!["cargo".to_owned()],
        timeout_seconds: 5,
    };
    assert_eq!(
        rt_plugin.exec(&rt_h, &rt_cmd).unwrap_err().code,
        "k8s_timeout"
    );
    assert_eq!(
        rt_plugin.exec(&rt_h, &rt_cmd).unwrap_err().code,
        "exec_outcome_unknown"
    );
    assert_eq!(rt_plugin.backend().calls, 1);

    // If stop_pod/revoke_pod_scope fail on an already-gone pod (lost delete reply),
    // delete_pod still calls agent-kubernetes Destroy and succeeds when Gone + Revoked.
    let gone_state = StubK8sState::default();
    let gone_session = KubernetesSession::new(
        &cfg,
        &params,
        StubK8sApi {
            cluster: "cluster-1".to_owned(),
            state: gone_state.clone(),
        },
        StubScopeApi {
            state: gone_state.clone(),
        },
    )
    .unwrap();
    let gone_backend = KubernetesSessionBackend::with_clock(
        gone_session,
        StubPodExec {
            state: gone_state.clone(),
            fail_stop: true,
            fail_revoke: true,
        },
        "tixology".to_owned(),
        "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5".to_owned(),
        1,
        Arc::new(|| 1_700_000_000_000),
    );
    let mut gone_plugin = KubernetesPlugin::new(cfg.clone(), gone_backend).unwrap();
    gone_plugin
        .preflight(&PreflightContext {
            plugin_id: m.id.clone(),
            platform: PluginPlatform::Macos,
            expected_revision: 3,
            available_secrets: BTreeSet::new(),
            granted_permissions: m.permissions.clone(),
            config: cfg.to_plugin_config(3, m.permissions.clone()),
        })
        .unwrap();
    let gh = gone_plugin
        .prepare(&SandboxSpec {
            operation_id: "e2e-k8s-gone".to_owned(),
            revision: 3,
            ..spec
        })
        .unwrap();
    // Simulate pod removed externally and scope revoked before teardown retry.
    let uid = gone_state
        .pods
        .lock()
        .unwrap()
        .keys()
        .next()
        .unwrap()
        .clone();
    gone_state.pods.lock().unwrap().remove(&uid);
    gone_state
        .scopes
        .lock()
        .unwrap()
        .insert(uid, tixology_agent_kubernetes::ScopeState::Revoked);
    gone_plugin.teardown(&gh).unwrap();
    assert_eq!(gone_plugin.leaked_resources(), 0);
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
