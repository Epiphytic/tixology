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

#[derive(Clone, Default)]
struct StubHypervisorState {
    guests: std::sync::Arc<std::sync::Mutex<std::collections::BTreeMap<String, Guest>>>,
    create_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    drop_next_create_reply: std::sync::Arc<std::sync::atomic::AtomicBool>,
    drop_next_lookup: std::sync::Arc<std::sync::atomic::AtomicBool>,
    last_create_budget: std::sync::Arc<std::sync::Mutex<Option<Duration>>>,
}

struct StubHypervisor {
    state: StubHypervisorState,
}

impl Hypervisor for StubHypervisor {
    fn create(
        &mut self,
        request: &tixology_agent_localvm::Boot<'_>,
        deadline: Instant,
    ) -> Option<VmObservation> {
        *self.state.last_create_budget.lock().unwrap() =
            Some(deadline.saturating_duration_since(Instant::now()));
        self.state
            .create_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let id = format!("guest-{}", request.token);
        let guest = Guest {
            identity: tixology_agent_localvm::Identity {
                host: request.host.to_owned(),
                owner: request.owner.clone(),
                id: id.clone(),
                create_token: request.token.to_owned(),
                overlay: request.overlay.clone(),
            },
            isolation: request.isolation.clone(),
            boot_ready: true,
            drained: false,
        };
        self.state
            .guests
            .lock()
            .unwrap()
            .insert(id.clone(), guest.clone());
        if self
            .state
            .drop_next_create_reply
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return None;
        }
        Some(VmObservation {
            lookup: Lookup {
                host: request.host.to_owned(),
                owner: request.owner.clone(),
                key: tixology_agent_localvm::Key::CreateToken(request.token.to_owned()),
                operation: request.token.to_owned(),
                query: tixology_agent_localvm::Query::Settle,
            },
            evidence: tixology_agent_localvm::Evidence::Guest(Box::new(guest)),
        })
    }

    fn lookup(&mut self, request: &Lookup, _deadline: Instant) -> Option<VmObservation> {
        if self
            .state
            .drop_next_lookup
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return None;
        }
        let map = self.state.guests.lock().unwrap();
        let found = match &request.key {
            tixology_agent_localvm::Key::CreateToken(tok) => map
                .values()
                .find(|g| g.identity.create_token == *tok)
                .cloned(),
            tixology_agent_localvm::Key::Guest(id) => map.get(id).cloned(),
        };
        let evidence = match found {
            Some(g) => tixology_agent_localvm::Evidence::Guest(Box::new(g)),
            None => tixology_agent_localvm::Evidence::Disposed,
        };
        Some(VmObservation {
            lookup: request.clone(),
            evidence,
        })
    }

    fn dispose(
        &mut self,
        expected: &Guest,
        operation: &str,
        _deadline: Instant,
    ) -> Option<VmObservation> {
        self.state
            .guests
            .lock()
            .unwrap()
            .remove(&expected.identity.id);
        Some(VmObservation {
            lookup: Lookup {
                host: expected.identity.host.clone(),
                owner: expected.identity.owner.clone(),
                key: tixology_agent_localvm::Key::Guest(expected.identity.id.clone()),
                operation: operation.to_owned(),
                query: tixology_agent_localvm::Query::Settle,
            },
            evidence: tixology_agent_localvm::Evidence::Disposed,
        })
    }
}

struct StubGuestExec {
    state: StubHypervisorState,
    drained: Vec<String>,
    fail_drain: bool,
}

impl tixology_plugin_sandbox_localvm::LocalVmGuestExec for StubGuestExec {
    fn exec_guest(
        &mut self,
        _guest_id: &str,
        command_id: &str,
        argv: &[String],
        _timeout_seconds: u32,
    ) -> Result<tixology_plugin_sandbox_localvm::LocalVmExecOutput, tixology_plugin_sdk::PluginError>
    {
        Ok(tixology_plugin_sandbox_localvm::LocalVmExecOutput {
            exit_code: 0,
            stdout: format!("{command_id}:{}", argv.join(" ")).into_bytes(),
            stderr: Vec::new(),
        })
    }

    fn drain_guest(
        &mut self,
        guest_id: &str,
        _timeout_seconds: u32,
    ) -> Result<(), tixology_plugin_sdk::PluginError> {
        if self.fail_drain {
            return Err(tixology_plugin_sdk::PluginError::new(
                tixology_plugin_sdk::PluginErrorKind::Io,
                "drain_failed",
                "guest already gone",
            ));
        }
        self.drained.push(guest_id.to_owned());
        if let Some(g) = self.state.guests.lock().unwrap().get_mut(guest_id) {
            g.drained = true;
        }
        Ok(())
    }
}

#[test]
fn localvm_session_backend_end_to_end_prepare_drain_mismatch_reconcile_and_clock() {
    use sha2::{Digest, Sha256};
    use std::sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    };
    use tixology_plugin_sandbox_localvm::{LocalVmExecBackend, LocalVmSessionBackend};
    use tixology_plugin_sdk::{ConformanceHooks, SandboxPlugin, TixPlugin};

    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let img_path = tmp.path().canonicalize().unwrap().join("base.qcow2");
    let img_bytes = b"fake-localvm-image-bytes";
    std::fs::write(&img_path, img_bytes).unwrap();
    std::fs::set_permissions(&img_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let img_sha: [u8; 32] = Sha256::digest(img_bytes).into();
    let img_digest = format!("sha256:{}", hex::encode(img_sha));

    let cfg = LocalVmResolvedConfig {
        profile: "pinned".to_owned(),
        selected_profile_key: None,
    };
    let params = LocalVmWorkloadParams {
        host: "mac-studio-01".to_owned(),
        image: img_path,
        image_sha256: img_sha,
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
        provision_until_ms: 1_700_000_010_000,
        guest_expiry_ms: 1_700_000_020_000,
    };

    let state = StubHypervisorState::default();
    let clock_val = Arc::new(AtomicU64::new(1_700_000_000_000));
    let clock_ref = clock_val.clone();
    let session = LocalVmSession::open(
        &cfg,
        &params,
        StubHypervisor {
            state: state.clone(),
        },
    )
    .unwrap();
    let backend = LocalVmSessionBackend::with_clock(
        session,
        StubGuestExec {
            state: state.clone(),
            drained: Vec::new(),
            fail_drain: false,
        },
        "tixology".to_owned(),
        "host-key-1".to_owned(),
        1,
        Arc::new(move || clock_ref.load(Ordering::SeqCst)),
    );
    let mut plugin = LocalVmPlugin::new(cfg.clone(), backend).unwrap();
    let m = manifest();
    plugin
        .preflight(&PreflightContext {
            plugin_id: m.id.clone(),
            platform: PluginPlatform::Macos,
            expected_revision: 1,
            available_secrets: BTreeSet::new(),
            granted_permissions: m.permissions.clone(),
            config: cfg.to_plugin_config(1, m.permissions.clone()),
        })
        .unwrap();

    let spec = SandboxSpec {
        operation_id: "e2e-vm-0123456789".to_owned(),
        revision: 1,
        profile: "pinned".to_owned(),
        image_digest: img_digest.clone(),
        workspace_path: "/tmp/work".to_owned(),
        requested_permissions: m.permissions.clone(),
        secret_refs: Vec::new(),
    };

    // Mismatched image digest must fail closed with ZERO hypervisor create calls.
    let mut wrong_img = spec.clone();
    wrong_img.image_digest = format!("sha256:{}", "2".repeat(64));
    assert_eq!(
        plugin.prepare(&wrong_img).unwrap_err().code,
        "image_digest_mismatch"
    );
    assert_eq!(state.create_calls.load(Ordering::SeqCst), 0);

    // End-to-end prepare -> exec -> drain -> teardown succeeds with 0 leaks.
    let handle = plugin.prepare(&spec).unwrap();
    assert_eq!(state.create_calls.load(Ordering::SeqCst), 1);
    let receipt = plugin
        .exec(
            &handle,
            &CommandSpec {
                command_id: "c-e2e".to_owned(),
                revision: 1,
                argv: vec!["uname".to_owned()],
                timeout_seconds: 10,
            },
        )
        .unwrap();
    assert_eq!(receipt.exit_code, 0);
    plugin.teardown(&handle).unwrap();
    assert_eq!(plugin.leaked_resources(), 0);
    assert!(state.guests.lock().unwrap().is_empty());

    // Slow boot / lost create reply reconciles and ADOPTS the matching ready guest.
    state.drop_next_create_reply.store(true, Ordering::SeqCst);
    let lost_spec = SandboxSpec {
        operation_id: "e2e-lost-01234567".to_owned(),
        ..spec.clone()
    };
    let adopted = plugin.prepare(&lost_spec).unwrap();
    assert_eq!(adopted.operation_id, "e2e-lost-01234567");
    // Reconciling a tracked guest directly returns the stored guest ID even after drain.
    assert_eq!(
        plugin
            .backend_mut()
            .reconcile_create("e2e-lost-01234567")
            .unwrap()
            .as_deref(),
        Some("guest-e2e-lost-01234567")
    );
    // Retryable exec Timeout must STILL be treated as unknown (no blind retry).
    struct RetryTimeoutVm {
        inner: FlakyVmBackend,
        calls: usize,
    }
    impl tixology_plugin_sandbox_localvm::LocalVmExecBackend for RetryTimeoutVm {
        fn boot_guest(
            &mut self,
            op: &str,
            prof: &str,
            img: &str,
        ) -> Result<String, tixology_plugin_sdk::PluginError> {
            self.inner.boot_guest(op, prof, img)
        }
        fn exec_guest(
            &mut self,
            _gid: &str,
            _cid: &str,
            _argv: &[String],
            _to: u32,
        ) -> Result<
            tixology_plugin_sandbox_localvm::LocalVmExecOutput,
            tixology_plugin_sdk::PluginError,
        > {
            self.calls += 1;
            Err(tixology_plugin_sdk::PluginError::retryable(
                tixology_plugin_sdk::PluginErrorKind::Timeout,
                "vm_timeout",
                "retryable timeout",
            ))
        }
        fn dispose_guest(&mut self, gid: &str) -> Result<(), tixology_plugin_sdk::PluginError> {
            self.inner.dispose_guest(gid)
        }
    }
    let mut rt_plugin = LocalVmPlugin::new(
        cfg.clone(),
        RetryTimeoutVm {
            inner: FlakyVmBackend::default(),
            calls: 0,
        },
    )
    .unwrap();
    rt_plugin
        .preflight(&PreflightContext {
            plugin_id: m.id.clone(),
            platform: PluginPlatform::Macos,
            expected_revision: 1,
            available_secrets: BTreeSet::new(),
            granted_permissions: m.permissions.clone(),
            config: cfg.to_plugin_config(1, m.permissions.clone()),
        })
        .unwrap();
    let rt_h = rt_plugin.prepare(&spec).unwrap();
    let rt_cmd = CommandSpec {
        command_id: "rt-1".to_owned(),
        revision: 1,
        argv: vec!["uname".to_owned()],
        timeout_seconds: 5,
    };
    assert_eq!(
        rt_plugin.exec(&rt_h, &rt_cmd).unwrap_err().code,
        "vm_timeout"
    );
    assert_eq!(
        rt_plugin.exec(&rt_h, &rt_cmd).unwrap_err().code,
        "exec_outcome_unknown"
    );
    assert_eq!(rt_plugin.backend().calls, 1);

    // If drain fails on an already-gone guest (lost delete reply), teardown still
    // calls Destroy and succeeds cleanly when the hypervisor reports Disposed.
    let gone_state = StubHypervisorState::default();
    let gone_session = LocalVmSession::open(
        &cfg,
        &params,
        StubHypervisor {
            state: gone_state.clone(),
        },
    )
    .unwrap();
    let gone_backend = LocalVmSessionBackend::with_clock(
        gone_session,
        StubGuestExec {
            state: gone_state.clone(),
            drained: Vec::new(),
            fail_drain: true,
        },
        "tixology".to_owned(),
        "host-key-1".to_owned(),
        1,
        Arc::new(|| 1_700_000_000_000),
    );
    let mut gone_plugin = LocalVmPlugin::new(cfg.clone(), gone_backend).unwrap();
    gone_plugin
        .preflight(&PreflightContext {
            plugin_id: m.id.clone(),
            platform: PluginPlatform::Macos,
            expected_revision: 1,
            available_secrets: BTreeSet::new(),
            granted_permissions: m.permissions.clone(),
            config: cfg.to_plugin_config(1, m.permissions.clone()),
        })
        .unwrap();
    let gh = gone_plugin
        .prepare(&SandboxSpec {
            operation_id: "e2e-gone-01234567".to_owned(),
            ..spec.clone()
        })
        .unwrap();
    gone_state.guests.lock().unwrap().clear();
    gone_plugin.teardown(&gh).unwrap();
    assert_eq!(gone_plugin.leaked_resources(), 0);

    // Dispose adopted guest cleanly.
    plugin.teardown(&adopted).unwrap();
    assert!(state.guests.lock().unwrap().is_empty());
    assert_eq!(plugin.leaked_resources(), 0);

    // Revision advancing 1 -> 2 rejects replay of old op while allowing teardown of old handle.
    let h_rev1 = plugin
        .prepare(&SandboxSpec {
            operation_id: "e2e-rev-01234567".to_owned(),
            ..spec.clone()
        })
        .unwrap();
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
    assert_eq!(
        plugin
            .prepare(&SandboxSpec {
                operation_id: "e2e-rev-01234567".to_owned(),
                revision: 2,
                ..spec.clone()
            })
            .unwrap_err()
            .code,
        "stale_revision"
    );
    plugin.teardown(&h_rev1).unwrap();
    assert_eq!(plugin.leaked_resources(), 0);

    // Advancing injected clock past provision_until_ms rejects new creates.
    clock_val.store(1_700_000_015_000, Ordering::SeqCst);
    assert_eq!(
        plugin
            .prepare(&SandboxSpec {
                operation_id: "e2e-late-01234567".to_owned(),
                revision: 2,
                ..spec
            })
            .unwrap_err()
            .code,
        "localvm_request_rejected"
    );
}

#[test]
fn localvm_v4_boot_timeout_retry_adoption_and_drained_orphan_reconcile() {
    use sha2::{Digest, Sha256};
    use std::sync::{Arc, atomic::Ordering};
    use tixology_plugin_sandbox_localvm::{LocalVmExecBackend, LocalVmSessionBackend};
    use tixology_plugin_sdk::{ConformanceHooks, SandboxPlugin, TixPlugin};

    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let img_path = tmp.path().canonicalize().unwrap().join("base.qcow2");
    let img_bytes = b"fake-localvm-v4-image-bytes";
    std::fs::write(&img_path, img_bytes).unwrap();
    std::fs::set_permissions(&img_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let img_sha: [u8; 32] = Sha256::digest(img_bytes).into();
    let img_digest = format!("sha256:{}", hex::encode(img_sha));

    let cfg = LocalVmResolvedConfig {
        profile: "pinned".to_owned(),
        selected_profile_key: None,
    };
    let params = LocalVmWorkloadParams {
        host: "mac-studio-01".to_owned(),
        image: img_path,
        image_sha256: img_sha,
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
        provision_until_ms: 1_700_000_010_000,
        guest_expiry_ms: 1_700_000_020_000,
    };
    let m = manifest();
    let state = StubHypervisorState::default();
    let session = LocalVmSession::open(
        &cfg,
        &params,
        StubHypervisor {
            state: state.clone(),
        },
    )
    .unwrap();
    let backend = LocalVmSessionBackend::with_clock(
        session,
        StubGuestExec {
            state: state.clone(),
            drained: Vec::new(),
            fail_drain: false,
        },
        "tixology".to_owned(),
        "host-key-1".to_owned(),
        1,
        Arc::new(|| 1_700_000_000_000),
    )
    .with_boot_timeout(Duration::from_secs(60));
    let mut plugin = LocalVmPlugin::new(cfg.clone(), backend).unwrap();
    plugin
        .preflight(&PreflightContext {
            plugin_id: m.id.clone(),
            platform: PluginPlatform::Macos,
            expected_revision: 1,
            available_secrets: BTreeSet::new(),
            granted_permissions: m.permissions.clone(),
            config: cfg.to_plugin_config(1, m.permissions.clone()),
        })
        .unwrap();

    // 1. Boot budget passed to hypervisor must exceed the old 5s cap (~60s).
    let spec1 = SandboxSpec {
        operation_id: "v4-budget-0123456".to_owned(),
        revision: 1,
        profile: "pinned".to_owned(),
        image_digest: img_digest.clone(),
        workspace_path: "/tmp/work".to_owned(),
        requested_permissions: m.permissions.clone(),
        secret_refs: Vec::new(),
    };
    let h1 = plugin.prepare(&spec1).unwrap();
    let budget = state.last_create_budget.lock().unwrap().unwrap();
    assert!(
        budget > Duration::from_secs(50),
        "expected boot budget > 50s (not clamped to 5s), got {budget:?}"
    );
    plugin.teardown(&h1).unwrap();

    // 2. Guest becoming ready BETWEEN attempt 1 (timeout + inconclusive reconcile)
    //    and retry attempt 2 MUST be adopted (creates == 1, handle usable, not destroyed).
    let creates_before = state.create_calls.load(Ordering::SeqCst);
    state.drop_next_create_reply.store(true, Ordering::SeqCst);
    state.drop_next_lookup.store(true, Ordering::SeqCst);
    let spec2 = SandboxSpec {
        operation_id: "v4-adopt-01234567".to_owned(),
        ..spec1.clone()
    };
    assert_eq!(
        plugin.prepare(&spec2).unwrap_err().code,
        "create_outcome_unknown"
    );
    assert_eq!(plugin.leaked_resources(), 1);
    let adopted = plugin.prepare(&spec2).unwrap();
    assert_eq!(adopted.operation_id, "v4-adopt-01234567");
    assert_eq!(
        state.create_calls.load(Ordering::SeqCst),
        creates_before + 1,
        "retry must adopt ready guest instead of creating a second one"
    );
    let receipt = plugin
        .exec(
            &adopted,
            &CommandSpec {
                command_id: "v4-exec".to_owned(),
                revision: 1,
                argv: vec!["uname".to_owned()],
                timeout_seconds: 5,
            },
        )
        .unwrap();
    assert_eq!(receipt.exit_code, 0);
    plugin.teardown(&adopted).unwrap();
    assert_eq!(plugin.leaked_resources(), 0);

    // 3. Drained orphan guest (boot_ready=false, drained=true) MUST still be
    //    found via op_to_guest during reconcile_create and cleaned up cleanly.
    let spec3 = SandboxSpec {
        operation_id: "v4-drain-01234567".to_owned(),
        ..spec1.clone()
    };
    let h3 = plugin.prepare(&spec3).unwrap();
    {
        let mut guests = state.guests.lock().unwrap();
        let g = guests.get_mut("guest-v4-drain-01234567").unwrap();
        g.boot_ready = false;
        g.drained = true;
    }
    assert_eq!(
        plugin
            .backend_mut()
            .reconcile_create("v4-drain-01234567")
            .unwrap()
            .as_deref(),
        Some("guest-v4-drain-01234567")
    );
    plugin.teardown(&h3).unwrap();
    assert!(state.guests.lock().unwrap().is_empty());
    assert_eq!(plugin.leaked_resources(), 0);

    // 4. Timed-out create at revision 1, preflight advances to revision 2, retry at
    //    revision 2 MUST dispose the revision-1 guest (NOT adopt it under revision 2).
    let creates_before_rev_mismatch = state.create_calls.load(Ordering::SeqCst);
    state.drop_next_create_reply.store(true, Ordering::SeqCst);
    state.drop_next_lookup.store(true, Ordering::SeqCst);
    let spec_rev1 = SandboxSpec {
        operation_id: "v5-revmis-0123456".to_owned(),
        revision: 1,
        ..spec1.clone()
    };
    assert_eq!(
        plugin.prepare(&spec_rev1).unwrap_err().code,
        "create_outcome_unknown"
    );
    assert_eq!(plugin.leaked_resources(), 1);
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
    let spec_rev2 = SandboxSpec {
        revision: 2,
        ..spec_rev1
    };
    let h_rev2 = plugin.prepare(&spec_rev2).unwrap();
    assert_eq!(h_rev2.revision, 2);
    assert_eq!(
        state.create_calls.load(Ordering::SeqCst),
        creates_before_rev_mismatch + 2,
        "revision mismatch must dispose rev-1 guest and launch fresh rev-2 guest"
    );
    plugin.teardown(&h_rev2).unwrap();
    assert!(state.guests.lock().unwrap().is_empty());
    assert_eq!(plugin.leaked_resources(), 0);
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
