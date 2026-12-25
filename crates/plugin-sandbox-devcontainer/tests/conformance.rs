use std::{collections::BTreeSet, path::Path};

use tixology_config_core::{
    CliOverrides,
    placement::{LocalPlacementClaim, LocalPlacementPolicy},
    resolve_central_config,
};
use tixology_plugin_sandbox_devcontainer::{
    DevcontainerPlugin, DevcontainerResolvedConfig,
    launch::{
        WorkerMode, build_container_run_argv, validate_delivery_policy,
        validate_remote_connection_spec, validate_synthetic_solution,
    },
    manifest,
    prebuild::{
        ImageIdentity, PrebuildReceipt, render_devcontainer_profile, verify_approved_receipt,
    },
    receipt::{ReceiptMode, build_receipt_statement, validate_ed25519_pin, validate_sshsig_armor},
    register_plugin, resolve_devcontainer_config,
    subscription::{
        admit_subscription_placement, build_isolated_runner_argv, classify_provider_error,
        compute_task_slot_offset, public_reason, validate_native_policy, validate_rust_module_path,
    },
};
use tixology_plugin_sdk::{
    CommandSpec, PluginPlatform, PluginRegistry, PreflightContext, SandboxConformanceFixture,
    SandboxSpec, StartupPolicy, assert_conformance_passed, run_sandbox_conformance,
};

const TEST_IMAGE: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
}

fn sample_resolved() -> DevcontainerResolvedConfig {
    DevcontainerResolvedConfig {
        image_digest: format!("sha256:{TEST_IMAGE}"),
        network: Some("none".to_owned()),
        memory: Some("4g".to_owned()),
        cpus: Some(3.0),
        pids_limit: Some(512),
        profile: None,
    }
}

#[test]
fn devcontainer_plugin_passes_8_scenario_conformance_suite() {
    let m = manifest();
    let resolved = sample_resolved();
    let mut plugin =
        DevcontainerPlugin::with_mock_backend(resolved.clone()).expect("valid devcontainer plugin");
    let config = resolved.to_plugin_config(9, m.permissions.clone());
    let fixture = SandboxConformanceFixture {
        valid_config: config.clone(),
        preflight_context: PreflightContext {
            plugin_id: m.id.clone(),
            platform: PluginPlatform::Macos,
            expected_revision: 9,
            available_secrets: BTreeSet::new(),
            granted_permissions: m.permissions.clone(),
            config,
        },
        sandbox_spec: SandboxSpec {
            operation_id: "op-dc-1".to_owned(),
            revision: 9,
            profile: "default".to_owned(),
            image_digest: resolved.image_digest.clone(),
            workspace_path: "/tmp/work".to_owned(),
            requested_permissions: m.permissions.clone(),
            secret_refs: Vec::new(),
        },
        command_spec: CommandSpec {
            command_id: "cmd-dc-1".to_owned(),
            revision: 9,
            argv: vec!["cargo".to_owned(), "--version".to_owned()],
            timeout_seconds: 30,
        },
        secret_canary: "podman_CANARY_TOKEN_556677".to_owned(),
    };

    let report = run_sandbox_conformance(&mut plugin, &fixture);
    assert_conformance_passed(&report).expect("devcontainer conformance must pass");
    assert_eq!(report.results.len(), 8);
    assert_eq!(plugin.backend().active_count(), 0);
}

#[test]
fn resolves_central_config_without_hardcoded_resource_defaults() {
    let raw = format!(
        r#"
schema_version = 1

[sandboxes.devcontainer]
image_digest = "sha256:{TEST_IMAGE}"
memory = "2g"
cpus = 2
pids_limit = 256

[sandboxes.devcontainer.profiles.large]
memory = "8g"
cpus = 6
pids_limit = 1024
network = "bridge"
"#
    );
    let central = resolve_central_config(Some(&raw), None, &CliOverrides::default()).unwrap();
    let base = resolve_devcontainer_config(&central.config, None).unwrap();
    let argv = build_container_run_argv(TEST_IMAGE, &base, true).unwrap();
    assert!(argv.contains(&"--memory=2g".to_owned()));
    assert!(argv.contains(&"--cpus=2".to_owned()));
    assert!(argv.contains(&"--pids-limit=256".to_owned()));
    assert!(argv.contains(&"--network=none".to_owned()));

    let large = resolve_devcontainer_config(&central.config, Some("large")).unwrap();
    let large_argv = build_container_run_argv(TEST_IMAGE, &large, false).unwrap();
    assert!(large_argv.contains(&"--memory=8g".to_owned()));
    assert!(large_argv.contains(&"--cpus=6".to_owned()));
    assert!(large_argv.contains(&"--pids-limit=1024".to_owned()));
    assert!(large_argv.contains(&"--network=bridge".to_owned()));

    // Missing resource limits must fail closed (never emit an unlimited container).
    let minimal = DevcontainerResolvedConfig {
        image_digest: format!("sha256:{TEST_IMAGE}"),
        network: None,
        memory: None,
        cpus: None,
        pids_limit: None,
        profile: None,
    };
    assert_eq!(
        build_container_run_argv(TEST_IMAGE, &minimal, false)
            .unwrap_err()
            .code,
        "missing_resource_limit"
    );

    // Unset network defaults fail-closed to --network=none.
    let no_net = DevcontainerResolvedConfig {
        image_digest: format!("sha256:{TEST_IMAGE}"),
        network: None,
        memory: Some("4g".to_owned()),
        cpus: Some(2.0),
        pids_limit: Some(256),
        profile: None,
    };
    let no_net_argv = build_container_run_argv(TEST_IMAGE, &no_net, false).unwrap();
    assert!(no_net_argv.contains(&"--network=none".to_owned()));

    // Unsafe memory and network values must fail closed.
    let zero_mem = DevcontainerResolvedConfig {
        memory: Some("0".to_owned()),
        ..no_net.clone()
    };
    assert_eq!(
        build_container_run_argv(TEST_IMAGE, &zero_mem, false)
            .unwrap_err()
            .code,
        "invalid_memory"
    );
    for bad_net in ["host", "container:abc", "ns:/proc/1/ns/net", "--privileged"] {
        let cfg = DevcontainerResolvedConfig {
            network: Some(bad_net.to_owned()),
            ..no_net.clone()
        };
        assert_eq!(
            build_container_run_argv(TEST_IMAGE, &cfg, false)
                .unwrap_err()
                .code,
            "invalid_network",
            "expected network '{bad_net}' to be rejected"
        );
    }
}

#[test]
fn launch_receipt_subscription_and_prebuild_helpers() {
    assert_eq!(
        validate_delivery_policy(&[], "not_required", WorkerMode::Build).unwrap(),
        None
    );
    assert_eq!(
        validate_delivery_policy(&["codex-api".to_owned()], "ready", WorkerMode::Codex)
            .unwrap()
            .as_deref(),
        Some("codex-api")
    );
    assert!(validate_remote_connection_spec("tix-worker-1", TEST_IMAGE, "gcp").is_ok());
    assert!(validate_synthetic_solution("a + b").is_ok());
    assert!(validate_synthetic_solution("import os").is_err());

    let cfg = sample_resolved();
    let stmt = build_receipt_statement(
        ReceiptMode::Rust,
        TEST_IMAGE,
        TEST_IMAGE,
        TEST_IMAGE,
        b"archive-bytes",
        &cfg,
    )
    .unwrap();
    assert_eq!(stmt.outcome, "container_exit_0");
    assert!(validate_ed25519_pin("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIInvalidKeyLength").is_err());
    assert!(validate_sshsig_armor(b"bad").is_err());

    let policy = LocalPlacementPolicy {
        user: "u".to_owned(),
        tenant: "t".to_owned(),
        task: "k".to_owned(),
        generation: "g".to_owned(),
        provider: "codex".to_owned(),
        model: "m".to_owned(),
        host: "local".to_owned(),
        expires: 200,
        capacity: 1,
    };
    let claim = LocalPlacementClaim {
        user: "u".to_owned(),
        tenant: "t".to_owned(),
        task: "k".to_owned(),
        generation: "g".to_owned(),
        provider: "codex".to_owned(),
        model: "m".to_owned(),
        host: "local".to_owned(),
        expires: 200,
    };
    let dec = admit_subscription_placement(&policy, &claim, 100, 0).unwrap();
    assert_eq!(dec.placement, "local");
    assert!(admit_subscription_placement(&policy, &claim, 200, 0).is_err());

    // Python parity for subscription runner (--timeout=120) and receipt argv_sha256.
    let py_parity_cfg = DevcontainerResolvedConfig {
        image_digest: format!("sha256:{TEST_IMAGE}"),
        network: Some("none".to_owned()),
        memory: Some("2g".to_owned()),
        cpus: Some(2.0),
        pids_limit: Some(128),
        profile: None,
    };
    let rust_stmt = build_receipt_statement(
        ReceiptMode::Rust,
        TEST_IMAGE,
        TEST_IMAGE,
        TEST_IMAGE,
        b"archive-bytes",
        &py_parity_cfg,
    )
    .unwrap();
    assert_eq!(
        rust_stmt.argv_sha256,
        "3e675d0553587a7f8e05c04d9fae722ecb4e4a1cebbfb97e15726b98e4f69825"
    );
    let py_stmt = build_receipt_statement(
        ReceiptMode::Python,
        TEST_IMAGE,
        TEST_IMAGE,
        TEST_IMAGE,
        b"archive-bytes",
        &py_parity_cfg,
    )
    .unwrap();
    assert_eq!(
        py_stmt.argv_sha256,
        "3b3d53d3c6663cf31c939a0b3e0c158830586f7393900a483367e17df28a9979"
    );

    let runner = build_isolated_runner_argv(TEST_IMAGE, &cfg, true).unwrap();
    assert!(runner.contains(&"--network=none".to_owned()));
    assert!(runner.contains(&"--timeout=120".to_owned()));
    assert_eq!(
        classify_provider_error("error: rate_limit_exceeded"),
        "rate_limit"
    );
    assert_eq!(public_reason("secret leak"), "admission_failed");
    assert!(validate_native_policy(&serde_json::Map::new()).is_ok());
    // Non-string mode must fail closed (Python parity).
    let mut bad_mode = serde_json::Map::new();
    bad_mode.insert("mode".to_owned(), serde_json::json!(5));
    assert_eq!(
        validate_native_policy(&bad_mode).unwrap_err().code,
        "unsupported_mode"
    );
    assert!(validate_rust_module_path("crates/plugin-sdk/src/lib.rs").is_ok());
    assert!(validate_rust_module_path("crates/../etc/passwd").is_err());
    // Exact Python parity for json.dumps(["tixology", "task-1"]) and non-ASCII ensure_ascii=True.
    assert_eq!(
        compute_task_slot_offset("tixology", "task-1"),
        16779046119550337
    );
    assert_eq!(compute_task_slot_offset("é", "t"), 5713488680113058);

    // CI profile forces --network=none even if config sets bridge.
    let bridge_cfg = DevcontainerResolvedConfig {
        network: Some("bridge".to_owned()),
        ..cfg.clone()
    };
    let profile = render_devcontainer_profile(TEST_IMAGE, "arm64", &bridge_cfg, 1800).unwrap();
    assert_eq!(profile["image"], format!("sha256:{TEST_IMAGE}"));
    let run_args = profile["runArgs"].as_array().unwrap();
    assert!(run_args.iter().any(|v| v == "--network=none"));
    assert!(!run_args.iter().any(|v| v == "--network=bridge"));

    let receipt = PrebuildReceipt {
        version: "1.0.0".to_owned(),
        commit: "4b891018c34908bf53bef7d92e71c664ab39b503".to_owned(),
        platform: "arm64".to_owned(),
        image: format!("sha256:{TEST_IMAGE}"),
        image_id: TEST_IMAGE.to_owned(),
    };
    let inspected = ImageIdentity {
        id: TEST_IMAGE.to_owned(),
        digest: format!("sha256:{TEST_IMAGE}"),
        architecture: "arm64".to_owned(),
        os: "linux".to_owned(),
    };
    assert_eq!(
        verify_approved_receipt(
            &receipt,
            "1.0.0",
            "arm64",
            "4b891018c34908bf53bef7d92e71c664ab39b503",
            &inspected,
        )
        .unwrap(),
        TEST_IMAGE
    );
    // Mismatched inspected image ID must fail closed.
    let wrong_inspected = ImageIdentity {
        id: "a".repeat(64),
        ..inspected.clone()
    };
    assert_eq!(
        verify_approved_receipt(
            &receipt,
            "1.0.0",
            "arm64",
            "4b891018c34908bf53bef7d92e71c664ab39b503",
            &wrong_inspected,
        )
        .unwrap_err()
        .code,
        "image_identity_mismatch"
    );
    // Receipt byte hash check must fail on tampered bytes.
    let raw_receipt = serde_json::to_vec(&receipt).unwrap();
    let receipt_sha = {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(&raw_receipt))
    };
    assert_eq!(
        tixology_plugin_sandbox_devcontainer::prebuild::verify_approved_receipt_bytes(
            &raw_receipt,
            &receipt_sha,
            "1.0.0",
            "arm64",
            "4b891018c34908bf53bef7d92e71c664ab39b503",
            &inspected,
        )
        .unwrap(),
        TEST_IMAGE
    );
    assert_eq!(
        tixology_plugin_sandbox_devcontainer::prebuild::verify_approved_receipt_bytes(
            &raw_receipt,
            &"0".repeat(64),
            "1.0.0",
            "arm64",
            "4b891018c34908bf53bef7d92e71c664ab39b503",
            &inspected,
        )
        .unwrap_err()
        .code,
        "prebuild_receipt_mismatch"
    );
}

#[test]
fn registry_validates_devcontainer_plugin_against_repository_central_config() {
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
    assert!(
        report
            .validated_plugins
            .contains(&"devcontainer".to_owned())
    );
}

#[derive(Default)]
struct FlakyPodmanBackend {
    containers: BTreeSet<String>,
    fail_remove_ids: BTreeSet<String>,
    short_id: Option<String>,
    timeout_next_create: bool,
    reconcile_returns: Option<String>,
    remove_attempts: Vec<String>,
    exec_timeouts: Vec<u32>,
    started_argvs: Vec<Vec<String>>,
}

impl tixology_plugin_sandbox_devcontainer::PodmanBackend for FlakyPodmanBackend {
    fn start_container(
        &mut self,
        operation_id: &str,
        _image_id: &str,
        argv: &[String],
    ) -> Result<String, tixology_plugin_sdk::PluginError> {
        self.started_argvs.push(argv.to_vec());
        if self.timeout_next_create {
            self.timeout_next_create = false;
            return Err(tixology_plugin_sdk::PluginError::retryable(
                tixology_plugin_sdk::PluginErrorKind::Timeout,
                "podman_timeout",
                "simulated lost reply",
            ));
        }
        let cid = self
            .short_id
            .take()
            .unwrap_or_else(|| format!("{operation_id:0>32}"));
        self.containers.insert(cid.clone());
        Ok(cid)
    }

    fn reconcile_create(
        &mut self,
        _operation_id: &str,
    ) -> Result<Option<String>, tixology_plugin_sdk::PluginError> {
        Ok(self.reconcile_returns.take())
    }

    fn exec_in_container(
        &mut self,
        container_id: &str,
        _command_id: &str,
        argv: &[String],
        timeout_seconds: u32,
    ) -> Result<
        tixology_plugin_sandbox_devcontainer::launch::BackendExecOutput,
        tixology_plugin_sdk::PluginError,
    > {
        self.exec_timeouts.push(timeout_seconds);
        if !self.containers.contains(container_id) {
            return Err(tixology_plugin_sdk::PluginError::new(
                tixology_plugin_sdk::PluginErrorKind::NotFound,
                "container_not_found",
                "missing",
            ));
        }
        Ok(
            tixology_plugin_sandbox_devcontainer::launch::BackendExecOutput {
                exit_code: if argv.first().map(String::as_str) == Some("false") {
                    1
                } else {
                    0
                },
                stdout: Vec::new(),
                stderr: Vec::new(),
            },
        )
    }

    fn remove_container(
        &mut self,
        container_id: &str,
    ) -> Result<(), tixology_plugin_sdk::PluginError> {
        self.remove_attempts.push(container_id.to_owned());
        if self.fail_remove_ids.remove(container_id) {
            return Err(tixology_plugin_sdk::PluginError::retryable(
                tixology_plugin_sdk::PluginErrorKind::Timeout,
                "remove_timeout",
                "transient timeout",
            ));
        }
        self.containers.remove(container_id);
        Ok(())
    }
}

#[test]
fn negative_conformance_revision_pinning_cleanup_isolation_timeout_and_secrets() {
    use tixology_plugin_sdk::{
        ConformanceHooks, PluginPermissions, SandboxPlugin, SecretRef, TixPlugin,
    };

    let m = manifest();
    let resolved = sample_resolved();
    let mut plugin =
        DevcontainerPlugin::new(resolved.clone(), FlakyPodmanBackend::default()).unwrap();
    let base_spec = SandboxSpec {
        operation_id: "op1".to_owned(),
        revision: 9,
        profile: "default".to_owned(),
        image_digest: resolved.image_digest.clone(),
        workspace_path: "/tmp/work".to_owned(),
        requested_permissions: m.permissions.clone(),
        secret_refs: Vec::new(),
    };

    // Un-preflighted prepare must fail closed.
    assert_eq!(
        plugin.prepare(&base_spec).unwrap_err().code,
        "preflight_required"
    );

    // Preflight at revision 9.
    let cfg = resolved.to_plugin_config(9, m.permissions.clone());
    let ctx = PreflightContext {
        plugin_id: m.id.clone(),
        platform: PluginPlatform::Macos,
        expected_revision: 9,
        available_secrets: BTreeSet::new(),
        granted_permissions: m.permissions.clone(),
        config: cfg,
    };
    plugin.preflight(&ctx).unwrap();

    // Stale prepare revision must fail closed.
    let mut stale = base_spec.clone();
    stale.revision = 1;
    assert_eq!(plugin.prepare(&stale).unwrap_err().code, "stale_revision");

    // Pinned image bypass must fail closed.
    let mut wrong_img = base_spec.clone();
    wrong_img.image_digest = format!("sha256:{}", "b".repeat(64));
    assert_eq!(
        plugin.prepare(&wrong_img).unwrap_err().code,
        "image_digest_mismatch"
    );

    // Profile bypass must fail closed.
    let mut wrong_prof = base_spec.clone();
    wrong_prof.profile = "unapproved".to_owned();
    assert_eq!(
        plugin.prepare(&wrong_prof).unwrap_err().code,
        "profile_mismatch"
    );

    // Permission escalation must fail closed.
    let mut escalated = base_spec.clone();
    escalated.requested_permissions = PluginPermissions {
        filesystem: tixology_plugin_sdk::manifest::FilesystemPermission::HostScoped,
        ..m.permissions.clone()
    };
    assert_eq!(
        plugin.prepare(&escalated).unwrap_err().code,
        "permission_denied"
    );

    // Missing required secret ref must fail closed.
    let mut with_secret = base_spec.clone();
    with_secret.secret_refs =
        vec![SecretRef::parse("secret://sandboxes/devcontainer/tok").unwrap()];
    assert_eq!(
        plugin.prepare(&with_secret).unwrap_err().code,
        "missing_secret_ref"
    );

    // Short backend ID must NOT panic and must clean up started container.
    plugin.backend_mut().short_id = Some("abc123".to_owned());
    let mut short_spec = base_spec.clone();
    short_spec.operation_id = "opshort".to_owned();
    assert_eq!(
        plugin.prepare(&short_spec).unwrap_err().code,
        "invalid_container_id"
    );
    assert!(plugin.backend().containers.is_empty());

    // Prepare two sandboxes and verify cross-sandbox command_id isolation, changed argv rejection, and timeout forwarding.
    let h1 = plugin.prepare(&base_spec).unwrap();
    let mut spec2 = base_spec.clone();
    spec2.operation_id = "op2".to_owned();
    let h2 = plugin.prepare(&spec2).unwrap();

    let cmd_true = CommandSpec {
        command_id: "shared-cmd".to_owned(),
        revision: 9,
        argv: vec!["true".to_owned()],
        timeout_seconds: 17,
    };
    let r1 = plugin.exec(&h1, &cmd_true).unwrap();
    assert_eq!(r1.exit_code, 0);
    assert_eq!(plugin.backend().exec_timeouts, vec![17]);

    // Changed argv with same command_id in SAME sandbox must fail closed.
    let cmd_false = CommandSpec {
        argv: vec!["false".to_owned()],
        timeout_seconds: 23,
        ..cmd_true.clone()
    };
    assert_eq!(
        plugin.exec(&h1, &cmd_false).unwrap_err().code,
        "exec_idempotency_conflict"
    );

    // Same command_id in SECOND sandbox executes independently.
    let r2 = plugin.exec(&h2, &cmd_false).unwrap();
    assert_eq!(r2.exit_code, 1);
    assert_eq!(plugin.backend().exec_timeouts, vec![17, 23]);

    // Zero timeout must fail closed.
    let zero_to = CommandSpec {
        command_id: "zero-to".to_owned(),
        timeout_seconds: 0,
        ..cmd_true.clone()
    };
    assert_eq!(
        plugin.exec(&h1, &zero_to).unwrap_err().code,
        "invalid_timeout"
    );

    // Mismatched revision on exec/teardown must fail closed.
    let mut stale_h = h1.clone();
    stale_h.revision = 777;
    assert_eq!(
        plugin.exec(&stale_h, &cmd_true).unwrap_err().code,
        "stale_revision"
    );
    assert_eq!(
        plugin.teardown(&stale_h).unwrap_err().code,
        "stale_revision"
    );

    // Failed teardown keeps handle for retry; shutdown attempts ALL handles and reports remaining leaks.
    let cid1 = format!("{}:", h1.operation_id);
    let _ = cid1;
    let id1 = format!("{:0>32}", h1.operation_id);
    let id2 = format!("{:0>32}", h2.operation_id);
    plugin.backend_mut().fail_remove_ids.insert(id1.clone());
    assert_eq!(plugin.teardown(&h1).unwrap_err().code, "remove_timeout");
    assert_eq!(plugin.leaked_resources(), 2);

    // Shutdown continues past failure on id1 (now succeeds on retry) and removes id2 too; test permanent fail:
    plugin.backend_mut().fail_remove_ids.insert(id1.clone());
    let err = plugin.shutdown().unwrap_err();
    assert_eq!(err.code, "shutdown_incomplete");
    assert!(plugin.backend().remove_attempts.contains(&id2));
    assert_eq!(plugin.leaked_resources(), 1);
    assert_eq!(plugin.backend().containers.len(), 1);
    let _ = id1;
}

#[test]
fn devcontainer_v2_preflight_network_revision_replay_and_reconcile() {
    use tixology_plugin_sdk::{
        ConformanceHooks, PluginPermissions, SandboxPlugin, TixPlugin, manifest::NetworkPermission,
    };

    let m = manifest();

    // Missing resource limits must fail preflight (not return ready=true).
    let no_limits = DevcontainerResolvedConfig {
        image_digest: format!("sha256:{TEST_IMAGE}"),
        network: Some("none".to_owned()),
        memory: None,
        cpus: Some(2.0),
        pids_limit: Some(128),
        profile: None,
    };
    let p_nolim =
        DevcontainerPlugin::new(no_limits.clone(), FlakyPodmanBackend::default()).unwrap();
    assert_eq!(
        p_nolim
            .preflight(&PreflightContext {
                plugin_id: m.id.clone(),
                platform: PluginPlatform::Macos,
                expected_revision: 1,
                available_secrets: BTreeSet::new(),
                granted_permissions: m.permissions.clone(),
                config: no_limits.to_plugin_config(1, m.permissions.clone()),
            })
            .unwrap_err()
            .code,
        "missing_resource_limit"
    );

    // Bridge network exceeds manifest's loopback permission.
    let bridge_cfg = DevcontainerResolvedConfig {
        network: Some("bridge".to_owned()),
        ..sample_resolved()
    };
    let p_bridge =
        DevcontainerPlugin::new(bridge_cfg.clone(), FlakyPodmanBackend::default()).unwrap();
    assert_eq!(
        p_bridge
            .preflight(&PreflightContext {
                plugin_id: m.id.clone(),
                platform: PluginPlatform::Macos,
                expected_revision: 1,
                available_secrets: BTreeSet::new(),
                granted_permissions: m.permissions.clone(),
                config: bridge_cfg.to_plugin_config(1, m.permissions.clone()),
            })
            .unwrap_err()
            .code,
        "network_permission_exceeded"
    );

    // Revision moving 9 -> 10: replay of old op rejected, old handle still tears down cleanly.
    let rev9 = sample_resolved();
    let mut plugin = DevcontainerPlugin::new(rev9.clone(), FlakyPodmanBackend::default()).unwrap();
    plugin
        .preflight(&PreflightContext {
            plugin_id: m.id.clone(),
            platform: PluginPlatform::Macos,
            expected_revision: 9,
            available_secrets: BTreeSet::new(),
            granted_permissions: m.permissions.clone(),
            config: rev9.to_plugin_config(9, m.permissions.clone()),
        })
        .unwrap();
    let spec9 = SandboxSpec {
        operation_id: "oprev9".to_owned(),
        revision: 9,
        profile: "default".to_owned(),
        image_digest: rev9.image_digest.clone(),
        workspace_path: "/tmp/work".to_owned(),
        requested_permissions: PluginPermissions {
            network: NetworkPermission::None,
            ..m.permissions.clone()
        },
        secret_refs: Vec::new(),
    };
    let h9 = plugin.prepare(&spec9).unwrap();

    let rev10_img = format!("sha256:{}", "c".repeat(64));
    let rev10 = DevcontainerResolvedConfig {
        image_digest: rev10_img.clone(),
        ..rev9.clone()
    };
    plugin
        .preflight(&PreflightContext {
            plugin_id: m.id.clone(),
            platform: PluginPlatform::Macos,
            expected_revision: 10,
            available_secrets: BTreeSet::new(),
            granted_permissions: m.permissions.clone(),
            config: rev10.to_plugin_config(10, m.permissions.clone()),
        })
        .unwrap();
    let spec10_same_op = SandboxSpec {
        revision: 10,
        image_digest: rev10_img.clone(),
        ..spec9.clone()
    };
    assert_eq!(
        plugin.prepare(&spec10_same_op).unwrap_err().code,
        "stale_revision"
    );
    // Old handle from rev 9 MUST still tear down cleanly.
    plugin.teardown(&h9).unwrap();
    assert_eq!(plugin.leaked_resources(), 0);

    // Timed-out create reconciles orphan and removes it (or reports leak if removal fails).
    let orphan_id = "f".repeat(32);
    plugin.backend_mut().containers.insert(orphan_id.clone());
    plugin.backend_mut().timeout_next_create = true;
    plugin.backend_mut().reconcile_returns = Some(orphan_id.clone());
    let spec_orphan = SandboxSpec {
        operation_id: "op-orphan".to_owned(),
        revision: 10,
        image_digest: rev10_img.clone(),
        ..spec9.clone()
    };
    assert_eq!(
        plugin.prepare(&spec_orphan).unwrap_err().code,
        "podman_timeout"
    );
    assert!(
        plugin.backend().remove_attempts.contains(&orphan_id),
        "reconciled orphan must be removed"
    );
    assert_eq!(plugin.leaked_resources(), 0);

    // Timed-out create where inspect initially returns None MUST stay in uncertain_creates
    // so a delayed remote create is rechecked on retry and shutdown.
    plugin.backend_mut().timeout_next_create = true;
    plugin.backend_mut().reconcile_returns = None;
    let spec_race = SandboxSpec {
        operation_id: "oprace".to_owned(),
        revision: 10,
        image_digest: rev10_img.clone(),
        ..spec9.clone()
    };
    assert_eq!(
        plugin.prepare(&spec_race).unwrap_err().code,
        "podman_timeout"
    );
    assert_eq!(plugin.leaked_resources(), 1);
    // Retrying while inspect still returns None must refuse blind duplicate launch.
    assert_eq!(
        plugin.prepare(&spec_race).unwrap_err().code,
        "create_outcome_unknown"
    );
    assert_eq!(plugin.leaked_resources(), 1);
    // When the remote container appears later, retry finds and cleans it up before launching.
    let late_id = "e".repeat(32);
    plugin.backend_mut().containers.insert(late_id.clone());
    plugin.backend_mut().reconcile_returns = Some(late_id.clone());
    let h_after = plugin.prepare(&spec_race).unwrap();
    assert!(plugin.backend().remove_attempts.contains(&late_id));
    assert_eq!(plugin.leaked_resources(), 1);
    plugin.teardown(&h_after).unwrap();
    assert_eq!(plugin.leaked_resources(), 0);

    // Non-retryable podman run failure also reconciles and cleans up any created container.
    struct NonRetryFailPodman {
        inner: FlakyPodmanBackend,
    }
    impl tixology_plugin_sandbox_devcontainer::PodmanBackend for NonRetryFailPodman {
        fn start_container(
            &mut self,
            _operation_id: &str,
            _image_id: &str,
            _argv: &[String],
        ) -> Result<String, tixology_plugin_sdk::PluginError> {
            Err(tixology_plugin_sdk::PluginError::new(
                tixology_plugin_sdk::PluginErrorKind::Lifecycle,
                "podman_run_failed",
                "container created then failed to start",
            ))
        }
        fn reconcile_create(
            &mut self,
            operation_id: &str,
        ) -> Result<Option<String>, tixology_plugin_sdk::PluginError> {
            self.inner.reconcile_create(operation_id)
        }
        fn exec_in_container(
            &mut self,
            container_id: &str,
            command_id: &str,
            argv: &[String],
            timeout_seconds: u32,
        ) -> Result<
            tixology_plugin_sandbox_devcontainer::launch::BackendExecOutput,
            tixology_plugin_sdk::PluginError,
        > {
            self.inner
                .exec_in_container(container_id, command_id, argv, timeout_seconds)
        }
        fn remove_container(
            &mut self,
            container_id: &str,
        ) -> Result<(), tixology_plugin_sdk::PluginError> {
            self.inner.remove_container(container_id)
        }
    }
    let created_on_fail = "d".repeat(32);
    let mut nr_backend = NonRetryFailPodman {
        inner: FlakyPodmanBackend::default(),
    };
    nr_backend.inner.reconcile_returns = Some(created_on_fail.clone());
    let mut nr_plugin = DevcontainerPlugin::new(rev10.clone(), nr_backend).unwrap();
    nr_plugin
        .preflight(&PreflightContext {
            plugin_id: m.id.clone(),
            platform: PluginPlatform::Macos,
            expected_revision: 10,
            available_secrets: BTreeSet::new(),
            granted_permissions: m.permissions.clone(),
            config: rev10.to_plugin_config(10, m.permissions.clone()),
        })
        .unwrap();
    assert_eq!(
        nr_plugin.prepare(&spec_orphan).unwrap_err().code,
        "podman_run_failed"
    );
    assert!(
        nr_plugin
            .backend()
            .inner
            .remove_attempts
            .contains(&created_on_fail)
    );
    assert_eq!(nr_plugin.leaked_resources(), 0);

    // Malformed backend ID with failing cleanup reports leak instead of swallowing error.
    let bad_id = "bad!id".to_owned();
    plugin.backend_mut().short_id = Some(bad_id.clone());
    plugin.backend_mut().fail_remove_ids.insert(bad_id);
    assert_eq!(
        plugin.prepare(&spec_orphan).unwrap_err().code,
        "invalid_container_id_leak"
    );
    assert_eq!(plugin.leaked_resources(), 1);
}

#[cfg(unix)]
#[test]
fn system_podman_backend_fake_cli_exec_large_output_timeout_and_reconcile() {
    use std::os::unix::fs::PermissionsExt;
    use tixology_plugin_sandbox_devcontainer::{PodmanBackend, SystemPodmanBackend};
    use tixology_plugin_sdk::{ConformanceHooks, SandboxPlugin, TixPlugin};

    let tmp = tempfile::tempdir().unwrap();
    let args_log = tmp.path().join("args.log");
    let exec_count_file = tmp.path().join("exec.count");
    let fake_podman = tmp.path().join("podman");
    let script = format!(
        r#"#!/bin/sh
echo "$@" >> "{args_log}"
cmd="$1"
shift
case "$cmd" in
  run)
    if [ "${{FAKE_PODMAN_EMPTY_ID:-0}}" = "1" ]; then
      echo ""
    else
      echo "abcdef0123456789abcdef0123456789"
    fi
    ;;
  inspect)
    echo "abcdef0123456789abcdef0123456789"
    ;;
  rm)
    exit 0
    ;;
  exec)
    cid="$1"
    shift
    echo "EXEC_FIRST=$1" >> "{args_log}"
    count=0
    [ -f "{exec_count_file}" ] && count=$(cat "{exec_count_file}")
    echo $((count + 1)) > "{exec_count_file}"
    if [ "$1" = "bigout" ]; then
      # 200 KB output to ensure concurrent draining avoids pipe deadlock
      awk 'BEGIN {{ for (i=0; i<2048; i++) print "012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678" }}'
    elif [ "$1" = "partialheld" ]; then
      # Emit output then exit while grandchild holds stdout open past drain grace.
      echo "PARTIAL_BYTES_PRESENT"
      (sleep 2) &
      exit 0
    elif [ "$1" = "slowgrandchild" ]; then
      # Grandchild holds stdout open past parent timeout
      (sleep 4) &
      sleep 4
    fi
    ;;
esac
"#,
        args_log = args_log.display(),
        exec_count_file = exec_count_file.display(),
    );
    std::fs::write(&fake_podman, script).unwrap();
    let mut perms = std::fs::metadata(&fake_podman).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&fake_podman, perms).unwrap();

    let old_path = std::env::var_os("PATH").unwrap_or_default();
    let mut new_path = std::ffi::OsString::from(tmp.path());
    new_path.push(":");
    new_path.push(&old_path);
    // SAFETY: single test owns PATH override for the duration of this test.
    unsafe { std::env::set_var("PATH", &new_path) };

    let m = manifest();
    let resolved = sample_resolved();
    let backend = SystemPodmanBackend::default()
        .with_run_timeout_secs(5)
        .unwrap();
    let mut plugin = DevcontainerPlugin::new(resolved.clone(), backend).unwrap();
    plugin
        .preflight(&PreflightContext {
            plugin_id: m.id.clone(),
            platform: PluginPlatform::Macos,
            expected_revision: 1,
            available_secrets: BTreeSet::new(),
            granted_permissions: m.permissions.clone(),
            config: resolved.to_plugin_config(1, m.permissions.clone()),
        })
        .unwrap();
    let spec = SandboxSpec {
        operation_id: "fake-op-1".to_owned(),
        revision: 1,
        profile: "default".to_owned(),
        image_digest: resolved.image_digest.clone(),
        workspace_path: "/tmp/work".to_owned(),
        requested_permissions: m.permissions.clone(),
        secret_refs: Vec::new(),
    };
    let h = plugin.prepare(&spec).unwrap();

    // 200 KB output must succeed without hanging.
    let big_cmd = CommandSpec {
        command_id: "big-1".to_owned(),
        revision: 1,
        argv: vec!["bigout".to_owned()],
        timeout_seconds: 5,
    };
    plugin.exec(&h, &big_cmd).unwrap();
    let logged = std::fs::read_to_string(&args_log).unwrap();
    assert!(
        logged.contains("--name=tix-"),
        "expected deterministic name in run args: {logged}"
    );
    assert!(
        logged.contains("--label=tixology.operation=tix-"),
        "expected operation label in run args: {logged}"
    );
    assert!(
        logged.contains("EXEC_FIRST=bigout"),
        "podman exec must NOT insert '--' before argv: {logged}"
    );
    assert!(
        !logged.contains("EXEC_FIRST=--"),
        "podman exec inserted '--': {logged}"
    );

    // Timeout with pipe-holding grandchild must return promptly as non-retryable exec_outcome_unknown
    // and refuse blind retry.
    let slow_cmd = CommandSpec {
        command_id: "slow-1".to_owned(),
        revision: 1,
        argv: vec!["slowgrandchild".to_owned()],
        timeout_seconds: 1,
    };
    let start = std::time::Instant::now();
    let err = plugin.exec(&h, &slow_cmd).unwrap_err();
    let elapsed = start.elapsed();
    assert_eq!(err.code, "exec_outcome_unknown");
    assert!(!err.retryable);
    assert!(elapsed.as_secs() < 3, "timeout took too long: {elapsed:?}");

    let count_before_retry: usize = std::fs::read_to_string(&exec_count_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_eq!(
        plugin.exec(&h, &slow_cmd).unwrap_err().code,
        "exec_outcome_unknown"
    );
    let count_after_retry: usize = std::fs::read_to_string(&exec_count_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_eq!(
        count_before_retry, count_after_retry,
        "blind retry must not re-run command"
    );

    // Reconcile finds container via inspect.
    assert_eq!(
        plugin
            .backend_mut()
            .reconcile_create("fake-op-1")
            .unwrap()
            .as_deref(),
        Some("abcdef0123456789abcdef0123456789")
    );
    // Held pipe after parent exit MUST preserve bytes captured before grace timeout.
    let partial_out = plugin
        .backend_mut()
        .exec_in_container(
            "abcdef0123456789abcdef0123456789",
            "partial-1",
            &["partialheld".to_owned()],
            5,
        )
        .unwrap();
    assert_eq!(partial_out.exit_code, 0);
    assert!(
        String::from_utf8_lossy(&partial_out.stdout).contains("PARTIAL_BYTES_PRESENT"),
        "expected captured bytes before drain grace expiry"
    );
    // Empty container ID after exit 0 must return uncertain error (not invalid_container_id).
    unsafe { std::env::set_var("FAKE_PODMAN_EMPTY_ID", "1") };
    let empty_err = plugin
        .backend_mut()
        .start_container(
            "empty-op",
            TEST_IMAGE,
            &["podman".to_owned(), "run".to_owned(), TEST_IMAGE.to_owned()],
        )
        .unwrap_err();
    assert_eq!(empty_err.code, "empty_container_id_uncertain");
    assert!(empty_err.retryable);
    unsafe { std::env::remove_var("FAKE_PODMAN_EMPTY_ID") };

    // Remove accepts flag-safe malformed ID.
    plugin.backend_mut().remove_container("bad!id").unwrap();

    plugin.teardown(&h).unwrap();
    assert_eq!(plugin.leaked_resources(), 0);

    unsafe { std::env::set_var("PATH", old_path) };
}

#[test]
fn teardown_by_id_distinguishes_missing_container_from_generic_not_found() {
    use tixology_plugin_sandbox_devcontainer::launch::{BackendExecOutput, PodmanBackend};
    use tixology_plugin_sdk::{PluginError, PluginErrorKind, SandboxPlugin};

    struct ErrorBackend(PluginErrorKind, &'static str);
    impl PodmanBackend for ErrorBackend {
        fn start_container(
            &mut self,
            _op: &str,
            _img: &str,
            _argv: &[String],
        ) -> Result<String, PluginError> {
            unreachable!()
        }
        fn exec_in_container(
            &mut self,
            _cid: &str,
            _cmd: &str,
            _argv: &[String],
            _timeout: u32,
        ) -> Result<BackendExecOutput, PluginError> {
            unreachable!()
        }
        fn remove_container(&mut self, _cid: &str) -> Result<(), PluginError> {
            Err(PluginError::new(self.0, "rm_err", self.1))
        }
    }

    let resolved = sample_resolved();
    // Generic "not found" error must fail closed so the journal entry is preserved.
    let mut generic = DevcontainerPlugin::new(
        resolved.clone(),
        ErrorBackend(PluginErrorKind::Lifecycle, "config file not found"),
    )
    .unwrap();
    assert!(generic.teardown_by_id("dc-abcdef0123456789").is_err());

    // Specific container-missing messages and NotFound are treated as idempotent Ok.
    let mut no_such = DevcontainerPlugin::new(
        resolved.clone(),
        ErrorBackend(
            PluginErrorKind::Lifecycle,
            "Error: no such container abcdef",
        ),
    )
    .unwrap();
    assert!(no_such.teardown_by_id("dc-abcdef0123456789").is_ok());

    let mut not_found_kind =
        DevcontainerPlugin::new(resolved, ErrorBackend(PluginErrorKind::NotFound, "gone")).unwrap();
    assert!(not_found_kind.teardown_by_id("dc-abcdef0123456789").is_ok());
}
