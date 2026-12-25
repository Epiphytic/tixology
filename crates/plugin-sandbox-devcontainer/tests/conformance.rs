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

    // Missing optional fields emit no hardcoded flags.
    let minimal = DevcontainerResolvedConfig {
        image_digest: format!("sha256:{TEST_IMAGE}"),
        network: None,
        memory: None,
        cpus: None,
        pids_limit: None,
        profile: None,
    };
    let min_argv = build_container_run_argv(TEST_IMAGE, &minimal, false).unwrap();
    assert!(!min_argv.iter().any(|a| a.starts_with("--memory=")));
    assert!(!min_argv.iter().any(|a| a.starts_with("--cpus=")));
    assert!(!min_argv.iter().any(|a| a.starts_with("--pids-limit=")));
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

    let runner = build_isolated_runner_argv(TEST_IMAGE, &cfg, true).unwrap();
    assert!(runner.contains(&"--network=none".to_owned()));
    assert_eq!(
        classify_provider_error("error: rate_limit_exceeded"),
        "rate_limit"
    );
    assert_eq!(public_reason("secret leak"), "admission_failed");
    assert!(validate_native_policy(&serde_json::Map::new()).is_ok());
    assert!(validate_rust_module_path("crates/plugin-sdk/src/lib.rs").is_ok());
    assert!(validate_rust_module_path("crates/../etc/passwd").is_err());
    let _offset = compute_task_slot_offset("tixology", "task-1");

    let profile = render_devcontainer_profile(TEST_IMAGE, "arm64", &cfg, 1800).unwrap();
    assert_eq!(profile["image"], format!("sha256:{TEST_IMAGE}"));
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
