//! Unified 8-scenario SDK conformance suite, central config switching tests,
//! lifecycle/security invariants, secret hygiene checks, and hook dispatch
//! delegation tests across `agy`, `claude`, `codex`, and `opencode`.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

use serde_json::json;
use tixology_config_core::{CliOverrides, resolve_central_config};
use tixology_plugin_harness::{
    HarnessAdapter, HarnessKind, MockHarnessBackend, dispatch_harness_hook, manifest,
    register_all_harness_plugins, resolve_harness_config,
};
use tixology_plugin_sdk::{
    ConformanceFixtureManifest, ConformanceHooks, ConformanceScenario, HarnessConformanceFixture,
    HarnessPlugin, HealthState, PluginErrorKind, PluginPlatform, PluginRegistry, PreflightContext,
    SecretRef, StartupPolicy, TixPlugin, TurnLaunchSpec, assert_conformance_passed,
    manifest::parse_manifest_toml, run_harness_conformance,
};

const SECRET_CANARY: &str = "ghp_HARNESS_CONFORMANCE_SECRET_987654";

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
}

fn load_repo_central() -> tixology_config_core::CentralConfig {
    let raw = fs::read_to_string(repo_root().join(".tixology/config.toml")).unwrap();
    resolve_central_config(Some(&raw), None, &CliOverrides::default())
        .unwrap()
        .config
}

fn build_fixture(
    kind: HarnessKind,
) -> (
    HarnessAdapter<MockHarnessBackend>,
    HarnessConformanceFixture,
) {
    let central = load_repo_central();
    let resolved = resolve_harness_config(&central, Some(kind.as_str()), None, None, None)
        .unwrap_or_else(|e| panic!("resolve {} failed: {}", kind.as_str(), e.message));
    let m = manifest(kind);
    let valid_config = resolved.to_plugin_config(3, m.permissions.clone());
    let mut available_secrets = BTreeSet::new();
    if kind == HarnessKind::Opencode {
        available_secrets.insert("secret://plugins/opencode/server-password".to_owned());
    }
    let preflight_context = PreflightContext {
        plugin_id: m.id.clone(),
        platform: PluginPlatform::Macos,
        expected_revision: 3,
        available_secrets,
        granted_permissions: m.permissions.clone(),
        config: valid_config.clone(),
    };
    let launch_spec = TurnLaunchSpec {
        delivery_id: format!("delivery-{}", kind.as_str()),
        revision: 3,
        role: "builder".to_owned(),
        model: resolved.model.clone(),
        args: resolved.args.clone(),
        workspace_path: "/tmp/tix-harness-workspace".to_owned(),
        env_refs: BTreeMap::new(),
    };
    let adapter = HarnessAdapter::with_mock_backend(kind, resolved).unwrap();
    (
        adapter,
        HarnessConformanceFixture {
            valid_config,
            preflight_context,
            launch_spec,
            secret_canary: SECRET_CANARY.to_owned(),
        },
    )
}

#[test]
fn all_four_harnesses_pass_8_scenario_sdk_conformance_and_match_descriptors() {
    for kind in HarnessKind::ALL {
        let scenario_path = repo_root()
            .join("plugins/harness")
            .join(kind.as_str())
            .join("conformance/scenarios.json");
        let raw = fs::read_to_string(&scenario_path).unwrap();
        let descriptor: ConformanceFixtureManifest = serde_json::from_str(&raw).unwrap();
        assert_eq!(descriptor.schema_version, 1);
        assert_eq!(descriptor.plugin_id, kind.as_str());
        assert_eq!(descriptor.scenarios.len(), ConformanceScenario::ALL.len());
        for expected in ConformanceScenario::ALL {
            assert!(
                descriptor.scenarios.contains(&expected),
                "{} missing scenario {expected:?}",
                kind.as_str()
            );
        }

        let (mut adapter, fixture) = build_fixture(kind);
        let report = run_harness_conformance(&mut adapter, &fixture);
        assert_conformance_passed(&report)
            .unwrap_or_else(|e| panic!("{} failed conformance: {}", kind.as_str(), e.message));
        assert_eq!(report.results.len(), 8);
    }
}

#[test]
fn registry_validates_all_four_harness_plugins_against_repo_config() {
    let mut builtin = PluginRegistry::new();
    register_all_harness_plugins(&mut builtin).unwrap();
    assert_eq!(builtin.len(), 4);

    for kind in HarnessKind::ALL {
        let on_disk_toml = fs::read_to_string(
            repo_root()
                .join("plugins/harness")
                .join(kind.as_str())
                .join("plugin.toml"),
        )
        .unwrap();
        let parsed = parse_manifest_toml(&on_disk_toml).unwrap();
        assert_eq!(parsed, manifest(kind));
        assert!(
            parsed.skill_path.is_none(),
            "skill_path must stay omitted until RCP-10"
        );
    }

    let central = load_repo_central();
    let policy = StartupPolicy {
        platform: PluginPlatform::Macos,
        permission_ceiling: Default::default(),
        require_enabled_registered: false,
        available_secrets: Some(
            ["secret://plugins/opencode/server-password".to_owned()]
                .into_iter()
                .collect(),
        ),
    };
    let report = builtin.validate_startup(&central, &policy).unwrap();
    assert!(report.valid);
    assert_eq!(report.validated_plugins.len(), 4);
}

#[test]
fn switching_models_args_counts_and_orchestrators_requires_only_central_config_edits() {
    let toml_a = r#"
schema_version = 1

[agents]
default_harness = "codex"
default_count = 1
max_count = 8
default_orchestrator = "native-pool"

[agents.profiles.builder]
harness = "codex"
model = "model-alpha"
args = ["--alpha"]
orchestrator = "native-pool"
count = 2
placement = "local"
"#;
    let toml_b = r#"
schema_version = 1

[agents]
default_harness = "claude"
default_count = 4
max_count = 8
default_orchestrator = "devcontainer"

[agents.profiles.builder]
harness = "claude"
model = "model-beta"
args = ["--permission-mode", "auto", "--beta"]
orchestrator = "devcontainer"
count = 5
placement = "devcontainer"

[plugins.settings.opencode]
model = "oc-custom"
args = ["--oc-flag"]
count = 3
orchestrator = "local"
server_url = "http://127.0.0.1:4096"
server_password_ref = "secret://plugins/opencode/server-password"
"#;
    let cfg_a = resolve_central_config(Some(toml_a), None, &CliOverrides::default())
        .unwrap()
        .config;
    let res_a = resolve_harness_config(&cfg_a, None, Some("builder"), None, None).unwrap();
    assert_eq!(res_a.harness_id, "codex");
    assert_eq!(res_a.model, "model-alpha");
    assert_eq!(res_a.args, vec!["--alpha"]);
    assert_eq!(res_a.count, 2);
    assert_eq!(res_a.orchestrator, "native-pool");
    assert_eq!(res_a.placement, "local");

    let cfg_b = resolve_central_config(Some(toml_b), None, &CliOverrides::default())
        .unwrap()
        .config;
    let res_b = resolve_harness_config(&cfg_b, None, Some("builder"), None, None).unwrap();
    assert_eq!(res_b.harness_id, "claude");
    assert_eq!(res_b.model, "model-beta");
    assert_eq!(res_b.args, vec!["--permission-mode", "auto", "--beta"]);
    assert_eq!(res_b.count, 5);
    assert_eq!(res_b.orchestrator, "devcontainer");
    assert_eq!(res_b.placement, "devcontainer");

    let res_oc = resolve_harness_config(&cfg_b, Some("opencode"), None, None, None).unwrap();
    assert_eq!(res_oc.model, "oc-custom");
    assert_eq!(res_oc.args, vec!["--oc-flag"]);
    assert_eq!(res_oc.count, 3);
    assert_eq!(res_oc.orchestrator, "local");
    assert_eq!(res_oc.server_url.as_deref(), Some("http://127.0.0.1:4096"));
    assert_eq!(
        res_oc.server_password_ref.as_deref(),
        Some("secret://plugins/opencode/server-password")
    );

    // plugins.settings.<id>.preset resolves model and args from central.agents.presets.
    let toml_preset = r#"
schema_version = 1

[agents]
default_harness = "agy"
default_count = 1
max_count = 4
default_orchestrator = "local"

[agents.presets.agy-settings-preset]
harness = "agy"
model = "gemini-custom-preset"
args = ["--preset-flag"]

[plugins.settings.agy]
preset = "agy-settings-preset"
"#;
    let cfg_preset = resolve_central_config(Some(toml_preset), None, &CliOverrides::default())
        .unwrap()
        .config;
    let res_preset = resolve_harness_config(&cfg_preset, Some("agy"), None, None, None).unwrap();
    assert_eq!(res_preset.preset.as_deref(), Some("agy-settings-preset"));
    assert_eq!(res_preset.model, "gemini-custom-preset");
    assert_eq!(res_preset.args, vec!["--preset-flag"]);
}

#[test]
fn enforces_preflight_revision_digest_replay_conflict_handle_retention_and_non_short_circuit_shutdown()
 {
    let (mut adapter, fixture) = build_fixture(HarnessKind::Claude);

    // Launch before preflight must fail closed.
    let err = adapter.launch_command(&fixture.launch_spec).unwrap_err();
    assert_eq!(err.kind, PluginErrorKind::PreflightFailed);

    // Preflight at revision 3.
    adapter.preflight(&fixture.preflight_context).unwrap();

    // Mutated config digest at same revision must be rejected by render_hook_config.
    let mut mutated_cfg = fixture.valid_config.clone();
    mutated_cfg
        .values
        .insert("model".to_owned(), json!("tampered-model"));
    let err = adapter.render_hook_config(&mutated_cfg).unwrap_err();
    assert_eq!(err.code, "config_digest_mismatch");

    // Stale revision must be rejected by render_hook_config and launch_command.
    let mut stale_cfg = fixture.valid_config.clone();
    stale_cfg.revision = 2;
    assert_eq!(
        adapter.render_hook_config(&stale_cfg).unwrap_err().kind,
        PluginErrorKind::StaleRevision
    );

    // Launch two handles.
    let plan_a = adapter.launch_command(&fixture.launch_spec).unwrap();
    assert!(!plan_a.replayed);
    let mut spec_b = fixture.launch_spec.clone();
    spec_b.delivery_id = "delivery-b".to_owned();
    adapter.launch_command(&spec_b).unwrap();
    assert_eq!(adapter.leaked_resources(), 2);

    // Conflicting replay on same delivery_id with different model must fail.
    let mut conflict = fixture.launch_spec.clone();
    conflict.model = "different-model".to_owned();
    assert_eq!(
        adapter.launch_command(&conflict).unwrap_err().code,
        "launch_idempotency_conflict"
    );

    // Failed cleanup retains handle; non-short-circuiting shutdown still cleans sibling!
    adapter.with_backend_mut(|b| {
        b.fail_cleanup_ids
            .insert(fixture.launch_spec.delivery_id.clone());
    });
    let err = adapter
        .release_launch(&fixture.launch_spec.delivery_id)
        .unwrap_err();
    assert_eq!(err.code, "mock_cleanup_failed");
    assert_eq!(adapter.leaked_resources(), 2);

    let shutdown_err = adapter.shutdown().unwrap_err();
    assert_eq!(shutdown_err.code, "shutdown_incomplete");
    assert_eq!(adapter.health().state, HealthState::Stopped);
    assert_eq!(adapter.health().active_handles, 1);
    assert_eq!(adapter.leaked_resources(), 1);
    let stopped_render_err = adapter
        .render_hook_config(&fixture.valid_config)
        .unwrap_err();
    assert_eq!(stopped_render_err.kind, PluginErrorKind::Lifecycle);
    assert_eq!(stopped_render_err.code, "plugin_stopped");
    adapter.with_backend(|b| {
        assert!(b.cleanup_attempts.contains(&"delivery-b".to_owned()));
        assert!(!b.active_launches.contains("delivery-b"));
        assert!(b.active_launches.contains(&fixture.launch_spec.delivery_id));
    });

    // Launching secret ref outside scope or inline secret canary never echoes secret.
    let dbg = format!("{adapter:?}");
    assert!(!dbg.contains(SECRET_CANARY));
    let ev = adapter.provider_evidence("61338a088de8e7f9752a525d26d15e2908607b8b", "ok");
    ev.validate().unwrap();
    assert!(!serde_json::to_string(&ev).unwrap().contains(SECRET_CANARY));

    let (adapter2, mut fx2) = build_fixture(HarnessKind::Codex);
    fx2.preflight_context.available_secrets.clear();
    adapter2.preflight(&fx2.preflight_context).unwrap();
    fx2.launch_spec.env_refs.insert(
        "API_KEY".to_owned(),
        SecretRef::parse("secret://plugins/codex/api-key").unwrap(),
    );
    assert_eq!(
        adapter2.launch_command(&fx2.launch_spec).unwrap_err().kind,
        PluginErrorKind::MissingSecretRef
    );
    // Explicitly supplied secret ref on codex (not declared in manifest.config.secret_refs)
    // must fail closed during preflight when absent from available_secrets.
    let (codex_adapter, mut codex_fx) = build_fixture(HarnessKind::Codex);
    codex_fx.preflight_context.available_secrets.clear();
    codex_fx.preflight_context.config.secret_refs.insert(
        "extra_token_ref".to_owned(),
        "secret://plugins/codex/extra-token".to_owned(),
    );
    assert_eq!(
        codex_adapter
            .preflight(&codex_fx.preflight_context)
            .unwrap_err()
            .kind,
        PluginErrorKind::MissingSecretRef
    );

    // Explicitly supplied optional secret ref on opencode must still fail closed when missing.
    let (oc_adapter, mut oc_fx) = build_fixture(HarnessKind::Opencode);
    oc_fx.preflight_context.available_secrets.clear();
    oc_fx.preflight_context.config.secret_refs.insert(
        "server_password_ref".to_owned(),
        "secret://plugins/opencode/server-password".to_owned(),
    );
    assert_eq!(
        oc_adapter
            .preflight(&oc_fx.preflight_context)
            .unwrap_err()
            .kind,
        PluginErrorKind::MissingSecretRef
    );
}

#[test]
fn dispatch_harness_hook_delegates_fail_closed_semantics_per_host() {
    let mut env = std::collections::HashMap::new();
    env.insert(
        tixology_turn_runtime::assignment::ACTIVATION_ENV.to_owned(),
        "1".to_owned(),
    );

    let agy = dispatch_harness_hook(HarnessKind::Agy, b"not-json", &mut env, None, true);
    assert_eq!(agy.exit_code, 0);
    assert_eq!(agy.stdout_json["decision"], "deny");

    let claude = dispatch_harness_hook(HarnessKind::Claude, b"not-json", &mut env, None, true);
    assert_eq!(claude.exit_code, 2);
}
