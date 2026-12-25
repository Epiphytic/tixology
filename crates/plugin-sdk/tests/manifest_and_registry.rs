use std::{collections::BTreeSet, path::Path};

use serde_json::{Value, json};
use tixology_config_core::{CliOverrides, merge::resolve_central_config};
use tixology_plugin_sdk::{
    ConformanceFixtureManifest, ExecutionMode, FilesystemPermission, NetworkPermission,
    PLUGIN_MANIFEST_SCHEMA_JSON, PluginConfig, PluginEntrypoint, PluginErrorKind, PluginKind,
    PluginLifecycle, PluginManifest, PluginPermissions, PluginPlatform, PluginRegistry, SecretRef,
    SecretRefBinding, StartupPolicy, manifest_digest_sha256, parse_manifest_json,
    parse_manifest_toml, validate_manifest, validate_plugin_config,
};

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
}

fn sample_manifest(id: &str, kind: PluginKind, primary_cap: &str) -> PluginManifest {
    PluginManifest {
        schema_version: 1,
        id: id.to_owned(),
        kind,
        version: "1.2.3".to_owned(),
        display_name: format!("Sample {kind} plugin"),
        description: "Sample plugin for manifest and registry tests.".to_owned(),
        entrypoint: PluginEntrypoint {
            crate_name: format!("tixology-plugin-{id}"),
            symbol: "register_plugin".to_owned(),
            execution_mode: ExecutionMode::InProcess,
        },
        platforms: vec![PluginPlatform::Macos, PluginPlatform::Linux],
        capabilities: vec![primary_cap.to_owned(), "preflight.check".to_owned()],
        permissions: PluginPermissions {
            filesystem: FilesystemPermission::WorkspaceRead,
            network: NetworkPermission::None,
            process_exec: false,
            env_read: vec!["HOME".to_owned()],
            secret_scopes: vec![format!("secret://plugins/{id}")],
        },
        config: tixology_plugin_sdk::PluginConfigBinding {
            section: format!("plugins.settings.{id}"),
            required_keys: vec!["mode".to_owned()],
            optional_keys: vec!["timeout_seconds".to_owned()],
            secret_refs: vec![SecretRefBinding {
                config_key: "token_ref".to_owned(),
                required: false,
                default_ref: Some(format!("secret://plugins/{id}/token")),
            }],
            schema_path: Some("schema.json".to_owned()),
        },
        lifecycle: PluginLifecycle {
            preflight_timeout_seconds: 15,
            shutdown_timeout_seconds: 10,
            supports_replay_idempotency: true,
            supports_health_check: true,
        },
        skill_path: Some("SKILL.md".to_owned()),
        mappings_dir: Some("mappings".to_owned()),
        conformance_dir: Some("conformance".to_owned()),
        ontology_capabilities: vec!["tx:unifiedPluginArchitectureSdk".to_owned()],
    }
}

fn sample_central_config(toml: &str) -> tixology_config_core::CentralConfig {
    resolve_central_config(Some(toml), None, &CliOverrides::default())
        .unwrap()
        .config
}

#[test]
fn embedded_manifest_schema_is_valid_draft_2020_12() {
    let schema: Value = serde_json::from_str(PLUGIN_MANIFEST_SCHEMA_JSON).unwrap();
    assert_eq!(
        schema["$schema"],
        "https://json-schema.org/draft/2020-12/schema"
    );
    assert_eq!(schema["additionalProperties"], false);
    assert_eq!(schema["properties"]["schema_version"]["const"], 1);
    assert_eq!(
        schema["properties"]["kind"]["enum"],
        json!(["harness", "cloud", "sandbox", "bridge"])
    );
}

#[test]
fn template_manifest_and_conformance_fixture_parse_cleanly() {
    let root = repo_root();
    let toml_raw = std::fs::read_to_string(root.join("plugins/_template/plugin.toml")).unwrap();
    let manifest = parse_manifest_toml(&toml_raw).expect("template plugin.toml must be valid");
    assert_eq!(manifest.id, "example-plugin");
    assert_eq!(manifest.kind, PluginKind::Harness);
    assert_eq!(manifest_digest_sha256(&manifest).len(), 64);

    let json_raw = serde_json::to_string(&manifest).unwrap();
    let roundtrip = parse_manifest_json(&json_raw).unwrap();
    assert_eq!(roundtrip, manifest);

    let schema_raw = std::fs::read_to_string(root.join("plugins/_template/schema.json")).unwrap();
    let schema_val: Value = serde_json::from_str(&schema_raw).unwrap();
    assert_eq!(schema_val["additionalProperties"], false);

    let scenarios_raw =
        std::fs::read_to_string(root.join("plugins/_template/conformance/scenarios.json")).unwrap();
    let fixture: ConformanceFixtureManifest = serde_json::from_str(&scenarios_raw).unwrap();
    assert_eq!(fixture.schema_version, 1);
    assert_eq!(fixture.scenarios.len(), 8);
}

#[test]
fn manifest_rejects_unknown_fields_duplicates_bad_semver_and_traversal() {
    let m = sample_manifest("demo", PluginKind::Harness, "harness.execute");
    let mut val = serde_json::to_value(&m).unwrap();
    val["unexpected"] = json!(true);
    let err = parse_manifest_json(&val.to_string()).unwrap_err();
    assert_eq!(err.kind, PluginErrorKind::InvalidManifest);
    assert_eq!(err.code, "schema_error");

    let dup_json = r#"{"schema_version":1,"schema_version":1}"#;
    let err = parse_manifest_json(dup_json).unwrap_err();
    assert_eq!(err.code, "duplicate_key");

    let mut bad_semver = m.clone();
    bad_semver.version = "01.2.3".to_owned();
    let diags = validate_manifest(&bad_semver);
    assert!(diags.iter().any(|d| d.code == "invalid_version"));

    let mut bad_cap = m.clone();
    bad_cap.capabilities = vec!["cloud.provision".to_owned()];
    let diags = validate_manifest(&bad_cap);
    assert!(
        diags
            .iter()
            .any(|d| d.code == "incompatible_capability_namespace")
    );
    assert!(diags.iter().any(|d| d.code == "missing_kind_capability"));

    let mut bad_path = m.clone();
    bad_path.skill_path = Some("../outside/SKILL.md".to_owned());
    let diags = validate_manifest(&bad_path);
    assert!(diags.iter().any(|d| d.code == "invalid_relative_path"));

    let mut overlap = m.clone();
    overlap.config.optional_keys.push("mode".to_owned());
    let diags = validate_manifest(&overlap);
    assert!(diags.iter().any(|d| d.code == "overlapping_config_key"));
}

#[test]
fn secret_ref_and_manifest_never_echo_inline_secrets() {
    let canary = "sk-super-secret-canary-9876543210";
    let err = SecretRef::parse(canary).unwrap_err();
    assert_eq!(err.kind, PluginErrorKind::MissingSecretRef);
    assert!(!err.message.contains(canary));

    let serde_err = serde_json::from_str::<SecretRef>(&format!("\"{canary}\"")).unwrap_err();
    assert!(!serde_err.to_string().contains(canary));

    let mut m = sample_manifest("demo", PluginKind::Cloud, "cloud.provision");
    m.description = format!("token {canary}");
    m.permissions.secret_scopes = vec![canary.to_owned()];
    let err = parse_manifest_json(&serde_json::to_string(&m).unwrap()).unwrap_err();
    let serialized = serde_json::to_string(&err).unwrap();
    assert!(!serialized.contains(canary), "secret leaked: {serialized}");
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == "inline_secret_forbidden")
    );
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == "invalid_secret_ref")
    );

    let mut cfg = PluginConfig {
        plugin_id: "demo".to_owned(),
        revision: 1,
        values: serde_json::Map::new(),
        secret_refs: Default::default(),
        granted_permissions: m.permissions.clone(),
    };
    cfg.values.insert("mode".to_owned(), json!("ok"));
    cfg.values.insert("api_key".to_owned(), json!(canary));
    let diags = validate_plugin_config(&m, &cfg);
    let rendered = serde_json::to_string(&diags).unwrap();
    assert!(!rendered.contains(canary));
    assert!(diags.iter().any(|d| d.code == "inline_secret_forbidden"));
}

#[test]
fn registry_startup_validates_enabled_plugins_permissions_secrets_and_schema() {
    let mut reg = PluginRegistry::new();
    let manifest = sample_manifest("alpha", PluginKind::Harness, "harness.execute");
    let schema = json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["mode"],
        "properties": {
            "mode": { "type": "string" },
            "timeout_seconds": { "type": "integer" }
        }
    });
    reg.register(manifest.clone(), Some(schema.clone()))
        .unwrap();

    // Duplicate registration fails closed.
    let dup = reg.register(manifest, Some(schema)).unwrap_err();
    assert_eq!(dup.code, "duplicate_plugin_id");

    let cfg = sample_central_config(
        r#"
schema_version = 1
[plugins]
enabled = ["alpha"]
[plugins.settings.alpha]
mode = "fast"
timeout_seconds = 30
"#,
    );
    let mut secrets = BTreeSet::new();
    secrets.insert("secret://plugins/alpha/token".to_owned());
    let policy = StartupPolicy {
        platform: PluginPlatform::Macos,
        permission_ceiling: Default::default(),
        require_enabled_registered: true,
        available_secrets: Some(secrets),
    };
    let report = reg.validate_startup(&cfg, &policy).unwrap();
    assert!(report.valid);
    assert_eq!(report.validated_plugins, vec!["alpha"]);

    // Missing enabled plugin fails closed.
    let missing_cfg = sample_central_config(
        r#"
schema_version = 1
[plugins]
enabled = ["alpha", "missing-one"]
[plugins.settings.alpha]
mode = "fast"
"#,
    );
    let err = reg.validate_startup(&missing_cfg, &policy).unwrap_err();
    assert_eq!(err.kind, PluginErrorKind::NotFound);
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == "plugin_not_registered")
    );

    // Unsupported platform fails closed.
    let mut bad_platform = policy.clone();
    bad_platform.platform = PluginPlatform::Wasm32;
    let err = reg.validate_startup(&cfg, &bad_platform).unwrap_err();
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == "unsupported_platform")
    );

    // Permission ceiling denial fails closed.
    let mut strict_policy = policy.clone();
    strict_policy.permission_ceiling.filesystem = FilesystemPermission::None;
    let err = reg.validate_startup(&cfg, &strict_policy).unwrap_err();
    assert_eq!(err.kind, PluginErrorKind::PermissionDenied);

    // Unknown field rejected by plugin schema.json.
    let bad_schema_cfg = sample_central_config(
        r#"
schema_version = 1
[plugins]
enabled = ["alpha"]
[plugins.settings.alpha]
mode = "fast"
extra_field = "nope"
"#,
    );
    let err = reg.validate_startup(&bad_schema_cfg, &policy).unwrap_err();
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == "unknown_plugin_config_key")
    );
}

#[cfg(feature = "native")]
mod native_tests {
    use super::*;
    use tixology_plugin_sdk::native::{load_registry_from_dir, load_template_manifest};

    #[test]
    fn native_loads_template_and_copied_plugin_across_all_kinds() {
        let root = repo_root();
        let template = load_template_manifest(&root.join("plugins")).unwrap();
        assert_eq!(template.id, "example-plugin");

        let tmp = tempfile::tempdir().unwrap();
        let template_toml =
            std::fs::read_to_string(root.join("plugins/_template/plugin.toml")).unwrap();
        let template_schema =
            std::fs::read_to_string(root.join("plugins/_template/schema.json")).unwrap();
        let template_skill =
            std::fs::read_to_string(root.join("plugins/_template/SKILL.md")).unwrap();

        let cases = [
            ("harness", "demo-harness", "harness.execute"),
            ("cloud", "demo-cloud", "cloud.provision"),
            ("sandbox", "demo-sandbox", "sandbox.exec"),
            ("bridge", "demo-bridge", "bridge.ingest"),
        ];
        for (kind_dir, id, cap) in cases {
            let dir = tmp.path().join(kind_dir).join(id);
            std::fs::create_dir_all(dir.join("mappings")).unwrap();
            std::fs::create_dir_all(dir.join("conformance")).unwrap();
            let toml = template_toml
                .replace("id = \"example-plugin\"", &format!("id = \"{id}\""))
                .replace("kind = \"harness\"", &format!("kind = \"{kind_dir}\""))
                .replace("harness.execute", cap)
                .replace(
                    "plugins.settings.example-plugin",
                    &format!("plugins.settings.{id}"),
                )
                .replace(
                    "secret://plugins/example-plugin",
                    &format!("secret://plugins/{id}"),
                );
            std::fs::write(dir.join("plugin.toml"), toml).unwrap();
            std::fs::write(dir.join("schema.json"), &template_schema).unwrap();
            std::fs::write(dir.join("SKILL.md"), &template_skill).unwrap();
        }

        let reg = load_registry_from_dir(tmp.path()).unwrap();
        assert_eq!(reg.len(), 4);
        assert_eq!(reg.projection().plugin_count, 4);

        // Verify directory mismatch fails closed.
        let mismatch_dir = tmp.path().join("cloud/wrong-kind");
        std::fs::create_dir_all(&mismatch_dir).unwrap();
        std::fs::write(
            mismatch_dir.join("plugin.toml"),
            template_toml.replace("id = \"example-plugin\"", "id = \"wrong-kind\""),
        )
        .unwrap();
        let err = load_registry_from_dir(tmp.path()).unwrap_err();
        assert_eq!(err.code, "plugin_kind_directory_mismatch");
    }

    #[cfg(unix)]
    #[test]
    fn native_refuses_symlinks_in_plugins_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let real_file = tmp.path().join("real.toml");
        std::fs::write(&real_file, "").unwrap();
        let plugin_dir = tmp.path().join("harness/linked");
        std::fs::create_dir_all(&plugin_dir).unwrap();
        std::os::unix::fs::symlink(&real_file, plugin_dir.join("plugin.toml")).unwrap();

        let err = load_registry_from_dir(tmp.path()).unwrap_err();
        assert_eq!(err.code, "unsafe_symlink");
    }
}
