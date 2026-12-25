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

    // Unknown field rejected by plugin schema.json without echoing key name.
    let bad_schema_cfg = sample_central_config(
        r#"
schema_version = 1
[plugins]
enabled = ["alpha"]
[plugins.settings.alpha]
mode = "fast"
ghp_CANARY_UNKNOWN_KEY = "nope"
"#,
    );
    let err = reg.validate_startup(&bad_schema_cfg, &policy).unwrap_err();
    let rendered = serde_json::to_string(&err).unwrap();
    assert!(
        !rendered.contains("ghp_CANARY_UNKNOWN_KEY"),
        "secret key leaked: {rendered}"
    );
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == "unknown_plugin_config_key")
    );
}

#[test]
fn b1_secret_scope_ceiling_cannot_be_bypassed_by_default_ref_or_config() {
    // Reproduce: secret_scopes = [], default_ref = "secret://prod/root-admin", ceiling = secret://plugins
    let mut m = sample_manifest("bypass", PluginKind::Cloud, "cloud.provision");
    m.permissions.secret_scopes = vec![];
    m.config.secret_refs = vec![SecretRefBinding {
        config_key: "admin_ref".to_owned(),
        required: false,
        default_ref: Some("secret://prod/root-admin".to_owned()),
    }];
    let diags = validate_manifest(&m);
    assert!(
        diags.iter().any(|d| d.code == "permission_denied"),
        "expected permission_denied for default_ref outside secret_scopes, got {diags:?}"
    );

    let mut reg = PluginRegistry::new();
    let reg_err = reg.register(m.clone(), None).unwrap_err();
    assert_eq!(reg_err.kind, PluginErrorKind::InvalidManifest);
    assert!(
        reg_err
            .diagnostics
            .iter()
            .any(|d| d.code == "permission_denied")
    );

    // Config secret_ref outside declared scopes must be refused by validate_plugin_config.
    let mut scoped = sample_manifest("scoped", PluginKind::Cloud, "cloud.provision");
    scoped.permissions.secret_scopes = vec!["secret://plugins/scoped".to_owned()];
    scoped.config.secret_refs = vec![SecretRefBinding {
        config_key: "token_ref".to_owned(),
        required: true,
        default_ref: Some("secret://plugins/scoped/token".to_owned()),
    }];
    let mut cfg = PluginConfig {
        plugin_id: "scoped".to_owned(),
        revision: 1,
        values: serde_json::Map::from_iter([("mode".to_owned(), json!("ok"))]),
        secret_refs: [(
            "token_ref".to_owned(),
            "secret://prod/root-admin".to_owned(),
        )]
        .into_iter()
        .collect(),
        granted_permissions: scoped.permissions.clone(),
    };
    let diags = validate_plugin_config(&scoped, &cfg);
    assert!(
        diags.iter().any(|d| d.code == "permission_denied"),
        "expected permission_denied for config secret_ref outside declared scope, got {diags:?}"
    );

    // Undeclared extra secret_ref in config outside scope must also be refused.
    cfg.secret_refs.clear();
    cfg.secret_refs
        .insert("extra_ref".to_owned(), "secret://prod/other".to_owned());
    let diags = validate_plugin_config(&scoped, &cfg);
    assert!(
        diags.iter().any(|d| d.code == "permission_denied"),
        "expected permission_denied for extra config secret_ref outside scope, got {diags:?}"
    );

    // Registry startup must reject config secret_ref outside ceiling even if manifest is valid.
    let mut reg2 = PluginRegistry::new();
    scoped.config.schema_path = None;
    reg2.register(scoped, None).unwrap();
    let central_cfg = sample_central_config(
        r#"
schema_version = 1
[plugins]
enabled = ["scoped"]
[plugins.settings.scoped]
mode = "ok"
token_ref = "secret://plugins/scoped-evil/token"
"#,
    );
    let mut policy = StartupPolicy {
        platform: PluginPlatform::Macos,
        permission_ceiling: Default::default(),
        require_enabled_registered: true,
        available_secrets: None,
    };
    policy.permission_ceiling.secret_scopes =
        tixology_plugin_sdk::SecretScopeAllowlist::Prefixes(BTreeSet::from([
            "secret://plugins".to_owned()
        ]));
    let err = reg2.validate_startup(&central_cfg, &policy).unwrap_err();
    assert_eq!(err.kind, PluginErrorKind::PermissionDenied, "{err:?}");
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == "permission_denied")
    );

    // Segment boundary check: secret://plugins-other must NOT match secret://plugins.
    let mut prefix_attack = sample_manifest("prefix", PluginKind::Cloud, "cloud.provision");
    prefix_attack.permissions.secret_scopes = vec!["secret://plugins/prefix".to_owned()];
    prefix_attack.config.secret_refs = vec![SecretRefBinding {
        config_key: "token_ref".to_owned(),
        required: false,
        default_ref: Some("secret://plugins/prefix-other/token".to_owned()),
    }];
    assert!(
        validate_manifest(&prefix_attack)
            .iter()
            .any(|d| d.code == "permission_denied")
    );
}

#[test]
fn b2_plugin_schema_validates_absent_section_constraints_and_unsupported_keywords() {
    let mut reg = PluginRegistry::new();
    let manifest = sample_manifest("strict", PluginKind::Harness, "harness.execute");
    let template_schema: Value = serde_json::from_str(
        &std::fs::read_to_string(repo_root().join("plugins/_template/schema.json")).unwrap(),
    )
    .unwrap();
    reg.register(manifest.clone(), Some(template_schema))
        .unwrap();

    let policy = StartupPolicy {
        platform: PluginPlatform::Macos,
        permission_ceiling: Default::default(),
        require_enabled_registered: true,
        available_secrets: None,
    };

    // Absent config section for enabled plugin must be validated as {} against schema.json.
    let absent_cfg = sample_central_config(
        r#"
schema_version = 1
[plugins]
enabled = ["strict"]
"#,
    );
    let err = reg.validate_startup(&absent_cfg, &policy).unwrap_err();
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == "missing_required_config_key" && d.path.ends_with(".mode")),
        "expected missing_required_config_key for mode on absent section, got {:?}",
        err.diagnostics
    );

    // minLength: 1 rejects mode = ""
    let empty_mode_cfg = sample_central_config(
        r#"
schema_version = 1
[plugins]
enabled = ["strict"]
[plugins.settings.strict]
mode = ""
"#,
    );
    let err = reg.validate_startup(&empty_mode_cfg, &policy).unwrap_err();
    assert!(
        !err.diagnostics.is_empty(),
        "expected schema error for empty mode (minLength: 1)"
    );

    // maxLength: 64 rejects overly long mode
    let long_mode = "a".repeat(65);
    let long_mode_cfg = sample_central_config(&format!(
        "schema_version = 1\n[plugins]\nenabled = [\"strict\"]\n[plugins.settings.strict]\nmode = \"{long_mode}\"\n"
    ));
    assert!(reg.validate_startup(&long_mode_cfg, &policy).is_err());

    // maximum: 300 rejects timeout_seconds = 999999
    let bad_max_cfg = sample_central_config(
        r#"
schema_version = 1
[plugins]
enabled = ["strict"]
[plugins.settings.strict]
mode = "ok"
timeout_seconds = 999999
"#,
    );
    assert!(reg.validate_startup(&bad_max_cfg, &policy).is_err());

    // minimum: 1 rejects timeout_seconds = 0
    let bad_min_cfg = sample_central_config(
        r#"
schema_version = 1
[plugins]
enabled = ["strict"]
[plugins.settings.strict]
mode = "ok"
timeout_seconds = 0
"#,
    );
    assert!(reg.validate_startup(&bad_min_cfg, &policy).is_err());

    // pattern rejects invalid api_key_ref (mutate CentralConfig directly so the
    // plugin schema pattern validator is exercised independently of config-core).
    let mut bad_pat_cfg = sample_central_config(
        r#"
schema_version = 1
[plugins]
enabled = ["strict"]
[plugins.settings.strict]
mode = "ok"
"#,
    );
    bad_pat_cfg
        .plugins
        .settings
        .get_mut("strict")
        .unwrap()
        .insert("api_key_ref".to_owned(), json!("not-a-secret-ref"));
    let err = reg.validate_startup(&bad_pat_cfg, &policy).unwrap_err();
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == "invalid_plugin_config_value" && d.path.ends_with(".api_key_ref")),
        "expected pattern failure for api_key_ref, got {:?}",
        err.diagnostics
    );

    // Unsupported schema keyword must be rejected at registration time.
    let mut reg_bad = PluginRegistry::new();
    let bad_schema = json!({
        "type": "object",
        "properties": {
            "mode": { "type": "string", "exclusiveMinimum": 0 }
        },
        "oneOf": [{ "required": ["mode"] }]
    });
    let err = reg_bad.register(manifest, Some(bad_schema)).unwrap_err();
    assert_eq!(err.kind, PluginErrorKind::InvalidManifest);
    assert_eq!(err.code, "unsupported_plugin_schema_keyword");
}

#[test]
fn b4_registry_never_echoes_secret_canaries_or_raw_plugin_ids() {
    let ghp_canary = "ghp_CANARY_REGISTRY_SECRET_99999";
    let sk_canary = "sk-CANARYREGISTRYSECRET99999";
    let reg = PluginRegistry::new();
    let policy = StartupPolicy {
        platform: PluginPlatform::Macos,
        permission_ceiling: Default::default(),
        require_enabled_registered: true,
        available_secrets: None,
    };
    let mut cfg = sample_central_config("schema_version = 1\n");
    cfg.plugins.enabled = vec![ghp_canary.to_owned(), sk_canary.to_owned()];
    let err = reg.validate_startup(&cfg, &policy).unwrap_err();
    let rendered = serde_json::to_string(&err).unwrap();
    assert!(
        !rendered.contains(ghp_canary),
        "ghp canary leaked: {rendered}"
    );
    assert!(
        !rendered.contains(sk_canary),
        "sk canary leaked: {rendered}"
    );
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == "plugin_not_registered" && d.path == "plugins.enabled[0]"),
        "expected indexed path plugins.enabled[0], got {:?}",
        err.diagnostics
    );
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == "plugin_not_registered" && d.path == "plugins.enabled[1]"),
        "expected indexed path plugins.enabled[1], got {:?}",
        err.diagnostics
    );
}

#[test]
fn v2_fixes_out_of_scope_refs_missing_schema_register_and_pattern_backtracking() {
    let mut manifest = sample_manifest("demo", PluginKind::Harness, "harness.execute");
    manifest.config.schema_path = Some("schema.json".to_owned());
    manifest.permissions.secret_scopes = vec!["secret://plugins/demo".to_owned()];
    manifest.config.secret_refs = vec![tixology_plugin_sdk::SecretRefBinding {
        config_key: "cred".to_owned(),
        required: false,
        default_ref: Some("secret://plugins/demo/default".to_owned()),
    }];

    // Finding 3: register() rejects manifest declaring schema_path with plugin_schema == None.
    let mut reg_missing = PluginRegistry::new();
    let err = reg_missing.register(manifest.clone(), None).unwrap_err();
    assert_eq!(err.kind, PluginErrorKind::NotFound);
    assert_eq!(err.code, "missing_plugin_schema");

    // Finding 1: declared binding non-string/array, undeclared ref, and nested ref all refused.
    let schema = json!({
        "type": "object",
        "additionalProperties": true
    });
    let mut reg = PluginRegistry::new();
    reg.register(manifest.clone(), Some(schema)).unwrap();
    let policy = StartupPolicy {
        platform: PluginPlatform::Macos,
        permission_ceiling: tixology_plugin_sdk::PermissionCeiling {
            secret_scopes: tixology_plugin_sdk::SecretScopeAllowlist::Prefixes(
                ["secret://plugins/demo".to_owned()].into_iter().collect(),
            ),
            ..Default::default()
        },
        require_enabled_registered: false,
        available_secrets: None,
    };

    for (label, section) in [
        ("array_binding", json!({ "cred": ["secret://admin/root"] })),
        ("int_binding", json!({ "cred": 5 })),
        (
            "undeclared_ref",
            json!({ "other_ref": "secret://admin/root" }),
        ),
        (
            "nested_ref",
            json!({ "n": { "token": "secret://admin/root" } }),
        ),
    ] {
        let mut cfg = sample_central_config("schema_version = 1\n");
        cfg.plugins
            .settings
            .insert("demo".to_owned(), serde_json::from_value(section).unwrap());
        let err = reg.validate_startup(&cfg, &policy).unwrap_err();
        assert!(
            err.diagnostics
                .iter()
                .any(|d| d.code == "permission_denied" || d.code == "invalid_secret_ref"),
            "case {label} must fail closed, got {:?}",
            err.diagnostics
        );
    }

    // validate_plugin_config also refuses out-of-scope secret:// inside values.
    let bad_pc = tixology_plugin_sdk::PluginConfig {
        plugin_id: "demo".to_owned(),
        revision: 1,
        values: serde_json::from_value(json!({
            "api_key_ref": "secret://admin/root",
            "nested": { "other_ref": "secret://admin/root" }
        }))
        .unwrap(),
        secret_refs: Default::default(),
        granted_permissions: manifest.permissions.clone(),
    };
    let pc_diags = tixology_plugin_sdk::validate_plugin_config(&manifest, &bad_pc);
    assert!(
        pc_diags
            .iter()
            .filter(|d| d.code == "permission_denied")
            .count()
            >= 2,
        "expected permission_denied for out-of-scope secret:// in values, got {pc_diags:?}"
    );

    // Finding 2: group backtracking matches valid values; escaped class range ends rejected.
    let pat_schema = json!({
        "type": "object",
        "properties": {
            "url": { "type": "string", "pattern": "^(http|https)://" },
            "env": { "type": "string", "pattern": "^(dev|dev-east)$" },
            "ver": { "type": "string", "pattern": "^(\\d+|\\d+\\.\\d+)$" },
            "rep": { "type": "string", "pattern": "^(a+)ab$" }
        },
        "additionalProperties": false
    });
    let mut pat_manifest = sample_manifest("pat", PluginKind::Harness, "harness.execute");
    pat_manifest.config.schema_path = Some("schema.json".to_owned());
    pat_manifest.config.section = "plugins.settings.pat".to_owned();
    pat_manifest.config.required_keys.clear();
    pat_manifest.config.secret_refs.clear();
    pat_manifest.permissions.secret_scopes.clear();
    let mut pat_reg = PluginRegistry::new();
    pat_reg.register(pat_manifest, Some(pat_schema)).unwrap();
    let mut pat_cfg = sample_central_config("schema_version = 1\n");
    pat_cfg.plugins.settings.insert(
        "pat".to_owned(),
        serde_json::from_value(json!({
            "url": "https://x",
            "env": "dev-east",
            "ver": "1.5",
            "rep": "aaab"
        }))
        .unwrap(),
    );
    pat_reg.validate_startup(&pat_cfg, &policy).unwrap();

    for bad_pat in ["[+-\\d]", "[a-\\n]"] {
        let mut r = PluginRegistry::new();
        let mut m = sample_manifest("badpat", PluginKind::Harness, "harness.execute");
        m.config.schema_path = Some("schema.json".to_owned());
        let s = json!({
            "type": "object",
            "properties": { "x": { "type": "string", "pattern": bad_pat } }
        });
        assert!(
            r.register(m, Some(s)).is_err(),
            "expected escaped range pattern {bad_pat} to be rejected"
        );
    }

    // Step-limit check: a{99999}b against 60k chars must terminate fast without hanging.
    let mut slow_reg = PluginRegistry::new();
    let mut slow_m = sample_manifest("slow", PluginKind::Harness, "harness.execute");
    slow_m.config.schema_path = Some("schema.json".to_owned());
    slow_m.config.section = "plugins.settings.slow".to_owned();
    let slow_s = json!({
        "type": "object",
        "properties": { "x": { "type": "string", "pattern": "a{99999}b" } }
    });
    slow_reg.register(slow_m, Some(slow_s)).unwrap();
    let mut slow_cfg = sample_central_config("schema_version = 1\n");
    slow_cfg.plugins.settings.insert(
        "slow".to_owned(),
        serde_json::from_value(json!({ "x": "a".repeat(60_000) })).unwrap(),
    );
    let err = slow_reg.validate_startup(&slow_cfg, &policy).unwrap_err();
    assert!(!err.diagnostics.is_empty());

    // Empty-group huge quantifier must hit step budget immediately rather than hanging.
    let mut empty_grp_reg = PluginRegistry::new();
    let mut empty_grp_m = sample_manifest("emptygrp", PluginKind::Harness, "harness.execute");
    empty_grp_m.config.schema_path = Some("schema.json".to_owned());
    empty_grp_m.config.section = "plugins.settings.emptygrp".to_owned();
    empty_grp_m.config.required_keys.clear();
    empty_grp_m.config.secret_refs.clear();
    empty_grp_m.permissions.secret_scopes.clear();
    let empty_grp_s = json!({
        "type": "object",
        "properties": { "x": { "type": "string", "pattern": "^(){18446744073709551615}$" } }
    });
    empty_grp_reg
        .register(empty_grp_m, Some(empty_grp_s))
        .unwrap();
    let mut empty_grp_cfg = sample_central_config("schema_version = 1\n");
    empty_grp_cfg.plugins.settings.insert(
        "emptygrp".to_owned(),
        serde_json::from_value(json!({ "x": "" })).unwrap(),
    );
    let err = empty_grp_reg
        .validate_startup(&empty_grp_cfg, &policy)
        .unwrap_err();
    assert!(!err.diagnostics.is_empty());

    // v3 NFA regression: multiple sequential quantifiers and large inputs must match linearly.
    let nfa_schema = json!({
        "type": "object",
        "properties": {
            "path3": { "type": "string", "pattern": "^.*/.*/.*$" },
            "w3": { "type": "string", "pattern": "^\\w+\\w+\\w+$" },
            "slug": { "type": "string", "pattern": "^[a-z]+[a-z0-9]*[a-z0-9-]*$" },
            "w2": { "type": "string", "pattern": "^\\w+\\w+$" },
            "any60k": { "type": "string", "pattern": "^.*$" }
        },
        "additionalProperties": false
    });
    let mut nfa_m = sample_manifest("nfa", PluginKind::Harness, "harness.execute");
    nfa_m.config.schema_path = Some("schema.json".to_owned());
    nfa_m.config.section = "plugins.settings.nfa".to_owned();
    nfa_m.config.required_keys.clear();
    nfa_m.config.secret_refs.clear();
    nfa_m.permissions.secret_scopes.clear();
    let mut nfa_reg = PluginRegistry::new();
    nfa_reg.register(nfa_m, Some(nfa_schema)).unwrap();
    let mut nfa_cfg = sample_central_config("schema_version = 1\n");
    let p200 = format!("{}/a/{}", "x".repeat(100), "y".repeat(97));
    let w100 = "a".repeat(100);
    let slug100 = format!("a{}z", "b1-".repeat(32));
    let w500 = "z".repeat(500);
    let any60k = "k".repeat(60_000);
    nfa_cfg.plugins.settings.insert(
        "nfa".to_owned(),
        serde_json::from_value(json!({
            "path3": p200,
            "w3": w100,
            "slug": slug100,
            "w2": w500,
            "any60k": any60k
        }))
        .unwrap(),
    );
    nfa_reg.validate_startup(&nfa_cfg, &policy).unwrap();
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

    #[cfg(unix)]
    #[test]
    fn b3_native_refuses_nested_symlinked_parent_dir_for_members() {
        let root = repo_root();
        let template_toml =
            std::fs::read_to_string(root.join("plugins/_template/plugin.toml")).unwrap();
        let template_schema =
            std::fs::read_to_string(root.join("plugins/_template/schema.json")).unwrap();

        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("s.json"), &template_schema).unwrap();

        let plugins_dir = tmp.path().join("plugins");
        let plugin_dir = plugins_dir.join("harness/nested-sym");
        std::fs::create_dir_all(&plugin_dir).unwrap();
        let toml = template_toml
            .replace("id = \"example-plugin\"", "id = \"nested-sym\"")
            .replace(
                "plugins.settings.example-plugin",
                "plugins.settings.nested-sym",
            )
            .replace(
                "secret://plugins/example-plugin",
                "secret://plugins/nested-sym",
            )
            .replace(
                "schema_path = \"schema.json\"",
                "schema_path = \"sub/s.json\"",
            );
        std::fs::write(plugin_dir.join("plugin.toml"), toml).unwrap();
        std::os::unix::fs::symlink(&outside, plugin_dir.join("sub")).unwrap();

        let err = load_registry_from_dir(&plugins_dir).unwrap_err();
        assert_eq!(err.code, "unsafe_symlink", "{err:?}");

        // Also test nested symlink for skill_path.
        let tmp2 = tempfile::tempdir().unwrap();
        let outside2 = tmp2.path().join("outside");
        std::fs::create_dir_all(&outside2).unwrap();
        std::fs::write(outside2.join("SKILL.md"), "secret").unwrap();
        let plugins_dir2 = tmp2.path().join("plugins");
        let plugin_dir2 = plugins_dir2.join("harness/nested-skill");
        std::fs::create_dir_all(&plugin_dir2).unwrap();
        let toml2 = template_toml
            .replace("id = \"example-plugin\"", "id = \"nested-skill\"")
            .replace(
                "plugins.settings.example-plugin",
                "plugins.settings.nested-skill",
            )
            .replace(
                "secret://plugins/example-plugin",
                "secret://plugins/nested-skill",
            )
            .replace(
                "skill_path = \"SKILL.md\"",
                "skill_path = \"docs/SKILL.md\"",
            );
        std::fs::write(plugin_dir2.join("plugin.toml"), toml2).unwrap();
        std::fs::write(plugin_dir2.join("schema.json"), &template_schema).unwrap();
        std::os::unix::fs::symlink(&outside2, plugin_dir2.join("docs")).unwrap();
        let err2 = load_registry_from_dir(&plugins_dir2).unwrap_err();
        assert_eq!(err2.code, "unsafe_symlink", "{err2:?}");
    }

    #[test]
    fn b2_native_errors_when_declared_schema_path_is_missing() {
        let root = repo_root();
        let template_toml =
            std::fs::read_to_string(root.join("plugins/_template/plugin.toml")).unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let plugin_dir = tmp.path().join("harness/no-schema");
        std::fs::create_dir_all(&plugin_dir).unwrap();
        let toml = template_toml
            .replace("id = \"example-plugin\"", "id = \"no-schema\"")
            .replace(
                "plugins.settings.example-plugin",
                "plugins.settings.no-schema",
            )
            .replace(
                "secret://plugins/example-plugin",
                "secret://plugins/no-schema",
            );
        std::fs::write(plugin_dir.join("plugin.toml"), toml).unwrap();

        let err = load_registry_from_dir(tmp.path()).unwrap_err();
        assert_eq!(err.code, "missing_plugin_schema", "{err:?}");
    }
}
