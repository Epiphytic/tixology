use std::path::Path;

use tixology_config_core::{
    CentralConfig, CliOverrides, ConfigSource, DiagnosticSeverity,
    mappings::{
        validate_config_with_externals, validate_harness_mapping_json,
        validate_runtime_profiles_json,
    },
    merge::resolve_central_config,
    parse::parse_json_unique,
    placement::{LocalPlacementClaim, LocalPlacementPolicy, admit_local_placement},
    projection::project_resolved_config,
    validate::{
        has_errors, validate_central_config, validate_native_builder_capacity, validate_secret_ref,
    },
};

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
}

#[test]
fn precedence_order_schema_repo_overlay_cli_and_provenance() {
    let repo = r#"
schema_version = 1

[agents]
default_harness = "claude"
default_count = 2
max_count = 6

[clouds.gcp]
enabled = false
project_id = "repo-project-1"
region = "us-west1"
secret_ref = "secret://clouds/gcp/repo"
"#;
    let overlay = r#"
[agents]
default_harness = "agy"
default_count = 3

[clouds.gcp]
enabled = true
project_id = "overlay-project-2"
"#;
    let cli = CliOverrides {
        default_count: Some(4),
        review_harness: Some("codex".into()),
        ..CliOverrides::default()
    };

    let resolved = resolve_central_config(Some(repo), Some(overlay), &cli).unwrap();
    assert_eq!(resolved.config.agents.default_harness, "agy");
    assert_eq!(resolved.config.agents.default_count, 4);
    assert_eq!(resolved.config.agents.max_count, 6);
    assert_eq!(resolved.config.clouds.gcp.project_id, "overlay-project-2");
    assert_eq!(resolved.config.clouds.gcp.region, "us-west1");
    assert!(resolved.config.clouds.gcp.enabled);
    assert_eq!(resolved.config.listeners.review.harness, "codex");

    assert_eq!(
        resolved.sources.get("agents.default_harness"),
        Some(&ConfigSource::HostOverlay)
    );
    assert_eq!(
        resolved.sources.get("agents.default_count"),
        Some(&ConfigSource::CliFlag)
    );
    assert_eq!(
        resolved.sources.get("agents.max_count"),
        Some(&ConfigSource::RepoConfig)
    );
    assert_eq!(
        resolved.sources.get("listeners.review.harness"),
        Some(&ConfigSource::CliFlag)
    );
    assert_eq!(
        resolved.sources.get("sandboxes.kubernetes.namespace"),
        Some(&ConfigSource::SchemaDefault)
    );
}

#[test]
fn rejects_unknown_fields_and_duplicate_keys() {
    let unknown = r#"
schema_version = 1
unexpected_key = "nope"
"#;
    let err = resolve_central_config(Some(unknown), None, &CliOverrides::default()).unwrap_err();
    assert_eq!(err.code, "schema_error");

    let dup_toml = r#"
schema_version = 1
[agents]
default_count = 1
default_count = 2
"#;
    let err = resolve_central_config(Some(dup_toml), None, &CliOverrides::default()).unwrap_err();
    assert_eq!(err.code, "toml_parse_error");

    let dup_json = r#"{"a":1,"a":2}"#;
    let err = parse_json_unique(dup_json).unwrap_err();
    assert_eq!(err.code, "duplicate_key");
}

#[test]
fn rejects_inline_secrets_and_invalid_secret_refs() {
    assert!(validate_secret_ref("secret://clouds/gcp/default"));
    assert!(validate_secret_ref("secret://roles/reviewer-1.key"));
    assert!(!validate_secret_ref("clouds/gcp/default"));
    assert!(!validate_secret_ref("secret://"));
    assert!(!validate_secret_ref("secret://../escape"));
    assert!(!validate_secret_ref("secret://bad space/key"));

    let mut cfg = CentralConfig::default();
    cfg.clouds.gcp.secret_ref = "sk-1234567890secret".into();
    cfg.listeners.review.args = vec!["--token=ghp_abcdef123456".into()];
    let diags = validate_central_config(&cfg);
    assert!(has_errors(&diags));
    assert!(diags.iter().any(|d| d.code == "invalid_secret_ref"));
    assert!(diags.iter().any(|d| d.code == "inline_secret_forbidden"));
}

#[test]
fn gcp_placeholder_rejected_only_when_enabled() {
    let mut cfg = CentralConfig::default();
    cfg.clouds.gcp.enabled = false;
    cfg.clouds.gcp.project_id = "placeholder-project".into();
    assert!(!has_errors(&validate_central_config(&cfg)));

    cfg.clouds.gcp.enabled = true;
    let diags = validate_central_config(&cfg);
    assert!(diags.iter().any(|d| d.code == "placeholder_project_id"));

    cfg.clouds.gcp.project_id = "my-tix-prod-01".into();
    assert!(!has_errors(&validate_central_config(&cfg)));
}

#[test]
fn devcontainer_digest_validation_and_placeholder_warning() {
    let mut cfg = CentralConfig::default();
    cfg.sandboxes.devcontainer.image_digest = "sha256:placeholder".into();
    cfg.listeners.ci.enabled = true;
    cfg.listeners.ci.placement = "devcontainer".into();
    let diags = validate_central_config(&cfg);
    assert!(!has_errors(&diags));
    assert!(diags.iter().any(|d| {
        d.code == "placeholder_image_digest" && d.severity == DiagnosticSeverity::Warning
    }));

    cfg.sandboxes.devcontainer.image_digest = "sha256:NOTHEX".into();
    assert!(
        validate_central_config(&cfg)
            .iter()
            .any(|d| d.code == "invalid_image_digest")
    );

    cfg.sandboxes.devcontainer.image_digest = format!("sha256:{}", "a".repeat(64));
    let diags = validate_central_config(&cfg);
    assert!(diags.is_empty());
}

#[test]
fn native_builder_capacity_helper_matches_legacy_roster_rules() {
    assert!(validate_native_builder_capacity(3).is_ok());
    assert!(validate_native_builder_capacity(5).is_ok());
    assert!(validate_native_builder_capacity(1).is_err());
    assert!(validate_native_builder_capacity(4).is_err());
}

#[test]
fn placement_admission_matches_python_fail_closed_semantics() {
    let policy = LocalPlacementPolicy {
        user: "alice".into(),
        tenant: "t1".into(),
        task: "task-1".into(),
        generation: "gen-1".into(),
        provider: "codex".into(),
        model: "default".into(),
        host: "local".into(),
        expires: 2000,
        capacity: 2,
    };
    let claim = LocalPlacementClaim {
        user: "alice".into(),
        tenant: "t1".into(),
        task: "task-1".into(),
        generation: "gen-1".into(),
        provider: "codex".into(),
        model: "default".into(),
        host: "local".into(),
        expires: 2000,
    };

    assert_eq!(
        admit_local_placement(&policy, &claim, 1500, 1)
            .unwrap()
            .placement,
        "local"
    );
    assert!(admit_local_placement(&policy, &claim, 2000, 1).is_err());
    assert!(admit_local_placement(&policy, &claim, 1500, 2).is_err());
    assert!(admit_local_placement(&policy, &claim, 1500, -1).is_err());

    let mut remote_policy = policy.clone();
    remote_policy.host = "gcp".into();
    let mut remote_claim = claim.clone();
    remote_claim.host = "gcp".into();
    assert!(admit_local_placement(&remote_policy, &remote_claim, 1500, 0).is_err());

    let mut mismatched = claim.clone();
    mismatched.generation = "gen-2".into();
    assert!(admit_local_placement(&policy, &mismatched, 1500, 0).is_err());
}

#[test]
fn validates_checked_in_repo_config_and_external_schemas() {
    let root = repo_root();
    let config_toml = std::fs::read_to_string(root.join(".tixology/config.toml")).unwrap();
    let resolved = resolve_central_config(Some(&config_toml), None, &CliOverrides::default())
        .expect("repo .tixology/config.toml must validate");
    assert!(!has_errors(&resolved.diagnostics));

    let projection = project_resolved_config(&resolved);
    assert_eq!(projection.config_digest.len(), 64);
    assert!(
        projection
            .secret_refs
            .iter()
            .all(|r| r.starts_with("secret://"))
    );

    let mut mappings = Vec::new();
    for harness in ["agy", "claude", "codex", "opencode"] {
        let path = root.join(format!("schemas/harness-mappings/v1/{harness}.json"));
        let raw = std::fs::read_to_string(&path).unwrap();
        let mapping = validate_harness_mapping_json(&raw)
            .unwrap_or_else(|e| panic!("{} invalid: {e}", path.display()));
        assert_eq!(mapping.harness_id, harness);
        mappings.push(mapping);
    }

    let profiles_raw =
        std::fs::read_to_string(root.join("schemas/profiles/v1/runtime-profiles.json")).unwrap();
    let profiles = validate_runtime_profiles_json(&profiles_raw).unwrap();

    let ext_diags = validate_config_with_externals(&resolved.config, Some(&profiles), &mappings);
    assert!(
        !has_errors(&ext_diags),
        "unexpected external diagnostics: {ext_diags:?}"
    );
}

#[cfg(feature = "native")]
#[test]
fn native_loader_loads_code_search_compat_and_enforces_overlay_permissions() {
    use std::fs;
    use tixology_config_core::native::{
        load_harness_mappings, load_runtime_profiles, load_workspace_config,
    };

    let tmp = tempfile::tempdir().unwrap();
    let tix_dir = tmp.path().join(".tixology");
    fs::create_dir_all(&tix_dir).unwrap();
    let root = repo_root();
    fs::copy(
        root.join(".tixology/config.toml"),
        tix_dir.join("config.toml"),
    )
    .unwrap();
    fs::copy(
        root.join(".tixology/code-search.json"),
        tix_dir.join("code-search.json"),
    )
    .unwrap();

    let loaded =
        load_workspace_config(tmp.path(), None, None, false, &CliOverrides::default()).unwrap();
    let search = loaded
        .config
        .search
        .expect("code-search.json fallback should populate search");
    assert_eq!(search.version, 1);
    assert_eq!(search.improver.no_improvement_threshold, 6);

    let mappings = load_harness_mappings(&root.join("schemas")).unwrap();
    assert_eq!(mappings.len(), 4);
    let profiles = load_runtime_profiles(&root.join("schemas")).unwrap();
    assert!(profiles.model_presets.contains_key("builder-default"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let overlay = tmp.path().join("overlay.toml");
        fs::write(&overlay, "[agents]\ndefault_count = 3\n").unwrap();

        fs::set_permissions(&overlay, fs::Permissions::from_mode(0o644)).unwrap();
        let err = load_workspace_config(
            tmp.path(),
            None,
            Some(&overlay),
            false,
            &CliOverrides::default(),
        )
        .unwrap_err();
        assert_eq!(err.code, "unsafe_permissions");

        fs::set_permissions(&overlay, fs::Permissions::from_mode(0o600)).unwrap();
        let ok = load_workspace_config(
            tmp.path(),
            None,
            Some(&overlay),
            false,
            &CliOverrides::default(),
        )
        .unwrap();
        assert_eq!(ok.config.agents.default_count, 3);

        let link = tmp.path().join("overlay-link.toml");
        std::os::unix::fs::symlink(&overlay, &link).unwrap();
        let err = load_workspace_config(
            tmp.path(),
            None,
            Some(&link),
            false,
            &CliOverrides::default(),
        )
        .unwrap_err();
        assert_eq!(err.code, "unsafe_symlink");
    }
}

#[test]
fn no_secret_echo_in_any_error_envelope() {
    use tixology_config_core::wasm_api::{
        admit_local_placement_json, resolve_central_config_json, validate_central_config_json,
        validate_harness_mapping_json_envelope, validate_runtime_profiles_json_envelope,
    };

    let sentinels = ["hunter2-REALSECRET", "sk-REALSECRET", "ghp_REALSECRET"];
    let cases = [
        "schema_version = 1\nbad = \"hunter2-REALSECRET\" = oops\n",
        "schema_version = 1\ndefault_count = \"hunter2-REALSECRET\"\n",
        "schema_version = \"sk-REALSECRET\"\n",
        "schema_version = 1\n\"hunter2-REALSECRET\" = 1\n",
        "schema_version = 1\n[agents]\ndefault_count = \"hunter2-REALSECRET\"\n",
        "schema_version = 1\n[agents]\ndefault_count = \"x, expected hunter2-REALSECRET\"\n",
        "schema_version = 1\n\"x, expected sk-REALSECRET\" = 1\n",
        "schema_version = 1\n[clouds.gcp]\nenabled = false\nproject_id = \"placeholder-project\"\nregion = \"us-central1\"\nsecret_ref = \"hunter2-REALSECRET\"\n",
        "schema_version = 1\n[clouds.cloudflare]\nenabled = true\naccount_ref = \"sk-REALSECRET\"\n",
        "schema_version = 1\n[listeners.review]\nenabled = true\nharness = \"claude\"\nmode = \"auto\"\nplacement = \"local\"\nsigner_ref = \"secret://roles/reviewer\"\nargs = [\"--password=hunter2-REALSECRET\", \"ghp_REALSECRET\"]\n",
        "schema_version = 1\n[plugins]\nenabled = [\"sk-REALSECRET\"]\n[plugins.settings.demo]\napi_ref = [\"hunter2-REALSECRET\"]\n",
    ];

    for raw in cases {
        let env = validate_central_config_json(raw);
        for s in sentinels {
            assert!(!env.contains(s), "sentinel '{s}' leaked in envelope: {env}");
        }
        let parsed: serde_json::Value = serde_json::from_str(&env).unwrap();
        assert_eq!(parsed["ok"], false, "expected failure for: {raw}");
    }

    let overlay_env = resolve_central_config_json(
        "schema_version = 1\n",
        "[agents]\ndefault_count = \"hunter2-REALSECRET\"\n",
        r#"{"default_count":"sk-REALSECRET"}"#,
    );
    for s in sentinels {
        assert!(
            !overlay_env.contains(s),
            "sentinel '{s}' leaked in overlay envelope: {overlay_env}"
        );
    }

    let bad_profiles = r#"{"schema_version":1,"model_presets":{},"cloud_profiles":{"c":{"provider":"gcp","secret_ref":"hunter2-REALSECRET"}},"sandbox_profiles":{}}"#;
    let profiles_env = validate_runtime_profiles_json_envelope(bad_profiles);
    assert!(
        !profiles_env.contains("hunter2-REALSECRET"),
        "{profiles_env}"
    );
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&profiles_env).unwrap()["ok"],
        false
    );

    let bad_profiles_type = r#"{"schema_version":"sk-REALSECRET","model_presets":{},"cloud_profiles":{},"sandbox_profiles":{}}"#;
    let profiles_type_env = validate_runtime_profiles_json_envelope(bad_profiles_type);
    assert!(
        !profiles_type_env.contains("sk-REALSECRET"),
        "{profiles_type_env}"
    );

    let bad_mapping_type = r#"{"schema_version":"hunter2-REALSECRET"}"#;
    let mapping_env = validate_harness_mapping_json_envelope(bad_mapping_type);
    assert!(!mapping_env.contains("hunter2-REALSECRET"), "{mapping_env}");

    let bad_placement = r#"{"policy":"hunter2-REALSECRET","claim":{},"now":0,"active":0}"#;
    let placement_env = admit_local_placement_json(bad_placement);
    assert!(
        !placement_env.contains("hunter2-REALSECRET"),
        "{placement_env}"
    );
    let bad_json_err =
        parse_json_unique(r#"{"hunter2-REALSECRET": 1, "hunter2-REALSECRET": 2}"#).unwrap_err();
    assert!(!bad_json_err.to_string().contains("hunter2-REALSECRET"));
    let bad_json_syntax = parse_json_unique(r#"{"bad": "hunter2-REALSECRET""#).unwrap_err();
    assert!(!bad_json_syntax.to_string().contains("hunter2-REALSECRET"));
}

#[test]
fn secret_detector_boundaries_prefixes_userinfo_sensitive_keys_and_refs() {
    // False positives must NOT trigger
    let mut ok_cfg = CentralConfig::default();
    ok_cfg.sandboxes.kubernetes.namespace = "task-workers".into();
    ok_cfg.plugins.enabled.push("task-bridge".into());
    ok_cfg.clouds.gcp.secret_ref = "secret://task-runner/key".into();
    ok_cfg.listeners.review.signer_ref = "secret://roles/token".into();
    let settings = ok_cfg.plugins.settings.entry("demo".into()).or_default();
    settings.insert(
        "repo_ssh".into(),
        serde_json::json!("ssh://git@github.com/org/repo.git"),
    );
    settings.insert(
        "contact_url".into(),
        serde_json::json!("https://example.com/user@domain"),
    );
    settings.insert("token_ttl".into(), serde_json::json!(300));
    settings.insert(
        "label".into(),
        serde_json::json!("task-workers disk-cache flask-app"),
    );
    settings.insert(
        "api_ref".into(),
        serde_json::json!("secret://plugins/demo/api"),
    );
    let ok_diags = validate_central_config(&ok_cfg);
    assert!(
        !has_errors(&ok_diags),
        "unexpected errors for benign values: {ok_diags:?}"
    );

    // Token prefixes must trigger at non-alphanumeric boundaries
    let prefixes = [
        "ghp_12345",
        "gho_12345",
        "ghu_12345",
        "ghs_12345",
        "ghr_12345",
        "github_pat_12345",
        "sk-12345",
        "npm_12345",
        "AIza12345",
        "nsec112345",
        "AKIA12345",
        "ASIA12345",
        "xoxb-12345",
        "xoxp-12345",
        "xoxa-12345",
        "xoxr-12345",
        "xoxs-12345",
        "glpat-12345",
        "-----BEGIN PRIVATE KEY-----",
        "Bearer abcdef",
    ];
    for sample in prefixes {
        let mut cfg = CentralConfig::default();
        cfg.listeners.review.args = vec![sample.into()];
        let diags = validate_central_config(&cfg);
        assert!(
            diags.iter().any(|d| d.code == "inline_secret_forbidden"),
            "expected inline_secret_forbidden for prefix sample '{sample}', got {diags:?}"
        );
    }

    // URL userinfo must be rejected
    for url in [
        "https://user:pass@example.com/repo.git",
        "postgres://admin:secret@db.internal:5432/app",
    ] {
        let mut cfg = CentralConfig::default();
        cfg.plugins
            .settings
            .entry("demo".into())
            .or_default()
            .insert("endpoint".into(), serde_json::json!(url));
        let diags = validate_central_config(&cfg);
        assert!(
            diags.iter().any(|d| d.code == "inline_secret_forbidden"),
            "expected rejection for URL userinfo '{url}', got {diags:?}"
        );
    }

    // Sensitive keys under plugins.settings must reject literal values
    for key in [
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "token",
        "secret",
        "api_key",
        "apikey",
        "private_key",
        "authorization",
    ] {
        let mut cfg = CentralConfig::default();
        cfg.plugins
            .settings
            .entry("demo".into())
            .or_default()
            .insert(key.into(), serde_json::json!("literal-value"));
        let diags = validate_central_config(&cfg);
        assert!(
            diags.iter().any(|d| d.code == "inline_secret_forbidden"),
            "expected rejection for sensitive key '{key}', got {diags:?}"
        );
    }

    // Sensitive CLI flags must reject literal values
    for args in [
        vec!["--password=hunter2"],
        vec!["--token=abc"],
        vec!["--api-key=xyz"],
        vec!["--password", "hunter2"],
        vec!["password=hunter2"],
    ] {
        let mut cfg = CentralConfig::default();
        cfg.listeners.review.args = args.into_iter().map(str::to_owned).collect();
        let diags = validate_central_config(&cfg);
        assert!(
            diags.iter().any(|d| d.code == "inline_secret_forbidden"),
            "expected rejection for args {:?}, got {diags:?}",
            cfg.listeners.review.args
        );
    }

    // Split flag/value secrets inside plugin settings arrays must be rejected.
    {
        let mut cfg = CentralConfig::default();
        cfg.plugins.settings.entry("x".into()).or_default().insert(
            "args".into(),
            serde_json::json!(["--password", "hunter2SECRET"]),
        );
        let diags = validate_central_config(&cfg);
        assert!(
            diags.iter().any(|d| d.code == "inline_secret_forbidden"),
            "expected inline_secret_forbidden for plugin settings split flag/value, got {diags:?}"
        );
    }

    // *_ref must reject non-secret arrays, objects, and primitives
    for bad_val in [
        serde_json::json!("plaintext"),
        serde_json::json!(["plaintext"]),
        serde_json::json!({"nested": "plaintext"}),
        serde_json::json!(42),
    ] {
        let mut cfg = CentralConfig::default();
        cfg.plugins
            .settings
            .entry("demo".into())
            .or_default()
            .insert("api_ref".into(), bad_val.clone());
        let diags = validate_central_config(&cfg);
        assert!(
            diags.iter().any(|d| d.code == "invalid_secret_ref"),
            "expected invalid_secret_ref for api_ref={bad_val}, got {diags:?}"
        );
    }
}

#[test]
fn schema_bounds_parity_and_required_repo_schema_version() {
    // Missing schema_version in repo config fails closed.
    let err = resolve_central_config(
        Some("[agents]\ndefault_count = 2\n"),
        None,
        &CliOverrides::default(),
    )
    .unwrap_err();
    assert!(err.is_validation_or_input());

    // Missing schema_version in overlay is allowed when repo config provides it.
    assert!(
        resolve_central_config(
            Some("schema_version = 1\n"),
            Some("[agents]\ndefault_count = 2\n"),
            &CliOverrides::default(),
        )
        .is_ok()
    );

    let mut cfg = CentralConfig::default();
    cfg.sandboxes.devcontainer.profiles.insert(
        "bad".into(),
        tixology_config_core::DevcontainerProfileOverride {
            cpus: Some(0.0),
            pids_limit: Some(0),
            memory: Some("".into()),
            network: Some("x".repeat(65)),
            image_digest: None,
        },
    );
    cfg.sandboxes.localvm.profiles.insert(
        "bad".into(),
        tixology_config_core::LocalVmProfileOverride {
            profile: Some("!!".into()),
        },
    );
    cfg.clouds.cloudflare.worker_name = Some("".into());
    cfg.listeners.review.model = Some("".into());
    cfg.listeners.ci.enabled = false;
    cfg.listeners.ci.max_slots = 0;
    cfg.agents.profiles.insert(
        "p".into(),
        tixology_config_core::AgentProfile {
            harness: "codex".into(),
            model: "m".repeat(129),
            args: vec!["a".repeat(513)],
            orchestrator: "local".into(),
            count: None,
            placement: None,
            cloud_profile: Some("!!".into()),
            sandbox_profile: Some("!!".into()),
            preset: Some("!!".into()),
        },
    );
    cfg.search = Some(tixology_config_core::SearchConfig {
        version: 1,
        telemetry: tixology_config_core::SearchTelemetryConfig {
            enabled: true,
            max_events: 100_001,
            max_bytes: 104_857_601,
            top_k_logged: 0,
            refinement_window_secs: 3601,
        },
        improver: tixology_config_core::SearchImproverConfig {
            enabled: true,
            interval_seconds: 604_801,
            no_improvement_threshold: 101,
            benchmark_json_path: "".into(),
            benchmark_md_path: "b".repeat(257),
            min_telemetry_events: 0,
            max_tickets_per_run: 21,
        },
    });

    let diags = validate_central_config(&cfg);
    let paths: std::collections::BTreeSet<&str> = diags.iter().map(|d| d.path.as_str()).collect();
    for expected in [
        "sandboxes.devcontainer.profiles.bad.cpus",
        "sandboxes.devcontainer.profiles.bad.pids_limit",
        "sandboxes.devcontainer.profiles.bad.memory",
        "sandboxes.devcontainer.profiles.bad.network",
        "sandboxes.localvm.profiles.bad.profile",
        "clouds.cloudflare.worker_name",
        "listeners.review.model",
        "listeners.ci.max_slots",
        "agents.profiles.p.model",
        "agents.profiles.p.args[0]",
        "agents.profiles.p.cloud_profile",
        "agents.profiles.p.sandbox_profile",
        "agents.profiles.p.preset",
        "search.telemetry.max_events",
        "search.telemetry.max_bytes",
        "search.telemetry.top_k_logged",
        "search.telemetry.refinement_window_secs",
        "search.improver.interval_seconds",
        "search.improver.no_improvement_threshold",
        "search.improver.benchmark_json_path",
        "search.improver.benchmark_md_path",
        "search.improver.min_telemetry_events",
        "search.improver.max_tickets_per_run",
    ] {
        assert!(
            paths.contains(expected),
            "missing expected diagnostic at '{expected}', got paths: {paths:?}"
        );
    }
}

#[test]
fn resolves_inline_and_external_profiles_and_presets() {
    let root = repo_root();
    let profiles_raw =
        std::fs::read_to_string(root.join("schemas/profiles/v1/runtime-profiles.json")).unwrap();
    let ext_profiles = validate_runtime_profiles_json(&profiles_raw).unwrap();

    let mut cfg = CentralConfig::default();
    // Inline-only preset, inline-only cloud profile, inline-only sandbox profile
    cfg.agents.presets.insert(
        "inline-preset".into(),
        tixology_config_core::ModelArgPreset {
            harness: "codex".into(),
            model: "default".into(),
            args: vec![],
            description: None,
        },
    );
    cfg.clouds
        .gcp
        .profiles
        .insert("inline-cloud".into(), Default::default());
    cfg.sandboxes
        .devcontainer
        .profiles
        .insert("inline-sb".into(), Default::default());

    cfg.agents.profiles.insert(
        "uses-inline".into(),
        tixology_config_core::AgentProfile {
            harness: "codex".into(),
            model: "default".into(),
            args: vec![],
            orchestrator: "local".into(),
            count: None,
            placement: None,
            cloud_profile: Some("inline-cloud".into()),
            sandbox_profile: Some("inline-sb".into()),
            preset: Some("inline-preset".into()),
        },
    );

    // External-only preset (even when inline presets map is non-empty!)
    let ext_preset_name = ext_profiles.model_presets.keys().next().unwrap().clone();
    let ext_cloud_name = ext_profiles.cloud_profiles.keys().next().cloned();
    let ext_sb_name = ext_profiles.sandbox_profiles.keys().next().cloned();
    cfg.agents.profiles.insert(
        "uses-external".into(),
        tixology_config_core::AgentProfile {
            harness: "codex".into(),
            model: "default".into(),
            args: vec![],
            orchestrator: "local".into(),
            count: None,
            placement: None,
            cloud_profile: ext_cloud_name,
            sandbox_profile: ext_sb_name,
            preset: Some(ext_preset_name),
        },
    );

    assert!(
        !has_errors(&validate_central_config(&cfg)),
        "external-only preset should not fail validate_central_config"
    );
    let diags = validate_config_with_externals(&cfg, Some(&ext_profiles), &[]);
    assert!(
        !has_errors(&diags),
        "expected inline and external refs to resolve, got {diags:?}"
    );

    // Unknown refs in neither inline nor external must fail.
    cfg.agents.profiles.get_mut("uses-inline").unwrap().preset = Some("does-not-exist".into());
    cfg.agents
        .profiles
        .get_mut("uses-inline")
        .unwrap()
        .cloud_profile = Some("does-not-exist".into());
    cfg.agents
        .profiles
        .get_mut("uses-inline")
        .unwrap()
        .sandbox_profile = Some("does-not-exist".into());
    let bad = validate_config_with_externals(&cfg, Some(&ext_profiles), &[]);
    assert!(bad.iter().any(|d| d.code == "unknown_preset"));
    assert!(bad.iter().any(|d| d.code == "unknown_cloud_profile"));
    assert!(bad.iter().any(|d| d.code == "unknown_sandbox_profile"));
}

#[test]
fn redacts_secret_shaped_profile_and_preset_names_in_diagnostics() {
    let canary_profile = "sk-CANARY_PROFILE_NAME_123456";
    let canary_preset = "ghp_CANARY_PRESET_NAME_654321";
    let toml = format!(
        r#"
schema_version = 1
[agents.profiles."{canary_profile}"]
harness = "bogus"
model = "default"
orchestrator = "local"
[agents.presets."{canary_preset}"]
harness = "bogus"
model = "default"
[clouds.gcp.profiles."{canary_profile}"]
project_id = "BAD"
"#
    );
    let err = resolve_central_config(Some(&toml), None, &CliOverrides::default())
        .expect_err("invalid config should return validation error");
    assert!(has_errors(&err.diagnostics));
    let rendered = serde_json::to_string(&err.diagnostics).unwrap();
    assert!(
        !rendered.contains(canary_profile),
        "secret-shaped profile name leaked into diagnostics: {rendered}"
    );
    assert!(
        !rendered.contains(canary_preset),
        "secret-shaped preset name leaked into diagnostics: {rendered}"
    );
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.path == "agents.profiles.<redacted[0]>.harness"),
        "expected redacted agents.profiles path in diagnostics: {rendered}"
    );
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.path == "agents.presets.<redacted[0]>.harness"),
        "expected redacted agents.presets path in diagnostics: {rendered}"
    );
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.path == "clouds.gcp.profiles.<redacted[0]>.project_id"),
        "expected redacted clouds.gcp.profiles path in diagnostics: {rendered}"
    );

    let mut cfg = tixology_config_core::CentralConfig::default();
    cfg.agents.profiles.insert(
        canary_profile.to_owned(),
        tixology_config_core::AgentProfile {
            harness: "codex".into(),
            model: "default".into(),
            args: vec![],
            orchestrator: "local".into(),
            count: None,
            placement: None,
            cloud_profile: None,
            sandbox_profile: None,
            preset: Some("missing-preset".into()),
        },
    );
    let ext_diags = validate_config_with_externals(&cfg, None, &[]);
    let ext_rendered = serde_json::to_string(&ext_diags).unwrap();
    assert!(
        !ext_rendered.contains(canary_profile),
        "secret-shaped profile name leaked into external diagnostics: {ext_rendered}"
    );
    assert!(
        ext_diags
            .iter()
            .any(|d| d.path == "agents.profiles.<redacted[0]>.preset"),
        "expected redacted path in external diagnostics: {ext_rendered}"
    );
}

#[test]
fn redacts_secret_shaped_names_in_runtime_profiles_and_harness_mappings() {
    let canary_preset = "sk-CANARY_RP_PRESET_111111";
    let canary_cloud = "sk-CANARY_RP_CLOUD_222222";
    let canary_sandbox = "ghp_CANARY_RP_SANDBOX_333333";
    let canary_event = "sk-CANARY_HM_EVENT_444444";
    let canary_hm_preset = "ghp_CANARY_HM_PRESET_555555";

    let rp_json = format!(
        r#"{{
  "schema_version": 1,
  "model_presets": {{
    "{canary_preset}": {{
      "harness": "bogus",
      "model": "",
      "args": []
    }}
  }},
  "cloud_profiles": {{
    "{canary_cloud}": {{
      "provider": "bogus",
      "secret_ref": "not-a-secret-ref"
    }}
  }},
  "sandbox_profiles": {{
    "{canary_sandbox}": {{
      "kind": "bogus",
      "cpus": 0
    }}
  }}
}}"#
    );
    let rp_err = validate_runtime_profiles_json(&rp_json)
        .expect_err("invalid runtime profiles should return validation error");
    assert_eq!(rp_err.code, "validation_error");
    let rp_rendered = serde_json::to_string(&rp_err.diagnostics).unwrap();
    for canary in [canary_preset, canary_cloud, canary_sandbox] {
        assert!(
            !rp_rendered.contains(canary),
            "secret-shaped name leaked in runtime profiles diagnostics: {rp_rendered}"
        );
    }
    assert!(
        rp_err
            .diagnostics
            .iter()
            .any(|d| d.path == "model_presets.<redacted[0]>.harness"),
        "expected redacted model_presets path: {rp_rendered}"
    );
    assert!(
        rp_err
            .diagnostics
            .iter()
            .any(|d| d.path == "cloud_profiles.<redacted[0]>.secret_ref"),
        "expected redacted cloud_profiles path: {rp_rendered}"
    );
    assert!(
        rp_err
            .diagnostics
            .iter()
            .any(|d| d.path == "sandbox_profiles.<redacted[0]>.kind"),
        "expected redacted sandbox_profiles path: {rp_rendered}"
    );

    let hm_json = format!(
        r#"{{
  "schema_version": 1,
  "harness_id": "codex",
  "display_name": "Codex",
  "executable": "codex",
  "hook_envelope_format": "codex",
  "event_field": "hook_event_name",
  "events": {{
    "{canary_event}": {{
      "host_event": "",
      "timeout_seconds": 0,
      "supported": true
    }}
  }},
  "tools": {{
    "shell_tools": ["shell"],
    "patch_tools": [],
    "exact_read_keys": {{}},
    "exact_edit_keys": {{}},
    "search_read_keys": {{}},
    "no_repository_access": []
  }},
  "default_args": [],
  "model_presets": {{
    "{canary_hm_preset}": {{
      "model": "gpt-5",
      "args": ["sk-INLINE_SECRET_VALUE_999999"]
    }}
  }}
}}"#
    );
    let hm_err = validate_harness_mapping_json(&hm_json)
        .expect_err("invalid harness mapping should return validation error");
    assert_eq!(hm_err.code, "validation_error");
    let hm_rendered = serde_json::to_string(&hm_err.diagnostics).unwrap();
    for canary in [
        canary_event,
        canary_hm_preset,
        "sk-INLINE_SECRET_VALUE_999999",
    ] {
        assert!(
            !hm_rendered.contains(canary),
            "secret-shaped name or value leaked in harness mapping diagnostics: {hm_rendered}"
        );
    }
    assert!(
        hm_err
            .diagnostics
            .iter()
            .any(|d| d.path == "events.<redacted[0]>.host_event"),
        "expected redacted events path: {hm_rendered}"
    );
    assert!(
        hm_err
            .diagnostics
            .iter()
            .any(|d| d.path == "model_presets.<redacted[0]>.args[0]"),
        "expected redacted harness mapping model_presets path: {hm_rendered}"
    );
}

#[test]
fn review_fix_listener_config_parses_defaults_and_provenance() {
    let toml = r#"
schema_version = 1
[listeners.review_fix]
enabled = true
harness = "codex"
placement = "local"
signer_ref = "secret://roles/review-fixer"
"#;
    let resolved = resolve_central_config(Some(toml), None, &CliOverrides::default())
        .expect("valid [listeners.review_fix] config must parse");
    let rf = resolved
        .config
        .listeners
        .review_fix
        .as_ref()
        .expect("review_fix must be present");
    assert!(rf.enabled);
    assert_eq!(rf.harness, "codex");
    assert_eq!(rf.placement, "local");
    assert_eq!(rf.signer_ref, "secret://roles/review-fixer");
    assert_eq!(rf.max_retries, 3);
    assert_eq!(rf.base_branch, "origin/main");
    assert!(rf.broker_endpoint.is_none());
    assert_eq!(
        resolved
            .sources
            .get("listeners.review_fix.signer_ref")
            .copied(),
        Some(tixology_config_core::ConfigSource::RepoConfig)
    );
}

#[test]
fn review_fix_listener_rejects_duplicate_signers_bad_bounds_and_unsafe_refs() {
    // Duplicate signer_ref with listeners.review
    let dup_review = r#"
schema_version = 1
[listeners.review_fix]
enabled = true
harness = "codex"
placement = "local"
signer_ref = "secret://roles/reviewer"
"#;
    let err = resolve_central_config(Some(dup_review), None, &CliOverrides::default())
        .expect_err("duplicate signer_ref with review must fail");
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == "duplicate_listener_signer_ref"),
        "expected duplicate_listener_signer_ref, got {:?}",
        err.diagnostics
    );

    // Duplicate signer_ref with ci
    let dup_ci = r#"
schema_version = 1
[listeners.ci]
enabled = true
max_slots = 1
placement = "devcontainer"
signer_ref = "secret://roles/ci-worker"
[listeners.review_fix]
enabled = true
harness = "codex"
placement = "local"
signer_ref = "secret://roles/ci-worker"
"#;
    let err = resolve_central_config(Some(dup_ci), None, &CliOverrides::default())
        .expect_err("duplicate signer_ref with ci must fail");
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == "duplicate_listener_signer_ref"),
        "expected duplicate_listener_signer_ref, got {:?}",
        err.diagnostics
    );

    // S3 / NS8: Forbidden fleet role signer_refs (including prefixes and non-review-fixer refs)
    for forbidden_sr in [
        "secret://roles/detached-integrator",
        "secret://roles/Detached-Integrator",
        "secret://roles/detached-integrator/key",
        "secret://roles/detached_integrator",
        "secret://roles/builder",
        "secret://roles/builder/slot-1",
        "secret://roles/reviewer",
        "secret://roles/reviewer/slot-1",
        "secret://roles/release-agent",
        "secret://roles/release-agent/key",
        "secret://roles/fleet-orchestrator",
        "secret://roles/agent-doctor",
        "secret://roles/custom-other-role",
    ] {
        let toml = format!(
            "schema_version = 1\n[listeners.review_fix]\nenabled = true\nharness = \"codex\"\nplacement = \"local\"\nsigner_ref = {}\n",
            serde_json::to_string(forbidden_sr).unwrap()
        );
        let err = resolve_central_config(Some(&toml), None, &CliOverrides::default())
            .expect_err("forbidden fleet role signer_ref must fail");
        assert!(
            err.diagnostics.iter().any(|d| {
                d.code == "forbidden_listener_signer_ref"
                    || d.code == "duplicate_listener_signer_ref"
            }),
            "expected forbidden/duplicate signer error for {forbidden_sr}, got {:?}",
            err.diagnostics
        );
    }

    // NS8: Slotted review-fixer signer_ref must pass
    resolve_central_config(
        Some(
            "schema_version = 1\n[listeners.review_fix]\nenabled = true\nharness = \"codex\"\nplacement = \"local\"\nsigner_ref = \"secret://roles/review-fixer/slot-1\"\n",
        ),
        None,
        &CliOverrides::default(),
    )
    .expect("secret://roles/review-fixer/slot-1 must be allowed");

    // max_retries bounds: 0 and 17
    for bad_retries in [0, 17] {
        let toml = format!(
            r#"
schema_version = 1
[listeners.review_fix]
enabled = true
harness = "codex"
placement = "local"
signer_ref = "secret://roles/review-fixer"
max_retries = {bad_retries}
"#
        );
        let err = resolve_central_config(Some(&toml), None, &CliOverrides::default())
            .expect_err("out-of-range max_retries must fail");
        assert!(
            err.diagnostics
                .iter()
                .any(|d| d.code == "invalid_max_retries"),
            "expected invalid_max_retries for {bad_retries}, got {:?}",
            err.diagnostics
        );
    }

    // max_slots bounds: 0 and 65
    for bad_slots in [0, 65] {
        let toml = format!(
            r#"
schema_version = 1
[listeners.review_fix]
enabled = true
harness = "codex"
placement = "local"
signer_ref = "secret://roles/review-fixer"
max_slots = {bad_slots}
"#
        );
        let err = resolve_central_config(Some(&toml), None, &CliOverrides::default())
            .expect_err("out-of-range max_slots must fail");
        assert!(
            err.diagnostics
                .iter()
                .any(|d| d.code == "invalid_max_slots"),
            "expected invalid_max_slots for {bad_slots}, got {:?}",
            err.diagnostics
        );
    }

    // Invalid base_branch values (including N1)
    for bad_ref in [
        "origin/main branch",
        "origin..main",
        "origin/main@{1}",
        "-origin/main",
        "origin\\main",
        "HEAD",
        "@",
        "refs/heads/main.lock",
        "origin//main",
        ".hidden",
        "origin/.hidden",
    ] {
        let toml = format!(
            "schema_version = 1\n[listeners.review_fix]\nenabled = true\nharness = \"codex\"\nplacement = \"local\"\nsigner_ref = \"secret://roles/review-fixer\"\nbase_branch = {}\n",
            serde_json::to_string(bad_ref).unwrap()
        );
        let err = resolve_central_config(Some(&toml), None, &CliOverrides::default())
            .expect_err("invalid base_branch must fail");
        assert!(
            err.diagnostics.iter().any(|d| d.code == "invalid_git_ref"),
            "expected invalid_git_ref for {bad_ref:?}, got {:?}",
            err.diagnostics
        );
    }

    // Invalid broker_endpoint values (including S4 and v2 nits)
    for bad_ep in [
        "http://example.com/broker",
        "https://user:pass@broker.example/rpc",
        "ftp://broker.example/rpc",
        "https://169.254.169.254/",
        "https://10.0.0.1/",
        "https://172.16.0.1/rpc",
        "https://192.168.1.1/rpc",
        "https://0.0.0.0/",
        "https://0.1.2.3/",
        "https://2852039166/",
        "https://metadata.google.internal/",
        "https://[::]/",
        "https://[fe80::1]/",
        "https://[fec0::1]/",
        "https://[fc00::1]/",
        "https://[fd00::1]/",
        "https://[::169.254.169.254]/",
        "https://[64:ff9b::a9fe:a9fe]/",
        "https://[2002:a9fe:a9fe::]/",
        "https://:443",
        "http://localhost:bad",
        "http://localhost:0/rpc",
        "http://127.0.0.1:99999/rpc",
        "https://broker.example/rpc?token=abc",
        "https://broker.example/rpc#frag",
    ] {
        let toml = format!(
            "schema_version = 1\n[listeners.review_fix]\nenabled = true\nharness = \"codex\"\nplacement = \"local\"\nsigner_ref = \"secret://roles/review-fixer\"\nbroker_endpoint = {}\n",
            serde_json::to_string(bad_ep).unwrap()
        );
        let err = resolve_central_config(Some(&toml), None, &CliOverrides::default())
            .expect_err("invalid broker_endpoint must fail");
        assert!(
            err.diagnostics
                .iter()
                .any(|d| d.code == "invalid_broker_endpoint" || d.code == "inline_secret_forbidden"),
            "expected invalid_broker_endpoint for {bad_ep:?}, got {:?}",
            err.diagnostics
        );
    }

    // Valid broker endpoints must pass
    for good_ep in [
        "https://broker.example/rpc",
        "http://127.0.0.1:9911/rpc",
        "http://[::1]:9911/rpc",
        "http://localhost:9911/rpc",
        "unix:///tmp/tix-broker.sock",
    ] {
        let toml = format!(
            "schema_version = 1\n[listeners.review_fix]\nenabled = true\nharness = \"codex\"\nplacement = \"local\"\nsigner_ref = \"secret://roles/review-fixer\"\nbroker_endpoint = {}\n",
            serde_json::to_string(good_ep).unwrap()
        );
        resolve_central_config(Some(&toml), None, &CliOverrides::default())
            .unwrap_or_else(|e| panic!("expected {good_ep} to pass, got {e:?}"));
    }

    // Inline secret in model or args must fail
    let secret_args = r#"
schema_version = 1
[listeners.review_fix]
enabled = true
harness = "codex"
placement = "local"
signer_ref = "secret://roles/review-fixer"
args = ["--token", "ghp_SHOULD_FAIL_INLINE_12345"]
"#;
    let err = resolve_central_config(Some(secret_args), None, &CliOverrides::default())
        .expect_err("inline secret in review_fix args must fail");
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == "inline_secret_forbidden"),
        "expected inline_secret_forbidden, got {:?}",
        err.diagnostics
    );

    // N3: Default ReviewFixListenerConfig must be disabled (enabled = false)
    assert!(!tixology_config_core::ReviewFixListenerConfig::default().enabled);
}

#[test]
fn validates_detached_integrator_listener_separation_and_bounds() {
    let valid_toml = r#"
schema_version = 1
[listeners.detached_integrator]
enabled = true
placement = "local"
signer_ref = "secret://roles/detached-integrator"
max_slots = 1
max_retries = 3
base_branch = "origin/main"
merge_strategy = "squash"
publish_ontology_on_merge = true
revoke_builder_on_closeout = true
merge_endpoint = "https://merge.example/rpc"
"#;
    let resolved = resolve_central_config(Some(valid_toml), None, &CliOverrides::default())
        .expect("valid detached_integrator config must succeed");
    assert!(
        resolved
            .config
            .listeners
            .detached_integrator
            .unwrap()
            .enabled
    );

    // Default must be disabled.
    assert!(!tixology_config_core::DetachedIntegratorListenerConfig::default().enabled);

    // Reusing reviewer or review-fixer signer_ref must fail.
    for bad_sr in [
        "secret://roles/reviewer",
        "secret://roles/review-fixer",
        "secret://roles/builder/slot-1",
        "secret://roles/release-agent",
        "secret://roles/fleet-orchestrator",
        "secret://roles/agent-doctor",
    ] {
        let toml = format!(
            "schema_version = 1\n[listeners.review_fix]\nenabled = true\nharness = \"codex\"\nplacement = \"local\"\nsigner_ref = \"secret://roles/review-fixer\"\n[listeners.detached_integrator]\nenabled = true\nplacement = \"local\"\nsigner_ref = {bad_sr:?}\n"
        );
        let err = resolve_central_config(Some(&toml), None, &CliOverrides::default())
            .expect_err("reused role signer_ref must fail");
        assert!(
            err.diagnostics.iter().any(|d| {
                d.code == "duplicate_listener_signer_ref"
                    || d.code == "forbidden_listener_signer_ref"
            }),
            "unexpected diagnostics for {bad_sr}: {:?}",
            err.diagnostics
        );
    }

    // Invalid merge_strategy must fail.
    let bad_strategy = r#"
schema_version = 1
[listeners.detached_integrator]
enabled = true
placement = "local"
signer_ref = "secret://roles/detached-integrator"
merge_strategy = "fast-forward"
"#;
    let err = resolve_central_config(Some(bad_strategy), None, &CliOverrides::default())
        .expect_err("invalid merge_strategy must fail");
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == "invalid_merge_strategy")
    );
}

#[test]
fn schema_json_defaults_listener_enabled_to_false_for_review_fix_and_detached_integrator() {
    let raw = include_str!("../../../schemas/central-config/v1/schema.json");
    let schema: serde_json::Value = serde_json::from_str(raw).expect("valid schema.json");
    for listener in ["review_fix", "detached_integrator", "release_agent"] {
        let default = &schema["properties"]["listeners"]["properties"][listener]["properties"]["enabled"]
            ["default"];
        assert_eq!(
            default,
            &serde_json::Value::Bool(false),
            "listeners.{listener}.enabled schema default must be false to match Rust defaults"
        );
    }
}

#[test]
fn validates_release_agent_listener_isolation_separation_and_allowlist() {
    let valid_toml = r#"
schema_version = 1
[listeners.release_agent]
enabled = true
placement = "localvm"
network_isolation_mode = "localvm-isolated"
signer_ref = "secret://roles/release-agent"
tag_key_ref = "secret://roles/release-agent/tag-signing"
release_mode = "production"
repository = "epiphytic/tixology"
repository_id = 1481722192
max_slots = 1
max_retries = 3
base_branch = "origin/main"
egress_allowlist = ["https://api.github.com", "https://uploads.github.com"]
verify_local_cli_install = true
allow_production_deploy = false
"#;
    let resolved = resolve_central_config(Some(valid_toml), None, &CliOverrides::default())
        .expect("valid release_agent config must succeed");
    assert!(resolved.config.listeners.release_agent.unwrap().enabled);
    assert!(!tixology_config_core::ReleaseAgentListenerConfig::default().enabled);

    // S8: Minimal [listeners.release_agent] omitting mode/repo/id must default to valid shadow config.
    let minimal_toml = r#"
schema_version = 1
[listeners.release_agent]
enabled = false
placement = "localvm"
network_isolation_mode = "localvm-isolated"
signer_ref = "secret://roles/release-agent"
tag_key_ref = "secret://roles/release-agent/tag-signing"
"#;
    let minimal = resolve_central_config(Some(minimal_toml), None, &CliOverrides::default())
        .expect("minimal release_agent config must default to valid shadow mode");
    let ra_min = minimal.config.listeners.release_agent.unwrap();
    assert_eq!(ra_min.release_mode, "shadow");
    assert_eq!(ra_min.repository, "shadow/tixology-rehearsal");
    assert_eq!(ra_min.repository_id, 1);
    assert!(!ra_min.enabled);

    // Incompatible placement/isolation mode must fail.
    let bad_iso = valid_toml.replace("localvm-isolated", "kubernetes-network-policy");
    let err = resolve_central_config(Some(&bad_iso), None, &CliOverrides::default())
        .expect_err("incompatible isolation mode must fail");
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == "incompatible_release_isolation")
    );

    // Reusing another role signer must fail.
    for bad_sr in [
        "secret://roles/builder/slot-1",
        "secret://roles/reviewer",
        "secret://roles/review-fixer",
        "secret://roles/detached-integrator",
        "secret://roles/fleet-orchestrator",
        "secret://roles/agent-doctor",
    ] {
        let toml = valid_toml.replace("secret://roles/release-agent\"", &format!("{bad_sr}\""));
        let err = resolve_central_config(Some(&toml), None, &CliOverrides::default())
            .expect_err("reused role signer_ref must fail");
        assert!(
            err.diagnostics.iter().any(|d| {
                d.code == "duplicate_listener_signer_ref"
                    || d.code == "forbidden_listener_signer_ref"
            }),
            "unexpected diagnostics for {bad_sr}: {:?}",
            err.diagnostics
        );
    }

    // Tag key colliding with signer_ref must fail.
    let dup_tag = valid_toml.replace(
        "secret://roles/release-agent/tag-signing",
        "secret://roles/release-agent",
    );
    let err = resolve_central_config(Some(&dup_tag), None, &CliOverrides::default())
        .expect_err("tag key equal to signer_ref must fail");
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == "duplicate_listener_signer_ref")
    );

    // Production allowlist rejects arbitrary repo or ID.
    let bad_prod_repo = valid_toml.replace("epiphytic/tixology", "evil/tixology");
    let err = resolve_central_config(Some(&bad_prod_repo), None, &CliOverrides::default())
        .expect_err("production mode must reject non-official repository");
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == "invalid_production_release_target")
    );

    let bad_prod_id = valid_toml.replace("1481722192", "999");
    let err = resolve_central_config(Some(&bad_prod_id), None, &CliOverrides::default())
        .expect_err("production mode must reject non-official repository_id");
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == "invalid_production_release_target")
    );

    // Shadow mode rejects official production repository.
    let bad_shadow =
        valid_toml.replace("release_mode = \"production\"", "release_mode = \"shadow\"");
    let err = resolve_central_config(Some(&bad_shadow), None, &CliOverrides::default())
        .expect_err("shadow mode must reject official production repository");
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == "forbidden_shadow_production_target")
    );

    // Private/pathful egress origin rejected.
    for bad_origin in [
        "https://169.254.169.254",
        "https://api.github.com/repos",
        "http://api.github.com",
        "https://user:pass@api.github.com",
    ] {
        let toml = valid_toml.replace("https://api.github.com", bad_origin);
        let err = resolve_central_config(Some(&toml), None, &CliOverrides::default())
            .expect_err("invalid egress origin must fail");
        assert!(
            err.diagnostics
                .iter()
                .any(|d| d.code == "invalid_release_egress_origin"),
            "expected invalid_release_egress_origin for {bad_origin}, got {:?}",
            err.diagnostics
        );
    }

    // allow_production_deploy = true must be forbidden.
    let prod_deploy = valid_toml.replace(
        "allow_production_deploy = false",
        "allow_production_deploy = true",
    );
    let err = resolve_central_config(Some(&prod_deploy), None, &CliOverrides::default())
        .expect_err("allow_production_deploy must fail");
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == "production_deploy_forbidden")
    );
}

#[test]
fn fleet_orchestrator_listener_validates_bounds_signers_presets_and_endpoints() {
    let valid_toml = r#"
schema_version = 1

[agents.presets.builder-default]
harness = "codex"
model = "configured-default"
args = []

[listeners.fleet_orchestrator]
enabled = true
placement = "local"
signer_ref = "secret://roles/fleet-orchestrator"
base_branch = "origin/main"
builder_slots = 3
slot_lease_seconds = 900
poll_interval_seconds = 15
drain_timeout_seconds = 300
max_recovery_attempts = 3
fallback_presets = ["builder-default"]
broker_bind = "http://127.0.0.1:9911"
github_repository = "epiphytic/tixology"
enforce_github_rulesets = true
release_notes_delegated_ci_approval = true
"#;
    let resolved = resolve_central_config(Some(valid_toml), None, &CliOverrides::default())
        .expect("valid fleet_orchestrator config must pass");
    let fo = resolved
        .config
        .listeners
        .fleet_orchestrator
        .expect("fleet_orchestrator present");
    assert!(fo.enabled);
    assert_eq!(fo.builder_slots, 3);
    assert_eq!(fo.fallback_presets, vec!["builder-default"]);

    // Duplicate signer ref with reviewer rejected.
    let dup_signer = valid_toml.replace(
        "secret://roles/fleet-orchestrator",
        "secret://roles/reviewer",
    );
    let err = resolve_central_config(Some(&dup_signer), None, &CliOverrides::default())
        .expect_err("duplicate signer must fail");
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == "duplicate_listener_signer_ref")
    );

    // Forbidden peer role signer prefix rejected.
    let peer_signer = valid_toml.replace(
        "secret://roles/fleet-orchestrator",
        "secret://roles/detached-integrator",
    );
    let err = resolve_central_config(Some(&peer_signer), None, &CliOverrides::default())
        .expect_err("peer signer prefix must fail");
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == "forbidden_listener_signer_ref")
    );

    // Unknown fallback preset rejected.
    let bad_preset = valid_toml.replace("builder-default\"]", "missing-preset\"]");
    let err = resolve_central_config(Some(&bad_preset), None, &CliOverrides::default())
        .expect_err("unknown fallback preset must fail");
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == "unknown_fallback_preset")
    );

    // Duplicate fallback preset rejected.
    let dup_preset = valid_toml.replace(
        "fallback_presets = [\"builder-default\"]",
        "fallback_presets = [\"builder-default\", \"builder-default\"]",
    );
    let err = resolve_central_config(Some(&dup_preset), None, &CliOverrides::default())
        .expect_err("duplicate fallback preset must fail");
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == "duplicate_fallback_preset")
    );

    // Invalid bounds rejected.
    for (needle, repl, expected_code) in [
        (
            "builder_slots = 3",
            "builder_slots = 0",
            "invalid_builder_slots",
        ),
        (
            "slot_lease_seconds = 900",
            "slot_lease_seconds = 30",
            "invalid_slot_lease_seconds",
        ),
        (
            "poll_interval_seconds = 15",
            "poll_interval_seconds = 0",
            "invalid_poll_interval_seconds",
        ),
        (
            "drain_timeout_seconds = 300",
            "drain_timeout_seconds = 5",
            "invalid_drain_timeout_seconds",
        ),
        (
            "max_recovery_attempts = 3",
            "max_recovery_attempts = 0",
            "invalid_max_recovery_attempts",
        ),
        (
            "broker_bind = \"http://127.0.0.1:9911\"",
            "broker_bind = \"http://evil.example/rpc\"",
            "invalid_broker_endpoint",
        ),
        (
            "github_repository = \"epiphytic/tixology\"",
            "github_repository = \"not-a-repo\"",
            "invalid_release_repository",
        ),
    ] {
        let bad = valid_toml.replace(needle, repl);
        let err = resolve_central_config(Some(&bad), None, &CliOverrides::default())
            .expect_err("invalid field must fail");
        assert!(
            err.diagnostics.iter().any(|d| d.code == expected_code),
            "expected {expected_code} for {repl}, got {:?}",
            err.diagnostics
        );
    }

    // Checked-in .tixology/config.toml parses and validates cleanly.
    let repo_cfg = include_str!("../../../.tixology/config.toml");
    let checked = resolve_central_config(Some(repo_cfg), None, &CliOverrides::default())
        .expect(".tixology/config.toml must remain valid");
    assert!(checked.config.listeners.fleet_orchestrator.is_some());
    assert!(checked.config.listeners.agent_doctor.is_some());
}

#[test]
fn agent_doctor_listener_validates_bounds_signers_branches_and_read_only_permissions() {
    let valid_toml = r#"
schema_version = 1

[listeners.agent_doctor]
enabled = true
placement = "local"
signer_ref = "secret://roles/agent-doctor"
interval_seconds = 3600
stuck_dwell_sla_seconds = 1800
max_recovery_attempts = 3
investigation_parent_id = "investigations-root"
investigation_branch = "/task/investigations/"
auto_file_harness_bugs = true
safe_worktree_prune = false
dedup_cooldown_seconds = 21600
managed_permissions = ["observe", "transcript", "screen"]
"#;
    let resolved = resolve_central_config(Some(valid_toml), None, &CliOverrides::default())
        .expect("valid agent_doctor config must pass");
    let ad = resolved
        .config
        .listeners
        .agent_doctor
        .expect("agent_doctor present");
    assert!(ad.enabled);
    assert_eq!(ad.interval_seconds, 3600);
    assert_eq!(
        ad.managed_permissions,
        vec!["observe", "transcript", "screen"]
    );

    // Duplicate signer_ref with reviewer rejected.
    let dup_signer = valid_toml.replace("secret://roles/agent-doctor", "secret://roles/reviewer");
    let err = resolve_central_config(Some(&dup_signer), None, &CliOverrides::default())
        .expect_err("duplicate signer must fail");
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == "duplicate_listener_signer_ref")
    );

    // Forbidden peer role signer prefix rejected.
    let peer_signer = valid_toml.replace(
        "secret://roles/agent-doctor",
        "secret://roles/fleet-orchestrator",
    );
    let err = resolve_central_config(Some(&peer_signer), None, &CliOverrides::default())
        .expect_err("peer signer prefix must fail");
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == "forbidden_listener_signer_ref")
    );

    // Write/lifecycle managed permissions rejected.
    for perm in [
        "execute",
        "lifecycle",
        "configure",
        "provision",
        "delegate",
        "message",
    ] {
        let bad = valid_toml.replace("\"screen\"", &format!("\"{perm}\""));
        let err = resolve_central_config(Some(&bad), None, &CliOverrides::default())
            .expect_err("forbidden managed permission must fail");
        assert!(
            err.diagnostics
                .iter()
                .any(|d| d.code == "forbidden_doctor_managed_permission"),
            "expected forbidden_doctor_managed_permission for {perm}, got {:?}",
            err.diagnostics
        );
    }

    // Bounds and branch rejections.
    for (needle, repl, expected_code) in [
        (
            "interval_seconds = 3600",
            "interval_seconds = 60",
            "invalid_doctor_interval_seconds",
        ),
        (
            "stuck_dwell_sla_seconds = 1800",
            "stuck_dwell_sla_seconds = 10",
            "invalid_doctor_dwell_sla_seconds",
        ),
        (
            "max_recovery_attempts = 3",
            "max_recovery_attempts = 0",
            "invalid_max_recovery_attempts",
        ),
        (
            "dedup_cooldown_seconds = 21600",
            "dedup_cooldown_seconds = 5",
            "invalid_doctor_dedup_cooldown_seconds",
        ),
        (
            "investigation_branch = \"/task/investigations/\"",
            "investigation_branch = \"/task/delivery/\"",
            "invalid_doctor_investigation_branch",
        ),
        (
            "investigation_parent_id = \"investigations-root\"",
            "investigation_parent_id = \"sk-proj-1234567890abcdef1234\"",
            "inline_secret_forbidden",
        ),
    ] {
        let bad = valid_toml.replace(needle, repl);
        let err = resolve_central_config(Some(&bad), None, &CliOverrides::default())
            .expect_err("invalid field must fail");
        assert!(
            err.diagnostics.iter().any(|d| d.code == expected_code),
            "expected {expected_code} for {repl}, got {:?}",
            err.diagnostics
        );
    }
}
