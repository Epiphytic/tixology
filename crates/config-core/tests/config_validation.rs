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
