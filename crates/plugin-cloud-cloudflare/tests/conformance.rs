use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

use serde_json::Value;
use tixology_config_core::{CliOverrides, resolve_central_config};
use tixology_plugin_cloud_cloudflare::{
    CloudflarePlugin, CloudflareResolvedConfig,
    bundle_dashboard::{DASHBOARD_FILES, bundle_dashboard_files},
    credentials::{
        BucketMetadata, CloudflareTokenApi, CredentialPurpose, IssuedToken, build_token_policies,
        derive_r2_credentials, ensure_private_r2_bucket, issue_token_with_rollback,
        parse_env_settings, scrub_env,
    },
    discovery::{
        AccountSummary, DiscoveryRequest, ZoneSummary, collect_unique_pages,
        discover_deployment_settings,
    },
    manifest, register_plugin, resolve_cloudflare_config,
    write_budget::{
        WriteBudgetUsage, build_graphql_query, evaluate_write_budget, select_new_alerts,
    },
};
use tixology_plugin_sdk::{
    CloudConformanceFixture, PlacementRequest, PluginError, PluginErrorKind, PluginPlatform,
    PluginRegistry, PreflightContext, SecretRef, StartupPolicy, assert_conformance_passed,
    run_cloud_conformance,
};

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
}

fn sample_resolved() -> CloudflareResolvedConfig {
    CloudflareResolvedConfig {
        enabled: true,
        account_ref: "secret://clouds/cloudflare/account".to_owned(),
        worker_name: Some("tixology-dev".to_owned()),
        profile: None,
    }
}

#[test]
fn cloudflare_plugin_passes_8_scenario_conformance_suite() {
    let m = manifest();
    let resolved = sample_resolved();
    let mut plugin = CloudflarePlugin::new(resolved.clone()).expect("valid Cloudflare plugin");
    let config = resolved.to_plugin_config(7, m.permissions.clone());
    let available: BTreeSet<String> = [resolved.account_ref.clone()].into_iter().collect();
    let fixture = CloudConformanceFixture {
        valid_config: config.clone(),
        preflight_context: PreflightContext {
            plugin_id: m.id.clone(),
            platform: PluginPlatform::Macos,
            expected_revision: 7,
            available_secrets: available,
            granted_permissions: m.permissions.clone(),
            config,
        },
        placement_request: PlacementRequest {
            request_id: "req-cf-1".to_owned(),
            revision: 7,
            target_placement: "cloudflare".to_owned(),
            required_capabilities: ["cloud.provision".to_owned()].into_iter().collect(),
            secret_refs: vec![SecretRef::parse(&resolved.account_ref).unwrap()],
            requested_permissions: m.permissions.clone(),
        },
        required_secret_refs: vec![SecretRef::parse(&resolved.account_ref).unwrap()],
        secret_canary: "cf_token_CANARY_SECRET_123456".to_owned(),
    };

    let report = run_cloud_conformance(&mut plugin, &fixture);
    assert_conformance_passed(&report).expect("Cloudflare conformance must pass");
    assert_eq!(report.results.len(), 8);
}

#[test]
fn resolves_central_config_and_profile_override() {
    let raw = r#"
schema_version = 1

[clouds.cloudflare]
enabled = true
account_ref = "secret://clouds/cloudflare/account"
worker_name = "tixology-base"

[clouds.cloudflare.profiles.prod]
account_ref = "secret://clouds/cloudflare/prod-account"
worker_name = "tixology-prod"
"#;
    let resolved = resolve_central_config(Some(raw), None, &CliOverrides::default()).unwrap();
    let base = resolve_cloudflare_config(&resolved.config, None).unwrap();
    assert_eq!(base.worker_name.as_deref(), Some("tixology-base"));
    let prod = resolve_cloudflare_config(&resolved.config, Some("prod")).unwrap();
    assert_eq!(prod.worker_name.as_deref(), Some("tixology-prod"));
    assert_eq!(prod.account_ref, "secret://clouds/cloudflare/prod-account");
}

struct MockTokenApi {
    created: IssuedToken,
    deleted: Vec<String>,
    bucket: Option<BucketMetadata>,
}

impl CloudflareTokenApi for MockTokenApi {
    fn create_token(
        &mut self,
        _account: &str,
        _name: &str,
        _policies: &[Value],
    ) -> Result<IssuedToken, PluginError> {
        Ok(self.created.clone())
    }

    fn delete_token(
        &mut self,
        _account: &str,
        token_id: &str,
    ) -> Result<Option<String>, PluginError> {
        self.deleted.push(token_id.to_owned());
        Ok(Some(token_id.to_owned()))
    }

    fn get_token_exists(&mut self, _account: &str, _token_id: &str) -> Result<bool, PluginError> {
        Ok(false)
    }

    fn get_bucket(
        &mut self,
        _account: &str,
        _name: &str,
    ) -> Result<Option<BucketMetadata>, PluginError> {
        Ok(self.bucket.clone())
    }

    fn create_bucket(&mut self, _account: &str, name: &str) -> Result<BucketMetadata, PluginError> {
        Ok(BucketMetadata {
            name: name.to_owned(),
            jurisdiction: Some("default".to_owned()),
            managed_domain_enabled: false,
            custom_domains: Vec::new(),
        })
    }
}

#[test]
fn credentials_policies_rollback_scrubbing_and_r2_checks() {
    let acct = "0123456789abcdef0123456789abcdef";
    let g1 = "11111111111111111111111111111111";
    let g2 = "22222222222222222222222222222222";
    let z1 = "33333333333333333333333333333333";
    let groups = BTreeMap::from([
        ("Workers Scripts Write".to_owned(), g1.to_owned()),
        ("Workers Routes Write".to_owned(), g2.to_owned()),
        (
            "Workers R2 Storage Bucket Item Write".to_owned(),
            g1.to_owned(),
        ),
    ]);
    let tf = build_token_policies(
        CredentialPurpose::Terraform,
        acct,
        &groups,
        &[z1.to_owned()],
        None,
    )
    .unwrap();
    assert_eq!(tf.len(), 2);

    let r2 = build_token_policies(
        CredentialPurpose::R2,
        acct,
        &groups,
        &[],
        Some("tix-state-bucket"),
    )
    .unwrap();
    assert_eq!(r2.len(), 1);

    let mut api = MockTokenApi {
        created: IssuedToken {
            id: g2.to_owned(),
            value: "tok_value_abc-123".to_owned(),
        },
        deleted: Vec::new(),
        bucket: Some(BucketMetadata {
            name: "tix-state-bucket".to_owned(),
            jurisdiction: Some("default".to_owned()),
            managed_domain_enabled: true,
            custom_domains: Vec::new(),
        }),
    };
    let derived = derive_r2_credentials(&api.created).unwrap();
    assert_eq!(derived.access_key_id, g2);
    assert_eq!(derived.secret_access_key.len(), 64);

    // Debug output must redact raw token values and R2 secrets.
    let tok_dbg = format!("{:?}", api.created);
    assert!(!tok_dbg.contains("tok_value_abc-123"));
    assert!(tok_dbg.contains("[REDACTED]"));
    let r2_dbg = format!("{:?}", derived);
    assert!(!r2_dbg.contains(&derived.secret_access_key));
    assert!(r2_dbg.contains("[REDACTED]"));

    let err = issue_token_with_rollback(&mut api, acct, "test", &r2, |_| {
        Err(PluginError::new(
            PluginErrorKind::Io,
            "deliver_failed",
            "boom",
        ))
    })
    .unwrap_err();
    assert_eq!(err.code, "deliver_failed");
    assert_eq!(api.deleted, vec![g2.to_owned()]);

    // Malformed token ID must fail loudly instead of silently skipping revocation.
    let mut bad_id_api = MockTokenApi {
        created: IssuedToken {
            id: "not-a-hex-id".to_owned(),
            value: "tok_value_xyz".to_owned(),
        },
        deleted: Vec::new(),
        bucket: None,
    };
    let bad_err =
        issue_token_with_rollback(&mut bad_id_api, acct, "test", &r2, |_| Ok(())).unwrap_err();
    assert_eq!(bad_err.code, "malformed_token_id_unrevoked");

    assert_eq!(
        ensure_private_r2_bucket(&mut api, acct, "tix-state-bucket")
            .unwrap_err()
            .code,
        "public_r2_bucket"
    );

    let env = BTreeMap::from([
        ("HOME".to_owned(), "/home/u".to_owned()),
        ("CLOUDFLARE_API_TOKEN".to_owned(), "secret".to_owned()),
        ("R2_SECRET_ACCESS_KEY".to_owned(), "secret".to_owned()),
    ]);
    let scrubbed = scrub_env(&env);
    assert!(scrubbed.contains_key("HOME"));
    assert!(!scrubbed.contains_key("CLOUDFLARE_API_TOKEN"));
    assert!(!scrubbed.contains_key("R2_SECRET_ACCESS_KEY"));

    let parsed = parse_env_settings("# comment\nFOO=\"bar\"\nBAZ=qux\n").unwrap();
    assert_eq!(parsed.get("FOO").map(String::as_str), Some("bar"));
    assert_eq!(parsed.get("BAZ").map(String::as_str), Some("qux"));
}

#[test]
fn discovery_requires_explicit_bucket_and_rejects_duplicates() {
    let acct = "0123456789abcdef0123456789abcdef";
    let z_dev = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let z_prod = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let accounts = [AccountSummary {
        id: acct.to_owned(),
        name: "Tixology".to_owned(),
    }];
    let zones = [
        ZoneSummary {
            id: z_dev.to_owned(),
            name: "dev.example.org".to_owned(),
            account_id: acct.to_owned(),
            status: "active".to_owned(),
        },
        ZoneSummary {
            id: z_prod.to_owned(),
            name: "example.org".to_owned(),
            account_id: acct.to_owned(),
            status: "active".to_owned(),
        },
    ];
    let missing_bucket = DiscoveryRequest {
        account_id: None,
        dev_hostname: Some("tix.dev.example.org".to_owned()),
        prod_hostname: Some("tix.example.org".to_owned()),
        state_bucket: None,
    };
    assert_eq!(
        discover_deployment_settings(&missing_bucket, &BTreeMap::new(), &accounts, &zones)
            .unwrap_err()
            .code,
        "missing_bucket_name"
    );

    let full = DiscoveryRequest {
        state_bucket: Some("tix-tf-state".to_owned()),
        ..missing_bucket
    };
    let changes = discover_deployment_settings(&full, &BTreeMap::new(), &accounts, &zones).unwrap();
    assert_eq!(changes.get("DEV_ZONE_ID").map(String::as_str), Some(z_dev));
    assert_eq!(
        changes.get("PROD_ZONE_ID").map(String::as_str),
        Some(z_prod)
    );
    assert_eq!(
        changes.get("R2_STATE_BUCKET").map(String::as_str),
        Some("tix-tf-state")
    );

    // Blank existing .env values must be treated as unset (Python parity).
    let blank_env = BTreeMap::from([
        ("CLOUDFLARE_ACCOUNT_ID".to_owned(), "".to_owned()),
        ("DEV_HOSTNAME".to_owned(), "   ".to_owned()),
        ("R2_STATE_BUCKET".to_owned(), "".to_owned()),
    ]);
    let blank_changes = discover_deployment_settings(&full, &blank_env, &accounts, &zones).unwrap();
    assert_eq!(
        blank_changes
            .get("CLOUDFLARE_ACCOUNT_ID")
            .map(String::as_str),
        Some(acct)
    );
    assert_eq!(
        blank_changes.get("R2_STATE_BUCKET").map(String::as_str),
        Some("tix-tf-state")
    );

    let dup_pages = [vec!["a", "b"], vec!["b"]];
    assert!(collect_unique_pages(dup_pages.iter().map(Vec::as_slice), |s| s).is_err());
}

#[test]
fn write_budget_alerts_suppression_and_dashboard_bundling() {
    let ns = "0123456789abcdef0123456789abcdef";
    let q = build_graphql_query(
        "2026-12-01T00:00:00Z",
        "2026-12-10T00:00:00Z",
        "2026-12-09T23:00:00Z",
        ns,
        "tixology-dev",
    )
    .unwrap();
    assert!(q.contains("durableObjectsPeriodicGroups"));

    // Crafted timestamps must fail closed (prevent GraphQL injection).
    assert_eq!(
        build_graphql_query(
            "2026-12-01T00:00:00Z\"}},evil:1{a:\"",
            "2026-12-10T00:00:00Z",
            "2026-12-09T23:00:00Z",
            ns,
            "tixology-dev",
        )
        .unwrap_err()
        .code,
        "invalid_timestamp"
    );

    let usage = WriteBudgetUsage {
        start: 0,
        end: 30 * 86_400,
        asof: 10 * 86_400,
        environment: "dev".to_owned(),
        namespace: ns.to_owned(),
        name: "tixology-dev".to_owned(),
        account: 36_000_000,
        today: 1_000_000,
        project: 20_000_000,
        project_today: 500_000,
        rate: 600_000,
        last_bucket_unix: Some(10 * 86_400 - 300),
        near_publication: 100_000,
    };
    let report =
        evaluate_write_budget(usage, 10 * 86_400 + 60, 50_000_000, &[70, 90, 100], 500_000)
            .unwrap();
    assert!(report.alerts.contains(&"threshold-70".to_owned()));
    assert!(report.alerts.contains(&"projected".to_owned()));
    assert!(report.alerts.contains(&"rate-near-publication".to_owned()));
    let (new1, state1) = select_new_alerts(&report, None);
    assert_eq!(new1.len(), 3);
    let (new2, _) = select_new_alerts(&report, Some(&state1));
    assert!(new2.is_empty());

    let tmp = tempfile::tempdir().unwrap();
    for (_, names) in DASHBOARD_FILES {
        for name in *names {
            fs::write(tmp.path().join(name), b"test").unwrap();
        }
    }
    let bundled = bundle_dashboard_files(tmp.path(), "function serve() { return null; }").unwrap();
    assert!(bundled.contains("\"/dashboard/\""));
    assert!(bundled.contains("\"/dashboard/auth_bg.wasm\""));
    assert!(bundled.contains("\"/dashboard/platform.mjs\""));
    assert!(bundled.contains("\"/dashboard/platform.js\""));
    assert!(bundled.contains("\"/dashboard/platform_bg.wasm\""));
}

#[test]
fn dashboard_files_match_python_bundler() {
    let py_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/cloudflare/bundle_dashboard.py");
    let source = fs::read_to_string(&py_path).expect("read deploy/cloudflare/bundle_dashboard.py");
    let after_marker = source
        .split_once("FILES = {")
        .expect("FILES dict in bundle_dashboard.py")
        .1;
    let dict_body = after_marker
        .split_once("\n}")
        .expect("closing brace for FILES dict")
        .0;
    let json_like = format!("{{{dict_body}\n}}")
        .replace(",\n}", "\n}")
        .replace(",]", "]");
    let py_files: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(&json_like).expect("parse FILES dict as JSON");
    let py_entries: BTreeMap<String, Vec<String>> = py_files
        .into_iter()
        .map(|(mime, names)| {
            let list = names
                .as_array()
                .expect("FILES values must be arrays")
                .iter()
                .map(|v| v.as_str().expect("asset name must be string").to_owned())
                .collect();
            (mime, list)
        })
        .collect();
    let rust_entries: BTreeMap<String, Vec<String>> = DASHBOARD_FILES
        .iter()
        .map(|(mime, names)| {
            (
                (*mime).to_owned(),
                names.iter().map(|n| (*n).to_owned()).collect(),
            )
        })
        .collect();
    assert_eq!(
        rust_entries, py_entries,
        "DASHBOARD_FILES drifted from deploy/cloudflare/bundle_dashboard.py FILES"
    );
}

#[test]
fn worker_name_validation_and_placement_revision_enablement_checks() {
    use tixology_plugin_sdk::{CloudPlugin, TixPlugin};

    // Traversal/query injection worker names must fail closed.
    let bad = CloudflareResolvedConfig {
        enabled: true,
        account_ref: "secret://clouds/cloudflare/account".to_owned(),
        worker_name: Some("../../../../user/tokens?x=".to_owned()),
        profile: None,
    };
    assert_eq!(
        CloudflarePlugin::new(bad).err().expect("must fail").code,
        "invalid_cloudflare_worker_name"
    );

    // Placement requires preflight and enabled=true, and invalidates cache across revisions.
    let m = manifest();
    let rev1_cfg = sample_resolved();
    let plugin = CloudflarePlugin::new(rev1_cfg.clone()).unwrap();
    let req1 = PlacementRequest {
        request_id: "req-same".to_owned(),
        revision: 1,
        target_placement: "cloudflare".to_owned(),
        required_capabilities: ["cloud.provision".to_owned()].into_iter().collect(),
        secret_refs: vec![SecretRef::parse(&rev1_cfg.account_ref).unwrap()],
        requested_permissions: m.permissions.clone(),
    };
    assert_eq!(
        plugin.resolve_placement(&req1).unwrap_err().code,
        "preflight_required"
    );

    let available: BTreeSet<String> = [rev1_cfg.account_ref.clone()].into_iter().collect();
    plugin
        .preflight(&PreflightContext {
            plugin_id: m.id.clone(),
            platform: PluginPlatform::Macos,
            expected_revision: 1,
            available_secrets: available.clone(),
            granted_permissions: m.permissions.clone(),
            config: rev1_cfg.to_plugin_config(1, m.permissions.clone()),
        })
        .unwrap();
    let p1 = plugin.resolve_placement(&req1).unwrap();
    assert!(p1.endpoint.ends_with("/tixology-dev"));

    // Unknown required capability must fail closed.
    let mut bad_cap = req1.clone();
    bad_cap.required_capabilities = ["cloud.nonexistent".to_owned()].into_iter().collect();
    assert_eq!(
        plugin.resolve_placement(&bad_cap).unwrap_err().code,
        "unsupported_capability"
    );

    // Moving to revision 2 with a new worker must NOT replay revision 1's endpoint/digest.
    let rev2_cfg = CloudflareResolvedConfig {
        worker_name: Some("tixology-prod".to_owned()),
        ..rev1_cfg.clone()
    };
    plugin
        .preflight(&PreflightContext {
            plugin_id: m.id.clone(),
            platform: PluginPlatform::Macos,
            expected_revision: 2,
            available_secrets: available.clone(),
            granted_permissions: m.permissions.clone(),
            config: rev2_cfg.to_plugin_config(2, m.permissions.clone()),
        })
        .unwrap();
    let req2 = PlacementRequest {
        revision: 2,
        ..req1.clone()
    };
    let p2 = plugin.resolve_placement(&req2).unwrap();
    assert!(!p2.replayed);
    assert!(p2.endpoint.ends_with("/tixology-prod"));
    assert_ne!(p1.config_digest, p2.config_digest);

    // Disabled plugin refuses placement.
    let disabled = CloudflareResolvedConfig {
        enabled: false,
        ..rev2_cfg
    };
    let dis_plugin = CloudflarePlugin::new(disabled.clone()).unwrap();
    dis_plugin
        .preflight(&PreflightContext {
            plugin_id: m.id.clone(),
            platform: PluginPlatform::Macos,
            expected_revision: 1,
            available_secrets: available,
            granted_permissions: m.permissions.clone(),
            config: disabled.to_plugin_config(1, m.permissions.clone()),
        })
        .unwrap();
    assert_eq!(
        dis_plugin.resolve_placement(&req1).unwrap_err().code,
        "plugin_disabled"
    );
}

#[test]
fn registry_validates_cloudflare_plugin_against_repository_central_config() {
    let mut registry = PluginRegistry::new();
    register_plugin(&mut registry).unwrap();

    let raw = std::fs::read_to_string(repo_root().join(".tixology/config.toml")).unwrap();
    let cfg = resolve_central_config(Some(&raw), None, &CliOverrides::default()).unwrap();
    let policy = StartupPolicy {
        platform: PluginPlatform::Macos,
        permission_ceiling: Default::default(),
        require_enabled_registered: false,
        available_secrets: Some(
            ["secret://clouds/cloudflare/account".to_owned()]
                .into_iter()
                .collect(),
        ),
    };
    let report = registry.validate_startup(&cfg.config, &policy).unwrap();
    assert!(report.valid);
    assert!(report.validated_plugins.contains(&"cloudflare".to_owned()));
}
