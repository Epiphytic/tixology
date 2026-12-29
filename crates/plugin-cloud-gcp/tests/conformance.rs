use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use tixology_agent_cloud::gcp::ComputeTransport;
use tixology_agent_provider::{Effect, EffectRequest, Fence};
use tixology_config_core::{CliOverrides, resolve_central_config};
use tixology_plugin_cloud_gcp::{
    GcpComputeSession, GcpPlugin, GcpResolvedConfig, GcpWorkloadParams, manifest, register_plugin,
    resolve_gcp_config,
};
use tixology_plugin_sdk::{
    CloudConformanceFixture, PlacementRequest, PluginPlatform, PluginRegistry, PreflightContext,
    SecretRef, StartupPolicy, assert_conformance_passed, run_cloud_conformance,
};

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
}

fn sample_resolved() -> GcpResolvedConfig {
    GcpResolvedConfig {
        enabled: true,
        project_id: "tix-test-project".to_owned(),
        region: "us-central1".to_owned(),
        zone: Some("us-central1-a".to_owned()),
        connection: Some("tix-worker-01".to_owned()),
        secret_ref: "secret://clouds/gcp/default".to_owned(),
        profile: None,
    }
}

#[test]
fn gcp_plugin_passes_8_scenario_conformance_suite() {
    let m = manifest();
    let resolved = sample_resolved();
    let mut plugin = GcpPlugin::new(resolved.clone()).expect("valid GCP plugin");
    let config = resolved.to_plugin_config(5, m.permissions.clone());
    let available: BTreeSet<String> = [resolved.secret_ref.clone()].into_iter().collect();
    let fixture = CloudConformanceFixture {
        valid_config: config.clone(),
        preflight_context: PreflightContext {
            plugin_id: m.id.clone(),
            platform: PluginPlatform::Macos,
            expected_revision: 5,
            available_secrets: available,
            granted_permissions: m.permissions.clone(),
            config,
        },
        placement_request: PlacementRequest {
            request_id: "req-gcp-1".to_owned(),
            revision: 5,
            target_placement: "gcp".to_owned(),
            required_capabilities: ["cloud.provision".to_owned()].into_iter().collect(),
            secret_refs: vec![SecretRef::parse(&resolved.secret_ref).unwrap()],
            requested_permissions: m.permissions.clone(),
        },
        required_secret_refs: vec![SecretRef::parse(&resolved.secret_ref).unwrap()],
        secret_canary: "ya29.GCP_CANARY_TOKEN_987654".to_owned(),
    };

    let report = run_cloud_conformance(&mut plugin, &fixture);
    assert_conformance_passed(&report).expect("GCP conformance must pass");
    assert_eq!(report.results.len(), 8);
}

#[test]
fn resolves_central_config_and_profile_override_without_hardcoded_defaults() {
    let raw = r#"
schema_version = 1

[clouds.gcp]
enabled = true
project_id = "org-base-proj"
region = "us-west1"
zone = "us-west1-b"
connection = "tix-base-01"
secret_ref = "secret://clouds/gcp/base"

[clouds.gcp.profiles.gpu]
project_id = "org-gpu-proj"
region = "us-east4"
zone = "us-east4-a"
connection = "tix-gpu-02"
secret_ref = "secret://clouds/gcp/gpu"
"#;
    let resolved = resolve_central_config(Some(raw), None, &CliOverrides::default()).unwrap();
    let base = resolve_gcp_config(&resolved.config, None).unwrap();
    assert_eq!(base.project_id, "org-base-proj");
    assert_eq!(base.region, "us-west1");
    assert_eq!(base.zone.as_deref(), Some("us-west1-b"));

    let gpu = resolve_gcp_config(&resolved.config, Some("gpu")).unwrap();
    assert_eq!(gpu.project_id, "org-gpu-proj");
    assert_eq!(gpu.region, "us-east4");
    assert_eq!(gpu.zone.as_deref(), Some("us-east4-a"));
    assert_eq!(gpu.connection.as_deref(), Some("tix-gpu-02"));
    assert_eq!(gpu.secret_ref, "secret://clouds/gcp/gpu");

    // Enabled placeholder project fails closed in both config-core and plugin resolver.
    let placeholder_raw = r#"
schema_version = 1
[clouds.gcp]
enabled = true
project_id = "placeholder-project"
region = "us-central1"
secret_ref = "secret://clouds/gcp/default"
"#;
    let err =
        resolve_central_config(Some(placeholder_raw), None, &CliOverrides::default()).unwrap_err();
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == "placeholder_project_id")
    );
    let mut direct_cfg = tixology_config_core::model::CentralConfig::default();
    direct_cfg.clouds.gcp.enabled = true;
    direct_cfg.clouds.gcp.project_id = "placeholder-project".to_owned();
    assert_eq!(
        resolve_gcp_config(&direct_cfg, None).unwrap_err().code,
        "placeholder_gcp_project_id"
    );

    // Disallowed placement fails closed.
    let disallowed_raw = r#"
schema_version = 1
[placement]
default = "local"
allowed = ["local"]
[listeners.ci]
placement = "local"
"#;
    let d_cfg =
        resolve_central_config(Some(disallowed_raw), None, &CliOverrides::default()).unwrap();
    assert!(resolve_gcp_config(&d_cfg.config, None).is_err());
}

struct MockComputeTransport {
    project: String,
    image_id: String,
    image_name: String,
    last_insert_path: Option<String>,
}

impl ComputeTransport for MockComputeTransport {
    fn project(&self) -> &str {
        &self.project
    }

    fn get(&mut self, path: &str, _deadline: Instant) -> Option<Value> {
        if path == format!("global/images/{}", self.image_name) {
            return Some(json!({
                "id": self.image_id,
                "status": "READY",
                "diskSizeGb": "20",
                "selfLink": format!("https://compute.googleapis.com/compute/v1/projects/{}/global/images/{}", self.project, self.image_name)
            }));
        }
        None
    }

    fn insert(&mut self, path: &str, _body: &Value, _deadline: Instant) -> Option<Value> {
        self.last_insert_path = Some(path.to_owned());
        None
    }
}

#[test]
fn composes_agent_cloud_compute_session_and_validates_provider_evidence() {
    let resolved = sample_resolved();
    let params = GcpWorkloadParams {
        image_id: "1234567890".to_owned(),
        image_name: "tix-worker-img".to_owned(),
        subnetwork: "tix-subnet".to_owned(),
        public_debian_image: false,
        machines: BTreeMap::from([(2, "e2-standard-2".to_owned())]),
        extra_capabilities: BTreeSet::new(),
        unit_cost: 10,
        max_instance_cost: 100,
        max_total_cost: 200,
        max_concurrency: 2,
        provision_until_ms: 4_102_444_800_000,
        instance_expiry_ms: 4_102_448_400_000,
    };
    let transport = MockComputeTransport {
        project: resolved.project_id.clone(),
        image_id: params.image_id.clone(),
        image_name: params.image_name.clone(),
        last_insert_path: None,
    };
    let session = GcpComputeSession::new(&resolved, &params, transport).unwrap();
    assert_eq!(session.provider_name(), "gcp");

    let evidence = session.provider_evidence("4b891018", "ready");
    evidence.validate().expect("evidence must be secret-clean");
    // Session config_digest must reflect resolved config, not the static manifest hash.
    let different_cfg = GcpResolvedConfig {
        project_id: "tix-other-project".to_owned(),
        ..resolved.clone()
    };
    let other_session = GcpComputeSession::new(
        &different_cfg,
        &params,
        MockComputeTransport {
            project: different_cfg.project_id.clone(),
            image_id: params.image_id.clone(),
            image_name: params.image_name.clone(),
            last_insert_path: None,
        },
    )
    .unwrap();
    assert_ne!(
        evidence.config_digest,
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
        effect: Effect::Create { units: 2 },
        operation: "op-1".to_owned(),
        resource: None,
        inspection: None,
        now_ms: 1_700_000_000_000,
        timeout: Duration::from_secs(2),
    };
    assert!(!session.accepts(&bad_req));
}

#[test]
fn gcp_plugin_enforces_preflight_enablement_capabilities_and_wires_session() {
    use tixology_plugin_sdk::{CloudPlugin, TixPlugin};

    let m = manifest();
    let resolved = sample_resolved();
    let params = GcpWorkloadParams {
        image_id: "1234567890".to_owned(),
        image_name: "tix-worker-img".to_owned(),
        subnetwork: "tix-subnet".to_owned(),
        public_debian_image: false,
        machines: BTreeMap::from([(2, "e2-standard-2".to_owned())]),
        extra_capabilities: BTreeSet::new(),
        unit_cost: 10,
        max_instance_cost: 100,
        max_total_cost: 200,
        max_concurrency: 2,
        provision_until_ms: 4_102_444_800_000,
        instance_expiry_ms: 4_102_448_400_000,
    };
    let transport = MockComputeTransport {
        project: resolved.project_id.clone(),
        image_id: params.image_id.clone(),
        image_name: params.image_name.clone(),
        last_insert_path: None,
    };
    let plugin = GcpPlugin::with_session(resolved.clone(), params, transport).unwrap();
    let available: BTreeSet<String> = [resolved.secret_ref.clone()].into_iter().collect();
    let req = PlacementRequest {
        request_id: "req-sess-1".to_owned(),
        revision: 2,
        target_placement: "gcp".to_owned(),
        required_capabilities: ["cloud.provision".to_owned()].into_iter().collect(),
        secret_refs: vec![SecretRef::parse(&resolved.secret_ref).unwrap()],
        requested_permissions: m.permissions.clone(),
    };

    // Placement before preflight must fail closed.
    assert_eq!(
        plugin.resolve_placement(&req).unwrap_err().code,
        "preflight_required"
    );

    plugin
        .preflight(&PreflightContext {
            plugin_id: m.id.clone(),
            platform: PluginPlatform::Macos,
            expected_revision: 2,
            available_secrets: available.clone(),
            granted_permissions: m.permissions.clone(),
            config: resolved.to_plugin_config(2, m.permissions.clone()),
        })
        .unwrap();
    let spec = plugin.resolve_placement(&req).unwrap();
    assert_eq!(spec.provider_id, "gcp");
    let ev = plugin.provider_evidence("abc", "ready");
    assert!(ev.invocation_metadata.contains_key("definition_digest"));

    // Unknown capability must fail closed.
    let mut bad_cap = req.clone();
    bad_cap.required_capabilities = ["cloud.nonexistent".to_owned()].into_iter().collect();
    assert_eq!(
        plugin.resolve_placement(&bad_cap).unwrap_err().code,
        "unsupported_capability"
    );

    // Disabled GCP plugin must refuse placement AND apply_effect.
    let disabled = GcpResolvedConfig {
        enabled: false,
        project_id: "placeholder-project".to_owned(),
        ..resolved.clone()
    };
    let dis_plugin = GcpPlugin::new(disabled.clone()).unwrap();
    dis_plugin
        .preflight(&PreflightContext {
            plugin_id: m.id.clone(),
            platform: PluginPlatform::Macos,
            expected_revision: 1,
            available_secrets: available.clone(),
            granted_permissions: m.permissions.clone(),
            config: disabled.to_plugin_config(1, m.permissions.clone()),
        })
        .unwrap();
    let dis_req = PlacementRequest { revision: 1, ..req };
    assert_eq!(
        dis_plugin.resolve_placement(&dis_req).unwrap_err().code,
        "plugin_disabled"
    );

    let dummy_effect = EffectRequest {
        fence: Fence {
            project: "tixology".to_owned(),
            provider: "gcp".to_owned(),
            generation: 1,
            shortage: "s1".to_owned(),
            definition: [0; 32],
            token: [1; 32],
            host_key: "h1".to_owned(),
        },
        effect: Effect::Create { units: 2 },
        operation: "op-1".to_owned(),
        resource: None,
        inspection: None,
        now_ms: 1_700_000_000_000,
        timeout: Duration::from_secs(2),
    };
    assert_eq!(
        dis_plugin.apply_effect(&dummy_effect).unwrap_err().code,
        "plugin_disabled"
    );

    // Mismatched project config must block apply_effect too.
    let other_cfg = GcpResolvedConfig {
        project_id: "tix-other-proj".to_owned(),
        ..resolved.clone()
    };
    plugin
        .preflight(&PreflightContext {
            plugin_id: m.id.clone(),
            platform: PluginPlatform::Macos,
            expected_revision: 3,
            available_secrets: available,
            granted_permissions: m.permissions.clone(),
            config: other_cfg.to_plugin_config(3, m.permissions.clone()),
        })
        .unwrap();
    assert_eq!(
        plugin.apply_effect(&dummy_effect).unwrap_err().code,
        "gcp_session_config_mismatch"
    );

    // Stopped plugin must block apply_effect.
    let mut stopped_plugin = plugin;
    stopped_plugin.shutdown().unwrap();
    assert_eq!(
        stopped_plugin.apply_effect(&dummy_effect).unwrap_err().code,
        "plugin_stopped"
    );
}

#[test]
fn registry_validates_gcp_plugin_against_repository_central_config() {
    let mut registry = PluginRegistry::new();
    register_plugin(&mut registry).unwrap();

    let raw = std::fs::read_to_string(repo_root().join(".tixology/config.toml")).unwrap();
    let cfg = resolve_central_config(Some(&raw), None, &CliOverrides::default()).unwrap();
    let policy = StartupPolicy {
        platform: PluginPlatform::Macos,
        permission_ceiling: Default::default(),
        require_enabled_registered: false,
        available_secrets: Some(
            ["secret://clouds/gcp/default".to_owned()]
                .into_iter()
                .collect(),
        ),
    };
    let report = registry.validate_startup(&cfg.config, &policy).unwrap();
    assert!(report.valid);
    assert!(report.validated_plugins.contains(&"gcp".to_owned()));
}

#[test]
fn canary_config_requires_reviewed_dev_inputs() {
    use tixology_plugin_cloud_gcp::{
        GcpCanaryInputs, build_gcp_canary_plan, validate_gcp_canary_config,
    };
    let mut resolved = sample_resolved();
    resolved.project_id = "prj-np-devex-backstage-z3brs".into();
    let inputs = GcpCanaryInputs {
        subnetwork: Some("tix-dev-subnet".into()),
        image_digest: Some(format!("sha256:{}", "a".repeat(64))),
        image_id: Some("1234".into()),
        image_name: Some("reviewed-image".into()),
        provisioning_sa: Some(format!("tix-provisioner@{}.iam.gserviceaccount.com", resolved.project_id)),
        spending_cap_micros: Some(100),
        now_ms: Some(1_800_000_000_000),
        billing_export_table: Some("badal-sandbox-309813.gcp_billing_test.gcp_billing_export_resource_v1_01DEF7_F9833E_AD765A".into()),
        ..Default::default()
    };
    assert!(validate_gcp_canary_config(&resolved, &inputs).is_ok());
    let plan = build_gcp_canary_plan(&resolved, &inputs).unwrap();
    assert!(plan.definition_digest.is_some());
    assert_eq!(
        plan.definition_digest,
        build_gcp_canary_plan(&resolved, &inputs)
            .unwrap()
            .definition_digest
    );
    assert_eq!(plan.termination_time, "2027-01-15T08:05:00.000Z");
    assert_eq!(plan.instance_termination_action, "DELETE");
    assert!(plan.boot_disk_auto_delete && plan.no_public_ip && plan.no_service_accounts);
    let mut unpinned = inputs.clone();
    unpinned.image_id = None;
    let unpinned = build_gcp_canary_plan(&resolved, &unpinned).unwrap();
    assert!(unpinned.definition_digest.is_none() && unpinned.image_pin_required);
    assert_eq!(unpinned.plan_digest.len(), 64);
    assert_ne!(unpinned.plan_digest, plan.plan_digest);

    for (project, code) in [
        ("placeholder-project", "placeholder_gcp_project_id"),
        ("valid-placeholder-name", "placeholder_gcp_project_id"),
        ("prj-prod-foo", "prod_project_refused"),
        ("my-production-app", "prod_project_refused"),
        ("org-prd-1", "prod_project_refused"),
        ("prj-p-core", "prod_project_refused"),
    ] {
        let mut bad = resolved.clone();
        bad.project_id = project.into();
        assert_eq!(
            validate_gcp_canary_config(&bad, &inputs).unwrap_err().code,
            code
        );
    }
    for project in [
        "prj-prod1-core",
        "prodcore-app",
        "myprod-app",
        "prj-p1-core",
        "myprd-app",
    ] {
        let mut bad_target = resolved.clone();
        bad_target.project_id = project.into();
        let mut bad_account = inputs.clone();
        bad_account.provisioning_sa =
            Some(format!("tix-provisioner@{project}.iam.gserviceaccount.com"));
        for (target, canary_inputs, code) in [
            (&bad_target, &inputs, "prod_project_refused"),
            (&resolved, &bad_account, "prod_provisioning_sa_refused"),
        ] {
            assert_eq!(
                validate_gcp_canary_config(target, canary_inputs)
                    .unwrap_err()
                    .code,
                code,
                "{project}"
            );
        }
    }
    for (zone, code) in [
        (None, "missing_gcp_zone"),
        (Some("us-west1-a"), "invalid_gcp_zone"),
    ] {
        let mut bad = resolved.clone();
        bad.zone = zone.map(str::to_owned);
        assert_eq!(
            validate_gcp_canary_config(&bad, &inputs).unwrap_err().code,
            code
        );
    }
    let mut disabled = resolved.clone();
    disabled.enabled = false;
    assert_eq!(
        validate_gcp_canary_config(&disabled, &inputs)
            .unwrap_err()
            .code,
        "gcp_disabled"
    );

    macro_rules! rejects {
        ($field:ident, $value:expr, $code:literal) => {{
            let mut bad = inputs.clone();
            bad.$field = $value;
            assert_eq!(
                validate_gcp_canary_config(&resolved, &bad)
                    .unwrap_err()
                    .code,
                $code
            );
        }};
    }
    rejects!(subnetwork, None, "missing_gcp_subnetwork");
    rejects!(
        subnetwork,
        Some("../subnet".into()),
        "invalid_gcp_subnetwork"
    );
    rejects!(image_digest, None, "missing_image_digest");
    rejects!(
        image_digest,
        Some("sha256:placeholder".into()),
        "placeholder_image_digest"
    );
    rejects!(
        image_digest,
        Some(format!("sha256:{}", "A".repeat(64))),
        "invalid_image_digest"
    );
    rejects!(spending_cap_micros, None, "missing_spending_cap");
    rejects!(spending_cap_micros, Some(0), "missing_spending_cap");
    rejects!(max_total_cost_micros, Some(101), "spending_cap_exceeded");
    rejects!(provisioning_sa, None, "missing_provisioning_sa");
    for email in [
        "1234567890-compute@developer.gserviceaccount.com",
        "app@appspot.gserviceaccount.com",
        "foo@cloudservices.gserviceaccount.com",
    ] {
        rejects!(
            provisioning_sa,
            Some(email.into()),
            "default_provisioning_sa_refused"
        );
    }
    rejects!(
        provisioning_sa,
        Some("user@example.com".into()),
        "invalid_provisioning_sa"
    );
    rejects!(
        provisioning_sa,
        Some("runner@prj-p-core.iam.gserviceaccount.com".into()),
        "prod_provisioning_sa_refused"
    );
    rejects!(
        provisioning_sa,
        Some("prod-runner@dev-project.iam.gserviceaccount.com".into()),
        "prod_provisioning_sa_refused"
    );
    rejects!(
        billing_export_table,
        Some("wrong".into()),
        "invalid_billing_export_table"
    );
    rejects!(
        billing_export_table,
        Some("prj-prod-foo.data.table".into()),
        "prod_project_refused"
    );
}
