use std::path::Path;

use serde_json::{Value, json};
use tixology_config_core::{CliOverrides, merge::resolve_central_config};
use tixology_plugin_sdk::{
    MAX_WASM_PAYLOAD_BYTES, PLUGIN_MANIFEST_SCHEMA_JSON, PluginPlatform, PluginRegistry,
    StartupPolicy, manifest_digest_sha256, parse_manifest_json, parse_manifest_toml,
    wasm_api::{
        plugin_manifest_schema_json, project_plugin_registry_json,
        validate_plugin_manifest_json_envelope, validate_plugin_manifest_toml_json,
        validate_plugin_registry_startup_json,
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
fn native_and_wasm_envelope_parity_for_manifests_and_schema() {
    let raw_toml =
        std::fs::read_to_string(repo_root().join("plugins/_template/plugin.toml")).unwrap();
    let native = parse_manifest_toml(&raw_toml).unwrap();
    let wasm_toml: Value =
        serde_json::from_str(&validate_plugin_manifest_toml_json(&raw_toml)).unwrap();
    assert_eq!(wasm_toml["ok"], true);
    assert_eq!(
        wasm_toml["data"]["manifest"],
        serde_json::to_value(&native).unwrap()
    );
    assert_eq!(
        wasm_toml["data"]["digest_sha256"],
        manifest_digest_sha256(&native)
    );

    let raw_json = serde_json::to_string(&native).unwrap();
    let native_from_json = parse_manifest_json(&raw_json).unwrap();
    let wasm_json: Value =
        serde_json::from_str(&validate_plugin_manifest_json_envelope(&raw_json)).unwrap();
    assert_eq!(wasm_json["ok"], true);
    assert_eq!(
        wasm_json["data"]["manifest"],
        serde_json::to_value(&native_from_json).unwrap()
    );

    assert_eq!(plugin_manifest_schema_json(), PLUGIN_MANIFEST_SCHEMA_JSON);
}

#[test]
fn wasm_startup_validation_parity() {
    let raw_toml =
        std::fs::read_to_string(repo_root().join("plugins/_template/plugin.toml")).unwrap();
    let manifest = parse_manifest_toml(&raw_toml).unwrap();
    let central_config = resolve_central_config(
        Some(
            r#"
schema_version = 1
[plugins]
enabled = ["example-plugin"]
[plugins.settings.example-plugin]
mode = "demo"
"#,
        ),
        None,
        &CliOverrides::default(),
    )
    .unwrap()
    .config;
    let policy = StartupPolicy {
        platform: PluginPlatform::Macos,
        permission_ceiling: Default::default(),
        require_enabled_registered: true,
        available_secrets: None,
    };
    let raw_schema =
        std::fs::read_to_string(repo_root().join("plugins/_template/schema.json")).unwrap();
    let plugin_schema: Value = serde_json::from_str(&raw_schema).unwrap();
    let req = json!({
        "registrations": [{ "manifest": manifest, "plugin_schema": plugin_schema }],
        "central_config": central_config,
        "policy": policy,
    });
    let out: Value =
        serde_json::from_str(&validate_plugin_registry_startup_json(&req.to_string())).unwrap();
    assert_eq!(out["ok"], true, "{out}");
    assert_eq!(out["data"]["valid"], true);
    assert_eq!(out["data"]["validated_plugins"], json!(["example-plugin"]));
}

#[test]
fn wasm_enforces_64_kib_cap_truncates_diagnostics_and_redacts_secrets() {
    let oversized = "x".repeat(MAX_WASM_PAYLOAD_BYTES + 1);
    let too_big: Value =
        serde_json::from_str(&validate_plugin_manifest_toml_json(&oversized)).unwrap();
    assert_eq!(too_big["ok"], false);
    assert_eq!(too_big["error"]["code"], "payload_too_large");

    // Generate > 64 validation errors in a single <= 64 KiB manifest.
    let mut caps = Vec::new();
    for i in 0..80 {
        caps.push(format!("\"BAD_{i:02}\""));
    }
    let bad_manifest = json!({
        "schema_version": 99,
        "id": "demo",
        "kind": "harness",
        "version": "not-semver",
        "display_name": "sk-secret-value-never-echo-12345",
        "description": "bad",
        "entrypoint": { "crate": "c", "symbol": "s", "execution_mode": "in_process" },
        "platforms": ["macos"],
        "capabilities": caps.iter().map(|c| c.trim_matches('"')).collect::<Vec<_>>(),
        "permissions": {
            "filesystem": "none",
            "network": "none",
            "process_exec": false,
            "env_read": [],
            "secret_scopes": []
        },
        "config": {
            "section": "plugins.settings.demo",
            "required_keys": [],
            "optional_keys": [],
            "secret_refs": []
        },
        "lifecycle": {
            "preflight_timeout_seconds": 10,
            "shutdown_timeout_seconds": 10,
            "supports_replay_idempotency": true,
            "supports_health_check": true
        }
    });
    let raw = bad_manifest.to_string();
    assert!(raw.len() <= MAX_WASM_PAYLOAD_BYTES);

    let out = validate_plugin_manifest_json_envelope(&raw);
    assert!(
        out.len() <= MAX_WASM_PAYLOAD_BYTES,
        "WASM error exceeded 64 KiB: {} bytes",
        out.len()
    );
    assert!(!out.contains("sk-secret-value-never-echo-12345"));
    let parsed: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(parsed["ok"], false);
    let diags = parsed["error"]["diagnostics"].as_array().unwrap();
    assert!(diags.len() <= 64);
    assert!(
        diags.iter().any(|d| d["code"] == "diagnostics_truncated"),
        "expected diagnostics_truncated warning, got {diags:?}"
    );
}

#[test]
fn b4_wasm_startup_validates_central_config_and_never_echoes_canaries() {
    let ghp_canary = "ghp_CANARY_WASM_STARTUP_11111";
    let sk_canary = "sk-CANARYWASMSTARTUP22222";
    let raw_toml =
        std::fs::read_to_string(repo_root().join("plugins/_template/plugin.toml")).unwrap();
    let manifest = parse_manifest_toml(&raw_toml).unwrap();
    let policy = StartupPolicy {
        platform: PluginPlatform::Macos,
        permission_ceiling: Default::default(),
        require_enabled_registered: true,
        available_secrets: None,
    };

    // Invalid central config (invalid harness + secret-shaped plugin id & setting key) must fail closed without echoing.
    let req = json!({
        "registrations": [{ "manifest": manifest, "plugin_schema": null }],
        "central_config": {
            "schema_version": 1,
            "agents": {
                "default_harness": "bogus-harness",
                "default_orchestrator": "local",
                "default_count": 1,
                "max_count": 4
            },
            "placement": {
                "default": "local",
                "allowed": ["local"],
                "local_allowed_providers": ["codex"]
            },
            "clouds": {
                "gcp": {
                    "enabled": false,
                    "project_id": "placeholder-project",
                    "region": "us-central1",
                    "secret_ref": "secret://clouds/gcp/token"
                },
                "cloudflare": {
                    "enabled": false,
                    "account_ref": "secret://clouds/cf/account"
                }
            },
            "sandboxes": {
                "devcontainer": { "image_digest": "sha256:placeholder" },
                "localvm": { "profile": "default" },
                "kubernetes": { "namespace": "default" }
            },
            "listeners": {
                "ci": {
                    "enabled": false,
                    "max_slots": 1,
                    "placement": "local"
                },
                "review": {
                    "enabled": false,
                    "harness": "claude",
                    "mode": "auto",
                    "placement": "local",
                    "signer_ref": "secret://listeners/review/signer"
                }
            },
            "plugins": {
                "enabled": [ghp_canary, sk_canary],
                "settings": {
                    "example-plugin": {
                        "mode": "demo",
                        ghp_canary: "val",
                        sk_canary: "val"
                    }
                }
            }
        },
        "policy": policy,
    });
    let out_raw = validate_plugin_registry_startup_json(&req.to_string());
    assert!(
        !out_raw.contains(ghp_canary),
        "ghp canary leaked: {out_raw}"
    );
    assert!(!out_raw.contains(sk_canary), "sk canary leaked: {out_raw}");
    let out: Value = serde_json::from_str(&out_raw).unwrap();
    assert_eq!(out["ok"], false, "{out}");
    assert!(
        out["error"]["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "invalid_harness"),
        "expected central config validation error invalid_harness, got {out}"
    );
}

#[test]
fn wasm_registry_projection_parity_and_limits() {
    let raw_toml =
        std::fs::read_to_string(repo_root().join("plugins/_template/plugin.toml")).unwrap();
    let manifest = parse_manifest_toml(&raw_toml).unwrap();
    let raw_schema =
        std::fs::read_to_string(repo_root().join("plugins/_template/schema.json")).unwrap();
    let plugin_schema: Value = serde_json::from_str(&raw_schema).unwrap();

    let mut registry = PluginRegistry::new();
    registry
        .register(manifest.clone(), Some(plugin_schema.clone()))
        .unwrap();
    let expected = serde_json::to_value(registry.projection()).unwrap();

    let req = json!({
        "registrations": [{ "manifest": manifest, "plugin_schema": plugin_schema }],
    });
    let out: Value = serde_json::from_str(&project_plugin_registry_json(&req.to_string())).unwrap();
    assert_eq!(out["ok"], true, "{out}");
    assert_eq!(out["data"], expected);

    let oversized = "x".repeat(MAX_WASM_PAYLOAD_BYTES + 1);
    let too_big: Value = serde_json::from_str(&project_plugin_registry_json(&oversized)).unwrap();
    assert_eq!(too_big["ok"], false);
    assert_eq!(too_big["error"]["code"], "payload_too_large");

    let missing_schema = json!({
        "registrations": [{ "manifest": manifest, "plugin_schema": null }],
    });
    let missing_out: Value =
        serde_json::from_str(&project_plugin_registry_json(&missing_schema.to_string())).unwrap();
    assert_eq!(missing_out["ok"], false, "{missing_out}");
    assert_eq!(missing_out["error"]["code"], "missing_plugin_schema");

    let duplicate = json!({
        "registrations": [
            { "manifest": manifest, "plugin_schema": plugin_schema },
            { "manifest": manifest, "plugin_schema": plugin_schema }
        ],
    });
    let dup_out: Value =
        serde_json::from_str(&project_plugin_registry_json(&duplicate.to_string())).unwrap();
    assert_eq!(dup_out["ok"], false, "{dup_out}");
    assert_eq!(dup_out["error"]["code"], "duplicate_plugin_id");

    let canary = "sk-CANARY_PROJECT_UNKNOWN_FIELD_99999";
    let unknown_field = json!({
        "registrations": [],
        canary: true,
    });
    let unknown_raw = project_plugin_registry_json(&unknown_field.to_string());
    assert!(
        !unknown_raw.contains(canary),
        "secret canary leaked: {unknown_raw}"
    );
    let unknown_out: Value = serde_json::from_str(&unknown_raw).unwrap();
    assert_eq!(unknown_out["ok"], false, "{unknown_out}");
    assert_eq!(unknown_out["error"]["code"], "schema_error");
}
