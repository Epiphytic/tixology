use std::path::Path;

use serde_json::Value;
use tixology_config_core::{
    CENTRAL_CONFIG_SCHEMA_JSON, CliOverrides, MAX_WASM_PAYLOAD_BYTES,
    mappings::{validate_harness_mapping_json, validate_runtime_profiles_json},
    merge::resolve_central_config,
    projection::project_resolved_config,
    wasm_api::{
        admit_local_placement_json, central_config_schema_json, project_central_config_json,
        resolve_central_config_json, validate_central_config_json,
        validate_harness_mapping_json_envelope, validate_runtime_profiles_json_envelope,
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
fn native_and_wasm_envelope_parity_for_valid_and_merged_configs() {
    let repo_toml = std::fs::read_to_string(repo_root().join(".tixology/config.toml")).unwrap();
    let overlay_toml = "[agents]\ndefault_count = 2\n[listeners.review]\nharness = \"agy\"\n";
    let cli_json = r#"{"review_mode":"manual","placement":"local"}"#;
    let cli: CliOverrides = serde_json::from_str(cli_json).unwrap();

    let native_resolved =
        resolve_central_config(Some(&repo_toml), Some(overlay_toml), &cli).unwrap();
    let native_proj = project_resolved_config(&native_resolved);

    let wasm_resolved: Value = serde_json::from_str(&resolve_central_config_json(
        &repo_toml,
        overlay_toml,
        cli_json,
    ))
    .unwrap();
    assert_eq!(wasm_resolved["ok"], true);
    assert_eq!(
        wasm_resolved["data"],
        serde_json::to_value(&native_resolved).unwrap()
    );

    let wasm_proj: Value = serde_json::from_str(&project_central_config_json(
        &repo_toml,
        overlay_toml,
        cli_json,
    ))
    .unwrap();
    assert_eq!(wasm_proj["ok"], true);
    assert_eq!(
        wasm_proj["data"],
        serde_json::to_value(&native_proj).unwrap()
    );

    let wasm_val: Value = serde_json::from_str(&validate_central_config_json(&repo_toml)).unwrap();
    assert_eq!(wasm_val["ok"], true);
    assert_eq!(wasm_val["data"]["schema_version"], 1);
}

#[test]
fn native_and_wasm_envelope_parity_for_errors_and_payload_limits() {
    let bad_toml = r#"
schema_version = 1
[agents]
default_count = 99
max_count = 4
[clouds.gcp]
enabled = true
project_id = "placeholder-project"
region = "us-central1"
secret_ref = "sk-bad-inline"
"#;
    let native_err =
        resolve_central_config(Some(bad_toml), None, &CliOverrides::default()).unwrap_err();
    let wasm_err: Value = serde_json::from_str(&validate_central_config_json(bad_toml)).unwrap();
    assert_eq!(wasm_err["ok"], false);
    assert_eq!(
        wasm_err["error"],
        serde_json::to_value(&native_err).unwrap()
    );

    let oversized = "x".repeat(MAX_WASM_PAYLOAD_BYTES + 1);
    let too_big: Value = serde_json::from_str(&validate_central_config_json(&oversized)).unwrap();
    assert_eq!(too_big["ok"], false);
    assert_eq!(too_big["error"]["code"], "payload_too_large");

    let half = "a".repeat((MAX_WASM_PAYLOAD_BYTES / 2) + 10);
    let combined_big: Value =
        serde_json::from_str(&resolve_central_config_json(&half, &half, "")).unwrap();
    assert_eq!(combined_big["ok"], false);
    assert_eq!(combined_big["error"]["code"], "payload_too_large");
}

#[test]
fn wasm_envelope_parity_for_mappings_profiles_placement_and_schema() {
    let root = repo_root();
    let claude_raw =
        std::fs::read_to_string(root.join("schemas/harness-mappings/v1/claude.json")).unwrap();
    let native_mapping = validate_harness_mapping_json(&claude_raw).unwrap();
    let wasm_mapping: Value =
        serde_json::from_str(&validate_harness_mapping_json_envelope(&claude_raw)).unwrap();
    assert_eq!(wasm_mapping["ok"], true);
    assert_eq!(
        wasm_mapping["data"],
        serde_json::to_value(&native_mapping).unwrap()
    );

    let profiles_raw =
        std::fs::read_to_string(root.join("schemas/profiles/v1/runtime-profiles.json")).unwrap();
    let native_profiles = validate_runtime_profiles_json(&profiles_raw).unwrap();
    let wasm_profiles: Value =
        serde_json::from_str(&validate_runtime_profiles_json_envelope(&profiles_raw)).unwrap();
    assert_eq!(wasm_profiles["ok"], true);
    assert_eq!(
        wasm_profiles["data"],
        serde_json::to_value(&native_profiles).unwrap()
    );

    let req = r#"{
        "policy": {"user":"u","tenant":"t","task":"k","generation":"g","provider":"claude","model":"m","host":"local","expires":100,"capacity":2},
        "claim": {"user":"u","tenant":"t","task":"k","generation":"g","provider":"claude","model":"m","host":"local","expires":100},
        "now": 50,
        "active": 0
    }"#;
    let decision: Value = serde_json::from_str(&admit_local_placement_json(req)).unwrap();
    assert_eq!(decision["ok"], true);
    assert_eq!(decision["data"]["placement"], "local");

    assert_eq!(central_config_schema_json(), CENTRAL_CONFIG_SCHEMA_JSON);
}

#[test]
fn wasm_error_output_capped_at_64_kib() {
    let mut ids = Vec::new();
    let prefix = "schema_version = 1\n[plugins]\nenabled = [\n";
    let suffix = "\n]\n";
    let mut approx_len = prefix.len() + suffix.len();
    let mut i = 0usize;
    while approx_len < MAX_WASM_PAYLOAD_BYTES - 100 {
        let entry = format!("\"INVALID_{i:05}\",");
        approx_len += entry.len();
        ids.push(entry);
        i += 1;
    }
    let toml = format!("{prefix}{}{suffix}", ids.join(""));
    assert!(toml.len() <= MAX_WASM_PAYLOAD_BYTES);

    let out = validate_central_config_json(&toml);
    assert!(
        out.len() <= MAX_WASM_PAYLOAD_BYTES,
        "WASM error output exceeded 64 KiB: {} bytes",
        out.len()
    );
    let parsed: Value = serde_json::from_str(&out).expect("output must be valid JSON");
    assert_eq!(parsed["ok"], false);
    let diags = parsed["error"]["diagnostics"].as_array().unwrap();
    assert!(
        diags.iter().any(|d| d["code"] == "diagnostics_truncated"),
        "expected diagnostics_truncated entry"
    );
}

#[test]
fn wasm_validate_emits_warning_for_unresolved_preset_without_externals() {
    let base = include_str!("../../../.tixology/config.toml");
    let toml = format!(
        "{base}\n[agents.profiles.worker]\nharness = \"codex\"\nmodel = \"gpt-5\"\norchestrator = \"local\"\nplacement = \"local\"\npreset = \"typo\"\ncloud_profile = \"typo\"\nsandbox_profile = \"typo\"\n"
    );
    let out = validate_central_config_json(&toml);
    let parsed: Value = serde_json::from_str(&out).expect("output must be valid JSON");
    assert_eq!(parsed["ok"], true, "{out}");
    let diags = parsed["diagnostics"].as_array().expect("diagnostics array");
    for code in [
        "unknown_preset",
        "unknown_cloud_profile",
        "unknown_sandbox_profile",
    ] {
        assert!(
            diags
                .iter()
                .any(|d| d["code"] == code && d["severity"] == "warning"),
            "expected warning-level {code} diagnostic, got: {diags:?}"
        );
    }

    // Preset typo with NO inline presets at all must also emit a warning.
    let no_inline_presets = r#"schema_version = 1
[agents]
default_harness = "codex"
default_count = 1
max_count = 4
[agents.profiles.worker]
harness = "codex"
model = "gpt-5"
orchestrator = "local"
placement = "local"
preset = "typo"
"#;
    let out2 = validate_central_config_json(no_inline_presets);
    let parsed2: Value = serde_json::from_str(&out2).expect("valid json");
    assert_eq!(parsed2["ok"], true, "{out2}");
    let diags2 = parsed2["diagnostics"].as_array().expect("diagnostics");
    assert!(
        diags2
            .iter()
            .any(|d| d["code"] == "unknown_preset" && d["severity"] == "warning"),
        "expected warning-level unknown_preset with no inline presets, got: {diags2:?}"
    );
}
