//! Pure JSON-in / JSON-out boundary enforcing the 64 KiB WASM ABI limit.
//!
//! Both `crates/cli` (via parity tests) and `crates/dashboard-web` (via
//! `wasm-bindgen`) call these functions so native and browser diagnostics match.

use serde::Serialize;

use crate::{
    CENTRAL_CONFIG_SCHEMA_JSON, MAX_WASM_PAYLOAD_BYTES,
    error::{ConfigDiagnostic, ConfigError},
    mappings::{validate_harness_mapping_json, validate_runtime_profiles_json},
    merge::resolve_central_config,
    model::CliOverrides,
    parse::parse_json_unique,
    placement::{LocalPlacementRequest, admit_local_placement},
    projection::project_resolved_config,
};

#[derive(Serialize)]
struct OkEnvelope<'a, T: Serialize> {
    ok: bool,
    data: &'a T,
    diagnostics: &'a [ConfigDiagnostic],
}

#[derive(Serialize)]
struct ErrEnvelope<'a> {
    ok: bool,
    error: &'a ConfigError,
}

fn check_input_size(input: &str) -> Result<(), ConfigError> {
    if input.len() > MAX_WASM_PAYLOAD_BYTES {
        return Err(ConfigError::new(
            "payload_too_large",
            format!(
                "input exceeds {MAX_WASM_PAYLOAD_BYTES} byte limit ({} bytes)",
                input.len()
            ),
        ));
    }
    Ok(())
}

fn ok_json<T: Serialize>(data: &T, diagnostics: &[ConfigDiagnostic]) -> String {
    let encoded = serde_json::to_string(&OkEnvelope {
        ok: true,
        data,
        diagnostics,
    })
    .unwrap_or_else(|err| err_json(&ConfigError::new("serialization_error", err.to_string())));
    if encoded.len() > MAX_WASM_PAYLOAD_BYTES {
        return err_json(&ConfigError::new(
            "payload_too_large",
            format!(
                "output exceeds {MAX_WASM_PAYLOAD_BYTES} byte limit ({} bytes)",
                encoded.len()
            ),
        ));
    }
    encoded
}

fn err_json(error: &ConfigError) -> String {
    serde_json::to_string(&ErrEnvelope { ok: false, error }).unwrap_or_else(|_| {
        r#"{"ok":false,"error":{"code":"serialization_error","message":"failed to encode error","diagnostics":[]}}"#
            .to_owned()
    })
}

fn parse_cli_overrides(cli_overrides_json: &str) -> Result<CliOverrides, ConfigError> {
    check_input_size(cli_overrides_json)?;
    let trimmed = cli_overrides_json.trim();
    if trimmed.is_empty() {
        return Ok(CliOverrides::default());
    }
    let value = parse_json_unique(trimmed)?;
    serde_json::from_value(value).map_err(|err| ConfigError::new("schema_error", err.to_string()))
}

pub fn validate_central_config_json(toml_input: &str) -> String {
    if let Err(err) = check_input_size(toml_input) {
        return err_json(&err);
    }
    match resolve_central_config(Some(toml_input), None, &CliOverrides::default()) {
        Ok(resolved) => {
            let projection = project_resolved_config(&resolved);
            ok_json(&projection, &resolved.diagnostics)
        }
        Err(err) => err_json(&err),
    }
}

pub fn resolve_central_config_json(
    repo_toml: &str,
    overlay_toml: &str,
    cli_overrides_json: &str,
) -> String {
    if let Err(err) = check_input_size(repo_toml)
        .and_then(|()| check_input_size(overlay_toml))
        .and_then(|()| check_input_size(cli_overrides_json))
    {
        return err_json(&err);
    }
    let total = repo_toml.len() + overlay_toml.len() + cli_overrides_json.len();
    if total > MAX_WASM_PAYLOAD_BYTES {
        return err_json(&ConfigError::new(
            "payload_too_large",
            format!("combined input exceeds {MAX_WASM_PAYLOAD_BYTES} byte limit ({total} bytes)"),
        ));
    }
    let overrides = match parse_cli_overrides(cli_overrides_json) {
        Ok(o) => o,
        Err(err) => return err_json(&err),
    };
    let repo_opt = (!repo_toml.trim().is_empty()).then_some(repo_toml);
    let overlay_opt = (!overlay_toml.trim().is_empty()).then_some(overlay_toml);
    match resolve_central_config(repo_opt, overlay_opt, &overrides) {
        Ok(resolved) => ok_json(&resolved, &resolved.diagnostics),
        Err(err) => err_json(&err),
    }
}

pub fn project_central_config_json(
    repo_toml: &str,
    overlay_toml: &str,
    cli_overrides_json: &str,
) -> String {
    if let Err(err) = check_input_size(repo_toml)
        .and_then(|()| check_input_size(overlay_toml))
        .and_then(|()| check_input_size(cli_overrides_json))
    {
        return err_json(&err);
    }
    let total = repo_toml.len() + overlay_toml.len() + cli_overrides_json.len();
    if total > MAX_WASM_PAYLOAD_BYTES {
        return err_json(&ConfigError::new(
            "payload_too_large",
            format!("combined input exceeds {MAX_WASM_PAYLOAD_BYTES} byte limit ({total} bytes)"),
        ));
    }
    let overrides = match parse_cli_overrides(cli_overrides_json) {
        Ok(o) => o,
        Err(err) => return err_json(&err),
    };
    let repo_opt = (!repo_toml.trim().is_empty()).then_some(repo_toml);
    let overlay_opt = (!overlay_toml.trim().is_empty()).then_some(overlay_toml);
    match resolve_central_config(repo_opt, overlay_opt, &overrides) {
        Ok(resolved) => {
            let projection = project_resolved_config(&resolved);
            ok_json(&projection, &resolved.diagnostics)
        }
        Err(err) => err_json(&err),
    }
}

pub fn validate_harness_mapping_json_envelope(json_input: &str) -> String {
    if let Err(err) = check_input_size(json_input) {
        return err_json(&err);
    }
    match validate_harness_mapping_json(json_input) {
        Ok(mapping) => ok_json(&mapping, &[]),
        Err(err) => err_json(&err),
    }
}

pub fn validate_runtime_profiles_json_envelope(json_input: &str) -> String {
    if let Err(err) = check_input_size(json_input) {
        return err_json(&err);
    }
    match validate_runtime_profiles_json(json_input) {
        Ok(profiles) => ok_json(&profiles, &[]),
        Err(err) => err_json(&err),
    }
}

pub fn admit_local_placement_json(request_json: &str) -> String {
    if let Err(err) = check_input_size(request_json) {
        return err_json(&err);
    }
    let value = match parse_json_unique(request_json) {
        Ok(v) => v,
        Err(err) => return err_json(&err),
    };
    let req: LocalPlacementRequest = match serde_json::from_value(value) {
        Ok(r) => r,
        Err(err) => return err_json(&ConfigError::new("schema_error", err.to_string())),
    };
    match admit_local_placement(&req.policy, &req.claim, req.now, req.active) {
        Ok(decision) => ok_json(&decision, &[]),
        Err(err) => err_json(&err),
    }
}

pub fn central_config_schema_json() -> String {
    CENTRAL_CONFIG_SCHEMA_JSON.to_owned()
}
