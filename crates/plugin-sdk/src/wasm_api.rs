//! Pure JSON-in / JSON-out boundary enforcing the 64 KiB WASM ABI limit.
//!
//! Both `crates/cli` (via parity tests) and `crates/dashboard-web` (via
//! `wasm-bindgen`) call these functions so native and browser diagnostics match.

use serde::{Deserialize, Serialize};
use tixology_config_core::{
    ConfigDiagnostic,
    error::sanitize_serde_error,
    model::CentralConfig,
    parse::parse_json_unique,
    validate::{has_errors, validate_central_config},
};

use crate::{
    MAX_WASM_PAYLOAD_BYTES, PLUGIN_MANIFEST_SCHEMA_JSON,
    error::{PluginError, PluginErrorKind},
    manifest::{manifest_digest_sha256, parse_manifest_json, parse_manifest_toml},
    registry::{PluginRegistration, PluginRegistry, StartupPolicy},
};

pub const MAX_WASM_DIAGNOSTICS: usize = 64;

#[derive(Serialize)]
struct OkEnvelope<'a, T: Serialize> {
    ok: bool,
    data: &'a T,
    diagnostics: &'a [ConfigDiagnostic],
}

#[derive(Serialize)]
struct ErrEnvelope<'a> {
    ok: bool,
    error: &'a PluginError,
}

#[derive(Serialize)]
struct ValidatedManifestPayload<'a> {
    manifest: &'a crate::manifest::PluginManifest,
    digest_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StartupRequest {
    registrations: Vec<PluginRegistration>,
    central_config: CentralConfig,
    policy: StartupPolicy,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProjectRegistryRequest {
    registrations: Vec<PluginRegistration>,
}

fn check_input_size(input: &str) -> Result<(), PluginError> {
    if input.len() > MAX_WASM_PAYLOAD_BYTES {
        return Err(PluginError::new(
            PluginErrorKind::PayloadTooLarge,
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
    .unwrap_or_else(|_| {
        err_json(&PluginError::new(
            PluginErrorKind::InvalidConfig,
            "serialization_error",
            "failed to encode response",
        ))
    });
    if encoded.len() > MAX_WASM_PAYLOAD_BYTES {
        return err_json(&PluginError::new(
            PluginErrorKind::PayloadTooLarge,
            "payload_too_large",
            format!(
                "output exceeds {MAX_WASM_PAYLOAD_BYTES} byte limit ({} bytes)",
                encoded.len()
            ),
        ));
    }
    encoded
}

fn truncation_diagnostic(kept: usize, total: usize) -> ConfigDiagnostic {
    ConfigDiagnostic::warning(
        "diagnostics_truncated",
        "",
        format!("diagnostics truncated: showing {kept} of {total} entries"),
    )
}

fn encode_err_envelope(error: &PluginError) -> Option<String> {
    serde_json::to_string(&ErrEnvelope { ok: false, error }).ok()
}

fn err_json(error: &PluginError) -> String {
    const FALLBACK: &str = r#"{"ok":false,"error":{"code":"payload_too_large","kind":"payload_too_large","retryable":false,"message":"error output exceeded 65536 byte limit","diagnostics":[]}}"#;
    let total = error.diagnostics.len();
    let initial_keep = if total > MAX_WASM_DIAGNOSTICS {
        MAX_WASM_DIAGNOSTICS - 1
    } else {
        total
    };

    let build_bounded = |keep: usize, truncated: bool| -> PluginError {
        let mut diagnostics = error.diagnostics[..keep].to_vec();
        if truncated {
            diagnostics.push(truncation_diagnostic(keep, total));
        }
        PluginError {
            code: error.code.clone(),
            kind: error.kind,
            retryable: error.retryable,
            message: error.message.clone(),
            diagnostics,
        }
    };

    let needs_truncation = total > MAX_WASM_DIAGNOSTICS;
    let mut keep = initial_keep;
    loop {
        let truncated = needs_truncation || keep < total;
        let candidate = build_bounded(keep, truncated);
        if let Some(encoded) = encode_err_envelope(&candidate)
            && encoded.len() <= MAX_WASM_PAYLOAD_BYTES
        {
            return encoded;
        }
        if keep == 0 {
            let max_msg_bytes = 256;
            let mut end = error.message.len().min(max_msg_bytes);
            while end > 0 && !error.message.is_char_boundary(end) {
                end -= 1;
            }
            let mut truncated_msg = error.message[..end].to_owned();
            if end < error.message.len() {
                truncated_msg.push_str(" (truncated)");
            }
            let fallback_err = PluginError {
                code: error.code.clone(),
                kind: error.kind,
                retryable: error.retryable,
                message: truncated_msg,
                diagnostics: if total > 0 {
                    vec![truncation_diagnostic(0, total)]
                } else {
                    Vec::new()
                },
            };
            if let Some(encoded) = encode_err_envelope(&fallback_err)
                && encoded.len() <= MAX_WASM_PAYLOAD_BYTES
            {
                return encoded;
            }
            return FALLBACK.to_owned();
        }
        keep = keep.saturating_sub(1).min(keep / 2);
    }
}

pub fn validate_plugin_manifest_toml_json(toml_input: &str) -> String {
    if let Err(err) = check_input_size(toml_input) {
        return err_json(&err);
    }
    match parse_manifest_toml(toml_input) {
        Ok(manifest) => {
            let payload = ValidatedManifestPayload {
                digest_sha256: manifest_digest_sha256(&manifest),
                manifest: &manifest,
            };
            ok_json(&payload, &[])
        }
        Err(err) => err_json(&err),
    }
}

pub fn validate_plugin_manifest_json_envelope(json_input: &str) -> String {
    if let Err(err) = check_input_size(json_input) {
        return err_json(&err);
    }
    match parse_manifest_json(json_input) {
        Ok(manifest) => {
            let payload = ValidatedManifestPayload {
                digest_sha256: manifest_digest_sha256(&manifest),
                manifest: &manifest,
            };
            ok_json(&payload, &[])
        }
        Err(err) => err_json(&err),
    }
}

pub fn validate_plugin_registry_startup_json(request_json: &str) -> String {
    if let Err(err) = check_input_size(request_json) {
        return err_json(&err);
    }
    let value = match parse_json_unique(request_json) {
        Ok(v) => v,
        Err(err) => return err_json(&PluginError::from(err)),
    };
    let req: StartupRequest = match serde_json::from_value(value) {
        Ok(r) => r,
        Err(err) => {
            return err_json(&PluginError::new(
                PluginErrorKind::InvalidManifest,
                "schema_error",
                sanitize_serde_error(&err),
            ));
        }
    };
    let central_diags = validate_central_config(&req.central_config);
    if has_errors(&central_diags) {
        return err_json(&PluginError::with_diagnostics(
            PluginErrorKind::InvalidConfig,
            "invalid_central_config",
            "central configuration failed validation",
            central_diags,
        ));
    }
    let mut registry = PluginRegistry::new();
    for reg in req.registrations {
        if let Err(err) = registry.register(reg.manifest, reg.plugin_schema) {
            return err_json(&err);
        }
    }
    match registry.validate_startup(&req.central_config, &req.policy) {
        Ok(report) => ok_json(&report, &report.diagnostics),
        Err(err) => err_json(&err),
    }
}

pub fn project_plugin_registry_json(request_json: &str) -> String {
    if let Err(err) = check_input_size(request_json) {
        return err_json(&err);
    }
    let value = match parse_json_unique(request_json) {
        Ok(v) => v,
        Err(err) => return err_json(&PluginError::from(err)),
    };
    let req: ProjectRegistryRequest = match serde_json::from_value(value) {
        Ok(r) => r,
        Err(err) => {
            return err_json(&PluginError::new(
                PluginErrorKind::InvalidManifest,
                "schema_error",
                sanitize_serde_error(&err),
            ));
        }
    };
    let mut registry = PluginRegistry::new();
    for reg in req.registrations {
        if let Err(err) = registry.register(reg.manifest, reg.plugin_schema) {
            return err_json(&err);
        }
    }
    let projection = registry.projection();
    ok_json(&projection, &[])
}

pub fn plugin_manifest_schema_json() -> String {
    PLUGIN_MANIFEST_SCHEMA_JSON.to_owned()
}
