//! Manifest and plugin configuration validation matching
//! `schemas/plugin-manifest/v1/schema.json` with secret hygiene reuse.

use std::collections::BTreeSet;

use serde_json::Value;
use tixology_config_core::{
    ConfigDiagnostic,
    validate::{
        check_secret_hygiene_entry, check_secret_hygiene_string, contains_inline_secret,
        is_valid_plugin_id, validate_secret_ref,
    },
};

use crate::{
    SUPPORTED_MANIFEST_SCHEMA_VERSION,
    manifest::{PluginKind, PluginManifest, PluginPermissions},
    traits::PluginConfig,
};

pub const VALID_CONFIG_ROOTS: &[&str] = &[
    "agents",
    "placement",
    "clouds",
    "sandboxes",
    "listeners",
    "plugins",
    "pool",
    "search",
];

const SECRET_REF_ERR_MSG: &str =
    "secret reference field must match secret://<segment>(/<segment>)*";

pub fn is_valid_semver(version: &str) -> bool {
    if version.len() < 5 || version.len() > 64 {
        return false;
    }
    let (without_build, build) = match version.split_once('+') {
        Some((main, b)) => (main, Some(b)),
        None => (version, None),
    };
    let (core, pre) = match without_build.split_once('-') {
        Some((main, p)) => (main, Some(p)),
        None => (without_build, None),
    };
    let mut parts = core.split('.');
    let (Some(major), Some(minor), Some(patch), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let is_num_part = |s: &str| {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        s == "0" || !s.starts_with('0')
    };
    if !is_num_part(major) || !is_num_part(minor) || !is_num_part(patch) {
        return false;
    }
    let is_ident = |s: &str| {
        !s.is_empty()
            && s.split('.').all(|seg| {
                !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
    };
    if let Some(p) = pre
        && !is_ident(p)
    {
        return false;
    }
    if let Some(b) = build
        && !is_ident(b)
    {
        return false;
    }
    true
}

pub fn is_valid_capability_id(cap: &str) -> bool {
    let bytes = cap.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_lowercase()
        && bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'.' | b'_' | b'-')
        })
}

pub fn is_safe_relative_path(path: &str) -> bool {
    if path.is_empty() || path.len() > 128 {
        return false;
    }
    if path.starts_with('/') || path.contains('\\') || path.contains(':') || path.contains('\0') {
        return false;
    }
    path.split('/').all(|seg| {
        !seg.is_empty()
            && seg != "."
            && seg != ".."
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    })
}

fn is_valid_crate_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'.' | b'_' | b'-'))
}

fn is_valid_env_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_uppercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
}

fn is_valid_config_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && bytes[0].is_ascii_lowercase()
        && !path.contains("..")
        && !path.ends_with('.')
        && bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'_' | b'.' | b'-')
        })
}

fn is_valid_ontology_capability(iri: &str) -> bool {
    let Some(rest) = iri.strip_prefix("tx:") else {
        return false;
    };
    let bytes = rest.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && bytes[0].is_ascii_alphabetic()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'-'))
}

fn capability_namespace_rules(kind: PluginKind) -> (&'static str, &'static [&'static str]) {
    match kind {
        PluginKind::Harness => (
            "harness.",
            &["harness.", "lifecycle.", "preflight.", "telemetry."],
        ),
        PluginKind::Cloud => (
            "cloud.",
            &[
                "cloud.",
                "placement.",
                "lifecycle.",
                "preflight.",
                "telemetry.",
            ],
        ),
        PluginKind::Sandbox => (
            "sandbox.",
            &["sandbox.", "lifecycle.", "preflight.", "telemetry."],
        ),
        PluginKind::Bridge => (
            "bridge.",
            &["bridge.", "lifecycle.", "preflight.", "telemetry."],
        ),
    }
}

fn check_bounded_text(path: &str, value: &str, max_len: usize, out: &mut Vec<ConfigDiagnostic>) {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        out.push(ConfigDiagnostic::error(
            "empty_field",
            path,
            "field must not be empty",
        ));
    } else if value.chars().count() > max_len {
        out.push(ConfigDiagnostic::error(
            "field_too_long",
            path,
            format!("field exceeds maximum length of {max_len} characters"),
        ));
    }
    check_secret_hygiene_string(path, value, out);
}

fn check_optional_safe_path(path: &str, value: &Option<String>, out: &mut Vec<ConfigDiagnostic>) {
    if let Some(rel) = value {
        if !is_safe_relative_path(rel) {
            out.push(ConfigDiagnostic::error(
                "invalid_relative_path",
                path,
                "path must be a safe relative path without traversal, backslashes, or colons",
            ));
        }
        check_secret_hygiene_string(path, rel, out);
    }
}

pub(crate) fn check_all_secret_refs_in_scope(
    path: &str,
    value: &Value,
    declared_scopes: &[String],
    ceiling_allows: &dyn Fn(&str) -> bool,
    out: &mut Vec<ConfigDiagnostic>,
) {
    match value {
        Value::String(s) => {
            if s.starts_with("secret://")
                && (!declared_scopes
                    .iter()
                    .any(|scope| secret_ref_within_scope(s, scope))
                    || !ceiling_allows(s))
            {
                out.push(ConfigDiagnostic::error(
                    "permission_denied",
                    path,
                    "secret reference is outside declared or permitted secret scopes",
                ));
            }
        }
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                check_all_secret_refs_in_scope(
                    &format!("{path}[{idx}]"),
                    item,
                    declared_scopes,
                    ceiling_allows,
                    out,
                );
            }
        }
        Value::Object(map) => {
            for (idx, (k, v)) in map.iter().enumerate() {
                let safe_k = if contains_inline_secret(k) || !is_valid_config_path(k) {
                    format!("<redacted[{idx}]>")
                } else {
                    k.clone()
                };
                check_all_secret_refs_in_scope(
                    &format!("{path}.{safe_k}"),
                    v,
                    declared_scopes,
                    ceiling_allows,
                    out,
                );
            }
        }
        _ => {}
    }
}

/// Returns `true` iff `secret_ref` is a valid `secret://` reference equal to
/// `scope` or nested strictly beneath `scope` on a `/` segment boundary.
pub fn secret_ref_within_scope(secret_ref: &str, scope: &str) -> bool {
    if !validate_secret_ref(secret_ref) || !validate_secret_ref(scope) {
        return false;
    }
    secret_ref == scope
        || secret_ref
            .strip_prefix(scope)
            .is_some_and(|rest| rest.starts_with('/'))
}

pub fn permissions_within(requested: &PluginPermissions, ceiling: &PluginPermissions) -> bool {
    if requested.filesystem > ceiling.filesystem {
        return false;
    }
    if requested.network > ceiling.network {
        return false;
    }
    if requested.process_exec && !ceiling.process_exec {
        return false;
    }
    let allowed_env: BTreeSet<&str> = ceiling.env_read.iter().map(String::as_str).collect();
    if requested
        .env_read
        .iter()
        .any(|var| !allowed_env.contains(var.as_str()))
    {
        return false;
    }
    requested.secret_scopes.iter().all(|scope| {
        ceiling
            .secret_scopes
            .iter()
            .any(|allowed| secret_ref_within_scope(scope, allowed))
    })
}

pub fn validate_manifest(manifest: &PluginManifest) -> Vec<ConfigDiagnostic> {
    let mut out = Vec::new();

    if manifest.schema_version != SUPPORTED_MANIFEST_SCHEMA_VERSION {
        out.push(ConfigDiagnostic::error(
            "unsupported_schema_version",
            "schema_version",
            format!("expected schema_version {SUPPORTED_MANIFEST_SCHEMA_VERSION}"),
        ));
    }

    if !is_valid_plugin_id(&manifest.id) {
        out.push(ConfigDiagnostic::error(
            "invalid_plugin_id",
            "id",
            "plugin id must match ^[a-z0-9][a-z0-9-]{0,62}$",
        ));
    }
    check_secret_hygiene_string("id", &manifest.id, &mut out);

    if !is_valid_semver(&manifest.version) {
        out.push(ConfigDiagnostic::error(
            "invalid_version",
            "version",
            "plugin version must be a valid SemVer string (1..=64 chars)",
        ));
    }
    check_secret_hygiene_string("version", &manifest.version, &mut out);

    check_bounded_text("display_name", &manifest.display_name, 128, &mut out);
    check_bounded_text("description", &manifest.description, 512, &mut out);

    if !is_valid_crate_name(&manifest.entrypoint.crate_name) {
        out.push(ConfigDiagnostic::error(
            "invalid_entrypoint_crate",
            "entrypoint.crate",
            "entrypoint.crate must match ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$",
        ));
    }
    check_secret_hygiene_string(
        "entrypoint.crate",
        &manifest.entrypoint.crate_name,
        &mut out,
    );
    check_bounded_text(
        "entrypoint.symbol",
        &manifest.entrypoint.symbol,
        128,
        &mut out,
    );

    if manifest.platforms.is_empty() {
        out.push(ConfigDiagnostic::error(
            "empty_platforms",
            "platforms",
            "platforms must contain at least one entry",
        ));
    } else if manifest.platforms.len() > 4 {
        out.push(ConfigDiagnostic::error(
            "too_many_platforms",
            "platforms",
            "platforms must contain at most 4 entries",
        ));
    }
    let mut seen_platforms = BTreeSet::new();
    for (idx, platform) in manifest.platforms.iter().enumerate() {
        if !seen_platforms.insert(*platform) {
            out.push(ConfigDiagnostic::error(
                "duplicate_platform",
                format!("platforms[{idx}]"),
                "duplicate platform entry",
            ));
        }
    }

    let (required_prefix, allowed_prefixes) = capability_namespace_rules(manifest.kind);
    if manifest.capabilities.is_empty() {
        out.push(ConfigDiagnostic::error(
            "empty_capabilities",
            "capabilities",
            "capabilities must contain at least one entry",
        ));
    } else if manifest.capabilities.len() > 64 {
        out.push(ConfigDiagnostic::error(
            "too_many_capabilities",
            "capabilities",
            "capabilities must contain at most 64 entries",
        ));
    }
    let mut seen_caps = BTreeSet::new();
    let mut has_kind_cap = false;
    for (idx, cap) in manifest.capabilities.iter().enumerate() {
        let path = format!("capabilities[{idx}]");
        if !is_valid_capability_id(cap) {
            out.push(ConfigDiagnostic::error(
                "invalid_capability",
                &path,
                "capability must match ^[a-z][a-z0-9._-]{0,63}$",
            ));
        } else {
            if !allowed_prefixes.iter().any(|p| cap.starts_with(p)) {
                out.push(ConfigDiagnostic::error(
                    "incompatible_capability_namespace",
                    &path,
                    format!(
                        "capability namespace is not allowed for plugin kind '{}'",
                        manifest.kind
                    ),
                ));
            }
            if cap.starts_with(required_prefix) {
                has_kind_cap = true;
            }
        }
        if !seen_caps.insert(cap.as_str()) {
            out.push(ConfigDiagnostic::error(
                "duplicate_capability",
                &path,
                "duplicate capability entry",
            ));
        }
        check_secret_hygiene_string(&path, cap, &mut out);
    }
    if !manifest.capabilities.is_empty() && !has_kind_cap {
        out.push(ConfigDiagnostic::error(
            "missing_kind_capability",
            "capabilities",
            format!(
                "plugin kind '{}' requires at least one '{required_prefix}*' capability",
                manifest.kind
            ),
        ));
    }

    if manifest.permissions.env_read.len() > 64 {
        out.push(ConfigDiagnostic::error(
            "too_many_env_vars",
            "permissions.env_read",
            "permissions.env_read must contain at most 64 entries",
        ));
    }
    let mut seen_env = BTreeSet::new();
    for (idx, var) in manifest.permissions.env_read.iter().enumerate() {
        let path = format!("permissions.env_read[{idx}]");
        if !is_valid_env_name(var) {
            out.push(ConfigDiagnostic::error(
                "invalid_env_name",
                &path,
                "environment variable name must match ^[A-Z][A-Z0-9_]{0,63}$",
            ));
        }
        if !seen_env.insert(var.as_str()) {
            out.push(ConfigDiagnostic::error(
                "duplicate_env_name",
                &path,
                "duplicate environment variable entry",
            ));
        }
        check_secret_hygiene_string(&path, var, &mut out);
    }

    if manifest.permissions.secret_scopes.len() > 64 {
        out.push(ConfigDiagnostic::error(
            "too_many_secret_scopes",
            "permissions.secret_scopes",
            "permissions.secret_scopes must contain at most 64 entries",
        ));
    }
    let mut seen_scopes = BTreeSet::new();
    for (idx, scope) in manifest.permissions.secret_scopes.iter().enumerate() {
        let path = format!("permissions.secret_scopes[{idx}]");
        if !validate_secret_ref(scope) {
            out.push(ConfigDiagnostic::error(
                "invalid_secret_ref",
                &path,
                SECRET_REF_ERR_MSG,
            ));
        }
        if !seen_scopes.insert(scope.as_str()) {
            out.push(ConfigDiagnostic::error(
                "duplicate_secret_scope",
                &path,
                "duplicate secret scope entry",
            ));
        }
    }

    if !is_valid_config_path(&manifest.config.section) {
        out.push(ConfigDiagnostic::error(
            "invalid_config_section",
            "config.section",
            "config.section must match ^[a-z][a-z0-9_.-]{0,127}$",
        ));
    } else {
        let root = manifest
            .config
            .section
            .split('.')
            .next()
            .unwrap_or_default();
        if !VALID_CONFIG_ROOTS.contains(&root) {
            out.push(ConfigDiagnostic::error(
                "unknown_config_root",
                "config.section",
                "config.section root must be a recognized central config section",
            ));
        }
    }
    check_secret_hygiene_string("config.section", &manifest.config.section, &mut out);

    if manifest.config.required_keys.len() > 64 {
        out.push(ConfigDiagnostic::error(
            "too_many_config_keys",
            "config.required_keys",
            "config.required_keys must contain at most 64 entries",
        ));
    }
    let mut required_set = BTreeSet::new();
    for (idx, key) in manifest.config.required_keys.iter().enumerate() {
        let path = format!("config.required_keys[{idx}]");
        if !is_valid_config_path(key) {
            out.push(ConfigDiagnostic::error(
                "invalid_config_key",
                &path,
                "config key must match ^[a-z][a-z0-9_.-]{0,127}$",
            ));
        }
        if !required_set.insert(key.as_str()) {
            out.push(ConfigDiagnostic::error(
                "duplicate_config_key",
                &path,
                "duplicate required config key",
            ));
        }
        check_secret_hygiene_string(&path, key, &mut out);
    }

    if manifest.config.optional_keys.len() > 64 {
        out.push(ConfigDiagnostic::error(
            "too_many_config_keys",
            "config.optional_keys",
            "config.optional_keys must contain at most 64 entries",
        ));
    }
    let mut optional_set = BTreeSet::new();
    for (idx, key) in manifest.config.optional_keys.iter().enumerate() {
        let path = format!("config.optional_keys[{idx}]");
        if !is_valid_config_path(key) {
            out.push(ConfigDiagnostic::error(
                "invalid_config_key",
                &path,
                "config key must match ^[a-z][a-z0-9_.-]{0,127}$",
            ));
        }
        if !optional_set.insert(key.as_str()) {
            out.push(ConfigDiagnostic::error(
                "duplicate_config_key",
                &path,
                "duplicate optional config key",
            ));
        } else if required_set.contains(key.as_str()) {
            out.push(ConfigDiagnostic::error(
                "overlapping_config_key",
                &path,
                "config key cannot appear in both required_keys and optional_keys",
            ));
        }
        check_secret_hygiene_string(&path, key, &mut out);
    }

    if manifest.config.secret_refs.len() > 32 {
        out.push(ConfigDiagnostic::error(
            "too_many_secret_refs",
            "config.secret_refs",
            "config.secret_refs must contain at most 32 entries",
        ));
    }
    let mut seen_secret_keys = BTreeSet::new();
    for (idx, binding) in manifest.config.secret_refs.iter().enumerate() {
        let base = format!("config.secret_refs[{idx}]");
        if !is_valid_config_path(&binding.config_key) {
            out.push(ConfigDiagnostic::error(
                "invalid_config_key",
                format!("{base}.config_key"),
                "secret binding config_key must match ^[a-z][a-z0-9_.-]{0,127}$",
            ));
        }
        if !seen_secret_keys.insert(binding.config_key.as_str()) {
            out.push(ConfigDiagnostic::error(
                "duplicate_secret_binding",
                format!("{base}.config_key"),
                "duplicate secret_refs binding for config_key",
            ));
        }
        if let Some(default_ref) = &binding.default_ref {
            if !validate_secret_ref(default_ref) {
                out.push(ConfigDiagnostic::error(
                    "invalid_secret_ref",
                    format!("{base}.default_ref"),
                    SECRET_REF_ERR_MSG,
                ));
            } else if !manifest
                .permissions
                .secret_scopes
                .iter()
                .any(|scope| secret_ref_within_scope(default_ref, scope))
            {
                out.push(ConfigDiagnostic::error(
                    "permission_denied",
                    format!("{base}.default_ref"),
                    "default secret reference is outside declared permissions.secret_scopes",
                ));
            }
        }
        check_secret_hygiene_string(&format!("{base}.config_key"), &binding.config_key, &mut out);
    }

    check_optional_safe_path("config.schema_path", &manifest.config.schema_path, &mut out);

    if !(1..=300).contains(&manifest.lifecycle.preflight_timeout_seconds) {
        out.push(ConfigDiagnostic::error(
            "invalid_timeout",
            "lifecycle.preflight_timeout_seconds",
            "preflight_timeout_seconds must be between 1 and 300",
        ));
    }
    if !(1..=300).contains(&manifest.lifecycle.shutdown_timeout_seconds) {
        out.push(ConfigDiagnostic::error(
            "invalid_timeout",
            "lifecycle.shutdown_timeout_seconds",
            "shutdown_timeout_seconds must be between 1 and 300",
        ));
    }

    check_optional_safe_path("skill_path", &manifest.skill_path, &mut out);
    check_optional_safe_path("mappings_dir", &manifest.mappings_dir, &mut out);
    check_optional_safe_path("conformance_dir", &manifest.conformance_dir, &mut out);

    if manifest.ontology_capabilities.len() > 32 {
        out.push(ConfigDiagnostic::error(
            "too_many_ontology_capabilities",
            "ontology_capabilities",
            "ontology_capabilities must contain at most 32 entries",
        ));
    }
    let mut seen_ont = BTreeSet::new();
    for (idx, iri) in manifest.ontology_capabilities.iter().enumerate() {
        let path = format!("ontology_capabilities[{idx}]");
        if !is_valid_ontology_capability(iri) {
            out.push(ConfigDiagnostic::error(
                "invalid_ontology_capability",
                &path,
                "ontology capability must match ^tx:[A-Za-z][A-Za-z0-9_-]{0,127}$",
            ));
        }
        if !seen_ont.insert(iri.as_str()) {
            out.push(ConfigDiagnostic::error(
                "duplicate_ontology_capability",
                &path,
                "duplicate ontology capability entry",
            ));
        }
        check_secret_hygiene_string(&path, iri, &mut out);
    }

    out.sort();
    out
}

fn lookup_dotted_value<'a>(
    root: &'a serde_json::Map<String, Value>,
    path: &str,
) -> Option<&'a Value> {
    let mut iter = path.split('.');
    let first = iter.next()?;
    let mut current = root.get(first)?;
    for segment in iter {
        current = current.as_object()?.get(segment)?;
    }
    Some(current)
}

pub fn validate_plugin_config(
    manifest: &PluginManifest,
    config: &PluginConfig,
) -> Vec<ConfigDiagnostic> {
    let mut out = Vec::new();

    if config.plugin_id != manifest.id {
        out.push(ConfigDiagnostic::error(
            "plugin_id_mismatch",
            "plugin_id",
            "configuration plugin_id does not match manifest id",
        ));
    }

    if !permissions_within(&manifest.permissions, &config.granted_permissions) {
        out.push(ConfigDiagnostic::error(
            "permission_denied",
            "granted_permissions",
            "granted permissions do not satisfy manifest permissions",
        ));
    }

    for key in &manifest.config.required_keys {
        if lookup_dotted_value(&config.values, key).is_none() {
            out.push(ConfigDiagnostic::error(
                "missing_required_config_key",
                format!("values.{key}"),
                "required plugin configuration key is missing",
            ));
        }
    }

    for (idx, (key, value)) in config.values.iter().enumerate() {
        check_secret_hygiene_entry("values", key, idx, value, &mut out);
        let safe_key = if contains_inline_secret(key) || !is_valid_config_path(key) {
            format!("<redacted[{idx}]>")
        } else {
            key.clone()
        };
        check_all_secret_refs_in_scope(
            &format!("values.{safe_key}"),
            value,
            &manifest.permissions.secret_scopes,
            &|s| {
                config
                    .granted_permissions
                    .secret_scopes
                    .iter()
                    .any(|scope| secret_ref_within_scope(s, scope))
            },
            &mut out,
        );
    }

    for (idx, (key, secret_ref)) in config.secret_refs.iter().enumerate() {
        let safe_key = if contains_inline_secret(key) || !is_valid_config_path(key) {
            format!("<redacted[{idx}]>")
        } else {
            key.clone()
        };
        let path = format!("secret_refs.{safe_key}");
        if !validate_secret_ref(secret_ref) {
            out.push(ConfigDiagnostic::error(
                "invalid_secret_ref",
                path,
                SECRET_REF_ERR_MSG,
            ));
        } else if !manifest
            .permissions
            .secret_scopes
            .iter()
            .any(|scope| secret_ref_within_scope(secret_ref, scope))
            || !config
                .granted_permissions
                .secret_scopes
                .iter()
                .any(|scope| secret_ref_within_scope(secret_ref, scope))
        {
            out.push(ConfigDiagnostic::error(
                "permission_denied",
                path,
                "secret reference is outside permitted secret scopes",
            ));
        }
    }

    for (idx, binding) in manifest.config.secret_refs.iter().enumerate() {
        let safe_key = if contains_inline_secret(&binding.config_key)
            || !is_valid_config_path(&binding.config_key)
        {
            format!("<redacted[{idx}]>")
        } else {
            binding.config_key.clone()
        };
        let bound = config
            .secret_refs
            .get(&binding.config_key)
            .map(String::as_str)
            .or(binding.default_ref.as_deref());
        match bound {
            Some(ref_str) => {
                if !validate_secret_ref(ref_str) {
                    out.push(ConfigDiagnostic::error(
                        "invalid_secret_ref",
                        format!("secret_refs.{safe_key}"),
                        SECRET_REF_ERR_MSG,
                    ));
                } else if !manifest
                    .permissions
                    .secret_scopes
                    .iter()
                    .any(|scope| secret_ref_within_scope(ref_str, scope))
                    || !config
                        .granted_permissions
                        .secret_scopes
                        .iter()
                        .any(|scope| secret_ref_within_scope(ref_str, scope))
                {
                    out.push(ConfigDiagnostic::error(
                        "permission_denied",
                        format!("secret_refs.{safe_key}"),
                        "secret reference is outside permitted secret scopes",
                    ));
                }
            }
            None if binding.required => {
                out.push(ConfigDiagnostic::error(
                    "missing_secret_ref",
                    format!("secret_refs.{safe_key}"),
                    "required secret reference is missing",
                ));
            }
            None => {}
        }
    }

    out.sort();
    out
}
