//! Runtime validation rules and secret hygiene enforcement for `CentralConfig`.

use std::collections::BTreeSet;

use serde_json::Value;

use crate::{
    SUPPORTED_SCHEMA_VERSION,
    error::{ConfigDiagnostic, DiagnosticSeverity},
    model::CentralConfig,
};

pub const VALID_HARNESSES: &[&str] = &["agy", "claude", "codex", "opencode"];
pub const VALID_ORCHESTRATORS: &[&str] = &[
    "native-pool",
    "local",
    "devcontainer",
    "localvm",
    "kubernetes",
    "gcp",
];
pub const VALID_PLACEMENTS: &[&str] = &["local", "devcontainer", "localvm", "kubernetes", "gcp"];
pub const VALID_LOCAL_PROVIDERS: &[&str] = &["codex", "claude", "antigravity"];
pub const VALID_REVIEW_MODES: &[&str] = &["auto", "manual", "dry-run"];

const INLINE_SECRET_MARKERS: &[&str] = &[
    "-----BEGIN ",
    "sk-",
    "ghp_",
    "github_pat_",
    "AIza",
    "nsec1",
    "Bearer ",
];

pub fn has_errors(diagnostics: &[ConfigDiagnostic]) -> bool {
    diagnostics
        .iter()
        .any(|d| d.severity == DiagnosticSeverity::Error)
}

pub fn validate_secret_ref(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("secret://") else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    rest.split('/').all(|seg| {
        !seg.is_empty()
            && seg != "."
            && seg != ".."
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    })
}

pub fn contains_inline_secret(value: &str) -> bool {
    INLINE_SECRET_MARKERS
        .iter()
        .any(|marker| value.contains(marker))
}

pub fn is_valid_plugin_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

pub fn is_valid_identifier(id: &str) -> bool {
    let bytes = id.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'.' | b'_' | b'-'))
}

pub fn is_valid_gcp_project_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    (6..=30).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && !bytes[bytes.len() - 1].is_ascii_uppercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

pub fn is_valid_gcp_connection(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("tix-") else {
        return false;
    };
    let bytes = rest.as_bytes();
    (2..=59).contains(&bytes.len())
        && (bytes[bytes.len() - 1].is_ascii_lowercase() || bytes[bytes.len() - 1].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

pub fn is_valid_image_digest(digest: &str) -> bool {
    if digest == "sha256:placeholder" {
        return true;
    }
    let Some(hex_part) = digest.strip_prefix("sha256:") else {
        return false;
    };
    hex_part.len() == 64
        && hex_part
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

pub fn is_valid_k8s_namespace(ns: &str) -> bool {
    let bytes = ns.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && (bytes[bytes.len() - 1].is_ascii_lowercase() || bytes[bytes.len() - 1].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// Validates builder capacity compatibility with legacy native pool roster
/// rules (`integrations/native-pool/builder_roster.py`).
pub fn validate_native_builder_capacity(count: u32) -> Result<(), ConfigDiagnostic> {
    if matches!(count, 3 | 5) {
        Ok(())
    } else {
        Err(ConfigDiagnostic::error(
            "invalid_native_builder_capacity",
            "pool.builder_capacity",
            format!("native pool builder_capacity must be 3 or 5, got {count}"),
        ))
    }
}

pub(crate) fn check_secret_hygiene_string(
    path: &str,
    value: &str,
    out: &mut Vec<ConfigDiagnostic>,
) {
    if contains_inline_secret(value) {
        out.push(ConfigDiagnostic::error(
            "inline_secret_forbidden",
            path,
            "inline secret detected; use a secret:// reference instead",
        ));
    }
}

pub(crate) fn check_secret_hygiene_value(
    path: &str,
    value: &Value,
    out: &mut Vec<ConfigDiagnostic>,
) {
    match value {
        Value::String(s) => {
            if path.ends_with("_ref") && !validate_secret_ref(s) {
                out.push(ConfigDiagnostic::error(
                    "invalid_secret_ref",
                    path,
                    "secret reference field must match secret://<segment>(/<segment>)*",
                ));
            }
            check_secret_hygiene_string(path, s, out);
        }
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                check_secret_hygiene_value(&format!("{path}[{idx}]"), item, out);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                let child = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                check_secret_hygiene_value(&child, v, out);
            }
        }
        _ => {}
    }
}

fn check_secret_ref_field(path: &str, value: &str, out: &mut Vec<ConfigDiagnostic>) {
    if !validate_secret_ref(value) {
        out.push(ConfigDiagnostic::error(
            "invalid_secret_ref",
            path,
            format!("invalid secret reference '{value}'; expected secret://<path>"),
        ));
    }
}

pub fn validate_central_config(config: &CentralConfig) -> Vec<ConfigDiagnostic> {
    let mut diags = Vec::new();

    if config.schema_version != SUPPORTED_SCHEMA_VERSION {
        diags.push(ConfigDiagnostic::error(
            "unsupported_schema_version",
            "schema_version",
            format!(
                "unsupported schema_version {}; expected {SUPPORTED_SCHEMA_VERSION}",
                config.schema_version
            ),
        ));
    }

    // Agents
    if !VALID_HARNESSES.contains(&config.agents.default_harness.as_str()) {
        diags.push(ConfigDiagnostic::error(
            "invalid_harness",
            "agents.default_harness",
            format!("unknown harness '{}'", config.agents.default_harness),
        ));
    }
    if !VALID_ORCHESTRATORS.contains(&config.agents.default_orchestrator.as_str()) {
        diags.push(ConfigDiagnostic::error(
            "invalid_orchestrator",
            "agents.default_orchestrator",
            format!(
                "unknown orchestrator '{}'",
                config.agents.default_orchestrator
            ),
        ));
    }
    if config.agents.max_count == 0 || config.agents.max_count > 64 {
        diags.push(ConfigDiagnostic::error(
            "invalid_count",
            "agents.max_count",
            format!(
                "agents.max_count must be within 1..=64, got {}",
                config.agents.max_count
            ),
        ));
    }
    if config.agents.default_count == 0 || config.agents.default_count > config.agents.max_count {
        diags.push(ConfigDiagnostic::error(
            "invalid_count",
            "agents.default_count",
            format!(
                "agents.default_count ({}) must be within 1..=agents.max_count ({})",
                config.agents.default_count, config.agents.max_count
            ),
        ));
    }

    // Placement
    let mut allowed_set = BTreeSet::new();
    if config.placement.allowed.is_empty() {
        diags.push(ConfigDiagnostic::error(
            "empty_allowed_placements",
            "placement.allowed",
            "placement.allowed must contain at least one target",
        ));
    }
    for (idx, target) in config.placement.allowed.iter().enumerate() {
        let p = format!("placement.allowed[{idx}]");
        if !VALID_PLACEMENTS.contains(&target.as_str()) {
            diags.push(ConfigDiagnostic::error(
                "invalid_placement",
                p,
                format!("unknown placement target '{target}'"),
            ));
        } else if !allowed_set.insert(target.as_str()) {
            diags.push(ConfigDiagnostic::error(
                "duplicate_placement",
                p,
                format!("duplicate placement target '{target}'"),
            ));
        }
    }
    if !allowed_set.contains(config.placement.default.as_str()) {
        diags.push(ConfigDiagnostic::error(
            "disallowed_placement",
            "placement.default",
            format!(
                "placement.default '{}' is not in placement.allowed",
                config.placement.default
            ),
        ));
    }
    let mut local_providers = BTreeSet::new();
    if config.placement.local_allowed_providers.is_empty() {
        diags.push(ConfigDiagnostic::error(
            "empty_local_providers",
            "placement.local_allowed_providers",
            "placement.local_allowed_providers must not be empty",
        ));
    }
    for (idx, provider) in config.placement.local_allowed_providers.iter().enumerate() {
        let p = format!("placement.local_allowed_providers[{idx}]");
        if !VALID_LOCAL_PROVIDERS.contains(&provider.as_str()) {
            diags.push(ConfigDiagnostic::error(
                "invalid_local_provider",
                p,
                format!("unknown local provider '{provider}'"),
            ));
        } else if !local_providers.insert(provider.as_str()) {
            diags.push(ConfigDiagnostic::error(
                "duplicate_local_provider",
                p,
                format!("duplicate local provider '{provider}'"),
            ));
        }
    }

    // Presets and profiles
    for (name, preset) in &config.agents.presets {
        let base = format!("agents.presets.{name}");
        if !is_valid_identifier(name) {
            diags.push(ConfigDiagnostic::error(
                "invalid_identifier",
                &base,
                format!("invalid preset name '{name}'"),
            ));
        }
        if !VALID_HARNESSES.contains(&preset.harness.as_str()) {
            diags.push(ConfigDiagnostic::error(
                "invalid_harness",
                format!("{base}.harness"),
                format!("unknown harness '{}'", preset.harness),
            ));
        }
        if preset.model.trim().is_empty() {
            diags.push(ConfigDiagnostic::error(
                "empty_model",
                format!("{base}.model"),
                "preset model must not be empty",
            ));
        }
        for (idx, arg) in preset.args.iter().enumerate() {
            check_secret_hygiene_string(&format!("{base}.args[{idx}]"), arg, &mut diags);
        }
    }

    for (name, profile) in &config.agents.profiles {
        let base = format!("agents.profiles.{name}");
        if !is_valid_identifier(name) {
            diags.push(ConfigDiagnostic::error(
                "invalid_identifier",
                &base,
                format!("invalid profile name '{name}'"),
            ));
        }
        if !VALID_HARNESSES.contains(&profile.harness.as_str()) {
            diags.push(ConfigDiagnostic::error(
                "invalid_harness",
                format!("{base}.harness"),
                format!("unknown harness '{}'", profile.harness),
            ));
        }
        if profile.model.trim().is_empty() {
            diags.push(ConfigDiagnostic::error(
                "empty_model",
                format!("{base}.model"),
                "profile model must not be empty",
            ));
        }
        if !VALID_ORCHESTRATORS.contains(&profile.orchestrator.as_str()) {
            diags.push(ConfigDiagnostic::error(
                "invalid_orchestrator",
                format!("{base}.orchestrator"),
                format!("unknown orchestrator '{}'", profile.orchestrator),
            ));
        }
        if let Some(count) = profile.count
            && (count == 0 || count > config.agents.max_count)
        {
            diags.push(ConfigDiagnostic::error(
                "invalid_count",
                format!("{base}.count"),
                format!(
                    "profile count ({count}) must be within 1..=agents.max_count ({})",
                    config.agents.max_count
                ),
            ));
        }
        if let Some(ref placement) = profile.placement
            && !allowed_set.contains(placement.as_str())
        {
            diags.push(ConfigDiagnostic::error(
                "disallowed_placement",
                format!("{base}.placement"),
                format!("profile placement '{placement}' is not in placement.allowed"),
            ));
        }
        if let Some(ref preset_name) = profile.preset
            && !config.agents.presets.is_empty()
            && !config.agents.presets.contains_key(preset_name)
        {
            diags.push(ConfigDiagnostic::error(
                "unknown_preset",
                format!("{base}.preset"),
                format!("preset '{preset_name}' is not defined in agents.presets"),
            ));
        }
        for (idx, arg) in profile.args.iter().enumerate() {
            check_secret_hygiene_string(&format!("{base}.args[{idx}]"), arg, &mut diags);
        }
    }

    // Clouds: GCP
    check_secret_ref_field(
        "clouds.gcp.secret_ref",
        &config.clouds.gcp.secret_ref,
        &mut diags,
    );
    if config.clouds.gcp.region.trim().is_empty() {
        diags.push(ConfigDiagnostic::error(
            "empty_region",
            "clouds.gcp.region",
            "GCP region must not be empty",
        ));
    }
    if config.clouds.gcp.enabled {
        if config.clouds.gcp.project_id == "placeholder-project" {
            diags.push(ConfigDiagnostic::error(
                "placeholder_project_id",
                "clouds.gcp.project_id",
                "clouds.gcp.project_id must not be 'placeholder-project' when GCP is enabled",
            ));
        } else if !is_valid_gcp_project_id(&config.clouds.gcp.project_id) {
            diags.push(ConfigDiagnostic::error(
                "invalid_gcp_project_id",
                "clouds.gcp.project_id",
                format!("invalid GCP project_id '{}'", config.clouds.gcp.project_id),
            ));
        }
    }
    if let Some(ref conn) = config.clouds.gcp.connection
        && !is_valid_gcp_connection(conn)
    {
        diags.push(ConfigDiagnostic::error(
            "invalid_gcp_connection",
            "clouds.gcp.connection",
            format!("invalid GCP connection name '{conn}'"),
        ));
    }
    for (name, profile) in &config.clouds.gcp.profiles {
        let base = format!("clouds.gcp.profiles.{name}");
        if let Some(ref sr) = profile.secret_ref {
            check_secret_ref_field(&format!("{base}.secret_ref"), sr, &mut diags);
        }
        if let Some(ref conn) = profile.connection
            && !is_valid_gcp_connection(conn)
        {
            diags.push(ConfigDiagnostic::error(
                "invalid_gcp_connection",
                format!("{base}.connection"),
                format!("invalid GCP connection name '{conn}'"),
            ));
        }
        if let Some(ref pid) = profile.project_id
            && pid != "placeholder-project"
            && !is_valid_gcp_project_id(pid)
        {
            diags.push(ConfigDiagnostic::error(
                "invalid_gcp_project_id",
                format!("{base}.project_id"),
                format!("invalid GCP project_id '{pid}'"),
            ));
        }
    }

    // Clouds: Cloudflare
    check_secret_ref_field(
        "clouds.cloudflare.account_ref",
        &config.clouds.cloudflare.account_ref,
        &mut diags,
    );
    for (name, profile) in &config.clouds.cloudflare.profiles {
        if let Some(ref ar) = profile.account_ref {
            check_secret_ref_field(
                &format!("clouds.cloudflare.profiles.{name}.account_ref"),
                ar,
                &mut diags,
            );
        }
    }

    // Sandboxes
    if !is_valid_image_digest(&config.sandboxes.devcontainer.image_digest) {
        diags.push(ConfigDiagnostic::error(
            "invalid_image_digest",
            "sandboxes.devcontainer.image_digest",
            "image_digest must be 'sha256:placeholder' or 'sha256:<64 lowercase hex chars>'",
        ));
    } else if config.sandboxes.devcontainer.image_digest == "sha256:placeholder"
        && (config.placement.default == "devcontainer"
            || (config.listeners.ci.enabled && config.listeners.ci.placement == "devcontainer"))
    {
        diags.push(ConfigDiagnostic::warning(
            "placeholder_image_digest",
            "sandboxes.devcontainer.image_digest",
            "devcontainer image_digest uses placeholder; pin a sha256 digest before CI execution",
        ));
    }
    if let Some(cpus) = config.sandboxes.devcontainer.cpus
        && (!cpus.is_finite() || cpus <= 0.0 || cpus > 128.0)
    {
        diags.push(ConfigDiagnostic::error(
            "invalid_cpus",
            "sandboxes.devcontainer.cpus",
            "devcontainer cpus must be finite and within (0, 128]",
        ));
    }
    if let Some(pids) = config.sandboxes.devcontainer.pids_limit
        && (pids == 0 || pids > 65536)
    {
        diags.push(ConfigDiagnostic::error(
            "invalid_pids_limit",
            "sandboxes.devcontainer.pids_limit",
            "devcontainer pids_limit must be within 1..=65536",
        ));
    }
    for (name, prof) in &config.sandboxes.devcontainer.profiles {
        if let Some(ref d) = prof.image_digest
            && !is_valid_image_digest(d)
        {
            diags.push(ConfigDiagnostic::error(
                "invalid_image_digest",
                format!("sandboxes.devcontainer.profiles.{name}.image_digest"),
                "image_digest must be 'sha256:placeholder' or 'sha256:<64 lowercase hex chars>'",
            ));
        }
    }

    if !is_valid_identifier(&config.sandboxes.localvm.profile) {
        diags.push(ConfigDiagnostic::error(
            "invalid_identifier",
            "sandboxes.localvm.profile",
            format!(
                "invalid localvm profile '{}'",
                config.sandboxes.localvm.profile
            ),
        ));
    }

    if !is_valid_k8s_namespace(&config.sandboxes.kubernetes.namespace) {
        diags.push(ConfigDiagnostic::error(
            "invalid_kubernetes_namespace",
            "sandboxes.kubernetes.namespace",
            format!(
                "invalid Kubernetes namespace '{}'",
                config.sandboxes.kubernetes.namespace
            ),
        ));
    }
    for (name, prof) in &config.sandboxes.kubernetes.profiles {
        if let Some(ref ns) = prof.namespace
            && !is_valid_k8s_namespace(ns)
        {
            diags.push(ConfigDiagnostic::error(
                "invalid_kubernetes_namespace",
                format!("sandboxes.kubernetes.profiles.{name}.namespace"),
                format!("invalid Kubernetes namespace '{ns}'"),
            ));
        }
    }

    // Listeners: CI
    if config.listeners.ci.enabled
        && (config.listeners.ci.max_slots == 0 || config.listeners.ci.max_slots > 64)
    {
        diags.push(ConfigDiagnostic::error(
            "invalid_max_slots",
            "listeners.ci.max_slots",
            format!(
                "listeners.ci.max_slots must be within 1..=64, got {}",
                config.listeners.ci.max_slots
            ),
        ));
    }
    if !allowed_set.contains(config.listeners.ci.placement.as_str()) {
        diags.push(ConfigDiagnostic::error(
            "disallowed_placement",
            "listeners.ci.placement",
            format!(
                "listeners.ci.placement '{}' is not in placement.allowed",
                config.listeners.ci.placement
            ),
        ));
    }
    if let Some(ref h) = config.listeners.ci.harness
        && !VALID_HARNESSES.contains(&h.as_str())
    {
        diags.push(ConfigDiagnostic::error(
            "invalid_harness",
            "listeners.ci.harness",
            format!("unknown harness '{h}'"),
        ));
    }
    if let Some(ref o) = config.listeners.ci.orchestrator
        && !VALID_ORCHESTRATORS.contains(&o.as_str())
    {
        diags.push(ConfigDiagnostic::error(
            "invalid_orchestrator",
            "listeners.ci.orchestrator",
            format!("unknown orchestrator '{o}'"),
        ));
    }
    if let Some(ref sr) = config.listeners.ci.signer_ref {
        check_secret_ref_field("listeners.ci.signer_ref", sr, &mut diags);
    }

    // Listeners: Review
    if !VALID_HARNESSES.contains(&config.listeners.review.harness.as_str()) {
        diags.push(ConfigDiagnostic::error(
            "invalid_harness",
            "listeners.review.harness",
            format!("unknown harness '{}'", config.listeners.review.harness),
        ));
    }
    if !VALID_REVIEW_MODES.contains(&config.listeners.review.mode.as_str()) {
        diags.push(ConfigDiagnostic::error(
            "invalid_review_mode",
            "listeners.review.mode",
            format!("unknown review mode '{}'", config.listeners.review.mode),
        ));
    }
    if !allowed_set.contains(config.listeners.review.placement.as_str()) {
        diags.push(ConfigDiagnostic::error(
            "disallowed_placement",
            "listeners.review.placement",
            format!(
                "listeners.review.placement '{}' is not in placement.allowed",
                config.listeners.review.placement
            ),
        ));
    }
    check_secret_ref_field(
        "listeners.review.signer_ref",
        &config.listeners.review.signer_ref,
        &mut diags,
    );
    if let Some(slots) = config.listeners.review.max_slots
        && (slots == 0 || slots > 64)
    {
        diags.push(ConfigDiagnostic::error(
            "invalid_max_slots",
            "listeners.review.max_slots",
            format!("listeners.review.max_slots must be within 1..=64, got {slots}"),
        ));
    }
    for (idx, arg) in config.listeners.review.args.iter().enumerate() {
        check_secret_hygiene_string(&format!("listeners.review.args[{idx}]"), arg, &mut diags);
    }

    // Plugins
    let mut seen_plugins = BTreeSet::new();
    for (idx, id) in config.plugins.enabled.iter().enumerate() {
        let p = format!("plugins.enabled[{idx}]");
        if !is_valid_plugin_id(id) {
            diags.push(ConfigDiagnostic::error(
                "invalid_plugin_id",
                p,
                format!("invalid plugin id '{id}'"),
            ));
        } else if !seen_plugins.insert(id.as_str()) {
            diags.push(ConfigDiagnostic::error(
                "duplicate_plugin_id",
                p,
                format!("duplicate plugin id '{id}'"),
            ));
        }
    }
    for (plugin_id, settings_map) in &config.plugins.settings {
        let base = format!("plugins.settings.{plugin_id}");
        if !is_valid_plugin_id(plugin_id) {
            diags.push(ConfigDiagnostic::error(
                "invalid_plugin_id",
                &base,
                format!("invalid plugin id '{plugin_id}'"),
            ));
        }
        for (k, v) in settings_map {
            check_secret_hygiene_value(&format!("{base}.{k}"), v, &mut diags);
        }
    }

    // Pool
    if let Some(ref pool) = config.pool
        && (pool.builder_capacity == 0 || pool.builder_capacity > config.agents.max_count)
    {
        diags.push(ConfigDiagnostic::error(
            "invalid_builder_capacity",
            "pool.builder_capacity",
            format!(
                "pool.builder_capacity ({}) must be within 1..=agents.max_count ({})",
                pool.builder_capacity, config.agents.max_count
            ),
        ));
    }

    // Search compatibility section
    if let Some(ref search) = config.search {
        if search.version != SUPPORTED_SCHEMA_VERSION {
            diags.push(ConfigDiagnostic::error(
                "unsupported_schema_version",
                "search.version",
                format!(
                    "unsupported search.version {}; expected {SUPPORTED_SCHEMA_VERSION}",
                    search.version
                ),
            ));
        }
        if search.telemetry.max_events == 0 {
            diags.push(ConfigDiagnostic::error(
                "invalid_search_config",
                "search.telemetry.max_events",
                "search.telemetry.max_events must be >= 1",
            ));
        }
        if search.telemetry.max_bytes < 1024 {
            diags.push(ConfigDiagnostic::error(
                "invalid_search_config",
                "search.telemetry.max_bytes",
                "search.telemetry.max_bytes must be >= 1024",
            ));
        }
        if search.improver.interval_seconds < 60 {
            diags.push(ConfigDiagnostic::error(
                "invalid_search_config",
                "search.improver.interval_seconds",
                "search.improver.interval_seconds must be >= 60",
            ));
        }
        if search.improver.no_improvement_threshold == 0 {
            diags.push(ConfigDiagnostic::error(
                "invalid_search_config",
                "search.improver.no_improvement_threshold",
                "search.improver.no_improvement_threshold must be >= 1",
            ));
        }
    }

    // Full JSON sweep catches any inline secret strings in fields not checked individually.
    if let Ok(value) = serde_json::to_value(config) {
        let mut sweep = Vec::new();
        check_secret_hygiene_value("", &value, &mut sweep);
        for d in sweep {
            if !diags.contains(&d) {
                diags.push(d);
            }
        }
    }

    diags.sort();
    diags
}
