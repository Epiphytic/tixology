//! Deterministic 4-layer configuration precedence merge with leaf-path provenance.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::{
    error::{ConfigDiagnostic, ConfigError, DiagnosticSeverity, sanitize_serde_error},
    model::{CentralConfig, CliOverrides},
    parse::parse_toml_to_value,
    validate::validate_central_config,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigSource {
    SchemaDefault,
    RepoConfig,
    HostOverlay,
    CliFlag,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResolvedConfig {
    pub config: CentralConfig,
    pub sources: BTreeMap<String, ConfigSource>,
    pub diagnostics: Vec<ConfigDiagnostic>,
}

pub fn resolve_central_config(
    repo_toml: Option<&str>,
    overlay_toml: Option<&str>,
    cli_overrides: &CliOverrides,
) -> Result<ResolvedConfig, ConfigError> {
    let mut merged = serde_json::to_value(CentralConfig::default())
        .map_err(|_| ConfigError::new("serialization_error", "failed to serialize defaults"))?;
    let mut sources = BTreeMap::new();
    record_leaf_sources(&merged, "", ConfigSource::SchemaDefault, &mut sources);

    if let Some(raw_repo) = repo_toml {
        let repo_value = parse_toml_to_value(raw_repo)?;
        match repo_value.as_object() {
            Some(map) if map.contains_key("schema_version") => {}
            Some(_) => {
                return Err(ConfigError::with_diagnostics(
                    "validation_error",
                    "central configuration failed validation",
                    vec![ConfigDiagnostic::error(
                        "missing_schema_version",
                        "schema_version",
                        "repository configuration must specify schema_version",
                    )],
                ));
            }
            None => {
                return Err(ConfigError::new(
                    "schema_error",
                    "configuration root must be a table",
                ));
            }
        }
        deep_merge_object(
            &mut merged,
            repo_value,
            "",
            ConfigSource::RepoConfig,
            &mut sources,
        )?;
    }

    if let Some(raw_overlay) = overlay_toml {
        let overlay_value = parse_toml_to_value(raw_overlay)?;
        deep_merge_object(
            &mut merged,
            overlay_value,
            "",
            ConfigSource::HostOverlay,
            &mut sources,
        )?;
    }

    apply_cli_overrides(&mut merged, cli_overrides, &mut sources)?;

    let config: CentralConfig = serde_json::from_value(merged)
        .map_err(|err| ConfigError::new("schema_error", sanitize_serde_error(&err)))?;

    let diagnostics = validate_central_config(&config);
    if diagnostics
        .iter()
        .any(|d| d.severity == DiagnosticSeverity::Error)
    {
        return Err(ConfigError::with_diagnostics(
            "validation_error",
            "central configuration failed validation",
            diagnostics,
        ));
    }

    Ok(ResolvedConfig {
        config,
        sources,
        diagnostics,
    })
}

fn join_path(prefix: &str, key: &str) -> String {
    if prefix.is_empty() {
        key.to_owned()
    } else {
        format!("{prefix}.{key}")
    }
}

fn record_leaf_sources(
    value: &Value,
    path: &str,
    source: ConfigSource,
    sources: &mut BTreeMap<String, ConfigSource>,
) {
    match value {
        Value::Object(map) if !map.is_empty() => {
            for (k, v) in map {
                record_leaf_sources(v, &join_path(path, k), source, sources);
            }
        }
        _ => {
            if !path.is_empty() {
                sources.insert(path.to_owned(), source);
            }
        }
    }
}

fn deep_merge_object(
    target: &mut Value,
    overlay: Value,
    prefix: &str,
    source: ConfigSource,
    sources: &mut BTreeMap<String, ConfigSource>,
) -> Result<(), ConfigError> {
    let Value::Object(overlay_map) = overlay else {
        return Err(ConfigError::new(
            "schema_error",
            if prefix.is_empty() {
                "configuration root must be a table".to_owned()
            } else {
                format!("'{prefix}' must be a table")
            },
        ));
    };
    let Some(target_map) = target.as_object_mut() else {
        return Err(ConfigError::new(
            "schema_error",
            format!("cannot merge table into non-table at '{prefix}'"),
        ));
    };
    for (key, value) in overlay_map {
        let path = join_path(prefix, &key);
        match (target_map.get_mut(&key), value) {
            (Some(Value::Object(_)), Value::Object(sub_map)) => {
                if sub_map.is_empty() {
                    sources.entry(path).or_insert(source);
                } else {
                    let target_entry = target_map.get_mut(&key).unwrap();
                    deep_merge_object(
                        target_entry,
                        Value::Object(sub_map),
                        &path,
                        source,
                        sources,
                    )?;
                }
            }
            (_, new_val) => {
                // Remove stale child provenance keys if replacing an object with a scalar/array.
                let prefix_dot = format!("{path}.");
                sources.retain(|k, _| !k.starts_with(&prefix_dot));
                record_leaf_sources(&new_val, &path, source, sources);
                target_map.insert(key, new_val);
            }
        }
    }
    Ok(())
}

fn set_override(
    root: &mut Value,
    path: &[&str],
    val: Value,
    sources: &mut BTreeMap<String, ConfigSource>,
) -> Result<(), ConfigError> {
    let mut current = root;
    for segment in &path[..path.len() - 1] {
        let map = current.as_object_mut().ok_or_else(|| {
            ConfigError::new(
                "schema_error",
                format!("cannot apply override inside non-table '{segment}'"),
            )
        })?;
        current = map
            .entry((*segment).to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
    }
    let last = path[path.len() - 1];
    let map = current.as_object_mut().ok_or_else(|| {
        ConfigError::new(
            "schema_error",
            format!("cannot apply override at non-table '{last}'"),
        )
    })?;
    map.insert(last.to_owned(), val);
    sources.insert(path.join("."), ConfigSource::CliFlag);
    Ok(())
}

fn apply_cli_overrides(
    merged: &mut Value,
    cli: &CliOverrides,
    sources: &mut BTreeMap<String, ConfigSource>,
) -> Result<(), ConfigError> {
    if let Some(ref v) = cli.default_harness {
        set_override(
            merged,
            &["agents", "default_harness"],
            Value::String(v.clone()),
            sources,
        )?;
    }
    if let Some(v) = cli.default_count {
        set_override(
            merged,
            &["agents", "default_count"],
            Value::from(v),
            sources,
        )?;
    }
    if let Some(v) = cli.max_count {
        set_override(merged, &["agents", "max_count"], Value::from(v), sources)?;
    }
    if let Some(ref v) = cli.placement {
        set_override(
            merged,
            &["placement", "default"],
            Value::String(v.clone()),
            sources,
        )?;
    }
    if let Some(ref v) = cli.gcp_project {
        set_override(
            merged,
            &["clouds", "gcp", "project_id"],
            Value::String(v.clone()),
            sources,
        )?;
    }
    if let Some(ref v) = cli.review_harness {
        set_override(
            merged,
            &["listeners", "review", "harness"],
            Value::String(v.clone()),
            sources,
        )?;
    }
    if let Some(ref v) = cli.review_mode {
        set_override(
            merged,
            &["listeners", "review", "mode"],
            Value::String(v.clone()),
            sources,
        )?;
    }
    if let Some(ref v) = cli.review_placement {
        set_override(
            merged,
            &["listeners", "review", "placement"],
            Value::String(v.clone()),
            sources,
        )?;
    }
    if let Some(ref v) = cli.ci_placement {
        set_override(
            merged,
            &["listeners", "ci", "placement"],
            Value::String(v.clone()),
            sources,
        )?;
    }
    if let Some(v) = cli.ci_max_slots {
        set_override(
            merged,
            &["listeners", "ci", "max_slots"],
            Value::from(v),
            sources,
        )?;
    }
    Ok(())
}
