//! `tix config` subcommands delegating to `tixology-config-core`.

use std::path::{Path, PathBuf};

use tixology_config_core::{
    CENTRAL_CONFIG_SCHEMA_JSON, CliOverrides, ConfigError, DiagnosticSeverity,
    HARNESS_MAPPING_SCHEMA_JSON, RUNTIME_PROFILES_SCHEMA_JSON,
    error::sanitize_serde_error,
    mappings::validate_config_with_externals,
    native::{load_harness_mappings, load_runtime_profiles, load_workspace_config},
    placement::admit_local_placement,
    projection::project_resolved_config,
    validate::has_errors,
};

#[derive(clap::Subcommand)]
pub enum ConfigCommand {
    /// Validate central configuration, optional host overlay, and external schemas
    Validate {
        /// Path to repository config TOML (defaults to .tixology/config.toml)
        #[arg(long)]
        config: Option<PathBuf>,
        /// Path to private host overlay TOML (requires 0600 permissions)
        #[arg(long)]
        overlay: Option<PathBuf>,
        /// Ignore the default host overlay (~/.config/tixology/config.toml)
        #[arg(long)]
        no_overlay: bool,
        /// Path to external schemas directory (defaults to schemas/)
        #[arg(long)]
        schemas_dir: Option<PathBuf>,
        /// Emit canonical JSON matching the WASM validator envelope
        #[arg(long)]
        json: bool,
    },
    /// Show the effective merged configuration with source provenance and digest
    Show {
        /// Path to repository config TOML (defaults to .tixology/config.toml)
        #[arg(long)]
        config: Option<PathBuf>,
        /// Path to private host overlay TOML (requires 0600 permissions)
        #[arg(long)]
        overlay: Option<PathBuf>,
        /// Ignore the default host overlay (~/.config/tixology/config.toml)
        #[arg(long)]
        no_overlay: bool,
        /// Path to external schemas directory (defaults to schemas/)
        #[arg(long)]
        schemas_dir: Option<PathBuf>,
        /// Override agents.default_harness
        #[arg(long)]
        default_harness: Option<String>,
        /// Override agents.default_count
        #[arg(long)]
        default_count: Option<u32>,
        /// Override agents.max_count
        #[arg(long)]
        max_count: Option<u32>,
        /// Override placement.default
        #[arg(long)]
        placement: Option<String>,
        /// Override clouds.gcp.project_id
        #[arg(long)]
        gcp_project: Option<String>,
        /// Override listeners.review.harness
        #[arg(long)]
        review_harness: Option<String>,
        /// Emit canonical JSON matching the WASM projection envelope
        #[arg(long)]
        json: bool,
    },
    /// Print an embedded versioned JSON Schema (Draft 2020-12)
    Schema {
        /// Schema kind: central-config, harness-mapping, or runtime-profiles
        #[arg(long, default_value = "central-config")]
        kind: String,
    },
    /// Evaluate local subscription placement admission (fail-closed)
    CheckPlacement {
        /// JSON object describing LocalPlacementPolicy
        #[arg(long)]
        policy_json: String,
        /// JSON object describing LocalPlacementClaim
        #[arg(long)]
        claim_json: String,
        /// Current Unix timestamp in seconds
        #[arg(long)]
        now: i64,
        /// Currently active local sessions
        #[arg(long)]
        active: i64,
        /// Emit canonical JSON matching the WASM placement envelope
        #[arg(long)]
        json: bool,
    },
    /// Validate and list external harness mappings from schemas/harness-mappings/v1
    Mappings {
        /// Filter to a single harness ID (agy, claude, codex, opencode)
        #[arg(long)]
        harness: Option<String>,
        /// Path to external schemas directory (defaults to schemas/)
        #[arg(long)]
        schemas_dir: Option<PathBuf>,
        /// Emit canonical JSON output
        #[arg(long)]
        json: bool,
    },
}

fn ok_envelope<T: serde::Serialize>(
    data: &T,
    diagnostics: &[tixology_config_core::ConfigDiagnostic],
) -> String {
    serde_json::json!({
        "ok": true,
        "data": data,
        "diagnostics": diagnostics,
    })
    .to_string()
}

fn err_envelope(error: &ConfigError) -> String {
    serde_json::json!({
        "ok": false,
        "error": error,
    })
    .to_string()
}

fn schema_by_kind(kind: &str) -> Result<&'static str, ConfigError> {
    match kind {
        "central-config" => Ok(CENTRAL_CONFIG_SCHEMA_JSON),
        "harness-mapping" => Ok(HARNESS_MAPPING_SCHEMA_JSON),
        "runtime-profiles" => Ok(RUNTIME_PROFILES_SCHEMA_JSON),
        other => Err(ConfigError::new(
            "invalid_schema_kind",
            format!(
                "unknown schema kind '{other}'; expected central-config, harness-mapping, or runtime-profiles"
            ),
        )),
    }
}

fn validate_with_optional_externals(
    repo_root: &Path,
    config: Option<&Path>,
    overlay: Option<&Path>,
    no_overlay: bool,
    schemas_dir: Option<&Path>,
    cli_overrides: &CliOverrides,
) -> Result<tixology_config_core::ConfigProjection, ConfigError> {
    let mut resolved =
        load_workspace_config(repo_root, config, overlay, !no_overlay, cli_overrides)?;

    let effective_schemas_dir = schemas_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(|| repo_root.join("schemas"));
    if effective_schemas_dir.is_dir() {
        let mappings = if effective_schemas_dir.join("harness-mappings/v1").is_dir() {
            load_harness_mappings(&effective_schemas_dir)?
        } else {
            Vec::new()
        };
        let profiles = if effective_schemas_dir
            .join("profiles/v1/runtime-profiles.json")
            .is_file()
        {
            Some(load_runtime_profiles(&effective_schemas_dir)?)
        } else {
            None
        };
        let mut ext_diags =
            validate_config_with_externals(&resolved.config, profiles.as_ref(), &mappings);
        if has_errors(&ext_diags) {
            resolved.diagnostics.append(&mut ext_diags);
            resolved.diagnostics.sort();
            return Err(ConfigError::with_diagnostics(
                "validation_error",
                "central configuration failed external schema cross-validation",
                resolved.diagnostics,
            ));
        }
        resolved.diagnostics.append(&mut ext_diags);
        resolved.diagnostics.sort();
    } else if schemas_dir.is_some() {
        return Err(ConfigError::new(
            "io_error",
            format!(
                "schemas directory '{}' does not exist",
                effective_schemas_dir.display()
            ),
        ));
    } else {
        let mut ext_diags = validate_config_with_externals(&resolved.config, None, &[]);
        if has_errors(&ext_diags) {
            resolved.diagnostics.append(&mut ext_diags);
            resolved.diagnostics.sort();
            return Err(ConfigError::with_diagnostics(
                "validation_error",
                "central configuration failed preset/profile validation",
                resolved.diagnostics,
            ));
        }
        resolved.diagnostics.append(&mut ext_diags);
        resolved.diagnostics.sort();
    }

    Ok(project_resolved_config(&resolved))
}

fn exit_code_for_error(err: &ConfigError) -> u8 {
    if err.is_validation_or_input() { 2 } else { 1 }
}

fn discover_repo_root(start: &Path) -> PathBuf {
    for ancestor in start.ancestors() {
        if ancestor.join(".tixology/config.toml").is_file() || ancestor.join(".git").exists() {
            return ancestor.to_path_buf();
        }
    }
    start.to_path_buf()
}

impl ConfigCommand {
    /// Execute the subcommand and return `(exit_code, stdout, stderr)`.
    pub fn execute(&self) -> Result<(), (u8, String)> {
        let cwd = std::env::current_dir()
            .map_err(|err| (1, format!("failed to determine current directory: {err}")))?;
        let repo_root = discover_repo_root(&cwd);
        match self {
            Self::Validate {
                config,
                overlay,
                no_overlay,
                schemas_dir,
                json,
            } => {
                if config.is_none() && !repo_root.join(".tixology/config.toml").is_file() {
                    let err = ConfigError::new(
                        "config_not_found",
                        "no .tixology/config.toml found; pass --config or run inside a configured repository",
                    );
                    let code = exit_code_for_error(&err);
                    if *json {
                        println!("{}", err_envelope(&err));
                        return Err((code, String::new()));
                    }
                    return Err((code, err.to_string()));
                }
                match validate_with_optional_externals(
                    &repo_root,
                    config.as_deref(),
                    overlay.as_deref(),
                    *no_overlay,
                    schemas_dir.as_deref(),
                    &CliOverrides::default(),
                ) {
                    Ok(projection) => {
                        if *json {
                            println!("{}", ok_envelope(&projection, &projection.diagnostics));
                        } else {
                            let warnings = projection
                                .diagnostics
                                .iter()
                                .filter(|d| d.severity == DiagnosticSeverity::Warning)
                                .count();
                            println!(
                                "valid (schema_version={}, digest={}, warnings={warnings})",
                                projection.schema_version, projection.config_digest
                            );
                        }
                        Ok(())
                    }
                    Err(err) => {
                        let code = exit_code_for_error(&err);
                        if *json {
                            println!("{}", err_envelope(&err));
                            Err((code, String::new()))
                        } else {
                            Err((code, err.to_string()))
                        }
                    }
                }
            }
            Self::Show {
                config,
                overlay,
                no_overlay,
                schemas_dir,
                default_harness,
                default_count,
                max_count,
                placement,
                gcp_project,
                review_harness,
                json,
            } => {
                let overrides = CliOverrides {
                    default_harness: default_harness.clone(),
                    default_count: *default_count,
                    max_count: *max_count,
                    placement: placement.clone(),
                    gcp_project: gcp_project.clone(),
                    review_harness: review_harness.clone(),
                    ..CliOverrides::default()
                };
                match validate_with_optional_externals(
                    &repo_root,
                    config.as_deref(),
                    overlay.as_deref(),
                    *no_overlay,
                    schemas_dir.as_deref(),
                    &overrides,
                ) {
                    Ok(projection) => {
                        if *json {
                            println!("{}", ok_envelope(&projection, &projection.diagnostics));
                        } else {
                            let pretty = serde_json::to_string_pretty(&projection)
                                .map_err(|err| (1, err.to_string()))?;
                            println!("{pretty}");
                        }
                        Ok(())
                    }
                    Err(err) => {
                        let code = exit_code_for_error(&err);
                        if *json {
                            println!("{}", err_envelope(&err));
                            Err((code, String::new()))
                        } else {
                            Err((code, err.to_string()))
                        }
                    }
                }
            }
            Self::Schema { kind } => match schema_by_kind(kind) {
                Ok(schema) => {
                    print!("{schema}");
                    Ok(())
                }
                Err(err) => Err((2, err.to_string())),
            },
            Self::CheckPlacement {
                policy_json,
                claim_json,
                now,
                active,
                json,
            } => {
                let res = (|| -> Result<tixology_config_core::PlacementDecision, ConfigError> {
                    let policy_val = tixology_config_core::parse::parse_json_unique(policy_json)?;
                    let claim_val = tixology_config_core::parse::parse_json_unique(claim_json)?;
                    let policy: tixology_config_core::LocalPlacementPolicy =
                        serde_json::from_value(policy_val).map_err(|err| {
                            ConfigError::new("schema_error", sanitize_serde_error(&err))
                        })?;
                    let claim: tixology_config_core::LocalPlacementClaim =
                        serde_json::from_value(claim_val).map_err(|err| {
                            ConfigError::new("schema_error", sanitize_serde_error(&err))
                        })?;
                    admit_local_placement(&policy, &claim, *now, *active)
                })();
                match res {
                    Ok(decision) => {
                        if *json {
                            println!("{}", ok_envelope(&decision, &[]));
                        } else {
                            println!("{}", decision.placement);
                        }
                        Ok(())
                    }
                    Err(err) => {
                        let code = exit_code_for_error(&err);
                        if *json {
                            println!("{}", err_envelope(&err));
                            Err((code, String::new()))
                        } else {
                            Err((code, err.to_string()))
                        }
                    }
                }
            }
            Self::Mappings {
                harness,
                schemas_dir,
                json,
            } => {
                let dir = schemas_dir
                    .clone()
                    .unwrap_or_else(|| repo_root.join("schemas"));
                match load_harness_mappings(&dir) {
                    Ok(mut mappings) => {
                        if let Some(filter) = harness {
                            mappings.retain(|m| &m.harness_id == filter);
                            if mappings.is_empty() {
                                let err = ConfigError::new(
                                    "missing_harness_mapping",
                                    format!("no harness mapping found for '{filter}'"),
                                );
                                if *json {
                                    println!("{}", err_envelope(&err));
                                    return Err((2, String::new()));
                                }
                                return Err((2, err.to_string()));
                            }
                        }
                        if *json {
                            println!("{}", ok_envelope(&mappings, &[]));
                        } else {
                            for m in mappings {
                                println!(
                                    "{} ({}) events={} format={} field={}",
                                    m.harness_id,
                                    m.display_name,
                                    m.events.len(),
                                    m.hook_envelope_format,
                                    m.event_field
                                );
                            }
                        }
                        Ok(())
                    }
                    Err(err) => {
                        let code = exit_code_for_error(&err);
                        if *json {
                            println!("{}", err_envelope(&err));
                            Err((code, String::new()))
                        } else {
                            Err((code, err.to_string()))
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use tixology_config_core::wasm_api::{
        admit_local_placement_json, project_central_config_json, validate_central_config_json,
    };

    fn repo_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf()
    }

    #[test]
    fn cli_projection_matches_wasm_projection_exactly() {
        let root = repo_root();
        let raw_toml = std::fs::read_to_string(root.join(".tixology/config.toml")).unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let tix_dir = tmp.path().join(".tixology");
        std::fs::create_dir_all(&tix_dir).unwrap();
        std::fs::write(tix_dir.join("config.toml"), &raw_toml).unwrap();

        let cli_proj = validate_with_optional_externals(
            tmp.path(),
            None,
            None,
            true,
            None,
            &CliOverrides::default(),
        )
        .unwrap();
        let cli_envelope: Value =
            serde_json::from_str(&ok_envelope(&cli_proj, &cli_proj.diagnostics)).unwrap();
        let wasm_envelope: Value =
            serde_json::from_str(&validate_central_config_json(&raw_toml)).unwrap();
        assert_eq!(cli_envelope, wasm_envelope);

        let overrides = CliOverrides {
            default_count: Some(3),
            review_harness: Some("agy".into()),
            ..CliOverrides::default()
        };
        let cli_override_proj =
            validate_with_optional_externals(tmp.path(), None, None, true, None, &overrides)
                .unwrap();
        let cli_override_env: Value = serde_json::from_str(&ok_envelope(
            &cli_override_proj,
            &cli_override_proj.diagnostics,
        ))
        .unwrap();
        let wasm_override_env: Value = serde_json::from_str(&project_central_config_json(
            &raw_toml,
            "",
            &serde_json::to_string(&overrides).unwrap(),
        ))
        .unwrap();
        assert_eq!(cli_override_env, wasm_override_env);
    }

    #[test]
    fn cli_error_and_placement_envelopes_match_wasm() {
        let tmp = tempfile::tempdir().unwrap();
        let bad_path = tmp.path().join("bad.toml");
        let bad_toml = "schema_version = 1\nunknown_field = true\n";
        std::fs::write(&bad_path, bad_toml).unwrap();

        let cli_err = validate_with_optional_externals(
            tmp.path(),
            Some(&bad_path),
            None,
            true,
            None,
            &CliOverrides::default(),
        )
        .unwrap_err();
        let cli_env: Value = serde_json::from_str(&err_envelope(&cli_err)).unwrap();
        let wasm_env: Value =
            serde_json::from_str(&validate_central_config_json(bad_toml)).unwrap();
        assert_eq!(cli_env, wasm_env);

        let req = r#"{"policy":{"user":"u","tenant":"t","task":"k","generation":"g","provider":"codex","model":"m","host":"local","expires":500,"capacity":2},"claim":{"user":"u","tenant":"t","task":"k","generation":"g","provider":"codex","model":"m","host":"local","expires":500},"now":100,"active":0}"#;
        let wasm_place: Value = serde_json::from_str(&admit_local_placement_json(req)).unwrap();
        assert_eq!(wasm_place["ok"], true);
        assert_eq!(wasm_place["data"]["placement"], "local");
    }

    #[test]
    fn embedded_schemas_are_accessible_by_kind() {
        assert!(
            schema_by_kind("central-config")
                .unwrap()
                .contains("central-config/v1")
        );
        assert!(
            schema_by_kind("harness-mapping")
                .unwrap()
                .contains("harness-mappings/v1")
        );
        assert!(
            schema_by_kind("runtime-profiles")
                .unwrap()
                .contains("profiles/v1")
        );
        assert!(schema_by_kind("unknown").is_err());
    }

    #[test]
    fn cli_without_schemas_dir_rejects_unknown_inline_preset() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("config.toml");
        let base = include_str!("../../../.tixology/config.toml");
        let with_typo = format!(
            "{base}\n[agents.presets.good]\nharness = \"codex\"\nmodel = \"gpt-5\"\n[agents.profiles.worker]\nharness = \"codex\"\nmodel = \"gpt-5\"\norchestrator = \"local\"\nplacement = \"local\"\npreset = \"typo\"\n"
        );
        std::fs::write(&cfg_path, with_typo).unwrap();

        let err = validate_with_optional_externals(
            tmp.path(),
            Some(&cfg_path),
            None,
            true,
            None,
            &CliOverrides::default(),
        )
        .unwrap_err();
        assert!(
            err.diagnostics.iter().any(|d| d.code == "unknown_preset"),
            "expected unknown_preset diagnostic, got {err:?}"
        );
    }
}
