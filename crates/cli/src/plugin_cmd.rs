//! `tix plugin` subcommands delegating to `tixology-plugin-sdk`.

use std::path::{Path, PathBuf};

use tixology_config_core::{CliOverrides, native::load_workspace_config};
use tixology_plugin_sdk::{
    PLUGIN_MANIFEST_SCHEMA_JSON, PluginError, PluginErrorKind, PluginPlatform, StartupPolicy,
    manifest::manifest_digest_sha256,
    native::{load_registry_from_dir, load_template_manifest},
};

#[derive(clap::Subcommand)]
pub enum PluginCommand {
    /// Validate plugin manifests and startup bindings against central configuration
    Validate {
        /// Path to plugins directory (defaults to plugins/)
        #[arg(long)]
        plugins_dir: Option<PathBuf>,
        /// Path to repository config TOML (defaults to .tixology/config.toml)
        #[arg(long)]
        config: Option<PathBuf>,
        /// Path to private host overlay TOML (requires 0600 permissions)
        #[arg(long)]
        overlay: Option<PathBuf>,
        /// Ignore the default host overlay (~/.config/tixology/config.toml)
        #[arg(long)]
        no_overlay: bool,
        /// Target platform for compatibility checks
        #[arg(long)]
        platform: Option<String>,
        /// Fail if any plugin listed in plugins.enabled is not registered
        #[arg(long)]
        require_enabled: bool,
        /// Emit canonical JSON output
        #[arg(long)]
        json: bool,
    },
    /// List registered plugins discovered under plugins/<kind>/<id>/
    List {
        /// Path to plugins directory (defaults to plugins/)
        #[arg(long)]
        plugins_dir: Option<PathBuf>,
        /// Emit canonical JSON output
        #[arg(long)]
        json: bool,
    },
    /// Print the embedded plugin manifest JSON Schema (Draft 2020-12)
    Schema,
    /// Validate the plugin scaffold template under plugins/_template/
    CheckTemplate {
        /// Path to plugins directory (defaults to plugins/)
        #[arg(long)]
        plugins_dir: Option<PathBuf>,
        /// Emit canonical JSON output
        #[arg(long)]
        json: bool,
    },
}

fn ok_envelope<T: serde::Serialize>(data: &T) -> String {
    serde_json::json!({
        "ok": true,
        "data": data,
    })
    .to_string()
}

fn err_envelope(error: &PluginError) -> String {
    serde_json::json!({
        "ok": false,
        "error": error,
    })
    .to_string()
}

fn parse_platform(raw: Option<&str>) -> Result<PluginPlatform, PluginError> {
    let selected = match raw {
        Some(value) => value,
        None => {
            if cfg!(target_os = "macos") {
                "macos"
            } else if cfg!(target_os = "windows") {
                "windows"
            } else {
                "linux"
            }
        }
    };
    match selected {
        "macos" => Ok(PluginPlatform::Macos),
        "linux" => Ok(PluginPlatform::Linux),
        "windows" => Ok(PluginPlatform::Windows),
        "wasm32" => Ok(PluginPlatform::Wasm32),
        _ => Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_platform",
            "expected platform macos, linux, windows, or wasm32",
        )),
    }
}

fn resolve_plugins_dir(explicit: Option<&Path>) -> PathBuf {
    explicit
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("plugins"))
}

fn exit_code_for_error(error: &PluginError) -> u8 {
    if error.is_validation_or_input() { 2 } else { 1 }
}

impl PluginCommand {
    pub fn execute(&self) -> Result<(), (u8, String)> {
        match self {
            Self::Validate {
                plugins_dir,
                config,
                overlay,
                no_overlay,
                platform,
                require_enabled,
                json,
            } => {
                let target_platform = parse_platform(platform.as_deref()).map_err(|err| {
                    if *json {
                        println!("{}", err_envelope(&err));
                        (exit_code_for_error(&err), String::new())
                    } else {
                        (exit_code_for_error(&err), err.to_string())
                    }
                })?;
                let dir = resolve_plugins_dir(plugins_dir.as_deref());
                let registry = load_registry_from_dir(&dir).map_err(|err| {
                    if *json {
                        println!("{}", err_envelope(&err));
                        (exit_code_for_error(&err), String::new())
                    } else {
                        (exit_code_for_error(&err), err.to_string())
                    }
                })?;
                let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
                let resolved = load_workspace_config(
                    &cwd,
                    config.as_deref(),
                    overlay.as_deref(),
                    !*no_overlay,
                    &CliOverrides::default(),
                )
                .map_err(|err| {
                    let perr = PluginError::from(err);
                    if *json {
                        println!("{}", err_envelope(&perr));
                        (exit_code_for_error(&perr), String::new())
                    } else {
                        (exit_code_for_error(&perr), perr.to_string())
                    }
                })?;
                let policy = StartupPolicy {
                    platform: target_platform,
                    permission_ceiling: Default::default(),
                    require_enabled_registered: *require_enabled,
                    available_secrets: None,
                };
                match registry.validate_startup(&resolved.config, &policy) {
                    Ok(report) => {
                        if *json {
                            println!("{}", ok_envelope(&report));
                        } else {
                            println!(
                                "ok: validated {} plugin(s) (digest {})",
                                report.validated_plugins.len(),
                                report.registry_digest_sha256
                            );
                        }
                        Ok(())
                    }
                    Err(err) => {
                        if *json {
                            println!("{}", err_envelope(&err));
                            Err((exit_code_for_error(&err), String::new()))
                        } else {
                            Err((exit_code_for_error(&err), err.to_string()))
                        }
                    }
                }
            }
            Self::List { plugins_dir, json } => {
                let dir = resolve_plugins_dir(plugins_dir.as_deref());
                let registry = load_registry_from_dir(&dir).map_err(|err| {
                    if *json {
                        println!("{}", err_envelope(&err));
                        (exit_code_for_error(&err), String::new())
                    } else {
                        (exit_code_for_error(&err), err.to_string())
                    }
                })?;
                let projection = registry.projection();
                if *json {
                    println!("{}", ok_envelope(&projection));
                } else if projection.plugins.is_empty() {
                    println!("no plugins registered under '{}'", dir.display());
                } else {
                    for plugin in &projection.plugins {
                        println!(
                            "{}\t{}\t{}\t{}",
                            plugin.id, plugin.kind, plugin.version, plugin.config_section
                        );
                    }
                }
                Ok(())
            }
            Self::Schema => {
                print!("{PLUGIN_MANIFEST_SCHEMA_JSON}");
                Ok(())
            }
            Self::CheckTemplate { plugins_dir, json } => {
                let dir = resolve_plugins_dir(plugins_dir.as_deref());
                match load_template_manifest(&dir) {
                    Ok(manifest) => {
                        let digest = manifest_digest_sha256(&manifest);
                        if *json {
                            println!(
                                "{}",
                                ok_envelope(&serde_json::json!({
                                    "manifest": manifest,
                                    "digest_sha256": digest,
                                }))
                            );
                        } else {
                            println!("ok: template '{}' ({digest})", manifest.id);
                        }
                        Ok(())
                    }
                    Err(err) => {
                        if *json {
                            println!("{}", err_envelope(&err));
                            Err((exit_code_for_error(&err), String::new()))
                        } else {
                            Err((exit_code_for_error(&err), err.to_string()))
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

    fn repo_root() -> &'static Path {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
    }

    #[test]
    fn check_template_and_list_succeed_for_repository_plugins_dir() {
        let plugins_dir = repo_root().join("plugins");
        let check = PluginCommand::CheckTemplate {
            plugins_dir: Some(plugins_dir.clone()),
            json: true,
        };
        check.execute().expect("template check must succeed");

        let list = PluginCommand::List {
            plugins_dir: Some(plugins_dir),
            json: true,
        };
        list.execute().expect("list must succeed");
    }

    #[test]
    fn invalid_platform_exits_with_validation_code() {
        let err = parse_platform(Some("solaris")).unwrap_err();
        assert_eq!(exit_code_for_error(&err), 2);
        assert_eq!(err.code, "invalid_platform");
    }
}
