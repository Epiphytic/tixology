//! `tix plugin` subcommands delegating to `tixology-plugin-sdk`.

use std::path::{Path, PathBuf};

use tixology_config_core::{CliOverrides, native::load_workspace_config};
use tixology_plugin_sdk::{
    PLUGIN_MANIFEST_SCHEMA_JSON, PluginError, PluginErrorKind, PluginPlatform, PluginRegistry,
    StartupPolicy,
    manifest::manifest_digest_sha256,
    native::{load_registry_from_dir, load_template_manifest},
};

/// Register the four built-in Layer 3 coding harness plugins.
pub fn register_builtin_harness_plugins(registry: &mut PluginRegistry) -> Result<(), PluginError> {
    tixology_plugin_harness::register_all_harness_plugins(registry)
}

/// Register the five built-in Layer 3 cloud and sandbox plugins.
pub fn register_builtin_cloud_and_sandbox_plugins(
    registry: &mut PluginRegistry,
) -> Result<(), PluginError> {
    tixology_plugin_cloud_gcp::register_plugin(registry)?;
    tixology_plugin_cloud_cloudflare::register_plugin(registry)?;
    tixology_plugin_sandbox_devcontainer::register_plugin(registry)?;
    tixology_plugin_sandbox_localvm::register_plugin(registry)?;
    tixology_plugin_sandbox_kubernetes::register_plugin(registry)?;
    Ok(())
}

/// Register all twelve built-in Layer 3 harness, cloud, sandbox, and bridge plugins.
pub fn register_builtin_plugins(registry: &mut PluginRegistry) -> Result<(), PluginError> {
    register_builtin_harness_plugins(registry)?;
    register_builtin_cloud_and_sandbox_plugins(registry)?;
    tixology_ci_ops::register_all_bridge_plugins(registry)?;
    Ok(())
}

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
    /// Resolve central configuration for a harness, cloud, or sandbox plugin target
    Resolve {
        /// Target plugin ID (agy, claude, codex, opencode, gcp, cloudflare, devcontainer, localvm, kubernetes)
        #[arg(long)]
        target: String,
        /// Optional named profile override from central configuration
        #[arg(long)]
        profile: Option<String>,
        /// Optional named model/argument preset from central configuration (harness targets)
        #[arg(long)]
        preset: Option<String>,
        /// Path to repository config TOML (defaults to .tixology/config.toml)
        #[arg(long)]
        config: Option<PathBuf>,
        /// Path to private host overlay TOML (requires 0600 permissions)
        #[arg(long)]
        overlay: Option<PathBuf>,
        /// Ignore the default host overlay (~/.config/tixology/config.toml)
        #[arg(long)]
        no_overlay: bool,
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

fn load_or_builtin_registry(explicit: Option<&Path>) -> Result<PluginRegistry, PluginError> {
    if let Some(dir) = explicit {
        return load_registry_from_dir(dir);
    }
    let default_dir = Path::new("plugins");
    if default_dir.is_dir() {
        load_registry_from_dir(default_dir)
    } else {
        let mut registry = PluginRegistry::new();
        register_builtin_plugins(&mut registry)?;
        Ok(registry)
    }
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
                let registry = load_or_builtin_registry(plugins_dir.as_deref()).map_err(|err| {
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
                let registry = load_or_builtin_registry(plugins_dir.as_deref()).map_err(|err| {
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
                    let dir = resolve_plugins_dir(plugins_dir.as_deref());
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
            Self::Resolve {
                target,
                profile,
                preset,
                config,
                overlay,
                no_overlay,
                json,
            } => {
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
                let value_res: Result<serde_json::Value, PluginError> = match target.as_str() {
                    "agy" | "claude" | "codex" | "opencode" => {
                        tixology_plugin_harness::resolve_harness_config(
                            &resolved.config,
                            Some(target.as_str()),
                            profile.as_deref(),
                            preset.as_deref(),
                            None,
                        )
                        .and_then(|c| {
                            serde_json::to_value(c).map_err(|_| {
                                PluginError::new(
                                    PluginErrorKind::InvalidConfig,
                                    "serialize_error",
                                    "failed to serialize resolved harness config",
                                )
                            })
                        })
                    }
                    "gcp" => tixology_plugin_cloud_gcp::resolve_gcp_config(
                        &resolved.config,
                        profile.as_deref(),
                    )
                    .and_then(|c| {
                        if c.project_id == "placeholder-project" {
                            return Err(PluginError::new(
                                PluginErrorKind::InvalidConfig,
                                "placeholder_config_value",
                                "clouds.gcp.project_id is still set to unusable placeholder 'placeholder-project'",
                            ));
                        }
                        serde_json::to_value(c).map_err(|_| {
                            PluginError::new(
                                PluginErrorKind::InvalidConfig,
                                "serialize_error",
                                "failed to serialize resolved GCP config",
                            )
                        })
                    }),
                    "cloudflare" => tixology_plugin_cloud_cloudflare::resolve_cloudflare_config(
                        &resolved.config,
                        profile.as_deref(),
                    )
                    .and_then(|c| {
                        serde_json::to_value(c).map_err(|_| {
                            PluginError::new(
                                PluginErrorKind::InvalidConfig,
                                "serialize_error",
                                "failed to serialize resolved Cloudflare config",
                            )
                        })
                    }),
                    "devcontainer" => {
                        tixology_plugin_sandbox_devcontainer::resolve_devcontainer_config(
                            &resolved.config,
                            profile.as_deref(),
                        )
                        .and_then(|c| {
                            if c.image_digest == "sha256:placeholder" {
                                return Err(PluginError::new(
                                    PluginErrorKind::InvalidConfig,
                                    "placeholder_config_value",
                                    "sandboxes.devcontainer.image_digest is still set to unusable placeholder 'sha256:placeholder'",
                                ));
                            }
                            serde_json::to_value(c).map_err(|_| {
                                PluginError::new(
                                    PluginErrorKind::InvalidConfig,
                                    "serialize_error",
                                    "failed to serialize resolved devcontainer config",
                                )
                            })
                        })
                    }
                    "localvm" => tixology_plugin_sandbox_localvm::resolve_localvm_config(
                        &resolved.config,
                        profile.as_deref(),
                    )
                    .and_then(|c| {
                        serde_json::to_value(c).map_err(|_| {
                            PluginError::new(
                                PluginErrorKind::InvalidConfig,
                                "serialize_error",
                                "failed to serialize resolved localvm config",
                            )
                        })
                    }),
                    "kubernetes" => tixology_plugin_sandbox_kubernetes::resolve_kubernetes_config(
                        &resolved.config,
                        profile.as_deref(),
                    )
                    .and_then(|c| {
                        serde_json::to_value(c).map_err(|_| {
                            PluginError::new(
                                PluginErrorKind::InvalidConfig,
                                "serialize_error",
                                "failed to serialize resolved kubernetes config",
                            )
                        })
                    }),
                    "github-events" | "beads-sync" | "queue-watcher" => {
                        let settings = resolved
                            .config
                            .plugins
                            .settings
                            .get(target.as_str())
                            .cloned()
                            .unwrap_or_default();
                        serde_json::to_value(settings).map_err(|_| {
                            PluginError::new(
                                PluginErrorKind::InvalidConfig,
                                "serialize_error",
                                "failed to serialize resolved bridge plugin settings",
                            )
                        })
                    }
                    _ => Err(PluginError::new(
                        PluginErrorKind::InvalidConfig,
                        "unknown_plugin_target",
                        "expected target agy, claude, codex, opencode, gcp, cloudflare, devcontainer, localvm, kubernetes, github-events, beads-sync, or queue-watcher",
                    )),
                };
                match value_res {
                    Ok(value) => {
                        if *json {
                            println!("{}", ok_envelope(&value));
                        } else {
                            println!("{value}");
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

    #[test]
    fn builtin_cloud_and_sandbox_plugins_validate_and_resolve() {
        let mut registry = PluginRegistry::new();
        register_builtin_plugins(&mut registry).expect(
            "all twelve built-in harness, cloud, sandbox, and bridge plugins must register",
        );
        assert_eq!(registry.len(), 12);

        let config_path = repo_root().join(".tixology/config.toml");
        let resolved = load_workspace_config(
            repo_root(),
            Some(&config_path),
            None,
            false,
            &CliOverrides::default(),
        )
        .expect("repo central config must load");
        let policy = StartupPolicy {
            platform: PluginPlatform::Macos,
            permission_ceiling: Default::default(),
            require_enabled_registered: false,
            available_secrets: Some(
                [
                    "secret://clouds/gcp/default".to_owned(),
                    "secret://clouds/cloudflare/account".to_owned(),
                    "secret://bridges/github-events/webhook".to_owned(),
                    "secret://bridges/beads-sync/signer".to_owned(),
                    "secret://bridges/queue-watcher/signer".to_owned(),
                ]
                .into_iter()
                .collect(),
            ),
        };
        let report = registry
            .validate_startup(&resolved.config, &policy)
            .expect("all twelve built-in plugins must pass startup validation");
        assert!(report.valid);
        assert_eq!(report.validated_plugins.len(), 12);

        let validate_cmd = PluginCommand::Validate {
            plugins_dir: Some(repo_root().join("plugins")),
            config: Some(config_path.clone()),
            overlay: None,
            no_overlay: true,
            platform: Some("macos".to_owned()),
            require_enabled: false,
            json: true,
        };
        validate_cmd
            .execute()
            .expect("CLI validate must succeed on repository plugins/");

        for target in [
            "agy",
            "claude",
            "codex",
            "opencode",
            "cloudflare",
            "localvm",
            "kubernetes",
        ] {
            let cmd = PluginCommand::Resolve {
                target: target.to_owned(),
                profile: None,
                preset: None,
                config: Some(config_path.clone()),
                overlay: None,
                no_overlay: true,
                json: true,
            };
            cmd.execute()
                .unwrap_or_else(|(_, msg)| panic!("resolve {target} failed: {msg}"));
        }

        // Unusable placeholder defaults in repo config must fail closed with exit code 2.
        for placeholder_target in ["gcp", "devcontainer"] {
            let cmd = PluginCommand::Resolve {
                target: placeholder_target.to_owned(),
                profile: None,
                preset: None,
                config: Some(config_path.clone()),
                overlay: None,
                no_overlay: true,
                json: true,
            };
            let (code, _) = cmd
                .execute()
                .expect_err("placeholder config must fail closed in resolve");
            assert_eq!(code, 2);
        }

        // Real non-placeholder values must resolve cleanly.
        let tmp = tempfile::tempdir().expect("tempdir");
        let real_cfg = tmp.path().join("config.toml");
        std::fs::write(
            &real_cfg,
            r#"
schema_version = 1

[agents]
default_harness = "claude"
default_count = 2
max_count = 4
default_orchestrator = "local"

[agents.presets.custom-claude]
harness = "claude"
model = "custom-model"
args = ["--flag-a", "val-b"]

[clouds.gcp]
enabled = true
project_id = "tix-real-project"
region = "us-central1"
zone = "us-central1-a"
secret_ref = "secret://clouds/gcp/default"

[sandboxes.devcontainer]
image_digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
memory = "4g"
cpus = 3
pids_limit = 512
network = "none"
"#,
        )
        .expect("write real config");
        for target in ["gcp", "devcontainer"] {
            let cmd = PluginCommand::Resolve {
                target: target.to_owned(),
                profile: None,
                preset: None,
                config: Some(real_cfg.clone()),
                overlay: None,
                no_overlay: true,
                json: true,
            };
            cmd.execute()
                .unwrap_or_else(|(_, msg)| panic!("resolve real {target} failed: {msg}"));
        }
        let preset_cmd = PluginCommand::Resolve {
            target: "claude".to_owned(),
            profile: None,
            preset: Some("custom-claude".to_owned()),
            config: Some(real_cfg),
            overlay: None,
            no_overlay: true,
            json: true,
        };
        preset_cmd
            .execute()
            .expect("resolve claude with central config preset must succeed");
    }

    #[test]
    fn dummy_plugin_copied_from_template_validates_through_cli_commands() {
        let root = repo_root();
        let tmp = tempfile::tempdir().expect("tempdir");
        let plugins_dir = tmp.path().join("plugins");
        let dummy_dir = plugins_dir.join("harness/dummy-cli");
        std::fs::create_dir_all(dummy_dir.join("mappings")).expect("create mappings");
        std::fs::create_dir_all(dummy_dir.join("conformance")).expect("create conformance");

        for rel in [
            "plugin.toml",
            "schema.json",
            "SKILL.md",
            "conformance/scenarios.json",
            "mappings/example.json",
        ] {
            let raw = std::fs::read_to_string(root.join("plugins/_template").join(rel))
                .expect("read template file");
            let updated = raw
                .replace("Example Plugin Template", "Dummy CLI Plugin")
                .replace("tixology-plugin-example", "tixology-plugin-dummy-cli")
                .replace("example-plugin", "dummy-cli");
            std::fs::write(dummy_dir.join(rel), updated).expect("write dummy file");
        }

        let cfg_path = tmp.path().join("config.toml");
        std::fs::write(
            &cfg_path,
            r#"
schema_version = 1

[plugins]
enabled = ["dummy-cli"]

[plugins.settings.dummy-cli]
mode = "local"
timeout_seconds = 15
"#,
        )
        .expect("write dummy central config");

        let list_cmd = PluginCommand::List {
            plugins_dir: Some(plugins_dir.clone()),
            json: true,
        };
        list_cmd
            .execute()
            .expect("CLI list must discover dummy plugin copied from _template");

        let validate_cmd = PluginCommand::Validate {
            plugins_dir: Some(plugins_dir),
            config: Some(cfg_path),
            overlay: None,
            no_overlay: true,
            platform: Some("macos".to_owned()),
            require_enabled: true,
            json: true,
        };
        validate_cmd
            .execute()
            .expect("CLI validate must accept dummy plugin copied from _template");
    }
}
