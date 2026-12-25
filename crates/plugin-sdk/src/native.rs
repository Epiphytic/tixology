//! Native filesystem plugin loader reusing `tixology_config_core::native`
//! bounded reads and rejecting symlinks or mismatched directory layouts.

use std::{fs, path::Path};

use serde_json::Value;
use tixology_config_core::{native::read_bounded_file, parse::parse_json_unique};

use crate::{
    error::{PluginError, PluginErrorKind},
    manifest::{PluginKind, PluginManifest, parse_manifest_toml},
    registry::PluginRegistry,
    validate::is_safe_relative_path,
};

const KIND_DIRS: [(&str, PluginKind); 4] = [
    ("harness", PluginKind::Harness),
    ("cloud", PluginKind::Cloud),
    ("sandbox", PluginKind::Sandbox),
    ("bridge", PluginKind::Bridge),
];

fn ensure_not_symlink(path: &Path) -> Result<fs::Metadata, PluginError> {
    let meta = fs::symlink_metadata(path).map_err(|err| {
        PluginError::new(
            PluginErrorKind::Io,
            "io_error",
            format!("failed to stat '{}': {err}", path.display()),
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err(PluginError::new(
            PluginErrorKind::Io,
            "unsafe_symlink",
            format!("refusing to follow symlink '{}'", path.display()),
        ));
    }
    Ok(meta)
}

fn ensure_optional_safe_dir_member(plugin_dir: &Path, rel: &str) -> Result<(), PluginError> {
    if !is_safe_relative_path(rel) {
        return Err(PluginError::new(
            PluginErrorKind::InvalidManifest,
            "invalid_relative_path",
            "declared plugin path is not a safe relative path",
        ));
    }
    let joined = plugin_dir.join(rel);
    match fs::symlink_metadata(&joined) {
        Ok(meta) if meta.file_type().is_symlink() => Err(PluginError::new(
            PluginErrorKind::Io,
            "unsafe_symlink",
            format!("refusing to follow symlink '{}'", joined.display()),
        )),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(PluginError::new(
            PluginErrorKind::Io,
            "io_error",
            format!("failed to stat '{}': {err}", joined.display()),
        )),
    }
}

pub fn load_manifest_file(path: &Path) -> Result<PluginManifest, PluginError> {
    ensure_not_symlink(path)?;
    let raw = read_bounded_file(path, false).map_err(PluginError::from)?;
    parse_manifest_toml(&raw)
}

fn load_optional_plugin_schema(
    plugin_dir: &Path,
    schema_rel: &str,
) -> Result<Option<Value>, PluginError> {
    if !is_safe_relative_path(schema_rel) {
        return Err(PluginError::new(
            PluginErrorKind::InvalidManifest,
            "invalid_relative_path",
            "config.schema_path is not a safe relative path",
        ));
    }
    let path = plugin_dir.join(schema_rel);
    match fs::symlink_metadata(&path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(PluginError::new(
                    PluginErrorKind::Io,
                    "unsafe_symlink",
                    format!("refusing to follow symlink '{}'", path.display()),
                ));
            }
            let raw = read_bounded_file(&path, false).map_err(PluginError::from)?;
            let value = parse_json_unique(&raw).map_err(PluginError::from)?;
            if !value.is_object() {
                return Err(PluginError::new(
                    PluginErrorKind::InvalidManifest,
                    "invalid_plugin_schema",
                    "plugin schema.json must be a JSON object",
                ));
            }
            Ok(Some(value))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(PluginError::new(
            PluginErrorKind::Io,
            "io_error",
            format!("failed to stat '{}': {err}", path.display()),
        )),
    }
}

pub fn load_template_manifest(plugins_dir: &Path) -> Result<PluginManifest, PluginError> {
    ensure_not_symlink(plugins_dir)?;
    let template_dir = plugins_dir.join("_template");
    let meta = ensure_not_symlink(&template_dir)?;
    if !meta.file_type().is_dir() {
        return Err(PluginError::new(
            PluginErrorKind::Io,
            "invalid_file_type",
            format!("'{}' must be a directory", template_dir.display()),
        ));
    }
    let manifest = load_manifest_file(&template_dir.join("plugin.toml"))?;
    if let Some(rel) = &manifest.config.schema_path {
        let _ = load_optional_plugin_schema(&template_dir, rel)?;
    }
    if let Some(rel) = &manifest.skill_path {
        ensure_optional_safe_dir_member(&template_dir, rel)?;
    }
    if let Some(rel) = &manifest.mappings_dir {
        ensure_optional_safe_dir_member(&template_dir, rel)?;
    }
    if let Some(rel) = &manifest.conformance_dir {
        ensure_optional_safe_dir_member(&template_dir, rel)?;
    }
    Ok(manifest)
}

pub fn load_registry_from_dir(plugins_dir: &Path) -> Result<PluginRegistry, PluginError> {
    let root_meta = ensure_not_symlink(plugins_dir)?;
    if !root_meta.file_type().is_dir() {
        return Err(PluginError::new(
            PluginErrorKind::Io,
            "invalid_file_type",
            format!("'{}' must be a directory", plugins_dir.display()),
        ));
    }

    let mut registry = PluginRegistry::new();
    for (dir_name, expected_kind) in KIND_DIRS {
        let kind_dir = plugins_dir.join(dir_name);
        match fs::symlink_metadata(&kind_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(PluginError::new(
                        PluginErrorKind::Io,
                        "unsafe_symlink",
                        format!("refusing to follow symlink '{}'", kind_dir.display()),
                    ));
                }
                if !meta.file_type().is_dir() {
                    return Err(PluginError::new(
                        PluginErrorKind::Io,
                        "invalid_file_type",
                        format!("'{}' must be a directory", kind_dir.display()),
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(PluginError::new(
                    PluginErrorKind::Io,
                    "io_error",
                    format!("failed to stat '{}': {err}", kind_dir.display()),
                ));
            }
        }

        let mut entries = Vec::new();
        let read_dir = fs::read_dir(&kind_dir).map_err(|err| {
            PluginError::new(
                PluginErrorKind::Io,
                "io_error",
                format!("failed to read '{}': {err}", kind_dir.display()),
            )
        })?;
        for entry in read_dir {
            let entry = entry.map_err(|err| {
                PluginError::new(PluginErrorKind::Io, "io_error", err.to_string())
            })?;
            entries.push(entry.path());
        }
        entries.sort();

        for plugin_dir in entries {
            let Some(folder_name) = plugin_dir.file_name().and_then(|n| n.to_str()) else {
                return Err(PluginError::new(
                    PluginErrorKind::Io,
                    "invalid_path",
                    "plugin directory name must be valid UTF-8",
                ));
            };
            if folder_name == "_template" || folder_name.starts_with('.') {
                continue;
            }
            let meta = ensure_not_symlink(&plugin_dir)?;
            if !meta.file_type().is_dir() {
                continue;
            }
            let manifest_path = plugin_dir.join("plugin.toml");
            let manifest = load_manifest_file(&manifest_path)?;
            if manifest.kind != expected_kind {
                return Err(PluginError::new(
                    PluginErrorKind::InvalidManifest,
                    "plugin_kind_directory_mismatch",
                    format!(
                        "plugin '{}' declares kind '{}' under directory '{dir_name}'",
                        manifest.id, manifest.kind
                    ),
                ));
            }
            if manifest.id != folder_name {
                return Err(PluginError::new(
                    PluginErrorKind::InvalidManifest,
                    "plugin_id_directory_mismatch",
                    format!(
                        "plugin manifest id '{}' does not match directory '{folder_name}'",
                        manifest.id
                    ),
                ));
            }
            if let Some(rel) = &manifest.skill_path {
                ensure_optional_safe_dir_member(&plugin_dir, rel)?;
            }
            if let Some(rel) = &manifest.mappings_dir {
                ensure_optional_safe_dir_member(&plugin_dir, rel)?;
            }
            if let Some(rel) = &manifest.conformance_dir {
                ensure_optional_safe_dir_member(&plugin_dir, rel)?;
            }
            let schema = match &manifest.config.schema_path {
                Some(rel) => load_optional_plugin_schema(&plugin_dir, rel)?,
                None => None,
            };
            registry.register(manifest, schema)?;
        }
    }

    Ok(registry)
}
