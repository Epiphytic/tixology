//! Native filesystem loader with bounded `O_NOFOLLOW | O_NONBLOCK` reads and
//! private-mode enforcement for `~/.config/tixology/config.toml`.

use std::{
    env, fs,
    io::Read,
    path::{Path, PathBuf},
};

use crate::{
    MAX_CONFIG_FILE_BYTES,
    error::{ConfigError, sanitize_serde_error},
    mappings::{
        HarnessMapping, RuntimeProfiles, validate_harness_mapping_json,
        validate_runtime_profiles_json,
    },
    merge::{ConfigSource, ResolvedConfig, resolve_central_config},
    model::{CliOverrides, SearchConfig},
    parse::parse_json_unique,
    validate::validate_central_config,
};

pub fn default_host_overlay_path() -> Option<PathBuf> {
    if let Some(xdg) = env::var_os("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        return Some(PathBuf::from(xdg).join("tixology/config.toml"));
    }
    env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(|home| PathBuf::from(home).join(".config/tixology/config.toml"))
}

pub fn read_bounded_file(path: &Path, require_private_mode: bool) -> Result<String, ConfigError> {
    #[cfg(unix)]
    {
        use std::{ffi::CString, os::fd::FromRawFd, os::unix::ffi::OsStrExt};

        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| ConfigError::new("invalid_path", "configuration path contains NUL"))?;
        // Safety: c_path is valid NUL-terminated memory; flags prevent symlink traversal and blocking.
        let fd = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ELOOP) {
                return Err(ConfigError::new(
                    "unsafe_symlink",
                    format!("refusing to read symlink '{}'", path.display()),
                ));
            }
            return Err(ConfigError::new(
                "io_error",
                format!("failed to open '{}': {err}", path.display()),
            ));
        }
        // Safety: fd is uniquely owned and opened successfully above.
        let mut file = unsafe { fs::File::from_raw_fd(fd) };
        let mut stat_buf = std::mem::MaybeUninit::<libc::stat>::uninit();
        // Safety: fd is open and stat_buf is valid writable memory.
        if unsafe { libc::fstat(fd, stat_buf.as_mut_ptr()) } != 0 {
            let err = std::io::Error::last_os_error();
            return Err(ConfigError::new(
                "io_error",
                format!("failed to stat '{}': {err}", path.display()),
            ));
        }
        // Safety: fstat succeeded above.
        let info = unsafe { stat_buf.assume_init() };
        if (info.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(ConfigError::new(
                "invalid_file_type",
                format!("'{}' must be a regular file", path.display()),
            ));
        }
        if require_private_mode {
            // Safety: geteuid has no preconditions.
            let euid = unsafe { libc::geteuid() };
            if info.st_uid != euid {
                return Err(ConfigError::new(
                    "unsafe_owner",
                    format!("'{}' must be owned by the current user", path.display()),
                ));
            }
            if (info.st_mode & 0o077) != 0 {
                return Err(ConfigError::new(
                    "unsafe_permissions",
                    format!(
                        "'{}' must have private permissions (0600 or stricter)",
                        path.display()
                    ),
                ));
            }
        }
        let mut buf = Vec::new();
        let read_limit = (MAX_CONFIG_FILE_BYTES as u64) + 1;
        file.by_ref()
            .take(read_limit)
            .read_to_end(&mut buf)
            .map_err(|err| {
                ConfigError::new(
                    "io_error",
                    format!("failed to read '{}': {err}", path.display()),
                )
            })?;
        if buf.len() > MAX_CONFIG_FILE_BYTES {
            return Err(ConfigError::new(
                "file_too_large",
                format!(
                    "'{}' exceeds {MAX_CONFIG_FILE_BYTES} byte limit",
                    path.display()
                ),
            ));
        }
        String::from_utf8(buf).map_err(|err| {
            ConfigError::new(
                "invalid_utf8",
                format!("'{}' is not valid UTF-8: {err}", path.display()),
            )
        })
    }

    #[cfg(not(unix))]
    {
        let _ = require_private_mode;
        let meta = fs::symlink_metadata(path).map_err(|err| {
            ConfigError::new(
                "io_error",
                format!("failed to stat '{}': {err}", path.display()),
            )
        })?;
        if !meta.file_type().is_file() {
            return Err(ConfigError::new(
                "invalid_file_type",
                format!("'{}' must be a regular file", path.display()),
            ));
        }
        let mut file = fs::File::open(path).map_err(|err| {
            ConfigError::new(
                "io_error",
                format!("failed to open '{}': {err}", path.display()),
            )
        })?;
        let mut buf = Vec::new();
        let read_limit = (MAX_CONFIG_FILE_BYTES as u64) + 1;
        file.by_ref()
            .take(read_limit)
            .read_to_end(&mut buf)
            .map_err(|err| {
                ConfigError::new(
                    "io_error",
                    format!("failed to read '{}': {err}", path.display()),
                )
            })?;
        if buf.len() > MAX_CONFIG_FILE_BYTES {
            return Err(ConfigError::new(
                "file_too_large",
                format!(
                    "'{}' exceeds {MAX_CONFIG_FILE_BYTES} byte limit",
                    path.display()
                ),
            ));
        }
        String::from_utf8(buf).map_err(|err| {
            ConfigError::new(
                "invalid_utf8",
                format!("'{}' is not valid UTF-8: {err}", path.display()),
            )
        })
    }
}

fn read_optional_file(
    path: &Path,
    require_private_mode: bool,
) -> Result<Option<String>, ConfigError> {
    match fs::symlink_metadata(path) {
        Ok(_) => read_bounded_file(path, require_private_mode).map(Some),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(ConfigError::new(
            "io_error",
            format!("failed to stat '{}': {err}", path.display()),
        )),
    }
}

pub fn load_workspace_config(
    repo_root: &Path,
    explicit_config: Option<&Path>,
    explicit_overlay: Option<&Path>,
    load_default_overlay: bool,
    cli_overrides: &CliOverrides,
) -> Result<ResolvedConfig, ConfigError> {
    let repo_toml = if let Some(cfg_path) = explicit_config {
        Some(read_bounded_file(cfg_path, false)?)
    } else {
        read_optional_file(&repo_root.join(".tixology/config.toml"), false)?
    };

    let overlay_toml = if let Some(ov_path) = explicit_overlay {
        Some(read_bounded_file(ov_path, true)?)
    } else if load_default_overlay {
        match default_host_overlay_path() {
            Some(path) => read_optional_file(&path, true)?,
            None => None,
        }
    } else {
        None
    };

    let mut resolved =
        resolve_central_config(repo_toml.as_deref(), overlay_toml.as_deref(), cli_overrides)?;

    // Compatibility fallback: load `.tixology/code-search.json` if `[search]` is unset.
    if resolved.config.search.is_none()
        && let Some(raw_search) =
            read_optional_file(&repo_root.join(".tixology/code-search.json"), false)?
    {
        let value = parse_json_unique(&raw_search)?;
        let search: SearchConfig = serde_json::from_value(value)
            .map_err(|err| ConfigError::new("schema_error", sanitize_serde_error(&err)))?;
        resolved.config.search = Some(search);
        resolved
            .sources
            .insert("search".into(), ConfigSource::RepoConfig);
        resolved.diagnostics = validate_central_config(&resolved.config);
        if crate::validate::has_errors(&resolved.diagnostics) {
            return Err(ConfigError::with_diagnostics(
                "validation_error",
                "compatibility .tixology/code-search.json failed validation",
                resolved.diagnostics,
            ));
        }
    }

    Ok(resolved)
}

pub fn load_harness_mappings(schemas_dir: &Path) -> Result<Vec<HarnessMapping>, ConfigError> {
    let dir = schemas_dir.join("harness-mappings/v1");
    let entries = fs::read_dir(&dir).map_err(|err| {
        ConfigError::new(
            "io_error",
            format!("failed to read '{}': {err}", dir.display()),
        )
    })?;
    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| ConfigError::new("io_error", err.to_string()))?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("json")
            && path.file_name().and_then(|n| n.to_str()) != Some("schema.json")
        {
            paths.push(path);
        }
    }
    paths.sort();
    let mut mappings = Vec::with_capacity(paths.len());
    for path in paths {
        let raw = read_bounded_file(&path, false)?;
        let mapping = validate_harness_mapping_json(&raw).map_err(|err| {
            ConfigError::with_diagnostics(
                err.code,
                format!("{}: {}", path.display(), err.message),
                err.diagnostics,
            )
        })?;
        mappings.push(mapping);
    }
    Ok(mappings)
}

pub fn load_runtime_profiles(schemas_dir: &Path) -> Result<RuntimeProfiles, ConfigError> {
    let path = schemas_dir.join("profiles/v1/runtime-profiles.json");
    let raw = read_bounded_file(&path, false)?;
    validate_runtime_profiles_json(&raw).map_err(|err| {
        ConfigError::with_diagnostics(
            err.code,
            format!("{}: {}", path.display(), err.message),
            err.diagnostics,
        )
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn inaccessible_overlay_dir_fails_closed() {
        // Root bypasses directory mode 000 permission checks.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let restricted = tmp.path().join("restricted");
        fs::create_dir_all(&restricted).unwrap();
        let overlay = restricted.join("config.toml");
        fs::write(&overlay, "[agents]\ndefault_count = 2\n").unwrap();
        fs::set_permissions(&overlay, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&restricted, fs::Permissions::from_mode(0o000)).unwrap();

        let err = read_optional_file(&overlay, true).unwrap_err();
        // Restore permissions before asserting so tempdir cleanup succeeds.
        let _ = fs::set_permissions(&restricted, fs::Permissions::from_mode(0o700));
        assert_eq!(err.code, "io_error");
    }

    #[test]
    fn missing_optional_overlay_returns_none() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("does-not-exist.toml");
        assert!(read_optional_file(&missing, true).unwrap().is_none());
    }
}
