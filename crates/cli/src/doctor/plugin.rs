use std::{
    env, fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

use serde_json::Value;

use super::{Check, bounded_file, json_file};

const MAX_CACHE_ENTRIES: usize = 32;
const ROOT: &str = "plugins/cache/tixology/agent-turn";

pub(super) const PACKAGED: &str = include_str!("../../../../integrations/agent-turn/plugin.json");

pub(super) fn version(value: &str) -> bool {
    let parts: Vec<_> = value.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|part| part.parse::<u16>().is_ok_and(|n| n.to_string() == *part))
}

fn safe_directory(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_dir())
}

enum Selection {
    Selected(PathBuf),
    Missing,
    Ambiguous,
    Invalid,
}

fn select(directory: Option<PathBuf>, pin: Option<&str>) -> Selection {
    if let Some(path) = directory.or_else(|| {
        if pin.is_some() {
            None
        } else {
            env::var_os("CLAUDE_PLUGIN_ROOT").map(PathBuf::from)
        }
    }) {
        return if path.is_absolute() && safe_directory(&path) {
            Selection::Selected(path)
        } else {
            Selection::Invalid
        };
    }
    let Some(home) = codex_home() else {
        return Selection::Missing;
    };
    let root = home.join(ROOT);
    if let Some(pin) = pin {
        let path = root.join(pin);
        return if safe_directory(&path) {
            Selection::Selected(path)
        } else {
            Selection::Missing
        };
    }
    let Ok(entries) = fs::read_dir(&root) else {
        return Selection::Missing;
    };
    let mut candidate = None;
    for (index, entry) in entries.enumerate() {
        if index >= MAX_CACHE_ENTRIES {
            return Selection::Ambiguous;
        }
        let Ok(entry) = entry else {
            return Selection::Invalid;
        };
        if entry.file_name().to_str().is_some_and(version)
            && safe_directory(&entry.path())
            && candidate.replace(entry.path()).is_some()
        {
            return Selection::Ambiguous;
        }
    }
    candidate.map_or(Selection::Missing, Selection::Selected)
}

fn codex_home() -> Option<PathBuf> {
    env::var_os("CODEX_HOME")
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|home| PathBuf::from(home).join(".codex")))
        .filter(|home| home.is_absolute())
}

pub(super) fn check_codex_marketplace(checks: &mut Vec<Check>) {
    if [
        "CLAUDE_PLUGIN_ROOT",
        "TIXOLOGY_CODEX_RELEASE_PIN",
        "TIXOLOGY_CODEX_RELEASE_HOOK_SOURCE",
    ]
    .iter()
    .any(|key| env::var_os(key).is_some())
    {
        return;
    }
    let Some(home) = codex_home() else {
        return;
    };
    let Ok(bytes) = bounded_file(&home.join("config.toml"), |metadata| {
        // SAFETY: geteuid has no pointer arguments and does not change process state.
        metadata.mode() & 0o022 == 0 && metadata.uid() == unsafe { libc::geteuid() }
    }) else {
        return;
    };
    let Some(config) = std::str::from_utf8(&bytes)
        .ok()
        .and_then(|text| text.parse::<toml_edit::DocumentMut>().ok())
    else {
        return;
    };
    let enabled = config
        .get("plugins")
        .and_then(|plugins| plugins.get("agent-turn@tixology"))
        .and_then(|plugin| plugin.get("enabled"))
        .and_then(toml_edit::Item::as_bool);
    let canonical = config
        .get("marketplaces")
        .and_then(|markets| markets.get("tixology"))
        .and_then(toml_edit::Item::as_table_like)
        .is_some_and(|source| {
            source.len() == 2
                && source.get("source_type").and_then(toml_edit::Item::as_str) == Some("git")
                && source.get("source").and_then(toml_edit::Item::as_str)
                    == Some("https://github.com/Epiphytic/tixology.git")
        });
    if enabled == Some(true) && canonical {
        checks.push(Check::warning(
            "codex_hook_marketplace_unprotected",
            "Codex can refresh the enabled agent-turn Git marketplace. Close all Codex sessions, then run bash setup.sh --protect-codex-hooks in a verified Tixology checkout.",
        ));
    }
}

const HOOKS: &str = include_str!("../../../../integrations/agent-turn/hooks/hooks.json");

fn valid_hook(path: &Path, handler: &Value) -> bool {
    let Some(command) = handler["command"].as_str() else {
        return false;
    };
    let Some((script, args)) = command
        .strip_prefix("python3 \"${CLAUDE_PLUGIN_ROOT}/scripts/")
        .and_then(|command| command.split_once('"'))
    else {
        return false;
    };
    handler["type"] == "command"
        && script.ends_with(".py")
        && script
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        && args
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b' ' | b'-' | b'_'))
        && fs::symlink_metadata(path.join("scripts").join(script))
            .is_ok_and(|metadata| metadata.is_file())
}

fn valid_hooks(path: &Path, manifest: &Value, matching_version: bool) -> bool {
    if !safe_directory(&path.join("scripts")) || !safe_directory(&path.join("hooks")) {
        return false;
    }
    let Some(events) = manifest["hooks"].as_object() else {
        return false;
    };
    if matching_version && serde_json::from_str::<Value>(HOOKS).as_ref().ok() != Some(manifest) {
        return false;
    }
    ["Stop", "PostToolUse", "SessionStart"]
        .into_iter()
        .all(|event| events.contains_key(event))
        && events.values().all(|groups| {
            groups.as_array().is_some_and(|groups| {
                !groups.is_empty()
                    && groups.iter().all(|group| {
                        group["hooks"].as_array().is_some_and(|hooks| {
                            !hooks.is_empty()
                                && hooks.iter().all(|handler| valid_hook(path, handler))
                        })
                    })
            })
        })
}

pub(super) fn inspect(
    directory: Option<PathBuf>,
    pin: Option<&str>,
    checks: &mut Vec<Check>,
) -> Option<String> {
    if pin.is_some_and(|pin| !version(pin)) {
        checks.push(Check::warning(
            "plugin_pin_invalid",
            "Select a three-part agent-turn version.",
        ));
        return None;
    }
    let path = match select(directory, pin) {
        Selection::Selected(path) => path,
        Selection::Missing => {
            checks.push(Check::warning(
                "plugin_missing",
                "Install a reviewed agent-turn package or select its directory.",
            ));
            return None;
        }
        Selection::Ambiguous => {
            checks.push(Check::warning(
                "plugin_selection_required",
                "Select the version used by this host with --plugin-version or --plugin-dir.",
            ));
            return None;
        }
        Selection::Invalid => {
            checks.push(Check::warning(
                "plugin_directory_invalid",
                "Select an absolute regular agent-turn package directory.",
            ));
            return None;
        }
    };
    let metadata = json_file(&path.join("plugin.json")).unwrap_or(Value::Null);
    let Some(installed) = metadata["version"]
        .as_str()
        .filter(|installed| version(installed) && metadata["name"] == "agent-turn")
    else {
        checks.push(Check::warning(
            "plugin_metadata_invalid",
            "Select a reviewed package with valid agent-turn metadata.",
        ));
        return None;
    };
    let expected = serde_json::from_str::<Value>(PACKAGED).unwrap_or(Value::Null);
    if pin.is_some_and(|pin| pin != installed) {
        checks.push(Check::warning(
            "plugin_pin_mismatch",
            "Select the package named by the pinned version.",
        ));
    } else if expected["version"] != installed {
        checks.push(Check::warning(
            "plugin_version_drift",
            "Review CLI and plugin protocol compatibility before changing the selected pin.",
        ));
    } else {
        checks.push(Check::ok(
            "plugin_version_matches",
            "The package version matches the CLI source.",
        ));
    }
    let valid = safe_directory(&path.join("hooks"))
        && json_file(&path.join("hooks/hooks.json"))
            .is_ok_and(|manifest| valid_hooks(&path, &manifest, expected["version"] == installed));
    checks.push(if valid {
        Check::ok("hook_files_present", "The selected hook declarations and script files are present.")
    } else {
        Check::warning("hook_files_invalid", "Compare the package with the reviewed hook inventory and restore missing or changed files.")
    });
    checks.push(Check::info(
        "hook_trust_unverified",
        "In Codex, use /hooks to inspect actual enablement and trust for this checkout.",
    ));
    Some(installed.to_owned())
}
