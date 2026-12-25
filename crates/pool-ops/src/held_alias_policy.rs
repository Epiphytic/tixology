//! Isolated held-provider alias policy verification matching
//! `integrations/native-pool/held_alias_policy.py`.

use std::{
    collections::BTreeSet,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use serde_json::{Value, json};

use crate::{
    error::{PoolOpsError, PoolResult},
    fs_and_proc::{
        ensure_private_dir, is_git_sha_hex, is_sha256_hex, open_private_read, read_private_json,
        sha256_hex,
    },
};

pub const AUTHORIZATION_FILE: &str = "held-alias-authorization.json";
pub const LEDGER_FILE: &str = ".held-alias-rollback";

pub const ALIAS_MODES: &[(&str, u32)] = &[
    ("held_alias_policy.py", 0o600),
    ("held_alias_provider.py", 0o600),
    ("launch-held.py", 0o700),
    ("held-bin/codex", 0o700),
    ("rollover-held.py", 0o700),
    ("recover-held.py", 0o700),
];

pub const SHARED_FILES: &[&str] = &[
    "launch.py",
    "bin/codex",
    "rollover.py",
    "guardian.py",
    "builder_roster.py",
    "detached_reassignment.py",
    "plugin_runtime.py",
    "detached_release.py",
    "expired_reassignment.py",
    "recovery-common.py",
    "provider_capacity.py",
];

/// Encode a JSON string with Python's default `ensure_ascii=True` escaping.
fn write_ensure_ascii_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c if (c as u32) <= 0x7f => out.push(c),
            c if (c as u32) <= 0xffff => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
}

/// Compute deterministic SHA-256 tree digest of a plugin directory, refusing
/// `__pycache__`, `.pyc`, symlinks, or unsafe modes.
pub fn plugin_digest(plugin: &Path) -> PoolResult<String> {
    let canon = plugin
        .canonicalize()
        .map_err(|_| PoolOpsError::new("insecure_path", "plugin tree must exist"))?;
    if !canon.is_dir() || canon != plugin {
        return Err(PoolOpsError::new(
            "insecure_path",
            "held alias requires a canonical plugin tree",
        ));
    }
    let mut entries: Vec<(String, u32, Option<String>)> = Vec::new();
    walk_plugin(&canon, &canon, &mut entries)?;
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut encoded = String::from("[");
    for (idx, (rel, mode, digest)) in entries.into_iter().enumerate() {
        if idx > 0 {
            encoded.push(',');
        }
        encoded.push('[');
        write_ensure_ascii_string(&rel, &mut encoded);
        encoded.push(',');
        encoded.push_str(&mode.to_string());
        encoded.push(',');
        match digest {
            Some(d) => write_ensure_ascii_string(&d, &mut encoded),
            None => encoded.push_str("null"),
        }
        encoded.push(']');
    }
    encoded.push(']');
    Ok(sha256_hex(encoded.as_bytes()))
}

fn walk_plugin(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, u32, Option<String>)>,
) -> PoolResult<()> {
    let uid = unsafe { libc::geteuid() };
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "__pycache__" || name.ends_with(".pyc") {
            return Err(PoolOpsError::new(
                "insecure_path",
                "unexpected bytecode in held alias plugin",
            ));
        }
        let meta = fs::symlink_metadata(&path)?;
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != uid || meta.mode() & 0o7022 != 0 || meta.file_type().is_symlink() {
            return Err(PoolOpsError::new(
                "insecure_path",
                "unsafe held alias plugin entry",
            ));
        }
        let mode = meta.permissions().mode() & 0o7777;
        let rel = path
            .strip_prefix(root)
            .map_err(|_| PoolOpsError::new("insecure_path", "plugin path escape"))?
            .to_string_lossy()
            .replace('\\', "/");
        if meta.file_type().is_dir() {
            out.push((rel, mode, None));
            walk_plugin(root, &path, out)?;
        } else {
            let raw = open_private_read(&path, Some(mode), false, None)?;
            out.push((rel, mode, Some(sha256_hex(&raw))));
        }
    }
    Ok(())
}

pub fn slot_for(pool: &Path, name: &str) -> PoolResult<PathBuf> {
    let Some(rest) = name.strip_prefix("slot-") else {
        return Err(PoolOpsError::new(
            "invalid_input",
            "invalid held alias destination",
        ));
    };
    if rest.is_empty() || rest.starts_with('0') || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PoolOpsError::new(
            "invalid_input",
            "invalid held alias destination",
        ));
    }
    let slot = pool.join(name);
    let canon = slot
        .canonicalize()
        .map_err(|_| PoolOpsError::new("invalid_input", "noncanonical held alias slot"))?;
    if canon != slot {
        return Err(PoolOpsError::new(
            "invalid_input",
            "noncanonical held alias slot",
        ));
    }
    ensure_private_dir(&slot)?;
    Ok(slot)
}

pub fn validate_approval(pool: &Path, approval: &Value) -> PoolResult<PathBuf> {
    let obj = approval
        .as_object()
        .ok_or_else(|| PoolOpsError::new("invalid_input", "approval must be an object"))?;
    let expected: BTreeSet<&str> = [
        "original_slot",
        "destination",
        "ticket",
        "generation",
        "signer",
        "operation",
        "binary",
        "plugin",
        "plugin_path",
        "plugin_source",
        "shared",
        "aliases",
        "worktree",
        "checkpoint",
    ]
    .into_iter()
    .collect();
    let actual: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
    if actual != expected {
        return Err(PoolOpsError::new(
            "invalid_input",
            "invalid exact held alias approval fields",
        ));
    }
    let dest = obj["destination"].as_str().unwrap_or("");
    let slot = slot_for(pool, dest)?;
    let ticket_ok = obj["ticket"].as_str().is_some_and(|t| {
        (1..=128).contains(&t.len())
            && t.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    });
    let plugin_source_ok = obj["plugin_source"].as_str().is_some_and(|s| !s.is_empty());
    if obj["original_slot"].as_i64().is_none_or(|v| v < 1)
        || !ticket_ok
        || !plugin_source_ok
        || !["signer", "generation", "operation", "plugin"]
            .iter()
            .all(|k| obj[*k].as_str().is_some_and(is_sha256_hex))
        || !obj["checkpoint"].as_str().is_some_and(is_git_sha_hex)
        || !["worktree", "binary", "plugin_path"]
            .iter()
            .all(|k| obj[*k].as_str().is_some_and(|p| Path::new(p).is_absolute()))
    {
        return Err(PoolOpsError::new(
            "invalid_input",
            "invalid exact held alias approval values",
        ));
    }
    let shared_keys: BTreeSet<&str> = SHARED_FILES.iter().copied().collect();
    let shared_obj = obj["shared"]
        .as_object()
        .ok_or_else(|| PoolOpsError::new("invalid_input", "missing shared digests"))?;
    let actual_shared: BTreeSet<&str> = shared_obj.keys().map(String::as_str).collect();
    if actual_shared != shared_keys
        || !shared_obj
            .values()
            .all(|v| v.as_str().is_some_and(is_sha256_hex))
    {
        return Err(PoolOpsError::new(
            "invalid_input",
            "incomplete held alias shared digests",
        ));
    }
    let alias_keys: BTreeSet<&str> = ALIAS_MODES.iter().map(|(k, _)| *k).collect();
    let aliases_obj = obj["aliases"]
        .as_object()
        .ok_or_else(|| PoolOpsError::new("invalid_input", "missing alias digests"))?;
    let actual_aliases: BTreeSet<&str> = aliases_obj.keys().map(String::as_str).collect();
    if actual_aliases != alias_keys
        || !aliases_obj
            .values()
            .all(|v| v.as_str().is_some_and(is_sha256_hex))
    {
        return Err(PoolOpsError::new(
            "invalid_input",
            "incomplete held alias digests",
        ));
    }
    Ok(slot)
}

pub fn verify_sources(pool: &Path, approval: &Value) -> PoolResult<()> {
    let shared = approval["shared"]
        .as_object()
        .ok_or_else(|| PoolOpsError::new("invalid_input", "missing shared map"))?;
    for name in SHARED_FILES {
        let raw = open_private_read(&pool.join(name), None, false, None)?;
        if shared.get(*name).and_then(Value::as_str) != Some(sha256_hex(&raw).as_str()) {
            return Err(PoolOpsError::new(
                "digest_mismatch",
                "held alias shared source digests differ",
            ));
        }
    }
    let aliases = approval["aliases"]
        .as_object()
        .ok_or_else(|| PoolOpsError::new("invalid_input", "missing aliases map"))?;
    for (name, mode) in ALIAS_MODES {
        let raw = open_private_read(&pool.join(name), Some(*mode), false, None)?;
        if aliases.get(*name).and_then(Value::as_str) != Some(sha256_hex(&raw).as_str()) {
            return Err(PoolOpsError::new(
                "digest_mismatch",
                "held alias source digests differ",
            ));
        }
    }
    Ok(())
}

pub fn verify_route(pool: &Path, slot: &Path) -> PoolResult<Value> {
    let auth_path = slot.join(AUTHORIZATION_FILE);
    let approval = read_private_json(&auth_path, Some(0o600), false, 65536)?;
    if validate_approval(pool, &approval)? != slot {
        return Err(PoolOpsError::new(
            "invalid_input",
            "held alias approval belongs to another slot",
        ));
    }
    let ledger = read_private_json(&pool.join(LEDGER_FILE), Some(0o600), false, 65536)?;
    let auth_bytes = open_private_read(&auth_path, Some(0o600), false, Some(65536))?;
    let expected_ledger = json!({
        "approval": sha256_hex(&auth_bytes),
        "phase": "installed",
    });
    if ledger != expected_ledger {
        return Err(PoolOpsError::new(
            "invalid_input",
            "held alias installation is incomplete",
        ));
    }
    verify_sources(pool, &approval)?;
    Ok(approval)
}
