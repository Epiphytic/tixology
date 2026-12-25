//! Fail-closed legacy dispatch CAS scheduler guard matching
//! `integrations/native-pool/scheduler_guard.py`.

use std::{collections::BTreeSet, fs, os::unix::fs::MetadataExt, path::Path};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    error::{PoolOpsError, PoolResult},
    fs_and_proc::{
        FileLock, current_uid, flock_exclusive_nonblocking, is_sha256_hex, lexists,
        read_private_json,
    },
};

pub fn genesis_anchor() -> Value {
    json!({
        "epoch": 0,
        "owner": "guardian",
        "digest": "0".repeat(64),
    })
}

pub fn is_valid_anchor(anchor: &Value) -> bool {
    let Some(obj) = anchor.as_object() else {
        return false;
    };
    let expected: BTreeSet<&str> = ["epoch", "owner", "digest"].into_iter().collect();
    if obj.keys().map(String::as_str).collect::<BTreeSet<_>>() != expected {
        return false;
    }
    obj["epoch"].as_u64().is_some()
        && obj["owner"].as_str() == Some("guardian")
        && obj["digest"].as_str().is_some_and(is_sha256_hex)
}

fn is_valid_slot_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("slot-") else {
        return false;
    };
    !rest.is_empty() && !rest.starts_with('0') && rest.bytes().all(|b| b.is_ascii_digit())
}

/// Check the trusted external CAS projection for a legacy guardian-owned slot.
pub fn guardian_owns(slot: &Path) -> bool {
    let Some(parent) = slot.parent() else {
        return false;
    };
    let Some(name) = slot.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if !is_valid_slot_name(name) {
        return false;
    }
    let Ok(canon) = slot.canonicalize() else {
        return false;
    };
    if canon != slot {
        return false;
    }
    let folder = parent.join("scheduler-anchors");
    let Ok(info) = fs::symlink_metadata(&folder) else {
        return false;
    };
    if !info.file_type().is_dir()
        || info.uid() != current_uid()
        || (info.mode() & 0o7777) != 0o700
        || lexists(&slot.join("managed-owner.json"))
    {
        return false;
    }
    let Ok(anchor) = read_private_json(
        &folder.join(format!("{name}.json")),
        Some(0o600),
        true,
        1024,
    ) else {
        return false;
    };
    if !is_valid_anchor(&anchor) {
        return false;
    }
    let rollback = slot.join("guardian-owner.json");
    let state = slot.join("scheduler-owner.json");
    if anchor["epoch"].as_u64() == Some(0) {
        return anchor == genesis_anchor() && !lexists(&state) && !lexists(&rollback);
    }
    let Ok(receipt) = read_private_json(&rollback, Some(0o600), true, 1024) else {
        return false;
    };
    let Ok(record) = read_private_json(&state, Some(0o600), true, 32 * 1024) else {
        return false;
    };
    let Some(rec_obj) = record.as_object() else {
        return false;
    };
    if rec_obj.len() != 2
        || !rec_obj.contains_key("current")
        || !rec_obj.contains_key("staged")
        || !rec_obj["staged"].is_null()
        || !rec_obj["current"].is_object()
    {
        return false;
    }
    // Match Python: json.dumps(record["current"], ensure_ascii=False, separators=(",", ":"))
    let Ok(encoded) = tixology_turn_policy::canonical_json_bytes(&rec_obj["current"]) else {
        return false;
    };
    let mut hasher = Sha256::new();
    hasher.update(b"tixology/agent-pool/scheduler-anchor/v1\0");
    hasher.update(encoded);
    let digest = hex::encode(hasher.finalize());
    is_valid_anchor(&receipt)
        && receipt == anchor
        && anchor["digest"].as_str() != Some(&"0".repeat(64))
        && anchor["digest"].as_str() == Some(digest.as_str())
}

pub fn lock_guardian_launch(slot: &Path) -> PoolResult<FileLock> {
    let canon = slot
        .canonicalize()
        .map_err(|_| PoolOpsError::new("insecure_path", "invalid slot directory"))?;
    if canon != slot {
        return Err(PoolOpsError::new("insecure_path", "invalid slot directory"));
    }
    let lock = flock_exclusive_nonblocking(&slot.join("launch.lock"))?;
    if !guardian_owns(slot) {
        return Err(PoolOpsError::new(
            "permission_denied",
            "guardian lacks a current scheduler receipt",
        ));
    }
    Ok(lock)
}

/// Select only the explicitly approved unblocked canary builder (1..=5).
pub fn shadow(rows: &[Value], canary: u32) -> PoolResult<u32> {
    if !(1..=5).contains(&canary) {
        return Err(PoolOpsError::new(
            "invalid_input",
            "canary is held or missing",
        ));
    }
    let matches: Vec<&Value> = rows
        .iter()
        .filter(|r| r.get("slot").and_then(Value::as_u64) == Some(canary as u64))
        .collect();
    if matches.len() != 1
        || matches[0]
            .get("blockers")
            .and_then(Value::as_array)
            .is_none_or(|b| !b.is_empty())
    {
        return Err(PoolOpsError::new("blocked", "canary is held or missing"));
    }
    Ok(canary)
}
