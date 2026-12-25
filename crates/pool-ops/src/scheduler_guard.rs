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

/// Minimal order-preserving JSON value serializer matching Python's
/// `json.dumps(val, ensure_ascii=False, separators=(",", ":"))` so digests
/// match `crates/agent-pool/src/migration.rs:166` regardless of key order.
fn extract_ordered_compact_object_field(raw: &str, target_key: &str) -> Option<Vec<u8>> {
    fn skip_ws(b: &[u8], i: &mut usize) {
        while *i < b.len() && matches!(b[*i], b' ' | b'\t' | b'\r' | b'\n') {
            *i += 1;
        }
    }
    fn read_json_string(b: &[u8], i: &mut usize) -> Option<(String, String)> {
        skip_ws(b, i);
        if *i >= b.len() || b[*i] != b'"' {
            return None;
        }
        let start = *i;
        *i += 1;
        let mut escaped = false;
        while *i < b.len() {
            let ch = b[*i];
            *i += 1;
            if escaped {
                escaped = false;
                continue;
            }
            if ch == b'\\' {
                escaped = true;
            } else if ch == b'"' {
                let raw_tok = std::str::from_utf8(&b[start..*i]).ok()?;
                let decoded: String = serde_json::from_str(raw_tok).ok()?;
                return Some((raw_tok.to_owned(), decoded));
            }
        }
        None
    }
    fn compact_value(b: &[u8], i: &mut usize, out: &mut String) -> Option<()> {
        skip_ws(b, i);
        if *i >= b.len() {
            return None;
        }
        match b[*i] {
            b'"' => {
                let (_, decoded) = read_json_string(b, i)?;
                out.push_str(&serde_json::to_string(&decoded).ok()?);
                Some(())
            }
            b'{' => {
                *i += 1;
                out.push('{');
                let mut first = true;
                loop {
                    skip_ws(b, i);
                    if *i >= b.len() {
                        return None;
                    }
                    if b[*i] == b'}' {
                        *i += 1;
                        out.push('}');
                        return Some(());
                    }
                    if !first {
                        if b[*i] != b',' {
                            return None;
                        }
                        *i += 1;
                        out.push(',');
                    }
                    first = false;
                    let (_, key) = read_json_string(b, i)?;
                    out.push_str(&serde_json::to_string(&key).ok()?);
                    skip_ws(b, i);
                    if *i >= b.len() || b[*i] != b':' {
                        return None;
                    }
                    *i += 1;
                    out.push(':');
                    compact_value(b, i, out)?;
                }
            }
            b'[' => {
                *i += 1;
                out.push('[');
                let mut first = true;
                loop {
                    skip_ws(b, i);
                    if *i >= b.len() {
                        return None;
                    }
                    if b[*i] == b']' {
                        *i += 1;
                        out.push(']');
                        return Some(());
                    }
                    if !first {
                        if b[*i] != b',' {
                            return None;
                        }
                        *i += 1;
                        out.push(',');
                    }
                    first = false;
                    compact_value(b, i, out)?;
                }
            }
            _ => {
                let start = *i;
                while *i < b.len()
                    && !matches!(b[*i], b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n')
                {
                    *i += 1;
                }
                let tok = std::str::from_utf8(&b[start..*i]).ok()?;
                if tok.is_empty() {
                    return None;
                }
                out.push_str(tok);
                Some(())
            }
        }
    }

    let b = raw.as_bytes();
    let mut i = 0;
    skip_ws(b, &mut i);
    if i >= b.len() || b[i] != b'{' {
        return None;
    }
    i += 1;
    let mut first = true;
    loop {
        skip_ws(b, &mut i);
        if i >= b.len() {
            return None;
        }
        if b[i] == b'}' {
            return None;
        }
        if !first {
            if b[i] != b',' {
                return None;
            }
            i += 1;
        }
        first = false;
        let (_, key) = read_json_string(b, &mut i)?;
        skip_ws(b, &mut i);
        if i >= b.len() || b[i] != b':' {
            return None;
        }
        i += 1;
        let mut val_out = String::new();
        compact_value(b, &mut i, &mut val_out)?;
        if key == target_key {
            return Some(val_out.into_bytes());
        }
    }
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
    let Ok(raw_state) =
        crate::fs_and_proc::open_private_read(&state, Some(0o600), true, Some(32 * 1024))
    else {
        return false;
    };
    let Ok(raw_state_str) = std::str::from_utf8(&raw_state) else {
        return false;
    };
    let Ok(record) = tixology_turn_policy::parse_unique_json(raw_state_str) else {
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
    // Preserve exact field order matching Python json.dumps(record["current"], ensure_ascii=False, separators=(",", ":"))
    // and crates/agent-pool/src/migration.rs:166.
    let Some(encoded) = extract_ordered_compact_object_field(raw_state_str, "current") else {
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
