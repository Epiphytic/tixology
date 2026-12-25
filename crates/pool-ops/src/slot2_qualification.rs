//! Slot 2 custody fence qualification matching
//! `integrations/native-pool/slot2_qualification.py`.

use std::{fs, path::Path};

use rusqlite::{Connection, OpenFlags};
use serde_json::{Value, json};

use crate::{
    error::{PoolOpsError, PoolResult},
    fs_and_proc::{ensure_private_dir, is_sha256_hex, sha256_hex},
};

pub const MARKER_FILE: &str = "coordinator-reservation.json";

pub fn disjoint(left: &Path, right: &Path) -> bool {
    let Ok(l) = left.canonicalize() else {
        return false;
    };
    let Ok(r) = right.canonicalize() else {
        return false;
    };
    l != r && !l.starts_with(&r) && !r.starts_with(&l)
}

pub fn fingerprint_sqlite_outbox(path: &Path) -> PoolResult<Value> {
    if !path.is_file() {
        return Err(PoolOpsError::new("blocked", "outbox database missing"));
    }
    for suffix in ["-wal", "-shm", "-journal"] {
        let sidecar = format!("{}{suffix}", path.display());
        if Path::new(&sidecar).exists() {
            return Err(PoolOpsError::new(
                "blocked",
                "outbox has unresolved SQLite sidecars",
            ));
        }
    }
    let uri = format!("file:{}?mode=ro&immutable=1", path.display());
    let conn = Connection::open_with_flags(
        &uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )?;
    let has_binding: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='binding'",
        [],
        |row| row.get(0),
    )?;
    if has_binding != 1 {
        return Err(PoolOpsError::new(
            "blocked",
            "outbox database missing required binding table",
        ));
    }
    let mut stmt = conn.prepare("SELECT value FROM binding LIMIT 2")?;
    let rows: Vec<String> = stmt
        .query_map([], |row| row.get(0))?
        .collect::<Result<_, _>>()?;
    if rows.len() != 1 {
        return Err(PoolOpsError::new(
            "blocked",
            "outbox binding table must contain exactly one row",
        ));
    }
    let parsed: Value = serde_json::from_str(&rows[0])
        .map_err(|_| PoolOpsError::new("blocked", "outbox binding value is not valid JSON"))?;
    let pair = parsed
        .as_array()
        .filter(|a| a.len() == 2 && a[0].is_array() && a[1].is_object())
        .ok_or_else(|| PoolOpsError::new("blocked", "outbox binding format mismatch"))?;
    let selector = pair[0].as_array().unwrap();
    let kind = selector.first().and_then(Value::as_str).unwrap_or("");
    if !matches!(kind, "profile" | "pointer" | "workspace") {
        return Err(PoolOpsError::new(
            "blocked",
            "outbox binding selector kind invalid",
        ));
    }
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table'",
        [],
        |row| row.get(0),
    )?;
    let bytes = fs::read(path)?;
    Ok(json!({
        "tables": count,
        "sha256": sha256_hex(&bytes),
        "bytes": bytes.len(),
        "selector": kind,
        "binding": pair[1],
    }))
}

/// Fail-closed Slot 2 fence check. Verifies directory existence/privacy,
/// worktree disjointness, absence of active claim, reservation marker, and
/// outbox SQLite binding. Always reports `blocked` until full guardian
/// `observe()` (signer, Git isolation, quiescence, and receipt verification)
/// is supplied.
pub fn qualify_fence(
    active_worktree: &Path,
    historical_worktree: &Path,
    active_slot_dir: &Path,
    owner_hex: &str,
    outbox_path: Option<&Path>,
) -> Value {
    let mut blockers = Vec::new();
    if !is_sha256_hex(owner_hex) {
        blockers.push("invalid_owner_identity".to_owned());
    }
    if !active_worktree.is_dir() || !historical_worktree.is_dir() {
        blockers.push("worktree_missing".to_owned());
    } else if !disjoint(active_worktree, historical_worktree) {
        blockers.push("worktrees_overlap".to_owned());
    }
    if !active_slot_dir.is_dir() {
        blockers.push("slot_dir_missing".to_owned());
    } else if ensure_private_dir(active_slot_dir).is_err() {
        blockers.push("slot_dir_insecure".to_owned());
    } else {
        if active_slot_dir.join("active.json").exists() {
            blockers.push("active_claim_present".to_owned());
        }
        if !active_slot_dir.join(MARKER_FILE).exists() {
            blockers.push("reservation_marker_missing".to_owned());
        }
    }
    match outbox_path {
        Some(ob) if !ob.is_file() => blockers.push("outbox_missing".to_owned()),
        Some(ob) => {
            if let Err(err) = fingerprint_sqlite_outbox(ob) {
                blockers.push(format!("outbox_invalid:{}", err.message));
            }
        }
        None => blockers.push("outbox_unverified".to_owned()),
    }
    // Fail closed: full Python observe() checks (signer turns, Git isolation,
    // process quiescence, and exit receipt) are not yet wired into this helper.
    blockers.push("full_guardian_observe_not_implemented".to_owned());
    json!({
        "mode": "dry",
        "status": "blocked",
        "qualified": false,
        "blockers": blockers,
        "owner": owner_hex,
    })
}
