//! Slot 2 custody fence qualification matching
//! `integrations/native-pool/slot2_qualification.py`.

use std::{fs, path::Path};

use rusqlite::{Connection, OpenFlags};
use serde_json::{Value, json};

use crate::{
    error::{PoolOpsError, PoolResult},
    fs_and_proc::{is_sha256_hex, sha256_hex},
};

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
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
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
    }))
}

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
    if !disjoint(active_worktree, historical_worktree) {
        blockers.push("worktrees_overlap".to_owned());
    }
    if active_slot_dir.join("active.json").exists() {
        blockers.push("active_claim_present".to_owned());
    }
    if let Some(ob) = outbox_path
        && ob.exists()
        && fingerprint_sqlite_outbox(ob).is_err()
    {
        blockers.push("outbox_unreadable".to_owned());
    }
    json!({
        "qualified": blockers.is_empty(),
        "blockers": blockers,
        "owner": owner_hex,
    })
}
