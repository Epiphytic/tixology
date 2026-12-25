//! Native builder roster admission matching
//! `integrations/native-pool/builder_roster.py`.

use std::{
    fs,
    path::{Path, PathBuf},
};

use serde_json::Value;

use crate::{
    error::{PoolOpsError, PoolResult},
    fs_and_proc::{FileLock, flock_exclusive_nonblocking},
};

pub const ROSTER_FILE: &str = "builder-roster.json";
pub const LEGACY_COUNT: u32 = 3;
pub const EXPANDED_COUNT: u32 = 5;
pub const NEW_IDENTITY: &str = "identity-five.json";

pub fn builder_count(pool: &Path) -> PoolResult<u32> {
    let path = pool.join(ROSTER_FILE);
    let count = match fs::read_to_string(&path) {
        Ok(raw) => {
            let doc: Value = serde_json::from_str(&raw)?;
            doc.get("builder_capacity")
                .and_then(Value::as_u64)
                .ok_or_else(|| {
                    PoolOpsError::new("invalid_config", "invalid native builder capacity")
                })? as u32
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => LEGACY_COUNT,
        Err(err) => return Err(err.into()),
    };
    if count != LEGACY_COUNT && count != EXPANDED_COUNT {
        return Err(PoolOpsError::new(
            "invalid_config",
            "invalid native builder capacity",
        ));
    }
    Ok(count)
}

pub fn builder_numbers(pool: &Path) -> PoolResult<Vec<u32>> {
    Ok((1..=builder_count(pool)?).collect())
}

pub fn builder_slots(pool: &Path) -> PoolResult<Vec<PathBuf>> {
    Ok(builder_numbers(pool)?
        .into_iter()
        .map(|n| pool.join(format!("slot-{n}")))
        .collect())
}

pub fn admitted_slot(pool: &Path, slot: &Path) -> PoolResult<u32> {
    let canon_slot = slot
        .canonicalize()
        .map_err(|_| PoolOpsError::new("invalid_input", "invalid native builder slot"))?;
    let canon_pool = pool
        .canonicalize()
        .map_err(|_| PoolOpsError::new("invalid_input", "invalid native pool directory"))?;
    if canon_slot.parent() != Some(canon_pool.as_path()) || canon_slot != slot {
        return Err(PoolOpsError::new(
            "invalid_input",
            "invalid native builder slot",
        ));
    }
    let name = slot
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| PoolOpsError::new("invalid_input", "invalid native builder slot"))?;
    for number in builder_numbers(pool)? {
        if name == format!("slot-{number}") {
            return Ok(number);
        }
    }
    Err(PoolOpsError::new(
        "invalid_input",
        "invalid native builder slot",
    ))
}

pub fn lock_launch(slot: &Path) -> PoolResult<FileLock> {
    flock_exclusive_nonblocking(&slot.join("launch.lock"))
}

/// Allow initial dispatch only while there is no local claim evidence.
pub fn can_bootstrap(slot: &Path, has_live_pid: bool, group_clear: bool) -> bool {
    if slot.join("active.json").exists() {
        return false;
    }
    let loop_dir = slot.join("loop");
    if let Ok(entries) = fs::read_dir(&loop_dir) {
        for ent in entries.flatten() {
            let name = ent.file_name();
            if name.to_string_lossy().starts_with("claim-")
                && ent.path().join("binding.json").exists()
            {
                return false;
            }
        }
    }
    !has_live_pid && group_clear
}
