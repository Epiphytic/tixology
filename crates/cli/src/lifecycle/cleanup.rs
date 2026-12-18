use std::{fs, io::Read, os::unix::fs::OpenOptionsExt, path::Path};

use serde::{Deserialize, Serialize};

use super::{ErrorKind, Inventory, Result, failure};

#[derive(Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Stage {
    LeaseRemoval,
    WorkerInspection,
    WorktreeRegistration,
    WorkerRemoval,
}

#[derive(Debug, Eq, PartialEq, Deserialize, Serialize)]
pub(super) struct Pending {
    kind: Kind,
    reference: String,
    stage: Stage,
}

#[derive(Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Lease,
    Worker,
}

impl Pending {
    pub(super) fn lease(reference: &str) -> Self {
        Self {
            kind: Kind::Lease,
            reference: reference.into(),
            stage: Stage::LeaseRemoval,
        }
    }

    pub(super) fn worker(reference: &str, stage: Stage) -> Self {
        Self {
            kind: Kind::Worker,
            reference: reference.into(),
            stage,
        }
    }
}

pub(super) fn warning(count: usize) -> Option<String> {
    (count > 0).then(|| format!(
        "Credential cleanup pending for {count} records. Run tix credentials cleanup-status for details or tix credentials gc to retry."
    ))
}

pub(super) fn read_inventory(path: &Path) -> Result<Inventory> {
    const LIMIT: u64 = 16 * 1024 * 1024;
    // The sweeper publishes a complete inventory with an atomic rename.
    let file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Inventory::default()),
        Err(error) => return Err(failure(error)),
    };
    if !file.metadata().map_err(failure)?.is_file() {
        return Err(failure("invalid credential inventory file"));
    }
    let mut bytes = Vec::new();
    file.take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(failure)?;
    if bytes.len() as u64 > LIMIT {
        return Err(failure(
            "credential inventory exceeds the diagnostic size limit",
        ));
    }
    serde_json::from_slice(&bytes).map_err(failure)
}
