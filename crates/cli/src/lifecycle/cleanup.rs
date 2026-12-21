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

#[derive(Serialize)]
pub(super) struct Group {
    kind: Kind,
    stage: Stage,
    count: usize,
    next_action: &'static str,
}

pub(super) const OUTSIDE: &str = "Open a separate terminal outside tix session run and run tix credentials cleanup-status there. Run tix credentials gc there to retry cleanup.";

pub(super) fn groups(pending: &[Pending]) -> Vec<Group> {
    [
        (
            Kind::Lease,
            Stage::LeaseRemoval,
            "Retry removal of expired leases.",
        ),
        (
            Kind::Worker,
            Stage::WorkerInspection,
            "Retry inspection of managed worktrees.",
        ),
        (
            Kind::Worker,
            Stage::WorktreeRegistration,
            "Check the local worktree registration before retrying.",
        ),
        (
            Kind::Worker,
            Stage::WorkerRemoval,
            "Retry removal of abandoned worktree signers.",
        ),
    ]
    .into_iter()
    .filter_map(|(kind, stage, next_action)| {
        let count = pending
            .iter()
            .filter(|record| record.kind == kind && record.stage == stage)
            .count();
        (count > 0).then_some(Group {
            kind,
            stage,
            count,
            next_action,
        })
    })
    .collect()
}

pub(super) fn warning(pending: &[Pending]) -> Option<String> {
    let counts = groups(pending)
        .into_iter()
        .map(|group| {
            let label = match group.stage {
                Stage::LeaseRemoval => "lease removal",
                Stage::WorkerInspection => "worker inspection",
                Stage::WorktreeRegistration => "worktree registration",
                Stage::WorkerRemoval => "worker removal",
            };
            format!("{label}: {}", group.count)
        })
        .collect::<Vec<_>>()
        .join(", ");
    (!pending.is_empty()).then(|| {
        format!(
            "Credential cleanup pending for {} records ({counts}). {OUTSIDE}",
            pending.len()
        )
    })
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

#[test]
fn cleanup_groups_safe_stages_without_references() {
    let pending = [
        Pending::lease("never-print-reference"),
        Pending::lease("another-reference"),
        Pending::worker("never-print-worker", Stage::WorkerInspection),
    ];
    let summary = serde_json::to_value(groups(&pending)).unwrap();
    assert_eq!(summary.as_array().unwrap().len(), 2);
    assert_eq!(summary[0]["kind"], "lease");
    assert_eq!(summary[0]["count"], 2);
    assert_eq!(summary[1]["stage"], "worker_inspection");
    assert!(
        !serde_json::to_string(&summary)
            .unwrap()
            .contains("never-print")
    );
    let warning = warning(&pending).unwrap();
    assert!(warning.contains("lease removal: 2"));
    assert!(warning.contains("outside"));
    assert!(!warning.contains("never-print"));
}
