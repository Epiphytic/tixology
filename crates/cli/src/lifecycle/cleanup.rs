use std::{collections::BTreeMap, fs, io::Read, os::unix::fs::OpenOptionsExt, path::Path};

use serde::{Deserialize, Serialize};

use super::{ErrorKind, Inventory, Result, failure};
use crate::{CliError, keystore};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Deserialize, Serialize)]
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
    #[serde(default, skip_serializing_if = "Reason::is_other")]
    reason: Reason,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Lease,
    Worker,
}

#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Reason {
    LockedOrDenied,
    ReplacedIdentity,
    NotDeleted,
    StoreUnavailable,
    #[default]
    #[serde(other)]
    Other,
}

impl Reason {
    fn is_other(&self) -> bool {
        *self == Self::Other
    }

    fn classify(message: &str) -> Self {
        match message {
            "macOS Keychain locked or access denied"
            | "Secret Service collection locked or access denied" => Self::LockedOrDenied,
            "refusing to remove a replaced signing identity" => Self::ReplacedIdentity,
            "macOS Keychain item was not deleted" | "Secret Service item was not deleted" => {
                Self::NotDeleted
            }
            "macOS Keychain unavailable"
            | "could not connect to Secret Service. For headless use, omit --profile and set TIXOLOGY_SECRET_KEY" => {
                Self::StoreUnavailable
            }
            _ => Self::Other,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::LockedOrDenied => "keychain locked or access denied",
            Self::ReplacedIdentity => "replaced identity",
            Self::NotDeleted => "item still present",
            Self::StoreUnavailable => "credential store unavailable",
            Self::Other => "other",
        }
    }

    fn next_action(self, stage: Stage) -> &'static str {
        match self {
            Self::LockedOrDenied => {
                "Unlock the credential store or allow access in the operator shell, then retry cleanup."
            }
            Self::ReplacedIdentity => {
                "Review the registered public signer before attempting more cleanup."
            }
            Self::NotDeleted => "Check credential-store access and retry cleanup.",
            Self::StoreUnavailable => "Restore the credential store before retrying cleanup.",
            Self::Other => match stage {
                Stage::LeaseRemoval => "Retry removal of expired leases.",
                Stage::WorkerInspection => "Retry inspection of managed worktrees.",
                Stage::WorktreeRegistration => {
                    "Check the local worktree registration before retrying."
                }
                Stage::WorkerRemoval => "Retry removal of abandoned worktree signers.",
            },
        }
    }
}

impl Pending {
    pub(super) fn lease(reference: &str) -> Self {
        Self {
            kind: Kind::Lease,
            reference: reference.into(),
            stage: Stage::LeaseRemoval,
            reason: Reason::Other,
        }
    }

    pub(super) fn worker(reference: &str, stage: Stage) -> Self {
        Self {
            kind: Kind::Worker,
            reference: reference.into(),
            stage,
            reason: Reason::Other,
        }
    }

    pub(super) fn with_error(mut self, error: &CliError) -> Self {
        let message = error.1.to_string();
        let reason = if self.kind == Kind::Worker && self.stage == Stage::WorkerRemoval {
            message
                .strip_prefix(&keystore::profile_error_prefix(&self.reference))
                .unwrap_or(&message)
        } else {
            &message
        };
        self.reason = Reason::classify(reason);
        self
    }
}

#[derive(Serialize)]
pub(super) struct Group {
    kind: Kind,
    stage: Stage,
    count: usize,
    reason: Reason,
    next_action: &'static str,
}

pub(super) const OUTSIDE: &str = "Open a separate terminal outside tix session run and run tix credentials cleanup-status there. Run tix credentials gc there to retry cleanup.";

pub(super) const RETRY: &str = "Resolve the reported issues, then run tix credentials gc.";

pub(super) fn groups(pending: &[Pending]) -> Vec<Group> {
    let mut counts = BTreeMap::new();
    for record in pending {
        *counts
            .entry((record.kind, record.stage, record.reason))
            .or_insert(0) += 1;
    }
    counts
        .into_iter()
        .map(|((kind, stage, reason), count)| Group {
            kind,
            stage,
            count,
            reason,
            next_action: reason.next_action(stage),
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
            if group.reason.is_other() {
                format!("{label}: {}", group.count)
            } else {
                format!("{label}: {} ({})", group.count, group.reason.label())
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    (!pending.is_empty()).then(|| {
        format!(
            "Credential cleanup pending for {} records ({counts}). Inspect with tix credentials cleanup-status. {RETRY}",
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
    assert!(warning.contains("tix credentials cleanup-status"));
    assert!(!warning.contains("never-print"));
}

#[test]
fn pending_warning_keeps_locked_records_visible_in_the_operator_shell() {
    let records: Vec<_> = (0..30)
        .map(|id| {
            Pending::worker(&format!("historical-worker-{id}"), Stage::WorkerRemoval)
                .with_error(&failure("macOS Keychain locked or access denied"))
        })
        .collect();
    let diagnostic = warning(&records).unwrap();
    assert!(diagnostic.contains("30 records"));
    assert!(diagnostic.contains("worker removal: 30 (keychain locked or access denied)"));
    assert!(diagnostic.contains("tix credentials cleanup-status"));
    assert!(diagnostic.contains("tix credentials gc"));
    assert!(!diagnostic.contains("separate terminal"), "{diagnostic}");
    assert!(!diagnostic.contains("historical-worker"));
    assert!(warning(&[]).is_none());
}

#[test]
fn cleanup_summary_groups_static_reasons_and_reads_old_inventory() {
    let legacy: Pending = serde_json::from_value(serde_json::json!({
        "kind":"lease","reference":"hidden-old","stage":"lease_removal"
    }))
    .unwrap();
    let records = [
        legacy,
        Pending::lease("hidden-locked")
            .with_error(&failure("macOS Keychain locked or access denied")),
        Pending::worker("hidden-replaced", Stage::WorkerRemoval)
            .with_error(&failure("refusing to remove a replaced signing identity")),
    ];
    let grouped = serde_json::to_value(groups(&records)).unwrap();
    let summary = grouped.as_array().unwrap();
    assert_eq!(summary.len(), 3);
    assert!(
        summary
            .iter()
            .any(|group| group["reason"] == "locked_or_denied")
    );
    assert!(
        summary
            .iter()
            .any(|group| group["reason"] == "replaced_identity")
    );
    assert!(!grouped.to_string().contains("hidden-"));
}

#[test]
fn future_cleanup_reason_uses_generic_diagnostics_without_retaining_raw_text() {
    let pending: Pending = serde_json::from_value(serde_json::json!({
        "kind": "worker", "reference": "private-worker", "stage": "worker_removal",
        "reason": "private-unrecognized-reason"
    }))
    .unwrap();
    let round_trip = serde_json::to_value(&pending).unwrap();
    assert!(round_trip.get("reason").is_none());
    assert_eq!(
        serde_json::from_value::<Pending>(round_trip).unwrap(),
        pending
    );

    let raw_error = Pending::worker("another-worker", Stage::WorkerRemoval).with_error(&failure(
        "macOS Keychain locked or access denied: /private/path",
    ));
    let records = [pending, raw_error];
    let summary = serde_json::to_value(groups(&records)).unwrap();
    assert_eq!(summary[0]["reason"], "other");
    assert_eq!(summary[0]["count"], 2);
    assert!(!summary.to_string().contains("private"));
    let output = warning(&records).unwrap();
    assert!(output.contains("worker removal: 2"));
    assert!(!output.contains("private"));
}

#[test]
fn cleanup_classifies_only_matching_worker_removal_profile_errors() {
    let worker = "private-worker";
    let denied = "macOS Keychain locked or access denied";
    let unavailable = "could not connect to Secret Service. For headless use, omit --profile and set TIXOLOGY_SECRET_KEY";
    use keystore::profile_error;
    let removal =
        |error: &CliError| Pending::worker(worker, Stage::WorkerRemoval).with_error(error);
    let denied_error = profile_error(worker, denied);
    let recognized = removal(&denied_error);
    assert_eq!(recognized.reason, Reason::LockedOrDenied);
    assert_eq!(
        removal(&profile_error(worker, unavailable)).reason,
        Reason::StoreUnavailable
    );
    for error in [
        profile_error("private-worker-other", denied),
        profile_error(worker, &format!("{denied}: /private/path")),
        profile_error(worker, "arbitrary private error"),
    ] {
        assert_eq!(removal(&error).reason, Reason::Other);
    }
    assert_eq!(
        Pending::worker(worker, Stage::WorkerInspection)
            .with_error(&denied_error)
            .reason,
        Reason::Other
    );
    assert_eq!(
        Pending::lease(worker).with_error(&denied_error).reason,
        Reason::Other
    );
    let records = [recognized];
    assert!(
        !serde_json::to_string(&groups(&records))
            .unwrap()
            .contains(worker)
    );
    assert!(!warning(&records).unwrap().contains(worker));
}
