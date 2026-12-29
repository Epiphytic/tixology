use std::{collections::BTreeMap, fs, io::Read, os::unix::fs::OpenOptionsExt, path::Path};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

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
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    legacy: bool,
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
            Self::LockedOrDenied if cfg!(target_os = "macos") => {
                "Unlock Keychain from the desktop session, then retry with tix credentials gc --interactive."
            }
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

#[cfg(any(target_os = "macos", test))]
pub(super) fn interactive_error_reason(error: &CliError) -> &'static str {
    let message = error.1.to_string();
    let reason = message
        .rsplit_once(": ")
        .map_or(message.as_str(), |(_, reason)| reason);
    match Reason::classify(reason) {
        Reason::LockedOrDenied => "locked_or_denied",
        Reason::ReplacedIdentity => "replaced_identity",
        Reason::NotDeleted => "not_deleted",
        Reason::StoreUnavailable => "store_unavailable",
        Reason::Other => "other",
    }
}

impl Pending {
    pub(super) fn denied_worker(&self) -> Option<&str> {
        (self.kind == Kind::Worker
            && self.stage == Stage::WorkerRemoval
            && self.reason == Reason::LockedOrDenied)
            .then_some(self.reference.as_str())
    }

    pub(super) fn lease(reference: &str) -> Self {
        Self {
            kind: Kind::Lease,
            reference: reference.into(),
            stage: Stage::LeaseRemoval,
            reason: Reason::Other,
            legacy: false,
        }
    }

    pub(super) fn worker(reference: &str, stage: Stage) -> Self {
        Self {
            kind: Kind::Worker,
            reference: reference.into(),
            stage,
            reason: Reason::Other,
            legacy: false,
        }
    }

    pub(super) fn with_legacy(mut self, legacy: bool) -> Self {
        self.legacy = legacy;
        self
    }

    pub(super) fn mark_legacy(&mut self) {
        self.legacy = true;
    }

    pub(super) fn is_legacy(&self) -> bool {
        self.legacy
    }

    pub(super) fn is_legacy_managed_reference(&self) -> bool {
        self.is_legacy()
            || self
                .denied_worker()
                .is_some_and(keystore::is_ephemeral_worker_profile)
    }

    pub(super) fn with_locked_reason(mut self) -> Self {
        self.reason = Reason::LockedOrDenied;
        self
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
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    legacy: bool,
}

pub(super) const OUTSIDE: &str = "Open a separate terminal outside tix session run and run tix credentials cleanup-status there. Run tix credentials gc there to retry cleanup.";

pub(super) const RETRY: &str = "Resolve the reported issues, then run tix credentials gc.";

pub(super) fn groups(pending: &[Pending]) -> Vec<Group> {
    let mut counts = BTreeMap::new();
    for record in pending {
        *counts
            .entry((
                record.kind,
                record.stage,
                record.reason,
                record.is_legacy_managed_reference(),
            ))
            .or_insert(0) += 1;
    }
    counts
        .into_iter()
        .map(|((kind, stage, reason, legacy), count)| Group {
            kind,
            stage,
            count,
            reason,
            legacy,
            next_action: if legacy && reason == Reason::LockedOrDenied {
                if cfg!(target_os = "macos") {
                    "Unlock Keychain and run tix credentials gc --interactive to retry legacy cleanup. New automated workers use the private credential store and can continue."
                } else {
                    "Unlock Secret Service and run tix credentials gc to retry legacy cleanup. New automated workers use the private credential store and can continue."
                }
            } else {
                reason.next_action(stage)
            },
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
            let prefix = if group.legacy { "legacy " } else { "" };
            if group.reason.is_other() {
                format!("{prefix}{label}: {}", group.count)
            } else {
                format!(
                    "{prefix}{label}: {} ({})",
                    group.count,
                    group.reason.label()
                )
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    (!pending.is_empty()).then(|| {
        let note = if pending.iter().all(Pending::is_legacy_managed_reference) {
            " New automated workers can continue with the private credential store."
        } else {
            ""
        };
        format!(
            "Credential cleanup pending for {} records ({counts}). Inspect with tix credentials cleanup-status. {RETRY}{note}",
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

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum PlanReason {
    ExpiredLease,
    AbandonedWorker,
    AwaitsExpiredLeaseRemoval,
    ActiveLease,
    RetainedLease,
    LiveProcess,
    LiveWorktree,
    LaunchWindow,
    EnrollmentRecovery,
    RegistrationUnavailable,
    SharedPublicKey,
    RegisteredAgent,
    UnrecognizedReference,
    InspectionFailed,
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
enum Disposition {
    Eligible,
    Conditional,
    Protected,
    Unknown,
}

impl PlanReason {
    fn disposition(self) -> Disposition {
        match self {
            Self::ExpiredLease | Self::AbandonedWorker => Disposition::Eligible,
            Self::AwaitsExpiredLeaseRemoval => Disposition::Conditional,
            Self::UnrecognizedReference | Self::InspectionFailed => Disposition::Unknown,
            _ => Disposition::Protected,
        }
    }
}

fn reference(name: &str, prefix: &str, length: usize) -> bool {
    name.strip_prefix(prefix).is_some_and(|rest| {
        rest.len() == length && rest.bytes().all(|byte| byte.is_ascii_hexdigit())
    })
}

pub(super) fn lease_reason(name: &str, lease: &super::Lease, time: i64) -> PlanReason {
    if !reference(name, "lease:", 64) || lease.owner.is_empty() {
        return PlanReason::UnrecognizedReference;
    }
    if lease.expires > time {
        PlanReason::ActiveLease
    } else {
        PlanReason::ExpiredLease
    }
}

pub(super) fn shared_workers(inv: &Inventory) -> std::collections::BTreeSet<String> {
    let mut seen = std::collections::BTreeSet::new();
    inv.workers
        .values()
        .filter(|worker| !seen.insert(worker.public_key.as_str()))
        .map(|worker| worker.public_key.clone())
        .collect()
}

pub(super) fn worker_reason(
    name: &str,
    worker: &super::Worker,
    time: i64,
    shared: &std::collections::BTreeSet<String>,
    mut observed_live: impl FnMut(u32),
) -> Result<PlanReason> {
    if worker.public_key.is_empty()
        || (if worker.worktree.is_some() {
            !super::is_worktree_profile(name)
        } else {
            !reference(name, "agent-", 26)
        })
    {
        return Ok(PlanReason::UnrecognizedReference);
    }
    if shared.contains(&worker.public_key) {
        return Ok(PlanReason::SharedPublicKey);
    }
    if let Some(worktree) = &worker.worktree {
        if worktree.survives()? {
            return Ok(PlanReason::LiveWorktree);
        }
        if !worktree.registration_available()? {
            return Ok(PlanReason::RegistrationUnavailable);
        }
    } else if worker.launch_until.is_some_and(|until| time < until)
        || (worker.processes.is_empty()
            && time < worker.created.saturating_add(super::LAUNCH_WINDOW))
    {
        return Ok(PlanReason::LaunchWindow);
    }
    let mut live = false;
    for (pid, stamp) in &worker.processes {
        if super::process_start(*pid)?.as_ref() == Some(stamp) {
            live = true;
            observed_live(*pid);
        }
    }
    Ok(if live {
        PlanReason::LiveProcess
    } else if crate::session::identity::protects(
        &worker.origin,
        &worker.project,
        &worker.public_key,
    )? {
        PlanReason::RegisteredAgent
    } else {
        PlanReason::AbandonedWorker
    })
}

#[cfg(target_os = "macos")]
pub(super) fn short_worker_reference(name: &str) -> String {
    plan_reference(Kind::Worker, name)[..12].to_owned()
}

fn plan_reference(kind: Kind, name: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(b"tixology/credentials/gc/v1\0");
    digest.update(match kind {
        Kind::Lease => b"lease\0".as_slice(),
        Kind::Worker => b"worker\0".as_slice(),
    });
    digest.update(name.as_bytes());
    hex::encode(digest.finalize())
}

pub(super) fn plan(inv: &Inventory, time: i64) -> serde_json::Value {
    let mut owners = BTreeMap::new();
    let mut counts = BTreeMap::from([
        (Disposition::Eligible, 0),
        (Disposition::Conditional, 0),
        (Disposition::Protected, 0),
        (Disposition::Unknown, 0),
    ]);
    let mut reasons = BTreeMap::new();
    let mut entries = Vec::with_capacity(inv.leases.len() + inv.workers.len());
    let mut add = |kind, name: &str, reason: PlanReason| {
        entries.push(serde_json::json!({
            "reference": plan_reference(kind, name),
            "kind": kind,
            "disposition": reason.disposition(),
            "reason": reason,
        }));
        *counts.entry(reason.disposition()).or_insert(0) += 1;
        *reasons.entry((kind, reason)).or_insert(0) += 1;
    };
    for (name, lease) in &inv.leases {
        let reason = lease_reason(name, lease, time);
        let retained = reason != PlanReason::ExpiredLease;
        owners
            .entry(lease.owner.as_str())
            .and_modify(|prior| *prior |= retained)
            .or_insert(retained);
        add(Kind::Lease, name, reason);
    }
    let shared = shared_workers(inv);
    for (name, worker) in &inv.workers {
        let reason = worker_reason(name, worker, time, &shared, |_| {})
            .unwrap_or(PlanReason::InspectionFailed);
        let reason = if reason == PlanReason::AbandonedWorker {
            match &worker.worktree {
                Some(worktree) => match worktree.registration_in_recovery(name, &worker.public_key)
                {
                    Ok(true) => PlanReason::EnrollmentRecovery,
                    Ok(false) => reason,
                    Err(_) => PlanReason::InspectionFailed,
                },
                None => reason,
            }
        } else {
            reason
        };
        let reason = match (reason, owners.get(worker.public_key.as_str())) {
            (PlanReason::AbandonedWorker, Some(true)) => PlanReason::RetainedLease,
            (PlanReason::AbandonedWorker, Some(false)) => PlanReason::AwaitsExpiredLeaseRemoval,
            _ => reason,
        };
        add(Kind::Worker, name, reason);
    }
    let reasons: Vec<_> = reasons.into_iter().map(|((kind, reason), count)| {
        serde_json::json!({"kind":kind,"disposition":reason.disposition(),"reason":reason,"count":count})
    }).collect();
    serde_json::json!({
        "dry_run": true,
        "removed": 0,
        "scope": "public_inventory_only",
        "counts": counts,
        "entries": entries,
        "reasons": reasons,
        "cleanup_pending": groups(&inv.cleanup_pending),
    })
}

#[test]
fn legacy_groups_separate_managed_workers_from_other_removals() {
    let pending = [
        "agent-0123456789abcdef0123456789",
        "tree-0123456789abcdef01234567",
        "historical-worker-0",
    ]
    .map(|name| {
        Pending::worker(name, Stage::WorkerRemoval).with_error(&keystore::profile_error(
            name,
            "macOS Keychain locked or access denied",
        ))
    });
    let groups = groups(&pending);
    assert_eq!(groups.len(), 2);
    assert!(!groups[0].legacy);
    assert_eq!(groups[0].count, 1);
    assert!(groups[1].legacy);
    assert_eq!(groups[1].count, 2);
    assert!(
        warning(&pending)
            .unwrap()
            .contains("legacy worker removal: 2")
    );
    assert!(
        warning(&pending[..2])
            .unwrap()
            .contains("New automated workers can continue")
    );
}
