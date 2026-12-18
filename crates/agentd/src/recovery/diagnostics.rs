use std::{collections::BTreeMap, path::PathBuf};

use clap::Args;
use serde::{Deserialize, Serialize, de::IgnoredAny};

use crate::{
    Result,
    files::{Root, existing},
    protocol::{Reply, Request, client},
    recovery_guard, runtime,
};

#[derive(Args, Default)]
pub(super) struct JournalArgs {
    #[arg(long, requires_all = ["instance", "generation", "watermark"])]
    journal: Option<PathBuf>,
    #[arg(long, requires = "journal")]
    instance: Option<String>,
    #[arg(long, requires = "journal")]
    generation: Option<u64>,
    #[arg(long, requires = "journal")]
    watermark: Option<u64>,
}

impl JournalArgs {
    pub(super) fn inspect(&self) -> Result<Option<tixology_agent_journal::JournalInspection>> {
        self.journal
            .as_ref()
            .map(|path| {
                if !path.is_absolute() {
                    return Err("journal path must be absolute".into());
                }
                Ok(tixology_agent_journal::inspect_journal(
                    path,
                    self.instance
                        .as_deref()
                        .ok_or("journal instance is required")?,
                    self.generation.ok_or("journal generation is required")?,
                    self.watermark.ok_or("journal watermark is required")?,
                )?)
            })
            .transpose()
    }

    pub(super) fn requested(&self) -> bool {
        self.journal.is_some()
    }
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum DaemonState {
    Running,
    Stopped,
    StaleSocket,
    Unreachable,
    ConflictingSocket,
}

#[derive(Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum DesiredInfo {
    Missing,
    Invalid,
    Accepted { revision: u64, listeners: usize },
}

#[derive(Deserialize)]
struct PrivateLedgerHeader {
    epoch: u64,
    control_sequence: u64,
    agents: BTreeMap<String, IgnoredAny>,
    #[serde(default)]
    retired: BTreeMap<String, IgnoredAny>,
}

#[derive(Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum LedgerInfo {
    Missing,
    Invalid,
    Recorded {
        epoch: u64,
        control_sequence: u64,
        listeners: usize,
        retired: usize,
    },
}

#[derive(Serialize)]
pub(super) struct Doctor {
    paused: bool,
    daemon: DaemonState,
    desired: DesiredInfo,
    lifecycle: LedgerInfo,
    upgrade_pending: bool,
    pub upgrade: Option<tixology_agent_upgrade::Status>,
    pub upgrade_unavailable: bool,
    pub next: Option<&'static str>,
    pub journal: Option<tixology_agent_journal::JournalInspection>,
}

impl Doctor {
    pub fn offline(&self) -> bool {
        matches!(self.daemon, DaemonState::Stopped | DaemonState::StaleSocket)
    }
}

pub(super) fn diagnose(root: &Root, stopped: bool) -> Result<Doctor> {
    let socket = existing(&root.socket())?;
    let paused = recovery_guard::paused(root)?;
    let daemon = match socket {
        Some(metadata) if crate::files::verify_socket(&metadata).is_err() => {
            DaemonState::ConflictingSocket
        }
        Some(_) if stopped => DaemonState::StaleSocket,
        Some(_) => match runtime()?.block_on(client(root, Request::RecoveryStatus)) {
            Ok(Reply::Success(_)) => DaemonState::Running,
            Err(error)
                if error.downcast_ref::<std::io::Error>().is_some_and(|error| {
                    matches!(
                        error.kind(),
                        std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
                    )
                }) =>
            {
                DaemonState::StaleSocket
            }
            _ => DaemonState::Unreachable,
        },
        None => DaemonState::Stopped,
    };
    let desired = match root.accepted_desired() {
        Ok(Some(desired)) => DesiredInfo::Accepted {
            revision: desired.revision,
            listeners: desired.config.agents.len(),
        },
        Ok(None) => DesiredInfo::Missing,
        Err(_) => DesiredInfo::Invalid,
    };
    let lifecycle = match root.lifecycle_checkpoint() {
        Ok(Some(bytes)) => match serde_json::from_slice::<PrivateLedgerHeader>(&bytes) {
            Ok(ledger) => LedgerInfo::Recorded {
                epoch: ledger.epoch,
                control_sequence: ledger.control_sequence,
                listeners: ledger.agents.len(),
                retired: ledger.retired.len(),
            },
            Err(_) => LedgerInfo::Invalid,
        },
        Ok(None) => LedgerInfo::Missing,
        Err(_) => LedgerInfo::Invalid,
    };
    Ok(Doctor {
        paused,
        daemon,
        desired,
        lifecycle,
        upgrade_pending: recovery_guard::upgrade_pending(root)?,
        upgrade: None,
        upgrade_unavailable: false,
        next: None,
        journal: None,
    })
}
