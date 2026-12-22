mod diagnostics;
mod probe;
mod supervise;

use std::{
    io,
    path::{Path, PathBuf},
    process::ExitCode,
    thread,
    time::{Duration, Instant},
};

use clap::{Parser, Subcommand};
use serde::Serialize;
use tixology_agent_upgrade::{Phase, Status, Upgrade};

use crate::{
    RECOVERY_FORMAT, Result,
    files::{Root, existing},
    manager::{self, Action},
    protocol::{self, Reply, Request},
    recovery_guard, runtime,
};

use diagnostics::JournalArgs;

const SERVICE_DEADLINE: Duration = Duration::from_secs(6);

#[derive(Parser)]
#[command(version, about = "Inspect and control local Tix daemon recovery")]
struct Cli {
    #[arg(long)]
    root: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Show redacted daemon, lifecycle, and optional offline journal status.
    Doctor {
        #[command(flatten)]
        journal: JournalArgs,
    },
    /// Fence daemon writes without stopping the service.
    Pause,
    /// Remove the recovery pause after any upgrade is resolved.
    Resume,
    /// Inspect recovery state and optional offline journal counts.
    Inspect {
        #[command(flatten)]
        journal: JournalArgs,
    },
    /// Read interrupted upgrade intent and report the next explicit action.
    Reconcile {
        #[command(flatten)]
        journal: JournalArgs,
    },
    /// Start the exact managed sibling in paused mode.
    Start,
    /// Stop the exact managed sibling through its user manager.
    Stop,
    /// Restart the exact managed sibling, keeping the recovery pause.
    Restart,
    /// Install a digest-checked candidate while stopped and paused.
    Upgrade {
        #[arg(long)]
        candidate: PathBuf,
        #[arg(long)]
        sha256: String,
        /// Preserve prior bytes without making them a rollback target.
        #[arg(long)]
        no_rollback: bool,
        #[arg(long, default_value_t = RECOVERY_FORMAT)]
        format_floor: u32,
    },
    /// Swap a rollback-capable candidate and test it under the recovery pause.
    SuperviseUpgrade {
        #[arg(long)]
        candidate: PathBuf,
        #[arg(long)]
        sha256: String,
        #[arg(long, default_value_t = RECOVERY_FORMAT)]
        format_floor: u32,
    },
    /// Check live paused health and record verification after stopping.
    Verify,
    /// Restore the retained executable while stopped and paused.
    Rollback {
        #[arg(long, default_value_t = RECOVERY_FORMAT)]
        format_floor: u32,
    },
}

fn emit(value: &impl Serialize) -> Result<()> {
    println!("{}", serde_json::to_string(value)?);
    Ok(())
}

fn sibling() -> Result<PathBuf> {
    Ok(manager::checked_executable()?.with_file_name("tix-agentd"))
}

fn upgrade_location_exists(sibling: &Path) -> Result<bool> {
    Ok(existing(&sibling.with_file_name(".tix-agentd-upgrade"))?.is_some())
}

fn inactive_status(sibling: &Path) -> Result<Option<Status>> {
    if !upgrade_location_exists(sibling)? {
        return Ok(None);
    }
    Ok(Upgrade::new(sibling)?.status()?)
}

fn unresolved(status: Option<&Status>) -> bool {
    status.is_some_and(|status| {
        matches!(
            status.phase,
            Phase::Staged | Phase::Swapped | Phase::RollingBack
        )
    })
}

/// The caller holds a read-only recovery lock. A shared executable lock
/// lets the doctor inspect metadata without contending for daemon startup.
fn inspect_upgrade(sibling: &Path) -> Result<Option<Status>> {
    let _lock =
        recovery_guard::inspect_executable(sibling)?.ok_or("missing executable recovery lock")?;
    Ok(Upgrade::new(sibling)?.inspect_status()?)
}

fn diagnosis(root: &Root, journal: &JournalArgs) -> Result<diagnostics::Doctor> {
    let guard = recovery_guard::inspect_lock(root)?;
    let mut report = diagnostics::diagnose(root, false)?;
    if let Ok(sibling) = sibling()
        && upgrade_location_exists(&sibling)?
    {
        report.upgrade_unavailable = true;
        if guard.is_some()
            && let Ok(status) = inspect_upgrade(&sibling)
        {
            report.upgrade = status;
            report.upgrade_unavailable = false;
        }
    }
    if journal.requested() {
        // SQLite supplies its own validated read snapshot. Do not hold the
        // daemon's startup lock while reading or validating the full journal.
        if !report.offline() {
            return Err("stop the daemon before offline journal inspection".into());
        }
        report.journal = journal.inspect()?;
    }
    Ok(report)
}

fn busy(error: &crate::Error) -> bool {
    error
        .downcast_ref::<io::Error>()
        .is_some_and(|error| error.kind() == io::ErrorKind::WouldBlock)
}

fn reconcile(root: &Root, journal: &JournalArgs) -> Result<()> {
    let _recovery = recovery_guard::exclusive(root)?;
    recovery_guard::require_pause(root)?;
    let _stopped = root.lock()?;
    let sibling = sibling()?;
    let _executable = recovery_guard::executable_lock(&sibling, true)?;
    let status = inactive_status(&sibling)?;
    let next = match status.as_ref().map(|status| status.phase) {
        Some(Phase::Staged) => "retry_upgrade_or_rollback",
        Some(Phase::Swapped) => "start_paused_then_verify_or_rollback",
        Some(Phase::RollingBack) => "retry_rollback",
        _ => {
            recovery_guard::set_upgrade_pending(root, false)?;
            "no_interrupted_upgrade"
        }
    };
    drop((_stopped, _executable));
    let mut report = diagnostics::diagnose(root, true)?;
    report.upgrade = status;
    report.journal = journal.inspect()?;
    report.next = Some(next);
    emit(&report)
}

fn require_paused_reply(root: &Root, probe: Request) -> Result<()> {
    match runtime()?.block_on(protocol::client(root, probe))? {
        Reply::Success(status) if status.paused => Ok(()),
        _ => Err("daemon has not confirmed paused health".into()),
    }
}

fn wait_stopped(root: &Root) -> Result<std::fs::File> {
    let deadline = Instant::now() + SERVICE_DEADLINE;
    loop {
        if !recovery_guard::daemon_held(root)? {
            return root.lock();
        }
        if Instant::now() >= deadline {
            return Err("managed daemon did not stop before the deadline".into());
        }
        thread::sleep(Duration::from_millis(25));
    }
}

fn stop(root: &Root, manage: &mut impl FnMut(Action) -> Result<()>) -> Result<std::fs::File> {
    if recovery_guard::daemon_held(root)? {
        manage(Action::Stop)?;
    }
    wait_stopped(root)
}

fn start(
    root: &Root,
    daemon: &Path,
    stopped: std::fs::File,
    manage: &mut impl FnMut(Action) -> Result<()>,
) -> Result<()> {
    let _running = recovery_guard::running_executable(daemon)?;
    if inactive_status(daemon)?
        .is_some_and(|status| matches!(status.phase, Phase::Staged | Phase::RollingBack))
    {
        return Err("reconcile the incomplete executable replacement before starting".into());
    }
    drop(stopped);
    manage(Action::Start)?;
    let deadline = Instant::now() + SERVICE_DEADLINE;
    loop {
        if require_paused_reply(root, Request::RecoveryStatus).is_ok() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err("managed daemon did not confirm paused health before the deadline".into());
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn swap_lock(
    root: &Root,
    daemon: &Path,
    verify_binding: impl FnOnce(&Root, &Path) -> Result<()>,
) -> Result<std::fs::File> {
    let lock = match recovery_guard::executable_lock(daemon, true) {
        Err(error) if busy(&error) => return Err("daemon executable is in use".into()),
        result => result?.ok_or("cannot acquire executable swap lock")?,
    };
    verify_binding(root, daemon)?;
    Ok(lock)
}

fn effective_format_floor(root: &Root, requested: u32) -> Result<u32> {
    if root.accepted_desired()?.is_some_and(|desired| {
        desired.ci_generation != 0 || desired.config.agents.iter().any(|agent| agent.ci.is_some())
    }) {
        Ok(requested.max(crate::ci_listener::RECOVERY_FORMAT))
    } else {
        Ok(requested)
    }
}

fn operate(
    root: &Root,
    daemon: &Path,
    command: Command,
    mut manage: impl FnMut(Action) -> Result<()>,
    verify_binding: impl Fn(&Root, &Path) -> Result<()>,
) -> Result<()> {
    let _recovery = recovery_guard::exclusive(root)?;
    recovery_guard::require_pause(root)?;
    match command {
        Command::Stop => {
            let _stopped = stop(root, &mut manage)?;
            emit(&serde_json::json!({"paused":true,"daemon":"stopped"}))
        }
        Command::Start | Command::Restart => {
            let stopped = if matches!(command, Command::Start) {
                root.lock()?
            } else {
                stop(root, &mut manage)?
            };
            start(root, daemon, stopped, &mut manage)?;
            emit(&serde_json::json!({"paused":true,"daemon":"running"}))
        }
        Command::Verify => {
            if !recovery_guard::upgrade_pending(root)? {
                return Err("no upgrade is pending verification".into());
            }
            if !recovery_guard::daemon_held(root)? {
                return Err("daemon is not running".into());
            }
            require_paused_reply(root, Request::RecoveryHealth)?;
            let _stopped = stop(root, &mut manage)?;
            let _executable = swap_lock(root, daemon, verify_binding)?;
            let upgrade = Upgrade::new(daemon)?;
            upgrade.verify()?;
            recovery_guard::set_upgrade_pending(root, false)?;
            emit(&upgrade.status()?)
        }
        Command::Upgrade {
            candidate,
            sha256,
            no_rollback,
            format_floor,
        } => {
            let _stopped = root.lock()?;
            let _executable = swap_lock(root, daemon, verify_binding)?;
            let upgrade = Upgrade::new(daemon)?;
            let format_floor = effective_format_floor(root, format_floor)?;
            recovery_guard::set_upgrade_pending(root, true)?;
            if no_rollback {
                upgrade.install_without_rollback(
                    &candidate,
                    &sha256,
                    format_floor,
                    probe::format,
                )?;
            } else {
                upgrade.install(&candidate, &sha256, format_floor, probe::format)?;
            }
            emit(&upgrade.status()?)
        }
        Command::SuperviseUpgrade {
            candidate,
            sha256,
            format_floor,
        } => emit(&supervise::run(
            root,
            daemon,
            supervise::Candidate {
                path: &candidate,
                sha256: &sha256,
                format_floor: effective_format_floor(root, format_floor)?,
            },
            &mut manage,
            &verify_binding,
            || supervise::health(root, SERVICE_DEADLINE),
        )?),
        Command::Rollback { format_floor } => {
            let _stopped = root.lock()?;
            let _executable = swap_lock(root, daemon, verify_binding)?;
            let upgrade = Upgrade::new(daemon)?;
            let format_floor = effective_format_floor(root, format_floor)?;
            recovery_guard::set_upgrade_pending(root, true)?;
            upgrade.rollback(format_floor)?;
            recovery_guard::set_upgrade_pending(root, false)?;
            emit(&upgrade.status()?)
        }
        _ => unreachable!("only service and upgrade mutations reach this path"),
    }
}

fn execute(cli: Cli) -> Result<()> {
    let root = Root::open(&cli.root)?;
    match cli.command {
        Command::Doctor { journal } | Command::Inspect { journal } => {
            emit(&diagnosis(&root, &journal)?)
        }
        Command::Reconcile { journal } => reconcile(&root, &journal),
        Command::Pause | Command::Resume => {
            let _recovery = recovery_guard::exclusive(&root)?;
            let paused = matches!(cli.command, Command::Pause);
            if !paused {
                if recovery_guard::upgrade_pending(&root)? {
                    return Err(
                        "resolve and verify or roll back the pending upgrade before resuming"
                            .into(),
                    );
                }
                if !recovery_guard::daemon_held(&root)?
                    && let Some(_stopped) = recovery_guard::offline_existing(&root)?
                    && let Ok(daemon) = sibling()
                    && upgrade_location_exists(&daemon)?
                {
                    let _executable = recovery_guard::executable_lock(&daemon, true)?;
                    if unresolved(inactive_status(&daemon)?.as_ref()) {
                        return Err("resolve the recorded upgrade before resuming".into());
                    }
                }
            }
            recovery_guard::set_paused(&root, paused)?;
            emit(&serde_json::json!({"paused": paused}))
        }
        other => {
            let daemon = sibling()?;
            let bind = if matches!(other, Command::SuperviseUpgrade { .. }) {
                manager::require_installed_binding
            } else {
                manager::verify_installed_binding
            };
            operate(
                &root,
                &daemon,
                other,
                |action| manager::local_action_at(action, &root, &daemon),
                bind,
            )
        }
    }
}

pub fn main() -> ExitCode {
    // Create only private files, as in the daemon.
    unsafe { libc::umask(0o077) };
    match execute(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("tix-agent-recover: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
#[path = "recovery/tests.rs"]
mod tests;
