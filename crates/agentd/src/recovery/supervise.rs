use super::*;

pub(super) struct Candidate<'a> {
    pub path: &'a Path,
    pub sha256: &'a str,
    pub format_floor: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Health {
    Passed,
    Rejected,
    Deadline,
    Unknown,
}

pub(super) fn health(root: &Root, timeout: Duration) -> Health {
    let probe = async {
        loop {
            match protocol::client_reply(root, Request::RecoveryHealth).await {
                Ok(Reply::Success(status)) if status.paused && status.pid > 0 => {
                    return match recovery_guard::daemon_held(root) {
                        Ok(true) => Health::Passed,
                        _ => Health::Unknown,
                    };
                }
                Ok(Reply::Error { .. }) => return Health::Rejected,
                Err(error)
                    if error.downcast_ref::<io::Error>().is_some_and(|error| {
                        matches!(
                            error.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                        )
                    }) => {}
                Err(error) if error.is::<tokio::time::error::Elapsed>() => {}
                _ => return Health::Unknown,
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    match runtime() {
        Ok(runtime) => runtime.block_on(async {
            tokio::time::timeout(timeout, probe)
                .await
                .unwrap_or(Health::Deadline)
        }),
        Err(_) => Health::Unknown,
    }
}

/// The caller owns the recovery lock and has confirmed the pause.
pub(super) fn run(
    root: &Root,
    daemon: &Path,
    candidate: Candidate<'_>,
    manage: &mut impl FnMut(Action) -> Result<()>,
    bind: &impl Fn(&Root, &Path) -> Result<()>,
    probe_health: impl FnOnce() -> Health,
) -> Result<Status> {
    if recovery_guard::upgrade_pending(root)? {
        return Err("resolve the pending update before supervising another".into());
    }
    let stopped = root.lock()?;
    {
        let _binary = swap_lock(root, daemon, bind)?;
        let upgrade = Upgrade::new(daemon)?;
        recovery_guard::set_upgrade_pending(root, true)?;
        upgrade.install_supervised(
            candidate.path,
            candidate.sha256,
            candidate.format_floor,
            probe::format,
        )?;
    }
    let _running = recovery_guard::running_executable(daemon)?;
    drop(stopped);
    // A manager error may arrive after dispatch. Always attempt to stop the
    // exact job before considering any executable or pending-state mutation.
    let health = if manage(Action::Start).is_ok() {
        probe_health()
    } else {
        Health::Unknown
    };
    manage(Action::Stop)?;
    let _stopped = wait_stopped(root)?;
    drop(_running);
    let _binary = swap_lock(root, daemon, bind)?;
    recovery_guard::require_pause(root)?;
    let upgrade = Upgrade::new(daemon)?;
    match health {
        Health::Passed => upgrade.verify()?,
        Health::Rejected | Health::Deadline => upgrade.rollback(candidate.format_floor)?,
        Health::Unknown => {
            return Err("candidate health is unknown; reconcile the paused update".into());
        }
    }
    let status = upgrade
        .status()?
        .ok_or("missing supervised upgrade state")?;
    recovery_guard::set_upgrade_pending(root, false)?;
    if health != Health::Passed {
        return Err(match health {
            Health::Rejected => "candidate failed paused health; prior executable restored",
            _ => "candidate health timed out; prior executable restored",
        }
        .into());
    }
    Ok(status)
}
