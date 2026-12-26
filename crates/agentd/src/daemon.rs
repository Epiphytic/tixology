use std::{
    collections::BTreeMap,
    io,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use tokio::{
    net::{UnixListener, UnixStream, unix::SocketAddr},
    signal::unix::{SignalKind, signal},
    sync::{mpsc, oneshot},
    task::{JoinHandle, JoinSet},
    time::{Instant, sleep_until, timeout},
};

use crate::{
    Result,
    files::{Config, Desired, Root, SocketPath, classify_config_error, valid_id},
    lifecycle::Lifecycle,
    protocol::{self, AgentStatus, CONTROL_TIMEOUT, MAX_CLIENTS, Reply, Request, Status},
    recovery_guard,
};

const AGENT_MAILBOX: usize = 4;
const FIRST_ACCEPT_BACKOFF: Duration = Duration::from_millis(10);
const MAX_ACCEPT_BACKOFF: Duration = Duration::from_secs(1);

struct AcceptBackoff {
    until: Instant,
    delay: Duration,
}

impl AcceptBackoff {
    fn new() -> Self {
        Self {
            until: Instant::now(),
            delay: FIRST_ACCEPT_BACKOFF,
        }
    }

    async fn accept(&self, listener: &UnixListener) -> io::Result<(UnixStream, SocketAddr)> {
        if self.until > Instant::now() {
            sleep_until(self.until).await;
        }
        listener.accept().await
    }

    fn retry(&mut self, error: io::Error) -> io::Result<()> {
        let transient = matches!(
            error.kind(),
            io::ErrorKind::Interrupted
                | io::ErrorKind::WouldBlock
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::ConnectionReset
        ) || matches!(
            error.raw_os_error(),
            Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
        );
        if !transient {
            return Err(error);
        }
        self.until = Instant::now() + self.delay;
        self.delay = (self.delay * 2).min(MAX_ACCEPT_BACKOFF);
        Ok(())
    }
}

struct Agent {
    notify: mpsc::Sender<oneshot::Sender<()>>,
    events: Arc<AtomicU64>,
    task: JoinHandle<()>,
}

impl Agent {
    fn spawn() -> Self {
        let (notify, mut inbox) = mpsc::channel::<oneshot::Sender<()>>(AGENT_MAILBOX);
        let events = Arc::new(AtomicU64::new(0));
        let count = Arc::clone(&events);
        let task = tokio::spawn(async move {
            while let Some(received) = inbox.recv().await {
                let _ = count.try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                    current.checked_add(1)
                });
                let _ = received.send(());
            }
        });
        Self {
            notify,
            events,
            task,
        }
    }

    async fn signal(&self) -> Result<()> {
        let (ack, completion) = oneshot::channel();
        self.notify
            .try_send(ack)
            .map_err(|_| "agent mailbox is unavailable")?;
        timeout(CONTROL_TIMEOUT, completion).await??;
        Ok(())
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[derive(Default)]
struct Supervisor {
    agents: BTreeMap<String, Option<Agent>>,
    revision: u64,
    lifecycle: Option<Lifecycle>,
    ci: crate::ci_listener::Registry,
    fleet_trusted_signer: Option<String>,
    fleet_snapshot_max_age_secs: Option<u64>,
}

impl Supervisor {
    fn apply(&mut self, desired: Desired) {
        let mut previous = std::mem::take(&mut self.agents);
        self.fleet_trusted_signer = desired.config.fleet_trusted_signer;
        self.fleet_snapshot_max_age_secs = desired.config.fleet_snapshot_max_age_secs;
        self.agents = desired
            .config
            .agents
            .into_iter()
            .map(|agent| {
                let listener = if agent.ci.is_some() {
                    None
                } else {
                    Some(
                        previous
                            .remove(&agent.id)
                            .flatten()
                            .unwrap_or_else(Agent::spawn),
                    )
                };
                (agent.id, listener)
            })
            .collect();
        self.revision = desired.revision;
    }

    fn status(&self, paused: bool) -> Status {
        Status {
            pid: std::process::id(),
            paused,
            revision: self.revision,
            agents: self
                .agents
                .iter()
                .map(|(id, agent)| AgentStatus {
                    id: id.clone(),
                    events: agent
                        .as_ref()
                        .map_or(0, |agent| agent.events.load(Ordering::Relaxed)),
                    ci: self.ci.status(id).map(|mut status| {
                        status.operations.clear();
                        status.bindings.clear();
                        status.apply_daemon_pause(paused);
                        status
                    }),
                })
                .collect(),
        }
    }

    async fn notify(&self, id: &str) -> Result<()> {
        if !valid_id(id) || self.ci.status(id).is_some() {
            return Err("invalid agent ID".into());
        }
        self.agents
            .get(id)
            .and_then(Option::as_ref)
            .ok_or("unknown coding listener")?
            .signal()
            .await
    }

    fn active_lifecycle(&self) -> Result<&Lifecycle> {
        self.lifecycle
            .as_ref()
            .ok_or_else(|| "lifecycle is not enabled".into())
    }

    fn active_lifecycle_mut(&mut self) -> Result<&mut Lifecycle> {
        self.lifecycle
            .as_mut()
            .ok_or_else(|| "lifecycle is not enabled".into())
    }

    fn ensure_listener(&self, id: &str) -> Result<()> {
        if !valid_id(id) || !self.agents.contains_key(id) || self.ci.status(id).is_some() {
            return Err("unknown lifecycle listener".into());
        }
        Ok(())
    }

    fn prepare_reload(&self, root: &Root) -> Result<Desired> {
        let config: Config = root.config()?;
        Lifecycle::check_reload(self.lifecycle.as_ref(), root, &config)?;
        let revision = self
            .revision
            .checked_add(1)
            .ok_or("configuration revision exhausted")?;
        Ok(Desired {
            revision,
            config,
            ci_generation: self.ci.generation(),
        })
    }
}

fn startup_config(root: &Root) -> Result<(Desired, crate::ci_listener::Registry, bool)> {
    let (desired, accepted) = match root.accepted_desired()? {
        Some(desired) => (desired, true),
        None => (
            Desired {
                revision: 1,
                config: root.config()?,
                ci_generation: 0,
            },
            false,
        ),
    };
    let registry = crate::ci_listener::Registry::recover(root, &desired, accepted)?;
    Ok((desired, registry, accepted))
}

fn activate(root: &Root) -> Result<Supervisor> {
    root.remove_abandoned_snapshot()?;
    let (mut desired, ci, accepted) = startup_config(root).map_err(classify_config_error)?;
    let lifecycle = Lifecycle::start(root, &desired.config)?;
    // Store the complete registry first. A crash between writes leaves it
    // ahead of the accepted watermark, so recovery can reserve a newer fence.
    ci.persist(root)?;
    if !accepted || desired.ci_generation != ci.generation() {
        desired.ci_generation = ci.generation();
        root.persist(&desired)?;
    }
    let mut supervisor = Supervisor {
        lifecycle,
        ci,
        ..Supervisor::default()
    };
    supervisor.apply(desired);
    Ok(supervisor)
}

fn recovery_health(root: &Root, supervisor: Option<&Supervisor>, paused: bool) -> Result<Reply> {
    if !paused {
        return Err("daemon must be paused for a recovery health check".into());
    }
    let (desired, _, _) = startup_config(root).map_err(classify_config_error)?;
    Lifecycle::validate_start(root, &desired.config)?;
    let status = supervisor.map_or_else(
        || Supervisor::default().status(true),
        |state| state.status(true),
    );
    Ok(Reply::Success(status))
}

pub async fn run(root: &Root) -> Result<()> {
    let executable = std::env::current_exe()?.canonicalize()?;
    let _running = recovery_guard::running_executable(&executable)?;
    let _lock = root.lock()?;
    let path = root.socket();
    SocketPath::remove_stale(&path).await?;
    let mut supervisor = if recovery_guard::paused(root)? {
        None
    } else {
        let _gate = recovery_guard::write_gate(root)?;
        Some(activate(root)?)
    };
    #[cfg(test)]
    crash_tests::barrier(root, crash_tests::EPOCH_PERSISTED);
    let mut term = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let listener = UnixListener::bind(&path)?;
    let socket = SocketPath::secure(path)?;

    let (send, mut receive) = mpsc::channel::<protocol::Command>(MAX_CLIENTS);
    let mut clients = JoinSet::new();
    let mut accept_backoff = AcceptBackoff::new();
    loop {
        tokio::select! {
            _ = term.recv() => break,
            _ = interrupt.recv() => break,
            _ = clients.join_next(), if !clients.is_empty() => {}
            connection = accept_backoff.accept(&listener), if clients.len() < MAX_CLIENTS => {
                match connection {
                    Ok((stream, _)) => {
                        accept_backoff = AcceptBackoff::new();
                        clients.spawn(protocol::serve(stream, send.clone()));
                    }
                    Err(error) => accept_backoff.retry(error)?,
                }
            }
            Some(command) = receive.recv() => {
                let paused = match recovery_guard::paused(root) {
                    Ok(paused) => paused,
                    Err(error) => {
                        let _ = command.respond.send(Reply::Error { error: error.to_string() });
                        continue;
                    }
                };
                if matches!(&command.request, Request::Stop) {
                    let status = supervisor.as_ref().map_or_else(
                        || Supervisor::default().status(paused),
                        |state| state.status(paused),
                    );
                    let _ = command.respond.send(Reply::Success(status));
                    break;
                }
                if matches!(&command.request, Request::RecoveryHealth) {
                    let result = recovery_health(root, supervisor.as_ref(), paused);
                    let reply = result.unwrap_or_else(|error| Reply::Error { error: error.to_string() });
                    let _ = command.respond.send(reply);
                    continue;
                }
                if matches!(&command.request, Request::DoctorStatus) {
                    // N1: Dispatch off the main select loop so flock contention
                    // never stalls control-socket handling.
                    let doctor_dir = root.path().join("doctor");
                    let respond = command.respond;
                    tokio::spawn(async move {
                        let reply = tokio::task::spawn_blocking(move || -> Result<Reply> {
                            let now = crate::lifecycle::now()? / 1000;
                            let ledger = crate::agent_doctor::AgentDoctorLedger::open(&doctor_dir)?;
                            Ok(Reply::Doctor {
                                doctor: ledger.sanitized_status(now),
                            })
                        })
                        .await;
                        let response = match reply {
                            Ok(Ok(r)) => r,
                            Ok(Err(e)) => Reply::Error {
                                error: e.to_string(),
                            },
                            Err(e) => Reply::Error {
                                error: format!("doctor status task failed: {e}"),
                            },
                        };
                        let _ = respond.send(response);
                    });
                    continue;
                }
                if matches!(
                    &command.request,
                    Request::DoctorTick { .. } | Request::DoctorTickTrigger { .. }
                ) {
                    // N1 / V3-B2: Dispatch off the main select loop and skip
                    // slow synchronous worktree scans inside the 3 s IPC path.
                    let input = match command.request {
                        Request::DoctorTick { input } => *input,
                        Request::DoctorTickTrigger { hourly } => {
                            crate::agent_doctor::DoctorDiagnosisInput {
                                hourly_due: hourly,
                                ..Default::default()
                            }
                        }
                        _ => unreachable!(),
                    };
                    let root_path = root.path().to_path_buf();
                    let respond = command.respond;
                    tokio::spawn(async move {
                        let reply = tokio::task::spawn_blocking(move || -> Result<Reply> {
                            let now = crate::lifecycle::now()? / 1000;
                            let doctor =
                                crate::agent_doctor::run_doctor_tick_for_root_with_options(
                                    &root_path, input, now, true, false,
                                )?;
                            Ok(Reply::Doctor { doctor })
                        })
                        .await;
                        let response = match reply {
                            Ok(Ok(r)) => r,
                            Ok(Err(e)) => Reply::Error {
                                error: e.to_string(),
                            },
                            Err(e) => Reply::Error {
                                error: format!("doctor tick task failed: {e}"),
                            },
                        };
                        let _ = respond.send(response);
                    });
                    continue;
                }
                let read_only = matches!(&command.request, Request::Status | Request::RecoveryStatus | Request::LifecycleStatus { .. } | Request::CiListener { operation: crate::ci_listener::Operation::Status {}, .. } | Request::FleetStatus | Request::DoctorStatus);
                let needs_activation = !paused && supervisor.is_none() && !matches!(&command.request, Request::RecoveryStatus);
                let _gate = if !read_only || needs_activation {
                    match recovery_guard::write_gate(root) {
                        Ok(gate) => Some(gate),
                        Err(error) => {
                            let _ = command.respond.send(Reply::Error { error: error.to_string() });
                            continue;
                        }
                    }
                } else {
                    None
                };
                if needs_activation {
                    supervisor = Some(activate(root)?);
                }
                let Some(supervisor) = supervisor.as_mut() else {
                    let reply = match command.request {
                        Request::Status | Request::RecoveryStatus => Reply::Success(Supervisor::default().status(paused)),
                        _ => Reply::Error { error: "daemon is paused for recovery".into() },
                    };
                    let _ = command.respond.send(reply);
                    continue;
                };
                let result = match command.request {
                    Request::Stop => unreachable!("stop handled before activation"),
                    Request::Status | Request::RecoveryStatus => Ok(Reply::Success(supervisor.status(paused))),
                    Request::RecoveryHealth => unreachable!("recovery health handled before activation"),
                    Request::Notify { id } => supervisor.notify(&id).await
                        .map(|()| Reply::Success(supervisor.status(paused))),
                    Request::LifecycleStatus { id } => supervisor.active_lifecycle()
                        .and_then(|active| {
                            let status = active.status(&id)?;
                            if status.agent.is_none() {
                                supervisor.ensure_listener(&id)?;
                            }
                            Ok(status)
                        })
                        .map(Reply::lifecycle),
                    Request::LifecycleReport { signed } => {
                        let evaluated = supervisor.active_lifecycle().and_then(|_| {
                            supervisor.ensure_listener(&signed.value.agent)
                        });
                        evaluated
                            .and_then(|()| supervisor.active_lifecycle_mut()?.report(&signed))
                            .map(Reply::lifecycle)
                    }
                    Request::LifecycleControl { signed } => {
                        let update = supervisor.active_lifecycle().and_then(|active| {
                            supervisor.ensure_listener(&signed.value.agent)?;
                            active.prepare_control(&signed)
                        });
                        match update {
                            Ok(update) => {
                                // Any uncertain persistence failure requires a
                                // restart rather than using the old replay fence.
                                let status = supervisor.active_lifecycle_mut()?.commit_control(root, update)?;
                                #[cfg(test)]
                                crash_tests::barrier(root, crash_tests::CONTROL_COMMITTED);
                                Ok(Reply::lifecycle(status))
                            }
                            Err(error) => Err(error),
                        }
                    }
                    Request::CiListener { id, operation: crate::ci_listener::Operation::Status {} } => {
                        supervisor.ci.status(&id).map(|mut status| {
                            status.apply_daemon_pause(paused);
                            Reply::CiListener(status)
                        }).ok_or_else(|| "unknown CI listener".into())
                    }
                    Request::CiListener { id, operation } => {
                        let mut next = supervisor.ci.clone();
                        match next.apply(&id, &operation, crate::lifecycle::now()?) {
                            Ok(status) => {
                                next.persist(root)?;
                                if next.generation() != supervisor.ci.generation() {
                                    // Acknowledge the generation only after both
                                    // the registry and its independent watermark
                                    // have reached durable storage.
                                    root.advance_ci_generation(next.generation())?;
                                }
                                supervisor.ci = next;
                                Ok(Reply::CiListener(status))
                            }
                            Err(error) => Err(error),
                        }
                    }
                    Request::FleetStatus => {
                        let fleet_dir = root.path().join("fleet");
                        let reply = tokio::task::spawn_blocking(move || -> Result<Reply> {
                            let now = crate::lifecycle::now()? / 1000;
                            let ledger =
                                crate::fleet_orchestrator::FleetOrchestratorLedger::open(
                                    &fleet_dir,
                                )?;
                            Ok(Reply::Fleet {
                                fleet: ledger.sanitized_status(now),
                            })
                        })
                        .await;
                        match reply {
                            Ok(Ok(r)) => Ok(r),
                            Ok(Err(e)) => Ok(Reply::Error {
                                error: e.to_string(),
                            }),
                            Err(e) => Ok(Reply::Error {
                                error: format!("fleet status task failed: {e}"),
                            }),
                        }
                    }
                    Request::FleetDrain {
                        reason,
                        timeout_secs,
                    } => {
                        let fleet_dir = root.path().join("fleet");
                        let reply = tokio::task::spawn_blocking(move || -> Result<Reply> {
                            let now = crate::lifecycle::now()? / 1000;
                            let mut ledger =
                                crate::fleet_orchestrator::FleetOrchestratorLedger::open(
                                    &fleet_dir,
                                )?;
                            ledger.request_drain(&reason, timeout_secs, now)?;
                            Ok(Reply::Fleet {
                                fleet: ledger.sanitized_status(now),
                            })
                        })
                        .await;
                        match reply {
                            Ok(Ok(r)) => Ok(r),
                            Ok(Err(e)) => Ok(Reply::Error {
                                error: e.to_string(),
                            }),
                            Err(e) => Ok(Reply::Error {
                                error: format!("fleet drain task failed: {e}"),
                            }),
                        }
                    }
                    Request::FleetResume => {
                        let fleet_dir = root.path().join("fleet");
                        let reply = tokio::task::spawn_blocking(move || -> Result<Reply> {
                            let now = crate::lifecycle::now()? / 1000;
                            let mut ledger =
                                crate::fleet_orchestrator::FleetOrchestratorLedger::open(
                                    &fleet_dir,
                                )?;
                            ledger.resume(now)?;
                            Ok(Reply::Fleet {
                                fleet: ledger.sanitized_status(now),
                            })
                        })
                        .await;
                        match reply {
                            Ok(Ok(r)) => Ok(r),
                            Ok(Err(e)) => Ok(Reply::Error {
                                error: e.to_string(),
                            }),
                            Err(e) => Ok(Reply::Error {
                                error: format!("fleet resume task failed: {e}"),
                            }),
                        }
                    }
                    Request::FleetReconcile {
                        envelope,
                        fallback_presets,
                        max_recovery_attempts,
                    } => {
                        let Some(trusted_signer) = supervisor.fleet_trusted_signer.clone() else {
                            let _ = command.respond.send(Reply::Error {
                                error: "fleet_trusted_signer is not configured in daemon config.json".into(),
                            });
                            continue;
                        };
                        let max_age_secs = supervisor
                            .fleet_snapshot_max_age_secs
                            .unwrap_or(crate::fleet_orchestrator::DEFAULT_SNAPSHOT_MAX_AGE_SECS)
                            .min(crate::fleet_orchestrator::DEFAULT_SNAPSHOT_MAX_AGE_SECS);
                        let fleet_dir = root.path().join("fleet");
                        let root_path = root.path().to_path_buf();
                        let reply = tokio::task::spawn_blocking(move || -> Result<(Reply, bool)> {
                            let now = crate::lifecycle::now()? / 1000;
                            // V2-8 / V2-9: Verify BIP-340 signature and freshness against
                            // daemon-pinned trusted signer and capped max_age_secs.
                            let snapshot = envelope.verify_and_decode(
                                &trusted_signer,
                                now,
                                max_age_secs,
                            )?;
                            let mut ledger =
                                crate::fleet_orchestrator::FleetOrchestratorLedger::open(
                                    &fleet_dir,
                                )?;
                            let prev_esc_seq = ledger.latest_escalation_seq();
                            let outcome = ledger.reconcile_against_signed_state(
                                &snapshot,
                                &fallback_presets,
                                max_recovery_attempts,
                                now,
                            )?;
                            let new_esc_seq = ledger.latest_escalation_seq();
                            let escalated = new_esc_seq > prev_esc_seq;
                            let status = ledger.sanitized_status(now);
                            Ok((
                                Reply::Fleet {
                                    fleet: serde_json::json!({
                                        "outcome": outcome,
                                        "status": status,
                                    }),
                                },
                                escalated,
                            ))
                        })
                        .await;
                        match reply {
                            Ok(Ok((r, escalated))) => {
                                // B3 / V2-B3: Deterministic stuck-state wakeup when
                                // reconciliation emits a new monotonic `escalate_agent_doctor` seq.
                                if escalated {
                                    tokio::spawn(async move {
                                        let _ = tokio::task::spawn_blocking(move || {
                                            let now = crate::lifecycle::now().unwrap_or(0) / 1000;
                                            let input =
                                                crate::agent_doctor::DoctorDiagnosisInput::default();
                                            // V5-N1 / V6-B2: Never hold the doctor ledger lock while
                                            // scanning worktrees, and update the existing run entry in
                                            // place rather than calling `record_diagnosis` twice.
                                            if let Ok((result, _fast_report)) =
                                                crate::agent_doctor::run_doctor_tick_returning_full(
                                                    &root_path, input, now, true, false,
                                                )
                                            {
                                                let backoff_suppressed = result
                                                    ["backoff_suppressed"]
                                                    .as_bool()
                                                    .unwrap_or(false);
                                                let (full_props, full_wt_report) =
                                                    crate::agent_doctor::collect_full_proposals_with_worktrees(
                                                        &root_path, now, true, false, None,
                                                    );
                                                if !full_wt_report.healthy
                                                    && let Ok(mut ledger) =
                                                        crate::agent_doctor::AgentDoctorLedger::open(
                                                            &root_path.join("doctor"),
                                                        )
                                                {
                                                    let _ = ledger.merge_worktree_scan_into_last_run(
                                                        &full_wt_report,
                                                        backoff_suppressed,
                                                    );
                                                }
                                                let _ = crate::agent_doctor::maybe_execute_configured_filing_for_proposals(
                                                    &root_path,
                                                    full_wt_report.observed_at,
                                                    &full_props,
                                                    "stuck",
                                                );
                                            }
                                        })
                                        .await;
                                    });
                                }
                                Ok(r)
                            }
                            Ok(Err(e)) => Ok(Reply::Error {
                                error: e.to_string(),
                            }),
                            Err(e) => Ok(Reply::Error {
                                error: format!("fleet reconcile task failed: {e}"),
                            }),
                        }
                    }
                    Request::DoctorStatus => unreachable!("doctor status handled before activation"),
                    Request::DoctorTick { .. } | Request::DoctorTickTrigger { .. } => {
                        unreachable!("doctor tick handled before activation")
                    }
                    Request::Reload => match supervisor.prepare_reload(root).and_then(|desired| {
                        let next = supervisor.ci.configured(&desired.config, false)?;
                        Ok((desired, next))
                    }) {
                        Ok((mut desired, next)) => {
                            // Reserve the fence before accepting the new config.
                            // A storage error can include an uncertain rename.
                            next.persist(root)?;
                            desired.ci_generation = next.generation();
                            root.persist(&desired)?;
                            supervisor.ci = next;
                            supervisor.apply(desired);
                            Ok(Reply::Success(supervisor.status(paused)))
                        }
                        Err(error) => Err(error),
                    },
                };
                let reply = match result {
                    Ok(reply) => reply,
                    Err(error) => Reply::Error { error: error.to_string() },
                };
                let _ = command.respond.send(reply);
            }
        }
    }
    drop(listener);
    drop(socket);
    drop(receive);
    drop(send);
    let _ = timeout(CONTROL_TIMEOUT, async {
        while clients.join_next().await.is_some() {}
    })
    .await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept_backoff_caps_resource_failures_and_leaves_fatal_errors_visible() {
        let mut backoff = AcceptBackoff::new();
        assert_eq!(backoff.delay, FIRST_ACCEPT_BACKOFF);
        for _ in 0..20 {
            backoff
                .retry(io::Error::from_raw_os_error(libc::EMFILE))
                .unwrap();
        }
        assert_eq!(backoff.delay, MAX_ACCEPT_BACKOFF);
        assert!(backoff.until <= Instant::now() + MAX_ACCEPT_BACKOFF);
        let retry_at = backoff.until;
        let fatal = backoff
            .retry(io::Error::from_raw_os_error(libc::EBADF))
            .unwrap_err();
        assert_eq!(fatal.raw_os_error(), Some(libc::EBADF));
        assert_eq!(backoff.until, retry_at);
    }
}

#[cfg(test)]
#[path = "daemon_crash_tests.rs"]
mod crash_tests;
