//! Optional host-side durable metadata sink. SQLite work never runs on a native
//! session thread and capture trouble cannot change the outcome of a turn.

use std::{
    path::Path,
    sync::{
        Arc, Mutex, TryLockError,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use sha2::{Digest, Sha256};
pub use tixology_agent_capture::{Access, AccessQuery, Limits, Page, Pin};
use tixology_agent_capture::{CaptureJournal, EventKind};
use tixology_agent_transport::{Observation, Observations, observation_channel};
use tixology_workflow::managed_events::Stream;

use crate::{Error, ManagedSession, Result};

const CHANNEL_DEPTH: usize = 128;

#[derive(Default)]
struct Counters {
    recorded: AtomicU64,
    failed: AtomicU64,
    dropped: AtomicU64,
    closed: AtomicBool,
}

/// Cloneable health handle. Once closed, the counters include the final
/// overflow marker attempt. No joining or sink I/O occurs on the turn path.
#[derive(Clone)]
pub struct CaptureMonitor {
    counters: Arc<Counters>,
    journal: Arc<Mutex<Option<CaptureJournal>>>,
    supervisor: String,
    pin: Pin,
}

#[derive(Debug, Eq, PartialEq)]
pub struct CaptureHealth {
    pub recorded: u64,
    pub failed_writes: u64,
    pub dropped_observations: u64,
    pub closed: bool,
}

impl CaptureMonitor {
    /// Persist this exact pin to reopen the same journal for authorized reads.
    pub fn pin(&self) -> &Pin {
        &self.pin
    }

    fn lock_journal(
        &self,
    ) -> tixology_agent_capture::Result<std::sync::MutexGuard<'_, Option<CaptureJournal>>> {
        use tixology_agent_capture::Error;
        if self.counters.closed.load(Ordering::Acquire) {
            return Err(Error::Closed);
        }
        self.journal.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => Error::Busy,
            TryLockError::Poisoned(_) => Error::Storage,
        })
    }

    pub fn health(&self) -> CaptureHealth {
        let closed = self.counters.closed.load(Ordering::Acquire);
        CaptureHealth {
            recorded: self.counters.recorded.load(Ordering::Relaxed),
            failed_writes: self.counters.failed.load(Ordering::Relaxed),
            dropped_observations: self.counters.dropped.load(Ordering::Relaxed),
            closed,
        }
    }

    /// Trusted supervisor only. The caller obtains current policy and
    /// revocations independently. The journal audits authorized reads only.
    /// Retry Busy while recording holds the journal. Closed is permanent for
    /// this monitor; reopen the journal separately with its exact pin.
    pub fn transcript(
        &self,
        query: AccessQuery,
        access: Access<'_>,
    ) -> tixology_agent_capture::Result<Page> {
        use tixology_agent_capture::Error;
        let mut guard = self.lock_journal()?;
        if access
            .admission
            .chain
            .first()
            .is_none_or(|root| root.grant.issuer != self.supervisor)
        {
            return Err(Error::Denied);
        }
        guard.as_mut().ok_or(Error::Closed)?.transcript(
            query,
            access,
            now_ms().ok_or(Error::Clock)?,
        )
    }

    /// Enforce retention on an idle stream from the trusted supervisor.
    /// This can return Busy and never runs on the native turn path.
    pub fn sweep_retention(&self) -> tixology_agent_capture::Result<()> {
        use tixology_agent_capture::Error;
        self.lock_journal()?
            .as_mut()
            .ok_or(Error::Closed)?
            .sweep_retention(now_ms().ok_or(Error::Clock)?)
    }

    /// Return the sequence for the next individually signed read request.
    pub fn next_access_sequence(&self) -> tixology_agent_capture::Result<u64> {
        use tixology_agent_capture::Error;
        let guard = self.lock_journal()?;
        guard.as_ref().ok_or(Error::Closed)?.next_access_sequence()
    }
}

impl ManagedSession {
    fn fresh_capture_pin(&self) -> Result<Pin> {
        let assignment = serde_json::to_vec(&self.assignment).map_err(|_| Error::Capture)?;
        let full: [u8; 32] = Sha256::new()
            .chain_update(b"tix-agent-capture-assignment-v1\0")
            .chain_update(assignment)
            .finalize()
            .into();
        let mut numeric = [0; 8];
        numeric.copy_from_slice(&full[..8]);
        // This compact label can collide. Authorization uses the complete
        // stream subject, with a distinct random journal identity even when
        // two launches have byte-identical assignment pins.
        let assignment = (u64::from_be_bytes(numeric) & (i64::MAX as u64)).max(1);
        let mut journal = [0; 16];
        getrandom::fill(&mut journal).map_err(|_| Error::Capture)?;
        let subject = format!(
            "{:x}",
            Sha256::new()
                .chain_update(b"tix-agent-capture-instance-v1\0")
                .chain_update(full)
                .chain_update(journal)
                .finalize()
        );
        Ok(Pin {
            assignment,
            stream: Stream {
                subject: format!(
                    "urn:tixology:managed:resource/{}/session/{subject}",
                    self.assignment.project
                ),
                scope: self.assignment.project.clone(),
                generation: self.assignment.generation,
            },
        })
    }

    /// Explicit trusted setup before launch. The journal is create-only and
    /// must be outside the model's writable worktree and home.
    pub fn enable_capture(&mut self, path: &Path, limits: Limits) -> Result<CaptureMonitor> {
        if self.transport.observer.is_some()
            || self.queue.status()?.state != tixology_agent_adapters::State::New
            || !path.is_absolute()
        {
            return Err(Error::Capture);
        }
        let parent = path.parent().ok_or(Error::Capture)?;
        let parent = std::fs::canonicalize(parent).map_err(|_| Error::Capture)?;
        let name = path.file_name().ok_or(Error::Capture)?;
        let canonical = parent.join(name);
        if canonical.as_os_str() != path.as_os_str() {
            return Err(Error::Capture);
        }
        for root in [
            &self.assignment.launch.worktree,
            &self.assignment.launch.home,
        ] {
            let root = std::fs::canonicalize(root).map_err(|_| Error::Capture)?;
            if canonical.starts_with(root) {
                return Err(Error::Capture);
            }
        }
        let pin = self.fresh_capture_pin()?;
        let journal =
            CaptureJournal::create(&canonical, &pin, limits, now_ms().ok_or(Error::Capture)?)
                .map_err(|_| Error::Capture)?;
        let (observer, observations) = observation_channel(CHANNEL_DEPTH).ok_or(Error::Capture)?;
        let monitor = CaptureMonitor {
            counters: Arc::new(Counters::default()),
            journal: Arc::new(Mutex::new(Some(journal))),
            supervisor: self.assignment.operator.clone(),
            pin,
        };
        let sink = monitor.clone();
        std::thread::Builder::new()
            .name("native-capture".into())
            .spawn(move || drain(observations, &sink))
            .map_err(|_| Error::Capture)?;
        self.transport.observer = Some(observer);
        Ok(monitor)
    }
}

fn drain(observations: Observations, sink: &CaptureMonitor) {
    let counters = &sink.counters;
    let mut gap = false;
    while let Some(event) = observations.recv() {
        counters
            .dropped
            .store(observations.dropped(), Ordering::Relaxed);
        if let Ok(mut journal) = sink.journal.lock()
            && let Some(journal) = journal.as_mut()
        {
            if gap && !write(journal, EventKind::GapOverflow, counters) {
                counters.failed.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            gap = !write(journal, kind(event), counters);
        } else {
            counters.failed.fetch_add(1, Ordering::Relaxed);
        }
    }
    if let Ok(mut journal) = sink.journal.lock()
        && let Some(mut journal) = journal.take()
        && gap
    {
        write(&mut journal, EventKind::GapOverflow, counters);
    }
    counters
        .dropped
        .store(observations.dropped(), Ordering::Relaxed);
    counters.closed.store(true, Ordering::Release);
}

fn write(journal: &mut CaptureJournal, kind: EventKind, counters: &Counters) -> bool {
    if now_ms().is_some_and(|time| journal.record(kind, time).is_ok()) {
        counters.recorded.fetch_add(1, Ordering::Relaxed);
        return true;
    }
    counters.failed.fetch_add(1, Ordering::Relaxed);
    false
}

fn kind(event: Observation) -> EventKind {
    match event {
        Observation::Startup => EventKind::Startup,
        Observation::StartupProbe => EventKind::StartupProbe,
        Observation::User => EventKind::User,
        Observation::Assistant => EventKind::Assistant,
        Observation::Tool => EventKind::Tool,
        Observation::Lifecycle => EventKind::Lifecycle,
        Observation::Compaction => EventKind::Compaction,
        Observation::Unknown => EventKind::Unknown,
        Observation::GapOverflow => EventKind::GapOverflow,
    }
}

fn now_ms() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|time| u64::try_from(time.as_millis()).ok())
}
