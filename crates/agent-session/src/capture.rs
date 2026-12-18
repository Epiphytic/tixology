//! Optional host-side durable metadata sink. SQLite work never runs on a native
//! session thread and capture trouble cannot change the outcome of a turn.

use std::{
    path::Path,
    sync::{
        Arc, Mutex,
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
}

#[derive(Debug, Eq, PartialEq)]
pub struct CaptureHealth {
    pub recorded: u64,
    pub failed_writes: u64,
    pub dropped_observations: u64,
    pub closed: bool,
}

impl CaptureMonitor {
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
    /// revocations independently; reader authorization is always audited by
    /// the journal. When recording holds the journal the caller can retry Busy.
    pub fn transcript(
        &self,
        query: AccessQuery,
        access: Access<'_>,
    ) -> tixology_agent_capture::Result<Page> {
        use tixology_agent_capture::Error;
        if access
            .admission
            .chain
            .first()
            .is_none_or(|root| root.grant.issuer != self.supervisor)
        {
            return Err(Error::Denied);
        }
        let mut guard = self.journal.try_lock().map_err(|_| Error::Busy)?;
        guard
            .as_mut()
            .ok_or(Error::Busy)?
            .transcript(query, access, now_ms().ok_or(Error::Clock)?)
    }

    /// Return the sequence for the next individually signed read request.
    pub fn next_access_sequence(&self) -> tixology_agent_capture::Result<u64> {
        use tixology_agent_capture::Error;
        let guard = self.journal.try_lock().map_err(|_| Error::Busy)?;
        guard.as_ref().ok_or(Error::Busy)?.next_access_sequence()
    }
}

impl ManagedSession {
    /// A private stream pin derived from the complete trusted assignment.
    /// Raw task IDs, executable paths, and native session IDs aren't stored as
    /// stream identifiers.
    pub fn capture_pin(&self) -> Result<Pin> {
        let assignment = serde_json::to_vec(&self.assignment).map_err(|_| Error::Capture)?;
        let subject = format!(
            "{:x}",
            Sha256::new()
                .chain_update(b"tix-agent-capture-assignment-v1\0")
                .chain_update(assignment)
                .finalize()
        );
        Ok(Pin {
            assignment: self.assignment.generation,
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
        if std::fs::canonicalize(parent)
            .map_err(|_| Error::Capture)?
            .as_os_str()
            != parent.as_os_str()
            || [
                &self.assignment.launch.worktree,
                &self.assignment.launch.home,
            ]
            .into_iter()
            .any(|root| path.starts_with(root))
        {
            return Err(Error::Capture);
        }
        let journal = CaptureJournal::create(
            path,
            &self.capture_pin()?,
            limits,
            now_ms().ok_or(Error::Capture)?,
        )
        .map_err(|_| Error::Capture)?;
        let (observer, observations) = observation_channel(CHANNEL_DEPTH).ok_or(Error::Capture)?;
        let monitor = CaptureMonitor {
            counters: Arc::new(Counters::default()),
            journal: Arc::new(Mutex::new(Some(journal))),
            supervisor: self.assignment.operator.clone(),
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
