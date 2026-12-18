fn fresh_generation(old: u64, new: u64) -> bool {
    old.checked_add(1) == Some(new)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handoff_requires_immediate_fresh_generation_without_wraparound() {
        assert!(fresh_generation(7, 8));
        assert!(!fresh_generation(7, 7));
        assert!(!fresh_generation(7, 9));
        assert!(!fresh_generation(u64::MAX, 0));
    }
}

mod store;
mod worktree;
pub use worktree::Worktree;

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tixology_agent_adapters::{
    Assignment, Authority, Gate, Retirement, RetirementBoundary, SignedBrief,
};
use tixology_agent_transport::ProcessIdentity;
use tixology_identity::managed_authority::{Permission, Request, SignedRequest};

use crate::{AuthorityConfig, ClaimBinding, Error, ManagedSession, Result, TixAuthority};
use store::Store;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub host: String,
    pub binding: ClaimBinding,
    pub queue: PathBuf,
    pub retirement: Retirement,
    pub worktree: Worktree,
    pub artifact_digest: [u8; 32],
    /// Untrusted reference data. The bridge never injects this into the new prompt.
    pub progress: String,
    pub process: Option<ProcessIdentity>,
    pub stopped: bool,
}

impl Checkpoint {
    pub fn digest(&self) -> Result<[u8; 32]> {
        digest(b"tix-session-checkpoint-v1\0", self)
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Handoff {
    pub id: String,
    pub checkpoint_digest: [u8; 32],
    pub old_host: String,
    pub new_host: String,
    pub old_assignment: String,
    pub new_assignment: String,
    pub old_generation: u64,
    pub new_generation: u64,
    pub destination: Worktree,
    pub destination_queue: PathBuf,
    pub assignment_digest: [u8; 32],
    pub brief_digest: [u8; 32],
    pub expires_at_ms: u64,
}

impl Handoff {
    pub fn request(&self, operator: &str) -> Result<Request> {
        Ok(Request {
            actor: operator.to_owned(),
            permission: Permission::Configure,
            grant_digest: self.checkpoint_digest,
            envelope_digest: digest(b"tix-session-recovery-handoff-v1\0", self)?,
        })
    }

    pub fn assignment_digest(assignment: &Assignment) -> Result<[u8; 32]> {
        digest(b"tix-session-recovery-assignment-v1\0", assignment)
    }

    pub fn brief_digest(brief: &SignedBrief) -> Result<[u8; 32]> {
        digest(b"tix-session-recovery-brief-v1\0", brief)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedHandoff {
    pub handoff: Handoff,
    pub authorization: SignedRequest,
}

/// This implementation boundary is authoritative for distributed recovery.
/// Implementations must check the exact current Tix lease and grant, verify
/// the operator handoff, fence the old host when requested, reconcile all
/// uncertain old intents when requested, and atomically consume the handoff
/// ID and old assignment generation once. Ambiguous replies must fail closed.
pub trait Settlement {
    fn consume(&mut self, request: SettlementRequest<'_>) -> SettlementResult;
}

pub struct SettlementRequest<'a> {
    pub checkpoint: &'a Checkpoint,
    pub handoff: &'a SignedHandoff,
    pub next: &'a ClaimBinding,
    pub requires_source_fence: bool,
    pub requires_reconciliation: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SettlementResult {
    Consumed,
    DeniedOrUncertain,
}

#[derive(Clone, Copy, Serialize, Deserialize, Eq, PartialEq)]
enum Phase {
    New,
    Starting,
    Running,
    Fencing,
    Captured,
    Sleeping,
    Consuming,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    assignment: Assignment,
    host: String,
    queue: PathBuf,
    phase: Phase,
    process: Option<ProcessIdentity>,
    checkpoint: Option<Checkpoint>,
    handoff: Option<[u8; 32]>,
}

pub(crate) struct Journal {
    store: Store,
    entry: Entry,
}

impl Journal {
    pub(crate) fn starting(&mut self) -> Result<()> {
        if self.entry.phase != Phase::New {
            return Err(Error::Recovery);
        }
        self.phase(Phase::Starting)
    }

    pub(crate) fn identify(&mut self, process: ProcessIdentity) -> Result<()> {
        if self.entry.phase != Phase::Starting {
            return Err(Error::Recovery);
        }
        self.entry.process = Some(process);
        self.phase(Phase::Running)
    }

    fn phase(&mut self, phase: Phase) -> Result<()> {
        let previous = self.entry.phase;
        self.entry.phase = phase;
        if let Err(error) = self.store.save(&self.entry, false) {
            self.entry.phase = previous;
            return Err(error);
        }
        Ok(())
    }
}

impl ManagedSession {
    /// Enable durable native identity tracking before any launch.
    pub fn enable_recovery(&mut self, directory: &Path, host: &str) -> Result<()> {
        if self.transport.journal.is_some()
            || self.queue.status()?.state != tixology_agent_adapters::State::New
        {
            return Err(Error::Recovery);
        }
        self.bind_recovery(directory, host, Phase::New, None)
    }

    fn bind_recovery(
        &mut self,
        directory: &Path,
        host: &str,
        phase: Phase,
        handoff: Option<[u8; 32]>,
    ) -> Result<()> {
        if tixology::validate_id(host).is_err()
            || directory.starts_with(&self.assignment.launch.worktree)
            || directory.starts_with(&self.assignment.launch.home)
        {
            return Err(Error::Recovery);
        }
        let store = Store::lock(directory)?;
        let entry = Entry {
            assignment: self.assignment.clone(),
            host: host.into(),
            queue: self.queue_path.clone(),
            phase,
            process: None,
            checkpoint: None,
            handoff,
        };
        store.save(&entry, true)?;
        self.transport.journal = Some(Journal { store, entry });
        Ok(())
    }

    /// Reattach the old recovery journal after supervisor death. This never
    /// reconnects or creates a native session.
    pub fn reopen_recovery(&mut self, directory: &Path) -> Result<()> {
        if self.transport.journal.is_some()
            || directory.starts_with(&self.assignment.launch.worktree)
            || directory.starts_with(&self.assignment.launch.home)
        {
            return Err(Error::Recovery);
        }
        let store = Store::lock(directory)?;
        let entry: Entry = store.load()?;
        if entry.assignment != self.assignment || entry.queue != self.queue_path {
            return Err(Error::Recovery);
        }
        self.transport.journal = Some(Journal { store, entry });
        Ok(())
    }

    /// Freeze the queue, capture the worktree and drain only a known boundary.
    /// After supervisor death an unverified source produces a fenced draft,
    /// requiring positive isolation from the settlement authority before launch.
    pub fn suspend(&mut self, artifact_digest: [u8; 32], progress: &str) -> Result<Checkpoint> {
        if progress.len() > 4096 || artifact_digest == [0; 32] {
            return Err(Error::Recovery);
        }
        let journal = self.transport.journal.as_mut().ok_or(Error::Recovery)?;
        if let Some(saved) = &journal.entry.checkpoint {
            if saved.artifact_digest != artifact_digest || saved.progress != progress {
                return Err(Error::Recovery);
            }
        } else {
            if !matches!(
                journal.entry.phase,
                Phase::New | Phase::Starting | Phase::Running | Phase::Fencing
            ) {
                return Err(Error::Recovery);
            }
            journal.phase(Phase::Fencing)?;
            let retirement = self.queue.retire()?;
            let worktree = Worktree::capture(&self.assignment.launch.worktree)?;
            let checkpoint = Checkpoint {
                host: journal.entry.host.clone(),
                binding: self.authority.binding().clone(),
                queue: self.queue_path.clone(),
                retirement,
                worktree,
                artifact_digest,
                progress: progress.into(),
                process: journal.entry.process.clone(),
                stopped: false,
            };
            journal.entry.checkpoint = Some(checkpoint);
            journal.phase(Phase::Captured)?;
        }
        let boundary = &self
            .transport
            .journal
            .as_ref()
            .and_then(|j| j.entry.checkpoint.as_ref())
            .ok_or(Error::Recovery)?
            .retirement
            .boundary;
        if matches!(boundary, RetirementBoundary::Verified) && self.transport.has_process() {
            self.transport.drain()?;
        }
        let journal = self.transport.journal.as_mut().ok_or(Error::Recovery)?;
        let checkpoint = journal.entry.checkpoint.as_mut().ok_or(Error::Recovery)?;
        if !checkpoint.stopped {
            let stopped = match &checkpoint.process {
                Some(identity) => identity.verify_stopped().unwrap_or(false),
                None => matches!(
                    checkpoint.retirement.boundary,
                    RetirementBoundary::NeverStarted
                ),
            };
            if stopped
                && Worktree::capture(&self.assignment.launch.worktree)? == checkpoint.worktree
            {
                checkpoint.stopped = true;
                if let Err(error) = journal.phase(Phase::Sleeping) {
                    if let Some(checkpoint) = &mut journal.entry.checkpoint {
                        checkpoint.stopped = false;
                    }
                    return Err(error);
                }
            }
        }
        journal.entry.checkpoint.clone().ok_or(Error::Recovery)
    }

    /// A new process and queue are used even for a same-host/model recovery.
    pub fn recover_fresh(
        directory: &Path,
        assignment: &Assignment,
        config: AuthorityConfig,
        checkpoint: &Checkpoint,
        handoff: &SignedHandoff,
        brief: &SignedBrief,
        settlement: &mut impl Settlement,
    ) -> Result<Self> {
        let plan = &handoff.handoff;
        let now = now_ms()?;
        verify(checkpoint, handoff, assignment, &config.binding, brief, now)?;
        let destination = Worktree::capture(&assignment.launch.worktree)?;
        if destination != plan.destination
            || destination.head != checkpoint.worktree.head
            || destination.dirty_digest != checkpoint.worktree.dirty_digest
            || plan.destination_queue == checkpoint.queue
            || assignment.launch.home == checkpoint.retirement.assignment.launch.home
            || [directory, plan.destination_queue.as_path()]
                .into_iter()
                .any(|path| {
                    [
                        &checkpoint.binding.worktree,
                        &checkpoint.retirement.assignment.launch.home,
                        &assignment.launch.worktree,
                        &assignment.launch.home,
                    ]
                    .into_iter()
                    .any(|root| path.starts_with(root))
                })
        {
            return Err(Error::Recovery);
        }
        let mut authority = TixAuthority::new(
            AuthorityConfig {
                binding: config.binding.clone(),
                socket: config.socket.clone(),
                capability: config.capability.clone(),
                turn_binding_file: config.turn_binding_file.clone(),
            },
            assignment,
        )?;
        authority
            .authorize(assignment, Gate::Bootstrap)
            .map_err(|_| Error::Recovery)?;
        let mut session = Self::create(&plan.destination_queue, assignment, config)?;
        let handoff_digest = digest(b"tix-session-recovery-consume-v1\0", handoff)?;
        session.bind_recovery(
            directory,
            &plan.new_host,
            Phase::Consuming,
            Some(handoff_digest),
        )?;
        let verified_local_stop = match &checkpoint.process {
            Some(identity) => identity.verify_stopped().unwrap_or(false),
            None => checkpoint.stopped && !checkpoint.retirement.requires_native_stop(),
        };
        let requires_source_fence = plan.old_host != plan.new_host || !verified_local_stop;
        let requires_reconciliation =
            checkpoint.retirement.requires_reconciliation() || !checkpoint.stopped;
        if settlement.consume(SettlementRequest {
            checkpoint,
            handoff,
            next: session.authority.binding(),
            requires_source_fence,
            requires_reconciliation,
        }) != SettlementResult::Consumed
        {
            return Err(Error::Recovery);
        }
        if now_ms()? >= plan.expires_at_ms
            || Worktree::capture(&assignment.launch.worktree)? != destination
        {
            return Err(Error::Recovery);
        }
        // Consuming is never accepted on reopen. Only this in-flight invocation
        // may move into Starting after a definite remote consume.
        let journal = session.transport.journal.as_mut().ok_or(Error::Recovery)?;
        journal.entry.phase = Phase::New;
        session.recovery_authorized = true;
        session.start(brief)?;
        Ok(session)
    }
}

fn verify(
    checkpoint: &Checkpoint,
    signed: &SignedHandoff,
    assignment: &Assignment,
    next: &ClaimBinding,
    brief: &SignedBrief,
    now: u64,
) -> Result<()> {
    let old = &checkpoint.retirement.assignment;
    let plan = &signed.handoff;
    if tixology::validate_id(&plan.id).is_err()
        || tixology::validate_id(&plan.new_host).is_err()
        || plan.old_host != checkpoint.host
        || plan.old_assignment != old.id
        || plan.new_assignment != assignment.id
        || plan.old_generation != old.generation
        || plan.new_generation != assignment.generation
        || !fresh_generation(old.generation, assignment.generation)
        || old.operator != assignment.operator
        || old.project != assignment.project
        || plan.checkpoint_digest != checkpoint.digest()?
        || next.recovery_from != Some(plan.checkpoint_digest)
        || checkpoint.binding.digest()? != old.authority_digest
        || next.digest()? != assignment.authority_digest
        || checkpoint.binding.origin != next.origin
        || checkpoint.binding.project != next.project
        || checkpoint.binding.task != next.task
        || checkpoint.binding.task_path != next.task_path
        || (plan.old_host != plan.new_host
            && checkpoint.binding.lease_generation == next.lease_generation)
        || plan.assignment_digest != Handoff::assignment_digest(assignment)?
        || plan.brief_digest != Handoff::brief_digest(brief)?
        || now >= plan.expires_at_ms
        || now >= brief.brief.expires_at_ms
        || brief.brief.assignment != *assignment
        || brief.authorization.request != brief.brief.request()?
        || brief.authorization.verify().is_err()
        || signed.authorization.request != plan.request(&assignment.operator)?
        || signed.authorization.verify().is_err()
    {
        return Err(Error::Recovery);
    }
    next.check_brief(&brief.brief.tix_brief)
}

fn now_ms() -> Result<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|time| u64::try_from(time.as_millis()).ok())
        .ok_or(Error::Recovery)
}

fn digest(domain: &[u8], value: &impl Serialize) -> Result<[u8; 32]> {
    Ok(Sha256::new()
        .chain_update(domain)
        .chain_update(serde_json::to_vec(value).map_err(|_| Error::Recovery)?)
        .finalize()
        .into())
}
