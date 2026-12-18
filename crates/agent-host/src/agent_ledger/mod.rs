//! Per-host agent lifecycle, with operator authority independent of telemetry.

mod control;
mod observation;

pub use control::{AgentControl, ControlAction};
pub use observation::{AgentReport, AgentStatus, LedgerStatus, Liveness, ObservedState};

#[cfg(not(target_arch = "wasm32"))]
pub use control::sign_agent_control;
#[cfg(not(target_arch = "wasm32"))]
pub use observation::sign_agent_report;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    Enrollment, Error, HostSpec, MAX_TTL_MS, Operation, Registry, Result, Runtime, Signed,
    registry::token,
};

pub const MAX_LEDGER_AGENTS: usize = 500;
pub const MAX_RETIRED_AGENTS: usize = 1024;
pub const MAX_LEDGER_BYTES: usize = 1024 * 1024;
pub const MAX_RECOVERY_ATTEMPTS: u8 = 8;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerPolicy {
    pub operator: String,
    pub enrollment: Signed<Enrollment>,
    pub cadence_ms: u64,
    pub ttl_ms: u64,
    pub max_recovery_attempts: u8,
}

impl LedgerPolicy {
    pub fn validate(&self) -> Result<()> {
        if self.cadence_ms == 0
            || self.cadence_ms >= self.ttl_ms
            || self.ttl_ms > MAX_TTL_MS
            || !(1..=MAX_RECOVERY_ATTEMPTS).contains(&self.max_recovery_attempts)
        {
            return Err(Error::Limit);
        }
        let mut registry = Registry::new(&self.enrollment.value.project, &self.operator)?;
        registry.enroll(&self.enrollment)?;
        let spec = self.host();
        if !spec.operations.contains(&Operation::Admit) || spec.runtimes.is_empty() {
            return Err(Error::Unsupported);
        }
        Ok(())
    }

    fn digest(&self) -> Result<[u8; 32]> {
        let value = (
            &self.operator,
            &self.enrollment.value,
            self.cadence_ms,
            self.ttl_ms,
            self.max_recovery_attempts,
        );
        let mut digest = Sha256::new();
        digest.update(b"tixology/agent-host/agent-ledger-policy/v1\0");
        digest.update(serde_json::to_vec(&value).map_err(|_| Error::Encoding)?);
        Ok(digest.finalize().into())
    }

    fn host(&self) -> &HostSpec {
        &self.enrollment.value.host
    }

    fn project(&self) -> &str {
        &self.enrollment.value.project
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseEvidence {
    pub id: String,
    pub generation: u64,
    /// Exclusive Unix milliseconds. The operator supplies authoritative evidence.
    pub expires_at: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentAssignment {
    pub task: String,
    pub runtime: Runtime,
    pub lease: LeaseEvidence,
}

impl AgentAssignment {
    fn validate(&self, policy: &LedgerPolicy) -> Result<()> {
        if !token(&self.task)
            || !token(&self.lease.id)
            || self.lease.generation == 0
            || self.lease.expires_at == 0
        {
            return Err(Error::Identity);
        }
        if !policy.host().runtimes.contains_key(&self.runtime) {
            return Err(Error::Unsupported);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DesiredState {
    Active,
    Held,
    Draining,
    Recovering,
    Retired,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct AgentEntry {
    generation: u64,
    generation_started_at: u64,
    desired: DesiredState,
    desired_revision: u64,
    assignment: Option<AgentAssignment>,
    recovery_attempts: u8,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RetiredEntry {
    generation: u64,
    desired_revision: u64,
    assignment: Option<AgentAssignment>,
    recovery_attempts: u8,
}

impl From<AgentEntry> for RetiredEntry {
    fn from(entry: AgentEntry) -> Self {
        Self {
            generation: entry.generation,
            desired_revision: entry.desired_revision,
            assignment: entry.assignment,
            recovery_attempts: entry.recovery_attempts,
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    policy_digest: [u8; 32],
    epoch: u64,
    epoch_started_at: u64,
    accepted_at: u64,
    control_sequence: u64,
    agents: BTreeMap<String, AgentEntry>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    retired: BTreeMap<String, RetiredEntry>,
}

/// One ledger for one enrolled host. The caller persists private checkpoint
/// bytes and commits a new supervisor epoch before accepting reports after
/// restart. Trust the persistence boundary and supply a trusted clock.
#[derive(Clone)]
pub struct AgentLedger {
    policy: LedgerPolicy,
    durable: Snapshot,
    observed: BTreeMap<String, AgentReport>,
    clock_floor: u64,
}

impl AgentLedger {
    pub fn new(policy: LedgerPolicy, now: u64) -> Result<Self> {
        policy.validate()?;
        let durable = Snapshot {
            policy_digest: policy.digest()?,
            epoch: 1,
            epoch_started_at: now,
            accepted_at: now,
            control_sequence: 0,
            agents: BTreeMap::new(),
            retired: BTreeMap::new(),
        };
        Ok(Self {
            policy,
            durable,
            observed: BTreeMap::new(),
            clock_floor: now,
        })
    }

    /// Advance the epoch of a trusted private snapshot before accepting new
    /// runtime traffic. Volatile reports are deliberately discarded.
    pub fn recover(policy: LedgerPolicy, checkpoint: &[u8], now: u64) -> Result<Self> {
        policy.validate()?;
        if checkpoint.len() > MAX_LEDGER_BYTES {
            return Err(Error::Limit);
        }
        let mut durable: Snapshot =
            serde_json::from_slice(checkpoint).map_err(|_| Error::InvalidCheckpoint)?;
        if durable.policy_digest != policy.digest()? {
            return Err(Error::Scope);
        }
        if !durable.valid(&policy) {
            return Err(Error::InvalidCheckpoint);
        }
        if now < durable.accepted_at {
            return Err(Error::Clock);
        }
        // Older checkpoints stored retired IDs inline with live listeners.
        for (id, entry) in durable
            .agents
            .extract_if(.., |_, entry| entry.desired == DesiredState::Retired)
        {
            durable.retired.insert(id, entry.into());
        }
        durable.epoch = durable.epoch.checked_add(1).ok_or(Error::Limit)?;
        durable.epoch_started_at = now;
        durable.accepted_at = now;
        Ok(Self {
            policy,
            durable,
            observed: BTreeMap::new(),
            clock_floor: now,
        })
    }

    /// Encode only operator decisions and supervisor epoch, never reports.
    pub fn checkpoint(&self) -> Result<Vec<u8>> {
        let bytes = serde_json::to_vec(&self.durable).map_err(|_| Error::Encoding)?;
        if bytes.len() > MAX_LEDGER_BYTES {
            return Err(Error::Limit);
        }
        Ok(bytes)
    }

    pub fn epoch(&self) -> u64 {
        self.durable.epoch
    }

    pub fn control_sequence(&self) -> u64 {
        self.durable.control_sequence
    }

    /// IDs whose listeners must remain configured, including held and draining agents.
    pub fn listener_ids(&self) -> impl Iterator<Item = &str> {
        self.durable.agents.keys().map(String::as_str)
    }

    fn check_input(
        &self,
        project: &str,
        host: &str,
        agent: &str,
        epoch: u64,
        now: u64,
    ) -> Result<()> {
        if project != self.policy.project() || host != self.policy.host().id {
            return Err(Error::Scope);
        }
        if !token(agent) {
            return Err(Error::Identity);
        }
        if epoch != self.durable.epoch {
            return Err(Error::Generation);
        }
        if now < self.clock_floor {
            return Err(Error::Clock);
        }
        Ok(())
    }
}

impl Snapshot {
    fn valid(&self, policy: &LedgerPolicy) -> bool {
        let inline_retired = self
            .agents
            .values()
            .filter(|agent| agent.desired == DesiredState::Retired)
            .count();
        let records = self.agents.len() + self.retired.len();
        self.epoch > 0
            && self.epoch_started_at <= self.accepted_at
            && self.agents.len() - inline_retired <= MAX_LEDGER_AGENTS
            && self.retired.len() + inline_retired <= MAX_RETIRED_AGENTS
            && self.control_sequence >= records as u64
            && (self.control_sequence == 0) == (records == 0)
            && self.agents.iter().all(|(id, record)| {
                self.valid_entry(
                    id,
                    record.generation,
                    record.desired_revision,
                    record.recovery_attempts,
                    record.assignment.as_ref(),
                    policy,
                ) && record.generation_started_at <= self.accepted_at
                    && (record.desired != DesiredState::Recovering || record.recovery_attempts != 0)
            })
            && self.retired.iter().all(|(id, record)| {
                !self.agents.contains_key(id)
                    && self.valid_entry(
                        id,
                        record.generation,
                        record.desired_revision,
                        record.recovery_attempts,
                        record.assignment.as_ref(),
                        policy,
                    )
            })
    }

    fn valid_entry(
        &self,
        id: &str,
        generation: u64,
        revision: u64,
        recovery_attempts: u8,
        assignment: Option<&AgentAssignment>,
        policy: &LedgerPolicy,
    ) -> bool {
        token(id)
            && (1..=self.control_sequence).contains(&generation)
            && revision != 0
            && recovery_attempts <= policy.max_recovery_attempts
            && u64::from(recovery_attempts) < generation
            && assignment.is_none_or(|assignment| assignment.validate(policy).is_ok())
    }
}
