use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use tixology_identity::managed_authority::Permission;

use super::{AgentAssignment, AgentEntry, AgentLedger, DesiredState, RetiredEntry};
use crate::{
    Error, Result, Runtime, Signed,
    registry::{token, validate_window},
    signing::{Claim, verify},
};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservedState {
    Starting,
    Ready,
    Working,
    Waiting,
    Draining,
    Sleeping,
    Recovery,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Liveness {
    Fresh,
    Late,
    Uncertain,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentReport {
    pub project: String,
    pub host: String,
    pub agent: String,
    pub epoch: u64,
    pub generation: u64,
    pub sequence: u64,
    pub progress: u64,
    pub state: ObservedState,
    pub runtime_versions: BTreeMap<Runtime, String>,
    pub acked_revision: u64,
    pub issued_at: u64,
    pub expires_at: u64,
}

impl Claim for AgentReport {
    const DOMAIN: &'static [u8] = b"tixology/agent-host/agent-report/v1\0";
    const PERMISSION: Permission = Permission::Observe;

    fn project(&self) -> &str {
        &self.project
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub fn sign_agent_report(secret: &str, value: AgentReport) -> Result<Signed<AgentReport>> {
    crate::signing::sign(secret, value)
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerStatus {
    pub project: String,
    pub host: String,
    pub epoch: u64,
    pub control_sequence: u64,
    pub agents: Vec<AgentStatus>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentStatus {
    pub agent: String,
    pub generation: u64,
    pub desired: DesiredState,
    pub desired_revision: u64,
    pub assignment: Option<AgentAssignment>,
    pub recovery_attempts: u8,
    pub liveness: Liveness,
    pub observed: Option<AgentReport>,
    pub lease_live: bool,
}

impl AgentLedger {
    /// Store latest host observations in memory, separately from authority.
    /// A sequence gap is permitted for telemetry; older observations never
    /// replace accepted reports.
    pub fn apply_report(&mut self, signed: &Signed<AgentReport>, now: u64) -> Result<()> {
        let report = &signed.value;
        self.check_input(
            &report.project,
            &report.host,
            &report.agent,
            report.epoch,
            now,
        )?;
        validate_window(report.issued_at, report.expires_at, now)?;
        if report.expires_at - report.issued_at > self.policy.ttl_ms
            || report.issued_at < self.durable.epoch_started_at
        {
            return Err(Error::Clock);
        }
        if report.runtime_versions.is_empty()
            || report
                .runtime_versions
                .values()
                .any(|version| !token(version))
        {
            return Err(Error::Unsupported);
        }
        verify(signed, &self.policy.host().public_key)?;
        let agent = self
            .durable
            .agents
            .get(&report.agent)
            .ok_or(Error::Lifecycle)?;
        if agent.generation != report.generation {
            return Err(Error::Generation);
        }
        if report.sequence == 0 {
            return Err(Error::Sequence);
        }
        if report.issued_at < agent.generation_started_at {
            return Err(Error::Stale);
        }
        if report.acked_revision > agent.desired_revision {
            return Err(Error::Conflict);
        }
        if report
            .runtime_versions
            .iter()
            .any(|(runtime, version)| self.policy.host().runtimes.get(runtime) != Some(version))
        {
            return Err(Error::Unsupported);
        }
        if let Some(assignment) = &agent.assignment
            && !report.runtime_versions.contains_key(&assignment.runtime)
        {
            return Err(Error::Unsupported);
        }
        if report.state == ObservedState::Working
            && agent
                .assignment
                .as_ref()
                .is_none_or(|assignment| assignment.lease.expires_at <= now)
        {
            return Err(Error::Lifecycle);
        }
        if let Some(previous) = self.observed.get(&report.agent) {
            if report.sequence <= previous.sequence {
                return Err(Error::Sequence);
            }
            if report.progress < previous.progress
                || report.acked_revision < previous.acked_revision
                || report.issued_at < previous.issued_at
            {
                return Err(Error::Stale);
            }
        }
        self.observed.insert(report.agent.clone(), report.clone());
        self.clock_floor = now;
        Ok(())
    }

    pub fn agent_status(&self, id: &str, now: u64) -> Result<Option<AgentStatus>> {
        self.check_status_clock(now)?;
        Ok(self
            .durable
            .agents
            .get(id)
            .map(|entry| self.live_status(id, entry, now))
            .or_else(|| {
                self.durable
                    .retired
                    .get(id)
                    .map(|entry| retired_status(id, entry, now))
            }))
    }

    pub fn status(&self, now: u64) -> Result<LedgerStatus> {
        self.check_status_clock(now)?;
        let mut agents: Vec<_> = self
            .durable
            .agents
            .iter()
            .map(|(id, entry)| self.live_status(id, entry, now))
            .chain(
                self.durable
                    .retired
                    .iter()
                    .map(|(id, entry)| retired_status(id, entry, now)),
            )
            .collect();
        agents.sort_unstable_by(|left, right| left.agent.cmp(&right.agent));
        Ok(LedgerStatus {
            project: self.policy.project().into(),
            host: self.policy.host().id.clone(),
            epoch: self.durable.epoch,
            control_sequence: self.durable.control_sequence,
            agents,
        })
    }

    fn check_status_clock(&self, now: u64) -> Result<()> {
        if now < self.clock_floor {
            return Err(Error::Clock);
        }
        Ok(())
    }

    fn live_status(&self, id: &str, agent: &AgentEntry, now: u64) -> AgentStatus {
        let observed = self.observed.get(id).cloned();
        let liveness = match &observed {
            None => Liveness::Uncertain,
            Some(report) if now >= report.expires_at => Liveness::Uncertain,
            Some(report) if now - report.issued_at >= self.policy.cadence_ms => Liveness::Late,
            Some(_) => Liveness::Fresh,
        };
        AgentStatus {
            agent: id.into(),
            generation: agent.generation,
            desired: agent.desired,
            desired_revision: agent.desired_revision,
            assignment: agent.assignment.clone(),
            recovery_attempts: agent.recovery_attempts,
            liveness,
            observed,
            lease_live: lease_live(agent.assignment.as_ref(), now),
        }
    }
}

fn retired_status(id: &str, entry: &RetiredEntry, now: u64) -> AgentStatus {
    AgentStatus {
        agent: id.into(),
        generation: entry.generation,
        desired: DesiredState::Retired,
        desired_revision: entry.desired_revision,
        assignment: entry.assignment.clone(),
        recovery_attempts: entry.recovery_attempts,
        liveness: Liveness::Uncertain,
        observed: None,
        lease_live: lease_live(entry.assignment.as_ref(), now),
    }
}

fn lease_live(assignment: Option<&AgentAssignment>, now: u64) -> bool {
    assignment.is_some_and(|item| now < item.lease.expires_at)
}
