use serde::{Deserialize, Serialize};
use tixology_identity::managed_authority::Permission;

use crate::{
    Error, Result, Signed,
    registry::validate_window,
    signing::{Claim, verify},
};

use super::{
    AgentAssignment, AgentEntry, AgentLedger, DesiredState, LedgerPolicy, MAX_LEDGER_AGENTS,
    MAX_RETIRED_AGENTS,
};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ControlAction {
    Register {
        desired_revision: u64,
        assignment: Option<AgentAssignment>,
    },
    Hold,
    Release {
        desired_revision: u64,
        assignment: Option<AgentAssignment>,
    },
    Drain,
    Recover {
        desired_revision: u64,
        assignment: Option<AgentAssignment>,
    },
    Retire,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentControl {
    pub project: String,
    pub host: String,
    pub agent: String,
    pub epoch: u64,
    pub generation: u64,
    pub sequence: u64,
    pub action: ControlAction,
    pub issued_at: u64,
    pub expires_at: u64,
}

impl Claim for AgentControl {
    const DOMAIN: &'static [u8] = b"tixology/agent-host/agent-control/v1\0";
    const PERMISSION: Permission = Permission::Lifecycle;

    fn project(&self) -> &str {
        &self.project
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub fn sign_agent_control(secret: &str, value: AgentControl) -> Result<Signed<AgentControl>> {
    crate::signing::sign(secret, value)
}

impl AgentLedger {
    /// Apply exactly one ordered operator decision. Persist the resulting
    /// checkpoint before acknowledging the decision or starting any effect.
    pub fn apply_control(&mut self, signed: &Signed<AgentControl>, now: u64) -> Result<()> {
        let value = &signed.value;
        self.check_input(&value.project, &value.host, &value.agent, value.epoch, now)?;
        validate_window(value.issued_at, value.expires_at, now)?;
        if value.issued_at < self.durable.epoch_started_at {
            return Err(Error::Stale);
        }
        verify(signed, &self.policy.operator)?;
        if self.durable.control_sequence.checked_add(1) != Some(value.sequence) {
            return Err(Error::Sequence);
        }
        if self.durable.retired.contains_key(&value.agent) {
            return Err(if matches!(value.action, ControlAction::Register { .. }) {
                Error::Conflict
            } else {
                Error::Lifecycle
            });
        }
        let previous = self.durable.agents.get(&value.agent);
        let next = match (&value.action, previous) {
            (
                ControlAction::Register {
                    desired_revision,
                    assignment,
                },
                None,
            ) => {
                if self.durable.agents.len() >= MAX_LEDGER_AGENTS {
                    return Err(Error::Limit);
                }
                if value.generation != 1 {
                    return Err(Error::Generation);
                }
                validate_desired(*desired_revision, assignment.as_ref(), &self.policy, now)?;
                AgentEntry {
                    generation: 1,
                    generation_started_at: now,
                    desired: DesiredState::Active,
                    desired_revision: *desired_revision,
                    assignment: assignment.clone(),
                    recovery_attempts: 0,
                }
            }
            (ControlAction::Register { .. }, Some(_)) => return Err(Error::Conflict),
            (_, Some(previous)) => previous.transition(value, &self.policy, now)?,
            (_, None) => return Err(Error::Lifecycle),
        };
        if next.desired == DesiredState::Retired {
            if self.durable.retired.len() >= MAX_RETIRED_AGENTS {
                return Err(Error::Limit);
            }
            self.observed.remove(&value.agent);
            self.durable.agents.remove(&value.agent);
            self.durable
                .retired
                .insert(value.agent.clone(), next.into());
        } else {
            if previous.is_none_or(|entry| next.generation != entry.generation) {
                self.observed.remove(&value.agent);
            }
            self.durable.agents.insert(value.agent.clone(), next);
        }
        self.durable.control_sequence = value.sequence;
        self.durable.accepted_at = now;
        self.clock_floor = now;
        Ok(())
    }
}

impl AgentEntry {
    fn transition(&self, control: &AgentControl, policy: &LedgerPolicy, now: u64) -> Result<Self> {
        let generation = control.generation;
        let newer = self.generation.checked_add(1) == Some(generation);
        let mut next = self.clone();
        match &control.action {
            ControlAction::Hold | ControlAction::Drain | ControlAction::Retire => {
                require(generation == self.generation, Error::Generation)?;
                next.desired = match control.action {
                    ControlAction::Hold => DesiredState::Held,
                    ControlAction::Drain => DesiredState::Draining,
                    ControlAction::Retire => DesiredState::Retired,
                    _ => unreachable!("matched a status-only operator control"),
                };
            }
            ControlAction::Release {
                desired_revision,
                assignment,
            } => {
                require(generation == self.generation || newer, Error::Generation)?;
                require(*desired_revision >= self.desired_revision, Error::Stale)?;
                if assignment != &self.assignment {
                    require(newer, Error::Generation)?;
                }
                validate_desired(*desired_revision, assignment.as_ref(), policy, now)?;
                self.require_current_lease(assignment.as_ref())?;
                if assignment.as_ref().map(|item| &item.task)
                    != self.assignment.as_ref().map(|item| &item.task)
                {
                    next.recovery_attempts = 0;
                }
                next.set_desired(
                    generation,
                    *desired_revision,
                    assignment,
                    now,
                    DesiredState::Active,
                );
            }
            ControlAction::Recover {
                desired_revision,
                assignment,
            } => {
                require(newer, Error::Generation)?;
                require(*desired_revision >= self.desired_revision, Error::Stale)?;
                validate_desired(*desired_revision, assignment.as_ref(), policy, now)?;
                self.require_current_lease(assignment.as_ref())?;
                if self.recovery_attempts >= policy.max_recovery_attempts {
                    next.desired = DesiredState::Held;
                } else {
                    next.recovery_attempts += 1;
                    next.set_desired(
                        generation,
                        *desired_revision,
                        assignment,
                        now,
                        DesiredState::Recovering,
                    );
                }
            }
            ControlAction::Register { .. } => return Err(Error::Conflict),
        }
        Ok(next)
    }

    fn require_current_lease(&self, assignment: Option<&AgentAssignment>) -> Result<()> {
        if let (Some(previous), Some(next)) = (&self.assignment, assignment)
            && previous.task == next.task
        {
            require(
                next.lease.generation > previous.lease.generation
                    || (next.lease.generation == previous.lease.generation
                        && next.lease.id == previous.lease.id),
                Error::Generation,
            )?;
        }
        Ok(())
    }

    fn set_desired(
        &mut self,
        generation: u64,
        revision: u64,
        assignment: &Option<AgentAssignment>,
        now: u64,
        desired: DesiredState,
    ) {
        if generation != self.generation {
            self.generation_started_at = now;
        }
        self.generation = generation;
        self.desired_revision = revision;
        self.assignment.clone_from(assignment);
        self.desired = desired;
    }
}

fn require(condition: bool, otherwise: Error) -> Result<()> {
    if condition { Ok(()) } else { Err(otherwise) }
}

fn validate_desired(
    revision: u64,
    assignment: Option<&AgentAssignment>,
    policy: &LedgerPolicy,
    now: u64,
) -> Result<()> {
    require(revision != 0, Error::Stale)?;
    if let Some(assignment) = assignment {
        assignment.validate(policy)?;
        require(assignment.lease.expires_at > now, Error::Expired)?;
    }
    Ok(())
}
