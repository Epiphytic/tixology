use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tixology_agent_host::{
    AgentControl, AgentLedger, AgentReport, AgentStatus, Error as LedgerError, LedgerPolicy, Signed,
};

use crate::{
    Result,
    files::{Config, Root, classify_config_error},
};

pub struct Lifecycle {
    policy: LedgerPolicy,
    ledger: AgentLedger,
}

#[derive(Deserialize, Serialize)]
pub struct LifecycleStatus {
    pub epoch: u64,
    pub control_sequence: u64,
    pub agent: Option<AgentStatus>,
}

pub struct ControlUpdate {
    ledger: AgentLedger,
    checkpoint: Vec<u8>,
    status: LifecycleStatus,
}

pub(crate) fn now() -> Result<u64> {
    Ok(u64::try_from(
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis(),
    )?)
}

fn policy(root: &Root) -> Result<Option<LedgerPolicy>> {
    root.lifecycle_policy()?
        .map(|bytes| {
            let policy: LedgerPolicy = serde_json::from_slice(&bytes)?;
            policy.validate()?;
            Ok(policy)
        })
        .transpose()
}

pub fn initialize(root: &Root) -> Result<LifecycleStatus> {
    let _lock = root.lock()?;
    root.remove_abandoned_snapshot()?;
    let policy = policy(root)?.ok_or("lifecycle-policy.json is required")?;
    let now = now()?;
    let ledger = AgentLedger::new(policy, now)?;
    let status = agent_status(&ledger, None, now)?;
    root.persist_lifecycle(&ledger.checkpoint()?, true)?;
    Ok(status)
}

fn agent_status(ledger: &AgentLedger, agent: Option<&str>, now: u64) -> Result<LifecycleStatus> {
    Ok(LifecycleStatus {
        epoch: ledger.epoch(),
        control_sequence: ledger.control_sequence(),
        agent: match agent {
            Some(id) => ledger.agent_status(id, now)?,
            None => None,
        },
    })
}

fn ensure_listeners(ledger: &AgentLedger, config: &Config) -> Result<()> {
    if ledger.listener_ids().any(|id| {
        !config
            .agents
            .iter()
            .any(|listener| listener.id == id && listener.ci.is_none())
    }) {
        return Err("configuration would remove a registered lifecycle listener".into());
    }
    Ok(())
}

impl Lifecycle {
    /// Load the previously initialized ledger and reserve its next epoch
    /// durably before the control endpoint can accept signed requests.
    pub fn start(root: &Root, config: &Config) -> Result<Option<Self>> {
        let active = Self::recover(root, config)?;
        if let Some(active) = &active {
            root.persist_lifecycle(&active.ledger.checkpoint()?, false)?;
        }
        Ok(active)
    }

    /// Validate startup compatibility without writing or adopting a new epoch.
    pub fn validate_start(root: &Root, config: &Config) -> Result<()> {
        Self::recover(root, config).map(drop)
    }

    fn recover(root: &Root, config: &Config) -> Result<Option<Self>> {
        let policy = policy(root).map_err(classify_config_error)?;
        let checkpoint = root.lifecycle_checkpoint().map_err(classify_config_error)?;
        let (policy, checkpoint) = match (policy, checkpoint) {
            (None, None) => return Ok(None),
            (Some(policy), Some(checkpoint)) => (policy, checkpoint),
            _ => {
                return Err(classify_config_error(
                    "lifecycle policy and initialized ledger are both required".into(),
                ));
            }
        };
        let now = now()?;
        let ledger =
            AgentLedger::recover(policy.clone(), &checkpoint, now).map_err(
                |error| match error {
                    LedgerError::Clock => error.into(),
                    _ => classify_config_error(error.into()),
                },
            )?;
        ensure_listeners(&ledger, config).map_err(classify_config_error)?;
        Ok(Some(Self { policy, ledger }))
    }

    pub fn check_reload(active: Option<&Self>, root: &Root, config: &Config) -> Result<()> {
        let current = policy(root)?;
        if active.map(|active| &active.policy) != current.as_ref() {
            return Err("lifecycle policy cannot change through reload".into());
        }
        if let Some(active) = active {
            ensure_listeners(&active.ledger, config)?;
        }
        Ok(())
    }

    pub fn status(&self, agent: &str) -> Result<LifecycleStatus> {
        agent_status(&self.ledger, Some(agent), now()?)
    }

    pub fn report(&mut self, report: &Signed<AgentReport>) -> Result<LifecycleStatus> {
        let now = now()?;
        self.ledger.apply_report(report, now)?;
        agent_status(&self.ledger, Some(&report.value.agent), now)
    }

    pub fn prepare_control(&self, control: &Signed<AgentControl>) -> Result<ControlUpdate> {
        let now = now()?;
        let mut ledger = self.ledger.clone();
        ledger.apply_control(control, now)?;
        let checkpoint = ledger.checkpoint()?;
        let status = agent_status(&ledger, Some(&control.value.agent), now)?;
        Ok(ControlUpdate {
            ledger,
            checkpoint,
            status,
        })
    }

    pub fn commit_control(
        &mut self,
        root: &Root,
        update: ControlUpdate,
    ) -> Result<LifecycleStatus> {
        root.persist_lifecycle(&update.checkpoint, false)?;
        self.ledger = update.ledger;
        Ok(update.status)
    }
}
