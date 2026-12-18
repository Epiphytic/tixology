use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use tixology_agent_host::AgentLedger;
use tixology_workflow::{
    managed_authority::{RevocationSnapshot, SignedGrant, SignedRequest},
    managed_events::{Envelope, Stream},
};

use crate::{CommandState, Receipt};

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Error {
    #[error("invalid supervisor input or state")]
    Invalid,
    #[error("supervisor state is already locked")]
    Busy,
    #[error("supervisor storage is unavailable")]
    Storage,
    #[error("supervisor authorization denied")]
    Denied,
    #[error("supervisor clock moved backwards")]
    Clock,
    #[error("supervisor journal capacity exhausted")]
    Capacity,
    #[error("supervisor event or decision conflicts with retained state")]
    Conflict,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub stream: Stream,
    pub host: String,
    pub supervisor_agent: String,
    pub supervisor_generation: u64,
    pub supervisor: String,
    pub authority_root: String,
    pub publishers: BTreeSet<String>,
    pub instruction_senders: BTreeSet<String>,
    pub approvers: BTreeSet<String>,
    pub actions: BTreeMap<String, ActionPin>,
    pub reconcile_ms: u64,
}

impl Policy {
    pub fn digest(&self) -> Result<[u8; 32]> {
        let bytes =
            serde_json::to_vec(&("tix-supervisor-policy-v1", self)).map_err(|_| Error::Invalid)?;
        Ok(tixology_workflow::managed_events::digest(&bytes))
    }
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActionPin {
    pub effect: Effect,
    pub trigger: EventKind,
    pub agent: String,
    pub task: String,
    pub grant: String,
    pub target: String,
    pub audience: String,
    pub command: String,
    pub generation: String,
    pub choice: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    Start,
    Restart,
    Command,
    Delegate,
    Escalate,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Proposal,
    DependencyChange,
    AgentFailure,
    StaleWork,
    ReviewFeedback,
    CapacityAlert,
    UserInstruction,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub id: String,
    pub kind: EventKind,
    pub task: String,
    pub reference: String,
}

impl Event {
    pub fn payload(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(&("tix-supervisor-event-v1", self)).map_err(|_| Error::Invalid)
    }

    pub fn decision_digest(&self, publisher: &str) -> Result<[u8; 32]> {
        let bytes = serde_json::to_vec(&("tix-supervisor-proposal-v1", publisher, self))
            .map_err(|_| Error::Invalid)?;
        Ok(tixology_workflow::managed_events::digest(&bytes))
    }
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    pub event: String,
    pub action: String,
    pub event_digest: [u8; 32],
    pub policy_digest: [u8; 32],
    pub agent_generation: u64,
    pub desired_revision: u64,
    pub expires_at: u64,
}

impl Approval {
    pub fn payload(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(&("tix-supervisor-approval-v1", self)).map_err(|_| Error::Invalid)
    }

    pub fn delegation_payload(&self, pin: &ActionPin) -> Result<Vec<u8>> {
        serde_json::to_vec(&(
            "tix-supervisor-specialist-v1",
            self,
            &pin.target,
            &pin.choice,
        ))
        .map_err(|_| Error::Invalid)
    }
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    pub envelope: Envelope,
    pub request: SignedRequest,
    pub chain: Vec<SignedGrant>,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Authorization {
    pub approval: Proof,
    pub delegation: Option<Proof>,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub ledger: &'a AgentLedger,
    pub revocations: &'a RevocationSnapshot,
    pub now: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Item {
    pub event: Event,
    pub publisher: String,
    pub acknowledged: bool,
    pub action: Option<ActionStatus>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ActionStatus {
    pub operation: String,
    pub phase: Phase,
    pub state: Option<CommandState>,
    pub version: Option<u64>,
    /// Consecutive unresolved automatic result reads.
    pub reads: u8,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Ready,
    AwaitingReceipt,
    Finished,
    Held(HoldReason),
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HoldReason {
    Authority,
    Target,
    RetryLimit,
    BrokerUnknown,
    InconsistentReceipt,
    Deadline,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TargetPayload {
    pub choice: String,
    pub event: String,
    pub agent: String,
    pub agent_generation: u64,
    pub desired_revision: u64,
}

/// Trusted receiver context for a current, authenticated broker receipt.
/// The project, task and principal come from the authenticated lookup.
pub struct TargetExecution<'a> {
    pub project: &'a str,
    pub task: &'a str,
    pub principal: &'a str,
    pub receipt: &'a Receipt,
    pub ledger: &'a AgentLedger,
    pub now: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Tick {
    Sleep { until: u64 },
    Advanced { event: String, action: ActionStatus },
}
