use serde::{Deserialize, Serialize};
use tixology_workflow::managed_events::digest;

use crate::{HoldReason, Phase, policy::MAX_SAFE_INTEGER};

/// Trusted broker adapter. Each call runs one authenticated operation in the
/// supplied project and task. The adapter must not retry writes.
pub trait Broker {
    fn submit(&mut self, command: &Dispatch) -> Result<Receipt, BrokerError>;
    fn result(&mut self, command: &Dispatch) -> Result<Receipt, BrokerError>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BrokerError {
    Unavailable,
    NotFound,
    Rejected,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Dispatch {
    pub project: String,
    pub task: String,
    pub grant: String,
    pub issuer: String,
    pub target: String,
    pub audience: String,
    pub command: String,
    pub generation: String,
    pub operation: String,
    pub expires_at: u64,
    pub payload: String,
    pub digest: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandState {
    Submitted,
    Accepted,
    Running,
    CancelRequested,
    Rejected,
    Succeeded,
    Failed,
    Cancelled,
    Expired,
    OutcomeUnknown,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub grant: String,
    pub issuer: String,
    pub target: String,
    pub audience: String,
    pub command: String,
    pub generation: String,
    pub operation: String,
    pub expires_at: u64,
    pub payload: String,
    pub digest: String,
    pub version: u64,
    pub state: CommandState,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub result: Option<String>,
    pub updated_at: u64,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReceiptStamp {
    pub(crate) state: CommandState,
    pub(crate) version: u64,
    updated_at: u64,
    result_digest: Option<[u8; 32]>,
}

impl Receipt {
    pub(crate) fn check(&self, exact: &Dispatch, submission: bool) -> Option<ReceiptStamp> {
        let result_shape = match self.state {
            CommandState::Rejected | CommandState::Succeeded | CommandState::Failed => {
                self.result.is_some()
            }
            CommandState::OutcomeUnknown => true,
            _ => self.result.is_none(),
        };
        if self.grant != exact.grant
            || self.issuer != exact.issuer
            || self.target != exact.target
            || self.audience != exact.audience
            || self.command != exact.command
            || self.generation != exact.generation
            || self.operation != exact.operation
            || self.expires_at != exact.expires_at
            || self.payload != exact.payload
            || self.digest != exact.digest
            || self.digest != hex::encode(digest(self.payload.as_bytes()))
            || !(1..=MAX_SAFE_INTEGER).contains(&self.updated_at)
            || !(self.state.minimum_version()..=MAX_SAFE_INTEGER).contains(&self.version)
            || (self.state == CommandState::Submitted && self.version != 1)
            || self
                .result
                .as_ref()
                .is_some_and(|result| result.len() > 2048)
            || !result_shape
            || (submission
                && (self.state != CommandState::Submitted || self.updated_at >= self.expires_at))
        {
            return None;
        }
        Some(ReceiptStamp {
            state: self.state,
            version: self.version,
            updated_at: self.updated_at,
            result_digest: self.result.as_ref().map(|result| digest(result.as_bytes())),
        })
    }
}

impl ReceiptStamp {
    pub(crate) fn follows(&self, prior: &Self) -> bool {
        if self.version == prior.version {
            return self == prior
                || (prior.state.projects_to(self.state)
                    && self.updated_at == prior.updated_at
                    && self.result_digest.is_none());
        }
        self.version > prior.version
            && self.updated_at >= prior.updated_at
            && prior.state.can_progress_to(self.state)
    }
}

impl CommandState {
    pub(crate) fn phase(self) -> Phase {
        match self {
            Self::Submitted | Self::Accepted | Self::Running | Self::CancelRequested => {
                Phase::AwaitingReceipt
            }
            Self::OutcomeUnknown => Phase::Held(HoldReason::BrokerUnknown),
            Self::Rejected | Self::Succeeded | Self::Failed | Self::Cancelled | Self::Expired => {
                Phase::Finished
            }
        }
    }

    fn minimum_version(self) -> u64 {
        match self {
            Self::Submitted | Self::Expired => 1,
            Self::Accepted | Self::Rejected | Self::Cancelled => 2,
            Self::Running | Self::OutcomeUnknown => 3,
            Self::CancelRequested | Self::Succeeded | Self::Failed => 4,
        }
    }

    fn projects_to(self, state: Self) -> bool {
        matches!(
            (self, state),
            (Self::Submitted | Self::Accepted, Self::Expired)
                | (Self::Running | Self::CancelRequested, Self::OutcomeUnknown)
        )
    }

    fn can_progress_to(self, state: Self) -> bool {
        match self {
            Self::Submitted => state != Self::Submitted,
            Self::Accepted => !matches!(state, Self::Submitted | Self::Accepted),
            Self::Running => matches!(
                state,
                Self::CancelRequested | Self::Succeeded | Self::Failed | Self::OutcomeUnknown
            ),
            Self::CancelRequested => {
                matches!(state, Self::Succeeded | Self::Failed | Self::OutcomeUnknown)
            }
            _ => false,
        }
    }
}
