use serde::{Deserialize, Serialize};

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
