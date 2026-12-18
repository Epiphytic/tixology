//! Trusted connector boundaries. Native receipts must reflect observed engine
//! results. Implementations must not populate absent receipt data by echoing
//! requested model and plugin pins.

use std::{collections::BTreeSet, path::PathBuf};

use serde::{Deserialize, Serialize};

use crate::{Assignment, Engine, Launch};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Gate {
    Startup,
    Bootstrap,
    Turn,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthorityDenied;

/// This adapter must freshly authenticate live Tix signer, scope and grant
/// for each gate and return the actually authenticated signer.
pub trait Authority {
    fn authorize(&mut self, assignment: &Assignment, gate: Gate)
    -> Result<String, AuthorityDenied>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransportError {
    Unsupported,
    Uncertain,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StartupReceipt {
    pub engine: Engine,
    pub model: String,
    pub plugins: BTreeSet<String>,
    pub session_id: String,
    pub home: PathBuf,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Accepted {
    pub session_id: String,
    pub turn_id: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Completed {
    pub session_id: String,
    pub turn_id: String,
    pub outcome: TurnOutcome,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnOutcome {
    Succeeded,
    Failed,
    Interrupted,
}

pub trait Transport {
    fn start(&mut self, launch: &Launch) -> Result<StartupReceipt, TransportError>;
    fn submit(&mut self, input: &str) -> Result<Accepted, TransportError>;
    fn wait(&mut self, accepted: &Accepted) -> Result<Completed, TransportError>;
}
