//! Policy-pinned local inbox for verified managed task streams.

mod apply;
mod store;

use serde::{Deserialize, Serialize};
use tixology_identity::managed_stream::{EventReference, SignedCheckpoint, SignedEvent};

pub use store::Router;
pub const MAX_PAGE: usize = 64;
pub const MAX_PENDING: usize = 1024;
pub const MAX_FENCES: usize = 4096;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("router storage failed")]
    Storage,
    #[error("invalid router policy or path")]
    Invalid,
    #[error("router is held: {0:?}")]
    Held(HoldReason),
}

impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Self::Storage
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingContext {
    pub role: String,
    pub project: String,
    pub workflow: Option<String>,
    pub task: String,
    pub supervisor: Option<String>,
    pub lifecycle: String,
}

/// An exact trusted-local-context selector, persisted as part of the pin.
pub type Selector = RoutingContext;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Pin {
    pub project: String,
    pub task: String,
    pub publisher: String,
    pub reader: String,
    pub generation: u64,
    pub selector: Selector,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HoldReason {
    Unauthorized,
    InvalidPage,
    Scope,
    Conflict,
    Gap,
    Capacity,
    GenerationExhausted,
    UnsupportedGeneration,
    Context,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ReplayPage {
    Replay {
        cursor: String,
        events: Vec<SignedEvent>,
        more: bool,
    },
    ResyncRequired {
        cursor: String,
        checkpoint: SignedCheckpoint,
        events: Vec<SignedEvent>,
        more: bool,
    },
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Status {
    pub sequence: u64,
    pub cursor: Option<String>,
    pub held: Option<HoldReason>,
    pub wake: Option<u64>,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct InboxItem {
    pub id: u64,
    pub sequence: u64,
    pub reference: EventReference,
}
