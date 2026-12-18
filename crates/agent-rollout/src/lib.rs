//! Durable supervisor-local rollout state. Runtime discovery and launch,
//! native receipt verification, and registry reference lifecycle stay with
//! trusted connectors. No filesystem activation or executable launch occurs here.

mod model;
mod rollout;
mod store;

pub use model::*;
pub use rollout::{Attempt, Phase, Rollout, Status};
pub const MAX_ATTEMPTS: usize = 64;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Error {
    #[error("invalid rollout policy or scope")]
    Invalid,
    #[error("rollout storage unavailable")]
    Storage,
    #[error("rollout already owned by another supervisor")]
    Busy,
    #[error("rollout capacity reached")]
    Limit,
    #[error("trusted launch dependencies could not be verified")]
    Trust,
    #[error("rollout gate is not satisfied")]
    Gate,
    #[error("rollout attempt requires settlement or is in the wrong phase")]
    State,
    #[error("native startup receipt does not match this attempt")]
    Receipt,
}
impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Self::Storage
    }
}
