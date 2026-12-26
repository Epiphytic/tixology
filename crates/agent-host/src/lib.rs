mod agent_ledger;
mod checkpoint;
pub mod doctor;
mod registry;
mod signing;
mod types;

pub use agent_ledger::*;
#[cfg(not(target_arch = "wasm32"))]
pub use checkpoint::sign_checkpoint;
pub use checkpoint::{Checkpoint, CheckpointAnchor};
pub use registry::{Host, Registry};
pub use signing::Signed;
#[cfg(not(target_arch = "wasm32"))]
pub use signing::{sign_capacity, sign_enrollment, sign_lifecycle};
pub use types::*;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Identity,
    Scope,
    Signature,
    Conflict,
    Limit,
    Unsupported,
    Lifecycle,
    Generation,
    Sequence,
    Clock,
    Expired,
    Stale,
    Capacity,
    MissingHost,
    MissingCheckpoint,
    InvalidCheckpoint,
    Rollback,
    Encoding,
}

impl std::fmt::Display for Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for Error {}

pub mod placement;
