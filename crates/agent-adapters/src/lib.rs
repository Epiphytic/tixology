//! Assignment-pinned durable input gating for native model transports.

mod model;
mod queue;
mod retirement;
mod store;
pub mod transport;

pub use model::{Assignment, Brief, Engine, Launch, SOL_MODEL, SignedBrief};
pub use queue::{Delivery, Enqueue, Inbox, MAX_INPUT_BYTES, MAX_MESSAGES, Queue, State, Status};
pub use retirement::{RetiredIntent, RetiredIntentState, Retirement, RetirementBoundary};
pub use transport::*;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Error {
    #[error("invalid adapter assignment, location, or input")]
    Invalid,
    #[error("adapter queue is already in use")]
    Busy,
    #[error("adapter queue storage failed")]
    Storage,
    #[error("signed assignment brief is invalid or expired")]
    Brief,
    #[error("live assignment authority denied or signer did not match")]
    Authority,
    #[error("required native receipt is unsupported")]
    Unsupported,
    #[error("native receipt mismatched the pinned session")]
    Receipt,
    #[error("native delivery is uncertain")]
    Uncertain,
    #[error("assignment queue is held or not ready")]
    Held,
    #[error("message identity was reused with different content")]
    Conflict,
    #[error("assignment queue capacity reached")]
    Capacity,
}

impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Self::Storage
    }
}
