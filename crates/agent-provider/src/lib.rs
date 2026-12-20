pub use tixology_identity::managed_authority::{
    Grant, Permission, Request, Scope, SignedGrant, SignedRequest,
};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid provider policy or input")]
    Invalid,
    #[error("provider authority denied")]
    Authority,
    #[error("previous provisioning request was already consumed")]
    Replay,
    #[error("provider state conflicts with this action")]
    State,
    #[error("provider capacity or budget exhausted")]
    Capacity,
    #[error("provider connector result requires reconciliation")]
    Unknown,
    #[error("provider ledger is busy")]
    Busy,
    #[error("provider ledger storage error")]
    Storage,
}
pub type Result<T> = std::result::Result<T, Error>;

mod model;
pub use model::*;
mod store;
pub use store::Ledger;

mod inspection;
mod operations;

mod environment;
pub use environment::*;
