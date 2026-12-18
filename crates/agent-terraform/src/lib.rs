//! Reviewed saved-plan provisioning through an exclusively locked backend.

mod adapter;
mod model;

pub use adapter::Terraform;
pub use model::*;

use sha2::{Digest, Sha256};

const MAX_PLAN_BYTES: usize = 8 * 1024 * 1024;

pub fn matches_reviewed_plan(bytes: &[u8], digest: [u8; 32]) -> bool {
    !bytes.is_empty()
        && bytes.len() <= MAX_PLAN_BYTES
        && <[u8; 32]>::from(Sha256::digest(bytes)) == digest
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Error {
    #[error("invalid pinned Terraform definition")]
    Definition,
    #[error("invalid reviewed Terraform plan")]
    Review,
}

pub type Result<T> = std::result::Result<T, Error>;
