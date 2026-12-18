pub mod ops;
mod store;

pub use store::{Journal, JournalError, Result};
pub(crate) use store::{bump_watermark, generation};
