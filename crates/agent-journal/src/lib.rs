pub mod ops;
mod store;

pub use store::{Journal, JournalError, JournalInspection, Result, inspect_journal};
pub(crate) use store::{bump_watermark, generation};
