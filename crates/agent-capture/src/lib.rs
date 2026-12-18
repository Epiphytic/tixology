//! Bounded private metadata capture. Model text and raw screen bytes are not
//! stored. The host supplies live policy, revocations, and trusted clock.
//! Authorized reads commit their audit before returning data. Rejected
//! requests do not consume the signed access sequence or write journal rows.
//! Count or rate-limit denials in the trusted request handler if needed.

mod access;
mod store;

use serde::{Deserialize, Serialize};
use tixology_workflow::managed_events::Stream;

pub use access::{
    Access, AccessQuery, MAX_SCREEN_BYTES, MAX_SCREEN_LINES, ReadKind, ScreenFrame, ScreenPolicy,
    disallowed_screen_literal,
};
pub use store::CaptureJournal;

pub const MAX_EVENTS: u32 = 4096;
pub const MAX_AUDITS: u32 = 4096;
pub const MAX_PAGE: u32 = 128;
pub const MAX_AGE_MS: u64 = 7 * 24 * 60 * 60 * 1000;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Error {
    #[error("invalid capture input or private path")]
    Invalid,
    #[error("capture journal is in use")]
    Busy,
    #[error("capture observer is closed")]
    Closed,
    #[error("capture journal storage failed")]
    Storage,
    #[error("capture access denied")]
    Denied,
    #[error("capture access sequence is stale or out of order")]
    Sequence,
    #[error("capture clock moved backwards")]
    Clock,
    #[error("capture limit exceeded")]
    Limit,
}

impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Self::Storage
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Pin {
    /// A host-assigned numeric identifier. Never derive this from user text.
    pub assignment: u64,
    pub stream: Stream,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct Limits {
    pub max_events: u32,
    pub max_audits: u32,
    pub max_age_ms: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_events: MAX_EVENTS,
            max_audits: MAX_AUDITS,
            max_age_ms: MAX_AGE_MS,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    User,
    Assistant,
    Startup,
    StartupProbe,
    Tool,
    Compaction,
    Lifecycle,
    Unknown,
    GapOverflow,
    GapRestart,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Event {
    pub sequence: u64,
    pub at_ms: u64,
    pub kind: EventKind,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RetentionGap {
    pub from: u64,
    pub through: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Page {
    pub events: Vec<Event>,
    pub gap: Option<RetentionGap>,
    pub next: u64,
    pub more: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Audit {
    pub sequence: u64,
    pub at_ms: u64,
    pub kind: ReadKind,
    pub reader_fingerprint: [u8; 32],
}
