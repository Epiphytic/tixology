//! Version 1 managed event, command and result receipt contracts.
//!
//! Callers authenticate actors and scopes and persist accepted records and
//! delivery transitions. This module performs no I/O and never runs a command.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

mod lifecycle;
mod replay;

pub use lifecycle::{
    CommandLifecycle, CommandResult, DeliveryState, LifecycleError, Reconciliation,
};
pub use replay::{MAX_PAGE_RECORDS, MAX_STREAM_RECORDS, RecordOutcome, ReplayWindow};

pub const VERSION: u16 = 1;
pub const MAX_PAYLOAD_BYTES: usize = 64 * 1024;
const MAX_TOKEN_BYTES: usize = 256;
const MAX_SUBJECT_BYTES: usize = 1024;

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvelopeKind {
    Event,
    Command,
    Receipt,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Stream {
    pub subject: String,
    pub scope: String,
    pub generation: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Cursor {
    pub stream: Stream,
    pub sequence: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub version: u16,
    pub kind: EnvelopeKind,
    pub stream: Stream,
    pub actor: String,
    pub correlation: String,
    pub operation_key: String,
    pub sequence: u64,
    pub payload_digest: [u8; 32],
    /// Exclusive expiration time in Unix epoch milliseconds.
    pub expires_at: u64,
    pub cursor: Cursor,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplayError {
    Version,
    Field,
    Cursor,
    Stream,
    Digest,
    Expired,
    Gap,
    Conflict,
    Capacity,
    Limit,
}

impl Stream {
    pub(crate) fn validate(&self) -> Result<(), ReplayError> {
        if self.generation == 0
            || !valid_token(&self.scope)
            || !valid_subject(&self.subject, &self.scope)
        {
            return Err(ReplayError::Field);
        }
        Ok(())
    }
}

impl Envelope {
    /// Validate shape and exact payload bytes. Replay and delivery enforce expiry
    /// separately so a prior effect can be reconciled after its request expires.
    pub fn validate(&self, payload: &[u8]) -> Result<(), ReplayError> {
        if self.version != VERSION {
            return Err(ReplayError::Version);
        }
        self.stream.validate()?;
        if self.sequence == 0
            || self.expires_at == 0
            || ![&self.actor, &self.correlation, &self.operation_key]
                .into_iter()
                .all(|value| valid_token(value))
        {
            return Err(ReplayError::Field);
        }
        if self.cursor.sequence != self.sequence || self.cursor.stream != self.stream {
            return Err(ReplayError::Cursor);
        }
        if payload.len() > MAX_PAYLOAD_BYTES {
            return Err(ReplayError::Limit);
        }
        if self.payload_digest != digest(payload) {
            return Err(ReplayError::Digest);
        }
        Ok(())
    }
}

pub fn digest(payload: &[u8]) -> [u8; 32] {
    Sha256::digest(payload).into()
}

fn valid_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= MAX_TOKEN_BYTES
        && token.bytes().all(|byte| byte.is_ascii_graphic())
}

fn valid_subject(subject: &str, scope: &str) -> bool {
    if subject.len() > MAX_SUBJECT_BYTES {
        return false;
    }
    let Some(path) = subject.strip_prefix("urn:tixology:managed:resource/") else {
        return false;
    };
    let Some((project, tail)) = path.split_once('/') else {
        return false;
    };
    let Some((kind, id)) = tail.split_once('/') else {
        return false;
    };
    matches!(
        kind,
        "provider"
            | "host"
            | "environment"
            | "service"
            | "agent-template"
            | "agent"
            | "installation"
            | "assignment"
            | "session"
            | "command"
            | "release"
            | "workflow-execution"
            | "run"
            | "artifact"
    ) && decode_segment(project).as_deref() == Some(scope)
        && decode_segment(id).is_some()
}

fn decode_segment(segment: &str) -> Option<String> {
    fn unreserved(byte: u8) -> bool {
        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
    }

    fn hex(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    }

    if segment.is_empty() {
        return None;
    }
    let mut bytes = segment.bytes();
    let mut decoded = Vec::with_capacity(segment.len());
    while let Some(byte) = bytes.next() {
        if unreserved(byte) {
            decoded.push(byte);
        } else if byte == b'%' {
            let escaped = hex(bytes.next()?)? * 16 + hex(bytes.next()?)?;
            if unreserved(escaped) {
                return None;
            }
            decoded.push(escaped);
        } else {
            return None;
        }
    }
    String::from_utf8(decoded).ok()
}
