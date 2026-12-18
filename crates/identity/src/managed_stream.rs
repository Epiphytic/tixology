//! Typed producer signatures for managed task streams.

use std::{collections::BTreeSet, fmt};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::managed_authority::{claim_digest, valid_principal, verify_digest};

pub const VERSION: u16 = 1;
pub const MAX_CHECKPOINT_REFERENCES: usize = 32;
pub const MAX_SIGNED_BYTES: usize = 8192;
const EVENT_DOMAIN: &[u8] = b"tixology:managed-task-stream:event:v1\0";
const CHECKPOINT_DOMAIN: &[u8] = b"tixology:managed-task-stream:checkpoint:v1\0";

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    EligibleWork,
    TicketEdit,
    Suggestion,
    Review,
    Comment,
    Workflow,
    Command,
    Response,
    Error,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EventReference {
    pub kind: EventKind,
    pub id: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EventRecord {
    pub version: u16,
    pub project: String,
    pub task: String,
    pub publisher: String,
    pub generation: u64,
    pub sequence: u64,
    pub operation_key: String,
    /// Exclusive Unix milliseconds.
    pub expires_at: u64,
    pub reference: EventReference,
    #[serde(default)]
    pub payload_digest: [u8; 32],
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignedEvent {
    pub record: EventRecord,
    pub signature: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub version: u16,
    pub project: String,
    pub task: String,
    pub publisher: String,
    pub generation: u64,
    pub sequence: u64,
    pub head_digest: [u8; 32],
    pub references: Vec<EventReference>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignedCheckpoint {
    pub checkpoint: Checkpoint,
    pub signature: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Claim,
    Signature,
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Claim => "invalid managed stream claim",
            Self::Signature => "invalid managed stream signature",
        })
    }
}

impl std::error::Error for Error {}

impl EventReference {
    pub fn digest(&self) -> Result<[u8; 32], Error> {
        if !valid_id(&self.id) {
            return Err(Error::Claim);
        }
        let bytes = serde_json::to_vec(self).map_err(|_| Error::Claim)?;
        Ok(Sha256::digest(bytes).into())
    }
}

impl EventRecord {
    pub fn digest(&self) -> Result<[u8; 32], Error> {
        if !valid_scope(
            self.version,
            &self.project,
            &self.task,
            &self.publisher,
            self.generation,
            self.sequence,
        ) || !valid_id(&self.operation_key)
            || self.expires_at == 0
            || self.payload_digest != self.reference.digest()?
        {
            return Err(Error::Claim);
        }
        claim_digest(EVENT_DOMAIN, self).map_err(|_| Error::Claim)
    }
}

impl SignedEvent {
    pub fn verify(&self) -> Result<[u8; 32], Error> {
        let digest = self.record.digest()?;
        verify_digest(&self.record.publisher, &digest, &self.signature)
            .map_err(|_| Error::Signature)?;
        Ok(digest)
    }
}

impl Checkpoint {
    pub fn digest(&self) -> Result<[u8; 32], Error> {
        if !valid_scope(
            self.version,
            &self.project,
            &self.task,
            &self.publisher,
            self.generation,
            self.sequence,
        ) || self.head_digest == [0; 32]
            || self.references.len() > MAX_CHECKPOINT_REFERENCES
        {
            return Err(Error::Claim);
        }
        let mut references = BTreeSet::new();
        for reference in &self.references {
            if !valid_id(&reference.id) || !references.insert(reference) {
                return Err(Error::Claim);
            }
        }
        claim_digest(CHECKPOINT_DOMAIN, self).map_err(|_| Error::Claim)
    }
}

impl SignedCheckpoint {
    pub fn verify(&self) -> Result<[u8; 32], Error> {
        let digest = self.checkpoint.digest()?;
        verify_digest(&self.checkpoint.publisher, &digest, &self.signature)
            .map_err(|_| Error::Signature)?;
        Ok(digest)
    }
}

fn valid_scope(
    version: u16,
    project: &str,
    task: &str,
    publisher: &str,
    generation: u64,
    sequence: u64,
) -> bool {
    version == VERSION
        && valid_id(project)
        && valid_id(task)
        && valid_principal(publisher)
        && (1..=i64::MAX as u64).contains(&generation)
        && (1..=i64::MAX as u64).contains(&sequence)
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

#[cfg(not(target_arch = "wasm32"))]
pub fn sign_event(secret: &str, mut record: EventRecord) -> Result<SignedEvent, Error> {
    let expected = record.reference.digest()?;
    if record.payload_digest != [0; 32] && record.payload_digest != expected {
        return Err(Error::Claim);
    }
    record.payload_digest = expected;
    let signature =
        super::managed_authority::sign_digest(secret, &record.publisher, &record.digest()?)
            .map_err(|_| Error::Signature)?;
    Ok(SignedEvent { record, signature })
}

#[cfg(not(target_arch = "wasm32"))]
pub fn sign_checkpoint(secret: &str, checkpoint: Checkpoint) -> Result<SignedCheckpoint, Error> {
    let signature =
        super::managed_authority::sign_digest(secret, &checkpoint.publisher, &checkpoint.digest()?)
            .map_err(|_| Error::Signature)?;
    Ok(SignedCheckpoint {
        checkpoint,
        signature,
    })
}
