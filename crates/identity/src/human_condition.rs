//! An opaque, audience-specific condition assertion using Tix DSSE verification.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[cfg(not(target_arch = "wasm32"))]
use crate::evidence::SubjectDigest;
use crate::evidence::{STATEMENT_TYPE, Subject, open_payload};
use crate::{VerifyingKey, event_hex};

pub use crate::evidence::Error;

pub const PREDICATE_TYPE: &str = "https://tixology.dev/attestations/human-condition/v1";

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;

/// Current authority selected by the destination from trusted policy.
/// Opaque values are generated independently of source ticket metadata.
/// Serialization is for trusted policy storage, never untrusted input or logs.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Authority {
    pub condition: String,
    pub audience: String,
    pub challenge: String,
    pub issuer: String,
    pub revision: u64,
    pub valid_from: i64,
    pub valid_until: i64,
}

impl std::fmt::Debug for Authority {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Authority")
            .field("revision", &self.revision)
            .field("valid_from", &self.valid_from)
            .field("valid_until", &self.valid_until)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Statement {
    #[serde(rename = "_type")]
    statement_type: String,
    subject: [Subject; 1],
    #[serde(rename = "predicateType")]
    predicate_type: String,
    predicate: Predicate,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Predicate {
    audience: String,
    challenge: String,
    revision: u64,
    outcome: Outcome,
    issued_at: i64,
    expires_at: i64,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Satisfied,
}

/// Verified statement for a destination's pinned condition.
/// Verification is read-only. Consume the replay key in the transaction
/// that authorizes the effect and recheck that the same authority is current.
#[derive(Debug, Eq, PartialEq)]
pub struct VerifiedCondition {
    replay_key: [u8; 32],
    revision: u64,
    expires_at: i64,
}

impl VerifiedCondition {
    /// Retain a consumed key permanently across validity windows and rotations.
    pub fn replay_key(&self) -> [u8; 32] {
        self.replay_key
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Exclusive validity boundary of this proof. It is not a replay retention deadline.
    pub fn expires_at(&self) -> i64 {
        self.expires_at
    }
}

fn authority_key(authority: &Authority) -> Result<VerifyingKey, Error> {
    for token in [
        &authority.condition,
        &authority.audience,
        &authority.challenge,
    ] {
        event_hex::<32>(token).map_err(|_| Error::Scope)?;
    }
    if authority.revision == 0 {
        return Err(Error::Scope);
    }
    let issuer = event_hex::<32>(&authority.issuer).map_err(|_| Error::Scope)?;
    VerifyingKey::from_bytes(&issuer).map_err(|_| Error::Scope)
}

fn check_validity(
    authority: &Authority,
    issued_at: i64,
    expires_at: i64,
    now: i64,
) -> Result<(), Error> {
    if authority.valid_from < 0
        || issued_at < authority.valid_from
        || expires_at > authority.valid_until
        || !(issued_at..expires_at).contains(&now)
    {
        return Err(Error::Validity);
    }
    Ok(())
}

fn replay_key(authority: &Authority) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"tixology:human-condition:consume:v1\0");
    digest.update(authority.condition.as_bytes());
    digest.update(authority.audience.as_bytes());
    digest.update(authority.challenge.as_bytes());
    digest.finalize().into()
}

/// Verify an opaque positive condition assertion against current trusted policy.
pub fn verify_condition(
    bytes: &[u8],
    authority: &Authority,
    now: i64,
) -> Result<VerifiedCondition, Error> {
    let payload = open_payload(bytes, || authority_key(authority))?;
    let statement: Statement = serde_json::from_slice(&payload).map_err(|_| Error::Statement)?;
    let subject = &statement.subject[0];
    if statement.statement_type != STATEMENT_TYPE
        || statement.predicate_type != PREDICATE_TYPE
        || subject.name != "condition"
    {
        return Err(Error::Statement);
    }
    let predicate = statement.predicate;
    if subject.digest.sha256 != authority.condition
        || predicate.audience != authority.audience
        || predicate.challenge != authority.challenge
        || predicate.revision != authority.revision
    {
        return Err(Error::Scope);
    }
    check_validity(authority, predicate.issued_at, predicate.expires_at, now)?;
    Ok(VerifiedCondition {
        replay_key: replay_key(authority),
        revision: predicate.revision,
        expires_at: predicate.expires_at,
    })
}

/// Sign only the typed positive assertion. Private reasons and source metadata
/// are intentionally absent from the API and wire schema.
#[cfg(not(target_arch = "wasm32"))]
pub fn sign_condition(
    secret: &str,
    authority: &Authority,
    expires_at: i64,
    now: i64,
) -> Result<Vec<u8>, Error> {
    let key = crate::signing_key(secret).map_err(|_| Error::SecretKey)?;
    if key.verifying_key().to_bytes() != authority_key(authority)?.to_bytes() {
        return Err(Error::Scope);
    }
    check_validity(authority, now, expires_at, now)?;
    let statement = Statement {
        statement_type: STATEMENT_TYPE.into(),
        subject: [Subject {
            name: "condition".into(),
            digest: SubjectDigest {
                sha256: authority.condition.clone(),
            },
        }],
        predicate_type: PREDICATE_TYPE.into(),
        predicate: Predicate {
            audience: authority.audience.clone(),
            challenge: authority.challenge.clone(),
            revision: authority.revision,
            outcome: Outcome::Satisfied,
            issued_at: now,
            expires_at,
        },
    };
    let mut auxiliary = crate::Zeroizing::new([0; 32]);
    getrandom::fill(auxiliary.as_mut()).map_err(|_| Error::Randomness)?;
    let payload = serde_json::to_vec(&statement).map_err(|_| Error::Statement)?;
    crate::evidence::seal_payload(&payload, &key, None, &auxiliary)
}
