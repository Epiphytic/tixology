//! Tix decision statements carried in DSSE. The caller supplies current scoped authority.

use std::{collections::BTreeSet, fmt};

#[cfg(not(target_arch = "wasm32"))]
use base64::engine::general_purpose::STANDARD;
use base64::{
    Engine, alphabet,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
};
use k256::schnorr::{Signature, VerifyingKey};
#[cfg(not(target_arch = "wasm32"))]
use k256::{elliptic_curve::zeroize::Zeroizing, schnorr::SigningKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::event_hex;

#[cfg(feature = "checks")]
pub mod checks;
pub mod registry;

pub const STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";
pub const PREDICATE_TYPE: &str = "https://tixology.dev/attestations/decision/v1";
pub const PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
pub const MAX_ENVELOPE_BYTES: usize = 16 * 1024;
const MAX_PAYLOAD_BYTES: usize = 8 * 1024;
const MAX_FIELD_BYTES: usize = 512;
const STANDARD_INPUT: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);
const URL_INPUT: GeneralPurpose = GeneralPurpose::new(
    &alphabet::URL_SAFE,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SubjectDigest {
    pub sha256: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Subject {
    pub name: String,
    pub digest: SubjectDigest,
}

/// Identifies one decision and is common to its independently scoped voters.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionContext {
    pub project: String,
    pub workflow_digest: String,
    pub policy_digest: String,
    pub ticket: String,
    pub revision: u64,
    pub artifact_event: String,
    pub repository: String,
    pub base: String,
    pub head: String,
    pub action: String,
    pub operation_id: String,
    pub environment: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub context: DecisionContext,
    pub grant: String,
    pub upstream_receipt_digest: Option<String>,
}

/// Out-of-band authorization from the caller's trusted policy and grant state.
/// A signer-provided authority record cannot authorize its own verification.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Authority {
    pub subject: Subject,
    pub scope: Scope,
    pub signer: String,
    pub provider_version: String,
    pub valid_from: i64,
    /// Exclusive Unix-second endpoint of the authorized window.
    pub valid_until: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Approve,
    Reject,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionVote {
    pub decision: Decision,
    pub issued_at: i64,
    /// Exclusive Unix-second endpoint.
    pub expires_at: i64,
    pub receipt: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Predicate {
    scope: Scope,
    provider: String,
    provider_version: String,
    vote: DecisionVote,
}

#[derive(Debug, Deserialize, Serialize)]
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
struct EnvelopeSignature {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    keyid: Option<String>,
    sig: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    #[serde(rename = "payloadType")]
    payload_type: String,
    payload: String,
    signatures: [EnvelopeSignature; 1],
}

pub struct VerifiedDecision<'a> {
    envelope: &'a [u8],
    payload: Vec<u8>,
    statement: Statement,
}

impl fmt::Debug for VerifiedDecision<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VerifiedDecision")
            .finish_non_exhaustive()
    }
}

impl<'a> VerifiedDecision<'a> {
    pub fn envelope_bytes(&self) -> &'a [u8] {
        self.envelope
    }

    pub fn payload_bytes(&self) -> &[u8] {
        &self.payload
    }

    pub fn signer(&self) -> &str {
        &self.statement.predicate.provider
    }

    pub fn provider_version(&self) -> &str {
        &self.statement.predicate.provider_version
    }

    pub fn vote(&self) -> &DecisionVote {
        &self.statement.predicate.vote
    }

    pub fn subject(&self) -> &Subject {
        &self.statement.subject[0]
    }

    pub fn scope(&self) -> &Scope {
        &self.statement.predicate.scope
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Envelope,
    Statement,
    Scope,
    Signature,
    Validity,
    DuplicateVote,
    SecretKey,
    Randomness,
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Envelope => "invalid Tix decision DSSE envelope",
            Self::Statement => "invalid Tix decision statement",
            Self::Scope => "Tix decision does not match the authorized scope",
            Self::Signature => "Tix decision signature verification failed",
            Self::Validity => "Tix decision is outside its authorized validity window",
            Self::DuplicateVote => "the signer already supplied a vote for this decision",
            Self::SecretKey => "invalid Nostr secret key",
            Self::Randomness => "could not generate signing randomness",
        })
    }
}

impl std::error::Error for Error {}

fn token(field: &str) -> bool {
    !field.trim().is_empty()
        && field.len() <= MAX_FIELD_BYTES
        && !field.chars().any(char::is_control)
}

fn sha256_hex(field: &str) -> bool {
    event_hex::<32>(field).is_ok()
}

fn commit_id(field: &str) -> bool {
    event_hex::<20>(field).is_ok() || sha256_hex(field)
}

fn authority_key(authority: &Authority) -> Result<VerifyingKey, Error> {
    let context = &authority.scope.context;
    let fields = [
        authority.subject.name.as_str(),
        &authority.provider_version,
        &authority.scope.grant,
        &context.project,
        &context.ticket,
        &context.repository,
        &context.action,
        &context.operation_id,
        &context.environment,
    ];
    if !fields.into_iter().all(token)
        || ![
            &authority.subject.digest.sha256,
            &context.workflow_digest,
            &context.policy_digest,
            &context.artifact_event,
        ]
        .into_iter()
        .all(|digest| sha256_hex(digest))
        || authority
            .scope
            .upstream_receipt_digest
            .as_deref()
            .is_some_and(|digest| !sha256_hex(digest))
        || !commit_id(&context.base)
        || context.base.len() != context.head.len()
        || !commit_id(&context.head)
        || context.revision == 0
    {
        return Err(Error::Scope);
    }
    let bytes = event_hex::<32>(&authority.signer).map_err(|_| Error::Scope)?;
    VerifyingKey::from_bytes(&bytes).map_err(|_| Error::Scope)
}

fn check_vote(vote: &DecisionVote, authority: &Authority, now: i64) -> Result<(), Error> {
    if !token(&vote.receipt) {
        return Err(Error::Statement);
    }
    if authority.valid_from < 0
        || vote.issued_at < authority.valid_from
        || vote.expires_at > authority.valid_until
        || !(vote.issued_at..vote.expires_at).contains(&now)
    {
        return Err(Error::Validity);
    }
    Ok(())
}

fn decode(input: &str) -> Result<Vec<u8>, Error> {
    STANDARD_INPUT
        .decode(input)
        .or_else(|_| URL_INPUT.decode(input))
        .map_err(|_| Error::Envelope)
}

fn preauth_digest(payload: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(format!(
        "DSSEv1 {} {PAYLOAD_TYPE} {} ",
        PAYLOAD_TYPE.len(),
        payload.len()
    ));
    hash.update(payload);
    hash.finalize().into()
}

pub(super) fn open_payload(
    bytes: &[u8],
    trusted_key: impl FnOnce() -> Result<VerifyingKey, Error>,
) -> Result<Vec<u8>, Error> {
    if bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(Error::Envelope);
    }
    let envelope: Envelope = serde_json::from_slice(bytes).map_err(|_| Error::Envelope)?;
    if envelope.payload_type != PAYLOAD_TYPE {
        return Err(Error::Envelope);
    }
    let payload = decode(&envelope.payload)?;
    if payload.len() > MAX_PAYLOAD_BYTES {
        return Err(Error::Envelope);
    }
    let key = trusted_key()?;
    let sig = decode(&envelope.signatures[0].sig)?;
    verify_payload_signature(&payload, &key, &sig)?;
    Ok(payload)
}

fn verify_payload_signature(payload: &[u8], key: &VerifyingKey, sig: &[u8]) -> Result<(), Error> {
    let sig = Signature::try_from(sig).map_err(|_| Error::Signature)?;
    key.verify_raw(&preauth_digest(payload), &sig)
        .map_err(|_| Error::Signature)
}

/// Validate exactly one DSSE signature against the public key selected by trusted authority.
/// The envelope hint has no effect. Both original representations remain available to callers.
pub fn verify_decision<'a>(
    bytes: &'a [u8],
    authority: &Authority,
    now: i64,
) -> Result<VerifiedDecision<'a>, Error> {
    let payload = open_payload(bytes, || authority_key(authority))?;
    let statement: Statement = serde_json::from_slice(&payload).map_err(|_| Error::Statement)?;
    if statement.statement_type != STATEMENT_TYPE || statement.predicate_type != PREDICATE_TYPE {
        return Err(Error::Statement);
    }
    let predicate = &statement.predicate;
    if statement.subject[0] != authority.subject
        || predicate.scope != authority.scope
        || predicate.provider != authority.signer
        || predicate.provider_version != authority.provider_version
    {
        return Err(Error::Scope);
    }
    check_vote(&predicate.vote, authority, now)?;
    Ok(VerifiedDecision {
        envelope: bytes,
        payload,
        statement,
    })
}

/// Sign one typed decision with an already authorized Nostr identity. No API accepts
/// an arbitrary payload, digest, or predicate for signing.
#[cfg(not(target_arch = "wasm32"))]
pub fn sign_decision(
    secret_hex: &str,
    authority: &Authority,
    vote: &DecisionVote,
    now: i64,
) -> Result<Vec<u8>, Error> {
    let key = super::signing_key(secret_hex).map_err(|_| Error::SecretKey)?;
    let mut auxiliary = Zeroizing::new([0; 32]);
    getrandom::fill(auxiliary.as_mut()).map_err(|_| Error::Randomness)?;
    sign_with_aux(&key, authority, vote, now, &auxiliary)
}

#[cfg(not(target_arch = "wasm32"))]
fn sign_with_aux(
    key: &SigningKey,
    authority: &Authority,
    vote: &DecisionVote,
    now: i64,
    auxiliary: &[u8; 32],
) -> Result<Vec<u8>, Error> {
    if authority_key(authority)?.to_bytes() != key.verifying_key().to_bytes() {
        return Err(Error::Scope);
    }
    check_vote(vote, authority, now)?;
    if vote.issued_at != now {
        return Err(Error::Validity);
    }
    let statement = Statement {
        statement_type: STATEMENT_TYPE.into(),
        subject: [authority.subject.clone()],
        predicate_type: PREDICATE_TYPE.into(),
        predicate: Predicate {
            scope: authority.scope.clone(),
            provider: authority.signer.clone(),
            provider_version: authority.provider_version.clone(),
            vote: vote.clone(),
        },
    };
    let payload = serde_json::to_vec(&statement).map_err(|_| Error::Statement)?;
    seal_payload(&payload, key, Some(authority.signer.clone()), auxiliary)
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn seal_payload(
    payload: &[u8],
    key: &SigningKey,
    keyid: Option<String>,
    auxiliary: &[u8; 32],
) -> Result<Vec<u8>, Error> {
    seal_payload_with_limit(
        payload,
        key,
        keyid,
        auxiliary,
        MAX_PAYLOAD_BYTES,
        MAX_ENVELOPE_BYTES,
    )
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn seal_payload_with_limit(
    payload: &[u8],
    key: &SigningKey,
    keyid: Option<String>,
    auxiliary: &[u8; 32],
    max_payload_bytes: usize,
    max_envelope_bytes: usize,
) -> Result<Vec<u8>, Error> {
    if payload.len() > max_payload_bytes {
        return Err(Error::Envelope);
    }
    let signature = key
        .sign_raw(&preauth_digest(payload), auxiliary)
        .map_err(|_| Error::Signature)?;
    let envelope = Envelope {
        payload_type: PAYLOAD_TYPE.into(),
        payload: STANDARD.encode(payload),
        signatures: [EnvelopeSignature {
            keyid,
            sig: STANDARD.encode(signature.to_bytes()),
        }],
    };
    let bytes = serde_json::to_vec(&envelope).map_err(|_| Error::Envelope)?;
    if bytes.len() > max_envelope_bytes {
        return Err(Error::Envelope);
    }
    Ok(bytes)
}

/// In-memory uniqueness check for one exact decision. A persistent admission layer
/// must store accepted voters transactionally and check current authorization.
pub struct VoteSet {
    subject: Subject,
    context: DecisionContext,
    signers: BTreeSet<String>,
}

impl VoteSet {
    pub fn new(subject: Subject, context: DecisionContext) -> Self {
        Self {
            subject,
            context,
            signers: BTreeSet::new(),
        }
    }

    pub fn record(&mut self, evidence: &VerifiedDecision<'_>, now: i64) -> Result<(), Error> {
        if evidence.subject() != &self.subject || evidence.scope().context != self.context {
            return Err(Error::Scope);
        }
        if !(evidence.vote().issued_at..evidence.vote().expires_at).contains(&now) {
            return Err(Error::Validity);
        }
        if !self.signers.insert(evidence.signer().into()) {
            return Err(Error::DuplicateVote);
        }
        Ok(())
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn rust_signer_matches_independently_generated_signature() {
        let fixture: Value =
            serde_json::from_str(include_str!("../tests/fixtures/decision-v1.json")).unwrap();
        let authority = serde_json::from_value(fixture["authority"].clone()).unwrap();
        let vote =
            serde_json::from_value(fixture["statement"]["predicate"]["vote"].clone()).unwrap();
        let key = super::super::signing_key(&format!("{:064x}", 1)).unwrap();
        let signed = sign_with_aux(&key, &authority, &vote, 120, &[0; 32]).unwrap();
        let envelope: Value = serde_json::from_slice(&signed).unwrap();
        assert_eq!(envelope, fixture["vectors"][0]["envelope"]);
    }
}
