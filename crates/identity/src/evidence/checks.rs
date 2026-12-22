//! Ticket-check v1 signatures. Admission must recheck the current assignment and
//! enforce uniqueness transactionally with the persistence of the verified result.

use std::collections::BTreeSet;

use base64::{Engine, engine::general_purpose::STANDARD};
use bech32::{Bech32, primitives::decode::CheckedHrpstring};
use k256::schnorr::VerifyingKey;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use super::{Error, MAX_ENVELOPE_BYTES, MAX_PAYLOAD_BYTES, PAYLOAD_TYPE, STATEMENT_TYPE, Subject};

pub const PREDICATE_TYPE: &str = "https://tixology.org/check/v1";

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub version: u8,
    pub state: String,
    pub project: String,
    pub ticket: String,
    pub revision: i32,
    pub repository: String,
    pub head: String,
    pub tree: String,
    pub request_id: String,
    pub plan_sha256: String,
    pub policy_sha256: String,
    pub checks: Vec<Check>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Check {
    Command {
        check_id: String,
        version: String,
        argv: Vec<String>,
    },
    PrReview {
        check_id: String,
        version: String,
        pr: i32,
        base: String,
        diff_sha256: String,
        author: String,
        reviewer: String,
        harness: String,
        model: String,
        harness_version: String,
        prompt_sha256: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Statement {
    #[serde(rename = "_type")]
    pub statement_type: String,
    #[serde(rename = "predicateType")]
    pub predicate_type: String,
    pub subject: [Subject; 1],
    pub predicate: Run,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Run {
    pub project: String,
    pub ticket: String,
    pub revision: i32,
    pub repository: String,
    pub head: String,
    pub tree: String,
    pub request_id: String,
    pub plan_sha256: String,
    pub policy_sha256: String,
    pub request_sha256: String,
    pub check: Check,
    pub run_id: String,
    pub attempt: i32,
    pub listener: String,
    pub generation: i32,
    pub container: String,
    pub image: String,
    pub devcontainer: Devcontainer,
    pub started_at: String,
    pub stopped_at: String,
    #[serde(deserialize_with = "nullable")]
    pub exit_code: Option<u8>,
    #[serde(deserialize_with = "nullable")]
    pub signal: Option<String>,
    pub result_code: Outcome,
    pub archive: Archive,
    pub error_tail: Vec<String>,
    pub truncated: bool,
    pub summary: String,
    #[serde(deserialize_with = "nullable")]
    pub review: Option<Review>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Devcontainer {
    pub repository: String,
    pub commit: String,
    pub version: String,
    pub platform: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Archive {
    pub manifest: String,
    pub sha256: String,
    pub complete: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Passed,
    Failed,
    Timeout,
    Cancelled,
    InfrastructureError,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Approved,
    ChangesRequested,
    Inconclusive,
    ExecutionFailure,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    pub verdict: Verdict,
    pub blocking: u64,
    pub advisory: u64,
    #[serde(deserialize_with = "nullable")]
    pub observed: Option<Observed>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Observed {
    pub harness: String,
    pub model: String,
    pub harness_version: String,
}

fn nullable<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    input: D,
) -> Result<Option<T>, D::Error> {
    Option::deserialize(input)
}

/// Current trusted authorization. Fetch it independently of the envelope.
/// Revalidate the generation and lease before committing the result.
pub struct Assignment<'a> {
    pub request: &'a Request,
    pub check_id: &'a str,
    pub request_sha256: &'a str,
    pub run_id: &'a str,
    pub attempt: i32,
    pub listener_key: &'a str,
    pub generation: i32,
    pub image: &'a str,
    pub devcontainer: &'a Devcontainer,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    /// The trusted account mapping confirms that the reviewer and author differ.
    pub independent_reviewer: bool,
    pub error_tail_limit: usize,
}

#[derive(Debug)]
pub struct VerifiedRun<'a> {
    envelope: &'a [u8],
    payload: Vec<u8>,
    statement: Statement,
}

impl<'a> VerifiedRun<'a> {
    pub fn envelope_bytes(&self) -> &'a [u8] {
        self.envelope
    }

    pub fn payload_bytes(&self) -> &[u8] {
        &self.payload
    }

    pub fn run(&self) -> &Run {
        &self.statement.predicate
    }

    pub fn error_tail_array_budget(&self, truncated: bool) -> Result<usize, Error> {
        self.statement.error_tail_array_budget(truncated)
    }
}

fn canonical(value: &impl Serialize) -> Result<Vec<u8>, Error> {
    let mut value = serde_json::to_value(value).map_err(|_| Error::Statement)?;
    value.sort_all_objects();
    serde_json::to_vec(&value).map_err(|_| Error::Statement)
}

fn identifier(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"./_-".contains(&byte))
}

fn bounded_text(value: &str, max: usize) -> bool {
    (1..=max).contains(&value.chars().count())
}

fn npub(value: &str) -> Result<VerifyingKey, Error> {
    if value.len() != 63
        || !value.starts_with("npub1")
        || value.bytes().any(|c| c.is_ascii_uppercase())
    {
        return Err(Error::Statement);
    }
    let checked = CheckedHrpstring::new::<Bech32>(value).map_err(|_| Error::Statement)?;
    checked
        .validate_segwit_padding()
        .map_err(|_| Error::Statement)?;
    let key: Vec<u8> = checked.byte_iter().collect();
    VerifyingKey::from_bytes(&key).map_err(|_| Error::Statement)
}

fn timestamp(value: &str) -> Result<u64, Error> {
    if value.len() != 20 || !value.ends_with('Z') || value.as_bytes()[10] != b'T' {
        return Err(Error::Validity);
    }
    let time = OffsetDateTime::parse(value, &Rfc3339).map_err(|_| Error::Validity)?;
    if time.year() == 0 || time.nanosecond() != 0 {
        return Err(Error::Validity);
    }
    u64::try_from(time.unix_timestamp())
        .map(|sec| sec * 1000)
        .map_err(|_| Error::Validity)
}

impl Check {
    pub fn id(&self) -> &str {
        match self {
            Self::Command { check_id, .. } | Self::PrReview { check_id, .. } => check_id,
        }
    }

    /// Validate check fields before freezing a plan or accepting a receipt.
    pub fn valid(&self) -> bool {
        match self {
            Self::Command { version, argv, .. } => {
                identifier(version)
                    && (1..=32).contains(&argv.len())
                    && argv
                        .iter()
                        .all(|arg| bounded_text(arg, 256) && !arg.contains('\0'))
            }
            Self::PrReview {
                version,
                pr,
                base,
                diff_sha256,
                author,
                reviewer,
                harness,
                model,
                harness_version,
                prompt_sha256,
                ..
            } => {
                [version, harness, model, harness_version]
                    .into_iter()
                    .all(|id| identifier(id))
                    && *pr > 0
                    && super::event_hex::<20>(base).is_ok()
                    && super::sha256_hex(diff_sha256)
                    && super::sha256_hex(prompt_sha256)
                    && author != reviewer
                    && npub(author).is_ok()
                    && npub(reviewer).is_ok()
            }
        }
    }
}

impl Request {
    pub fn digest(&self) -> Result<String, Error> {
        let mut ids = BTreeSet::new();
        if self.version != 1
            || self.state != "ready_for_ci"
            || self.revision <= 0
            || ![
                &self.project,
                &self.ticket,
                &self.repository,
                &self.request_id,
            ]
            .into_iter()
            .all(|field| identifier(field))
            || ![&self.head, &self.tree]
                .into_iter()
                .all(|field| super::event_hex::<20>(field).is_ok())
            || ![&self.plan_sha256, &self.policy_sha256]
                .into_iter()
                .all(|field| super::sha256_hex(field))
            || !(1..=32).contains(&self.checks.len())
            || !self
                .checks
                .iter()
                .all(|check| identifier(check.id()) && ids.insert(check.id()) && check.valid())
        {
            return Err(Error::Scope);
        }
        Ok(hex::encode(Sha256::digest(canonical(self)?)))
    }

    fn matches(&self, run: &Run) -> Result<(), Error> {
        if self.digest()? != run.request_sha256
            || self.project != run.project
            || self.ticket != run.ticket
            || self.revision != run.revision
            || self.repository != run.repository
            || self.head != run.head
            || self.tree != run.tree
            || self.request_id != run.request_id
            || self.plan_sha256 != run.plan_sha256
            || self.policy_sha256 != run.policy_sha256
            || !self.checks.contains(&run.check)
        {
            return Err(Error::Scope);
        }
        Ok(())
    }
}

impl Statement {
    /// Canonical JSON bytes available to the receipt's error_tail array.
    pub fn error_tail_array_budget(&self, truncated: bool) -> Result<usize, Error> {
        let mut empty = self.clone();
        empty.predicate.error_tail.clear();
        empty.predicate.truncated = truncated;
        let remaining = MAX_PAYLOAD_BYTES.checked_sub(canonical(&empty)?.len());
        remaining.map(|bytes| bytes + 2).ok_or(Error::Envelope)
    }

    fn validate(&self, request: &Request) -> Result<(VerifyingKey, u64, u64), Error> {
        let run = &self.predicate;
        request.matches(run)?;
        let started = timestamp(&run.started_at)?;
        let stopped = timestamp(&run.stopped_at)?;
        if started > stopped {
            return Err(Error::Validity);
        }
        if self.statement_type != STATEMENT_TYPE
            || self.predicate_type != PREDICATE_TYPE
            || self.subject[0].name != run.archive.manifest
            || self.subject[0].digest.sha256 != run.archive.sha256
            || ![
                &run.run_id,
                &run.container,
                &run.devcontainer.repository,
                &run.devcontainer.version,
                &run.devcontainer.platform,
                &run.archive.manifest,
            ]
            .into_iter()
            .all(|field| identifier(field))
            || run.generation <= 0
            || run.attempt <= 0
            || super::event_hex::<20>(&run.devcontainer.commit).is_err()
            || !run
                .image
                .strip_prefix("sha256:")
                .is_some_and(super::sha256_hex)
            || !super::sha256_hex(&run.archive.sha256)
            || run.error_tail.len() > 20
            || !run.error_tail.iter().all(|line| bounded_text(line, 256))
            || !bounded_text(&run.summary, 1024)
            || run
                .signal
                .as_deref()
                .is_some_and(|signal| !identifier(signal))
            || !run.outcome_valid()
        {
            return Err(Error::Statement);
        }
        Ok((npub(&run.listener)?, started, stopped))
    }
}

impl Run {
    fn outcome_valid(&self) -> bool {
        use Outcome::*;
        let abnormal_without_status = self.exit_code.is_none() && self.signal.is_none();
        let interrupted = matches!(self.result_code, Timeout | Cancelled | InfrastructureError);
        if (self.signal.is_some() && self.exit_code.is_some())
            || (self.container == "unstarted" && (!interrupted || !abnormal_without_status))
            || (!self.archive.complete && self.result_code != InfrastructureError)
            || (self.result_code == Passed && self.exit_code != Some(0))
        {
            return false;
        }
        match (&self.check, &self.review) {
            (Check::Command { .. }, None) => match self.result_code {
                InfrastructureError => !self.archive.complete || abnormal_without_status,
                Failed => self.signal.is_some() || self.exit_code.is_some_and(|code| code != 0),
                _ => true,
            },
            (
                Check::PrReview {
                    reviewer,
                    harness,
                    model,
                    harness_version,
                    ..
                },
                Some(review),
            ) => {
                if reviewer != &self.listener {
                    return false;
                }
                match &review.observed {
                    Some(observed) => {
                        if ![
                            &observed.harness,
                            &observed.model,
                            &observed.harness_version,
                        ]
                        .into_iter()
                        .all(|value| identifier(value))
                        {
                            return false;
                        }
                        if (
                            &observed.harness,
                            &observed.model,
                            &observed.harness_version,
                        ) != (harness, model, harness_version)
                            && (self.result_code != InfrastructureError
                                || review.verdict != Verdict::ExecutionFailure)
                        {
                            return false;
                        }
                    }
                    None if review.verdict != Verdict::ExecutionFailure => return false,
                    None => {}
                }
                match review.verdict {
                    Verdict::Approved => self.result_code == Passed && review.blocking == 0,
                    Verdict::ExecutionFailure => interrupted,
                    Verdict::ChangesRequested | Verdict::Inconclusive => {
                        self.result_code == Failed && self.exit_code == Some(0)
                    }
                }
            }
            _ => false,
        }
    }
}

/// Verify the receipt against current trusted assignment and verified archive metadata.
pub fn verify_run<'a>(
    bytes: &'a [u8],
    assignment: &Assignment<'_>,
    now_ms: u64,
    archive: &Archive,
) -> Result<VerifiedRun<'a>, Error> {
    let verified = authenticate_run(bytes, assignment, now_ms)?;
    if &verified.run().archive != archive {
        return Err(Error::Scope);
    }
    Ok(verified)
}

/// Authenticate assignment-bound metadata before attempting archive retrieval.
/// Only a successful read of the expected manifest and every chunk can authorize admission.
pub fn authenticate_run<'a>(
    bytes: &'a [u8],
    assignment: &Assignment<'_>,
    now_ms: u64,
) -> Result<VerifiedRun<'a>, Error> {
    if bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(Error::Envelope);
    }
    let envelope: super::Envelope = serde_json::from_slice(bytes).map_err(|_| Error::Envelope)?;
    let trusted = super::event_hex::<32>(assignment.listener_key).map_err(|_| Error::Scope)?;
    let signature = &envelope.signatures[0];
    let signature_bytes = STANDARD
        .decode(&signature.sig)
        .map_err(|_| Error::Envelope)?;
    if envelope.payload_type != PAYLOAD_TYPE
        || signature.keyid.as_deref() != Some(assignment.listener_key)
        || signature_bytes.len() != 64
    {
        return Err(Error::Envelope);
    }
    let payload = STANDARD
        .decode(&envelope.payload)
        .map_err(|_| Error::Envelope)?;
    if payload.len() > MAX_PAYLOAD_BYTES {
        return Err(Error::Envelope);
    }
    let key = VerifyingKey::from_bytes(&trusted).map_err(|_| Error::Scope)?;
    super::verify_payload_signature(&payload, &key, &signature_bytes)?;
    let statement: Statement = serde_json::from_slice(&payload).map_err(|_| Error::Statement)?;
    if canonical(&statement)? != payload {
        return Err(Error::Statement);
    }
    let (listener, started, stopped) = statement.validate(assignment.request)?;
    let run = &statement.predicate;
    if listener != key
        || run.request_sha256 != assignment.request_sha256
        || run.check.id() != assignment.check_id
        || run.run_id != assignment.run_id
        || run.attempt != assignment.attempt
        || run.generation != assignment.generation
        || run.image != assignment.image
        || &run.devcontainer != assignment.devcontainer
        || assignment.error_tail_limit > 20
        || run.error_tail.len() > assignment.error_tail_limit
        || (matches!(run.check, Check::PrReview { .. }) && !assignment.independent_reviewer)
    {
        return Err(Error::Scope);
    }
    // Wire timestamps identify whole seconds. Round issuance down for the first
    // eligible second and enforce the exact lease bounds on the admission time.
    if started < assignment.issued_at_ms / 1000 * 1000
        || stopped > now_ms
        || !(assignment.issued_at_ms..assignment.expires_at_ms).contains(&now_ms)
    {
        return Err(Error::Validity);
    }
    Ok(VerifiedRun {
        envelope: bytes,
        payload,
        statement,
    })
}

/// Sign an exact typed check statement with fresh BIP-340 auxiliary randomness.
#[cfg(not(target_arch = "wasm32"))]
pub fn sign_run(
    secret_hex: &str,
    request: &Request,
    statement: &Statement,
) -> Result<Vec<u8>, Error> {
    use k256::elliptic_curve::zeroize::Zeroizing;

    let mut auxiliary = Zeroizing::new([0; 32]);
    getrandom::fill(auxiliary.as_mut()).map_err(|_| Error::Randomness)?;
    sign_with_aux(secret_hex, request, statement, &auxiliary)
}

#[cfg(not(target_arch = "wasm32"))]
fn sign_with_aux(
    secret_hex: &str,
    request: &Request,
    statement: &Statement,
    auxiliary: &[u8; 32],
) -> Result<Vec<u8>, Error> {
    let (listener, _, _) = statement.validate(request)?;
    let key = crate::signing_key(secret_hex).map_err(|_| Error::SecretKey)?;
    if key.verifying_key() != &listener {
        return Err(Error::Scope);
    }
    super::seal_payload(
        &canonical(statement)?,
        &key,
        Some(hex::encode(listener.to_bytes())),
        auxiliary,
    )
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
