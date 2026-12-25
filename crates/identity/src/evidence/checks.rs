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
pub const REVIEW_RECORD_PREDICATE_TYPE: &str = "https://tixology.org/review-record/v1";
pub const MAX_REVIEW_SUMMARY_BYTES: usize = 1024;
pub const MAX_REVIEW_FINDINGS: usize = 64;
pub const MAX_REVIEW_RECORD_FINDINGS_BYTES: usize = 32 * 1024;
pub const MAX_REVIEW_RECORD_PAYLOAD_BYTES: usize = 64 * 1024;
pub const MAX_REVIEW_RECORD_ENVELOPE_BYTES: usize = 96 * 1024;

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

fn bounded_utf8_bytes(value: &str, max: usize) -> bool {
    (1..=max).contains(&value.len())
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

/// Decode a canonical lowercase 64-hex BIP-340 x-only public key or canonical
/// lowercase `npub1...` Bech32 public key into verified 32-byte key material.
/// Rejects uppercase hex, wrong lengths, invalid Bech32, and off-curve points.
pub fn decode_canonical_bip340_pubkey(value: &str) -> Result<[u8; 32], Error> {
    if value.starts_with("npub1") {
        let vk = npub(value)?;
        Ok(vk.to_bytes().into())
    } else {
        let bytes = super::event_hex::<32>(value).map_err(|_| Error::Scope)?;
        let vk = VerifyingKey::from_bytes(&bytes).map_err(|_| Error::Scope)?;
        Ok(vk.to_bytes().into())
    }
}

pub type ThreePartyPubkeys = ([u8; 32], [u8; 32], [u8; 32]);

/// Enforce strict three-party cryptographic separation across builder,
/// accepting reviewer, and closeout integrator using canonical 32-byte BIP-340
/// key decoding (catching hex vs `npub1` aliases).
pub fn assert_three_party_separation_canonical(
    builder_pubkey: &str,
    reviewer_pubkey: &str,
    integrator_pubkey: &str,
) -> std::result::Result<ThreePartyPubkeys, (&'static str, String)> {
    let builder = decode_canonical_bip340_pubkey(builder_pubkey).map_err(|_| {
        (
            "invalid_pubkey",
            "builder_pubkey must be a canonical lowercase 64-hex BIP-340 key or lowercase npub1"
                .into(),
        )
    })?;
    let reviewer = decode_canonical_bip340_pubkey(reviewer_pubkey).map_err(|_| {
        (
            "invalid_pubkey",
            "reviewer_pubkey must be a canonical lowercase 64-hex BIP-340 key or lowercase npub1"
                .into(),
        )
    })?;
    let integrator = decode_canonical_bip340_pubkey(integrator_pubkey).map_err(|_| {
        (
            "invalid_pubkey",
            "integrator_pubkey must be a canonical lowercase 64-hex BIP-340 key or lowercase npub1"
                .into(),
        )
    })?;
    if builder == reviewer {
        return Err((
            "forbidden_self_approve",
            "accepting reviewer must differ from builder".into(),
        ));
    }
    if integrator == builder {
        return Err((
            "forbidden_self_closeout",
            "closeout integrator must differ from builder".into(),
        ));
    }
    if integrator == reviewer {
        return Err((
            "forbidden_self_closeout",
            "closeout integrator must differ from accepting reviewer".into(),
        ));
    }
    Ok((builder, reviewer, integrator))
}

/// Enforce strict cryptographic separation between the Isolated Release Agent
/// signer and every other autonomous fleet role signer using canonical 32-byte
/// BIP-340 key decoding (defeating hex vs `npub1` aliases).
pub fn assert_release_agent_signer_separation_canonical(
    release_agent_pubkey: &str,
    other_role_pubkeys: &[(&str, &str)],
) -> std::result::Result<[u8; 32], (&'static str, String)> {
    if other_role_pubkeys.is_empty() {
        return Err((
            "invalid_pubkey",
            "other_role_pubkeys must contain at least one peer fleet role key".into(),
        ));
    }
    let release = decode_canonical_bip340_pubkey(release_agent_pubkey).map_err(|_| {
        (
            "invalid_pubkey",
            "release_agent_pubkey must be a canonical lowercase 64-hex BIP-340 key or lowercase npub1"
                .into(),
        )
    })?;
    for (role, key_str) in other_role_pubkeys {
        if role.trim().is_empty() {
            return Err((
                "invalid_pubkey",
                "peer fleet role name must not be empty".into(),
            ));
        }
        let peer = decode_canonical_bip340_pubkey(key_str).map_err(|_| {
            (
                "invalid_pubkey",
                format!(
                    "peer role '{role}' pubkey must be a canonical lowercase 64-hex BIP-340 key or lowercase npub1"
                ),
            )
        })?;
        if release == peer {
            return Err((
                "signer_collision",
                format!("release-agent signer must differ from fleet role '{role}'"),
            ));
        }
    }
    Ok(release)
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
            || !bounded_utf8_bytes(&run.summary, MAX_REVIEW_SUMMARY_BYTES)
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

/// Sign an exact typed check statement deterministically by deriving the BIP-340
/// auxiliary randomness from a domain-separated digest of the canonical payload.
#[cfg(not(target_arch = "wasm32"))]
pub fn sign_run_deterministic(
    secret_hex: &str,
    request: &Request,
    statement: &Statement,
) -> Result<Vec<u8>, Error> {
    let payload = canonical(statement)?;
    let mut hash = Sha256::new();
    hash.update(b"tixology/check/v1/deterministic-aux\0");
    hash.update(&payload);
    let aux: [u8; 32] = hash.finalize().into();
    sign_with_aux(secret_hex, request, statement, &aux)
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

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewFindingSeverity {
    Blocking,
    Advisory,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewFinding {
    pub severity: ReviewFindingSeverity,
    pub file: String,
    pub line: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_line: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    pub message: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewInvocationMetadata {
    pub plugin_id: String,
    pub plugin_kind: String,
    pub plugin_version: String,
    pub config_digest: String,
    pub harness: String,
    pub harness_version: String,
    pub model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reported_model: Option<String>,
    pub mode: String,
    pub placement: String,
    pub executable: String,
    pub args: Vec<String>,
    pub launch_plan_digest: String,
    pub source_commit: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placement_plugin_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placement_plugin_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placement_config_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placement_endpoint: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewRecord {
    pub schema_version: u8,
    pub project: String,
    pub ticket: String,
    pub revision: i32,
    pub request_id: String,
    pub request_sha256: String,
    pub check_id: String,
    pub run_id: String,
    pub attempt: i32,
    pub repository: String,
    pub pr: i32,
    pub base: String,
    pub head: String,
    pub diff_sha256: String,
    pub prompt_sha256: String,
    pub verdict: Verdict,
    pub summary: String,
    pub blocking: u64,
    pub advisory: u64,
    pub findings: Vec<ReviewFinding>,
    pub invocation: ReviewInvocationMetadata,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewRecordStatement {
    #[serde(rename = "_type")]
    pub statement_type: String,
    #[serde(rename = "predicateType")]
    pub predicate_type: String,
    pub subject: [Subject; 1],
    pub predicate: ReviewRecord,
}

#[derive(Debug)]
pub struct VerifiedReviewRecord<'a> {
    envelope: &'a [u8],
    payload: Vec<u8>,
    statement: ReviewRecordStatement,
    record_sha256: String,
    signer_key: String,
}

impl<'a> VerifiedReviewRecord<'a> {
    pub fn envelope_bytes(&self) -> &'a [u8] {
        self.envelope
    }

    pub fn payload_bytes(&self) -> &[u8] {
        &self.payload
    }

    pub fn record(&self) -> &ReviewRecord {
        &self.statement.predicate
    }

    pub fn record_sha256(&self) -> &str {
        &self.record_sha256
    }

    pub fn signer_key(&self) -> &str {
        &self.signer_key
    }
}

pub fn is_safe_relative_finding_path(path: &str) -> bool {
    if path.is_empty()
        || path.chars().count() > 256
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains('\\')
        || path.chars().any(char::is_control)
    {
        return false;
    }
    path.split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

impl ReviewRecord {
    pub fn canonicalize(&mut self) {
        self.findings.sort();
    }

    pub fn validate(&self) -> Result<(), Error> {
        if self.schema_version != 1
            || self.revision <= 0
            || self.attempt <= 0
            || self.pr <= 0
            || ![
                &self.project,
                &self.ticket,
                &self.request_id,
                &self.check_id,
                &self.run_id,
                &self.repository,
            ]
            .into_iter()
            .all(|v| identifier(v))
            || ![&self.request_sha256, &self.diff_sha256, &self.prompt_sha256]
                .into_iter()
                .all(|v| super::sha256_hex(v))
            || ![&self.base, &self.head]
                .into_iter()
                .all(|v| super::event_hex::<20>(v).is_ok())
            || !bounded_utf8_bytes(&self.summary, MAX_REVIEW_SUMMARY_BYTES)
            || self.summary.chars().any(char::is_control)
            || self.findings.len() > MAX_REVIEW_FINDINGS
        {
            return Err(Error::Statement);
        }
        if canonical(&self.findings)?.len() > MAX_REVIEW_RECORD_FINDINGS_BYTES {
            return Err(Error::Statement);
        }

        let mut blocking_count = 0u64;
        let mut advisory_count = 0u64;
        for finding in &self.findings {
            if !is_safe_relative_finding_path(&finding.file)
                || finding.line == 0
                || finding.end_line.is_some_and(|e| e < finding.line)
                || !bounded_text(&finding.message, 512)
                || finding.message.chars().any(char::is_control)
                || finding.code.as_deref().is_some_and(|c| !identifier(c))
            {
                return Err(Error::Statement);
            }
            match finding.severity {
                ReviewFindingSeverity::Blocking => blocking_count += 1,
                ReviewFindingSeverity::Advisory => advisory_count += 1,
            }
        }
        if !self.findings.windows(2).all(|w| w[0] <= w[1])
            || self.blocking != blocking_count
            || self.advisory != advisory_count
            || (self.verdict == Verdict::Approved && self.blocking > 0)
        {
            return Err(Error::Statement);
        }

        let inv = &self.invocation;
        if inv.plugin_kind != "harness"
            || inv.harness != inv.plugin_id
            || ![
                &inv.plugin_id,
                &inv.plugin_version,
                &inv.harness,
                &inv.harness_version,
                &inv.model,
            ]
            .into_iter()
            .all(|v| identifier(v))
            || !super::sha256_hex(&inv.config_digest)
            || !super::sha256_hex(&inv.launch_plan_digest)
            || super::event_hex::<20>(&inv.source_commit).is_err()
            || inv.source_commit != self.head
            || !matches!(inv.mode.as_str(), "auto" | "manual" | "dry-run")
            || !matches!(
                inv.placement.as_str(),
                "local" | "devcontainer" | "localvm" | "kubernetes" | "gcp"
            )
            || !bounded_text(&inv.executable, 512)
            || inv.executable.contains('\0')
            || inv.executable.chars().any(char::is_control)
            || inv.args.len() > 64
            || inv.args.iter().any(|a| {
                a.chars().count() > 512 || a.contains('\0') || a.chars().any(char::is_control)
            })
            || inv
                .reported_model
                .as_deref()
                .is_some_and(|v| !identifier(v))
            || inv
                .placement_plugin_id
                .as_deref()
                .is_some_and(|v| !identifier(v))
            || inv
                .placement_plugin_version
                .as_deref()
                .is_some_and(|v| !identifier(v))
            || inv
                .placement_config_digest
                .as_deref()
                .is_some_and(|v| !super::sha256_hex(v))
            || inv
                .placement_endpoint
                .as_deref()
                .is_some_and(|v| !bounded_text(v, 512) || v.chars().any(char::is_control))
        {
            return Err(Error::Statement);
        }

        Ok(())
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        canonical(self)
    }

    pub fn digest(&self) -> Result<String, Error> {
        Ok(hex::encode(Sha256::digest(self.canonical_bytes()?)))
    }

    pub fn subject_name(&self) -> String {
        format!("review/{}/{}", self.ticket, self.run_id)
    }
}

/// Sign a canonical, already-sorted `ReviewRecord` deterministically using
/// BIP-340 auxiliary randomness derived from the canonical statement payload.
#[cfg(not(target_arch = "wasm32"))]
pub fn sign_review_record_deterministic(
    secret_hex: &str,
    record: &ReviewRecord,
) -> Result<Vec<u8>, Error> {
    let record_sha256 = record.digest()?;
    let statement = ReviewRecordStatement {
        statement_type: STATEMENT_TYPE.into(),
        predicate_type: REVIEW_RECORD_PREDICATE_TYPE.into(),
        subject: [Subject {
            name: record.subject_name(),
            digest: super::SubjectDigest {
                sha256: record_sha256,
            },
        }],
        predicate: record.clone(),
    };
    let payload = canonical(&statement)?;
    let mut hash = Sha256::new();
    hash.update(b"tixology/review-record/v1/deterministic-aux\0");
    hash.update(&payload);
    let aux: [u8; 32] = hash.finalize().into();
    let key = crate::signing_key(secret_hex).map_err(|_| Error::SecretKey)?;
    let keyid = hex::encode(key.verifying_key().to_bytes());
    super::seal_payload_with_limit(
        &payload,
        &key,
        Some(keyid),
        &aux,
        MAX_REVIEW_RECORD_PAYLOAD_BYTES,
        MAX_REVIEW_RECORD_ENVELOPE_BYTES,
    )
}

/// Verify a signed DSSE `ReviewRecordStatement` against an expected signer
/// x-only public key hex string (works on both native and wasm32).
pub fn verify_review_record<'a>(
    bytes: &'a [u8],
    expected_signer_key: &str,
) -> Result<VerifiedReviewRecord<'a>, Error> {
    if bytes.len() > MAX_REVIEW_RECORD_ENVELOPE_BYTES {
        return Err(Error::Envelope);
    }
    let envelope: super::Envelope = serde_json::from_slice(bytes).map_err(|_| Error::Envelope)?;
    let trusted = super::event_hex::<32>(expected_signer_key).map_err(|_| Error::Scope)?;
    let signature = &envelope.signatures[0];
    let signature_bytes = STANDARD
        .decode(&signature.sig)
        .map_err(|_| Error::Envelope)?;
    if envelope.payload_type != PAYLOAD_TYPE
        || signature.keyid.as_deref() != Some(expected_signer_key)
        || signature_bytes.len() != 64
    {
        return Err(Error::Envelope);
    }
    let payload = STANDARD
        .decode(&envelope.payload)
        .map_err(|_| Error::Envelope)?;
    if payload.len() > MAX_REVIEW_RECORD_PAYLOAD_BYTES {
        return Err(Error::Envelope);
    }
    let key = VerifyingKey::from_bytes(&trusted).map_err(|_| Error::Scope)?;
    super::verify_payload_signature(&payload, &key, &signature_bytes)?;
    let statement: ReviewRecordStatement =
        serde_json::from_slice(&payload).map_err(|_| Error::Statement)?;
    if canonical(&statement)? != payload
        || statement.statement_type != STATEMENT_TYPE
        || statement.predicate_type != REVIEW_RECORD_PREDICATE_TYPE
    {
        return Err(Error::Statement);
    }
    let record_sha256 = statement.predicate.digest()?;
    if statement.subject[0].name != statement.predicate.subject_name()
        || statement.subject[0].digest.sha256 != record_sha256
    {
        return Err(Error::Scope);
    }
    Ok(VerifiedReviewRecord {
        envelope: bytes,
        payload,
        statement,
        record_sha256,
        signer_key: expected_signer_key.to_owned(),
    })
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
