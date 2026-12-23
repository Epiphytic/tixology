//! Signed, local-only transcription coordination. Jobs never hold media or text.
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    Failure, Operation, Reply,
    authority::{READ, WRITE},
    workspace_artifacts as artifacts,
};

const ATTEMPTS: i64 = 3;
const MAX_TRANSCRIPT: usize = 128 * 1024;
const MAX_SOURCE: u64 = 8 * 1024 * 1024;

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Policy {
    enabled: bool,
    engine_digest: String,
    max_seconds: u64,
    max_bytes: u64,
    lease_seconds: i64,
}

#[derive(Deserialize)]
struct Consent {
    revision: i64,
    allowed: bool,
}

#[derive(Clone, Deserialize, Serialize)]
struct Job {
    id: String,
    transcript_id: String,
    source_id: String,
    source_digest: String,
    requester: String,
    consent_revision: i64,
    config_digest: String,
    engine_digest: String,
    language: String,
    state: String,
    generation: i64,
    lease_until: Option<i64>,
    attempts: i64,
    reserved_seconds: u64,
    reserved_bytes: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    source_id: String,
    language: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Proof {
    pub job: String,
    pub generation: i64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Segment {
    start_ms: u64,
    end_ms: u64,
    text: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Output {
    segments: Vec<Segment>,
}

pub(super) struct Publication {
    pub job: String,
    pub generation: i64,
    pub source_id: String,
    pub source_digest: String,
    pub retention: String,
    pub options: crate::workspace_media::Options,
    pub media: String,
    pub bytes: Vec<u8>,
}

fn missing() -> Failure {
    Failure::new(404, "transcription job not found")
}

fn conflict(message: &str) -> Failure {
    Failure::new(409, message)
}

fn decode<T: serde::de::DeserializeOwned>(row: Value) -> Result<T, Failure> {
    serde_json::from_value(row).map_err(|_| Failure::internal())
}

fn encoded(value: &impl Serialize) -> Result<Vec<u8>, Failure> {
    serde_json::to_vec(value).map_err(|_| Failure::internal())
}

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn hex_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f'))
}

fn language(value: &str) -> bool {
    // Common BCP47 language, optional script, region and variants. No
    // private-use or extension subtags are used for routing an adapter.
    let mut parts = value.split('-');
    let Some(language) = parts.next() else {
        return false;
    };
    if !(2..=8).contains(&language.len())
        || !language.bytes().all(|c| c.is_ascii_alphabetic())
        || value.len() > 35
    {
        return false;
    }
    let mut parts = parts.peekable();
    if parts
        .peek()
        .is_some_and(|v| v.len() == 4 && v.bytes().all(|b| b.is_ascii_alphabetic()))
    {
        parts.next();
    }
    if parts.peek().is_some_and(|v| {
        (v.len() == 2 && v.bytes().all(|b| b.is_ascii_alphabetic()))
            || (v.len() == 3 && v.bytes().all(|b| b.is_ascii_digit()))
    }) {
        parts.next();
    }
    let mut variants = std::collections::BTreeSet::new();
    parts.all(|part| {
        ((5..=8).contains(&part.len()) || part.len() == 4 && part.as_bytes()[0].is_ascii_digit())
            && part.bytes().all(|b| b.is_ascii_alphanumeric())
            && variants.insert(part.to_ascii_lowercase())
    })
}

fn policy(op: &Operation<'_>) -> Result<Option<(Policy, String)>, Failure> {
    let rows = op.query(
        "SELECT enabled,engine_digest,max_seconds,max_bytes,lease_seconds,revision
         FROM workspace_transcription_policy WHERE singleton=1",
        &[],
    )?;
    let Some(mut row) = rows.into_iter().next() else {
        return Ok(None);
    };
    let revision = row
        .as_object_mut()
        .ok_or_else(Failure::internal)?
        .remove("revision")
        .ok_or_else(Failure::internal)?;
    row["enabled"] = json!(row["enabled"].as_i64() == Some(1));
    let policy: Policy = decode(row)?;
    let sha = digest(&encoded(&(revision, &policy))?);
    Ok(Some((policy, sha)))
}

fn active_policy(op: &Operation<'_>) -> Result<(Policy, String), Failure> {
    policy(op)?
        .filter(|(policy, _)| policy.enabled)
        .ok_or_else(|| Failure::new(503, "local transcription is disabled"))
}

fn configure(op: &Operation<'_>) -> Result<Value, Failure> {
    op.require_project_administrator()?;
    let policy: Policy = op.parse()?;
    if !hex_digest(&policy.engine_digest)
        || !(1..=86_400).contains(&policy.max_seconds)
        || !(1..=1_073_741_824).contains(&policy.max_bytes)
        || !(1..=1800).contains(&policy.lease_seconds)
    {
        return Err(Failure::bad_request("invalid local transcription policy"));
    }
    op.query(
        "INSERT INTO workspace_transcription_policy VALUES (1,1,?1,?2,?3,?4,?5)
         ON CONFLICT(singleton) DO UPDATE SET revision=revision+1, enabled=excluded.enabled,
         engine_digest=excluded.engine_digest, max_seconds=excluded.max_seconds,
         max_bytes=excluded.max_bytes, lease_seconds=excluded.lease_seconds
         WHERE enabled<>excluded.enabled OR engine_digest<>excluded.engine_digest
         OR max_seconds<>excluded.max_seconds OR max_bytes<>excluded.max_bytes OR lease_seconds<>excluded.lease_seconds",
        &[json!(u8::from(policy.enabled)), json!(policy.engine_digest), json!(policy.max_seconds),
            json!(policy.max_bytes), json!(policy.lease_seconds)],
    )?;
    Ok(json!(policy))
}

fn consent(
    op: &Operation<'_>,
    source_id: &str,
    source_digest: &str,
    owner: &str,
) -> Result<Option<Consent>, Failure> {
    op.query(
        "SELECT revision,allowed!=0 AS allowed FROM workspace_transcription_consent
         WHERE source_id=?1 AND source_digest=?2 AND owner=?3",
        &[json!(source_id), json!(source_digest), json!(owner)],
    )?
    .into_iter()
    .next()
    .map(|mut row| {
        row["allowed"] = json!(row["allowed"].as_i64() == Some(1));
        decode(row)
    })
    .transpose()
}

fn set_consent(op: &Operation<'_>, source_id: &str) -> Result<Value, Failure> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        allow: bool,
    }
    let input: Input = op.parse()?;
    if input.allow {
        artifacts::authorize(op, WRITE)?;
    }
    let source = artifacts::transcription_source(op, source_id)?;
    if source.owner != op.req.principal {
        return Err(missing());
    }
    if input.allow {
        active_policy(op)?;
        artifacts::transcription_source_access(op, source_id)?;
    }
    op.query(
        "INSERT INTO workspace_transcription_consent VALUES (?1,?2,?3,1,?4)
         ON CONFLICT(source_id) DO UPDATE SET revision=revision+1, allowed=excluded.allowed
         WHERE allowed<>excluded.allowed AND owner=excluded.owner AND source_digest=excluded.source_digest",
        &[json!(source_id), json!(source.sha256), json!(source.owner), json!(u8::from(input.allow))],
    )?;
    let current =
        consent(op, source_id, &source.sha256, &source.owner)?.ok_or_else(Failure::internal)?;
    Ok(json!({"allow": current.allowed, "revision": current.revision}))
}

fn active_consent(
    op: &Operation<'_>,
    source_id: &str,
    source: &artifacts::TranscriptionSource,
) -> Result<Consent, Failure> {
    consent(op, source_id, &source.sha256, &source.owner)?
        .filter(|state| state.allowed)
        .ok_or_else(Failure::forbidden)
}

fn lookup(op: &Operation<'_>, id: &str) -> Result<Option<Job>, Failure> {
    op.query(
        "SELECT * FROM workspace_transcription_jobs WHERE id=?1",
        &[json!(id)],
    )?
    .into_iter()
    .next()
    .map(decode)
    .transpose()
}

fn owned(op: &Operation<'_>, id: &str) -> Result<Job, Failure> {
    let job = lookup(op, id)?
        .filter(|job| job.requester == op.req.principal)
        .ok_or_else(missing)?;
    crate::workspace_retirement::guard(op.db, &job.source_id, op.req.now)?;
    Ok(job)
}

fn job_json(job: &Job) -> Value {
    json!(job)
}

fn current(
    op: &Operation<'_>,
    job: &Job,
) -> Result<(Policy, String, artifacts::TranscriptionSource), Failure> {
    let (policy, config) = active_policy(op)?;
    let source = artifacts::transcription_source_access(op, &job.source_id)?;
    if policy.engine_digest != job.engine_digest
        || source.sha256 != job.source_digest
        || source.owner != job.requester
        || active_consent(op, &job.source_id, &source)?.revision != job.consent_revision
    {
        return Err(conflict("transcription authority changed"));
    }
    Ok((policy, config, source))
}

fn check(
    op: &Operation<'_>,
    job: &Job,
) -> Result<(Policy, artifacts::TranscriptionSource), Failure> {
    let (policy, config, source) = current(op, job)?;
    if config != job.config_digest {
        return Err(conflict("transcription attempt configuration changed"));
    }
    Ok((policy, source))
}

fn start(op: &Operation<'_>) -> Result<Value, Failure> {
    let input: Start = op.parse()?;
    let (policy, config) = active_policy(op)?;
    if !language(&input.language) {
        return Err(Failure::bad_request("invalid transcription language"));
    }
    let source = artifacts::transcription_source_access(op, &input.source_id)?;
    if source.owner != op.req.principal {
        return Err(missing());
    }
    let consent = active_consent(op, &input.source_id, &source)?;
    let language = input.language.to_ascii_lowercase();
    let key = digest(&encoded(&(
        &input.source_id,
        &source.sha256,
        &policy.engine_digest,
        consent.revision,
        &language,
    ))?);
    let id = &key[..32];
    if let Some(existing) = lookup(op, id)? {
        return Ok(status(op, &existing));
    }
    let seconds = source.duration_ms.div_ceil(1000);
    reserve_budget(op, &policy, &config, id, seconds, source.size)?;
    let mut transcript = [0; 16];
    getrandom::fill(&mut transcript).map_err(|_| Failure::internal())?;
    let transcript = hex::encode(transcript);
    if artifacts::lookup(op, &transcript)?.is_some()
        || crate::workspace_uploads::claimed(op.db, &transcript)?
    {
        return Err(conflict("transcript identifier already reserved"));
    }
    op.query(
        "INSERT INTO workspace_transcription_jobs VALUES
         (?1,?2,?3,?4,?5,?6,?7,?8,?9,'queued',0,NULL,0,?10,?11)",
        &[
            json!(id),
            json!(transcript),
            json!(input.source_id),
            json!(source.sha256),
            json!(source.owner),
            json!(consent.revision),
            json!(config),
            json!(policy.engine_digest),
            json!(language),
            json!(seconds),
            json!(source.size),
        ],
    )?;
    Ok(job_json(&owned(op, id)?))
}

fn reserve_budget(
    op: &Operation<'_>,
    policy: &Policy,
    config: &str,
    job: &str,
    seconds: u64,
    bytes: u64,
) -> Result<(), Failure> {
    if bytes > MAX_SOURCE || seconds > policy.max_seconds || bytes > policy.max_bytes {
        return Err(Failure::new(
            413,
            "transcription source exceeds policy limits",
        ));
    }
    op.query(
        "UPDATE workspace_transcription_jobs SET state='failed', lease_until=NULL
         WHERE state='running' AND attempts>=?1 AND lease_until<=?2",
        &[json!(ATTEMPTS), json!(op.req.now)],
    )?;
    let totals = op.query(
        "SELECT COALESCE(SUM(reserved_seconds),0) AS seconds, COALESCE(SUM(reserved_bytes),0) AS bytes
         FROM workspace_transcription_jobs j
         WHERE j.id<>?3 AND (j.state='published' OR (j.config_digest=?1 AND j.state IN ('queued','running','retry')
            AND (j.attempts<3 OR j.lease_until>?2)
            AND EXISTS (SELECT 1 FROM workspace_transcription_consent c WHERE c.source_id=j.source_id
               AND c.revision=j.consent_revision AND c.allowed=1)))",
        &[json!(config), json!(op.req.now), json!(job)],
    )?;
    let totals = totals.first().ok_or_else(Failure::internal)?;
    if totals["seconds"].as_u64().ok_or_else(Failure::internal)? + seconds > policy.max_seconds
        || totals["bytes"].as_u64().ok_or_else(Failure::internal)? + bytes > policy.max_bytes
    {
        return Err(Failure::new(429, "transcription budget exhausted"));
    }
    Ok(())
}

fn exhausted(op: &Operation<'_>, job: &Job) -> bool {
    job.state == "running"
        && job.attempts >= ATTEMPTS
        && job.lease_until.is_some_and(|until| until <= op.req.now)
}

fn status(op: &Operation<'_>, job: &Job) -> Value {
    let mut status = job_json(job);
    if exhausted(op, job) {
        status["state"] = json!("failed");
        status["lease_until"] = Value::Null;
    }
    status
}

fn restart(op: &Operation<'_>, job: &Job) -> Result<Value, Failure> {
    let (policy, config, _) = current(op, job)?;
    if job.state == "published"
        || !matches!(job.state.as_str(), "failed" | "cancelled")
            && !exhausted(op, job)
            && job.config_digest == config
    {
        return Err(conflict("transcription job is not restartable"));
    }
    reserve_budget(
        op,
        &policy,
        &config,
        &job.id,
        job.reserved_seconds,
        job.reserved_bytes,
    )?;
    op.query(
        "UPDATE workspace_transcription_jobs SET state='queued', generation=generation+1,
         attempts=0, lease_until=NULL, config_digest=?2 WHERE id=?1",
        &[json!(job.id), json!(config)],
    )?;
    Ok(job_json(&owned(op, &job.id)?))
}

fn claim(op: &Operation<'_>, job: &Job) -> Result<Value, Failure> {
    let (policy, source) = check(op, job)?;
    let eligible = matches!(job.state.as_str(), "queued" | "retry")
        || job.state == "running" && job.lease_until.is_some_and(|until| until <= op.req.now);
    if !eligible || job.attempts >= ATTEMPTS {
        return Err(conflict("transcription attempt unavailable"));
    }
    op.query(
        "UPDATE workspace_transcription_jobs SET state='running', generation=generation+1,
         attempts=attempts+1, lease_until=?2 WHERE id=?1",
        &[json!(job.id), json!(op.req.now + policy.lease_seconds)],
    )?;
    let mut result = job_json(&owned(op, &job.id)?);
    result["source"] = json!({"id":job.source_id,"sha256":job.source_digest,"size":source.size,
        "duration_ms":source.duration_ms,"media_type":source.format,"streamed":source.streamed});
    Ok(result)
}

fn leased(job: &Job, generation: i64, now: i64) -> bool {
    job.state == "running"
        && generation == job.generation
        && job.lease_until.is_some_and(|until| until > now)
}

fn fail(op: &Operation<'_>, job: &Job) -> Result<Value, Failure> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        generation: i64,
    }
    let input: Input = op.parse()?;
    check(op, job)?;
    if !leased(job, input.generation, op.req.now) {
        return Err(conflict("transcription attempt changed"));
    }
    let state = if job.attempts >= ATTEMPTS {
        "failed"
    } else {
        "retry"
    };
    op.query(
        "UPDATE workspace_transcription_jobs SET state=?2,lease_until=NULL WHERE id=?1",
        &[json!(job.id), json!(state)],
    )?;
    Ok(job_json(&owned(op, &job.id)?))
}

fn cancel(op: &Operation<'_>, job: &Job) -> Result<Value, Failure> {
    if job.state == "published" {
        return Err(conflict("transcript has already been published"));
    }
    op.query(
        "UPDATE workspace_transcription_jobs SET state='cancelled',lease_until=NULL,generation=generation+1
         WHERE id=?1 AND state<>'cancelled'", &[json!(job.id)]
    )?;
    Ok(job_json(&owned(op, &job.id)?))
}

pub(super) fn dispatch(op: &Operation<'_>, parts: &[&str]) -> Option<Result<Reply, Failure>> {
    let method = op.req.method.as_str();
    if op.req.route.contains('?') {
        return None;
    }
    let result = match (method, parts) {
        ("PUT", ["transcription", "policy"]) => configure(op),
        ("GET", ["transcription", "policy"]) => artifacts::authorize(op, READ).and_then(|()| {
            Ok(policy(op)?.map_or(json!({"enabled":false}), |(policy, _)| json!(policy)))
        }),
        ("PUT", ["artifacts", source, "transcription-consent"]) => set_consent(op, source),
        ("POST", ["transcription", "jobs"]) => {
            artifacts::authorize(op, WRITE).and_then(|()| start(op))
        }
        ("GET", ["transcription", "jobs", id]) => artifacts::authorize(op, READ)
            .and_then(|()| owned(op, id))
            .map(|job| status(op, &job)),
        (
            "POST",
            [
                "transcription",
                "jobs",
                id,
                action @ ("claim" | "fail" | "cancel" | "check" | "restart"),
            ],
        ) => artifacts::authorize(op, WRITE)
            .and_then(|()| owned(op, id))
            .and_then(|job| match *action {
                "claim" => claim(op, &job),
                "fail" => fail(op, &job),
                "restart" => restart(op, &job),
                "check" => {
                    #[derive(Deserialize)]
                    #[serde(deny_unknown_fields)]
                    struct Input {
                        generation: i64,
                    }
                    let input: Input = op.parse()?;
                    check(op, &job)?;
                    if !leased(&job, input.generation, op.req.now) {
                        return Err(conflict("transcription attempt changed"));
                    }
                    Ok(job_json(&job))
                }
                _ => cancel(op, &job),
            }),
        _ => return None,
    };
    Some(result.map(|body| Reply { status: 200, body }))
}

pub(super) fn reserved(op: &Operation<'_>, artifact: &str) -> Result<bool, Failure> {
    Ok(!op
        .query(
            "SELECT id FROM workspace_transcription_jobs WHERE transcript_id=?1",
            &[json!(artifact)],
        )?
        .is_empty())
}

pub(super) fn prepare_publication(
    op: &Operation<'_>,
    id: &str,
    proof: &Proof,
    bytes: &[u8],
) -> Result<Publication, Failure> {
    let job = owned(op, &proof.job)?;
    let (_, source) = check(op, &job)?;
    if id != job.transcript_id
        || !(leased(&job, proof.generation, op.req.now)
            || job.state == "published" && proof.generation == job.generation)
    {
        return Err(conflict("transcription attempt changed"));
    }
    if bytes.len() > MAX_TRANSCRIPT {
        return Err(Failure::new(413, "transcript exceeds byte limit"));
    }
    let output: Output = serde_json::from_slice(bytes)
        .map_err(|_| Failure::bad_request("invalid transcript segments"))?;
    if output.segments.is_empty() || output.segments.len() > 1000 {
        return Err(Failure::bad_request("invalid transcript segment count"));
    }
    let mut end = 0;
    for segment in &output.segments {
        if segment.start_ms < end
            || segment.end_ms <= segment.start_ms
            || segment.end_ms > source.duration_ms
            || segment.text.trim().is_empty()
            || segment.text.len() > 4096
            || segment
                .text
                .chars()
                .any(|ch| ch.is_control() && ch != '\n' && ch != '\t')
        {
            return Err(Failure::bad_request("invalid transcript segment"));
        }
        end = segment.end_ms;
    }
    let json = encoded(&json!({
        "version":1,"source":{"id":job.source_id,"sha256":job.source_digest},
        "provenance":"local-transcription","engine_digest":job.engine_digest,
        "language":job.language,"segments":output.segments,
    }))?;
    if json.len() > MAX_TRANSCRIPT {
        return Err(Failure::new(413, "transcript exceeds byte limit"));
    }
    let mut options = source.options;
    options.capture_time = false;
    let media = serde_json::to_string(&json!({"format":"transcript","sensitive":source.sensitive}))
        .map_err(|_| Failure::internal())?;
    Ok(Publication {
        job: job.id,
        generation: job.generation,
        source_id: job.source_id,
        source_digest: job.source_digest,
        retention: source.retention,
        options,
        media,
        bytes: json,
    })
}

pub(super) fn publication_current(
    op: &Operation<'_>,
    id: &str,
    proof: &Proof,
) -> Result<(), Failure> {
    let job = owned(op, &proof.job)?;
    check(op, &job)?;
    if id != job.transcript_id || !leased(&job, proof.generation, op.req.now) {
        return Err(conflict("transcription attempt changed"));
    }
    Ok(())
}

pub(super) fn authorize_read(op: &Operation<'_>, job: &str, artifact: &str) -> Result<(), Failure> {
    let job = lookup(op, job)?
        .filter(|job| job.state == "published" && job.transcript_id == artifact)
        .ok_or_else(missing)?;
    current(op, &job).map(|_| ()).map_err(|error| {
        if error.status == 500 {
            error
        } else {
            missing()
        }
    })
}
