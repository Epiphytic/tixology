//! Receipt admission with archive I/O outside the project write transaction.

use serde::Deserialize;
use tixology_identity::evidence::checks::{
    Assignment, Devcontainer, Outcome, Request as CheckRequest, authenticate_run,
};
use tixology_ticket_archive::{
    ObjectReference,
    ci_log::{ManifestReference, RunScope, VerifiedLog},
};

use super::{conflict, document, hex};
use crate::{Db, Failure, Operation, Reply, Request, Value, json};

pub(crate) const MAX_BODY_BYTES: usize = 2 * tixology_identity::evidence::MAX_ENVELOPE_BYTES + 512;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Submission {
    run_id: String,
    archive_key_version: u32,
    envelope: String,
}

#[derive(Debug, Eq, PartialEq)]
pub struct PendingReceipt {
    pub scope: RunScope,
    pub manifest: ManifestReference,
    pub summary_limit: usize,
    false_tail_budget: Option<usize>,
    true_tail_budget: Option<usize>,
    error_tail: Vec<String>,
    truncated: bool,
    outcome: &'static str,
}

pub enum Preparation {
    Replay(Reply),
    Read(Box<PendingReceipt>),
}

pub fn is_route(method: &str, route: &str) -> bool {
    method == "POST" && route == "/ci/receipts"
}

fn unavailable() -> Failure {
    Failure::new(503, "CI archive unavailable")
}

fn bad_receipt() -> Failure {
    Failure::bad_request("invalid CI check receipt")
}

fn number<T: TryFrom<u64>>(value: &Value) -> Result<T, Failure> {
    T::try_from(value.as_u64().ok_or_else(Failure::internal)?).map_err(|_| Failure::internal())
}

fn string(value: &Value) -> Result<&str, Failure> {
    value.as_str().ok_or_else(Failure::internal)
}

fn read_input(request: &Request) -> Result<Submission, Failure> {
    if !is_route(&request.method, &request.route) {
        return Err(crate::forest::not_found());
    }
    if request.body.len() > MAX_BODY_BYTES {
        return Err(Failure::new(413, "CI receipt body too large"));
    }
    let input: Submission = crate::parse_body(&request.body)?;
    if !hex(&input.run_id, 64)
        || input.archive_key_version == 0
        || input.envelope.len() > tixology_identity::evidence::MAX_ENVELOPE_BYTES
    {
        return Err(bad_receipt());
    }
    Ok(input)
}

fn receipt_body(input: &Submission, outcome: &str) -> Reply {
    Reply {
        status: 200,
        body: json!({"run_id": input.run_id, "outcome": outcome}),
    }
}

fn authorized<'a>(
    db: &'a dyn Db,
    request: &'a Request,
    project: &'a str,
    now_micros: i64,
    credential_expires_at: Option<i64>,
) -> Result<Operation<'a>, Failure> {
    if request.now > request.valid_until
        || credential_expires_at.is_some_and(|expiry| request.now >= expiry)
    {
        return Err(Failure::new(401, "authentication event expired"));
    }
    let operation = Operation::new(db, request, project, now_micros);
    if !hex(&request.principal, 64) || operation.key_revoked(&request.principal)? {
        return Err(Failure::forbidden());
    }
    Ok(operation)
}

/// Authenticate and resolve a receipt under current project authority before accessing storage.
pub fn prepare(
    db: &dyn Db,
    request: &Request,
    project: &str,
    now_micros: i64,
    credential_expires_at: Option<i64>,
) -> Result<Preparation, Failure> {
    let operation = authorized(db, request, project, now_micros, credential_expires_at)?;
    operation.prepare_ci_receipt(&read_input(request)?)
}

pub(crate) fn without_storage(operation: &Operation<'_>) -> Result<Reply, Failure> {
    let auth = authorized(
        operation.db,
        operation.req,
        operation.project,
        operation.now_micros,
        operation.credential_expires_at,
    )?;
    match auth.prepare_ci_receipt(&read_input(operation.req)?)? {
        Preparation::Replay(reply) => Ok(reply),
        Preparation::Read(_) => Err(unavailable()),
    }
}

/// Recheck authorization, the assignment and the current request in the same
/// transaction that consumes the signed request and inserts the immutable result.
pub fn admit(
    db: &dyn Db,
    request: &Request,
    project: &str,
    now_micros: i64,
    credential_expires_at: Option<i64>,
    verified: Option<&VerifiedLog>,
) -> Result<Reply, Failure> {
    let input = read_input(request)?;
    let operation = authorized(db, request, project, now_micros, credential_expires_at)?;
    let receipt = match operation.prepare_ci_receipt(&input)? {
        Preparation::Replay(reply) => return Ok(reply),
        Preparation::Read(receipt) => receipt,
    };
    let verified = verified.ok_or_else(unavailable)?;
    let now = u64::try_from(now_micros / 1_000_000).map_err(|_| conflict())?;
    if verified.scope() != &receipt.scope
        || verified.reference() != &receipt.manifest
        || verified.summary_limit() != receipt.summary_limit
        || now >= receipt.scope.retain_until
    {
        return Err(conflict());
    }
    let summary = verified.summary();
    let when_intact = receipt
        .false_tail_budget
        .and_then(|budget| summary.receipt_tail(receipt.summary_limit, budget).ok());
    let tail = match when_intact {
        Some(ref tail) if !tail.truncated => tail.clone(),
        _ => {
            let budget = receipt.true_tail_budget.ok_or_else(bad_receipt)?;
            let tail = summary
                .receipt_tail(receipt.summary_limit, budget)
                .map_err(|_| bad_receipt())?;
            if tail.truncated {
                tail
            } else {
                // JSON true is one byte shorter than false. At that boundary
                // apply the truncation computed with the larger representation.
                when_intact.ok_or_else(bad_receipt)?
            }
        }
    };
    if receipt.error_tail != tail.lines || receipt.truncated != tail.truncated {
        return Err(bad_receipt());
    }
    operation.consume_event()?;
    operation.query(
        "INSERT INTO ticket_ci_receipts(run_id,envelope,archive_name,archive_sha256,archive_key_version,verified_outcome)
         VALUES (?1,?2,?3,?4,?5,?6)",
        &[json!(input.run_id), json!(input.envelope), json!(receipt.manifest.object.key),
          json!(::hex::encode(receipt.manifest.sha256)), json!(input.archive_key_version),
          json!(receipt.outcome)],
    )?;
    operation.query(
        "INSERT INTO build_evidence_log_sizes(run_id,size) VALUES(?1,?2)",
        &[json!(input.run_id), json!(verified.size())],
    )?;
    Ok(receipt_body(&input, receipt.outcome))
}

fn outcome_name(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::Passed => "passed",
        Outcome::Failed => "failed",
        Outcome::Timeout => "timeout",
        Outcome::Cancelled => "cancelled",
        Outcome::InfrastructureError => "infrastructure_error",
    }
}

impl Operation<'_> {
    fn prepare_ci_receipt(&self, input: &Submission) -> Result<Preparation, Failure> {
        let row = self
            .query(
                "SELECT a.document, a.generation, a.expires_at, a.archive_retention_seconds,
                    l.generation AS live_generation, r.request_id,r.check_id,r.attempt,
                    q.task_id,q.document AS request_document,
                    c.envelope, c.verified_outcome, c.archive_key_version
             FROM ticket_ci_assignments a JOIN ticket_ci_listeners l ON l.id=a.listener_id
             JOIN ticket_ci_runs r USING(run_id) JOIN ticket_ci_requests q USING(request_id)
             LEFT JOIN ticket_ci_receipts c USING(run_id)
             WHERE a.run_id=?1 AND l.principal=?2",
                &[json!(input.run_id), json!(self.req.principal)],
            )?
            .pop()
            .ok_or_else(Failure::forbidden)?;
        let assigned = document(&row)?;
        if row["generation"] != row["live_generation"]
            || assigned["listener_principal"] != self.req.principal
        {
            return Err(conflict());
        }
        if self.key_revoked(string(&assigned["issuer_principal"])?)? {
            return Err(Failure::forbidden());
        }
        if let Some(outcome) = row["verified_outcome"].as_str() {
            if row["envelope"] != input.envelope
                || row["archive_key_version"] != input.archive_key_version
            {
                return Err(conflict());
            }
            return Ok(Preparation::Replay(receipt_body(input, outcome)));
        }
        if !row["envelope"].is_null() {
            return Err(conflict());
        }
        let task = string(&row["task_id"])?;
        let request_id = string(&row["request_id"])?;
        self.require_current_ci(task, request_id)?;
        let transition = self
            .ci_attempt(request_id, &input.run_id, None)?
            .ok_or_else(conflict)?;
        if transition["generation"] != row["generation"]
            || !matches!(transition["state"].as_str(), Some("leased" | "running"))
        {
            return Err(conflict());
        }
        let request: CheckRequest = serde_json::from_str(string(&row["request_document"])?)
            .map_err(|_| Failure::internal())?;
        let signed = &assigned["signed"]["assignment"];
        let devcontainer: Devcontainer =
            serde_json::from_value(assigned["devcontainer"].clone()).map_err(|_| conflict())?;
        let assignment = Assignment {
            request: &request,
            check_id: string(&row["check_id"])?,
            request_sha256: string(&signed["request_sha256"])?,
            run_id: &input.run_id,
            attempt: number(&row["attempt"])?,
            listener_key: string(&assigned["listener_principal"])?,
            generation: number(&row["generation"])?,
            image: string(&signed["binding"]["image"])?,
            devcontainer: &devcontainer,
            issued_at_ms: number(&signed["issued_at"])?,
            expires_at_ms: number(&row["expires_at"])?,
            independent_reviewer: assigned["independent_reviewer"] == true,
            error_tail_limit: number(&assigned["error_tail_limit"])?,
        };
        let now_ms = u64::try_from(self.now_micros / 1_000).map_err(|_| conflict())?;
        if !(assignment.issued_at_ms..assignment.expires_at_ms).contains(&now_ms)
            || request.project != self.project
            || request.request_id != request_id
        {
            return Err(conflict());
        }
        let verified = authenticate_run(input.envelope.as_bytes(), &assignment, now_ms)
            .map_err(|_| bad_receipt())?;
        let run = verified.run();
        if transition["state"] == "leased" && run.container != "unstarted" {
            return Err(conflict());
        }
        let retain_until = (assignment.issued_at_ms / 1000)
            .checked_add(number::<u64>(&row["archive_retention_seconds"])?)
            .filter(|expiry| *expiry > now_ms / 1000)
            .ok_or_else(conflict)?;
        if !run
            .archive
            .manifest
            .strip_prefix("v1/")
            .is_some_and(|digest| hex(digest, 64))
        {
            return Err(bad_receipt());
        }
        Ok(Preparation::Read(Box::new(PendingReceipt {
            scope: RunScope {
                project: request.project.clone(),
                ticket: request.ticket.clone(),
                revision: request.revision.try_into().map_err(|_| conflict())?,
                run_id: run.run_id.clone(),
                attempt: run.attempt.try_into().map_err(|_| conflict())?,
                policy: request.policy_sha256.clone(),
                retain_until,
            },
            manifest: ManifestReference {
                object: ObjectReference {
                    key: run.archive.manifest.clone(),
                    key_version: input.archive_key_version,
                },
                sha256: decode_digest(&run.archive.sha256)?,
                complete: run.archive.complete,
            },
            summary_limit: assignment.error_tail_limit,
            false_tail_budget: verified.error_tail_array_budget(false).ok(),
            true_tail_budget: verified.error_tail_array_budget(true).ok(),
            error_tail: run.error_tail.clone(),
            truncated: run.truncated,
            outcome: outcome_name(run.result_code),
        })))
    }
}

fn decode_digest(value: &str) -> Result<[u8; 32], Failure> {
    let mut result = [0; 32];
    ::hex::decode_to_slice(value, &mut result).map_err(|_| bad_receipt())?;
    Ok(result)
}

#[cfg(test)]
mod tests;

pub const MAX_LOG_UPLOAD_BODY: usize = 23_000;

pub fn is_log_route(method: &str, route: &str) -> bool {
    method == "POST" && route == "/ci/log"
}

/// Resolve an upload from the current signed listener lease. The host checks
/// again after archive I/O and before acknowledging durable progress.
pub fn prepare_log_upload(
    db: &dyn Db,
    request: &Request,
    project: &str,
    now_micros: i64,
    credential_expires_at: Option<i64>,
    run: &str,
    generation: u32,
) -> Result<(RunScope, usize), Failure> {
    if request.body.len() > MAX_LOG_UPLOAD_BODY {
        return Err(Failure::new(413, "CI log upload body too large"));
    }
    if !hex(run, 64) || generation == 0 {
        return Err(Failure::bad_request("invalid CI log assignment"));
    }
    let op = authorized(db, request, project, now_micros, credential_expires_at)?;
    let row = op.query(
        "SELECT a.document,a.generation,a.expires_at,a.archive_retention_seconds,
            l.generation AS live_generation,r.attempt,r.request_id,q.task_id,q.document AS request_document
         FROM ticket_ci_assignments a JOIN ticket_ci_listeners l ON l.id=a.listener_id
         JOIN ticket_ci_runs r USING(run_id) JOIN ticket_ci_requests q USING(request_id)
         WHERE a.run_id=?1 AND l.principal=?2 AND a.cancellation_confirmed_at IS NULL",
        &[json!(run), json!(request.principal)],
    )?.pop().ok_or_else(Failure::forbidden)?;
    let assigned = document(&row)?;
    if assigned["listener_principal"] != request.principal
        || op.key_revoked(string(&assigned["issuer_principal"])?)?
    {
        return Err(Failure::forbidden());
    }
    if row["generation"] != generation || row["live_generation"] != generation {
        return Err(conflict());
    }
    let request_id = string(&row["request_id"])?;
    op.require_current_ci(string(&row["task_id"])?, request_id)?;
    let attempt = op.ci_attempt(request_id, run, None)?.ok_or_else(conflict)?;
    if attempt["generation"] != generation
        || !matches!(attempt["state"].as_str(), Some("leased" | "running"))
    {
        return Err(conflict());
    }
    let frozen: CheckRequest =
        serde_json::from_str(string(&row["request_document"])?).map_err(|_| Failure::internal())?;
    let now = u64::try_from(now_micros / 1000).map_err(|_| conflict())?;
    let issued = number::<u64>(&assigned["signed"]["assignment"]["issued_at"])?;
    let expires = number::<u64>(&row["expires_at"])?;
    if !(issued..expires).contains(&now)
        || frozen.project != project
        || frozen.request_id != request_id
    {
        return Err(conflict());
    }
    let retain_until = (issued / 1000)
        .checked_add(number::<u64>(&row["archive_retention_seconds"])?)
        .filter(|expiry| *expiry > now / 1000)
        .ok_or_else(conflict)?;
    Ok((
        RunScope {
            project: frozen.project,
            ticket: frozen.ticket,
            revision: frozen.revision.try_into().map_err(|_| conflict())?,
            run_id: run.into(),
            attempt: number(&row["attempt"])?,
            policy: frozen.policy_sha256,
            retain_until,
        },
        number(&assigned["error_tail_limit"])?,
    ))
}
