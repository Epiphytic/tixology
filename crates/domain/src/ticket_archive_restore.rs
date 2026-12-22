//! Metadata-only signed operator restore with preflight and commit separated by R2 I/O.

use serde::Deserialize;
use serde_json::json;

use crate::ticket_archive::query;
use crate::ticket_archive_document::{
    ColdTicketDocument, TicketDocument, read_ticket_document, restore_ticket_document,
};
use crate::{Db, Failure, Operation, PoolEvidence, Reply, Request};

pub(super) const MAX_BODY_BYTES: usize = 1024;
const RETENTION: i64 = 30 * 86_400;
const MAX_RECEIPTS: i64 = 4096;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RestoreRequest {
    operation_id: String,
    node_version: i64,
    original_digest: String,
}

pub enum RestorePreparation {
    Replay(Reply),
    Fetch(ColdTicketDocument),
}

fn task_id<'a>(method: &str, route: &'a str) -> Option<&'a str> {
    if method != "POST" {
        return None;
    }
    route
        .strip_prefix("/archive/restore/")
        .filter(|id| !id.is_empty() && !id.contains(['/', '?']))
}

pub fn is_route(method: &str, route: &str) -> bool {
    task_id(method, route).is_some()
}

fn changed() -> Failure {
    Failure::new(409, "archive restore state changed")
}

fn unavailable() -> Failure {
    Failure::new(503, "ticket archive unavailable")
}

fn input(request: &Request) -> Result<(&str, RestoreRequest), Failure> {
    let id = task_id(&request.method, &request.route)
        .ok_or_else(|| Failure::new(404, "route not found"))?;
    crate::validate_id(id)?;
    if request.body.len() > MAX_BODY_BYTES {
        return Err(Failure::new(413, "archive restore body too large"));
    }
    let exact: RestoreRequest = crate::parse_body(&request.body)?;
    crate::validate_id(&exact.operation_id)?;
    if exact.operation_id.len() > 128
        || exact.node_version <= 0
        || exact.original_digest.len() != 64
        || !exact
            .original_digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Failure::bad_request(
            "invalid exact archive restore request",
        ));
    }
    Ok((id, exact))
}

fn authorized<'a>(
    db: &'a dyn Db,
    request: &'a Request,
    project: &'a str,
    evidence: Option<&'a PoolEvidence>,
    credential_expires_at: Option<i64>,
) -> Result<Operation<'a>, Failure> {
    if request.now > request.valid_until
        || credential_expires_at.is_some_and(|expiry| request.now >= expiry)
    {
        return Err(Failure::new(401, "authentication event expired"));
    }
    let mut operation = Operation::new(db, request, project, request.now.saturating_mul(1_000_000));
    operation.evidence = evidence;
    operation.credential_expires_at = credential_expires_at;
    if request.principal.starts_with("pool:") || operation.key_revoked(&request.principal)? {
        return Err(Failure::forbidden());
    }
    operation.project_administrator_grants()?;
    Ok(operation)
}

fn reply(id: &str, exact: &RestoreRequest, restored_at: i64) -> Reply {
    Reply {
        status: 200,
        body: json!({
            "restored":true, "task_id":id, "operation_id":exact.operation_id,
            "node_version":exact.node_version, "original_digest":exact.original_digest,
            "restored_at":restored_at,
        }),
    }
}

/// Resolve an exact restore request under current project authority. This
/// phase is read-only and must precede any storage or key lookup.
pub fn prepare_restore(
    db: &dyn Db,
    request: &Request,
    project: &str,
    evidence: Option<&PoolEvidence>,
    credential_expires_at: Option<i64>,
) -> Result<RestorePreparation, Failure> {
    let (id, exact) = input(request)?;
    authorized(db, request, project, evidence, credential_expires_at)?;
    if let Some(row) = query(
        db,
        "SELECT task_id,node_version,original_digest,restored_at
         FROM ticket_archive_restore_receipts WHERE principal=?1 AND operation_id=?2 AND expires_at>?3",
        &[json!(request.principal), json!(exact.operation_id), json!(request.now)],
    )?.pop() {
        if row["task_id"] != id || row["node_version"] != exact.node_version
            || row["original_digest"] != exact.original_digest
        {
            return Err(changed());
        }
        return Ok(RestorePreparation::Replay(reply(id, &exact, row["restored_at"].as_i64().ok_or_else(changed)?)));
    }
    match read_ticket_document(db, request, project, evidence, id, None)? {
        TicketDocument::Cold(cold)
            if cold.node_version == exact.node_version
                && cold.original_digest == exact.original_digest =>
        {
            Ok(RestorePreparation::Fetch(cold))
        }
        _ => Err(changed()),
    }
}

/// Recheck a restore after authenticated object recovery. The host must use
/// a serialized write transaction and refresh deployment authority first.
/// Abort the entire transaction on error, including ledger and fence changes.
pub fn finish_restore(
    db: &dyn Db,
    request: &Request,
    project: &str,
    evidence: Option<&PoolEvidence>,
    credential_expires_at: Option<i64>,
    expected: &ColdTicketDocument,
    original: Option<&str>,
) -> Result<Reply, Failure> {
    match prepare_restore(db, request, project, evidence, credential_expires_at)? {
        RestorePreparation::Replay(receipt) => return Ok(receipt),
        RestorePreparation::Fetch(current) if current == *expected => {}
        _ => return Err(changed()),
    }
    let original = original.ok_or_else(unavailable)?;
    let (id, exact) = input(request)?;
    let operation = authorized(db, request, project, evidence, credential_expires_at)?;
    operation.consume_event()?;
    restore_ticket_document(db, expected, original)?;
    // The restore trigger pauses preview and advances its generation.
    // Remove in-flight compaction locators without refunding charged usage.
    query(
        db,
        "UPDATE ticket_archive_compaction
         SET paused=1,pending='[]',batch_until=0,
             approved_by=NULL,approved_grants=NULL,approved_at=NULL,approved_until=NULL
         WHERE singleton=1",
        &[],
    )?;
    query(
        db,
        "DELETE FROM ticket_archive_restore_receipts WHERE expires_at<=?1",
        &[json!(request.now)],
    )?;
    let row = query(
        db,
        "INSERT INTO ticket_archive_restore_receipts
          (principal,operation_id,task_id,node_version,original_digest,restored_at,expires_at)
         VALUES (?1,?2,?3,?4,?5,?6,?7) RETURNING sequence",
        &[
            json!(request.principal),
            json!(exact.operation_id),
            json!(id),
            json!(exact.node_version),
            json!(exact.original_digest),
            json!(request.now),
            json!(request.now.saturating_add(RETENTION)),
        ],
    )?
    .pop()
    .ok_or_else(Failure::internal)?;
    let sequence = row["sequence"].as_i64().ok_or_else(Failure::internal)?;
    query(
        db,
        "DELETE FROM ticket_archive_restore_receipts WHERE sequence<=?1",
        &[json!(sequence.saturating_sub(MAX_RECEIPTS))],
    )?;
    Ok(reply(id, &exact, request.now))
}

pub(super) fn restore_without_storage(
    db: &dyn Db,
    request: &Request,
    project: &str,
    evidence: Option<&PoolEvidence>,
    credential_expires_at: Option<i64>,
) -> Result<Reply, Failure> {
    match prepare_restore(db, request, project, evidence, credential_expires_at)? {
        RestorePreparation::Replay(receipt) => Ok(receipt),
        RestorePreparation::Fetch(_) => Err(unavailable()),
    }
}
