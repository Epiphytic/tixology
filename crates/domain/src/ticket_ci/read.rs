//! Resolve retained CI log pointers under the ticket reader's current scope.
use base64::{Engine, engine::general_purpose::STANDARD};
use tixology_identity::evidence::checks::Statement;
use tixology_ticket_archive::{
    ObjectReference,
    ci_log::{MAX_CHUNKS, ManifestReference, RunScope},
};

use super::{document, page};
use crate::{
    Db, Failure, Operation, Request,
    authority::READ,
    forest::{not_found, tree},
    json,
};

pub const MAX_PAGE: usize = 4;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LogPage {
    pub scope: RunScope,
    pub manifest: ManifestReference,
    pub effective_deadline: u64,
    pub offset: usize,
    pub limit: usize,
}

fn route<'a>(method: &str, route: &'a str) -> Option<(&'a str, &'a str, &'a str)> {
    if method != "GET" {
        return None;
    }
    let path = route.split_once('?').map_or(route, |(path, _)| path);
    let parts: Vec<_> = path.split('/').collect();
    match parts.as_slice() {
        [
            "",
            "tasks",
            task,
            "ci",
            "requests",
            request,
            "runs",
            run,
            "logs",
        ] if !task.is_empty() && !request.is_empty() && !run.is_empty() => {
            Some((task, request, run))
        }
        _ => None,
    }
}

pub fn is_route(method: &str, uri: &str) -> bool {
    route(method, uri).is_some()
}

pub fn unavailable() -> Failure {
    Failure::new(503, "CI archive unavailable")
}

pub fn prepare(
    db: &dyn Db,
    request: &Request,
    project: &str,
    now_micros: i64,
    credential_expires_at: Option<i64>,
) -> Result<LogPage, Failure> {
    if request.now > request.valid_until
        || credential_expires_at.is_some_and(|expiry| request.now >= expiry)
    {
        return Err(Failure::new(401, "authentication event expired"));
    }
    let op = Operation::new(db, request, project, now_micros);
    if request.principal.starts_with("pool:") || op.key_revoked(&request.principal)? {
        return Err(Failure::forbidden());
    }
    let (task, request_id, run) = route(&request.method, &request.route).ok_or_else(not_found)?;
    let node = op.load_node(task)?;
    if tree(&node.path) != "task" || !op.permitted("task", &node.path, READ)? {
        return Err(not_found());
    }
    let (offset, limit) = page(&request.route, MAX_PAGE as i64, MAX_PAGE as i64)?;
    let offset =
        usize::try_from(offset).map_err(|_| Failure::bad_request("invalid CI log cursor"))?;
    if offset > MAX_CHUNKS {
        return Err(Failure::bad_request("invalid CI log cursor"));
    }
    // The receipt was authenticated before insertion and the database makes it
    // immutable. No current listener lease is needed to read historical evidence.
    let row = op
        .query(
            "SELECT c.envelope,c.archive_name,c.archive_sha256,c.archive_key_version,
                a.document,a.archive_retention_seconds,r.attempt
         FROM ticket_ci_receipts c JOIN ticket_ci_runs r USING(run_id)
         JOIN ticket_ci_requests q USING(request_id)
         JOIN ticket_ci_assignments a USING(run_id)
         WHERE q.task_id=?1 AND q.request_id=?2 AND r.run_id=?3
           AND c.verified_outcome IS NOT NULL",
            &[json!(task), json!(request_id), json!(run)],
        )?
        .pop()
        .ok_or_else(not_found)?;
    let assignment = document(&row)?;
    let issued = assignment["signed"]["assignment"]["issued_at"]
        .as_u64()
        .ok_or_else(unavailable)?;
    let retention = row["archive_retention_seconds"]
        .as_u64()
        .ok_or_else(unavailable)?;
    let retain_until = (issued / 1000)
        .checked_add(retention)
        .ok_or_else(unavailable)?;
    let effective_deadline = crate::build_evidence::log_deadline(&op, run, retain_until)?;
    if effective_deadline <= u64::try_from(request.now).map_err(|_| unavailable())? {
        return Err(unavailable());
    }
    let env: serde_json::Value =
        serde_json::from_str(row["envelope"].as_str().ok_or_else(unavailable)?)
            .map_err(|_| unavailable())?;
    let payload = STANDARD
        .decode(env["payload"].as_str().ok_or_else(unavailable)?)
        .map_err(|_| unavailable())?;
    let statement: Statement = serde_json::from_slice(&payload).map_err(|_| unavailable())?;
    let run_doc = statement.predicate;
    let archive = run_doc.archive;
    if run_doc.project != project
        || run_doc.ticket != task
        || run_doc.request_id != request_id
        || run_doc.run_id != run
        || row["attempt"] != run_doc.attempt
        || row["archive_name"] != archive.manifest
        || row["archive_sha256"] != archive.sha256
    {
        return Err(unavailable());
    }
    let mut sha256 = [0; 32];
    hex::decode_to_slice(archive.sha256, &mut sha256).map_err(|_| unavailable())?;
    let version = row["archive_key_version"]
        .as_u64()
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(unavailable)?;
    Ok(LogPage {
        scope: RunScope {
            project: project.into(),
            ticket: task.into(),
            run_id: run.into(),
            revision: run_doc.revision.try_into().map_err(|_| unavailable())?,
            attempt: run_doc.attempt.try_into().map_err(|_| unavailable())?,
            policy: run_doc.policy_sha256,
            retain_until,
        },
        manifest: ManifestReference {
            object: ObjectReference {
                key: archive.manifest,
                key_version: version,
            },
            sha256,
            complete: archive.complete,
        },
        effective_deadline,
        offset,
        limit: limit as usize,
    })
}

/// Encode an authenticated page identically on each archive backend.
pub async fn read(
    store: &impl tixology_ticket_archive::ci_log::LogStore,
    keys: &tixology_ticket_archive::ArchiveKeyRing,
    page: &LogPage,
    now: u64,
) -> Result<serde_json::Value, Failure> {
    use tixology_ticket_archive::ci_log::{Stream, read_log_page_until};
    let mut chunks = Vec::with_capacity(page.limit);
    let next = read_log_page_until(
        store, keys, &page.scope, &page.manifest, now, page.effective_deadline,
        page.offset..page.offset + page.limit, |_| true,
        |stream, bytes| {
            let stream = match stream {
                Stream::Stdout => "stdout",
                Stream::Stderr => "stderr",
                Stream::Tool => "tool",
                Stream::Diagnostic => "diagnostic",
            };
            chunks.push(json!({"position":page.offset + chunks.len(),"stream":stream,"data":STANDARD.encode(bytes)}));
            Ok(())
        },
    ).await.map_err(|_| unavailable())?;
    Ok(json!({"chunks":chunks,"next_cursor":next,"complete":page.manifest.complete}))
}
