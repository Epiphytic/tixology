//! Checkpoint GitHub mirroring in the project transaction. Hosts perform HTTP
//! only after the transaction commits.
use super::{Binding, EVENT_CHARGE, MAX_DELIVERY_EVENT_BYTES, Snapshot};
use crate::mirror_github::{FileChange, Head, commit_request};
use crate::{Db, Failure, Operation, Request};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, Deserialize)]
pub struct Target {
    pub scope: String,
    pub repository: String,
    pub branch: String,
    pub generation: String,
    confirmed_sequence: i64,
    retry_revision: i64,
}

#[derive(Debug)]
pub enum Step {
    Skip,
    Stalled(&'static str),
    Advanced,
    Send { sequence: i64, request: Value },
}

#[derive(Deserialize)]
struct Checkpoint {
    confirmed_sequence: i64,
    confirmed_sha: String,
    intent_message: Option<String>,
    diverged: u8,
    suspect_sha: Option<String>,
}

fn query(db: &dyn Db, sql: &str, args: &[Value]) -> Result<Vec<Value>, Failure> {
    db.query(sql, args).map_err(|_| Failure::internal())
}

pub fn installed(db: &dyn Db) -> Result<bool, Failure> {
    Ok(!query(
        db,
        "SELECT 1 FROM sqlite_schema WHERE name='rdf_mirror_delivery'",
        &[],
    )?
    .is_empty())
}

pub fn retry_installed(db: &dyn Db) -> Result<bool, Failure> {
    Ok(!query(
        db,
        "SELECT 1 FROM sqlite_schema WHERE name='rdf_mirror_retry'",
        &[],
    )?
    .is_empty())
}

/// Discover pending bindings without loading any graph bytes.
pub fn due(db: &dyn Db, now: i64) -> Result<Vec<Target>, Failure> {
    if !retry_installed(db)? {
        return Ok(Vec::new());
    }
    query(
        db,
        "SELECT b.scope,b.repository,b.branch,e.event_id AS generation,
                coalesce(d.confirmed_sequence,-1) AS confirmed_sequence,
                coalesce(r.revision,0) AS retry_revision
         FROM rdf_mirror_bindings b
         JOIN rdf_mirror_events e ON e.scope=b.scope AND e.sequence=0
         LEFT JOIN rdf_mirror_delivery d ON d.scope=b.scope
         LEFT JOIN rdf_mirror_retry r ON r.scope=b.scope
         WHERE coalesce(d.diverged,0)=0 AND b.last_sequence>coalesce(d.confirmed_sequence,-1)
           AND (r.retry_at IS NULL OR r.retry_at<=?1)
         ORDER BY b.scope",
        &[json!(now)],
    )?
    .into_iter()
    .map(|row| serde_json::from_value(row).map_err(|_| Failure::internal()))
    .collect()
}

/// Continue draining only the same binding generation.
pub fn refresh(db: &dyn Db, target: &Target) -> Result<Option<Target>, Failure> {
    query(
        db,
        "SELECT b.scope,b.repository,b.branch,e.event_id AS generation,d.confirmed_sequence,
                coalesce(r.revision,0) AS retry_revision
         FROM rdf_mirror_bindings b
         JOIN rdf_mirror_events e ON e.scope=b.scope AND e.sequence=0
         JOIN rdf_mirror_delivery d ON d.scope=b.scope
         LEFT JOIN rdf_mirror_retry r ON r.scope=b.scope
         WHERE b.scope=?1 AND e.event_id=?2 AND d.diverged=0
           AND b.last_sequence>d.confirmed_sequence AND r.retry_at IS NULL",
        &[json!(target.scope), json!(target.generation)],
    )?
    .pop()
    .map(|row| serde_json::from_value(row).map_err(|_| Failure::internal()))
    .transpose()
}

/// Record a fixed diagnostic for the current attempt. Concurrent success or
/// an operator retry invalidates failure observations from older attempts.
pub fn record_failure(
    db: &dyn Db,
    target: &Target,
    reason: &'static str,
    now: i64,
) -> Result<(), Failure> {
    query(
        db,
        "INSERT INTO rdf_mirror_retry(scope,revision,failures,retry_at,last_error)
         SELECT e.scope,1,1,?5+2,?4
         FROM rdf_mirror_events e
         LEFT JOIN rdf_mirror_delivery d ON d.scope=e.scope
         LEFT JOIN rdf_mirror_retry r ON r.scope=e.scope
         WHERE e.scope=?1 AND e.sequence=0 AND e.event_id=?2
           AND coalesce(d.confirmed_sequence,-1)=?3 AND coalesce(r.revision,0)=?6
         ON CONFLICT(scope) DO UPDATE SET revision=revision+1,
           failures=min(failures+1,9), retry_at=?5+min(2 << failures,300), last_error=?4",
        &[
            json!(target.scope),
            json!(target.generation),
            json!(target.confirmed_sequence),
            json!(reason),
            json!(now),
            json!(target.retry_revision),
        ],
    )?;
    Ok(())
}

pub(crate) fn clear_retry(db: &dyn Db, scope: &str) -> Result<(), Failure> {
    query(
        db,
        "INSERT INTO rdf_mirror_retry(scope,revision,failures) VALUES (?1,1,0)
         ON CONFLICT(scope) DO UPDATE SET revision=revision+1,failures=0,retry_at=NULL,last_error=NULL",
        &[json!(scope)],
    )?;
    Ok(())
}

fn defer(db: &dyn Db, target: &Target, reason: &'static str, now: i64) -> Result<Step, Failure> {
    record_failure(db, target, reason, now)?;
    Ok(Step::Stalled(reason))
}

fn binding(db: &dyn Db, target: &Target) -> Result<Option<Binding>, Failure> {
    query(
        db,
        "SELECT b.* FROM rdf_mirror_bindings b
         JOIN rdf_mirror_events e ON e.scope=b.scope AND e.sequence=0
         WHERE b.scope=?1 AND b.repository=?2 AND b.branch=?3 AND e.event_id=?4",
        &[
            json!(target.scope),
            json!(target.repository),
            json!(target.branch),
            json!(target.generation),
        ],
    )?
    .pop()
    .map(|row| serde_json::from_value(row).map_err(|_| Failure::internal()))
    .transpose()
}

fn checkpoint(db: &dyn Db, scope: &str) -> Result<Option<Checkpoint>, Failure> {
    query(
        db,
        "SELECT * FROM rdf_mirror_delivery WHERE scope=?1",
        &[json!(scope)],
    )?
    .pop()
    .map(|row| serde_json::from_value(row).map_err(|_| Failure::internal()))
    .transpose()
}

/// Check a fresh remote head, recover a lost response, or persist one send intent.
/// Call inside a write transaction after the host refreshes deployment authority.
pub fn prepare(
    db: &dyn Db,
    project: &str,
    target: &Target,
    head: &Head,
    base_sha: &str,
    now: i64,
) -> Result<Step, Failure> {
    let Some(binding) = binding(db, target)? else {
        return Ok(Step::Skip);
    };
    let retry = query(
        db,
        "SELECT revision FROM rdf_mirror_retry WHERE scope=?1",
        &[json!(target.scope)],
    )?;
    if retry
        .first()
        .and_then(|row| row["revision"].as_i64())
        .unwrap_or(0)
        != target.retry_revision
    {
        return Ok(Step::Skip);
    }
    query(
        db,
        "INSERT INTO rdf_mirror_delivery(scope,confirmed_sha) VALUES (?1,?2) ON CONFLICT DO NOTHING",
        &[json!(target.scope), json!(base_sha)],
    )?;
    let state = checkpoint(db, &target.scope)?.ok_or_else(Failure::internal)?;
    let sequence = state.confirmed_sequence + 1;
    if state.diverged == 1
        || state.confirmed_sequence != target.confirmed_sequence
        || sequence > binding.last_sequence
    {
        return Ok(Step::Skip);
    }
    if head.sha != state.confirmed_sha || (sequence == 0 && head.namespace_present) {
        if head.parent.as_deref() == Some(state.confirmed_sha.as_str())
            && state.intent_message.as_deref() == Some(head.message.as_str())
        {
            confirm(db, target, sequence, &head.sha)?;
            return Ok(Step::Advanced);
        }
        let confirmed = state.suspect_sha.as_deref() == Some(head.sha.as_str());
        query(
            db,
            "UPDATE rdf_mirror_delivery SET suspect_sha=?2,diverged=?3 WHERE scope=?1",
            &[
                json!(target.scope),
                json!(head.sha),
                json!(u8::from(confirmed)),
            ],
        )?;
        return Ok(Step::Stalled(if confirmed {
            "confirmed branch divergence"
        } else {
            "unconfirmed branch divergence"
        }));
    }
    if state.suspect_sha.is_some() {
        query(
            db,
            "UPDATE rdf_mirror_delivery SET suspect_sha=NULL WHERE scope=?1",
            &[json!(target.scope)],
        )?;
    }

    let request = Request {
        method: String::new(),
        route: String::new(),
        body: Vec::new(),
        principal: binding.publishing_actor.clone(),
        event_id: String::new(),
        valid_until: now,
        now,
        operator: String::new(),
    };
    let operation = Operation::new(db, &request, project, now.saturating_mul(1_000_000));
    if !operation.mirror_scope_authorized(&binding.publishing_actor, &target.scope)? {
        return defer(db, target, "scope_authority_missing", now);
    }
    let event = query(db,
        "SELECT event_id,operation,accepted_by FROM rdf_mirror_events WHERE scope=?1 AND sequence=?2",
        &[json!(target.scope), json!(sequence)],
    )?.pop().ok_or_else(Failure::internal)?;
    let mut files = Vec::new();
    let mut revisions = Vec::new();
    let mut charge = EVENT_CHARGE;
    for row in query(
        db,
        "SELECT destination,source,version,inline_turtle,staged_version,bytes,withdrawn
         FROM rdf_mirror_snapshots WHERE scope=?1 AND sequence=?2 ORDER BY destination,source",
        &[json!(target.scope), json!(sequence)],
    )? {
        let snapshot: Snapshot = serde_json::from_value(row).map_err(|_| Failure::internal())?;
        charge += snapshot.charge();
        if charge > MAX_DELIVERY_EVENT_BYTES {
            return defer(db, target, "event_limit_exceeded", now);
        }
        let path = source_path(&snapshot);
        let remove = snapshot.withdrawn == 1 || event["operation"] == "delete";
        if remove {
            // Delete only paths that a prior confirmed event added.
            let previous = query(
                db,
                "SELECT s.withdrawn,e.operation FROM rdf_mirror_snapshots s
                 JOIN rdf_mirror_events e USING (scope,sequence)
                 WHERE s.scope=?1 AND s.destination=?2 AND s.source=?3 AND s.sequence<?4
                 ORDER BY s.sequence DESC LIMIT 1",
                &[
                    json!(target.scope),
                    json!(snapshot.destination),
                    json!(snapshot.source),
                    json!(sequence),
                ],
            )?;
            if previous
                .first()
                .is_some_and(|row| row["withdrawn"] == 0 && row["operation"] != "delete")
            {
                files.push(FileChange {
                    path: path.clone(),
                    content: None,
                });
            }
            revisions.push(json!({"path":path,"version":snapshot.version,"operation": if snapshot.withdrawn == 1 {"withdraw"} else {"delete"}}));
            continue;
        }
        let document = if let Some(version) = snapshot.staged_version {
            match operation.load_rdf_publication(&snapshot.destination, &snapshot.source, version) {
                Ok(document) => document,
                Err(_) => return defer(db, target, "snapshot_unavailable", now),
            }
        } else {
            let Some(document) = snapshot.inline_turtle else {
                return defer(db, target, "snapshot_unavailable", now);
            };
            document
        };
        match operation.mirror_snapshot_readable(
            &binding.publishing_actor,
            &snapshot.destination,
            &snapshot.source,
            &document,
        ) {
            Ok(true) => {}
            Ok(false) => return defer(db, target, "snapshot_read_denied", now),
            Err(_) => return defer(db, target, "snapshot_unavailable", now),
        }
        let digest = format!("{:x}", Sha256::digest(document.as_bytes()));
        revisions.push(json!({
            "path":path, "destination":snapshot.destination, "source":snapshot.source,
            "version":snapshot.version, "operation":"upsert", "sha256":digest
        }));
        files.push(FileChange {
            path,
            content: Some(document),
        });
    }

    let receipt = json!({
        "event":event["event_id"], "sequence":sequence, "operation":event["operation"],
        "accepted_by":event["accepted_by"], "revisions":revisions
    });
    let receipt_digest = format!("{:x}", Sha256::digest(receipt.to_string().as_bytes()));
    let message = format!(
        "Tixology RDF mirror {} {receipt_digest}",
        event["event_id"].as_str().ok_or_else(Failure::internal)?
    );
    files.push(FileChange {
        path: "tixology/receipt.json".into(),
        content: Some(format!("{receipt}\n")),
    });
    query(
        db,
        "UPDATE rdf_mirror_delivery SET intent_message=?2 WHERE scope=?1",
        &[json!(target.scope), json!(message)],
    )?;
    Ok(Step::Send {
        sequence,
        request: commit_request(
            &target.repository,
            &target.branch,
            &head.sha,
            &message,
            &files,
        ),
    })
}

fn source_path(snapshot: &Snapshot) -> String {
    let identity = json!([snapshot.destination, snapshot.source]);
    let digest = format!("{:x}", Sha256::digest(identity.to_string().as_bytes()));
    format!("tixology/sources/{digest}.ttl")
}

/// Record a valid remote commit. Repeated confirmations and stale generations
/// have no effect. Hosts run this inside a new write transaction.
pub fn confirm(db: &dyn Db, target: &Target, sequence: i64, sha: &str) -> Result<(), Failure> {
    if binding(db, target)?.is_none() {
        return Ok(());
    }
    let changed = query(
        db,
        "UPDATE rdf_mirror_delivery SET confirmed_sequence=?2,confirmed_sha=?3,intent_message=NULL,suspect_sha=NULL
         WHERE scope=?1 AND confirmed_sequence=?2-1 AND intent_message IS NOT NULL
         RETURNING confirmed_sequence",
        &[json!(target.scope), json!(sequence), json!(sha)],
    )?;
    if changed.is_empty() {
        return Ok(());
    }
    clear_retry(db, &target.scope)?;

    let args = &[json!(target.scope), json!(sequence), json!(EVENT_CHARGE)];
    // Keep the newest presence marker while its file is in the confirmed
    // tree. Release older markers and the bytes pinned for this event.
    let released = query(db,
        "SELECT coalesce(sum(CASE WHEN s.sequence=?2 THEN s.bytes ELSE 0 END +
                    CASE WHEN s.sequence<?2 OR s.withdrawn=1 OR e.operation='delete'
                         THEN length(CAST(s.destination AS BLOB)) + length(CAST(s.source AS BLOB)) + ?3
                         ELSE 0 END),0) AS charge
         FROM rdf_mirror_snapshots s JOIN rdf_mirror_events e USING(scope,sequence)
         WHERE s.scope=?1 AND s.sequence<=?2 AND EXISTS (
             SELECT 1 FROM rdf_mirror_snapshots current WHERE current.scope=s.scope AND current.sequence=?2
             AND current.destination=s.destination AND current.source=s.source)",
        args,
    )?.first().and_then(|row| row["charge"].as_i64()).ok_or_else(Failure::internal)?;
    let args = &args[..2];
    query(
        db,
        "UPDATE rdf_mirror_bindings SET used_bytes=used_bytes-?2 WHERE scope=?1",
        &[json!(target.scope), json!(released + EVENT_CHARGE)],
    )?;
    query(
        db,
        "DELETE FROM rdf_mirror_snapshots AS old WHERE scope=?1 AND sequence<?2
         AND EXISTS (SELECT 1 FROM rdf_mirror_snapshots AS current
                     WHERE current.scope=old.scope AND current.sequence=?2
                     AND current.destination=old.destination AND current.source=old.source)",
        args,
    )?;
    query(
        db,
        "DELETE FROM rdf_mirror_snapshots WHERE scope=?1 AND sequence=?2 AND
         (withdrawn=1 OR EXISTS (SELECT 1 FROM rdf_mirror_events e
                                WHERE e.scope=?1 AND e.sequence=?2 AND e.operation='delete'))",
        args,
    )?;
    query(
        db,
        "UPDATE rdf_mirror_snapshots SET inline_turtle=NULL,staged_version=NULL,bytes=0
         WHERE scope=?1 AND sequence=?2",
        args,
    )?;
    query(db,
        "DELETE FROM rdf_mirror_events AS e WHERE scope=?1 AND sequence>0 AND sequence<=?2
         AND NOT EXISTS (SELECT 1 FROM rdf_mirror_snapshots s WHERE s.scope=e.scope AND s.sequence=e.sequence)",
        args,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests;
