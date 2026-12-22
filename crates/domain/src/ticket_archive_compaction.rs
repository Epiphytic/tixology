//! Unattended archive reservations. Hosts own serialized transactions and R2 I/O.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::ticket_archive::{Policy, approved, archive_retained, query, state};
use crate::ticket_archive_document::{
    ColdTicketDocument, compact_ticket_document, project, ticket_document_digest,
};
use crate::{Db, Failure};

const DAY: i64 = 86_400;
const MAX_BATCH_ITEMS: i64 = 4;
const MAX_BATCH_BYTES: i64 = 2 * 1024 * 1024;
const MAX_DAILY_ITEMS: i64 = 64;
const MAX_DAILY_BYTES: i64 = 32 * 1024 * 1024;
const MAX_DOCUMENT_BYTES: i64 = 1024 * 1024;
const BATCH_LIFETIME: i64 = 120;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    max_batch_items: i64,
    max_batch_bytes: i64,
    max_daily_items: i64,
    max_daily_bytes: i64,
    #[serde(default)]
    baseline_unread: bool,
}

impl Settings {
    fn valid(&self) -> bool {
        (1..=MAX_BATCH_ITEMS).contains(&self.max_batch_items)
            && (512..=MAX_BATCH_BYTES).contains(&self.max_batch_bytes)
            && (self.max_batch_items..=MAX_DAILY_ITEMS).contains(&self.max_daily_items)
            && (self.max_batch_bytes..=MAX_DAILY_BYTES).contains(&self.max_daily_bytes)
    }
}

#[derive(Eq, PartialEq, Serialize, Deserialize)]
struct Locator {
    task_id: String,
    node_version: i64,
    completed_at: i64,
    original_digest: String,
    key_version: u32,
}

pub struct CompactionCandidate {
    pub task_id: String,
    pub node_version: i64,
    pub completed_at: i64,
    pub original_digest: String,
    pub original: String,
}

pub struct CompactionAttempt(Locator);

impl CompactionCandidate {
    pub fn attempt(&self, key_version: u32) -> CompactionAttempt {
        CompactionAttempt(Locator {
            task_id: self.task_id.clone(),
            node_version: self.node_version,
            completed_at: self.completed_at,
            original_digest: self.original_digest.clone(),
            key_version,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UploadFailure {
    Integrity,
    Missing,
    Storage,
    Timeout,
    Local,
    Changed,
}

impl UploadFailure {
    fn reason(&self) -> Option<&'static str> {
        match self {
            Self::Integrity => Some("integrity"),
            Self::Missing => Some("missing"),
            Self::Storage => Some("storage"),
            Self::Timeout => Some("timeout"),
            Self::Local | Self::Changed => None,
        }
    }
}

pub struct CompactionBatch {
    pub id: i64,
    pub candidates: Vec<CompactionCandidate>,
}

fn changed() -> Failure {
    Failure::new(409, "archive compaction state changed")
}

fn configuration(db: &dyn Db) -> Result<Option<Value>, Failure> {
    Ok(query(
        db,
        "SELECT * FROM ticket_archive_compaction WHERE singleton = 1",
        &[],
    )?
    .pop())
}

fn roots_live(
    db: &dyn Db,
    principal: &Value,
    grant_ids: &Value,
    now: i64,
) -> Result<bool, Failure> {
    let Some(grants) = grant_ids.as_str() else {
        return Ok(false);
    };
    let Ok(ids) = serde_json::from_str::<Vec<String>>(grants) else {
        return Ok(false);
    };
    if ids.len() != 3 {
        return Ok(false);
    }
    let roots = query(
        db,
        "SELECT count(DISTINCT branch) AS roots FROM grants
         WHERE id IN (SELECT value FROM json_each(?1))
         AND recipient = ?2 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?3)
         AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = ?2)
         AND parent_id IS NULL AND delegable = 1 AND coalesce(deployment_depth, depth) = 1
         AND NOT EXISTS (SELECT 1 FROM projected_grant_parents p WHERE p.grant_id = grants.id)
         AND ((branch = '/task/' AND (actions & 7) = 7)
              OR (branch = '/spec/' AND (actions & 3) = 3)
              OR (branch = '/history/' AND (actions & 9) = 9))",
        &[json!(grants), principal.clone(), json!(now)],
    )?;
    Ok(roots.first().is_some_and(|row| row["roots"] == 3))
}

fn active(
    db: &dyn Db,
    row: &Value,
    now: i64,
    require_resumed: bool,
) -> Result<Option<(Policy, Settings)>, Failure> {
    let Some((preview, policy)) = state(db)? else {
        return Ok(None);
    };
    if row["preview_generation"] != preview["generation"]
        || (require_resumed && row["paused"] != 0)
        || preview["paused"] != 0
        || row["configured_by"] == row["approved_by"]
        || row["approved_at"]
            .as_i64()
            .is_none_or(|time| time <= 0 || time > now)
        || row["approved_until"]
            .as_i64()
            .is_none_or(|time| time <= now)
        || row["configured_until"]
            .as_i64()
            .is_some_and(|time| time <= now)
        || !approved(db, &preview, now)?
        || !roots_live(db, &row["configured_by"], &row["configured_grants"], now)?
        || !roots_live(db, &row["approved_by"], &row["approved_grants"], now)?
    {
        return Ok(None);
    }
    let settings: Settings = serde_json::from_str(row["settings"].as_str().ok_or_else(changed)?)
        .map_err(|_| Failure::internal())?;
    Ok(settings.valid().then_some((policy, settings)))
}

fn usage(db: &dyn Db, now: i64) -> Result<(i64, i64, i64), Failure> {
    let day = now.div_euclid(DAY);
    let row = query(
        db,
        "SELECT utc_day,items,bytes FROM ticket_archive_compaction_usage WHERE singleton=1",
        &[],
    )?
    .pop();
    match row {
        Some(row) if row["utc_day"].as_i64().is_some_and(|prior| prior > day) => Err(changed()),
        Some(row) if row["utc_day"] == day => Ok((
            day,
            row["items"].as_i64().ok_or_else(changed)?,
            row["bytes"].as_i64().ok_or_else(changed)?,
        )),
        _ => Ok((day, 0, 0)),
    }
}

/// Runtime capability gate: hosts must check their explicit eviction switch
/// and fresh deployment authority before calling reserve or commit.
/// Compute the earliest due wake for a host that independently qualified R2,
/// key availability and all exact-document consumers.
pub fn next_deadline(db: &dyn Db, now: i64) -> Result<Option<i64>, Failure> {
    let Some(row) = configuration(db)? else {
        return Ok(None);
    };
    let Some((_, settings)) = active(db, &row, now, true)? else {
        return Ok(None);
    };
    let (day, items, bytes) = usage(db, now)?;
    let next = row["next_run"]
        .as_i64()
        .ok_or_else(changed)?
        .max(row["breaker_until"].as_i64().ok_or_else(changed)?);
    let deadline = if items >= settings.max_daily_items
        || settings.max_daily_bytes.saturating_sub(bytes) < 512
    {
        next.max(day.saturating_add(1).saturating_mul(DAY))
    } else {
        next
    };
    Ok(row["approved_until"]
        .as_i64()
        .filter(|expiry| *expiry > deadline)
        .map(|_| deadline))
}

fn eligibility(
    db: &dyn Db,
    row: &Value,
    policy: &Policy,
    config: &Value,
    settings: &Settings,
    now: i64,
) -> Result<bool, Failure> {
    let path = row["path"].as_str().ok_or_else(changed)?;
    let Some(completion) = row["completed_at"]
        .as_i64()
        .filter(|value| (1..=now).contains(value))
    else {
        return Ok(false);
    };
    if !path.starts_with(&policy.scope)
        || row["task_open"] != 0
        || now.saturating_sub(completion) <= policy.inactivity_seconds
    {
        return Ok(false);
    }
    let coverage = match row["covered_until"].as_i64() {
        Some(time) if !(1..=now.saturating_add(60)).contains(&time) => return Ok(false),
        Some(time) if row["policy_generation"] == config["preview_generation"] => time,
        prior if settings.baseline_unread => config["approved_at"]
            .as_i64()
            .ok_or_else(changed)?
            .saturating_add(60)
            .max(prior.unwrap_or(0)),
        _ => return Ok(false),
    };
    Ok(
        now.saturating_sub(completion.max(coverage)) > policy.inactivity_seconds
            && !archive_retained(db, &row["id"], &row["path"])?,
    )
}

const CANDIDATE_COLUMNS: &str = "n.id,n.path,n.version,n.task_open,s.completed_at,
    a.policy_generation,a.covered_until,length(CAST(n.document AS BLOB)) AS document_bytes";
const CANDIDATE_FROM: &str = "FROM nodes n LEFT JOIN task_state s ON s.task_id=n.id
    LEFT JOIN ticket_archive_access a ON a.task_id=n.id";

/// Reserve a bounded batch inside a serialized transaction. The durable
/// cursor and daily charge move before uploads. A crash can leave an
/// unreferenced object, but the next scan cycle can retry the ticket.
pub fn reserve_batch(
    db: &dyn Db,
    now: i64,
    key_version: u32,
) -> Result<Option<CompactionBatch>, Failure> {
    if key_version == 0 || next_deadline(db, now)?.is_none_or(|deadline| deadline > now) {
        return Ok(None);
    }
    let config = configuration(db)?.ok_or_else(changed)?;
    let (policy, settings) = active(db, &config, now, true)?.ok_or_else(changed)?;
    let (day, mut items, mut bytes) = usage(db, now)?;
    let byte_limit = settings
        .max_batch_bytes
        .min(settings.max_daily_bytes.saturating_sub(bytes).max(0));
    let item_limit = settings
        .max_batch_items
        .min(settings.max_daily_items.saturating_sub(items).max(0)) as usize;
    let cursor = config["cursor"].as_str().ok_or_else(changed)?;
    let upper = format!("{}0", &policy.scope[..policy.scope.len() - 1]);
    let lower = cursor.max(&policy.scope);
    let comparison = if cursor.is_empty() { ">=" } else { ">" };
    let rows = query(db,
        &format!("SELECT {CANDIDATE_COLUMNS},f.quarantined,f.not_before {CANDIDATE_FROM}
           LEFT JOIN ticket_archive_compaction_failures f
             ON f.task_id=n.id AND f.node_version=n.version AND f.key_version=?4
           WHERE n.task_open=0 AND substr(n.path,1,6)='/task/' AND n.path {comparison} ?1 AND n.path < ?2
           ORDER BY n.path LIMIT ?3"),
        &[json!(lower), json!(upper), json!(policy.batch_size.saturating_add(1)), json!(key_version)],
    )?;
    let scan_limit = policy.batch_size as usize;
    let mut candidates = Vec::new();
    let mut pending = Vec::new();
    let mut cursor = "";
    let mut scanned = 0;
    let mut batch_bytes: i64 = 0;
    for row in rows.iter().take(scan_limit) {
        if candidates.len() == item_limit {
            break;
        }
        let path = row["path"].as_str().ok_or_else(changed)?;
        let size = row["document_bytes"].as_i64().ok_or_else(changed)?;
        if row["quarantined"] != 1
            && row["not_before"].as_i64().is_none_or(|retry| retry <= now)
            && (512..=MAX_DOCUMENT_BYTES).contains(&size)
            && size <= settings.max_batch_bytes
            && eligibility(db, row, &policy, &config, &settings, now)?
        {
            // Leave a candidate that could fit in a fresh batch ahead of
            // the cursor. Oversized documents are skipped this scan cycle.
            if batch_bytes.saturating_add(size) > byte_limit {
                break;
            }
            let original = query(
                db,
                "SELECT document FROM nodes WHERE id=?1",
                &[row["id"].clone()],
            )?
            .pop()
            .and_then(|body| body["document"].as_str().map(str::to_owned))
            .ok_or_else(changed)?;
            let projection_ok = match project(db, &original) {
                Ok((version, _)) => version == 2,
                Err(error) if error.status == 400 => false,
                Err(error) => return Err(error),
            };
            if projection_ok {
                let task_id = row["id"].as_str().ok_or_else(changed)?.to_owned();
                let node_version = row["version"].as_i64().ok_or_else(changed)?;
                let completed_at = row["completed_at"].as_i64().ok_or_else(changed)?;
                let original_digest = ticket_document_digest(&original);
                pending.push(Locator {
                    task_id: task_id.clone(),
                    node_version,
                    completed_at,
                    original_digest: original_digest.clone(),
                    key_version,
                });
                candidates.push(CompactionCandidate {
                    task_id,
                    node_version,
                    completed_at,
                    original_digest,
                    original,
                });
                batch_bytes += size;
            }
        }
        cursor = path;
        scanned += 1;
    }
    // If the remaining daily charge cannot fit the next document, keep
    // its cursor position and retry no earlier than the next UTC day.
    let interval = if pending.is_empty() {
        60
    } else {
        BATCH_LIFETIME
    };
    let mut next = now.saturating_add(policy.interval_seconds.max(interval));
    if scanned < rows.len().min(scan_limit)
        && candidates.len() < item_limit
        && byte_limit < settings.max_batch_bytes
    {
        next = next.max(day.saturating_add(1).saturating_mul(DAY));
    }
    let exhausted = scanned == rows.len() && rows.len() <= scan_limit;
    let next_cursor = if exhausted {
        ""
    } else if scanned == 0 {
        config["cursor"].as_str().ok_or_else(changed)?
    } else {
        cursor
    };
    items += candidates.len() as i64;
    bytes += batch_bytes;
    if !candidates.is_empty() {
        query(
            db,
            "INSERT INTO ticket_archive_compaction_usage VALUES (1,?1,?2,?3)
             ON CONFLICT(singleton) DO UPDATE SET utc_day=?1,items=?2,bytes=?3",
            &[json!(day), json!(items), json!(bytes)],
        )?;
    }
    let id = config["batch_id"]
        .as_i64()
        .and_then(|id| id.checked_add(1))
        .ok_or_else(changed)?;
    let report = json!({
        "scanned": scanned, "reserved": pending.len(), "reserved_bytes": batch_bytes,
        "archived": 0, "upload_failed": 0, "quarantined": 0, "skipped": 0, "local_errors": 0,
    });
    query(
        db,
        "UPDATE ticket_archive_compaction SET cursor=?1,next_run=?2,batch_id=?3,batch_until=?4,pending=?5,last_report=?6 WHERE singleton=1",
        &[
            json!(next_cursor),
            json!(next),
            json!(id),
            json!(now.saturating_add(BATCH_LIFETIME)),
            json!(serde_json::to_string(&pending).map_err(|_| Failure::internal())?),
            json!(report.to_string()),
        ],
    )?;
    Ok(Some(CompactionBatch { id, candidates }))
}

fn batch_journal(config: &Value, now: i64, batch_id: i64) -> Result<Vec<Locator>, Failure> {
    if config["batch_id"] != batch_id
        || config["batch_until"]
            .as_i64()
            .is_none_or(|expiry| expiry <= now)
    {
        return Err(changed());
    }
    serde_json::from_str(config["pending"].as_str().ok_or_else(changed)?)
        .map_err(|_| Failure::internal())
}

/// Acknowledges an attempted upload once without changing the hot document.
/// The host must roll back this transaction on any error.
pub fn record_upload_failure(
    db: &dyn Db,
    now: i64,
    batch_id: i64,
    attempt: &CompactionAttempt,
    failure: UploadFailure,
) -> Result<(), Failure> {
    let config = configuration(db)?.ok_or_else(changed)?;
    active(db, &config, now, true)?.ok_or_else(changed)?;
    let mut pending = batch_journal(&config, now, batch_id)?;
    let locator = &attempt.0;
    let slot = pending
        .iter()
        .position(|entry| entry == locator)
        .ok_or_else(changed)?;
    let mut report: Value =
        serde_json::from_str(config["last_report"].as_str().ok_or_else(changed)?)
            .map_err(|_| Failure::internal())?;
    let current = !query(
        db,
        "SELECT 1 FROM nodes n JOIN task_state s ON s.task_id=n.id
         WHERE n.id=?1 AND n.version=?2 AND n.task_open=0 AND s.completed_at=?3",
        &[
            json!(locator.task_id),
            json!(locator.node_version),
            json!(locator.completed_at),
        ],
    )?
    .is_empty();
    let increment = |report: &mut Value, field: &str| {
        report[field] = json!(report[field].as_u64().unwrap_or(0).saturating_add(1));
    };
    if !current || matches!(failure, UploadFailure::Changed) {
        increment(&mut report, "skipped");
    } else if let Some(reason) = failure.reason() {
        let previous = query(
            db,
            "SELECT attempts FROM ticket_archive_compaction_failures
             WHERE task_id=?1 AND node_version=?2 AND key_version=?3 AND digest=?4",
            &[
                json!(locator.task_id),
                json!(locator.node_version),
                json!(locator.key_version),
                json!(locator.original_digest),
            ],
        )?;
        let attempts = previous
            .first()
            .and_then(|row| row["attempts"].as_i64())
            .unwrap_or(0)
            .saturating_add(1)
            .min(3);
        let quarantined = matches!(failure, UploadFailure::Integrity) || attempts == 3;
        let retry = if quarantined {
            0
        } else {
            now.saturating_add(60 << attempts)
        };
        query(
            db,
            "INSERT INTO ticket_archive_compaction_failures VALUES (?1,?2,?3,?4,?5,?6,?7,?8)
             ON CONFLICT(task_id) DO UPDATE SET node_version=excluded.node_version,
               key_version=excluded.key_version,digest=excluded.digest,attempts=excluded.attempts,
               not_before=excluded.not_before,quarantined=excluded.quarantined,reason=excluded.reason",
            &[
                json!(locator.task_id),json!(locator.node_version),json!(locator.key_version),
                json!(locator.original_digest),json!(attempts),json!(retry),
                json!(i64::from(quarantined)),json!(reason),
            ],
        )?;
        increment(&mut report, "upload_failed");
        if quarantined {
            increment(&mut report, "quarantined");
        }
    } else {
        increment(&mut report, "local_errors");
    }
    pending.remove(slot);
    let infrastructure_failures = report["upload_failed"]
        .as_u64()
        .unwrap_or(0)
        .saturating_add(report["local_errors"].as_u64().unwrap_or(0));
    let (streak, breaker) = if pending.is_empty() && report["reserved"] == infrastructure_failures {
        let streak = config["failure_streak"]
            .as_i64()
            .ok_or_else(changed)?
            .saturating_add(1)
            .min(6);
        (streak, now.saturating_add((60 << streak).min(3600)))
    } else {
        (
            config["failure_streak"].as_i64().ok_or_else(changed)?,
            config["breaker_until"].as_i64().ok_or_else(changed)?,
        )
    };
    query(
        db,
        "UPDATE ticket_archive_compaction SET pending=?1,last_report=?2,failure_streak=?3,breaker_until=?4
         WHERE singleton=1",
        &[json!(serde_json::to_string(&pending).map_err(|_| Failure::internal())?),
          json!(report.to_string()),json!(streak),json!(breaker)],
    )?;
    Ok(())
}

/// Complete one verified upload under fresh authority in a serialized write
/// transaction. Only locators from the current reservation can be committed.
pub fn commit_candidate(
    db: &dyn Db,
    now: i64,
    batch_id: i64,
    cold: &ColdTicketDocument,
) -> Result<(), Failure> {
    let config = configuration(db)?.ok_or_else(changed)?;
    let (policy, settings) = active(db, &config, now, true)?.ok_or_else(changed)?;
    let mut pending = batch_journal(&config, now, batch_id)?;
    let slot = pending
        .iter()
        .position(|entry| {
            entry.task_id == cold.task_id
                && entry.node_version == cold.node_version
                && entry.completed_at == cold.completed_at
                && entry.original_digest == cold.original_digest
                && entry.key_version == cold.key_version
        })
        .ok_or_else(changed)?;
    let row = query(
        db,
        &format!("SELECT {CANDIDATE_COLUMNS} {CANDIDATE_FROM} WHERE n.id=?1"),
        &[json!(cold.task_id)],
    )?
    .pop()
    .ok_or_else(changed)?;
    if row["version"] != cold.node_version
        || row["completed_at"] != cold.completed_at
        || !eligibility(db, &row, &policy, &config, &settings, now)?
    {
        return Err(changed());
    }
    compact_ticket_document(db, cold)?;
    query(
        db,
        "DELETE FROM ticket_archive_compaction_failures WHERE task_id=?1",
        &[json!(cold.task_id)],
    )?;
    pending.remove(slot);
    query(
        db,
        "UPDATE ticket_archive_compaction SET pending=?1,failure_streak=0,breaker_until=0,
             last_report=json_set(last_report,'$.archived',json_extract(last_report,'$.archived')+1)
         WHERE singleton=1",
        &[json!(
            serde_json::to_string(&pending).map_err(|_| Failure::internal())?
        )],
    )?;
    Ok(())
}

mod policy;
