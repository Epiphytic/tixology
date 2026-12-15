use std::collections::BTreeSet;

use serde::Deserialize;
use serde_json::{Value, json};
use tixology::redaction::redact_credentials;

use crate::{Db, Failure, Operation, authority::WRITE, knowledge_policy::valid_label, validate_id};

use super::{
    Criticality, Disposition, Draft, MAX_EVIDENCE, MAX_SAFE_INTEGER, MAX_TTL, MemoryLifetime,
    MemoryScope, canonical_id, credential_free, memory_not_found,
};

pub const MEMORY_LIFECYCLE_SCHEMA_VERSION: u32 = 111;
const BATCH: i64 = 64;
const SWEEP_INTERVAL: i64 = 30;

impl MemoryLifetime {
    pub(super) fn prepare(
        &self,
        operation: &Operation<'_>,
        scope: &MemoryScope,
    ) -> Result<(Option<i64>, i64), Failure> {
        let now = operation.req.now;
        let expires_at = match self {
            Self::Ttl { seconds } if (1..=MAX_TTL).contains(seconds) => now.checked_add(*seconds),
            Self::Absolute { expires_at } => Some(*expires_at),
            Self::Ttl { .. } => return Err(Failure::bad_request("invalid memory lifetime")),
            Self::Permanent {} => {
                operation.require_project_administrator()?;
                return Ok((None, 0));
            }
            _ => {
                if !self.valid_anchor(scope) {
                    return Err(Failure::bad_request("invalid memory lifetime anchor"));
                }
                if let Self::Session { ticket, generation } = self
                    && operation
                        .query(
                            "SELECT 1 FROM task_leases WHERE task_id = ?1 AND generation = ?2 AND owner = ?3",
                            &[json!(ticket), json!(generation), json!(operation.req.principal)],
                        )?
                        .is_empty()
                {
                    return Err(memory_not_found());
                }
                let epoch = self
                    .binding(operation.db, now)?
                    .ok_or_else(memory_not_found)?;
                return Ok((None, epoch));
            }
        };
        let latest = now.saturating_add(MAX_TTL).min(MAX_SAFE_INTEGER);
        expires_at
            .filter(|expires| *expires > now && *expires <= latest)
            .map(|expires| (Some(expires), 0))
            .ok_or_else(|| Failure::bad_request("invalid memory expiry"))
    }

    fn valid_anchor(&self, scope: &MemoryScope) -> bool {
        match self {
            Self::Session { ticket, generation } => {
                scope.tickets.contains(ticket) && valid_event_id(generation)
            }
            Self::Ticket { ticket } => scope.tickets.contains(ticket),
            Self::Phase { phase } => scope.phases.contains(phase),
            Self::WorkflowRun { ticket, enrollment } => {
                scope.tickets.contains(ticket) && valid_event_id(enrollment)
            }
            Self::Version { track, version } => canonical_id(track) && valid_version(version),
            Self::Revision { ticket, revision } => {
                scope.tickets.contains(ticket) && (1..=MAX_SAFE_INTEGER).contains(revision)
            }
            _ => false,
        }
    }

    pub(super) fn binding(&self, db: &dyn Db, now: i64) -> Result<Option<i64>, Failure> {
        let (sql, args) = match self {
            Self::Ttl { .. } | Self::Absolute { .. } | Self::Permanent {} => return Ok(Some(0)),
            Self::Session { ticket, generation } => (
                "SELECT 0 AS epoch FROM task_leases
                 WHERE task_id = ?1 AND generation = ?2 AND expires_at > ?3",
                vec![json!(ticket), json!(generation), json!(now)],
            ),
            Self::Ticket { ticket } => (
                "SELECT COALESCE(e.epoch, 0) AS epoch FROM nodes n
                 LEFT JOIN knowledge_memory_anchor_epochs e ON e.kind = 'ticket' AND e.anchor = n.id
                 WHERE n.id = ?1 AND n.task_open = 1 AND substr(n.path, 1, 6) = '/task/'",
                vec![json!(ticket)],
            ),
            Self::Phase { phase } => (
                "SELECT COALESCE(e.epoch, 0) AS epoch FROM workflow_phases p
                 LEFT JOIN knowledge_memory_anchor_epochs e ON e.kind = 'phase' AND e.anchor = p.id
                 WHERE p.id = ?1 AND p.stage IS NOT 'verified_integration'",
                vec![json!(phase)],
            ),
            Self::WorkflowRun { ticket, enrollment } => {
                (ACTIVE_WORKFLOW_RUN, vec![json!(ticket), json!(enrollment)])
            }
            Self::Version { track, version } => (
                "SELECT 0 AS epoch FROM knowledge_memory_versions
                 WHERE track = ?1 AND version = ?2 AND retired_at IS NULL",
                vec![json!(track), json!(version)],
            ),
            Self::Revision { ticket, revision } => (
                "SELECT 0 AS epoch FROM nodes n LEFT JOIN task_work_state w ON w.task_id = n.id
                 WHERE n.id = ?1 AND COALESCE(w.effective_revision, n.version) = ?2",
                vec![json!(ticket), json!(revision)],
            ),
        };
        Ok(query(db, sql, &args)?
            .first()
            .and_then(|row| row["epoch"].as_i64()))
    }
}

const ACTIVE_WORKFLOW_RUN: &str = "
SELECT 0 AS epoch FROM task_workflow_pins p
JOIN nodes n ON n.id = p.task_id
LEFT JOIN task_work_state w ON w.task_id = p.task_id
WHERE p.task_id = ?1 AND n.task_open = 1
  AND p.state NOT GLOB '*#done' AND p.state NOT GLOB '*#rework-enrollment'
  AND CASE
    WHEN EXISTS (SELECT 1 FROM workflow_working_profiles WHERE digest = p.digest)
    THEN (SELECT latest.event_id FROM workflow_working_current_enrollments latest
          WHERE latest.task_id = p.task_id AND latest.digest = p.digest
            AND latest.work_revision = COALESCE(w.effective_revision, n.version))
    WHEN EXISTS (SELECT 1 FROM workflow_attempts WHERE task_id = p.task_id)
    THEN (SELECT a.enrollment_event FROM workflow_attempts a
          WHERE a.task_id = p.task_id AND a.digest = p.digest
            AND a.work_revision = COALESCE(w.effective_revision, n.version)
            AND a.attempt = (SELECT max(attempt) FROM workflow_attempts WHERE task_id = p.task_id))
    ELSE (SELECT r.event_id FROM workflow_transition_receipts r
          WHERE r.task_id = p.task_id AND r.digest = p.digest
            AND r.work_revision = COALESCE(w.effective_revision, n.version)
            AND r.transition = 'https://tixology.dev/workflows/reviewed-build#enroll-transition')
  END = ?2";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    expected_sequence: i64,
    #[serde(default)]
    evidence: Vec<String>,
    lifetime: Option<MemoryLifetime>,
    criticality: Option<Criticality>,
    replacement_id: Option<String>,
    replacement: Option<Draft>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VersionChange {
    expected_version: Option<String>,
    version: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Retention {
    grace_seconds: i64,
}

impl Operation<'_> {
    pub(crate) fn read_memory_change(&self, id: &str, sequence: &str) -> Result<Value, Failure> {
        validate_id(id)?;
        let sequence = sequence
            .parse::<i64>()
            .ok()
            .filter(|n| (1..=MAX_SAFE_INTEGER).contains(n))
            .ok_or_else(|| Failure::bad_request("invalid memory lifecycle sequence"))?;
        let row = self
            .query(
                "SELECT m.scope, e.sequence, e.action, e.actor, e.recorded_at, e.evidence,
                    e.next_lifetime, e.replacement_id, e.criticality,
                    e.origin_session, e.meaningful_revision
             FROM knowledge_memory m JOIN knowledge_memory_lifecycle e ON e.id=m.id
             WHERE m.id=?1 AND e.sequence=?2 AND e.actor=?3",
                &[json!(id), json!(sequence), json!(self.req.principal)],
            )?
            .pop()
            .ok_or_else(memory_not_found)?;
        let scope: MemoryScope = row["scope"]
            .as_str()
            .and_then(|scope| serde_json::from_str(scope).ok())
            .ok_or_else(Failure::internal)?;
        let paths = self
            .readable_memory_paths(&scope)?
            .ok_or_else(memory_not_found)?;
        if !self.has_memory_action(&paths, WRITE)? {
            return Err(memory_not_found());
        }
        let decode = |field: &str| {
            row[field]
                .as_str()
                .map(serde_json::from_str::<Value>)
                .transpose()
                .map_err(|_| Failure::internal())
        };
        let mut receipt = json!({"id":id,"sequence":sequence,"action":row["action"],
            "actor":row["actor"],"recorded_at":row["recorded_at"],"evidence":decode("evidence")?,
            "criticality":row["criticality"],"origin_session":row["origin_session"],
            "meaningful_revision":row["meaningful_revision"]});
        if let Some(lifetime) = decode("next_lifetime")? {
            receipt["lifetime"] = lifetime;
        }
        if !row["replacement_id"].is_null() {
            receipt["replacement_id"] = row["replacement_id"].clone();
        }
        Ok(receipt)
    }

    pub(crate) fn read_memory_version(&self, track: &str) -> Result<Value, Failure> {
        self.require_project_administrator()?;
        validate_id(track)?;
        self.query(
            "SELECT track, version, activated_at FROM knowledge_memory_versions WHERE track=?1 AND retired_at IS NULL",
            &[json!(track)],
        )?.pop().ok_or_else(memory_not_found)
    }

    pub(crate) fn change_memory(&self, id: &str, action: &str) -> Result<Value, Failure> {
        validate_id(id)?;
        let row = self
            .active_memory(id)?
            .filter(|row| row.disposition == Disposition::Published)
            .ok_or_else(memory_not_found)?;
        let scope = row.scope()?;
        let paths = self
            .readable_memory_paths(&scope)?
            .ok_or_else(memory_not_found)?;
        self.require_memory_action(&paths, WRITE)?;
        let (mut change, session): (Change, _) = self.parse_memory_session()?;
        if change.criticality.is_some() && action != "confirm" {
            return Err(Failure::bad_request("change criticality with confirm"));
        }
        if change.expected_sequence != row.lifecycle_sequence {
            return Err(Failure::new(409, "memory lifecycle sequence changed"));
        }
        if matches!(row.lifetime()?, MemoryLifetime::Permanent {}) && action != "challenge" {
            self.require_project_administrator()?;
        }
        if change.evidence.len() > MAX_EVIDENCE
            || change.evidence.iter().any(|item| !valid_label(item))
        {
            return Err(Failure::bad_request("invalid memory evidence"));
        }
        let evidence: Vec<_> = change
            .evidence
            .iter()
            .map(|item| redact_credentials(item))
            .collect();
        let sequence = row
            .lifecycle_sequence
            .checked_add(1)
            .filter(|sequence| *sequence <= MAX_SAFE_INTEGER)
            .ok_or_else(|| Failure::new(409, "memory lifecycle sequence exhausted"))?;
        let now = self.req.now;
        let mut lifetime = row.lifetime.clone();
        let mut expires_at = row.expires_at;
        let mut binding_epoch = row.binding_epoch;
        let mut challenged = row.challenged;
        let mut ended_at = None;
        let mut replacement = None;
        match (
            action,
            change.lifetime,
            change.replacement_id.as_deref(),
            change.replacement.take(),
        ) {
            ("confirm", new_lifetime, None, None) => {
                if let Some(new_lifetime) = new_lifetime {
                    (expires_at, binding_epoch) = new_lifetime.prepare(self, &scope)?;
                    lifetime = json!(new_lifetime).to_string();
                }
                challenged = 0;
            }
            ("challenge", None, None, None) => challenged = 1,
            ("retire", None, None, None) => ended_at = Some(now),
            ("replace", None, Some(replacement_id), Some(mut draft)) => {
                validate_id(replacement_id)?;
                if !credential_free(replacement_id) {
                    return Err(Failure::bad_request("invalid memory ID"));
                }
                draft.scope.bind(self.project)?;
                if draft.scope != scope {
                    return Err(Failure::bad_request("replacement memory scope must match"));
                }
                draft.criticality.get_or_insert(row.criticality);
                self.insert_memory(replacement_id, &mut draft, false, session.as_deref())?;
                replacement = Some(replacement_id);
                ended_at = Some(now);
            }
            _ => return Err(Failure::bad_request("invalid memory lifecycle change")),
        }
        let criticality = change.criticality.unwrap_or(row.criticality);
        let meaningful = criticality != row.criticality
            || challenged != row.challenged
            || ended_at.is_some()
            || self.new_memory_evidence(id, &row.evidence, &evidence)?;
        let revision = row.meaningful_revision + i64::from(meaningful);
        if revision > MAX_SAFE_INTEGER {
            return Err(Failure::new(409, "memory meaningful revision exhausted"));
        }
        self.query(
            "UPDATE knowledge_memory
             SET lifecycle_sequence = ?2, challenged = ?3, lifetime = ?4, expires_at = ?5,
                 binding_epoch = ?6, ended_at = ?7, criticality = ?8, last_change_session = ?9,
                 meaningful_revision = ?10,
                 meaningful_at = CASE WHEN ?11 THEN ?12 ELSE meaningful_at END,
                 revision_session = CASE WHEN ?11 THEN ?9 ELSE revision_session END
             WHERE id = ?1",
            &[
                json!(id),
                json!(sequence),
                json!(challenged),
                json!(lifetime),
                json!(expires_at),
                json!(binding_epoch),
                json!(ended_at),
                json!(criticality),
                json!(session),
                json!(revision),
                json!(i64::from(meaningful)),
                json!(now),
            ],
        )?;
        self.query(
            "INSERT INTO knowledge_memory_lifecycle
                 (id, sequence, action, event_id, actor, recorded_at, evidence,
                  previous_lifetime, next_lifetime, replacement_id, criticality, origin_session, meaningful_revision)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            &[
                json!(id),
                json!(sequence),
                json!(action),
                json!(self.req.event_id),
                json!(self.req.principal),
                json!(now),
                json!(json!(evidence).to_string()),
                json!(row.lifetime),
                json!((action == "confirm").then_some(lifetime)),
                json!(replacement), json!(criticality), json!(session), json!(revision),
            ],
        )?;
        let mut receipt = json!({
            "id": id, "sequence": sequence, "action": action,
            "actor": self.req.principal, "recorded_at": now, "evidence": evidence,
            "criticality": criticality, "origin_session": session, "meaningful_revision": revision,
        });
        if let Some(id) = replacement {
            receipt["replacement_id"] = json!(id);
        }
        if action == "confirm" {
            receipt["expires_at"] = json!(expires_at);
        }
        Ok(receipt)
    }

    fn new_memory_evidence(
        &self,
        id: &str,
        original: &str,
        evidence: &[String],
    ) -> Result<bool, Failure> {
        let evidence: BTreeSet<_> = evidence
            .iter()
            .map(|value| value.trim())
            .filter(|value| !value.is_empty() && *value != "[REDACTED]")
            .collect();
        if evidence.is_empty() {
            return Ok(false);
        }
        let rows = self.query(
            "SELECT 1 FROM json_each(?2) proposed
             WHERE NOT EXISTS (SELECT 1 FROM json_each(?3) prior WHERE trim(prior.value) = proposed.value)
               AND NOT EXISTS (
                 SELECT 1 FROM knowledge_memory_lifecycle change, json_each(change.evidence) prior
                 WHERE change.id = ?1 AND trim(prior.value) = proposed.value
               )
             LIMIT 1",
            &[json!(id), json!(json!(evidence).to_string()), json!(original)],
        )?;
        Ok(!rows.is_empty())
    }

    pub(crate) fn configure_memory_retention(&self) -> Result<Value, Failure> {
        self.require_project_administrator()?;
        let input: Retention = self.parse()?;
        if !(0..=MAX_TTL).contains(&input.grace_seconds) {
            return Err(Failure::bad_request("invalid memory grace period"));
        }
        self.query(
            "UPDATE knowledge_memory_retention SET grace_seconds = ?1 WHERE singleton = 1",
            &[json!(input.grace_seconds)],
        )?;
        Ok(json!({"grace_seconds": input.grace_seconds}))
    }

    pub(crate) fn activate_memory_version(&self, track: &str) -> Result<Value, Failure> {
        self.require_project_administrator()?;
        let input: VersionChange = self.parse()?;
        if !canonical_id(track)
            || !credential_free(track)
            || !valid_version(&input.version)
            || input
                .expected_version
                .as_deref()
                .is_some_and(|version| !valid_version(version))
        {
            return Err(Failure::bad_request("invalid memory version"));
        }
        let versions = self.query(
            "SELECT version, retired_at FROM knowledge_memory_versions
             WHERE track = ?1 AND (retired_at IS NULL OR version = ?2)",
            &[json!(track), json!(input.version)],
        )?;
        let current = versions
            .iter()
            .find(|row| row["retired_at"].is_null())
            .and_then(|row| row["version"].as_str());
        if current != input.expected_version.as_deref()
            || versions.iter().any(|row| row["version"] == input.version)
        {
            return Err(Failure::new(409, "memory version changed or already used"));
        }
        self.query(
            "UPDATE knowledge_memory_versions SET retired_at = ?2
             WHERE track = ?1 AND retired_at IS NULL",
            &[json!(track), json!(self.req.now)],
        )?;
        self.query(
            "INSERT INTO knowledge_memory_versions (track, version, actor, event_id, activated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            &[
                json!(track),
                json!(input.version),
                json!(self.req.principal),
                json!(self.req.event_id),
                json!(self.req.now),
            ],
        )?;
        Ok(json!({"track": track, "version": input.version, "activated_at": self.req.now}))
    }
}

fn valid_event_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn valid_version(value: &str) -> bool {
    valid_label(value) && credential_free(value)
}

fn query(db: &dyn Db, sql: &str, args: &[Value]) -> Result<Vec<Value>, Failure> {
    db.query(sql, args).map_err(|_| Failure::internal())
}

/// Return the next collection deadline for existing project maintenance timers.
pub fn next_memory_deadline(db: &dyn Db) -> Result<Option<i64>, Failure> {
    let rows = query(
        db,
        "SELECT min(deadline) AS deadline FROM (
            SELECT (SELECT min(expires_at) FROM knowledge_memory
                    WHERE expires_at IS NOT NULL AND ended_at IS NULL) + grace_seconds AS deadline
            FROM knowledge_memory_retention
            UNION ALL
            SELECT (SELECT min(ended_at) FROM knowledge_memory
                    WHERE ended_at IS NOT NULL AND pruned_at IS NULL) + grace_seconds
            FROM knowledge_memory_retention
            UNION ALL
            SELECT next_scan FROM knowledge_memory_retention WHERE EXISTS (
                SELECT 1 FROM knowledge_memory WHERE expires_at IS NULL AND ended_at IS NULL
                    AND lifetime ->> '$.kind' <> 'permanent'
            )
         )",
        &[],
    )?;
    Ok(rows.first().and_then(|row| row["deadline"].as_i64()))
}

/// Collect at most one due payload batch and inspect at most one binding
/// batch. Call in the same project write transaction as the timer update.
pub fn reap_memory(db: &dyn Db, now: i64) -> Result<(), Failure> {
    let settings = query(
        db,
        "SELECT grace_seconds, scan_after, scan_until, next_scan FROM knowledge_memory_retention",
        &[],
    )?;
    let settings = settings.first().ok_or_else(Failure::internal)?;
    if settings["next_scan"]
        .as_i64()
        .ok_or_else(Failure::internal)?
        <= now
    {
        sweep_bindings(db, now, settings)?;
    }
    let cutoff = now
        - settings["grace_seconds"]
            .as_i64()
            .ok_or_else(Failure::internal)?;
    query(
        db,
        "WITH due AS (
            SELECT id, due_at FROM (
                SELECT id, expires_at AS due_at FROM knowledge_memory
                WHERE expires_at IS NOT NULL AND ended_at IS NULL AND expires_at <= ?1
                ORDER BY expires_at, id LIMIT ?2
            )
            UNION ALL
            SELECT id, due_at FROM (
                SELECT id, ended_at AS due_at FROM knowledge_memory
                WHERE ended_at IS NOT NULL AND pruned_at IS NULL AND ended_at <= ?1
                ORDER BY ended_at, id LIMIT ?2
            )
            ORDER BY due_at, id LIMIT ?2
         )
         UPDATE knowledge_memory
         SET body = '', scope = '{}', ended_at = COALESCE(ended_at, expires_at), pruned_at = ?3
         WHERE id IN (SELECT id FROM due)",
        &[json!(cutoff), json!(BATCH), json!(now)],
    )?;
    Ok(())
}

fn sweep_bindings(db: &dyn Db, now: i64, settings: &Value) -> Result<(), Failure> {
    let after = settings["scan_after"]
        .as_str()
        .ok_or_else(Failure::internal)?;
    let mut until = settings["scan_until"].clone();
    if until.is_null() {
        let high = query(
            db,
            "SELECT max(id) AS id FROM knowledge_memory
             WHERE expires_at IS NULL AND ended_at IS NULL AND lifetime ->> '$.kind' <> 'permanent'",
            &[],
        )?;
        until = high.first().ok_or_else(Failure::internal)?["id"].clone();
    }
    let rows = query(
        db,
        "SELECT id, lifetime, binding_epoch FROM knowledge_memory
         WHERE id > ?1 AND id <= ?2 AND expires_at IS NULL AND ended_at IS NULL
             AND lifetime ->> '$.kind' <> 'permanent'
         ORDER BY id LIMIT ?3",
        &[json!(after), until.clone(), json!(BATCH)],
    )?;
    for row in &rows {
        let lifetime: MemoryLifetime =
            serde_json::from_str(row["lifetime"].as_str().ok_or_else(Failure::internal)?)
                .map_err(|_| Failure::internal())?;
        if lifetime.binding(db, now)? != row["binding_epoch"].as_i64() {
            query(
                db,
                "UPDATE knowledge_memory SET ended_at = ?2 WHERE id = ?1",
                &[row["id"].clone(), json!(now)],
            )?;
        }
    }
    let (after, until, next_scan) = if rows.len() == BATCH as usize {
        let last = &rows.last().ok_or_else(Failure::internal)?["id"];
        (last.clone(), until, now + 1)
    } else {
        (json!(""), Value::Null, now + SWEEP_INTERVAL)
    };
    query(
        db,
        "UPDATE knowledge_memory_retention
         SET scan_after = ?1, scan_until = ?2, next_scan = ?3 WHERE singleton = 1",
        &[after, until, json!(next_scan)],
    )?;
    Ok(())
}
