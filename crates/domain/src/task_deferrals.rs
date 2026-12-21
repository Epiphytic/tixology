use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    Db, Failure, Operation,
    authority::{READ, WRITE},
    forest::{not_found, tree},
    tasks::MAX_SAFE_INTEGER,
    validate_id,
};

const MAX_TIMESTAMP: i64 = 253_402_300_799;
const MAX_REASON_BYTES: usize = 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    expected_sequence: i64,
    operation_key: String,
    reason: String,
    until: Option<i64>,
}

fn internal(_: String) -> Failure {
    Failure::internal()
}

pub(super) fn has_schema(db: &dyn Db) -> Result<bool, Failure> {
    Ok(!db
        .query(
            "SELECT 1 FROM sqlite_schema WHERE name = 'task_deferrals'",
            &[],
        )
        .map_err(internal)?
        .is_empty())
}

pub(super) fn next_expiry(db: &dyn Db) -> Result<Option<i64>, Failure> {
    if !has_schema(db)? {
        return Ok(None);
    }
    Ok(db
        .query(
            "SELECT deferred_until FROM task_deferrals ORDER BY deferred_until LIMIT 1",
            &[],
        )
        .map_err(internal)?
        .pop()
        .and_then(|row| row["deferred_until"].as_i64()))
}

pub(super) fn expire(db: &dyn Db, now: i64) -> Result<(), Failure> {
    if has_schema(db)? {
        db.query(
            "DELETE FROM task_deferrals WHERE deferred_until <= ?1",
            &[json!(now)],
        )
        .map_err(internal)?;
    }
    Ok(())
}

impl Operation<'_> {
    pub(super) fn active_deferral_until(&self, id: &str) -> Result<Option<i64>, Failure> {
        Ok(self.query(
            "SELECT deferred_until FROM task_deferrals WHERE task_id = ?1 AND deferred_until > ?2",
            &[json!(id), json!(self.req.now)],
        )?.pop().and_then(|row| row["deferred_until"].as_i64()))
    }

    #[cfg(feature = "workflow-role-preview")]
    pub(super) fn task_is_deferred(&self, id: &str) -> Result<bool, Failure> {
        Ok(self.active_deferral_until(id)?.is_some())
    }

    pub(super) fn require_task_not_deferred(&self, id: &str) -> Result<(), Failure> {
        let gates = self.query(
            "SELECT EXISTS(SELECT 1 FROM task_deferrals WHERE task_id = ?1 AND deferred_until > ?2) AS deferred,
                    EXISTS(SELECT 1 FROM human_condition_gates WHERE task_id = ?1 AND state <> 'released') AS waiting",
            &[json!(id), json!(self.req.now)],
        )?.pop().ok_or_else(Failure::internal)?;
        if gates["deferred"] == 1 {
            return Err(Failure::new(409, "task is deferred"));
        }
        if gates["waiting"] == 1 {
            return Err(Failure::new(409, "task awaits an external human condition"));
        }
        Ok(())
    }

    fn deferral_snapshot(&self, id: &str) -> Result<Value, Failure> {
        self.query(
            "SELECT n.id AS task_id,
                    coalesce((SELECT max(sequence) FROM task_deferral_events WHERE task_id = n.id), 0) AS sequence,
                    active.deferred_until, event.reason
             FROM nodes n
             LEFT JOIN task_deferrals active ON active.task_id = n.id AND active.deferred_until > ?2
             LEFT JOIN task_deferral_events event ON event.task_id = active.task_id AND event.sequence = active.sequence
             WHERE n.id = ?1",
            &[json!(id), json!(self.req.now)],
        )?.pop().ok_or_else(not_found)
    }

    pub(super) fn read_task_deferral(&self, id: &str) -> Result<Value, Failure> {
        let node = self.load_node(id)?;
        if tree(&node.path) != "task" || !self.permitted("task", &node.path, READ)? {
            return Err(not_found());
        }
        self.deferral_snapshot(id)
    }

    pub(super) fn change_task_deferral(&self, id: &str, defer: bool) -> Result<Value, Failure> {
        let node = self.load_node(id)?;
        if tree(&node.path) != "task" || !self.permitted("task", &node.path, READ)? {
            return Err(not_found());
        }
        if !self.permitted("task", &node.path, WRITE)? {
            return Err(self.denied_node_mutation(&node.path)?);
        }
        let input: Change = self.parse()?;
        validate_id(&input.operation_key)?;
        let reason = input.reason.trim();
        if !(0..MAX_SAFE_INTEGER).contains(&input.expected_sequence)
            || reason.is_empty()
            || reason.len() > MAX_REASON_BYTES
            || reason.chars().any(char::is_control)
            || defer != input.until.is_some()
            || input
                .until
                .is_some_and(|until| !(0..=MAX_TIMESTAMP).contains(&until))
        {
            return Err(Failure::bad_request(
                "invalid task deferral deadline, reason or sequence",
            ));
        }
        let fingerprint = json!([input.expected_sequence, input.until, reason]);
        let digest = format!("{:x}", Sha256::digest(fingerprint.to_string()));
        if let Some(mut prior) = self
            .query(
                "SELECT task_id, sequence, deferred_until, reason, recorded_at, request_digest
             FROM task_deferral_events WHERE task_id = ?1 AND actor = ?2 AND operation_key = ?3",
                &[
                    json!(id),
                    json!(self.req.principal),
                    json!(input.operation_key),
                ],
            )?
            .pop()
        {
            if prior["request_digest"] != digest {
                return Err(Failure::new(
                    409,
                    "task deferral operation key already used",
                ));
            }
            prior
                .as_object_mut()
                .ok_or_else(Failure::internal)?
                .remove("request_digest");
            return Ok(prior);
        }
        if input.until.is_some_and(|until| until <= self.req.now) {
            return Err(Failure::bad_request(
                "deferral deadline must be after server time",
            ));
        }
        let snapshot = self.deferral_snapshot(id)?;
        if snapshot["sequence"] != input.expected_sequence {
            return Err(Failure::new(409, "task deferral sequence changed"));
        }
        if !defer && snapshot["deferred_until"].is_null() {
            return Err(Failure::new(409, "task has no active deferral"));
        }
        if defer {
            if self
                .query(
                    "SELECT 1 FROM nodes WHERE id = ?1 AND task_open = 1",
                    &[json!(id)],
                )?
                .is_empty()
            {
                return Err(Failure::new(409, "only open tasks can be deferred"));
            }
            let leases = self.query(
                "SELECT 1 WHERE EXISTS (SELECT 1 FROM task_leases WHERE task_id = ?1 AND expires_at > ?2)
                 OR EXISTS (SELECT 1 FROM task_detached_review WHERE task_id = ?1 AND state = 'reviewing' AND review_expires_at > ?2)
                 OR EXISTS (SELECT 1 FROM task_claim_review_acquisitions WHERE task_id = ?1 AND expires_at > ?2)
                 OR EXISTS (SELECT 1 FROM workflow_role_lease_claims lease
                     WHERE lease.task_id = ?1 AND lease.expires_at > ?3
                       AND lease.attempt = (SELECT max(attempt) FROM workflow_attempts WHERE task_id = lease.task_id)
                       AND lease.generation = (SELECT max(generation) FROM workflow_role_lease_claims
                           WHERE task_id = lease.task_id AND attempt = lease.attempt AND role = lease.role))
                 OR EXISTS (SELECT 1 FROM workflow_staged_builder_leases lease
                     WHERE lease.task_id = ?1 AND lease.expires_at > ?3
                       AND lease.generation = (SELECT max(generation) FROM workflow_staged_builder_leases
                           WHERE task_id = lease.task_id))
                 OR EXISTS (SELECT 1 FROM workflow_current_review_lease WHERE task_id = ?1 AND expires_at > ?3)
                 OR EXISTS (SELECT 1 FROM workflow_current_integration_lease WHERE task_id = ?1 AND expires_at > ?3)
                 OR EXISTS (SELECT 1 FROM workflow_working_lease_fences lease
                     WHERE lease.task_id = ?1 AND lease.active_until > ?3
                       AND NOT EXISTS (SELECT 1 FROM workflow_working_role_leases newer
                           WHERE newer.task_id = lease.task_id AND newer.role = lease.role
                             AND newer.generation > lease.generation))",
                &[json!(id), json!(self.req.now), json!(self.now_micros)],
            )?;
            if !leases.is_empty() {
                return Err(Failure::new(409, "task has an active lease"));
            }
        }
        let sequence = input.expected_sequence + 1;
        let event = self.query(
            "INSERT INTO task_deferral_events
               (task_id, sequence, actor, operation_key, request_digest, deferred_until, reason, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             RETURNING task_id, sequence, deferred_until, reason, recorded_at",
            &[json!(id), json!(sequence), json!(self.req.principal), json!(input.operation_key),
              json!(digest), json!(input.until), json!(reason), json!(self.req.now)],
        )?.pop().ok_or_else(Failure::internal)?;
        if let Some(until) = input.until {
            self.query(
                "INSERT INTO task_deferrals (task_id, sequence, deferred_until) VALUES (?1, ?2, ?3)
                 ON CONFLICT(task_id) DO UPDATE SET sequence=excluded.sequence, deferred_until=excluded.deferred_until",
                &[json!(id), json!(sequence), json!(until)],
            )?;
        } else {
            self.query(
                "DELETE FROM task_deferrals WHERE task_id = ?1",
                &[json!(id)],
            )?;
        }
        Ok(event)
    }
}
