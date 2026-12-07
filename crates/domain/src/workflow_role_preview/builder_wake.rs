use super::{
    ARTIFACT_READY, BUILDER, Failure, MICROS_PER_SECOND, Operation, SUBMIT_TRANSITION, not_found,
};
use crate::{Db, validate_id, workflow_registry::PHASE_CHILD_PREVIEW_DIGEST};
use serde::Deserialize;
use serde_json::{Value, json};

const DIRECT_PROFILE: &str = "builder-direct-v1";
const SCOPE_PROFILE: &str = "builder-scope-v2";
const EXPIRY_BATCH: usize = 128;
const MAX_GRANT_QUERY_BYTES: usize = 512;

fn wake_query(route: &str) -> Result<(&str, &'static str), Failure> {
    let invalid = || Failure::bad_request("invalid builder wake query");
    let (_, query) = route.split_once('?').ok_or_else(invalid)?;
    let grant = query
        .strip_prefix("grant=")
        .filter(|_| query.len() <= MAX_GRANT_QUERY_BYTES)
        .ok_or_else(invalid)?;
    let (grant, profile) = grant
        .strip_suffix("&profile=builder-scope-v2")
        .map_or((grant, DIRECT_PROFILE), |grant| (grant, SCOPE_PROFILE));
    validate_id(grant).map_err(|_| invalid())?;
    Ok((grant, profile))
}

fn deadline_micros(row: &Value) -> Result<i64, Failure> {
    row["expires_at"]
        .as_i64()
        .filter(|deadline| *deadline > 0)
        .ok_or_else(Failure::internal)
}

fn live_wake_lease(deadline: Option<i64>, now_micros: i64) -> Result<bool, Failure> {
    if now_micros < 0 || deadline.is_some_and(|deadline| deadline <= 0) {
        return Err(Failure::internal());
    }
    Ok(deadline.is_some_and(|deadline| deadline > now_micros))
}

impl Operation<'_> {
    pub(crate) fn read_preview_builder_wake(&self) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        let (grant, profile) = wake_query(&self.req.route)?;
        let (node, binding, scope) = self
            .managed_builder_scope(grant, &mut false)
            .map_err(|error| match error.status {
                403 | 404 | 409 => not_found(),
                _ => error,
            })?
            .ok_or_else(not_found)?;
        let enrollment = scope.rework.as_ref().ok_or_else(Failure::internal)?;
        let version = self
            .query(
                "SELECT CAST(version AS TEXT) AS version FROM workflow_builder_wake_versions
                 WHERE grant_id = ?1",
                &[json!(grant)],
            )?
            .pop();
        let version = match version.as_ref() {
            None => "0",
            Some(row) => row["version"]
                .as_str()
                .filter(|version| {
                    version
                        .parse::<i64>()
                        .is_ok_and(|n| n > 0 && n.to_string() == *version)
                })
                .ok_or_else(Failure::internal)?,
        };

        // Use the immutable latest receipt even after the alarm consumes its ticket.
        let lease = self
            .query(
                "SELECT latest.expires_at
                 FROM (
                     SELECT expires_at, digest, work_revision, holder, grant_id
                     FROM workflow_role_lease_claims
                     WHERE task_id = ?1 AND attempt = ?2 AND role = ?3
                     ORDER BY generation DESC LIMIT 1
                 ) latest
                 WHERE latest.digest = ?4 AND latest.work_revision = ?5
                   AND latest.holder = ?6 AND latest.grant_id = ?7
                   AND NOT EXISTS (
                       SELECT 1 FROM workflow_attempt_receipts receipt
                       WHERE receipt.task_id = ?1 AND receipt.attempt = ?2
                         AND receipt.transition = ?8
                   )",
                &[
                    json!(binding.task),
                    json!(enrollment.attempt),
                    json!(BUILDER),
                    json!(binding.digest),
                    json!(binding.revision),
                    json!(self.req.principal),
                    json!(grant),
                    json!(SUBMIT_TRANSITION),
                ],
            )?
            .pop();
        let deadline = lease.as_ref().map(deadline_micros).transpose()?;
        let mut snapshot = json!({
            "profile": profile,
            "version": version,
            "lease_active": live_wake_lease(deadline, self.now_micros)?,
        });
        if profile == SCOPE_PROFILE {
            // Phase changes are already durable. Read only their effect on the
            // authorized grant through the same guard used by builder readiness.
            let ready =
                match self.managed_builder_ready_lease(&node, &binding, &scope, enrollment.attempt)
                {
                    Ok(_) => true,
                    Err(error) if matches!(error.status, 403 | 404 | 409) => false,
                    Err(error) => return Err(error),
                };
            snapshot["ready"] = json!(ready);
        }
        Ok(snapshot)
    }
}

/// Earliest outstanding direct builder deadline, rounded up to host alarm seconds.
pub fn next_builder_wake_deadline(db: &dyn Db) -> Result<Option<i64>, Failure> {
    let row = db
        .query(
            "SELECT expires_at FROM workflow_builder_lease_tickets
             INDEXED BY workflow_builder_lease_tickets_due
             ORDER BY expires_at, task_id, attempt, generation LIMIT 1",
            &[],
        )
        .map_err(|_| Failure::internal())?
        .pop();
    row.as_ref()
        .map(|row| deadline_micros(row).map(|micros| (micros - 1) / MICROS_PER_SECOND + 1))
        .transpose()
}

#[derive(Deserialize)]
struct DueTicket {
    task_id: String,
    attempt: i64,
    generation: i64,
    grant_id: String,
    expires_at: i64,
    live_identity: i64,
}

/// Consume a bounded batch of due tickets inside the caller's write transaction.
/// Both stale discards and current tickets count toward the returned batch size.
pub fn expire_due_builder_wakes(db: &dyn Db, now_micros: i64) -> Result<usize, Failure> {
    if now_micros < 0 {
        return Err(Failure::internal());
    }
    let due = db
        .query(
            "SELECT ticket.task_id, ticket.attempt, ticket.generation,
                    ticket.grant_id, ticket.expires_at,
                    EXISTS (
                      SELECT 1
                      FROM workflow_role_lease_claims lease
                      JOIN task_workflow_pins pin ON pin.task_id = lease.task_id AND pin.digest = lease.digest
                      JOIN workflow_attempt_effective_enrollments enrollment
                        ON enrollment.task_id = lease.task_id AND enrollment.attempt = lease.attempt
                       AND enrollment.digest = lease.digest AND enrollment.work_revision = lease.work_revision
                       AND enrollment.actor = lease.holder AND enrollment.grant_id = lease.grant_id
                      WHERE lease.task_id = ticket.task_id AND lease.attempt = ticket.attempt
                        AND lease.generation = ticket.generation AND lease.grant_id = ticket.grant_id
                        AND lease.expires_at = ticket.expires_at AND lease.role = ?2 AND lease.digest = ?3
                        AND pin.state = ?4
                        AND NOT EXISTS (
                            SELECT 1 FROM workflow_attempts newer
                            WHERE newer.task_id = ticket.task_id AND newer.attempt > ticket.attempt
                        )
                        AND NOT EXISTS (
                            SELECT 1 FROM workflow_role_lease_claims newer
                            WHERE newer.task_id = ticket.task_id AND newer.attempt = ticket.attempt
                              AND newer.role = ?2 AND newer.generation > ticket.generation
                        )
                        AND NOT EXISTS (
                            SELECT 1 FROM workflow_attempt_receipts receipt
                            WHERE receipt.task_id = ticket.task_id AND receipt.attempt = ticket.attempt
                              AND receipt.transition = ?5
                        )
                    ) AS live_identity
             FROM workflow_builder_lease_tickets ticket INDEXED BY workflow_builder_lease_tickets_due
             WHERE ticket.expires_at <= ?1
             ORDER BY ticket.expires_at, ticket.task_id, ticket.attempt, ticket.generation LIMIT ?6",
            &[
                json!(now_micros),
                json!(BUILDER),
                json!(PHASE_CHILD_PREVIEW_DIGEST),
                json!(ARTIFACT_READY),
                json!(SUBMIT_TRANSITION),
                json!(EXPIRY_BATCH),
            ],
        )
        .map_err(|_| Failure::internal())?;

    let mut consumed = 0;
    for row in due {
        let ticket: DueTicket = serde_json::from_value(row).map_err(|_| Failure::internal())?;
        if ticket.expires_at <= 0 || ticket.attempt <= 0 || ticket.generation <= 0 {
            return Err(Failure::internal());
        }
        let removed = db
            .query(
                "DELETE FROM workflow_builder_lease_tickets
                 WHERE task_id = ?1 AND attempt = ?2 AND generation = ?3
                   AND grant_id = ?4 AND expires_at = ?5
                 RETURNING grant_id",
                &[
                    json!(ticket.task_id),
                    json!(ticket.attempt),
                    json!(ticket.generation),
                    json!(ticket.grant_id),
                    json!(ticket.expires_at),
                ],
            )
            .map_err(|_| Failure::internal())?;
        if removed.is_empty() {
            continue;
        }
        consumed += 1;
        if ticket.live_identity == 1 {
            db.query(
                "INSERT INTO workflow_builder_wake_versions (grant_id, version) VALUES (?1, 1)
                 ON CONFLICT(grant_id) DO UPDATE SET version = version + 1",
                &[json!(ticket.grant_id)],
            )
            .map_err(|_| Failure::internal())?;
        }
    }
    Ok(consumed)
}

#[cfg(test)]
mod tests {
    use super::*;

    use rusqlite::{Connection, params_from_iter, types::ValueRef};

    struct TestDb(Connection);

    impl Db for TestDb {
        fn query(&self, sql: &str, args: &[Value]) -> Result<Vec<Value>, String> {
            let bound = args.iter().map(|arg| match arg {
                Value::Number(number) => rusqlite::types::Value::Integer(number.as_i64().unwrap()),
                Value::String(text) => rusqlite::types::Value::Text(text.clone()),
                _ => panic!("unexpected parameter {arg}"),
            });
            let mut statement = self.0.prepare(sql).map_err(|error| error.to_string())?;
            let columns: Vec<_> = statement
                .column_names()
                .into_iter()
                .map(str::to_owned)
                .collect();
            statement
                .query_map(params_from_iter(bound), |row| {
                    let mut result = serde_json::Map::new();
                    for (index, column) in columns.iter().enumerate() {
                        let value = match row.get_ref(index)? {
                            ValueRef::Integer(n) => json!(n),
                            ValueRef::Text(text) => json!(std::str::from_utf8(text).unwrap()),
                            value => panic!("unexpected column {column}: {value:?}"),
                        };
                        result.insert(column.clone(), value);
                    }
                    Ok(Value::Object(result))
                })
                .map_err(|error| error.to_string())?
                .collect::<rusqlite::Result<_>>()
                .map_err(|error| error.to_string())
        }
    }

    #[test]
    fn expiry_consumes_equal_deadlines_once_and_only_bumps_current_identity() {
        let db = TestDb(Connection::open_in_memory().unwrap());
        db.0.execute_batch(
            "CREATE TABLE workflow_builder_wake_versions (grant_id TEXT PRIMARY KEY, version INTEGER);
             CREATE TABLE workflow_builder_lease_tickets (task_id, attempt, generation, grant_id, expires_at);
             CREATE INDEX workflow_builder_lease_tickets_due ON workflow_builder_lease_tickets
                 (expires_at, task_id, attempt, generation);
             CREATE TABLE workflow_role_lease_claims
                 (task_id, attempt, generation, grant_id, expires_at, holder, role, digest, work_revision);
             CREATE TABLE task_workflow_pins (task_id, digest, state);
             CREATE TABLE workflow_attempt_effective_enrollments
                 (task_id, attempt, digest, work_revision, actor, grant_id);
             CREATE TABLE workflow_attempts (task_id, attempt);
             CREATE TABLE workflow_attempt_receipts (task_id, attempt, transition);",
        ).unwrap();
        // All rows tie at one deadline. They include stale generations, a
        // noncurrent attempt, a committed receipt and an exact outstanding lease.
        let due = 2_000_001;
        for task in ["current", "stale-attempt", "stale-generation", "committed"] {
            db.0.execute(
                "INSERT INTO workflow_builder_lease_tickets VALUES (?1, 1, 1, ?1, ?2)",
                rusqlite::params![task, due],
            )
            .unwrap();
            db.0.execute(
                "INSERT INTO workflow_role_lease_claims VALUES (?1, 1, 1, ?1, ?2, 'actor', ?3, ?4, 1)",
                rusqlite::params![task, due, BUILDER, PHASE_CHILD_PREVIEW_DIGEST],
            ).unwrap();
            db.0.execute(
                "INSERT INTO task_workflow_pins VALUES (?1, ?2, ?3)",
                rusqlite::params![task, PHASE_CHILD_PREVIEW_DIGEST, ARTIFACT_READY],
            )
            .unwrap();
            db.0.execute(
                "INSERT INTO workflow_attempt_effective_enrollments VALUES (?1, 1, ?2, 1, 'actor', ?1)",
                rusqlite::params![task, PHASE_CHILD_PREVIEW_DIGEST],
            ).unwrap();
        }
        db.0.execute(
            "INSERT INTO workflow_attempts VALUES ('stale-attempt', 2)",
            [],
        )
        .unwrap();
        db.0.execute(
            "INSERT INTO workflow_role_lease_claims
             SELECT task_id, attempt, 2, grant_id, expires_at + 1, holder, role, digest, work_revision
             FROM workflow_role_lease_claims WHERE task_id = 'stale-generation'",
            [],
        ).unwrap();
        db.0.execute(
            "INSERT INTO workflow_attempt_receipts VALUES ('committed', 1, ?1)",
            [SUBMIT_TRANSITION],
        )
        .unwrap();
        for n in 0..125 {
            db.0.execute(
                "INSERT INTO workflow_builder_lease_tickets VALUES (?1, 1, 1, 'removed', ?2)",
                rusqlite::params![format!("retired-{n}"), due],
            )
            .unwrap();
        }
        db.0.execute_batch("BEGIN IMMEDIATE").unwrap();
        assert_eq!(next_builder_wake_deadline(&db).unwrap(), Some(3));
        assert_eq!(expire_due_builder_wakes(&db, due - 1).unwrap(), 0);
        assert_eq!(expire_due_builder_wakes(&db, due).unwrap(), 128);
        assert_eq!(next_builder_wake_deadline(&db).unwrap(), Some(3));
        assert_eq!(expire_due_builder_wakes(&db, due).unwrap(), 1);
        assert_eq!(expire_due_builder_wakes(&db, due + 1).unwrap(), 0);
        assert_eq!(next_builder_wake_deadline(&db).unwrap(), None);
        let scope_versions = |db: &TestDb| {
            db.query(
                "SELECT grant_id, version FROM workflow_builder_wake_versions",
                &[],
            )
            .unwrap()
        };
        assert_eq!(
            scope_versions(&db),
            [json!({"grant_id": "current", "version": 1})]
        );
        db.0.execute_batch("ROLLBACK").unwrap();
        assert!(scope_versions(&db).is_empty());
        assert_eq!(next_builder_wake_deadline(&db).unwrap(), Some(3));
        db.0.execute_batch("BEGIN IMMEDIATE").unwrap();
        assert_eq!(expire_due_builder_wakes(&db, due).unwrap(), 128);
        assert_eq!(expire_due_builder_wakes(&db, due).unwrap(), 1);
        db.0.execute_batch("COMMIT").unwrap();
        assert_eq!(
            scope_versions(&db),
            [json!({"grant_id": "current", "version": 1})]
        );
        assert_eq!(next_builder_wake_deadline(&db).unwrap(), None);
    }

    #[test]
    fn managed_wake_query_requires_one_canonical_scope() {
        let path = "/projects/project/workflow/builder-ready/changes";
        assert_eq!(
            wake_query(&format!("{path}?grant=leaf-1")).unwrap(),
            ("leaf-1", DIRECT_PROFILE)
        );
        assert_eq!(
            wake_query(&format!("{path}?grant=leaf-1&profile={SCOPE_PROFILE}")).unwrap(),
            ("leaf-1", SCOPE_PROFILE)
        );
        for suffix in [
            "",
            "?grant=",
            "?grant=a&grant=b",
            "?other=leaf",
            "?grant=a%2Fb",
            "?grant=leaf-1&profile=",
            "?grant=leaf-1&profile=builder-scope-v1",
            "?grant=leaf-1&profile=builder-scope-v2&profile=builder-scope-v2",
            "?grant=&profile=builder-scope-v2",
        ] {
            assert_eq!(
                wake_query(&format!("{path}{suffix}")).unwrap_err().status,
                400
            );
        }
    }

    #[test]
    fn immutable_lease_bit_tracks_both_passes_through_expiry() {
        let deadline = 2_000_001;
        assert!(live_wake_lease(Some(deadline), deadline - 1).unwrap());
        assert!(!live_wake_lease(Some(deadline), deadline).unwrap());
        assert!(!live_wake_lease(Some(deadline), deadline + 1).unwrap());
        // A regressed observation can see the same immutable receipt active
        // again even though its deadline ticket was already consumed.
        assert!(live_wake_lease(Some(deadline), deadline - 1).unwrap());
        assert!(!live_wake_lease(Some(deadline), deadline).unwrap());
        assert!(!live_wake_lease(None, deadline - 1).unwrap());
        assert!(live_wake_lease(Some(0), deadline).is_err());
    }
}
