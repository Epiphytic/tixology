use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{Db, Failure, Operation, Reply};

pub const TICKET_ARCHIVE_SCHEMA_VERSION: u32 = 136;
const DAY: i64 = 86_400;
fn scan_sql(first_page: bool) -> String {
    let lower_comparison = if first_page { ">=" } else { ">" };
    format!(
        "SELECT n.id, n.path, s.completed_at, access.policy_generation, access.covered_until
         FROM nodes n
         LEFT JOIN task_state s ON s.task_id = n.id
         LEFT JOIN ticket_archive_access access ON access.task_id = n.id
         WHERE n.task_open = 0 AND substr(n.path,1,6) = '/task/'
            AND n.path {lower_comparison} ?1 AND n.path < ?2
         ORDER BY n.path LIMIT ?3"
    )
}

#[derive(Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Policy {
    pub(super) scope: String,
    pub(super) inactivity_seconds: i64,
    pub(super) interval_seconds: i64,
    pub(super) batch_size: i64,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            scope: String::new(),
            inactivity_seconds: 28_800,
            interval_seconds: 60,
            batch_size: 16,
        }
    }
}

impl Policy {
    fn valid(&self) -> bool {
        self.scope.starts_with("/task/")
            && self.scope.ends_with('/')
            && self.scope.len() <= 512
            && self.scope[1..self.scope.len() - 1]
                .split('/')
                .all(|segment| {
                    !segment.is_empty()
                        && segment.bytes().all(|byte| {
                            byte.is_ascii_alphanumeric()
                                || byte == b'-'
                                || byte == b'_'
                                || byte == b'.'
                        })
                        && segment != "."
                        && segment != ".."
                })
            && (1..=365 * DAY).contains(&self.inactivity_seconds)
            && (1..=DAY).contains(&self.interval_seconds)
            && (1..=64).contains(&self.batch_size)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    generation: i64,
    expires_at: i64,
}

pub(super) fn query(db: &dyn Db, sql: &str, values: &[Value]) -> Result<Vec<Value>, Failure> {
    db.query(sql, values).map_err(|_| Failure::internal())
}

pub(super) fn state(db: &dyn Db) -> Result<Option<(Value, Policy)>, Failure> {
    Ok(query(
        db,
        "SELECT * FROM ticket_archive_policy WHERE singleton = 1",
        &[],
    )?
    .pop()
    .and_then(|row| {
        let policy: Policy = serde_json::from_str(row["settings"].as_str()?).ok()?;
        policy.valid().then_some((row, policy))
    }))
}

pub(super) fn approved(db: &dyn Db, row: &Value, now: i64) -> Result<bool, Failure> {
    if row["approved_until"]
        .as_i64()
        .is_none_or(|expiry| now >= expiry)
    {
        return Ok(false);
    }
    let rows = query(
        db,
        "SELECT 1 AS invalid
         WHERE EXISTS (SELECT 1 FROM revoked_keys WHERE principal IN (?1, ?2))
            OR EXISTS (
                SELECT 1 FROM (
                    SELECT value AS grant_id, ?1 AS principal FROM json_each(?3)
                    UNION ALL
                    SELECT value AS grant_id, ?2 AS principal FROM json_each(?4)
                ) required
                WHERE NOT EXISTS (
                    SELECT 1 FROM grants g WHERE g.id = required.grant_id
                    AND g.recipient = required.principal AND g.revoked_at IS NULL
                    AND (g.expires_at IS NULL OR g.expires_at > ?5)
                )
            )",
        &[
            row["configured_by"].clone(),
            row["approved_by"].clone(),
            row["configured_grants"].clone(),
            row["approved_grants"].clone(),
            json!(now),
        ],
    )?;
    Ok(rows.is_empty())
}

fn batch(db: &dyn Db, row: &Value, policy: &Policy, now: i64) -> Result<(Value, String), Failure> {
    let upper = format!("{}0", &policy.scope[..policy.scope.len() - 1]);
    let cursor = row["cursor"].as_str().ok_or_else(Failure::internal)?;
    let lower = cursor.max(&policy.scope);
    let rows = query(
        db,
        &scan_sql(cursor.is_empty()),
        &[json!(lower), json!(upper), json!(policy.batch_size + 1)],
    )?;
    let cap = policy.batch_size as usize;
    let policy_generation = row["generation"].clone();
    let mut scanned = 0;
    let mut unknown_completion = 0;
    let mut within_threshold = 0;
    let mut unknown_access = 0;
    let mut retained = 0;
    let mut candidates_pending_replay_check = 0;
    let mut last = "";
    for row in rows.iter().take(cap) {
        scanned += 1;
        last = row["path"].as_str().ok_or_else(Failure::internal)?;
        match row["completed_at"]
            .as_i64()
            .filter(|time| (1..=now).contains(time))
        {
            None => unknown_completion += 1,
            Some(time) if now - time <= policy.inactivity_seconds => within_threshold += 1,
            Some(time) => {
                let access = row["covered_until"]
                    .as_i64()
                    .filter(|coverage| (1..=now.saturating_add(60)).contains(coverage));
                if let Some(access) =
                    access.filter(|_| row["policy_generation"] == policy_generation)
                {
                    if now.saturating_sub(time.max(access)) <= policy.inactivity_seconds {
                        within_threshold += 1;
                    } else if archive_retained(db, &row["id"], &row["path"])? {
                        retained += 1;
                    } else {
                        candidates_pending_replay_check += 1;
                    }
                } else {
                    unknown_access += 1;
                }
            }
        }
    }
    let report = json!({
        "scanned": scanned, "candidates_pending_replay_check": candidates_pending_replay_check, "archived": 0, "failed": 0,
        "exclusions": { "unknown_completion": unknown_completion,
            "within_threshold": within_threshold, "unknown_access": unknown_access, "retained": retained }
    });
    Ok((
        report,
        if rows.len() > cap {
            last.into()
        } else {
            String::new()
        },
    ))
}

pub fn next_ticket_archive_deadline(db: &dyn Db, now: i64) -> Result<Option<i64>, Failure> {
    let Some((row, _)) = state(db)? else {
        return Ok(None);
    };
    if row["paused"] == 0 && approved(db, &row, now)? {
        Ok(row["next_run"].as_i64().filter(|run| {
            row["approved_until"]
                .as_i64()
                .is_some_and(|expiry| *run < expiry)
        }))
    } else {
        Ok(None)
    }
}

/// Called by the host under its serialized project write transaction.
pub fn run_ticket_archive_preview(db: &dyn Db, now: i64) -> Result<(), Failure> {
    let Some((row, policy)) = state(db)? else {
        return Ok(());
    };
    if row["paused"] != 0
        || !approved(db, &row, now)?
        || row["next_run"].as_i64().is_none_or(|run| run > now)
    {
        return Ok(());
    }
    let (report, cursor) = batch(db, &row, &policy, now)?;
    query(
        db,
        "UPDATE ticket_archive_policy SET cursor = ?1, next_run = ?2, last_report = ?3",
        &[
            json!(cursor),
            json!(now.saturating_add(policy.interval_seconds)),
            json!(report.to_string()),
        ],
    )?;
    Ok(())
}

pub fn maintain_ticket_archive(db: &dyn Db, now: i64) -> (Option<i64>, Option<Failure>) {
    match run_ticket_archive_preview(db, now).and_then(|()| next_ticket_archive_deadline(db, now)) {
        Ok(deadline) => (deadline, None),
        Err(error) => {
            // Retry only if the policy still permits a wake at that time.
            let retry_at = now.saturating_add(30);
            let deadline = next_ticket_archive_deadline(db, retry_at)
                .ok()
                .flatten()
                .map(|deadline| {
                    if deadline <= now {
                        // Keep other project deadlines and intervening requests from
                        // starting this archive preview again before the retry.
                        let _ = query(
                            db,
                            "UPDATE ticket_archive_policy SET next_run = ?1 WHERE next_run = ?2",
                            &[json!(retry_at), json!(deadline)],
                        );
                        retry_at
                    } else {
                        deadline
                    }
                });
            (deadline, Some(error))
        }
    }
}

// Keep even an expired residual lease. Normal completion removes it, so a
// lease on a closed node is ambiguous until maintenance clears the row.
const ARCHIVE_RETENTION_SQL: &str = "SELECT
        EXISTS (SELECT 1 FROM ticket_archive_holds WHERE task_id = ?1)
        OR EXISTS (SELECT 1 FROM task_leases WHERE task_id = ?1)
        OR EXISTS (SELECT 1 FROM task_detached_review WHERE task_id = ?1 AND state <> 'completed')
        OR EXISTS (SELECT 1 FROM task_detached_review_receipts WHERE task_id = ?1)
        OR EXISTS (SELECT 1 FROM task_workflow_pins WHERE task_id = ?1)
        OR EXISTS (SELECT 1 FROM task_lifecycle_pins WHERE task_id = ?1)
        OR EXISTS (SELECT 1 FROM task_lifecycle_review_evidence WHERE task_id = ?1)
        OR EXISTS (SELECT 1 FROM task_work_state WHERE task_id = ?1 AND pending_revision IS NOT NULL)
        OR EXISTS (SELECT 1 FROM rdf_linked_claim_context WHERE task_id = ?1)
        OR EXISTS (SELECT 1 FROM rdf_linked_claim_link_gaps WHERE task_id = ?1)
        OR EXISTS (SELECT 1 FROM task_revision_context WHERE task_id = ?1)
        OR EXISTS (SELECT 1 FROM task_claim_acquisitions WHERE task_id = ?1)
        OR EXISTS (SELECT 1 FROM task_work_revisions WHERE task_id = ?1)
        OR EXISTS (SELECT 1 FROM workflow_transition_receipts WHERE task_id = ?1)
        OR EXISTS (SELECT 1 FROM workflow_attempt_receipts WHERE task_id = ?1)
        OR EXISTS (SELECT 1 FROM workflow_attempts WHERE task_id = ?1)
        OR EXISTS (SELECT 1 FROM task_progress_handoffs WHERE task_id = ?1)
        OR EXISTS (SELECT 1 FROM task_revision_completions WHERE task_id = ?1)
        OR EXISTS (SELECT 1 FROM task_completion_suggestions WHERE task_id = ?1)
        OR EXISTS (SELECT 1 FROM task_resolution_events WHERE task_id = ?1)
        OR EXISTS (SELECT 1 FROM task_turn_updates WHERE task_id = ?1)
        OR EXISTS (SELECT 1 FROM import_tasks WHERE task_id = ?1)
        OR EXISTS (SELECT 1 FROM human_condition_gates WHERE task_id = ?1)
        OR EXISTS (SELECT 1 FROM ticket_archive_replay_references WHERE reference IN ('', ?1, ?2))
        OR EXISTS (SELECT 1 FROM ticket_archive_documents WHERE task_id = ?1)
        AS retained";

pub(super) fn archive_retained(db: &dyn Db, id: &Value, path: &Value) -> Result<bool, Failure> {
    let row = query(db, ARCHIVE_RETENTION_SQL, &[id.clone(), path.clone()])?
        .pop()
        .ok_or_else(Failure::internal)?;
    match row["retained"].as_i64() {
        Some(0) => Ok(false),
        Some(1) => Ok(true),
        _ => Err(Failure::internal()),
    }
}

/// Recheck an uploaded snapshot inside the host's serialized write transaction.
/// The host must authenticate object readback before calling this primitive.
/// Production callers must separately qualify exact-document readers and replay.
#[cfg(test)]
fn compact_eligible_ticket(
    db: &dyn Db,
    cold: &crate::ticket_archive_document::ColdTicketDocument,
    expected_policy_generation: i64,
    now: i64,
) -> Result<(), Failure> {
    let changed = || Failure::new(409, "ticket no longer eligible for archiving");
    let (policy_row, policy) = state(db)?.ok_or_else(changed)?;
    if policy_row["generation"] != expected_policy_generation
        || policy_row["paused"] != 0
        || policy_row["configured_by"] == policy_row["approved_by"]
        || !approved(db, &policy_row, now)?
    {
        return Err(changed());
    }
    // Preview accepts deployment operator authority without stored grants.
    // Eviction requires independently revalidatable project root evidence.
    for field in ["configured_grants", "approved_grants"] {
        let grants = policy_row[field].as_str().ok_or_else(changed)?;
        let roots = query(
            db,
            "SELECT count(DISTINCT branch) AS roots FROM grants
             WHERE id IN (SELECT value FROM json_each(?1))
             AND parent_id IS NULL AND delegable = 1 AND coalesce(deployment_depth, depth) = 1
             AND ((branch = '/task/' AND actions & 7 = 7)
                  OR (branch = '/spec/' AND actions & 3 = 3)
                  OR (branch = '/history/' AND actions & 9 = 9))",
            &[json!(grants)],
        )?;
        if roots.first().is_none_or(|row| row["roots"] != 3) {
            return Err(changed());
        }
    }
    let row = query(db,
        "SELECT n.id,n.path,n.version,n.task_open,s.completed_at,a.policy_generation,a.covered_until
         FROM nodes n JOIN task_state s ON s.task_id=n.id
         JOIN ticket_archive_access a ON a.task_id=n.id WHERE n.id=?1",
        &[json!(cold.task_id)],
    )?.pop().ok_or_else(changed)?;
    let path = row["path"].as_str().ok_or_else(changed)?;
    let coverage = row["covered_until"].as_i64().ok_or_else(changed)?;
    if !path.starts_with(&policy.scope)
        || row["task_open"] != 0
        || row["version"] != cold.node_version
        || row["completed_at"] != cold.completed_at
        || row["policy_generation"] != expected_policy_generation
        || !(1..=now).contains(&cold.completed_at)
        || !(1..=now).contains(&coverage)
        || now.saturating_sub(coverage.max(cold.completed_at)) <= policy.inactivity_seconds
        || archive_retained(db, &row["id"], &row["path"])?
    {
        return Err(changed());
    }
    crate::ticket_archive_document::compact_ticket_document(db, cold)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ArchiveHold {
    held: bool,
}

impl Operation<'_> {
    pub(super) fn record_archive_access(&self, id: &str, path: &str) -> Result<(), Failure> {
        let Some((row, policy)) = state(self.db)? else {
            return Ok(());
        };
        if !path.starts_with(&policy.scope) {
            return Ok(());
        }
        // A repeated detail read updates coverage only after the existing
        // minute expires. Policy changes invalidate previous coverage.
        query(
            self.db,
            "INSERT INTO ticket_archive_access(task_id, policy_generation, covered_until)
             SELECT n.id, ?2, ?3 FROM nodes n JOIN task_state s ON s.task_id=n.id
             WHERE n.id=?1 AND n.task_open=0 AND s.completed_at BETWEEN 1 AND ?4
             ON CONFLICT(task_id) DO UPDATE SET
                policy_generation=excluded.policy_generation, covered_until=excluded.covered_until
             WHERE ticket_archive_access.policy_generation <> excluded.policy_generation
                OR ticket_archive_access.covered_until <= ?4",
            &[
                json!(id),
                row["generation"].clone(),
                json!(self.req.now.saturating_add(60)),
                json!(self.req.now),
            ],
        )?;
        Ok(())
    }

    pub(super) fn set_ticket_archive_hold(&self, id: &str) -> Result<Reply, Failure> {
        self.project_administrator_grants()?;
        let (row, policy) =
            state(self.db)?.ok_or_else(|| Failure::new(404, "archive policy is disabled"))?;
        let node = self.load_node(id)?;
        if !node.path.starts_with(&policy.scope) {
            return Err(Failure::new(404, "task outside archive policy scope"));
        }
        let ArchiveHold { held } = self.parse()?;
        self.consume_event()?;
        let statement = if held {
            "INSERT OR IGNORE INTO ticket_archive_holds VALUES (?1)"
        } else {
            "DELETE FROM ticket_archive_holds WHERE task_id=?1"
        };
        query(self.db, statement, &[json!(id)])?;
        query(
            self.db,
            "INSERT INTO ticket_archive_policy_audit VALUES (?1, ?2, ?3, ?4, ?5)",
            &[
                json!(self.req.event_id),
                row["generation"].clone(),
                json!(self.req.principal),
                json!(format!("{}:{id}", if held { "hold" } else { "release" })),
                json!(self.req.now),
            ],
        )?;
        Ok(Reply {
            status: 200,
            body: json!({ "id": id, "held": held }),
        })
    }

    pub(super) fn ticket_archive(&self, action: &str) -> Result<Reply, Failure> {
        let actor_grants = self.project_administrator_grants()?;
        let reply = |body| Ok(Reply { status: 200, body });
        let now = self.req.now;
        let principal = json!(self.req.principal);
        let existing = state(self.db)?;
        if action == "read" {
            return reply(existing.map_or_else(|| json!({"configured": false}), |(row, policy)| {
                json!({
                    "configured": true, "policy": policy, "generation": row["generation"],
                    "paused": row["paused"] != 0, "approved_until": row["approved_until"],
                    "next_run": row["next_run"],
                    "last_report": row["last_report"].as_str().and_then(|report| serde_json::from_str::<Value>(report).ok())
                })
            }));
        }

        let grant_ids = serde_json::to_string(&actor_grants).map_err(|_| Failure::internal())?;
        let generation = if action == "configure" {
            let policy: Policy = self.parse()?;
            if !policy.valid() {
                return Err(Failure::bad_request("invalid archive policy"));
            }
            let settings = serde_json::to_string(&policy).map_err(|_| Failure::internal())?;
            query(self.db,
                "INSERT INTO ticket_archive_policy (singleton, generation, settings, configured_by, configured_grants, paused)
                 VALUES (1, 1, ?1, ?2, ?3, 1)
                 ON CONFLICT(singleton) DO UPDATE SET generation = generation + 1, settings = ?1,
                 configured_by = ?2, configured_grants = ?3, approved_by = NULL,
                 approved_grants = NULL, approved_until = NULL, paused = 1,
                 cursor = '', next_run = 0, last_report = NULL RETURNING generation",
                &[json!(settings), principal.clone(), json!(grant_ids)],
            )?.pop().ok_or_else(Failure::internal)?["generation"].clone()
        } else {
            let (row, policy) =
                existing.ok_or_else(|| Failure::new(404, "archive policy is disabled"))?;
            if action == "preview" {
                return reply(batch(self.db, &row, &policy, now)?.0);
            }
            let mut generation = row["generation"].as_i64().ok_or_else(Failure::internal)?;
            match action {
                "approve" => {
                    let input: Approval = self.parse()?;
                    if row["configured_by"] == principal {
                        return Err(Failure::forbidden());
                    }
                    if input.generation != generation {
                        return Err(Failure::new(409, "archive policy generation changed"));
                    }
                    let max = self
                        .project_administrator_deadline()?
                        .into_iter()
                        .chain(self.credential_expires_at)
                        .chain([now.saturating_add(30 * DAY)])
                        .min()
                        .ok_or_else(Failure::internal)?;
                    if input.expires_at <= now || input.expires_at > max {
                        return Err(Failure::bad_request("invalid archive approval expiry"));
                    }
                    query(
                        self.db,
                        "UPDATE ticket_archive_policy SET approved_by = ?1, approved_until = ?2,
                         approved_grants = ?3, paused = 1",
                        &[principal.clone(), json!(input.expires_at), json!(grant_ids)],
                    )?;
                }
                "pause" | "resume" => {
                    self.parse_empty()?;
                    if action == "resume" && !approved(self.db, &row, now)? {
                        return Err(Failure::forbidden());
                    }
                    query(
                        self.db,
                        "UPDATE ticket_archive_policy SET paused = ?1",
                        &[json!(i64::from(action == "pause"))],
                    )?;
                }
                "revoke" => {
                    self.parse_empty()?;
                    generation = generation.checked_add(1).ok_or_else(Failure::internal)?;
                    query(
                        self.db,
                        "UPDATE ticket_archive_policy SET generation = ?1, paused = 1,
                         approved_by = NULL, approved_grants = NULL, approved_until = NULL",
                        &[json!(generation)],
                    )?;
                }
                _ => return Err(Failure::internal()),
            }
            json!(generation)
        };
        query(
            self.db,
            "INSERT INTO ticket_archive_policy_audit VALUES (?1, ?2, ?3, ?4, ?5)",
            &[
                json!(self.req.event_id),
                generation.clone(),
                principal,
                json!(action),
                json!(now),
            ],
        )?;
        reply(json!({"generation": generation}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MIGRATIONS, Request, authority::rdf_validation_tests::Sqlite};
    use rusqlite::Connection;
    use std::sync::atomic::{AtomicU64, Ordering};

    const ACCOUNT: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

    fn call(
        db: &Sqlite,
        now: i64,
        method: &str,
        route: &str,
        body: Value,
    ) -> Result<Reply, Failure> {
        call_authenticated(db, now, method, route, body, "nostr")
    }

    fn call_authenticated(
        db: &Sqlite,
        now: i64,
        method: &str,
        route: &str,
        body: Value,
        mechanism: &'static str,
    ) -> Result<Reply, Failure> {
        static EVENT: AtomicU64 = AtomicU64::new(1);
        crate::dispatch_authenticated_project(
            db,
            &Request {
                method: method.into(),
                route: route.into(),
                body: body.to_string().into_bytes(),
                principal: ACCOUNT.into(),
                event_id: format!("{:064x}", EVENT.fetch_add(1, Ordering::Relaxed)),
                valid_until: now + 60,
                now,
                operator: ACCOUNT.into(),
            },
            "fixture",
            now * 1_000_000,
            None,
            None,
            mechanism,
            None,
        )
    }

    fn fixture(schema: usize) -> Sqlite {
        let db = Sqlite(Connection::open_in_memory().unwrap());
        for migration in &MIGRATIONS[..schema] {
            db.0.execute_batch(migration).unwrap();
        }
        call(&db, 100, "POST", "/bootstrap", json!({"recipient":ACCOUNT})).unwrap();
        db
    }

    #[test]
    fn foreground_archive_coverage_is_scoped_coalesced_and_generation_bound() {
        let db = fixture(MIGRATIONS.len());
        db.0.execute_batch(
            "INSERT INTO nodes(id,path,title,document,version,task_open) VALUES
             ('old','/task/covered/old/','Old','null',1,0),
             ('outside','/task/outside/','Outside','null',1,0);
             INSERT INTO task_state(task_id,completed_at) VALUES ('old',100),('outside',100);",
        )
        .unwrap();
        let policy = "/archive/policy";
        let preview = "/archive/preview";
        let foreground = "/nodes/old?access=foreground";
        call(&db, 200, "GET", foreground, Value::Null).unwrap();
        call(
            &db,
            200,
            "PUT",
            policy,
            json!({"scope":"/task/covered/", "inactivity_seconds":10}),
        )
        .unwrap();

        let before = db.0.total_changes();
        call(&db, 200, "GET", "/nodes/old", Value::Null).unwrap();
        call(
            &db,
            200,
            "GET",
            "/nodes/outside?access=foreground",
            Value::Null,
        )
        .unwrap();
        let bearer =
            call_authenticated(&db, 200, "GET", foreground, Value::Null, "jwt_bearer").unwrap();
        assert_eq!(bearer.body["id"], "old");
        assert_eq!(db.0.total_changes(), before);
        assert_eq!(
            call(&db, 200, "GET", preview, Value::Null).unwrap().body["exclusions"]["unknown_access"],
            1
        );

        for now in 200..260 {
            call(&db, now, "GET", foreground, Value::Null).unwrap();
        }
        assert_eq!(db.0.total_changes(), before + 1);
        assert_eq!(
            call(&db, 270, "GET", preview, Value::Null).unwrap().body["exclusions"]["within_threshold"],
            1
        );
        assert_eq!(
            call(&db, 271, "GET", preview, Value::Null).unwrap().body["candidates_pending_replay_check"],
            1
        );

        db.0.execute(
            "UPDATE task_state SET completed_at=271 WHERE task_id='old'",
            [],
        )
        .unwrap();
        assert_eq!(
            call(&db, 281, "GET", preview, Value::Null).unwrap().body["exclusions"]["within_threshold"],
            1
        );
        call(
            &db,
            282,
            "PUT",
            policy,
            json!({"scope":"/task/", "inactivity_seconds":10}),
        )
        .unwrap();
        assert_eq!(
            call(&db, 282, "GET", preview, Value::Null).unwrap().body["exclusions"]["unknown_access"],
            2
        );
        call(&db, 282, "GET", foreground, Value::Null).unwrap();
        assert_eq!(
            call(&db, 282, "GET", preview, Value::Null).unwrap().body["exclusions"]["within_threshold"],
            1
        );
    }

    #[test]
    fn archive_retains_holds_rdf_context_and_residual_leases() {
        let db = fixture(MIGRATIONS.len());
        db.0.execute_batch(
            "INSERT INTO nodes(id,path,title,document,version,task_open) VALUES
            ('keep','/task/keep/','Keep','null',1,0);
            INSERT INTO task_state(task_id,completed_at) VALUES ('keep',100);",
        )
        .unwrap();
        call(
            &db,
            200,
            "PUT",
            "/archive/policy",
            json!({"scope":"/task/", "inactivity_seconds":1}),
        )
        .unwrap();
        call(
            &db,
            200,
            "GET",
            "/nodes/keep?access=foreground",
            Value::Null,
        )
        .unwrap();
        let check = || {
            call(&db, 262, "GET", "/archive/preview", Value::Null)
                .unwrap()
                .body
        };
        assert_eq!(check()["candidates_pending_replay_check"], 1);

        let plan = query(
            &db,
            &format!("EXPLAIN QUERY PLAN {ARCHIVE_RETENTION_SQL}"),
            &[json!("keep"), json!("/task/keep/")],
        )
        .unwrap();
        assert_eq!(
            plan.iter()
                .filter(|row| row["detail"]
                    .as_str()
                    .is_some_and(|step| step.starts_with("SEARCH ")))
                .count(),
            25,
            "{plan:?}"
        );
        assert!(
            !plan.iter().any(|row| row["detail"]
                .as_str()
                .is_some_and(|step| step.starts_with("SCAN ") && step != "SCAN CONSTANT ROW")),
            "{plan:?}"
        );

        db.0.execute(
            "INSERT INTO task_work_revisions(task_id,revision,author,recorded_at,content)
             VALUES ('keep',1,'fixture',100,'{}')",
            [],
        )
        .unwrap();
        assert_eq!(check()["exclusions"]["retained"], 1);
        db.0.execute("DELETE FROM task_work_revisions", []).unwrap();

        let hold = "/archive/holds/keep";
        call(&db, 262, "PUT", hold, json!({"held":true})).unwrap();
        assert_eq!(check()["exclusions"]["retained"], 1);
        call(&db, 262, "PUT", hold, json!({"held":false})).unwrap();
        assert_eq!(check()["candidates_pending_replay_check"], 1);

        db.0.execute("INSERT INTO rdf_linked_claim_context VALUES ('keep')", [])
            .unwrap();
        assert_eq!(check()["exclusions"]["retained"], 1);
        db.0.execute("DELETE FROM rdf_linked_claim_context", [])
            .unwrap();
        db.0.execute(
            "INSERT INTO task_leases(task_id,owner,token,claimed_at,expires_at)
             VALUES ('keep','fixture','fixture',150,151)",
            [],
        )
        .unwrap();
        assert_eq!(check()["exclusions"]["retained"], 1);
    }

    #[test]
    fn archive_replay_index_backfills_and_tracks_exact_receipt_references() {
        let db = fixture(138);
        db.0.execute_batch(
            "INSERT INTO task_handoffs(principal,idempotency_key,request_digest,response)
             VALUES ('fixture','handoff','digest','{\"task\":{\"id\":\"old\"}}');
             INSERT INTO phase_plan_receipts VALUES
               ('fixture','phase','digest','{\"task_ids\":{\"build\":\"planned\"},\"relationships\":[{\"from_id\":\"planned\",\"to_id\":\"external\"}]}');",
        )
        .unwrap();
        db.0.execute_batch(MIGRATIONS[138]).unwrap();
        let retained =
            |id: &str| archive_retained(&db, &json!(id), &json!(format!("/task/{id}/"))).unwrap();
        assert!(retained("old"));
        db.0.execute_batch(
            "INSERT INTO nodes(id,path,title) VALUES
               ('root','/task/root/','Root'), ('source','/task/source/','Source');
             INSERT INTO workflow_root_budgets VALUES ('root','{}',100);",
        )
        .unwrap();
        db.0.execute(
            "INSERT INTO workflow_budget_finding_receipts VALUES
             ('author','root','budget','source','fingerprint',?1)",
            [json!({"child_id":"budget-child"}).to_string()],
        )
        .unwrap();
        assert!(retained("budget-child"));
        assert!(retained("planned"));
        assert!(retained("external"));
        assert!(!retained("untouched"));
        db.0.execute_batch(
            "UPDATE task_handoffs SET response = '{\"task\":{\"id\":\"new\"}}';
             INSERT INTO finding_capture_receipts VALUES
               ('fixture','capture','digest','parent','source','{\"id\":\"child\"}');",
        )
        .unwrap();
        assert!(!retained("old"));
        for id in ["new", "parent", "source", "child"] {
            assert!(retained(id), "{id}");
        }
        db.0.execute_batch("UPDATE task_handoffs SET response = 'invalid';")
            .unwrap();
        assert!(retained("untouched"));
        db.0.execute_batch("DELETE FROM task_handoffs;").unwrap();
        db.0.execute(
            "INSERT INTO task_handoffs(principal,idempotency_key,request_digest,response)
             VALUES ('fixture','long','digest',?1)",
            [json!({"task":{"id":"x".repeat(1025)}}).to_string()],
        )
        .unwrap();
        assert!(retained("untouched"));
        db.0.execute_batch("DELETE FROM task_handoffs;").unwrap();
        assert!(!retained("untouched"));
    }

    #[test]
    fn archive_compaction_rechecks_approval_coverage_replay_and_revision() {
        use crate::ticket_archive_document::{
            ColdTicketDocument, projection_fixture_document, ticket_document_digest,
        };
        let db = fixture(MIGRATIONS.len());
        let original = projection_fixture_document();
        db.0.execute(
            "INSERT INTO nodes(id,path,title,document,version,task_open)
             VALUES ('candidate','/task/candidate/','Archive fixture',?1,3,0)",
            [&original],
        )
        .unwrap();
        db.0.execute_batch(
            "INSERT INTO task_state(task_id,completed_at) VALUES ('candidate',100);
             INSERT INTO ticket_archive_access VALUES ('candidate',1,160);
             INSERT INTO grants(id,issuer,recipient,tree,branch,actions,delegable,depth)
               VALUES ('c-task','owner','conf','task','/task/',7,1,1),
                      ('c-spec','owner','conf','spec','/spec/',3,1,1),
                      ('c-history','owner','conf','history','/history/',9,1,1),
                      ('a-task','owner','approver','task','/task/',7,1,1),
                      ('a-spec','owner','approver','spec','/spec/',3,1,1),
                      ('a-history','owner','approver','history','/history/',9,1,1);
             INSERT INTO ticket_archive_policy(singleton,generation,settings,configured_by,
                     configured_grants,approved_by,approved_grants,approved_until,paused)
               VALUES (1,1,'{\"scope\":\"/task/\",\"inactivity_seconds\":30}','conf',
                       '[\"c-task\",\"c-spec\",\"c-history\"]','approver',
                       '[\"a-task\",\"a-spec\",\"a-history\"]',300,0);",
        )
        .unwrap();
        let cold = ColdTicketDocument {
            task_id: "candidate".into(),
            node_version: 3,
            completed_at: 100,
            object_key: format!("v1/{}", "a".repeat(64)),
            key_version: 1,
            original_digest: ticket_document_digest(&original),
        };
        assert!(compact_eligible_ticket(&db, &cold, 2, 200).is_err());
        assert!(compact_eligible_ticket(&db, &cold, 1, 190).is_err());
        assert!(compact_eligible_ticket(&db, &cold, 1, 300).is_err());
        for (change, revert) in [
            (
                "UPDATE grants SET revoked_at=199 WHERE id='a-task'",
                "UPDATE grants SET revoked_at=NULL WHERE id='a-task'",
            ),
            (
                "UPDATE ticket_archive_policy SET paused=1",
                "UPDATE ticket_archive_policy SET paused=0",
            ),
            (
                "UPDATE ticket_archive_access SET policy_generation=2",
                "UPDATE ticket_archive_access SET policy_generation=1",
            ),
            (
                "UPDATE nodes SET version=4 WHERE id='candidate'",
                "UPDATE nodes SET version=3 WHERE id='candidate'",
            ),
            (
                "INSERT INTO phase_plan_receipts VALUES ('a','k','d','{\"task_ids\":{\"one\":\"candidate\"}}')",
                "DELETE FROM phase_plan_receipts",
            ),
        ] {
            db.0.execute_batch(change).unwrap();
            assert!(
                compact_eligible_ticket(&db, &cold, 1, 200).is_err(),
                "{change}"
            );
            db.0.execute_batch(revert).unwrap();
        }
        db.0.execute_batch("BEGIN IMMEDIATE;").unwrap();
        compact_eligible_ticket(&db, &cold, 1, 200).unwrap();
        db.0.execute_batch("COMMIT;").unwrap();
        assert!(archive_retained(&db, &json!("candidate"), &json!("/task/candidate/")).unwrap());
    }

    #[test]
    fn compaction_requires_separate_explicit_approval() {
        let db = fixture(MIGRATIONS.len());
        let reply = call(&db, 200, "GET", "/archive/compaction", Value::Null).unwrap();
        assert_eq!(reply.body, json!({"configured": false}));
    }

    #[test]
    fn compaction_quarantines_integrity_and_bounds_transient_attempts() {
        use crate::ticket_archive_compaction::{
            UploadFailure, record_upload_failure, reserve_batch,
        };
        use crate::ticket_archive_document::projection_fixture_document;
        let db = fixture(MIGRATIONS.len());
        let document = projection_fixture_document();
        db.0.execute(
            "INSERT INTO nodes(id,path,title,document,version,task_open) VALUES
             ('first','/task/first/','First',?1,1,0), ('second','/task/second/','Second',?1,1,0)",
            [&document],
        )
        .unwrap();
        db.0.execute_batch(
            "INSERT INTO task_state(task_id,completed_at) VALUES ('first',100),('second',100);
             INSERT INTO grants(id,issuer,recipient,tree,branch,actions,delegable,depth)
               VALUES ('c-task','owner','conf','task','/task/',7,1,1),
                      ('c-spec','owner','conf','spec','/spec/',3,1,1),
                      ('c-history','owner','conf','history','/history/',9,1,1),
                      ('a-task','owner','approver','task','/task/',7,1,1),
                      ('a-spec','owner','approver','spec','/spec/',3,1,1),
                      ('a-history','owner','approver','history','/history/',9,1,1);
             INSERT INTO ticket_archive_policy(singleton,generation,settings,configured_by,
                     configured_grants,approved_by,approved_grants,approved_until,paused)
               VALUES (1,1,'{\"scope\":\"/task/\",\"inactivity_seconds\":10}','conf',
                       '[\"c-task\",\"c-spec\",\"c-history\"]','approver',
                       '[\"a-task\",\"a-spec\",\"a-history\"]',100000,0);",
        )
        .unwrap();
        assert!(reserve_batch(&db, 301, 1).unwrap().is_none());
        db.0.execute_batch(
            "INSERT INTO ticket_archive_compaction(singleton,revision,preview_generation,settings,
                configured_by,configured_grants,approved_by,approved_grants,approved_at,approved_until,paused)
             VALUES (1,1,1,'{\"max_batch_items\":2,\"max_batch_bytes\":7000,
                 \"max_daily_items\":8,\"max_daily_bytes\":64000,\"baseline_unread\":true}','conf',
                 '[\"c-task\",\"c-spec\",\"c-history\"]','approver','[\"a-task\",\"a-spec\",\"a-history\"]',230,100000,1);",
        ).unwrap();
        db.0.execute_batch("UPDATE ticket_archive_compaction SET paused=0;")
            .unwrap();
        let first = reserve_batch(&db, 360, 1).unwrap().unwrap();
        assert_eq!(first.candidates[0].task_id, "first");
        let receipt = first.candidates[0].attempt(1);
        assert!(
            record_upload_failure(
                &db,
                361,
                first.id,
                &first.candidates[0].attempt(2),
                UploadFailure::Integrity
            )
            .is_err()
        );
        record_upload_failure(&db, 361, first.id, &receipt, UploadFailure::Integrity).unwrap();
        assert!(
            record_upload_failure(&db, 362, first.id, &receipt, UploadFailure::Integrity).is_err()
        );

        for (at, key) in [(481, 1), (723, 1), (1205, 1)] {
            let batch = reserve_batch(&db, at, key).unwrap().unwrap();
            assert_eq!(batch.candidates.len(), 1);
            assert_eq!(batch.candidates[0].task_id, "second");
            record_upload_failure(
                &db,
                at + 1,
                batch.id,
                &batch.candidates[0].attempt(key),
                UploadFailure::Storage,
            )
            .unwrap();
        }
        let later = reserve_batch(&db, 5000, 1).unwrap().unwrap();
        assert!(later.candidates.is_empty());
        let rotated = reserve_batch(&db, 5060, 2).unwrap().unwrap();
        assert_eq!(rotated.candidates[0].task_id, "first");
        assert_eq!(rotated.candidates.len(), 1);
        record_upload_failure(
            &db,
            5061,
            rotated.id,
            &rotated.candidates[0].attempt(2),
            UploadFailure::Local,
        )
        .unwrap();
        assert!(reserve_batch(&db, 5700, 2).unwrap().is_none());
        assert!(
            crate::ticket_archive_compaction::next_deadline(&db, 5700)
                .unwrap()
                .unwrap()
                > 5700
        );
        let failed: i64 =
            db.0.query_row(
                "SELECT count(*) FROM ticket_archive_compaction_failures WHERE quarantined=1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(failed, 2);
    }

    #[test]
    fn compaction_reservation_bounds_uploads_and_rechecks_before_atomic_swap() {
        use crate::ticket_archive_compaction::{commit_candidate, next_deadline, reserve_batch};
        use crate::ticket_archive_document::{ColdTicketDocument, projection_fixture_document};
        let db = fixture(MIGRATIONS.len());
        let document = projection_fixture_document();
        db.0.execute(
            "INSERT INTO nodes(id,path,title,document,version,task_open) VALUES
             ('first','/task/first/','First',?1,1,0), ('second','/task/second/','Second',?1,1,0)",
            [&document],
        )
        .unwrap();
        db.0.execute_batch(
            "INSERT INTO task_state(task_id,completed_at) VALUES ('first',100),('second',100);
             INSERT INTO grants(id,issuer,recipient,tree,branch,actions,delegable,depth)
               VALUES ('c-task','owner','conf','task','/task/',7,1,1),
                      ('c-spec','owner','conf','spec','/spec/',3,1,1),
                      ('c-history','owner','conf','history','/history/',9,1,1),
                      ('a-task','owner','approver','task','/task/',7,1,1),
                      ('a-spec','owner','approver','spec','/spec/',3,1,1),
                      ('a-history','owner','approver','history','/history/',9,1,1);
             INSERT INTO ticket_archive_policy(singleton,generation,settings,configured_by,
                     configured_grants,approved_by,approved_grants,approved_until,paused)
               VALUES (1,1,'{\"scope\":\"/task/\",\"inactivity_seconds\":10}','conf',
                       '[\"c-task\",\"c-spec\",\"c-history\"]','approver',
                       '[\"a-task\",\"a-spec\",\"a-history\"]',100000,0);",
        )
        .unwrap();
        assert!(reserve_batch(&db, 301, 1).unwrap().is_none());
        db.0.execute_batch(
            "INSERT INTO ticket_archive_compaction(singleton,revision,preview_generation,settings,
                configured_by,configured_grants,approved_by,approved_grants,approved_at,approved_until,paused)
             VALUES (1,1,1,'{\"max_batch_items\":2,\"max_batch_bytes\":7000,
                 \"max_daily_items\":2,\"max_daily_bytes\":14000,\"baseline_unread\":true}','conf',
                 '[\"c-task\",\"c-spec\",\"c-history\"]','approver','[\"a-task\",\"a-spec\",\"a-history\"]',230,100000,1);",
        ).unwrap();
        assert!(reserve_batch(&db, 300, 1).unwrap().is_none());
        db.0.execute_batch("UPDATE ticket_archive_compaction SET paused=0;")
            .unwrap();
        let reserve = |now| {
            db.0.execute_batch("BEGIN IMMEDIATE;").unwrap();
            let result = reserve_batch(&db, now, 1).unwrap();
            db.0.execute_batch("COMMIT;").unwrap();
            result
        };
        assert!(reserve(300).unwrap().candidates.is_empty()); // Exact inactivity boundary
        let first = reserve(360).unwrap();
        assert_eq!(first.candidates.len(), 1);
        assert_eq!(first.candidates[0].task_id, "first");
        assert_eq!(first.candidates[0].original, document);
        let reference =
            |entry: &crate::ticket_archive_compaction::CompactionCandidate| ColdTicketDocument {
                task_id: entry.task_id.clone(),
                node_version: entry.node_version,
                completed_at: entry.completed_at,
                original_digest: entry.original_digest.clone(),
                object_key: format!("v1/{}", "d".repeat(64)),
                key_version: 1,
            };
        let first_ref = reference(&first.candidates[0]);
        db.0.execute_batch("INSERT INTO ticket_archive_access VALUES ('first',1,421);")
            .unwrap();
        assert!(commit_candidate(&db, 361, first.id, &first_ref).is_err());

        // Keep the original document and revision through the task's lifecycle.
        // Isolate the completion witness from the separate node version fence.
        db.0.execute_batch(
            "UPDATE nodes SET task_open=1 WHERE id='first';
             UPDATE task_state SET completed_at=NULL WHERE task_id='first';
             UPDATE ticket_archive_access SET covered_until=290 WHERE task_id='first';",
        )
        .unwrap();
        assert_eq!(
            commit_candidate(&db, 362, first.id, &first_ref)
                .unwrap_err()
                .status,
            409
        );
        db.0.execute_batch(
            "UPDATE nodes SET task_open=0 WHERE id='first';
             UPDATE task_state SET completed_at=363 WHERE task_id='first';",
        )
        .unwrap();
        let eligible_again = call(&db, 374, "GET", "/archive/preview", Value::Null)
            .unwrap()
            .body;
        assert_eq!(eligible_again["candidates_pending_replay_check"], 1);
        // Reusing the old locator fails even after enough inactivity.
        assert_eq!(
            commit_candidate(&db, 374, first.id, &first_ref)
                .unwrap_err()
                .status,
            409
        );
        // Relabeling the old locator with the new completion cannot
        // match the original reservation, either.
        let relabeled = ColdTicketDocument {
            completed_at: 363,
            ..first_ref.clone()
        };
        assert_eq!(
            commit_candidate(&db, 374, first.id, &relabeled)
                .unwrap_err()
                .status,
            409
        );
        assert_eq!(
            query(
                &db,
                "SELECT document,version FROM nodes WHERE id='first'",
                &[],
            )
            .unwrap(),
            vec![json!({"document": document, "version": first_ref.node_version})]
        );
        assert!(reserve(400).is_none()); // Duplicate or early alarm cannot retry upload
        assert!(reserve(420).is_none()); // In-flight reservations are never overwritten
        let second = reserve(480).unwrap();
        assert_eq!(second.candidates.len(), 1);
        assert_eq!(second.candidates[0].task_id, "second");
        assert!(commit_candidate(&db, 481, first.id, &first_ref).is_err());
        let second_ref = reference(&second.candidates[0]);
        db.0.execute_batch("INSERT INTO projected_grant_parents VALUES ('a-task','lost-root');")
            .unwrap();
        assert!(commit_candidate(&db, 481, second.id, &second_ref).is_err());
        db.0.execute_batch("DELETE FROM projected_grant_parents;")
            .unwrap();
        db.0.execute_batch("UPDATE grants SET revoked_at=481 WHERE id='a-task';")
            .unwrap();
        assert!(commit_candidate(&db, 481, second.id, &second_ref).is_err());
        db.0.execute_batch("UPDATE grants SET revoked_at=NULL WHERE id='a-task';")
            .unwrap();
        assert!(
            commit_candidate(
                &db,
                481,
                second.id,
                &ColdTicketDocument {
                    key_version: 2,
                    ..second_ref.clone()
                }
            )
            .is_err()
        );
        db.0.execute_batch("BEGIN IMMEDIATE;").unwrap();
        commit_candidate(&db, 481, second.id, &second_ref).unwrap();
        db.0.execute_batch("COMMIT;").unwrap();
        assert!(commit_candidate(&db, 482, second.id, &second_ref).is_err());
        assert_eq!(next_deadline(&db, 481).unwrap(), Some(86400));
        assert!(reserve(86399).is_none());
        let new_batch = reserve(86400).unwrap();
        let new_ref = reference(&new_batch.candidates[0]);
        assert_eq!(new_ref.task_id, first_ref.task_id);
        assert_eq!(new_ref.node_version, first_ref.node_version);
        assert_eq!(new_ref.original_digest, first_ref.original_digest);
        assert_eq!(new_ref.completed_at, 363);
        db.0.execute_batch("BEGIN IMMEDIATE;").unwrap();
        commit_candidate(&db, 86401, new_batch.id, &new_ref).unwrap();
        db.0.execute_batch("COMMIT;").unwrap();

        let report = query(
            &db,
            "SELECT items,bytes FROM ticket_archive_compaction_usage",
            &[],
        )
        .unwrap();
        assert_eq!(report, vec![json!({"items":1,"bytes":document.len()})]);
    }

    #[test]
    fn archive_policy_starts_disabled_and_requires_project_authority() {
        let db = fixture(MIGRATIONS.len());
        let route = "/archive/policy";
        let disabled = call(&db, 100, "GET", route, Value::Null).unwrap();
        assert_eq!(disabled.body, json!({"configured": false}));
        let settings = json!({"scope":"/task/", "interval_seconds":1, "batch_size":1});
        call(&db, 100, "PUT", route, settings).unwrap();
        let state = call(&db, 100, "GET", route, Value::Null).unwrap().body;
        assert_eq!(state["policy"]["inactivity_seconds"], 28_800);
        assert_eq!(state["paused"], true);
        assert_eq!(
            call(&db, 100, "POST", "/archive/resume", json!({}))
                .unwrap_err()
                .status,
            403
        );
    }

    #[test]
    fn archive_failure_rearms_only_an_approved_policy_and_retries_without_advancing() {
        let db = fixture(MIGRATIONS.len());
        assert_eq!(maintain_ticket_archive(&db, 100).0, None);
        call(
            &db,
            100,
            "PUT",
            "/archive/policy",
            json!({"scope":"/task/"}),
        )
        .unwrap();
        assert_eq!(maintain_ticket_archive(&db, 100).0, None);
        db.0.execute_batch(
            "UPDATE ticket_archive_policy SET approved_by = 'fixture-approver',
             approved_grants = '[]', approved_until = 200, paused = 0;
             CREATE TRIGGER fail_preview BEFORE UPDATE OF last_report ON ticket_archive_policy
             BEGIN SELECT RAISE(ABORT, 'preview fixture failure'); END;",
        )
        .unwrap();
        let (deadline, error) = maintain_ticket_archive(&db, 100);
        assert_eq!(deadline, Some(130));
        assert!(error.is_some());
        let state = call(&db, 100, "GET", "/archive/policy", Value::Null)
            .unwrap()
            .body;
        assert!(state["last_report"].is_null());
        assert_eq!(next_ticket_archive_deadline(&db, 110).unwrap(), Some(130));
        let (deadline, error) = maintain_ticket_archive(&db, 110);
        assert_eq!(deadline, Some(130));
        assert!(error.is_none());
        assert_eq!(maintain_ticket_archive(&db, 180).0, None);
        db.0.execute_batch("DROP TRIGGER fail_preview").unwrap();
        let (deadline, error) = maintain_ticket_archive(&db, 130);
        assert_eq!(deadline, Some(190));
        assert!(error.is_none());
        let state = call(&db, 130, "GET", "/archive/policy", Value::Null)
            .unwrap()
            .body;
        assert_eq!(state["last_report"]["scanned"], 0);
    }

    #[test]
    fn archive_cursor_uses_completed_index_and_preserves_unknown_access() {
        let db = fixture(MIGRATIONS.len() - 1);
        db.0.execute_batch(MIGRATIONS[MIGRATIONS.len() - 1])
            .unwrap();
        assert_eq!(next_ticket_archive_deadline(&db, 28_900).unwrap(), None);
        db.0.execute_batch(
            "WITH RECURSIVE counts(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM counts WHERE i < 512)
         INSERT INTO nodes(id, path, title, document, version)
         SELECT printf('t-%04d',i),printf('/task/t-%04d/',i),'ticket','null',1 FROM counts;
         UPDATE nodes SET task_open = 0 WHERE id BETWEEN 't-0001' AND 't-0065';
         INSERT INTO task_state(task_id,completed_at)
         SELECT id,100 FROM nodes WHERE id BETWEEN 't-0001' AND 't-0064';",
        )
        .unwrap();
        call(
            &db,
            100,
            "PUT",
            "/archive/policy",
            json!({
                "scope":"/task/", "batch_size":64, "interval_seconds":1
            }),
        )
        .unwrap();
        db.0.execute_batch(
            "UPDATE task_state SET completed_at=99 WHERE task_id='t-0001';
             INSERT INTO ticket_archive_access VALUES ('t-0001',1,100);",
        )
        .unwrap();
        let exact = call(&db, 28_900, "GET", "/archive/preview", Value::Null).unwrap();
        assert_eq!(exact.body["scanned"], 64);
        assert_eq!(exact.body["exclusions"]["within_threshold"], 64);
        assert_eq!(exact.body["candidates_pending_replay_check"], 0);
        let over = call(&db, 28_901, "GET", "/archive/preview", Value::Null).unwrap();
        assert_eq!(over.body["exclusions"]["within_threshold"], 0);
        assert_eq!(over.body["candidates_pending_replay_check"], 1);
        assert_eq!(over.body["exclusions"]["unknown_access"], 63);
        let plan = query(
            &db,
            &format!("EXPLAIN QUERY PLAN {}", scan_sql(true)),
            &[json!("/task/"), json!("/task0"), json!(65)],
        )
        .unwrap();
        assert!(
            plan.iter().any(|row| row["detail"].as_str().is_some_and(
                |detail| detail.contains("SEARCH n USING INDEX ticket_archive_completed_path")
            )),
            "{plan:?}"
        );

        db.0.execute(
        "UPDATE ticket_archive_policy SET approved_by = 'fixture-approver', approved_grants = '[]', approved_until = 28904, paused = 0",
        [],
    ).unwrap();
        run_ticket_archive_preview(&db, 28_901).unwrap();
        assert_eq!(
            next_ticket_archive_deadline(&db, 28_901).unwrap(),
            Some(28_902)
        );
        let page = call(&db, 28_901, "GET", "/archive/preview", Value::Null).unwrap();
        assert_eq!(page.body["scanned"], 1);
        assert_eq!(page.body["exclusions"]["unknown_completion"], 1);
        run_ticket_archive_preview(&db, 28_901).unwrap();
        assert_eq!(
            call(&db, 28_901, "GET", "/archive/preview", Value::Null)
                .unwrap()
                .body,
            page.body
        );
        run_ticket_archive_preview(&db, 28_902).unwrap();
        assert_eq!(
            call(&db, 28_902, "GET", "/archive/preview", Value::Null)
                .unwrap()
                .body["scanned"],
            64
        );
        assert_eq!(next_ticket_archive_deadline(&db, 28_904).unwrap(), None);
        db.0.execute(
            "UPDATE ticket_archive_policy SET approved_grants = ?1",
            [r#"["root-task"]"#],
        )
        .unwrap();
        db.0.execute(
            "UPDATE grants SET recipient = 'fixture-approver' WHERE id = 'root-task'",
            [],
        )
        .unwrap();
        assert_eq!(
            next_ticket_archive_deadline(&db, 28_902).unwrap(),
            Some(28_903)
        );
        db.0.execute(
            "UPDATE grants SET revoked_at = 28902 WHERE id = 'root-task'",
            [],
        )
        .unwrap();
        assert_eq!(next_ticket_archive_deadline(&db, 28_902).unwrap(), None);

        db.0.execute("UPDATE ticket_archive_policy SET settings = '{}'", [])
            .unwrap();
        assert_eq!(next_ticket_archive_deadline(&db, 28_902).unwrap(), None);
    }
}
