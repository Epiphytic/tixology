use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{Db, Failure, Operation, Reply};

pub const TICKET_ARCHIVE_SCHEMA_VERSION: u32 = 135;
const DAY: i64 = 86_400;
fn scan_sql(first_page: bool) -> String {
    let lower_comparison = if first_page { ">=" } else { ">" };
    format!(
        "SELECT n.path, s.completed_at FROM nodes n
         LEFT JOIN task_state s ON s.task_id = n.id
         WHERE n.task_open = 0 AND substr(n.path,1,6) = '/task/'
            AND n.path {lower_comparison} ?1 AND n.path < ?2
         ORDER BY n.path LIMIT ?3"
    )
}

#[derive(Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
struct Policy {
    scope: String,
    inactivity_seconds: i64,
    interval_seconds: i64,
    batch_size: i64,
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

fn query(db: &dyn Db, sql: &str, values: &[Value]) -> Result<Vec<Value>, Failure> {
    db.query(sql, values).map_err(|_| Failure::internal())
}

fn state(db: &dyn Db) -> Result<Option<(Value, Policy)>, Failure> {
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

fn approved(db: &dyn Db, row: &Value, now: i64) -> Result<bool, Failure> {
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
    let mut scanned = 0;
    let mut unknown_completion = 0;
    let mut within_threshold = 0;
    let mut unknown_access = 0;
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
            Some(_) => unknown_access += 1,
        }
    }
    let report = json!({
        "scanned": scanned, "archived": 0, "failed": 0,
        "exclusions": { "unknown_completion": unknown_completion,
            "within_threshold": within_threshold, "unknown_access": unknown_access }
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

impl Operation<'_> {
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
        static EVENT: AtomicU64 = AtomicU64::new(1);
        crate::dispatch_bound_project(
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
        let exact = call(&db, 28_900, "GET", "/archive/preview", Value::Null).unwrap();
        assert_eq!(exact.body["scanned"], 64);
        assert_eq!(exact.body["exclusions"]["within_threshold"], 64);
        let over = call(&db, 28_901, "GET", "/archive/preview", Value::Null).unwrap();
        assert_eq!(over.body["exclusions"]["unknown_access"], 64);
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
