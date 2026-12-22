mod command_executions;
mod input;

use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::{
    Db, Failure, Operation,
    authority::{CLAIM, READ, WRITE},
    forest::{StoredNode, not_found, tree},
};
pub(crate) use input::canonical_json;
use input::{Batch, Event, Kind, Registration, lower_hex, run_timestamp};

const RETENTION: i64 = 90 * 86_400;
const CLOCK_TOLERANCE: i64 = 300;
const MAX_BATCH: usize = 128;
const MAX_PAGE: i64 = 100;
const REAP_LIMIT: i64 = 128;
const TASK_BYTES: i64 = 25 * 1024 * 1024;
const PROJECT_BYTES: i64 = 256 * 1024 * 1024;
const TOMBSTONE_BYTES: i64 = 128;

impl Operation<'_> {
    fn readable_action_task(&self, id: &str) -> Result<StoredNode, Failure> {
        let node = self.load_node(id)?;
        if tree(&node.path) != "task" || !self.permitted("task", &node.path, READ)? {
            return Err(not_found());
        }
        Ok(node)
    }

    fn check_action_lease(&self, task: &StoredNode, generation: &Value) -> Result<(), Failure> {
        let stale = || action_conflict("action_stale_claim", "action claim is no longer current");
        let lease = self.active_work_lease(&task.id)?.ok_or_else(stale)?;
        if lease["owner"] != self.req.principal || lease["generation"] != *generation {
            return Err(stale());
        }
        self.caller_retained_claim_eligibility(task, generation)
            .map_err(|_| stale())?;
        if !self.permitted("task", &task.path, CLAIM)? {
            return Err(Failure::forbidden());
        }
        let grant_id = lease["claim_grant_id"].as_str().ok_or_else(stale)?;
        let grant = self.live_grant(grant_id)?.ok_or_else(stale)?;
        if grant.recipient != self.req.principal
            || grant.actions & CLAIM == 0
            || grant.tree != "task"
            || !task.path.starts_with(&grant.branch)
        {
            return Err(stale());
        }
        Ok(())
    }

    pub(super) fn register_action_run(&self, id: &str) -> Result<Value, Failure> {
        self.check_action_signature_window()?;
        let task = self.readable_action_task(id)?;
        let input: Registration = self.parse()?;
        input.validate()?;
        if input.project != self.project || input.task != id {
            return Err(action_conflict(
                "action_route_mismatch",
                "run binding does not match its route",
            ));
        }
        let expires_at = self.check_action_run_window(&input.run_id)?;
        let mut binding = serde_json::to_value(&input).map_err(|_| Failure::internal())?;
        binding["reporter"] = json!(self.req.principal);
        let content = canonical_json(&binding)?;
        let existing = self.action_run(&input.run_id)?;
        if let Some(existing) = &existing
            && existing["binding"].as_str() == Some(content.as_str())
        {
            return Ok(registration_receipt(&binding, existing));
        }

        // Only an authorized writer may learn about a conflicting registration.
        // The read-only retry exception above is limited to the original binding.
        self.check_action_lease(&task, &binding["generation"])?;
        if let Some(existing) = existing {
            if existing["binding"].is_null() && existing["task_id"] == id {
                return Err(retired());
            }
            return Err(action_conflict(
                "action_registration_conflict",
                "run ID is bound to a different registration",
            ));
        }
        self.consume_action_event()?;
        reap_action_evidence(self.db, self.req.now)?;
        let bytes = content.len() as i64 + 256;
        self.check_action_capacity(id, bytes)?;
        self.query(
            "INSERT INTO task_action_runs
                 (run_id, task_id, binding, registered_at, expires_at, reclaim_at, bytes)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5, ?6)",
            &[
                binding["run_id"].clone(),
                json!(id),
                json!(content),
                json!(self.req.now),
                json!(expires_at),
                json!(bytes),
            ],
        )?;
        Ok(registration_receipt(
            &binding,
            &json!({"registered_at": self.req.now, "expires_at": expires_at}),
        ))
    }

    fn consume_action_event(&self) -> Result<(), Failure> {
        self.consume_event().map_err(|mut failure| {
            if failure.status == 409 {
                failure.body["code"] = json!("action_signed_event_consumed");
            }
            failure
        })
    }

    fn check_action_signature_window(&self) -> Result<(), Failure> {
        if self.req.valid_until < self.req.now {
            return Err(Failure::new(401, "authentication event expired"));
        }
        Ok(())
    }

    fn check_action_run_window(&self, run_id: &str) -> Result<i64, Failure> {
        let timestamp = run_timestamp(run_id)?;
        if timestamp > self.req.now.saturating_add(CLOCK_TOLERANCE) {
            return Err(Failure::bad_request(
                "run ID timestamp is more than five minutes ahead of server time",
            ));
        }
        let expires_at = timestamp + RETENTION;
        if expires_at <= self.req.now {
            return Err(retired());
        }
        Ok(expires_at)
    }

    fn action_run(&self, run_id: &str) -> Result<Option<Value>, Failure> {
        Ok(self.query(
            "SELECT task_id, binding, registered_at, expires_at FROM task_action_runs WHERE run_id = ?1",
            &[json!(run_id)],
        )?.pop())
    }

    pub(super) fn append_actions(&self, id: &str) -> Result<Value, Failure> {
        self.check_action_signature_window()?;
        let task = self.readable_action_task(id)?;
        let batch: Batch = self.parse()?;
        if !(1..=MAX_BATCH).contains(&batch.events.len()) {
            return Err(Failure::bad_request("expected 1 to 128 action records"));
        }
        run_timestamp(&batch.run_id)?;
        let run = self
            .action_run(&batch.run_id)?
            .filter(|run| run["task_id"] == id);
        let Some(run) = run else {
            self.check_action_run_window(&batch.run_id)?;
            return Err(action_conflict(
                "action_run_unregistered",
                "run is not registered for this task",
            ));
        };
        let binding: Value = serde_json::from_str(run["binding"].as_str().ok_or_else(retired)?)
            .map_err(|_| Failure::internal())?;
        if binding["reporter"] != self.req.principal {
            return Err(action_conflict(
                "action_reporter_mismatch",
                "run is bound to a different reporter",
            ));
        }

        struct Prepared<'a> {
            event: &'a Event,
            digest: String,
            cursor: Option<String>,
            bytes: i64,
        }
        let mut prepared: Vec<Prepared<'_>> = Vec::new();
        let mut indexes = BTreeMap::new();
        let mut order = Vec::new();
        let mut new_bytes = 0;
        for event in &batch.events {
            event.validate()?;
            let (digest, bytes) = event.digest_and_bytes(&binding)?;
            if let Some(&index) = indexes.get(&event.event_id) {
                let previous: &Prepared<'_> = &prepared[index];
                if previous.digest != digest {
                    return Err(conflicting_action());
                }
                order.push(index);
                continue;
            }

            let stored = self.query(
                "SELECT digest, cursor, expires_at FROM task_actions WHERE run_id = ?1 AND event_id = ?2",
                &[json!(batch.run_id), json!(event.event_id)],
            )?.pop();
            let cursor = if let Some(row) = stored {
                if row["expires_at"].as_i64().ok_or_else(Failure::internal)? <= self.req.now {
                    return Err(retired());
                }
                if row["digest"] != digest {
                    return Err(conflicting_action());
                }
                Some(
                    row["cursor"]
                        .as_str()
                        .ok_or_else(Failure::internal)?
                        .to_owned(),
                )
            } else {
                if event.observed_at <= self.req.now.saturating_sub(RETENTION) {
                    return Err(retired());
                }
                event.check_completion_clock(self.req.now)?;
                new_bytes += bytes;
                None
            };
            let index = prepared.len();
            indexes.insert(&event.event_id, index);
            order.push(index);
            prepared.push(Prepared {
                event,
                digest,
                cursor,
                bytes,
            });
        }

        if new_bytes > 0 {
            self.check_action_run_window(&batch.run_id)?;
            self.check_action_lease(&task, &binding["generation"])?;
            self.consume_action_event()?;
            reap_action_evidence(self.db, self.req.now)?;
            self.check_action_capacity(id, new_bytes)?;
            for row in &mut prepared {
                if row.cursor.is_some() {
                    continue;
                }
                let event = row.event;
                let inserted = self.query(
                    "INSERT INTO task_actions
                     (task_id, run_id, event_id, digest, cursor, run_cursor, observed_at, received_at, expires_at,
                      kind, version, payload, bytes)
                     VALUES (?1, ?2, ?3, ?4, lower(hex(randomblob(16))), lower(hex(randomblob(16))),
                             ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                     RETURNING cursor",
                    &[json!(id), json!(batch.run_id), json!(event.event_id), json!(row.digest),
                      json!(event.observed_at), json!(self.req.now), json!(self.req.now + RETENTION),
                      json!(event.kind.name()), json!(event.version), json!(event.payload_json()?), json!(row.bytes)],
                )?.pop().ok_or_else(Failure::internal)?;
                row.cursor = Some(
                    inserted["cursor"]
                        .as_str()
                        .ok_or_else(Failure::internal)?
                        .to_owned(),
                );
            }
        }

        let receipts = order
            .into_iter()
            .map(|index| {
                let row = &prepared[index];
                let cursor = row.cursor.as_deref().ok_or_else(Failure::internal)?;
                Ok(json!({"event_id":row.event.event_id,"cursor":cursor}))
            })
            .collect::<Result<Vec<Value>, Failure>>()?;
        Ok(json!({"receipts":receipts}))
    }

    pub(super) fn list_actions(&self, id: &str) -> Result<Value, Failure> {
        self.readable_action_task(id)?;
        let page = Page::parse(&self.req.route, MAX_PAGE, true)?;
        // Each scope gets independent opaque tokens. A receipt is a task-wide
        // cursor; a run-filtered page issues a different cursor for the same row.
        let (cursor_column, key_column, key) = if let Some(run_id) = page.run_id {
            ("run_cursor", "run_id", run_id)
        } else {
            ("cursor", "task_id", id)
        };
        let after = match page.after {
            None => 0,
            Some(cursor) => self
                .query(
                    &format!(
                        "SELECT sequence FROM task_actions
                          WHERE task_id = ?1 AND {cursor_column} = ?2 AND expires_at > ?3
                          AND {key_column} = ?4"
                    ),
                    &[json!(id), json!(cursor), json!(self.req.now), json!(key)],
                )?
                .pop()
                .ok_or_else(resync)?["sequence"]
                .as_i64()
                .ok_or_else(Failure::internal)?,
        };
        // Select the key column directly so SQLite can seek into either index.
        let mut rows = self.query(
            &format!(
                "SELECT a.event_id, a.{cursor_column} AS cursor, a.kind, a.version, a.payload,
                             a.observed_at, a.received_at, r.binding
                      FROM task_actions a JOIN task_action_runs r ON r.run_id = a.run_id
                      WHERE a.{key_column} = ?1 AND a.sequence > ?2 AND a.expires_at > ?3
                        AND a.task_id = ?5
                      ORDER BY a.sequence LIMIT ?4"
            ),
            &[
                json!(key),
                json!(after),
                json!(self.req.now),
                json!(page.limit + 1),
                json!(id),
            ],
        )?;
        let has_more = rows.len() as i64 > page.limit;
        if has_more {
            rows.pop();
        }
        let mut next_cursor = page.after.map(str::to_owned);
        let mut actions = Vec::with_capacity(rows.len());
        for row in rows {
            let binding: Value =
                serde_json::from_str(row["binding"].as_str().ok_or_else(Failure::internal)?)
                    .map_err(|_| Failure::internal())?;
            let kind = row["kind"].as_str().ok_or_else(Failure::internal)?;
            let future_clock = row["observed_at"].as_i64().ok_or_else(Failure::internal)?
                > row["received_at"].as_i64().ok_or_else(Failure::internal)? + CLOCK_TOLERANCE;
            let cursor = row["cursor"]
                .as_str()
                .ok_or_else(Failure::internal)?
                .to_owned();
            let mut action = json!({
                "binding":binding, "event_id":row["event_id"], "cursor":cursor,
                "type":kind, "version":row["version"], "observed_at":row["observed_at"],
                "received_at":row["received_at"], "future_clock":future_clock,
            });
            if row["version"] == 1 && Kind::known(kind) {
                action["payload"] =
                    serde_json::from_str(row["payload"].as_str().ok_or_else(Failure::internal)?)
                        .map_err(|_| Failure::internal())?;
            } else {
                action["unknown"] = json!(true);
            }
            next_cursor = Some(cursor);
            actions.push(action);
        }
        Ok(json!({"actions":actions,"next_cursor":next_cursor,"has_more":has_more}))
    }

    pub(super) fn purge_actions(&self, id: &str) -> Result<Value, Failure> {
        let task = self.readable_action_task(id)?;
        if self.req.principal != self.req.operator || !self.permitted("task", &task.path, WRITE)? {
            return Err(Failure::forbidden());
        }
        self.parse_empty()?;
        self.query("DELETE FROM task_actions WHERE task_id = ?1", &[json!(id)])?;
        self.query(
            "UPDATE task_action_runs
             SET binding = NULL, registered_at = 0, reclaim_at = expires_at, bytes = ?2
             WHERE task_id = ?1 AND binding IS NOT NULL",
            &[json!(id), json!(TOMBSTONE_BYTES)],
        )?;
        reap_action_evidence(self.db, self.req.now)?;
        Ok(json!({"purged":true}))
    }

    fn check_action_capacity(&self, id: &str, bytes: i64) -> Result<(), Failure> {
        for row in self.query(
            "SELECT scope, bytes FROM task_action_usage WHERE scope IN ('', ?1)",
            &[json!(id)],
        )? {
            let taken = row["bytes"].as_i64().ok_or_else(Failure::internal)?;
            let limit = if row["scope"] == "" {
                PROJECT_BYTES
            } else {
                TASK_BYTES
            };
            if taken + bytes > limit {
                return Err(Failure {
                    status: 429,
                    body: json!({"error":"action evidence capacity exceeded","code":"action_capacity"}),
                });
            }
        }
        Ok(())
    }
}

/// Get the first deadline that can make progress in the maintenance loop.
/// An expired run with surviving rows is reclaimed after its last row expires.
pub fn next_action_deadline(db: &dyn Db) -> Result<Option<i64>, Failure> {
    let result = db
        .query(
            "SELECT min(deadline) AS deadline FROM (
                SELECT expires_at AS deadline FROM (
                    SELECT expires_at FROM task_actions ORDER BY expires_at LIMIT 1
                ) UNION ALL SELECT reclaim_at FROM (
                    SELECT reclaim_at FROM task_action_runs ORDER BY reclaim_at LIMIT 1
                )
             )",
            &[],
        )
        .map_err(|_| Failure::internal())?
        .pop()
        .ok_or_else(Failure::internal)?;
    match &result["deadline"] {
        Value::Null => Ok(None),
        deadline => deadline.as_i64().map(Some).ok_or_else(Failure::internal),
    }
}

/// Reclaim at most one batch of expired rows and runs in the caller's write transaction.
pub fn reap_action_evidence(db: &dyn Db, now: i64) -> Result<(), Failure> {
    db.query(
        "DELETE FROM task_actions WHERE sequence IN (
            SELECT sequence FROM task_actions WHERE expires_at <= ?1
            ORDER BY expires_at, sequence LIMIT ?2
         )",
        &[json!(now), json!(REAP_LIMIT)],
    )
    .map_err(|_| Failure::internal())?;
    db.query(
        "DELETE FROM task_action_runs WHERE run_id IN (
            SELECT due.run_id FROM (
                SELECT run_id FROM task_action_runs WHERE reclaim_at <= ?1
                ORDER BY reclaim_at LIMIT ?2
            ) due WHERE NOT EXISTS (SELECT 1 FROM task_actions a WHERE a.run_id = due.run_id)
         )",
        &[json!(now), json!(REAP_LIMIT)],
    )
    .map_err(|_| Failure::internal())?;
    Ok(())
}

fn registration_receipt(binding: &Value, stored: &Value) -> Value {
    json!({"binding":binding,"registered_at":stored["registered_at"],"expires_at":stored["expires_at"]})
}

fn retired() -> Failure {
    Failure {
        status: 410,
        body: json!({"error":"action evidence or run is outside its retention window or purged","code":"action_retired"}),
    }
}

fn resync() -> Failure {
    Failure {
        status: 410,
        body: json!({"error":"action cursor is unavailable in this scope","code":"action_resync","resync":true}),
    }
}

fn action_conflict(code: &str, message: &str) -> Failure {
    Failure {
        status: 409,
        body: json!({"error":message,"code":code}),
    }
}

fn conflicting_action() -> Failure {
    action_conflict(
        "action_event_conflict",
        "action ID already recorded with different content",
    )
}

struct Page<'a> {
    after: Option<&'a str>,
    run_id: Option<&'a str>,
    limit: i64,
}

impl<'a> Page<'a> {
    fn parse(route: &'a str, max_page: i64, allow_run: bool) -> Result<Self, Failure> {
        let mut page = Self {
            after: None,
            run_id: None,
            limit: max_page,
        };
        let Some((_, query)) = route.split_once('?') else {
            return Ok(page);
        };
        let invalid = || Failure::bad_request("invalid action pagination query");
        let mut limit = None;
        for component in query.split('&') {
            let (key, value) = component.split_once('=').ok_or_else(invalid)?;
            match key {
                "after" if page.after.is_none() && lower_hex(value, 32) => page.after = Some(value),
                "run_id" if allow_run && page.run_id.is_none() => {
                    run_timestamp(value)?;
                    page.run_id = Some(value);
                }
                "limit" if limit.is_none() => {
                    limit = Some(
                        value
                            .parse::<i64>()
                            .ok()
                            .filter(|x| (1..=max_page).contains(x))
                            .ok_or_else(invalid)?,
                    );
                }
                _ => return Err(invalid()),
            }
        }
        page.limit = limit.unwrap_or(max_page);
        Ok(page)
    }
}
