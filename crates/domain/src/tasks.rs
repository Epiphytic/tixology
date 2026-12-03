use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    Db, Failure, Operation,
    authority::{CLAIM, GrantRequest, READ, WRITE, validate_key},
    forest::{CreateNode, StoredNode, not_found, tree},
    validate_id,
};

const MAX_LEASE_SECONDS: i64 = 3600;
const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;
const READY_PAGE_SIZE: u16 = 100;

// Find live branches for the caller before scanning their indexed path ranges.
// '/' falls immediately before '0' in SQLite's BINARY collation.
const READY_TASKS: &str = "
WITH RECURSIVE lineage(leaf, parent_id, depth) AS (
    SELECT id, parent_id, 1 FROM grants
    WHERE recipient = ?2 AND tree = 'task' AND (actions & ?3) != 0
      AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?1)
    UNION ALL
    SELECT l.leaf, g.parent_id, l.depth + 1
    FROM lineage l JOIN grants g ON l.parent_id = g.id
    WHERE l.depth < 32 AND g.revoked_at IS NULL
      AND (g.expires_at IS NULL OR g.expires_at > ?1)
      AND g.recipient NOT IN (SELECT principal FROM revoked_keys)
),
live_branches AS MATERIALIZED (
    SELECT DISTINCT g.branch, g.actions FROM grants g JOIN lineage l ON g.id = l.leaf
    WHERE l.parent_id IS NULL
),
claimable_branches AS MATERIALIZED (
    SELECT DISTINCT max(c.branch, r.branch) AS branch
    FROM live_branches c JOIN live_branches r
      ON substr(c.branch, 1, length(r.branch)) = r.branch
      OR substr(r.branch, 1, length(c.branch)) = c.branch
    WHERE (c.actions & ?4) != 0 AND (r.actions & ?6) != 0
),
queue AS (
    SELECT DISTINCT n.path, n.id, s.assignee
    FROM claimable_branches c CROSS JOIN nodes n
      ON n.path >= max(c.branch, ?5) AND n.path < substr(c.branch, 1, length(c.branch)-1) || '0'
    LEFT JOIN task_state s ON s.task_id = n.id
    WHERE n.path != ?5 AND s.completed_at IS NULL
      AND (s.assignee IS NULL OR s.assignee = ?2)
      AND NOT EXISTS (
          SELECT 1 FROM task_leases l WHERE l.task_id = n.id AND l.expires_at > ?1
      )
      AND NOT EXISTS (
          SELECT 1 FROM edges e LEFT JOIN task_state dependency ON dependency.task_id = e.to_id
          WHERE e.from_id = n.id AND e.kind = 'depends_on' AND dependency.completed_at IS NULL
      )
    ORDER BY n.path
    LIMIT ?7
)
SELECT n.id, queue.path, n.title, n.document, n.version, queue.assignee
FROM queue JOIN nodes n ON n.id = queue.id ORDER BY queue.path";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Handoff {
    idempotency_key: String,
    parent_id: String,
    task: CreateNode,
    assignee: String,
    grants: Vec<GrantRequest>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimRequest {
    lease_seconds: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HeartbeatRequest {
    token: String,
    lease_seconds: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CompleteRequest {
    token: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReassignRequest {
    assignee: String,
}

#[derive(Default, Deserialize)]
struct TaskState {
    assignee: Option<String>,
    assigned_by: Option<String>,
    completed_at: Option<i64>,
}

pub fn reap_expired(db: &dyn Db, now: i64) -> Result<(), Failure> {
    db.query(
        "DELETE FROM task_leases WHERE expires_at <= ?1",
        &[json!(now)],
    )
    .map_err(|_| Failure::internal())?;
    Ok(())
}

pub fn next_deadline(db: &dyn Db) -> Result<Option<i64>, Failure> {
    let row = db
        .query(
            "SELECT expires_at FROM task_leases ORDER BY expires_at LIMIT 1",
            &[],
        )
        .map_err(|_| Failure::internal())?
        .pop();
    row.map(|row| row["expires_at"].as_i64().ok_or_else(Failure::internal))
        .transpose()
}

impl Operation<'_> {
    fn task_state(&self, id: &str) -> Result<TaskState, Failure> {
        self.query(
            "SELECT assignee, assigned_by, completed_at FROM task_state WHERE task_id = ?1",
            &[json!(id)],
        )?
        .pop()
        .map(|row| serde_json::from_value(row).map_err(|_| Failure::internal()))
        .transpose()
        .map(Option::unwrap_or_default)
    }

    fn claimable_node(&self, id: &str) -> Result<StoredNode, Failure> {
        let node = self.load_node(id)?;
        if tree(&node.path) != "task" {
            return Err(not_found());
        }
        if !self.permitted("task", &node.path, CLAIM)? {
            return Err(self.denied_node_mutation(&node.path)?);
        }
        Ok(node)
    }

    fn task_response(
        &self,
        id: &str,
        node: &StoredNode,
        state: &TaskState,
        status: &str,
    ) -> Result<Value, Failure> {
        let response = if self.permitted("task", &node.path, READ)? {
            node.response()?
        } else {
            json!({"id": id})
        };
        Ok(with_state(response, json!(state.assignee), status))
    }

    fn ready_queue(&self, after: &str, limit: u16) -> Result<Vec<Value>, Failure> {
        self.query(
            READY_TASKS,
            &[
                json!(self.req.now),
                json!(self.req.principal),
                json!(READ | CLAIM),
                json!(CLAIM),
                json!(after),
                json!(READ),
                json!(limit),
            ],
        )
    }

    pub(super) fn ready_tasks(&self) -> Result<Value, Failure> {
        let after = match self.req.route.split_once('?') {
            None => "",
            Some((_, query)) => {
                let after = query
                    .strip_prefix("after=")
                    .ok_or_else(|| Failure::bad_request("ready accepts an after path cursor"))?;
                tixology::Node {
                    id: "cursor".into(),
                    path: after.into(),
                    title: "Cursor".into(),
                }
                .validate()
                .map_err(|error| Failure::bad_request(error.to_string()))?;
                if tree(after) != "task" {
                    return Err(Failure::bad_request("cursor must be a task path"));
                }
                after
            }
        };
        let tasks = self
            .ready_queue(after, READY_PAGE_SIZE)?
            .into_iter()
            .map(|row| {
                let assignee = row["assignee"].clone();
                let node: StoredNode =
                    serde_json::from_value(row).map_err(|_| Failure::internal())?;
                Ok(with_state(node.response()?, assignee, "ready"))
            })
            .collect::<Result<Vec<_>, Failure>>()?;
        Ok(json!(tasks))
    }

    fn lease_deadline(&self, seconds: i64) -> Result<i64, Failure> {
        if !(1..=MAX_LEASE_SECONDS).contains(&seconds) {
            return Err(Failure::bad_request(
                "lease_seconds must be between 1 and 3600",
            ));
        }
        self.req
            .now
            .checked_add(seconds)
            .filter(|deadline| *deadline <= MAX_SAFE_INTEGER)
            .ok_or_else(Failure::internal)
    }

    pub(super) fn claim_next(&self) -> Result<Value, Failure> {
        let input: ClaimRequest = self.parse()?;
        let deadline = self.lease_deadline(input.lease_seconds)?;
        let Some(row) = self.ready_queue("", 1)?.pop() else {
            return Ok(Value::Null);
        };
        let id = row["id"].as_str().ok_or_else(Failure::internal)?;
        self.claim(id, deadline)
    }

    pub(super) fn claim_task(&self, id: &str) -> Result<Value, Failure> {
        let input: ClaimRequest = self.parse()?;
        self.claim(id, self.lease_deadline(input.lease_seconds)?)
    }

    fn claim(&self, id: &str, deadline: i64) -> Result<Value, Failure> {
        let node = self.claimable_node(id)?;
        let state = self.task_state(id)?;
        if state.completed_at.is_some()
            || state
                .assignee
                .as_ref()
                .is_some_and(|key| *key != self.req.principal)
        {
            return Err(not_ready());
        }
        let blocked = self.query(
            "SELECT 1 AS blocked FROM edges e
             LEFT JOIN task_state dependency ON dependency.task_id = e.to_id
             WHERE e.from_id = ?1 AND e.kind = 'depends_on' AND dependency.completed_at IS NULL LIMIT 1",
            &[json!(id)],
        )?;
        if !blocked.is_empty() {
            return Err(not_ready());
        }
        let lease = self
            .query(
                "INSERT INTO task_leases (task_id, owner, token, expires_at)
             VALUES (?1, ?2, lower(hex(randomblob(32))), ?3)
             ON CONFLICT(task_id) DO UPDATE SET owner = excluded.owner,
                 token = excluded.token, expires_at = excluded.expires_at
             WHERE task_leases.expires_at <= ?4
             RETURNING token, expires_at",
                &[
                    json!(id),
                    json!(self.req.principal),
                    json!(deadline),
                    json!(self.req.now),
                ],
            )?
            .pop()
            .ok_or_else(not_ready)?;
        let task = self.task_response(id, &node, &state, "leased")?;
        Ok(lease_response(task, &lease))
    }

    fn check_lease(&self, id: &str, token: &str) -> Result<StoredNode, Failure> {
        let node = self.claimable_node(id)?;
        let lease = self.query(
            "SELECT token FROM task_leases
             WHERE task_id = ?1 AND owner = ?2 AND token = ?3 AND expires_at > ?4",
            &[
                json!(id),
                json!(self.req.principal),
                json!(token),
                json!(self.req.now),
            ],
        )?;
        if lease.is_empty() {
            return Err(Failure::new(409, "lease is no longer current"));
        }
        Ok(node)
    }

    pub(super) fn heartbeat(&self, id: &str) -> Result<Value, Failure> {
        let input: HeartbeatRequest = self.parse()?;
        let deadline = self.lease_deadline(input.lease_seconds)?;
        let node = self.check_lease(id, &input.token)?;
        let lease = self
            .query(
                "UPDATE task_leases SET expires_at = max(expires_at, ?2)
             WHERE task_id = ?1 RETURNING token, expires_at",
                &[json!(id), json!(deadline)],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        let task = self.task_response(id, &node, &self.task_state(id)?, "leased")?;
        Ok(lease_response(task, &lease))
    }

    pub(super) fn complete_task(&self, id: &str) -> Result<Value, Failure> {
        let input: CompleteRequest = self.parse()?;
        let node = self.check_lease(id, &input.token)?;
        self.query(
            "INSERT INTO task_state (task_id, completed_at) VALUES (?1, ?2)
             ON CONFLICT(task_id) DO UPDATE SET completed_at = excluded.completed_at",
            &[json!(id), json!(self.req.now)],
        )?;
        self.query("DELETE FROM task_leases WHERE task_id = ?1", &[json!(id)])?;
        self.task_response(id, &node, &self.task_state(id)?, "completed")
    }

    pub(super) fn reassign_task(&self, id: &str) -> Result<Value, Failure> {
        let input: ReassignRequest = self.parse()?;
        validate_key(&input.assignee)?;
        let node = self.load_node(id)?;
        if tree(&node.path) != "task" {
            return Err(not_found());
        }
        let state = self.task_state(id)?;
        let issuer_can_write = state.assigned_by.as_deref() == Some(&self.req.principal)
            && self.permitted("task", &node.path, WRITE)?;
        let direct_parent = parent_path(&node.path).filter(|path| tree(path) == "task");
        if !issuer_can_write
            && !match direct_parent {
                Some(path) => self.permitted("task", path, WRITE)?,
                None => false,
            }
        {
            return Err(self.denied_node_mutation(&node.path)?);
        }
        if self.key_revoked(&input.assignee)? {
            return Err(Failure::forbidden());
        }
        if state.completed_at.is_some() {
            return Err(Failure::new(409, "completed tasks cannot be reassigned"));
        }
        self.assign(id, &input.assignee)?;
        self.query("DELETE FROM task_leases WHERE task_id = ?1", &[json!(id)])?;
        self.task_response(id, &node, &self.task_state(id)?, "ready")
    }

    fn assign(&self, id: &str, assignee: &str) -> Result<(), Failure> {
        self.query(
            "INSERT INTO task_state (task_id, assignee, assigned_by) VALUES (?1, ?2, ?3)
             ON CONFLICT(task_id) DO UPDATE SET assignee = excluded.assignee, assigned_by = excluded.assigned_by",
            &[json!(id), json!(assignee), json!(self.req.principal)],
        )?;
        Ok(())
    }

    pub(super) fn handoff(&self) -> Result<Value, Failure> {
        let input: Handoff = self.parse()?;
        validate_id(&input.idempotency_key)?;
        let digest = format!("{:x}", Sha256::digest(&self.req.body));
        let prior = self.query(
            "SELECT request_digest, response FROM task_handoffs WHERE principal = ?1 AND idempotency_key = ?2",
            &[json!(self.req.principal), json!(input.idempotency_key)],
        )?;
        if let Some(prior) = prior.first() {
            if prior["request_digest"] != digest {
                return Err(Failure::new(
                    409,
                    "idempotency key already used for another request",
                ));
            }
            let response = prior["response"].as_str().ok_or_else(Failure::internal)?;
            return serde_json::from_str(response).map_err(|_| Failure::internal());
        }

        validate_key(&input.assignee)?;
        if self.key_revoked(&input.assignee)? {
            return Err(Failure::forbidden());
        }
        let parent = self.load_node(&input.parent_id)?;
        if tree(&parent.path) != "task" || !self.permitted("task", &parent.path, WRITE)? {
            return Err(self.denied_node_mutation(&parent.path)?);
        }
        if parent_path(&input.task.path) != Some(parent.path.as_str()) {
            return Err(Failure::bad_request(
                "handoff task must be a direct child of its parent",
            ));
        }
        let task = self.insert_node(input.task)?;
        let id = task["id"].as_str().ok_or_else(Failure::internal)?;
        let path = task["path"].as_str().ok_or_else(Failure::internal)?;
        self.assign(id, &input.assignee)?;

        let mut grants = Vec::with_capacity(input.grants.len());
        let mut grants_task_claim = false;
        for grant in input.grants {
            if tree(&grant.branch) == "task" && !grant.branch.starts_with(path) {
                return Err(Failure::forbidden());
            }
            let grant = self.delegate_grant(grant, &input.assignee)?;
            grants_task_claim |= grant["branch"] == path
                && grant["actions"]
                    .as_array()
                    .is_some_and(|actions| actions.contains(&json!("claim")));
            grants.push(grant);
        }
        if !grants_task_claim {
            return Err(Failure::bad_request(
                "handoff requires a claim grant at the task path",
            ));
        }

        let response = json!({
            "task": with_state(task, json!(input.assignee), "ready"),
            "grants": grants
        });
        self.query(
            "INSERT INTO task_handoffs (principal, idempotency_key, request_digest, response)
             VALUES (?1, ?2, ?3, ?4)",
            &[
                json!(self.req.principal),
                json!(input.idempotency_key),
                json!(digest),
                json!(response.to_string()),
            ],
        )?;
        Ok(response)
    }

    pub(super) fn check_attribution<'a>(
        &self,
        task_id: Option<&'a str>,
        token: Option<&str>,
    ) -> Result<Option<&'a str>, Failure> {
        match (task_id, token) {
            (None, None) => Ok(None),
            (Some(task_id), Some(token)) => {
                self.check_lease(task_id, token)?;
                Ok(Some(task_id))
            }
            _ => Err(Failure::bad_request(
                "task_id and lease_token must be supplied together",
            )),
        }
    }

    pub(super) fn record_attribution(
        &self,
        task_id: Option<&str>,
        node_id: &str,
        version: i64,
    ) -> Result<(), Failure> {
        if let Some(task_id) = task_id {
            self.query(
                "INSERT INTO task_attributions (node_id, node_version, task_id, principal, recorded_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                &[json!(node_id), json!(version), json!(task_id), json!(self.req.principal), json!(self.req.now)],
            )?;
        }
        Ok(())
    }
}

fn not_ready() -> Failure {
    Failure::new(409, "task is not available to claim")
}

fn parent_path(path: &str) -> Option<&str> {
    let path = path.strip_suffix('/')?;
    let end = path.rfind('/')?;
    Some(&path[..=end])
}

fn with_state(mut node: Value, assignee: Value, status: &str) -> Value {
    node["assignee"] = assignee;
    node["status"] = json!(status);
    node
}

fn lease_response(task: Value, lease: &Value) -> Value {
    json!({"task": task, "token": lease["token"], "expires_at": lease["expires_at"]})
}

#[cfg(test)]
mod tests {
    use rusqlite::{Connection, StatementStatus, params};

    use super::*;
    use crate::{MIGRATION_V2, MIGRATION_V3};

    #[test]
    fn claim_next_queue_uses_the_granted_path_range() {
        let mut conn = Connection::open_in_memory().unwrap();
        for migration in [tixology::MIGRATION_V1, MIGRATION_V2, MIGRATION_V3] {
            conn.execute_batch(migration).unwrap();
        }
        conn.execute_batch(
            "INSERT INTO grants (id, issuer, recipient, tree, branch, actions, delegable, depth)
             VALUES ('claim', 'operator', 'caller', 'task', '/task/', 4, 1, 1),
                    ('read', 'operator', 'caller', 'task', '/task/scope/', 1, 1, 1);
             INSERT INTO nodes (id, path, title) VALUES ('target', '/task/scope/target/', 'Target');",
        )
        .unwrap();

        let queue_steps = |conn: &Connection| {
            let mut statement = conn.prepare(READY_TASKS).unwrap();
            let mut rows = statement
                .query(params![10, "caller", READ | CLAIM, CLAIM, "", READ, 1])
                .unwrap();
            assert_eq!(
                rows.next().unwrap().unwrap().get::<_, String>(0).unwrap(),
                "target"
            );
            assert!(rows.next().unwrap().is_none());
            drop(rows);
            statement.get_status(StatementStatus::VmStep)
        };
        let baseline = queue_steps(&conn);
        let transaction = conn.transaction().unwrap();
        {
            let mut insert = transaction
                .prepare("INSERT INTO nodes (id, path, title) VALUES (?1, ?2, 'Unrelated')")
                .unwrap();
            for id in 0..10_000 {
                insert
                    .execute(params![id.to_string(), format!("/task/other/task-{id}/")])
                    .unwrap();
            }
        }
        transaction.commit().unwrap();
        let with_unrelated = queue_steps(&conn);
        assert!(
            with_unrelated <= baseline + 20,
            "claim candidate VM steps increased from {baseline} to {with_unrelated}"
        );
    }
}
