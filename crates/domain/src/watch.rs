use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    Db, Failure, Operation, PoolEvidence,
    authority::{CLAIM, READ, has_review_overlap, permitted_for},
    forest::{not_found, tree},
    phase_acceptance::accepted_phase_gate,
    tasks::{accessible_queue_branches, claim_id},
    validate_id,
    workflow_packages::legacy_workflow_gate,
};

#[derive(Debug, Deserialize, Serialize)]
pub struct WatchFilter {
    scope: Scope,
    status: Option<Status>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Scope {
    Task(String),
    Branch(String),
    Approvals,
    TaskQueue,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Open,
    Claimed,
    Completed,
    AwaitingReview,
    Reviewing,
    Held,
    Accepted,
}

impl Status {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Claimed => "claimed",
            Self::Completed => "completed",
            Self::AwaitingReview => "awaiting_review",
            Self::Reviewing => "reviewing",
            Self::Held => "held",
            Self::Accepted => "accepted",
        }
    }
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct WatchEvent {
    pub id: String,
    pub path: String,
    pub status: String,
}

impl WatchFilter {
    /// Parse the exact signed request route. Watch query values are canonical
    /// IDs and paths, so they need no URL decoding.
    pub fn parse(route: &str) -> Result<Self, Failure> {
        if route == "/watch?queue=approvals" {
            return Ok(Self {
                scope: Scope::Approvals,
                status: None,
            });
        }
        let bad_filter = || {
            Failure::bad_request(
                "watch requires a task ID, task branch, or queue and accepts an optional status",
            )
        };
        let query = route.strip_prefix("/watch?").ok_or_else(bad_filter)?;
        let mut scope = None;
        let mut status = None;
        for parameter in query.split('&') {
            let (name, value) = parameter.split_once('=').ok_or_else(bad_filter)?;
            match name {
                "task" if scope.is_none() => {
                    validate_id(value)?;
                    scope = Some(Scope::Task(value.into()));
                }
                "branch" if scope.is_none() => {
                    tixology::validate_path(value)
                        .map_err(|error| Failure::bad_request(error.to_string()))?;
                    if tree(value) != "task" {
                        return Err(bad_filter());
                    }
                    scope = Some(Scope::Branch(value.into()));
                }
                "queue" if scope.is_none() && value == "tasks" => scope = Some(Scope::TaskQueue),
                "status" if status.is_none() => {
                    status = Some(match value {
                        "open" => Status::Open,
                        "claimed" => Status::Claimed,
                        "completed" => Status::Completed,
                        "awaiting_review" => Status::AwaitingReview,
                        "reviewing" => Status::Reviewing,
                        "held" => Status::Held,
                        "accepted" => Status::Accepted,
                        _ => return Err(Failure::bad_request("invalid watch status")),
                    });
                }
                _ => return Err(bad_filter()),
            }
        }
        Ok(Self {
            scope: scope.ok_or_else(bad_filter)?,
            status,
        })
    }

    pub fn matches(&self, event: &WatchEvent) -> bool {
        if event.status == "authority" {
            return true;
        }
        self.status
            .as_ref()
            .is_none_or(|status| status.as_str() == event.status)
            && match &self.scope {
                Scope::Task(id) => {
                    event.path.starts_with("/task/")
                        && *id == event.id
                        && !matches!(event.status.as_str(), "ready" | "authority")
                }
                Scope::Branch(path) => {
                    event.path.starts_with(path)
                        && !matches!(event.status.as_str(), "ready" | "authority")
                }
                Scope::TaskQueue => {
                    event.path.starts_with("/task/")
                        && matches!(event.status.as_str(), "open" | "ready" | "authority")
                }
                Scope::Approvals => event.path == "/approvals/",
            }
    }
}

/// Authorize the subscription against live grant ancestry and revoked keys.
/// A branch subscription requires read access covering its entire range.
pub fn authorize_watch(
    db: &dyn Db,
    principal: &str,
    filter: &WatchFilter,
    now: i64,
) -> Result<(), Failure> {
    authorize_federated_watch(db, principal, filter, now, None)
}

pub fn authorize_federated_watch(
    db: &dyn Db,
    principal: &str,
    filter: &WatchFilter,
    now: i64,
    evidence: Option<&PoolEvidence>,
) -> Result<(), Failure> {
    if principal.starts_with("pool:") {
        return Err(Failure::forbidden());
    }
    let path = match &filter.scope {
        Scope::Task(id) => db
            .query(
                "SELECT path FROM nodes WHERE id = ?1 AND substr(path, 1, 6) = '/task/'",
                &[json!(id)],
            )
            .map_err(|_| Failure::internal())?
            .pop()
            .ok_or_else(Failure::forbidden)?["path"]
            .as_str()
            .ok_or_else(Failure::internal)?
            .to_owned(),
        Scope::Branch(path) => path.clone(),
        Scope::Approvals => {
            return if has_review_overlap(db, now, principal)? {
                Ok(())
            } else {
                Err(Failure::forbidden())
            };
        }
        Scope::TaskQueue => {
            let pool_reads =
                crate::pools::pool_reads(db, now, principal, Some("task"), None, evidence)?;
            let grants = pool_reads.into_iter().map(|(grant, _)| grant).collect();
            return if accessible_queue_branches(db, now, principal, grants)?.is_empty() {
                Err(Failure::forbidden())
            } else {
                Ok(())
            };
        }
    };
    if !task_readable(db, principal, &path, now, evidence)? {
        return Err(Failure::forbidden());
    }
    Ok(())
}

fn task_readable(
    db: &dyn Db,
    principal: &str,
    path: &str,
    now: i64,
    evidence: Option<&PoolEvidence>,
) -> Result<bool, Failure> {
    Ok(permitted_for(db, now, principal, "task", path, READ)?
        || !crate::pools::pool_reads(db, now, principal, Some("task"), Some(path), evidence)?
            .is_empty())
}

/// Queue wakeups authorize the individual task. Skip events outside the
/// subscriber's scope without letting an unrelated task close the socket.
pub fn authorize_watch_event(
    db: &dyn Db,
    principal: &str,
    filter: &WatchFilter,
    event: &WatchEvent,
    now: i64,
) -> Result<bool, Failure> {
    authorize_federated_watch_event(db, principal, filter, event, now, None)
}

pub fn authorize_federated_watch_event(
    db: &dyn Db,
    principal: &str,
    filter: &WatchFilter,
    event: &WatchEvent,
    now: i64,
    evidence: Option<&PoolEvidence>,
) -> Result<bool, Failure> {
    if principal.starts_with("pool:") {
        return Err(Failure::forbidden());
    }
    if event.status == "authority" {
        return authorize_federated_watch(db, principal, filter, now, evidence).map(|()| false);
    }
    if matches!(filter.scope, Scope::Approvals) {
        authorize_federated_watch(db, principal, filter, now, evidence)?;
        return authorize_approval_event(db, principal, event, now);
    }
    if matches!(filter.scope, Scope::TaskQueue) {
        if task_readable(db, principal, &event.path, now, evidence)?
            && permitted_for(db, now, principal, "task", &event.path, CLAIM)?
        {
            let eligible = db
                .query(
                    concat!(
                        "SELECT id FROM nodes n WHERE n.id = ?1 AND ",
                        accepted_phase_gate!(),
                        " AND ",
                        legacy_workflow_gate!()
                    ),
                    &[json!(event.id)],
                )
                .map_err(|_| Failure::internal())?;
            return Ok(!eligible.is_empty());
        }
        return authorize_federated_watch(db, principal, filter, now, evidence).map(|()| false);
    }
    authorize_federated_watch(db, principal, filter, now, evidence).map(|()| true)
}

/// Drain transaction-local status changes. Hosts must commit successfully
/// before publishing these events.
pub fn drain_watch_events(db: &dyn Db) -> Result<Vec<WatchEvent>, Failure> {
    let mut rows = db
        .query(
            "SELECT s.id, s.path, s.status
         FROM task_watch_dirty d CROSS JOIN task_watch_state s ON s.id = d.task_id
         WHERE s.status IS NOT d.previous_status
            OR (s.status = 'claimed' AND d.reclaimed = 1)
         ORDER BY s.id",
            &[],
        )
        .map_err(|_| Failure::internal())?;
    db.query("DELETE FROM task_watch_dirty", &[])
        .map_err(|_| Failure::internal())?;
    if !db
        .query(
            "SELECT 1 FROM sqlite_schema WHERE name = 'proposal_watch_dirty'",
            &[],
        )
        .map_err(|_| Failure::internal())?
        .is_empty()
    {
        rows.extend(
            db.query(
                "DELETE FROM proposal_watch_dirty WHERE true
         RETURNING proposal_id AS id, '/approvals/' AS path, 'approvals' AS status",
                &[],
            )
            .map_err(|_| Failure::internal())?,
        );
    }
    // The native background reaper also opens unmigrated legacy projects.
    let queue_schema = db
        .query(
            "SELECT name FROM sqlite_schema
         WHERE name IN ('task_queue_dirty', 'workflow_blocked_phase_edges', 'task_workflow_pins', 'task_detached_review')",
            &[],
        )
        .map_err(|_| Failure::internal())?;
    if queue_schema
        .iter()
        .any(|row| row["name"] == "task_queue_dirty")
    {
        let gate = if queue_schema
            .iter()
            .any(|row| row["name"] == "workflow_blocked_phase_edges")
        {
            concat!(" AND ", accepted_phase_gate!())
        } else {
            ""
        };
        let workflow_gate = if queue_schema
            .iter()
            .any(|row| row["name"] == "task_workflow_pins")
        {
            concat!(" AND ", legacy_workflow_gate!())
        } else {
            ""
        };
        let detached_gate = if queue_schema
            .iter()
            .any(|row| row["name"] == "task_detached_review")
        {
            concat!(" AND ", crate::tasks::detached_review_gate!())
        } else {
            ""
        };
        rows.extend(
            db.query(
                &format!(
                    "SELECT n.id, n.path, 'ready' AS status
             FROM task_queue_dirty changed JOIN nodes n ON n.id = changed.task_id
             WHERE n.task_open = 1 {gate}{workflow_gate}{detached_gate}
               AND NOT EXISTS (SELECT 1 FROM task_leases l WHERE l.task_id = n.id)
               AND NOT EXISTS (
                   SELECT 1 FROM edges e LEFT JOIN task_state d ON d.task_id = e.to_id
                   WHERE e.from_id = n.id AND e.kind = 'depends_on' AND d.completed_at IS NULL
               )
             ORDER BY n.id"
                ),
                &[],
            )
            .map_err(|_| Failure::internal())?,
        );
        rows.extend(
            db.query(
                "DELETE FROM task_queue_authority_dirty WHERE true
             RETURNING '' AS id, '/task/' AS path, 'authority' AS status",
                &[],
            )
            .map_err(|_| Failure::internal())?,
        );
        db.query("DELETE FROM task_queue_dirty", &[])
            .map_err(|_| Failure::internal())?;
    }
    rows.into_iter()
        .map(|row| serde_json::from_value(row).map_err(|_| Failure::internal()))
        .collect()
}

/// Check current authorization before delivering a proposal wake.
pub fn authorize_approval_event(
    db: &dyn Db,
    principal: &str,
    event: &WatchEvent,
    now: i64,
) -> Result<bool, Failure> {
    crate::proposals::can_receive_proposal(db, now, principal, &event.id)
}

impl Operation<'_> {
    pub(super) fn get_claim_enrollment(&self, id: &str) -> Result<Value, Failure> {
        // Nostr signatures bind the query. DPoP proofs omit it.
        if self.mechanism != Some("nostr") {
            return Err(not_found());
        }
        validate_id(id).map_err(|_| not_found())?;
        let (_, query) = self.req.route.split_once('?').ok_or_else(not_found)?;
        let (mut grant_id, mut generation, mut expected_claim_id) = (None, None, None);
        for field in query.split('&') {
            let (name, value) = field.split_once('=').ok_or_else(not_found)?;
            validate_id(value).map_err(|_| not_found())?;
            match name {
                "grant" if grant_id.is_none() => grant_id = Some(value),
                "generation" if generation.is_none() => generation = Some(value),
                "claim_id" if expected_claim_id.is_none() => expected_claim_id = Some(value),
                _ => return Err(not_found()),
            }
        }
        let (Some(grant_id), Some(generation), Some(expected_claim_id)) =
            (grant_id, generation, expected_claim_id)
        else {
            return Err(not_found());
        };

        let lease = self
            .query(
                "SELECT task.path, lease.owner, lease.token
                 FROM task_watch_state task JOIN task_leases lease ON lease.task_id = task.id
                 WHERE task.id = ?1 AND task.status = 'claimed' AND lease.expires_at > ?2
                   AND lease.generation = ?3 AND lease.claim_grant_id = ?4",
                &[
                    json!(id),
                    json!(self.req.now),
                    json!(generation),
                    json!(grant_id),
                ],
            )?
            .pop()
            .ok_or_else(not_found)?;
        let path = lease["path"].as_str().ok_or_else(Failure::internal)?;
        let token = lease["token"].as_str().ok_or_else(Failure::internal)?;
        if claim_id(token) != expected_claim_id || !self.permitted("task", path, READ)? {
            return Err(not_found());
        }
        let grant = self.live_grant(grant_id)?.ok_or_else(not_found)?;
        if lease["owner"] != grant.recipient
            || (grant.recipient != self.req.principal && grant.issuer != self.req.principal)
            || grant.tree != "task"
            || grant.actions & (CLAIM | READ) != (CLAIM | READ)
            || !path.starts_with(&grant.branch)
        {
            return Err(not_found());
        }
        Ok(json!({
            "task_id": id, "generation": generation, "claim_id": expected_claim_id,
            "grant": grant.public()
        }))
    }

    pub(super) fn get_task_status(&self, id: &str, include_latest: bool) -> Result<Value, Failure> {
        validate_id(id)?;
        let mut row = self
            .query(
                "SELECT id, path,
                    CASE WHEN status = 'claimed' AND expires_at <= ?2 THEN 'open'
                         ELSE status END AS status
             FROM task_watch_state WHERE id = ?1",
                &[json!(id), json!(self.req.now)],
            )?
            .pop()
            .ok_or_else(not_found)?;
        let path = row["path"].as_str().ok_or_else(Failure::internal)?;
        if !self.permitted("task", path, READ)? {
            return Err(not_found());
        }
        if row["status"] == "claimed"
            && let Some(lease) = self.active_work_lease(id)?
            && let (Some(owner), Some(generation), Some(grant_id), Some(expiry)) = (
                lease["owner"].as_str(),
                lease["generation"].as_str(),
                lease["claim_grant_id"].as_str(),
                lease["expires_at"].as_i64(),
            )
            && let Some(grant) = self.live_grant(grant_id)?
            && grant.recipient == owner
            && grant.tree == "task"
            && grant.actions & CLAIM != 0
            && path.starts_with(&grant.branch)
        {
            row["claimant"] = json!(owner);
            row["generation"] = json!(generation);
            row["expires_at"] = json!(expiry);
        }
        if include_latest {
            // A null entry is empty history. A null enrichment is unavailable.
            row["latest_command_execution"] = self
                .latest_command_execution(id)
                .map(|entry| json!({"entry":entry}))
                .unwrap_or(Value::Null);
        }
        Ok(row)
    }
}
