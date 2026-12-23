use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    Db, Failure, Operation, PoolEvidence,
    authority::{CLAIM, READ, has_review_overlap, permitted_for, scoped_actions},
    forest::{not_found, tree},
    phase_acceptance::{accepted_phase_gate, phase_dependency_gate},
    tasks::{accessible_queue_branches, claim_id, graph_task_dependency_gate},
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
    Dispatch(DispatchScope),
    Managed(ManagedScope),
}

const MANAGED_WATCH_SUFFIX: &str = "/managed-events/watch";
const MANAGED_WATCH_SECONDS: i64 = 30;

#[derive(Debug, Deserialize, Serialize)]
struct ManagedScope {
    task: String,
    publisher: String,
    generation: u64,
}

impl ManagedScope {
    fn task(path: &str) -> Option<&str> {
        path.strip_prefix("/tasks/")?
            .strip_suffix(MANAGED_WATCH_SUFFIX)
    }

    fn parse(task: &str, query: &str) -> Result<Self, Failure> {
        validate_id(task)?;
        let invalid =
            || Failure::bad_request("managed event watches require publisher and generation");
        let mut publisher = None;
        let mut generation = None;
        for parameter in query.split('&') {
            let (name, value) = parameter.split_once('=').ok_or_else(invalid)?;
            match name {
                "publisher" if publisher.is_none() => publisher = Some(value),
                "generation" if generation.is_none() => generation = Some(value),
                _ => return Err(invalid()),
            }
        }
        let publisher = publisher
            .filter(|key| tixology_identity::managed_authority::valid_principal(key))
            .ok_or_else(invalid)?;
        let text = generation.ok_or_else(invalid)?;
        let generation = text
            .parse::<i64>()
            .ok()
            .filter(|value| *value > 0 && value.to_string() == text)
            .ok_or_else(invalid)? as u64;
        Ok(Self {
            task: task.into(),
            publisher: publisher.into(),
            generation,
        })
    }

    fn candidate(&self, event: &WatchEvent) -> bool {
        event.status == "managed_stream"
            && event.id == self.task
            && event
                .path
                .strip_prefix("/managed-stream/")
                .is_some_and(|path| {
                    path.split_once('/')
                        .is_some_and(|(publisher, _)| publisher == self.publisher)
                })
    }

    fn matches_generation(&self, event: &WatchEvent) -> bool {
        self.candidate(event)
            && event.path == format!("/managed-stream/{}/{}/", self.publisher, self.generation)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct DispatchScope {
    pub phase: String,
    pub stage: DispatchStage,
    pub task: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum DispatchStage {
    Build,
    Review,
    Integration,
}

impl DispatchStage {
    #[cfg(feature = "workflow-role-preview")]
    pub fn name(self) -> &'static str {
        match self {
            Self::Build => "build",
            Self::Review => "review",
            Self::Integration => "integration",
        }
    }
}

impl DispatchScope {
    pub fn parse(query: &str, accept_cursor: bool) -> Result<(Self, Option<&str>), Failure> {
        let invalid = || {
            Failure::bad_request(
                "workflow dispatch requires phase and stage, with optional task and cursor",
            )
        };
        let mut phase = None;
        let mut stage = None;
        let mut task = None;
        let mut cursor = None;
        for parameter in query.split('&') {
            let (name, value) = parameter.split_once('=').ok_or_else(invalid)?;
            match name {
                "phase" if phase.is_none() => {
                    validate_id(value)?;
                    phase = Some(value.to_owned());
                }
                "stage" if stage.is_none() => {
                    stage = Some(match value {
                        "build" => DispatchStage::Build,
                        "review" => DispatchStage::Review,
                        "integration" => DispatchStage::Integration,
                        _ => return Err(invalid()),
                    });
                }
                "task" if task.is_none() => {
                    validate_id(value)?;
                    task = Some(value.to_owned());
                }
                "cursor" if accept_cursor && cursor.is_none() && !value.is_empty() => {
                    cursor = Some(value)
                }
                _ => return Err(invalid()),
            }
        }
        Ok((
            Self {
                phase: phase.ok_or_else(invalid)?,
                stage: stage.ok_or_else(invalid)?,
                task,
            },
            cursor,
        ))
    }

    pub fn authorize(
        &self,
        db: &dyn Db,
        principal: &str,
        now: i64,
        evidence: Option<&PoolEvidence>,
    ) -> Result<String, Failure> {
        let path = db
            .query(
                "SELECT path FROM workflow_phases WHERE id = ?1",
                &[json!(self.phase)],
            )
            .map_err(|_| Failure::internal())?
            .pop()
            .ok_or_else(Failure::forbidden)?;
        let phase = path["path"].as_str().ok_or_else(Failure::internal)?;
        let authorized =
            if let Some(task) = &self.task {
                let task = db.query(
                "SELECT n.path FROM nodes n JOIN workflow_phase_members m ON m.task_id = n.id
                 WHERE n.id = ?1 AND m.phase_id = ?2",
                &[json!(task), json!(self.phase)],
            ).map_err(|_| Failure::internal())?.pop().ok_or_else(Failure::forbidden)?;
                let task = task["path"].as_str().ok_or_else(Failure::internal)?;
                task.starts_with(phase) && task_readable(db, principal, task, now, evidence)?
            } else {
                scoped_actions(db, now, principal)?
                    .iter()
                    .any(|(branch, actions)| {
                        actions & READ != 0
                            && (branch.starts_with(phase) || phase.starts_with(branch))
                    })
            };
        authorized
            .then(|| phase.to_owned())
            .ok_or_else(Failure::forbidden)
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Open,
    Claimed,
    Deferred,
    Completed,
    Resolved,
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
            Self::Deferred => "deferred",
            Self::Completed => "completed",
            Self::Resolved => "resolved",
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
    pub fn is_route(route: &str) -> bool {
        let path = route.split('?').next().unwrap_or_default();
        path == "/watch" || ManagedScope::task(path).is_some()
    }

    pub fn is_managed(&self) -> bool {
        matches!(self.scope, Scope::Managed(_))
    }

    /// A managed watch is a one-shot hint. Reconnect with a freshly signed
    /// request when its subscription deadline elapses.
    pub fn deadline(&self, credential: Option<i64>, valid_until: i64, now: i64) -> Option<i64> {
        if self.is_managed() {
            credential
                .into_iter()
                .chain([valid_until, now.saturating_add(MANAGED_WATCH_SECONDS)])
                .min()
        } else {
            credential
        }
    }

    /// Parse the exact signed request route. Watch query values are canonical
    /// IDs and paths, so they need no URL decoding.
    pub fn parse(route: &str) -> Result<Self, Failure> {
        let (path, arguments) = route.split_once('?').unwrap_or((route, ""));
        if let Some(task) = ManagedScope::task(path) {
            return Ok(Self {
                scope: Scope::Managed(ManagedScope::parse(task, arguments)?),
                status: None,
            });
        }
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
        if query
            .split('&')
            .any(|arg| arg.starts_with("stage=") || arg.starts_with("phase="))
        {
            let (scope, _) = DispatchScope::parse(query, false)?;
            return Ok(Self {
                scope: Scope::Dispatch(scope),
                status: None,
            });
        }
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
                        "deferred" => Status::Deferred,
                        "completed" => Status::Completed,
                        "resolved" => Status::Resolved,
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
                        && !matches!(
                            event.status.as_str(),
                            "ready" | "authority" | "workflow_dispatch"
                        )
                }
                Scope::Branch(path) => {
                    event.path.starts_with(path)
                        && !matches!(
                            event.status.as_str(),
                            "ready" | "authority" | "workflow_dispatch"
                        )
                }
                Scope::TaskQueue => {
                    event.path.starts_with("/task/")
                        && matches!(event.status.as_str(), "open" | "ready" | "authority")
                }
                Scope::Dispatch(scope) => {
                    event.status == "workflow_dispatch"
                        && scope.task.as_ref().is_none_or(|id| *id == event.id)
                }
                Scope::Approvals => event.path == "/approvals/",
                Scope::Managed(scope) => scope.candidate(event),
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
        Scope::Dispatch(scope) => return scope.authorize(db, principal, now, evidence).map(drop),
        Scope::Managed(scope) => {
            return crate::authorize_managed_stream_read(
                db,
                principal,
                &scope.task,
                &scope.publisher,
                scope.generation,
                now,
                evidence,
            );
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

pub(super) fn task_readable(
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
    if let Scope::Managed(scope) = &filter.scope {
        authorize_federated_watch(db, principal, filter, now, evidence)?;
        return Ok(scope.matches_generation(event));
    }
    if let Scope::Dispatch(scope) = &filter.scope {
        let phase = scope.authorize(db, principal, now, evidence)?;
        if !event.path.starts_with(&phase)
            || !task_readable(db, principal, &event.path, now, evidence)?
        {
            return Ok(false);
        }
        return Ok(!db
            .query(
                "SELECT 1 FROM workflow_phase_members WHERE phase_id = ?1 AND task_id = ?2",
                &[json!(scope.phase), json!(event.id)],
            )
            .map_err(|_| Failure::internal())?
            .is_empty());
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
                        "SELECT id FROM nodes n WHERE n.id = ?1
                         AND NOT EXISTS (SELECT 1 FROM task_deferrals d WHERE d.task_id = n.id AND d.deferred_until > ?2)
                         AND ",
                        accepted_phase_gate!(),
                        " AND ",
                        legacy_workflow_gate!()
                    ),
                    &[json!(event.id), json!(now)],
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
         WHERE name IN ('task_queue_dirty', 'workflow_blocked_phase_edges', 'task_workflow_pins', 'task_detached_review', 'workflow_dispatch_dirty', 'task_deferrals', 'managed_stream_watch_dirty', 'task_retained_review_satisfied')",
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
        let deferral_gate = if queue_schema
            .iter()
            .any(|row| row["name"] == "task_deferrals")
        {
            " AND NOT EXISTS (SELECT 1 FROM task_deferrals d WHERE d.task_id = n.id)"
        } else {
            ""
        };
        let retirement_gate = if queue_schema
            .iter()
            .any(|row| row["name"] == "task_retained_review_satisfied")
        {
            "AND NOT EXISTS (SELECT 1 FROM task_retained_review_satisfied s WHERE s.task_id=e.to_id)"
        } else {
            ""
        };
        rows.extend(
            db.query(
                &format!(
                    "SELECT n.id, n.path, 'ready' AS status
             FROM task_queue_dirty changed JOIN nodes n ON n.id = changed.task_id
             WHERE n.task_open = 1 {gate}{workflow_gate}{detached_gate}{deferral_gate}
               AND NOT EXISTS (SELECT 1 FROM task_leases l WHERE l.task_id = n.id)
               AND NOT EXISTS (
                   SELECT 1 FROM edges e LEFT JOIN task_state d ON d.task_id = e.to_id
                   WHERE e.from_id = n.id AND e.kind = 'depends_on' AND d.completed_at IS NULL {retirement_gate}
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
    if queue_schema
        .iter()
        .any(|row| row["name"] == "workflow_dispatch_dirty")
    {
        rows.extend(
            db.query(
                "SELECT n.id, n.path, 'workflow_dispatch' AS status
               FROM workflow_dispatch_dirty dirty JOIN nodes n ON n.id = dirty.task_id
              ORDER BY n.id",
                &[],
            )
            .map_err(|_| Failure::internal())?,
        );
        db.query("DELETE FROM workflow_dispatch_dirty", &[])
            .map_err(|_| Failure::internal())?;
    }
    if queue_schema
        .iter()
        .any(|row| row["name"] == "managed_stream_watch_dirty")
    {
        rows.extend(db.query(
            "DELETE FROM managed_stream_watch_dirty WHERE true
         RETURNING task_id AS id, '/managed-stream/' || publisher || '/' || generation || '/' AS path,
                   'managed_stream' AS status",
            &[],
        ).map_err(|_| Failure::internal())?);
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
                concat!(
                    "SELECT w.id, w.path,
                        CASE WHEN w.deferred_until > ?2 AND w.status = 'deferred' THEN 'deferred'
                             WHEN w.ordinary_status = 'claimed' AND w.expires_at <= ?2 THEN 'open'
                             ELSE w.ordinary_status END AS status,
                        (n.task_open = 1 AND NOT (",
                    "CASE WHEN EXISTS (SELECT 1 FROM task_workflow_pins pin WHERE pin.task_id = n.id) THEN ",
                    graph_task_dependency_gate!(strict),
                    " ELSE ",
                    graph_task_dependency_gate!(),
                    " END AND ",
                    phase_dependency_gate!(),
                    ")) AS dependency_blocked
                    FROM task_watch_state w JOIN nodes n ON n.id = w.id WHERE w.id = ?1"
                ),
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
        let dependency_blocked = row["dependency_blocked"]
            .as_i64()
            .ok_or_else(Failure::internal)?;
        row["dependency_blocked"] = json!(dependency_blocked == 1);
        if row["status"] == "deferred" {
            let detail = self.read_task_deferral(id)?;
            row["deferred_until"] = detail["deferred_until"].clone();
            row["deferral_reason"] = detail["reason"].clone();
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

#[cfg(test)]
mod dispatch_watch_tests {
    use super::*;

    #[test]
    fn staged_watches_have_an_explicit_phase_and_do_not_use_the_legacy_queue() {
        let filter = WatchFilter::parse("/watch?phase=release&stage=review&task=docs").unwrap();
        assert!(filter.matches(&WatchEvent {
            id: "docs".into(),
            path: "/task/release/docs/".into(),
            status: "workflow_dispatch".into(),
        }));
        for (id, status) in [("other", "workflow_dispatch"), ("docs", "ready")] {
            assert!(!filter.matches(&WatchEvent {
                id: id.into(),
                path: "/task/release/docs/".into(),
                status: status.into(),
            }));
        }
        for invalid in [
            "/watch?stage=review",
            "/watch?phase=release",
            "/watch?phase=release&stage=unknown",
            "/watch?phase=release&stage=review&queue=tasks",
            "/watch?phase=release&stage=review&status=open",
            "/watch?phase=release&stage=review&stage=build",
        ] {
            assert!(WatchFilter::parse(invalid).is_err(), "{invalid}");
        }
    }
}

#[cfg(test)]
mod managed_watch_tests {
    use super::*;

    #[test]
    fn managed_watch_is_canonical_and_does_not_leak_to_legacy_watchers() {
        let key = tixology_identity::public_key(&format!("{:064x}", 2)).unwrap();
        let other = tixology_identity::public_key(&format!("{:064x}", 3)).unwrap();
        let route = format!("/tasks/target/managed-events/watch?publisher={key}&generation=1");
        let filter = WatchFilter::parse(&route).unwrap();
        let legacy = WatchFilter::parse("/watch?task=target").unwrap();
        let event = WatchEvent {
            id: "target".into(),
            path: format!("/managed-stream/{key}/1/"),
            status: "managed_stream".into(),
        };
        assert!(filter.matches(&event));
        assert!(!legacy.matches(&event));
        let Scope::Managed(scope) = &filter.scope else {
            panic!("expected managed selector");
        };
        assert!(scope.matches_generation(&event));
        let newer_generation = WatchEvent {
            id: event.id.clone(),
            path: format!("/managed-stream/{key}/2/"),
            status: event.status.clone(),
        };
        assert!(filter.matches(&newer_generation));
        assert!(!scope.matches_generation(&newer_generation));
        assert!(!filter.matches(&WatchEvent {
            path: format!("/managed-stream/{other}/1/"),
            ..event
        }));
        assert_eq!(filter.deadline(None, 110, 100), Some(110));
        assert_eq!(filter.deadline(None, 160, 100), Some(130));
        assert_eq!(filter.deadline(Some(105), 160, 100), Some(105));
        assert_eq!(legacy.deadline(None, 110, 100), None);
        for invalid in [
            route.replace("generation=1", "generation=01"),
            route.replace("generation=1", "generation=0"),
            route.replace("generation=1", "generation=9223372036854775808"),
            route.replace(&key, &key.to_uppercase()),
            format!("{route}&generation=2"),
            format!("{route}&status=open"),
        ] {
            assert!(WatchFilter::parse(&invalid).is_err(), "{invalid}");
        }
    }
}
