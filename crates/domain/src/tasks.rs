use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology::execution_capabilities::WorkerSelection;

use crate::{
    Db, Failure, Operation,
    authority::{CLAIM, Grant, GrantRequest, READ, WRITE, validate_principal},
    execution_brief::BriefFormat,
    forest::{CreateNode, StoredNode, not_found, tree},
    phase_acceptance::{accepted_phase_gate, validate_revision},
    validate_id,
    worker_selection::Filter,
    workflow_artifacts::valid_sha256,
    workflow_packages::legacy_workflow_gate,
    workflow_schedule::AdaptiveBuildScan,
};

mod turn_history;

const MAX_LEASE_SECONDS: i64 = 3600;
pub(super) const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;
const READY_PAGE_SIZE: u16 = 100;

// Grant ancestry is bounded by the delegation depth limit.
const QUEUE_GRANTS: &str = "
WITH RECURSIVE lineage(leaf, parent_id, depth) AS (
    SELECT id, coalesce(parent_id, (SELECT parent_id FROM projected_grant_parents WHERE grant_id = grants.id)), 1 FROM grants
    WHERE recipient = ?2 AND tree = 'task' AND (actions & ?3) != 0
      AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?1)
      AND recipient NOT IN (SELECT principal FROM revoked_keys)
    UNION ALL
    SELECT l.leaf, coalesce(g.parent_id, (SELECT parent_id FROM projected_grant_parents WHERE grant_id = g.id)), l.depth + 1
    FROM lineage l JOIN grants g ON l.parent_id = g.id
    WHERE l.depth < 32 AND g.revoked_at IS NULL
      AND (g.expires_at IS NULL OR g.expires_at > ?1)
      AND g.recipient NOT IN (SELECT principal FROM revoked_keys)
)
SELECT g.branch, g.actions FROM grants g JOIN lineage l ON g.id = l.leaf
WHERE l.parent_id IS NULL ORDER BY g.branch";

macro_rules! detached_review_gate {
    () => {
        "NOT EXISTS (SELECT 1 FROM task_detached_review r WHERE r.task_id = n.id
                      AND r.state IN ('awaiting_review','reviewing','held','accepted'))"
    };
}
pub(super) use detached_review_gate;

macro_rules! graph_task_dependency_gate {
    () => {
        crate::tasks::graph_task_dependency_gate!(
            "AND NOT EXISTS (SELECT 1 FROM task_retained_review_satisfied s WHERE s.task_id=e.to_id)"
        )
    };
    (strict) => {
        crate::tasks::graph_task_dependency_gate!("")
    };
    ($retirement:literal) => {
        concat!(
            "NOT EXISTS (
             SELECT 1 FROM edges e LEFT JOIN task_state dependency ON dependency.task_id = e.to_id
             WHERE e.from_id = n.id AND e.kind = 'depends_on' AND dependency.completed_at IS NULL ",
            $retirement,
            ")"
        )
    };
}
pub(super) use graph_task_dependency_gate;

macro_rules! human_condition_gate {
    () => {
        "NOT EXISTS (
          SELECT 1 FROM human_condition_gates g WHERE g.task_id = n.id AND g.state <> 'released'
        )"
    };
}
pub(super) use human_condition_gate;

macro_rules! task_dependency_gate {
    ($($mode:ident)?) => {
        concat!(
            crate::tasks::graph_task_dependency_gate!($($mode)?),
            " AND ",
            crate::tasks::human_condition_gate!()
        )
    };
}
pub(super) use task_dependency_gate;

macro_rules! ready_gates {
    ($now_micros:literal) => { concat!("
  AND (s.assignee IS NULL OR s.assignee = ?2 OR EXISTS (
       SELECT 1 FROM claim_eligibility_sessions session
       WHERE session.session = ?2 AND session.worker = s.assignee AND session.revoked_event IS NULL
         AND session.expires_at > ?1
  ))
  AND NOT EXISTS (
      SELECT 1 FROM task_deferrals d WHERE d.task_id = n.id AND d.deferred_until > ?1
  )
  AND ",
    accepted_phase_gate!(),
    " AND ",
    legacy_workflow_gate!(),
    " AND ",
    detached_review_gate!(),
    "
  AND NOT EXISTS (
      SELECT 1 FROM task_leases l WHERE l.task_id = n.id AND l.expires_at > ?1
  )
  AND NOT EXISTS (
      SELECT 1 FROM workflow_phase_members member
      JOIN workflow_phase_schedule_policy policy USING (phase_id)
      JOIN workflow_schedule_phase_leases lease USING (phase_id)
      WHERE member.task_id = n.id AND lease.expires_at > ", $now_micros, "
      GROUP BY policy.phase_id
      HAVING count(*) >= policy.parallelism OR sum(lease.stage = 'build') >= policy.build_limit
  )
  AND ",
    task_dependency_gate!(),
    "") };
}

const READY_TASKS: &str = concat!(
    "
SELECT n.id, n.path, n.title, n.document, n.version, n.priority, s.assignee
FROM nodes n INDEXED BY open_task_priorities
LEFT JOIN task_state s ON s.task_id = n.id
WHERE n.task_open = 1 AND substr(n.path, 1, 6) = '/task/'
  AND n.priority = ?7 AND n.path >= ?3 AND n.path < ?4 AND n.path != ?5
",
    ready_gates!("?8"),
    " ORDER BY n.path LIMIT ?6"
);

const READY_PREREQUISITES: &str = concat!(
    "SELECT n.id, n.path, n.title, n.document, n.version, n.priority, s.assignee
     FROM json_each(?3) ids CROSS JOIN nodes n ON n.id = ids.value
     LEFT JOIN task_state s ON s.task_id = n.id
     WHERE n.task_open = 1 AND EXISTS (
         SELECT 1 FROM json_each(?4) bounds
         WHERE n.path >= json_extract(bounds.value, '$[0]')
           AND n.path < json_extract(bounds.value, '$[1]')
     ) ",
    ready_gates!("?5"),
    " ORDER BY n.path",
);

fn priority_fields(row: &Value) -> Result<(&str, u8), Failure> {
    let id = row["id"].as_str().ok_or_else(Failure::internal)?;
    let priority = row["priority"]
        .as_u64()
        .and_then(|n| u8::try_from(n).ok())
        .ok_or_else(Failure::internal)?;
    Ok((id, priority))
}

#[derive(Deserialize)]
struct QueueGrant {
    branch: String,
    actions: u8,
}

// In a sorted list, descendant branches immediately follow their ancestor.
// Remove those redundant ranges before intersecting the two grant sets.
fn coalesce_branch<'a>(branches: &mut Vec<&'a str>, branch: &'a str) {
    if !branches
        .last()
        .is_some_and(|parent| branch.starts_with(parent))
    {
        branches.push(branch);
    }
}

fn intersect_branches(grants: &[QueueGrant]) -> Vec<&str> {
    let mut readable = Vec::new();
    let mut claimable = Vec::new();
    for grant in grants {
        if grant.actions & READ != 0 {
            coalesce_branch(&mut readable, &grant.branch);
        }
        if grant.actions & CLAIM != 0 {
            coalesce_branch(&mut claimable, &grant.branch);
        }
    }
    let mut intersection = Vec::new();
    let (mut read, mut claim) = (0, 0);
    while let (Some(&r), Some(&c)) = (readable.get(read), claimable.get(claim)) {
        if r.starts_with(c) {
            intersection.push(r);
            read += 1;
        } else if c.starts_with(r) {
            intersection.push(c);
            claim += 1;
        } else if r < c {
            read += 1;
        } else {
            claim += 1;
        }
    }
    intersection
}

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
    worker_selection: Option<WorkerSelection>,
    #[serde(default)]
    linked_intake: bool,
    #[serde(default)]
    execution_brief: Option<BriefFormat>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DirectClaimRequest {
    lease_seconds: i64,
    worker_selection: Option<WorkerSelection>,
    #[serde(default)]
    linked_intake: bool,
    #[serde(default)]
    execution_brief: Option<BriefFormat>,
    #[serde(default, deserialize_with = "deserialize_exact_claim")]
    exact: Option<ExactClaim>,
}

fn deserialize_exact_claim<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<ExactClaim>, D::Error> {
    ExactClaim::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExactClaim {
    operation_id: String,
    path: String,
    signer: String,
    grant: String,
    version: i64,
    previous_generation: PreviousGeneration,
}

// The field is required even when the task has no prior acquisition.
#[derive(Deserialize)]
#[serde(untagged)]
enum PreviousGeneration {
    Known(String),
    Absent(()),
}

impl PreviousGeneration {
    fn as_deref(&self) -> Option<&str> {
        match self {
            Self::Known(generation) => Some(generation),
            Self::Absent(()) => None,
        }
    }
}

struct ExactAcquisition {
    input: ExactClaim,
    digest: String,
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
    revision: Option<i64>,
    #[serde(default)]
    suggest_next: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReassignRequest {
    assignee: String,
    revision: Option<i64>,
    token: Option<String>,
}

#[derive(Default, Deserialize)]
pub(super) struct TaskState {
    pub(super) assignee: Option<String>,
    assigned_by: Option<String>,
    pub(super) completed_at: Option<i64>,
}

pub(super) fn accessible_queue_branches(
    db: &dyn Db,
    now: i64,
    principal: &str,
    pool_reads: Vec<Grant>,
) -> Result<Vec<String>, Failure> {
    let grants = db
        .query(
            QUEUE_GRANTS,
            &[json!(now), json!(principal), json!(READ | CLAIM)],
        )
        .map_err(|_| Failure::internal())?;
    let mut grants = grants
        .into_iter()
        .map(|grant| serde_json::from_value(grant).map_err(|_| Failure::internal()))
        .collect::<Result<Vec<_>, _>>()?;
    if !pool_reads.is_empty() {
        grants.extend(pool_reads.into_iter().map(|grant| QueueGrant {
            branch: grant.branch,
            actions: READ,
        }));
        grants.sort_unstable_by(|left, right| left.branch.cmp(&right.branch));
    }
    Ok(intersect_branches(&grants)
        .into_iter()
        .map(str::to_owned)
        .collect())
}

pub fn reap_expired(db: &dyn Db, now: i64) -> Result<(), Failure> {
    db.query(
        "DELETE FROM task_leases WHERE expires_at <= ?1",
        &[json!(now)],
    )
    .map_err(|_| Failure::internal())?;
    crate::task_detached_review::reap_detached_reviews(db, now)?;
    crate::task_deferrals::expire(db, now)?;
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
    let builder = row.and_then(|row| row["expires_at"].as_i64());
    let reviewer = crate::task_detached_review::detached_review_deadline(db)?;
    Ok(builder
        .into_iter()
        .chain(reviewer)
        .chain(crate::task_deferrals::next_expiry(db)?)
        .min())
}

impl Operation<'_> {
    pub(super) fn task_queue_summary(&self) -> Result<Value, Failure> {
        const SCOPE: &str = "/task/";
        if !self.permitted("task", SCOPE, READ)? {
            return Err(Failure::forbidden());
        }

        // Both hosts check the grant and count tasks in the request transaction.
        // The path index covers the whole tree even when no node is at /task/.
        let counts = self
            .query(
                "SELECT count(*) AS total, count(s.completed_at) AS completed
                 FROM nodes n LEFT JOIN task_state s ON s.task_id = n.id
                 WHERE n.path >= ?1 AND n.path < '/task0'
                   AND (n.task_open = 1 OR s.completed_at IS NOT NULL)",
                &[json!(SCOPE)],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        let total = counts["total"].as_u64().ok_or_else(Failure::internal)?;
        let completed = counts["completed"].as_u64().ok_or_else(Failure::internal)?;
        Ok(json!({
            "scope": SCOPE,
            "total": total,
            "completed": completed,
            "remaining": total - completed,
        }))
    }

    pub(super) fn task_state(&self, id: &str) -> Result<TaskState, Failure> {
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
            self.require_original_document(id)?;
            self.visible_task_node(node)?
        } else {
            json!({"id": id})
        };
        Ok(with_state(response, json!(state.assignee), status))
    }

    fn ready_queue(&self, after: &str, limit: u16, filter: &Filter) -> Result<Vec<Value>, Failure> {
        let pool_reads = self.pool_reads(Some("task"), None)?;
        let branches =
            accessible_queue_branches(self.db, self.req.now, &self.req.principal, pool_reads)?;
        if branches.is_empty() {
            return Ok(Vec::new());
        }

        let cursor_node = if branches.iter().any(|branch| after.starts_with(branch)) {
            self.query(
                "SELECT id, priority FROM nodes WHERE path = ?1",
                &[json!(after)],
            )?
            .pop()
        } else {
            None
        };
        // '/' falls immediately before '0' in SQLite's BINARY collation, so
        // descendants of each grant fit in one half-open path range.
        let ranges = branches
            .iter()
            .map(|branch| {
                let path = branch.strip_suffix('/').ok_or_else(Failure::internal)?;
                Ok((branch.as_str(), format!("{path}0")))
            })
            .collect::<Result<Vec<_>, Failure>>()?;
        // Subtract opt-in root ranges before scanning. A correlated path
        // check in READY_TASKS changes SQLite's indexed seek into a scan.
        let budget_paths = self.query(
            "SELECT n.path FROM workflow_root_budgets budget CROSS JOIN nodes n ON n.id=budget.root_id ORDER BY n.path",
            &[],
        )?.into_iter().map(|row| {
            let path = row["path"].as_str().ok_or_else(Failure::internal)?;
            let prefix = path.strip_suffix('/').ok_or_else(Failure::internal)?;
            Ok((path.to_owned(), format!("{prefix}0")))
        }).collect::<Result<Vec<_>, Failure>>()?;
        let mut eligible = Vec::new();
        for (lower, upper) in &ranges {
            let mut start = *lower;
            for (blocked, end) in &budget_paths {
                if blocked >= upper {
                    break;
                }
                if end.as_str() <= start {
                    continue;
                }
                if start < blocked.as_str() {
                    eligible.push((start, blocked.as_str()));
                }
                start = end;
            }
            if start < upper.as_str() {
                eligible.push((start, upper.as_str()));
            }
        }
        let ranges = eligible;
        // Keep grant processing on the indexed queue path when there are
        // no dependency edges to score.
        let graph = if self
            .query("SELECT 1 FROM edges WHERE kind = 'depends_on' LIMIT 1", &[])?
            .is_empty()
        {
            crate::task_priority::TaskPriorityGraph::default()
        } else {
            self.task_priority_graph()?
        };
        let cursor_key = cursor_node
            .as_ref()
            .map(|row| {
                let (id, priority) = priority_fields(row)?;
                Ok::<_, Failure>(graph.score(id, priority)?.order_key(priority))
            })
            .transpose()?;
        let mut scan = AdaptiveBuildScan::new(self.lifecycle_configured()?);
        let prerequisites: Vec<_> = graph.prerequisites().collect();
        let mut ranked = Vec::new();
        let mut boosted = std::collections::BTreeSet::new();
        if !prerequisites.is_empty() && !ranges.is_empty() {
            for mut row in self.query(
                READY_PREREQUISITES,
                &[
                    json!(self.req.now),
                    json!(self.req.principal),
                    json!(json!(prerequisites).to_string()),
                    json!(json!(ranges).to_string()),
                    json!(self.now_micros),
                ],
            )? {
                let (id, priority) = priority_fields(&row)?;
                let score = graph.score(id, priority)?;
                let key = score.order_key(priority);
                let path = row["path"].as_str().ok_or_else(Failure::internal)?;
                boosted.insert(id.to_owned());
                if cursor_key.map_or(path > after, |cursor| {
                    key < cursor || (key == cursor && path > after)
                }) {
                    row["effective_priority"] = json!(score.effective_priority);
                    row["downstream_count"] = json!(score.downstream_count);
                    ranked.push((key, row));
                }
            }
            // Pop the highest priority and first path from the end.
            ranked.sort_unstable_by(|(a, left), (b, right)| {
                a.cmp(b)
                    .then_with(|| right["path"].as_str().cmp(&left["path"].as_str()))
            });
        }
        let limit = usize::from(limit);
        // Merge the indexed assigned-priority stream with the scored rows.
        // Evaluate adaptive eligibility in final rank order, once per candidate.
        let mut merge =
            |mut row: Value, scan: &mut AdaptiveBuildScan, page: &mut Vec<Value>, remaining| {
                let (id, priority) = priority_fields(&row)?;
                let seen_in_ranked = boosted.contains(id);
                let key = (
                    priority == u8::MAX,
                    if priority == u8::MAX {
                        0
                    } else {
                        u64::from(priority)
                    },
                );
                while ranked.last().is_some_and(|(rank, candidate)| {
                    *rank > key
                        || (*rank == key && candidate["path"].as_str() <= row["path"].as_str())
                }) {
                    let (_, candidate) = ranked.pop().ok_or_else(Failure::internal)?;
                    if self.queue_row_eligible(&candidate, scan, Some(filter))? {
                        page.push(candidate);
                        if page.len() == remaining {
                            return Ok(());
                        }
                    }
                }
                if !seen_in_ranked && self.queue_row_eligible(&row, scan, Some(filter))? {
                    row["effective_priority"] = json!(priority);
                    row["downstream_count"] = json!(0);
                    page.push(row);
                }
                Ok(())
            };
        let after_priority =
            cursor_key.map(|(urgent, score)| if urgent { 255 } else { score as i64 });
        let mut below = match after_priority {
            Some(priority) if cursor_key.is_some_and(|key| key.0) => priority + 1,
            Some(priority) => priority.min(254) + 1,
            None => 256,
        };
        let mut tasks = Vec::new();
        // Only visit occupied priority levels. The same index then seeks directly
        // to the granted path range at each level.
        loop {
            let row = self
                .query(
                    "SELECT max(priority) AS priority FROM nodes
                 WHERE task_open = 1 AND substr(path, 1, 6) = '/task/' AND priority < ?1",
                    &[json!(below)],
                )?
                .pop()
                .ok_or_else(Failure::internal)?;
            let Some(priority) = row["priority"].as_i64() else {
                break;
            };
            // A path with no accessible row keeps the legacy path seek.
            let cursor = if after_priority.is_none_or(|rank| rank == priority) {
                after
            } else {
                ""
            };
            let mut remaining = &ranges[ranges.partition_point(|(_, upper)| *upper <= cursor)..];
            while let Some(((lower, upper), rest)) = remaining.split_first() {
                let page = self.scan_ready_range(
                    lower,
                    upper,
                    cursor,
                    priority,
                    limit - tasks.len(),
                    &mut scan,
                    &mut merge,
                )?;
                remaining = rest;
                if page.is_empty() && !remaining.is_empty() {
                    // A separate index seek can skip all grant ranges before
                    // the next occupied path, even if it is outside our grants.
                    let next = self.query(
                        "SELECT path FROM nodes INDEXED BY open_task_priorities
                         WHERE task_open = 1 AND substr(path, 1, 6) = '/task/'
                           AND priority = ?1 AND path >= ?2
                         ORDER BY path LIMIT 1",
                        &[json!(priority), json!(upper)],
                    )?;
                    let Some(row) = next.first() else {
                        break;
                    };
                    let path = row["path"].as_str().ok_or_else(Failure::internal)?;
                    remaining =
                        &remaining[remaining.partition_point(|(_, upper)| *upper <= path)..];
                }
                tasks.extend(page);
                if tasks.len() == limit {
                    return Ok(tasks);
                }
            }
            below = priority;
        }
        while let Some((_, candidate)) = ranked.pop() {
            if self.queue_row_eligible(&candidate, &mut scan, Some(filter))? {
                tasks.push(candidate);
                if tasks.len() == limit {
                    break;
                }
            }
        }
        Ok(tasks)
    }

    pub(super) fn exact_ready_task(&self, node: &StoredNode) -> Result<bool, Failure> {
        self.exact_ready_task_with_scan(
            &node.path,
            i64::from(node.priority),
            &mut AdaptiveBuildScan::new(self.lifecycle_configured()?),
        )
    }

    pub(super) fn exact_ready_task_with_scan(
        &self,
        path: &str,
        priority: i64,
        scan: &mut AdaptiveBuildScan,
    ) -> Result<bool, Failure> {
        if !self.permitted("task", path, CLAIM)? {
            return Ok(false);
        }
        // This exclusive bound admits only the exact task path.
        let upper = format!("{path}\u{1}");
        let filter = Filter::new(self, None)?;
        Ok(!self
            .ready_range(path, &upper, "", priority, 1, (scan, Some(&filter)))?
            .is_empty())
    }

    fn ready_range(
        &self,
        lower: &str,
        upper: &str,
        cursor: &str,
        priority: i64,
        limit: usize,
        scan_and_filter: (&mut AdaptiveBuildScan, Option<&Filter>),
    ) -> Result<Vec<Value>, Failure> {
        let (scan, filter) = scan_and_filter;
        self.scan_ready_range(
            lower,
            upper,
            cursor,
            priority,
            limit,
            scan,
            &mut |row, scan, ready, _| {
                if self.queue_row_eligible(&row, scan, filter)? {
                    ready.push(row);
                }
                Ok(())
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_ready_range(
        &self,
        lower: &str,
        upper: &str,
        cursor: &str,
        priority: i64,
        limit: usize,
        scan: &mut AdaptiveBuildScan,
        consider: &mut impl FnMut(
            Value,
            &mut AdaptiveBuildScan,
            &mut Vec<Value>,
            usize,
        ) -> Result<(), Failure>,
    ) -> Result<Vec<Value>, Failure> {
        let mut ready = Vec::new();
        let mut after = cursor.to_owned();
        let mut batch = limit;
        loop {
            let page_size = scan.page_size(batch);
            let page = self.query(
                READY_TASKS,
                &[
                    json!(self.req.now),
                    json!(self.req.principal),
                    json!(lower.max(&after)),
                    json!(upper),
                    json!(after),
                    json!(page_size),
                    json!(priority),
                    json!(self.now_micros),
                ],
            )?;
            let filled = page.len() == page_size;
            if let Some(last) = page.last() {
                after = last["path"]
                    .as_str()
                    .ok_or_else(Failure::internal)?
                    .to_owned();
            }
            for row in page {
                consider(row, scan, &mut ready, limit)?;
                if ready.len() == limit {
                    return Ok(ready);
                }
            }
            if !filled {
                break;
            }
            // A blocked candidate can hide the next eligible sibling. Batch
            // the following indexed scan once we know the range has conflicts.
            batch = limit.max(32);
        }
        Ok(ready)
    }

    fn queue_row_eligible(
        &self,
        row: &Value,
        scan: &mut AdaptiveBuildScan,
        filter: Option<&Filter>,
    ) -> Result<bool, Failure> {
        let task = row["id"].as_str().ok_or_else(Failure::internal)?;
        Ok(scan.can_build(self, task)?
            && row["path"]
                .as_str()
                .zip(row["document"].as_str())
                .is_some_and(|(path, document)| {
                    self.caller_claim_eligibility(path, document)
                        .is_ok_and(|trust| {
                            trust.is_some()
                                || row["assignee"].is_null()
                                || row["assignee"] == self.req.principal
                        })
                })
            && filter.is_none_or(|filter| {
                row["document"]
                    .as_str()
                    .is_some_and(|document| filter.reason(self, document).is_none())
            })
            && (!scan.lifecycle_configured || self.lifecycle_claim_eligible(task)?))
    }

    pub(super) fn ready_tasks(&self) -> Result<Value, Failure> {
        let (after, explain, selection) =
            crate::dispatch_explanation::queue_arguments(&self.req.route, true)?;
        let filter = Filter::new(self, selection)?;
        let mut tasks = Vec::new();
        for row in self.ready_queue(after, READY_PAGE_SIZE, &filter)? {
            let assignee = row["assignee"].clone();
            let effective = row["effective_priority"].clone();
            let downstream = row["downstream_count"].clone();
            let node: StoredNode = serde_json::from_value(row).map_err(|_| Failure::internal())?;
            let task = with_state(self.visible_task_node(&node)?, assignee, "ready");
            if explain {
                let mut why = self.explain_ordinary_filtered(&node.id, &filter)?;
                why["assigned_priority"] = json!(node.priority);
                why["effective_priority"] = effective;
                why["downstream_count"] = downstream;
                tasks.push(json!({"task":task,"explanation":why}));
            } else {
                tasks.push(task);
            }
        }
        if explain {
            return Ok(json!({"tasks":tasks}));
        }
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

    pub(super) fn claim_admission(&self, id: &str, cancel: bool) -> Result<Value, Failure> {
        const DAY: i64 = 86_400;
        let now = self.req.now;
        let (expiry, nonce) = id
            .split_once('-')
            .ok_or_else(|| Failure::bad_request("invalid admission operation"))?;
        let parsed = expiry
            .parse::<i64>()
            .ok()
            .filter(|expires| expires.to_string() == expiry && *expires <= now.saturating_add(DAY));
        let Some(expires) = parsed.filter(|_| {
            nonce.len() == 32
                && nonce
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }) else {
            return Err(Failure::bad_request("invalid admission operation"));
        };
        if (!cancel && expires <= now) || expires <= now.saturating_sub(DAY) {
            return Err(Failure::new(409, "admission operation expired"));
        }
        let key = [json!(self.req.principal), json!(id)];
        if let Some(row) = self
            .query(
                "SELECT assigned FROM managed_claim_admission WHERE owner=?1 AND operation=?2",
                &key,
            )?
            .pop()
        {
            if !cancel {
                return Err(Failure::new(409, "admission operation already settled"));
            }
            return Ok(
                json!({"operation":id,"outcome":if row["assigned"] == 1 {"assigned"} else {"unassigned"}}),
            );
        }
        let result = if cancel {
            Value::Null
        } else {
            self.claim_next()?
        };
        if cancel || !result.is_null() {
            self.query(
                "DELETE FROM managed_claim_admission WHERE rowid IN (
                    SELECT rowid FROM managed_claim_admission WHERE expires_at<=?1 LIMIT 16
                )",
                &[json!(now.saturating_sub(DAY))],
            )?;
            if !self
                .query(
                    "SELECT 1 FROM managed_claim_admission WHERE owner=?1 AND assigned=?2 LIMIT 1 OFFSET 1023",
                    &[key[0].clone(), json!(i64::from(!result.is_null()))],
                )?
                .is_empty()
            {
                return Err(Failure::new(
                    429,
                    "managed admission receipt capacity exceeded",
                ));
            }
            self.query(
                "INSERT INTO managed_claim_admission(owner,operation,expires_at,assigned) VALUES (?1,?2,?3,?4)",
                &[key[0].clone(), key[1].clone(), json!(expires), json!(i64::from(!result.is_null()))]
            )?;
        }
        if cancel {
            Ok(json!({"operation": id, "outcome":"unassigned"}))
        } else {
            Ok(result)
        }
    }

    pub(super) fn claim_next(&self) -> Result<Value, Failure> {
        let input: ClaimRequest = self.parse()?;
        let deadline = self.lease_deadline(input.lease_seconds)?;
        let brief = BriefFormat::requested(input.execution_brief, input.linked_intake)?;
        for lease in self.query(
            concat!(
                "SELECT l.task_id, l.token, l.generation, l.claim_grant_id, l.expires_at, n.path, s.assignee
             FROM task_leases l
             JOIN nodes n ON n.id = l.task_id
             LEFT JOIN task_state s ON s.task_id = n.id
             WHERE l.owner = ?1 AND l.expires_at > ?2 AND n.task_open = 1
               AND (s.assignee IS NULL OR s.assignee = l.owner OR EXISTS (
                    SELECT 1 FROM claim_eligibility_sessions session
                    WHERE session.session = l.owner AND session.worker = s.assignee
               ))
               AND ",
                legacy_workflow_gate!(),
                " AND ",
                crate::workflow_packages::unbudgeted_workflow_gate!(),
                " AND ",
                detached_review_gate!(),
                " AND ",
                task_dependency_gate!(),
                " AND ",
                crate::ticket_fields::planning::executable!("n.document"),
                " ORDER BY l.claimed_at, l.task_id"
            ),
            &[json!(self.req.principal), json!(self.req.now)],
        )? {
            let id = lease["task_id"].as_str().ok_or_else(Failure::internal)?;
            let path = lease["path"].as_str().ok_or_else(Failure::internal)?;
            if self.permitted("task", path, READ)?
                && self.permitted("task", path, CLAIM)?
                && self.lifecycle_claim_eligible(id)?
            {
                let node = self.load_node(id)?;
                let Ok(trust) = self.caller_retained_claim_eligibility(&node, &lease["generation"]) else { continue };
                if trust.is_none() && !lease["assignee"].is_null() && lease["assignee"] != self.req.principal {
                    continue;
                }
                self.ensure_claim_work_revision(&node, input.linked_intake)?;
                let task = self.task_response(id, &node, &self.task_state(id)?, "leased")?;
                let mut reply = lease_response(task, &lease);
                self.attach_claim_details(id, &mut reply, true, input.linked_intake, brief)?;
                return Ok(reply);
            }
        }
        let filter = Filter::new(self, input.worker_selection.clone())?;
        let Some(row) = self.ready_queue("", 1, &filter)?.pop() else {
            return Ok(Value::Null);
        };
        let id = row["id"].as_str().ok_or_else(Failure::internal)?;
        let mut reply = self.claim(
            id,
            deadline,
            false,
            input.linked_intake,
            (None, input.worker_selection),
        )?;
        self.attach_claim_details(id, &mut reply, false, input.linked_intake, brief)?;
        Ok(reply)
    }

    fn attach_claim_details(
        &self,
        id: &str,
        reply: &mut Value,
        resumed: bool,
        linked: bool,
        brief: bool,
    ) -> Result<(), Failure> {
        if brief {
            self.attach_execution_brief(id, reply, false)?;
            reply["resumed"] = json!(resumed);
            Ok(())
        } else {
            self.attach_claim_context(id, reply, resumed, linked)
        }
    }

    fn attach_claim_context(
        &self,
        id: &str,
        reply: &mut Value,
        resumed: bool,
        linked: bool,
    ) -> Result<(), Failure> {
        let token = reply["token"].as_str().ok_or_else(Failure::internal)?;
        let context = self.claim_context_mode(id, token, None, !linked)?;
        let intake_result = if linked {
            self.linked_claim_intake_query(id, json!({}))
        } else {
            self.claim_intake(id, token, None)
        };
        let intake = match intake_result {
            Ok(intake) => intake,
            // Known intake availability and work limits do not undo a claim.
            Err(failure) if linked && matches!(failure.status, 404 | 409 | 422 | 429 | 503) => {
                json!({"format":"rdf-neighborhood-v1","status":failure.status,
                       "error":failure.body["error"]})
            }
            Err(failure) if failure.status == 422 => failure.body,
            Err(failure) => return Err(failure),
        };
        reply["revision"] = context["revision"].clone();
        reply["pending_revision"] = context["pending_revision"].clone();
        reply["intake_route"] = json!(if linked {
            format!("/tasks/{id}/intake/linked")
        } else {
            format!("/tasks/{id}/intake")
        });
        if linked {
            reply["context_route"] = json!(format!("/tasks/{id}/context/linked"));
        }
        reply["intake"] = intake;
        reply["context"] = context;
        reply["resumed"] = json!(resumed);
        if resumed {
            reply["notice"] = json!(
                "You previously claimed this ticket. Verify its current status before continuing."
            );
        }
        Ok(())
    }

    pub(super) fn claim_task(&self, id: &str) -> Result<Value, Failure> {
        let input: DirectClaimRequest = self.parse()?;
        let deadline = self.lease_deadline(input.lease_seconds)?;
        let brief = BriefFormat::requested(input.execution_brief, input.linked_intake)?;
        if let Some(exact) = input.exact {
            if input.linked_intake {
                return Err(Failure::bad_request(
                    "exact claim does not support linked_intake",
                ));
            }
            let previous = exact.previous_generation.as_deref();
            if !valid_sha256(&exact.operation_id)
                || previous.is_some_and(|generation| !valid_sha256(generation))
                || !(1..=MAX_SAFE_INTEGER).contains(&exact.version)
            {
                return Err(Failure::bad_request("invalid exact claim checkpoint"));
            }
            validate_principal(&exact.signer)?;
            validate_id(&exact.grant)?;
            if exact.signer != self.req.principal {
                return Err(Failure::forbidden());
            }
            let mut fingerprint = json!([
                id,
                input.lease_seconds,
                exact.path,
                exact.signer,
                exact.grant,
                exact.version,
                previous
            ]);
            if brief {
                fingerprint
                    .as_array_mut()
                    .unwrap()
                    .push(json!(crate::execution_brief::FORMAT));
            }
            if let Some(selection) = &input.worker_selection {
                fingerprint.as_array_mut().unwrap().push(json!(selection));
            }
            let digest = format!("{:x}", Sha256::digest(fingerprint.to_string()));
            let mut reply = self.claim(
                id,
                deadline,
                false,
                false,
                (
                    Some(ExactAcquisition {
                        input: exact,
                        digest,
                    }),
                    input.worker_selection,
                ),
            )?;
            if brief {
                self.attach_execution_brief(id, &mut reply, true)?;
            }
            return Ok(reply);
        }
        let mut reply = self.claim(
            id,
            deadline,
            false,
            input.linked_intake,
            (None, input.worker_selection),
        )?;
        if brief && !reply["task"]["path"].is_string() {
            return Err(not_found());
        }
        if reply["task"]["path"].is_string() {
            self.attach_claim_details(id, &mut reply, false, input.linked_intake, brief)?;
        }
        Ok(reply)
    }

    pub(super) fn force_claim(&self, id: &str) -> Result<Value, Failure> {
        let input: ClaimRequest = self.parse()?;
        let brief = BriefFormat::requested(input.execution_brief, input.linked_intake)?;
        let mut reply = self.claim(
            id,
            self.lease_deadline(input.lease_seconds)?,
            true,
            input.linked_intake,
            (None, input.worker_selection),
        )?;
        self.attach_claim_details(id, &mut reply, false, input.linked_intake, brief)?;
        Ok(reply)
    }

    fn claim(
        &self,
        id: &str,
        deadline: i64,
        force: bool,
        linked: bool,
        acquisition: (Option<ExactAcquisition>, Option<WorkerSelection>),
    ) -> Result<Value, Failure> {
        let (exact, selection) = acquisition;
        let node = self.claimable_node(id)?;
        if exact.is_some() && !self.permitted("task", &node.path, READ)? {
            return Err(not_found());
        }
        let mut trust = self.own_claim_eligibility(&node)?;
        let worker = trust
            .map(|_| self.claim_session_worker(&self.req.principal))
            .transpose()?;
        let assignee = worker.as_deref().unwrap_or(&self.req.principal);

        self.require_task_not_deferred(id)?;
        if self.detached_review_blocks_claim(id)? {
            return Err(not_ready());
        }
        let mut state = self.task_state(id)?;
        let previous = self.active_work_lease(id)?;
        let previous_assignee = state.assignee.clone();
        if force {
            if !self.permitted("task", &node.path, READ)?
                || !self.permitted("task", &node.path, WRITE)?
            {
                return Err(self.denied_node_mutation(&node.path)?);
            }
            if state
                .assignee
                .as_ref()
                .is_some_and(|current| current != assignee)
            {
                self.require_reassignment(&node, &state)?;
                self.ensure_claim_work_revision(&node, linked)?;
                self.assign(id, assignee)?;
                self.revoke_handoff_grants(id)?;
                if trust.is_some() {
                    trust = self.own_claim_eligibility(&node)?;
                }
                for action in [READ, WRITE, CLAIM] {
                    if !self.permitted("task", &node.path, action)? {
                        return Err(Failure::forbidden());
                    }
                }
                state = self.task_state(id)?;
            }
        }
        if state.completed_at.is_some()
            || self.has_unsuccessful_resolution(id)?
            || state.assignee.as_ref().is_some_and(|key| key != assignee)
        {
            return Err(not_ready());
        }
        let gates = self.ordinary_claim_gates(id)?;
        if gates["accepted_phase"] != 1
            || gates["ordinary"] != 1
            || gates["dependencies"] != 1
            || gates["human_condition"] != 1
        {
            return Err(not_ready());
        }
        let (grant, lineage) = self.claim_authority(&node.path)?;
        if let Some(exact) = &exact {
            if let Some(reply) = self.check_exact_acquisition(&node, &grant, exact)? {
                return Ok(reply);
            }
            if previous.is_some() {
                return Err(not_ready());
            }
        }
        self.require_worker_selection(&node, selection)?;
        self.enforce_lifecycle_claim(id)?;
        self.require_schedule_capacity(id, crate::workflow_schedule::ScheduleStage::Build, force)?;
        let deadline = trust.map_or(deadline, |proof| deadline.min(proof));
        let lease = self
            .query(
                "INSERT INTO task_leases (task_id, owner, token, expires_at, claimed_at, generation, claim_grant_id, claim_lineage)
             VALUES (?1, ?2, lower(hex(randomblob(32))), ?3, ?5, lower(hex(randomblob(32))), ?6, ?7)
             ON CONFLICT(task_id) DO UPDATE SET owner = excluded.owner,
                 token = excluded.token, expires_at = excluded.expires_at,
                 claimed_at = excluded.claimed_at, generation = excluded.generation,
                 claim_grant_id = excluded.claim_grant_id, claim_lineage = excluded.claim_lineage
             WHERE ?8 = 1 OR task_leases.expires_at <= ?4
             RETURNING token, expires_at, generation, claim_grant_id",
                &[
                    json!(id),
                    json!(self.req.principal),
                    json!(deadline),
                    json!(self.req.now),
                    json!(self.now_micros),
                    json!(grant), json!(lineage), json!(u8::from(force)),
                ],
            )?
            .pop()
            .ok_or_else(not_ready)?;
        self.ensure_claim_work_revision(&node, linked)?;
        let acquired_revision = self
            .effective_work_revision(id)?
            .ok_or_else(Failure::internal)?;
        self.query(
            "INSERT INTO task_claim_acquisitions
             (generation, task_id, owner, previous_owner, previous_assignee, assignee,
              claim_grant_id, claim_lineage, acquired_at, acquired_revision, forced,
              exact_operation_id, exact_request_digest)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            &[
                lease["generation"].clone(),
                json!(id),
                json!(self.req.principal),
                previous.map_or(Value::Null, |lease| lease["owner"].clone()),
                json!(previous_assignee),
                json!(state.assignee),
                json!(grant),
                json!(lineage),
                json!(self.now_micros),
                json!(acquired_revision),
                json!(u8::from(force)),
                json!(exact.as_ref().map(|exact| &exact.input.operation_id)),
                json!(exact.as_ref().map(|exact| &exact.digest)),
            ],
        )?;

        if trust.is_some() {
            self.query(
                "INSERT INTO claim_eligibility_acquisitions (generation, session) VALUES (?1, ?2)",
                &[lease["generation"].clone(), json!(self.req.principal)],
            )?;
        }
        self.audit_mutation("claim", &node.path, &grant)?;
        if exact.is_some() {
            return self.exact_lease_response(&node, &lease, acquired_revision);
        }
        let task = self.task_response(id, &node, &state, "leased")?;
        Ok(lease_response(task, &lease))
    }

    fn check_exact_acquisition(
        &self,
        node: &StoredNode,
        grant: &str,
        exact: &ExactAcquisition,
    ) -> Result<Option<Value>, Failure> {
        if node.path != exact.input.path
            || node.version != exact.input.version
            || grant != exact.input.grant
        {
            return Err(not_ready());
        }
        let grant_row = self.live_grant(grant)?.ok_or_else(not_ready)?;
        if grant_row.actions & (READ | CLAIM) != (READ | CLAIM) {
            return Err(not_ready());
        }
        let task = self
            .query(
                "SELECT n.task_open, w.pending_revision,
                        (SELECT generation FROM task_claim_acquisitions
                         WHERE task_id = n.id ORDER BY rowid DESC LIMIT 1) AS last_generation
                 FROM nodes n LEFT JOIN task_work_state w ON w.task_id = n.id WHERE n.id = ?1",
                &[json!(node.id)],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        if task["task_open"] != 1 || !task["pending_revision"].is_null() {
            return Err(not_ready());
        }
        let operation = self
            .query(
                "SELECT generation, exact_request_digest FROM task_claim_acquisitions
                 WHERE owner = ?1 AND exact_operation_id = ?2",
                &[json!(self.req.principal), json!(exact.input.operation_id)],
            )?
            .pop();
        if let Some(operation) = operation {
            if operation["exact_request_digest"] != exact.digest
                || operation["generation"] != task["last_generation"]
            {
                return Err(not_ready());
            }
            let lease = self
                .query(
                    "SELECT l.token, l.expires_at, l.generation, l.claim_grant_id, a.acquired_revision
                     FROM task_leases l JOIN task_claim_acquisitions a ON a.generation = l.generation
                     JOIN task_work_state w ON w.task_id = l.task_id
                     WHERE l.task_id = ?1 AND l.generation = ?2 AND l.owner = ?3
                       AND l.claim_grant_id = ?4 AND l.expires_at > ?5
                       AND w.effective_revision = a.acquired_revision",
                    &[
                        json!(node.id), operation["generation"].clone(), json!(self.req.principal),
                        json!(grant), json!(self.req.now),
                    ],
                )?
                .pop()
                .ok_or_else(not_ready)?;
            self.caller_retained_claim_eligibility(node, &lease["generation"])?;
            let revision = lease["acquired_revision"]
                .as_i64()
                .ok_or_else(Failure::internal)?;
            return self.exact_lease_response(node, &lease, revision).map(Some);
        }
        if task["last_generation"].as_str() != exact.input.previous_generation.as_deref() {
            return Err(not_ready());
        }
        Ok(None)
    }

    fn exact_lease_response(
        &self,
        node: &StoredNode,
        lease: &Value,
        revision: i64,
    ) -> Result<Value, Failure> {
        let mut response = lease_response(json!({"id": node.id, "path": node.path}), lease);
        response["revision"] = json!(revision);
        let generation = lease["generation"].as_str().ok_or_else(Failure::internal)?;
        // Preserve the acquired handoff on replay after this lease records a checkpoint.
        self.attach_latest_handoff(&node.id, Some(generation), &mut response)?;
        Ok(response)
    }

    pub(super) fn check_lease(&self, id: &str, token: &str) -> Result<StoredNode, Failure> {
        let node = self.claimable_node(id)?;
        let lease = self.query(
            "SELECT generation FROM task_leases
             WHERE task_id = ?1 AND owner = ?2 AND token = ?3 AND expires_at > ?4",
            &[
                json!(id),
                json!(self.req.principal),
                json!(token),
                json!(self.req.now),
            ],
        )?;
        let stale = || Failure::new(409, "lease is no longer current");
        let lease = lease.first().ok_or_else(stale)?;
        self.caller_retained_claim_eligibility(&node, &lease["generation"])
            .map_err(|_| stale())?;
        Ok(node)
    }

    pub(super) fn heartbeat(&self, id: &str) -> Result<Value, Failure> {
        let input: HeartbeatRequest = self.parse()?;
        let deadline = self.lease_deadline(input.lease_seconds)?;
        let node = self.check_lease(id, &input.token)?;
        self.require_human_condition_released(id)?;
        let trust = self.own_claim_eligibility(&node)?;
        let lease = self
            .query(
                "UPDATE task_leases SET expires_at = min(max(expires_at, ?2), coalesce(?3, max(expires_at, ?2)))
             WHERE task_id = ?1 RETURNING token, expires_at, generation, claim_grant_id",
                &[json!(id), json!(deadline), json!(trust)],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        let task = self.task_response(id, &node, &self.task_state(id)?, "leased")?;
        let mut reply = lease_response(task, &lease);
        if self.permitted("task", &node.path, READ)? {
            self.describe_work_state(id, &mut reply)?;
        }
        Ok(reply)
    }

    pub(super) fn complete_task(&self, id: &str) -> Result<Value, Failure> {
        let input: CompleteRequest = self.parse()?;
        if input.suggest_next {
            return self.complete_with_suggestions(id, &input.token, input.revision);
        }
        crate::graph_check::guard::guard_request(self, &["tasks", id, "complete"], || {
            self.consume_event()?;
            let node = self.check_lease(id, &input.token)?;
            self.finish_task(id, &node, input.revision)
        })
    }

    pub(super) fn finish_task(
        &self,
        id: &str,
        node: &StoredNode,
        revision: Option<i64>,
    ) -> Result<Value, Failure> {
        self.require_human_condition_released(id)?;
        if self.workflow_pin(id)?.is_some() {
            return Err(Failure::new(
                409,
                "pinned workflow controls task completion",
            ));
        }
        let review = self.accepted_claim_review(id)?;
        if review.is_none() {
            self.require_lifecycle_review(id, Value::Null)?;
        }
        self.record_work_completion(node, revision)?;
        if let Some(review) = review {
            self.consume_claim_review(&review)?;
        }
        self.mark_task_completed(id, node)
    }

    pub(super) fn mark_task_completed(
        &self,
        id: &str,
        node: &StoredNode,
    ) -> Result<Value, Failure> {
        self.enforce_lifecycle_outcome(id, "fixed")?;
        self.query(
            "INSERT INTO task_state (task_id, completed_at) VALUES (?1, ?2)
             ON CONFLICT(task_id) DO UPDATE SET completed_at = excluded.completed_at",
            &[json!(id), json!(self.req.now)],
        )?;
        self.query("UPDATE nodes SET task_open = 0 WHERE id = ?1", &[json!(id)])?;
        self.record_local_import_revision(id, true)?;
        self.query("DELETE FROM task_leases WHERE task_id = ?1", &[json!(id)])?;
        self.task_response(id, node, &self.task_state(id)?, "completed")
    }

    pub(super) fn comment_task(&self, id: &str) -> Result<Value, Failure> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Comment {
            comment: String,
        }
        let Comment { comment } = self.parse()?;
        let node = self.load_node(id)?;
        self.record_task_comment(&node, &comment, false)
    }

    pub(super) fn record_task_comment(
        &self,
        node: &StoredNode,
        comment: &str,
        preview: bool,
    ) -> Result<Value, Failure> {
        if tree(&node.path) != "task" {
            return Err(not_found());
        }
        if !self.permitted("task", &node.path, WRITE)? {
            return Err(self.denied_node_mutation(&node.path)?);
        }
        if comment.trim().is_empty() || comment.len() > 16_384 {
            return Err(Failure::bad_request("invalid comment"));
        }
        if preview {
            return Ok(Value::Null);
        }
        self.query(
            "INSERT INTO task_turn_updates
             (task_id, owner, claim_id, turn_id, request_digest, comment, recorded_at, kind, revision)
             VALUES (?1, ?2, '', ?3, '', ?4, ?5, 'comment',
                     coalesce((SELECT effective_revision FROM task_work_state WHERE task_id = ?1), ?6))
             RETURNING rowid AS sequence, task_id, owner, comment, recorded_at, kind",
            &[
                json!(node.id),
                json!(self.req.principal),
                json!(self.req.event_id),
                json!(comment),
                json!(self.req.now),
                json!(node.version),
            ],
        )?
        .pop()
        .ok_or_else(Failure::internal)
    }

    pub(super) fn update_turn(&self, id: &str) -> Result<Value, Failure> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct ReviewReady {
            generation: String,
            artifact_head: String,
        }

        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct TurnUpdate {
            token: Option<String>,
            claim: String,
            turn_id: String,
            comment: String,
            state: Option<String>,
            revision: Option<i64>,
            review_ready: Option<ReviewReady>,
        }

        validate_id(id)?;
        let input: TurnUpdate = self.parse()?;
        if input.turn_id.is_empty()
            || input.turn_id.len() > 256
            || input.turn_id.chars().any(char::is_control)
            || input.comment.trim().is_empty()
            || input.comment.len() > 16_384
            || !matches!(
                input.state.as_deref(),
                None | Some("completed" | "in_progress")
            )
        {
            return Err(Failure::bad_request("invalid turn, comment, or state"));
        }
        let token = input.token.as_deref().filter(|token| !token.is_empty());
        if token.is_some_and(|token| claim_id(token) != input.claim) {
            return Err(Failure::new(409, "lease is no longer current"));
        }
        // Bind idempotency to the immutable update, not its credential. A
        // completed turn may be retried after the caller retires its token.
        let content = match (&input.review_ready, input.revision) {
            (Some(ready), Some(revision))
                if input.state.as_deref() == Some("in_progress")
                    && (1..=MAX_SAFE_INTEGER).contains(&revision)
                    && valid_sha256(&ready.generation)
                    && input.turn_id.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b':' | b'-')
                    }) =>
            {
                validate_revision(&ready.artifact_head)?;
                json!([
                    input.comment,
                    input.state,
                    revision,
                    ready.generation,
                    ready.artifact_head
                ])
            }
            (Some(_), _) => return Err(Failure::bad_request("invalid review readiness")),
            (None, Some(revision)) => json!([input.comment, input.state, revision]),
            (None, None) => json!([input.comment, input.state]),
        };
        let digest = format!("{:x}", Sha256::digest(content.to_string()));
        let key = [
            json!(id),
            json!(self.req.principal),
            json!(input.claim),
            json!(input.turn_id),
        ];
        let response = json!({"task_id":id, "claim_id":input.claim, "turn_id":input.turn_id, "state":input.state});
        if let Some(previous) = self
            .query(
                "SELECT request_digest FROM task_turn_updates
             WHERE task_id = ?1 AND owner = ?2 AND claim_id = ?3 AND turn_id = ?4",
                &key,
            )?
            .pop()
        {
            return if previous["request_digest"] == digest {
                Ok(response)
            } else {
                Err(Failure::new(
                    409,
                    "turn already recorded with different content",
                ))
            };
        }
        let node = self.claimable_node(id)?;
        if !self.permitted("task", &node.path, READ)? {
            return Err(not_found());
        }
        let token = token.ok_or_else(|| Failure::new(409, "lease is no longer current"))?;
        let mut params = key.to_vec();
        params.extend([
            json!(digest),
            json!(input.comment),
            json!(input.state),
            json!(self.req.now),
        ]);
        if let Some(ready) = input.review_ready {
            self.require_unprotected_workflow(id)?;
            self.check_readiness_successor(
                id,
                &input.claim,
                &ready.generation,
                input.revision.ok_or_else(Failure::internal)?,
                &ready.artifact_head,
            )?;
            params.extend([
                json!(ready.generation),
                json!(ready.artifact_head),
                json!(input.revision),
                json!(token),
            ]);
            self.query(
                "INSERT INTO task_turn_updates
                 (task_id, owner, claim_id, turn_id, request_digest, comment, state, recorded_at,
                  generation, artifact_head, revision)
                 SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11
                 FROM task_leases lease
                 JOIN task_work_state work ON work.task_id = lease.task_id
                 WHERE lease.task_id = ?1 AND lease.owner = ?2 AND lease.expires_at > ?8
                   AND lease.generation = ?9 AND lease.token = ?12 AND work.effective_revision = ?11
                 ON CONFLICT (task_id, turn_id) WHERE generation IS NOT NULL DO NOTHING
                 RETURNING turn_id",
                &params,
            )?
            .pop()
            .ok_or_else(|| {
                Failure::new(
                    409,
                    "review readiness conflicts with the current claim, revision, or turn ID",
                )
            })?;
            return Ok(response);
        }
        self.check_lease(id, token)?;
        params.push(json!(input.revision));
        self.query(
            "INSERT INTO task_turn_updates (task_id, owner, claim_id, turn_id, request_digest, comment, state, recorded_at, revision)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8,
                     coalesce(?9, (SELECT effective_revision FROM task_work_state WHERE task_id = ?1)))",
            &params,
        )?;
        if input.state.as_deref() == Some("completed") {
            self.finish_task(id, &node, input.revision)?;
        }
        Ok(response)
    }

    pub(super) fn reassign_task(&self, id: &str) -> Result<Value, Failure> {
        let input: ReassignRequest = self.parse()?;
        validate_principal(&input.assignee)?;
        let node = self.load_node(id)?;
        if tree(&node.path) != "task" {
            return Err(not_found());
        }
        let state = self.task_state(id)?;
        self.require_reassignment(&node, &state)?;
        if self.workflow_pin(id)?.is_some() {
            return Err(Failure::new(
                409,
                "pinned workflow controls task reassignment",
            ));
        }
        if self.key_revoked(&input.assignee)? {
            return Err(Failure::forbidden());
        }
        if state.completed_at.is_some() || self.has_unsuccessful_resolution(id)? {
            return Err(Failure::new(409, "terminal tasks cannot be reassigned"));
        }
        if self.active_work_lease(id)?.is_some() {
            if !self.permitted("task", &node.path, WRITE)? {
                return Err(self.denied_node_mutation(&node.path)?);
            }
            return self.revise_claimed_content(
                &node,
                input.revision,
                input.token.as_deref(),
                |content| {
                    content["assignee"] = json!(input.assignee);
                    content["assignment_change"] = json!(true);
                    Ok(())
                },
            );
        }
        self.reject_claimed_mutation(&node)?;
        self.assign(id, &input.assignee)?;
        self.query("DELETE FROM task_leases WHERE task_id = ?1", &[json!(id)])?;
        self.revoke_handoff_grants(id)?;
        self.task_response(id, &node, &self.task_state(id)?, "ready")
    }

    pub(super) fn require_reassignment(
        &self,
        node: &StoredNode,
        state: &TaskState,
    ) -> Result<(), Failure> {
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
        Ok(())
    }

    pub(super) fn assign(&self, id: &str, assignee: &str) -> Result<(), Failure> {
        self.assign_as(id, assignee, &self.req.principal)
    }

    pub(super) fn assign_as(&self, id: &str, assignee: &str, issuer: &str) -> Result<(), Failure> {
        self.query(
            "INSERT INTO task_state (task_id, assignee, assigned_by) VALUES (?1, ?2, ?3)
             ON CONFLICT(task_id) DO UPDATE SET assignee = excluded.assignee, assigned_by = excluded.assigned_by",
            &[json!(id), json!(assignee), json!(issuer)],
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
            let mut response: Value =
                serde_json::from_str(response).map_err(|_| Failure::internal())?;
            if response["task"]["status"] == "ready" {
                let node = self.load_node(&input.task.id)?;
                if self
                    .claim_eligibility_deadline(&node.path, &node.document, &input.assignee)
                    .is_err()
                {
                    response["task"]["status"] = json!("blocked");
                }
            }
            return Ok(response);
        }

        validate_principal(&input.assignee)?;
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
            self.query(
                "INSERT INTO task_handoff_grants (task_id, grant_id) VALUES (?1, ?2)",
                &[json!(id), grant["id"].clone()],
            )?;
            grants.push(grant);
        }
        if !grants_task_claim {
            return Err(Failure::bad_request(
                "handoff requires a claim grant at the task path",
            ));
        }

        let created = self.load_node(id)?;
        let trust = self.claim_eligibility_deadline(path, &created.document, &input.assignee);
        let worker = if matches!(trust, Ok(Some(_))) {
            Some(self.claim_session_worker(&input.assignee)?)
        } else {
            None
        };
        let assignee = worker.as_deref().unwrap_or(&input.assignee);
        self.assign(id, assignee)?;
        let status = if task.get("policy_warnings").is_some()
            || trust.is_err()
            || !self.lifecycle_claim_eligible_for(id, &input.assignee)?
        {
            "blocked"
        } else {
            "ready"
        };
        let response = json!({
            "task": with_state(task, json!(assignee), status),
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

pub(super) fn parent_path(path: &str) -> Option<&str> {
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
    let claim = lease["token"].as_str().map(claim_id);
    json!({"task": task, "token": lease["token"], "expires_at": lease["expires_at"], "claim_id": claim, "generation":lease["generation"], "claim_grant_id":lease["claim_grant_id"]})
}

pub(super) fn claim_id(token: &str) -> String {
    format!("{:x}", Sha256::digest(token.as_bytes()))
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use rusqlite::{Connection, StatementStatus, params, params_from_iter, types::ValueRef};

    use super::*;
    use crate::{MIGRATIONS, Request};

    struct MeasuredDb {
        conn: Connection,
        steps: Cell<i32>,
    }

    impl Db for MeasuredDb {
        fn query(&self, sql: &str, args: &[Value]) -> Result<Vec<Value>, String> {
            let args = args.iter().map(|arg| match arg {
                Value::String(value) => rusqlite::types::Value::Text(value.clone()),
                Value::Number(value) => rusqlite::types::Value::Integer(value.as_i64().unwrap()),
                Value::Null => rusqlite::types::Value::Null,
                _ => panic!("unexpected SQL parameter"),
            });
            let mut statement = self.conn.prepare(sql).map_err(|error| error.to_string())?;
            let names: Vec<_> = statement
                .column_names()
                .iter()
                .map(ToString::to_string)
                .collect();
            let results = statement
                .query_map(params_from_iter(args), |row| {
                    let mut result = serde_json::Map::new();
                    for (column, name) in names.iter().enumerate() {
                        let value = match row.get_ref(column)? {
                            ValueRef::Null => Value::Null,
                            ValueRef::Integer(number) => json!(number),
                            ValueRef::Text(text) => json!(std::str::from_utf8(text).unwrap()),
                            _ => panic!("unexpected SQL column"),
                        };
                        result.insert(name.clone(), value);
                    }
                    Ok(Value::Object(result))
                })
                .map_err(|error| error.to_string())?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|error| error.to_string())?;
            self.steps
                .set(self.steps.get() + statement.get_status(StatementStatus::VmStep));
            Ok(results)
        }
    }

    #[test]
    fn archived_task_response_preserves_id_only_access_and_rejects_projected_snapshots() {
        use crate::authority::rdf_validation_tests::Sqlite;
        use crate::ticket_archive_document::{
            ColdTicketDocument, projection_fixture_document, qualify_projection,
            ticket_document_digest,
        };

        let db = Sqlite(Connection::open_in_memory().unwrap());
        for migration in MIGRATIONS {
            db.0.execute_batch(migration).unwrap();
        }
        let original = projection_fixture_document();
        let id = "projection-example";
        let cold = ColdTicketDocument {
            task_id: id.into(),
            node_version: 3,
            completed_at: 200,
            object_key: format!("v1/{}", "a".repeat(64)),
            key_version: 1,
            original_digest: ticket_document_digest(&original),
        };
        qualify_projection(&db, &original, &cold).unwrap();
        let actor = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let mut req = Request {
            method: "GET".into(),
            route: "/tasks/projection-example/status".into(),
            body: vec![],
            principal: actor.into(),
            event_id: "3".repeat(64),
            valid_until: 330,
            now: 300,
            operator: actor.into(),
        };
        let readable = Operation::new(&db, &req, "fixture", 300_000_000);
        let node = readable.load_node(id).unwrap();
        let state = readable.task_state(id).unwrap();
        assert_eq!(
            readable
                .task_response(id, &node, &state, "completed")
                .unwrap_err()
                .status,
            503
        );
        assert_eq!(
            readable.ensure_work_revision(&node).unwrap_err().status,
            503
        );
        req.principal = "f".repeat(64);
        let redacted = Operation::new(&db, &req, "fixture", 300_000_000);
        let response = redacted
            .task_response(id, &node, &state, "completed")
            .unwrap();
        assert_eq!(response["id"], id);
        assert!(response.get("document").is_none());
    }

    fn queue_fixture() -> MeasuredDb {
        let conn = Connection::open_in_memory().unwrap();
        for migration in MIGRATIONS {
            conn.execute_batch(migration).unwrap();
        }
        conn.execute_batch(
            "INSERT INTO grants (id, issuer, recipient, tree, branch, actions, delegable, depth)
             VALUES ('claim', 'operator', 'caller', 'task', '/task/', 4, 1, 1),
                    ('read', 'operator', 'caller', 'task', '/task/scope/', 1, 1, 1);
             INSERT INTO nodes (id, path, title, accepted_at) VALUES ('target', '/task/scope/m-target/', 'Target', 1);",
        ).unwrap();
        MeasuredDb {
            conn,
            steps: Cell::new(0),
        }
    }

    fn queue_steps(db: &MeasuredDb) -> i32 {
        let req = Request {
            method: "POST".into(),
            route: "/tasks/claim-next".into(),
            body: vec![],
            principal: "caller".into(),
            event_id: String::new(),
            valid_until: 10,
            now: 10,
            operator: "operator".into(),
        };
        db.steps.set(0);
        let op = Operation::new(db, &req, "", req.now.saturating_mul(1_000_000));
        let tasks = op
            .ready_queue("", 1, &Filter::new(&op, None).unwrap())
            .unwrap();
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0]["id"], "target");
        let steps = db.steps.get();
        eprintln!("claim queue candidate: {steps} VM steps");
        steps
    }

    #[test]
    fn managed_claim_admission_fences_late_delivery_and_committed_recovery() {
        let db = queue_fixture();
        let req = Request {
            method: "POST".into(),
            route: "/tasks/claim-admission".into(),
            body: b"{\"lease_seconds\":30}".to_vec(),
            principal: "caller".into(),
            event_id: String::new(),
            valid_until: 10,
            now: 10,
            operator: "operator".into(),
        };
        let op = Operation::new(&db, &req, "", 10_000_000);
        let cancelled = "100-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        assert_eq!(
            op.claim_admission(cancelled, true).unwrap()["outcome"],
            "unassigned"
        );
        assert_eq!(
            op.claim_admission(cancelled, true).unwrap()["outcome"],
            "unassigned"
        );
        assert_eq!(
            op.claim_admission(cancelled, false).unwrap_err().status,
            409
        );
        assert!(
            db.query("SELECT 1 FROM task_leases", &[])
                .unwrap()
                .is_empty()
        );
        let committed = "100-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        assert_eq!(
            op.claim_admission(committed, false).unwrap()["task"]["id"],
            "target"
        );
        assert_eq!(
            op.claim_admission(committed, false).unwrap_err().status,
            409
        );
        assert_eq!(
            op.claim_admission(committed, true).unwrap()["outcome"],
            "assigned"
        );
    }

    #[test]
    fn managed_admission_recovery_has_capacity_after_the_assignment_limit() {
        let db = queue_fixture();
        db.conn
            .execute_batch(
                "INSERT INTO managed_claim_admission
             WITH RECURSIVE seed(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM seed WHERE n<1024)
             SELECT 'caller', printf('receipt-%d',n), 100, 1 FROM seed",
            )
            .unwrap();
        let req = Request {
            method: "POST".into(),
            route: "/tasks/claim-admission".into(),
            body: b"{\"lease_seconds\":30}".to_vec(),
            principal: "caller".into(),
            event_id: String::new(),
            valid_until: 10,
            now: 10,
            operator: "operator".into(),
        };
        let op = Operation::new(&db, &req, "", 10_000_000);
        assert_eq!(
            op.claim_admission("100-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", true)
                .unwrap()["outcome"],
            "unassigned"
        );
    }

    #[test]
    fn ready_queue_checks_only_ranked_contenders_against_adaptive_bound() {
        let db = queue_fixture();
        db.conn.execute_batch(
            "UPDATE nodes SET priority = 200 WHERE id = 'target';
             WITH RECURSIVE numbers(i) AS (VALUES (1) UNION ALL SELECT i + 1 FROM numbers WHERE i < 520)
             INSERT INTO nodes (id, path, title, priority, accepted_at)
             SELECT printf('root-%04d', i), printf('/task/scope/root-%04d/', i), 'Root', 10, 1 FROM numbers;
             INSERT INTO edges (from_id,to_id,kind)
             SELECT 'target', id, 'depends_on' FROM nodes WHERE id LIKE 'root-%';
             INSERT INTO nodes(id,path,title,priority,accepted_at)
             VALUES ('urgent','/task/scope/z-urgent/','Urgent',255,1);",
        ).unwrap();
        let request = Request {
            method: "GET".into(),
            route: "/tasks/ready".into(),
            body: vec![],
            principal: "caller".into(),
            event_id: String::new(),
            valid_until: 10,
            now: 10,
            operator: "operator".into(),
        };
        let op = Operation::new(&db, &request, "", 10_000_000);
        let filter = Filter::new(&op, None).unwrap();
        let first = op.ready_queue("", 2, &filter).unwrap();
        assert_eq!(first[0]["id"], "urgent");
        assert_eq!(first[1]["id"], "root-0001");
        let second = op
            .ready_queue("/task/scope/root-0001/", 2, &filter)
            .unwrap();
        assert_eq!(second[0]["id"], "root-0002");
        assert_eq!(second[1]["id"], "root-0003");
    }

    fn seed_tasks(db: &mut MeasuredDb, prefix: &str, size: u32, open: bool) {
        let tx = db.conn.transaction().unwrap();
        {
            let mut insert = tx
                .prepare(
                    "INSERT INTO nodes (id, path, title, task_open, accepted_at) VALUES (?1, ?2, 'Fixture', ?3, 1)",
                )
                .unwrap();
            let mut mark_completed = tx
                .prepare("INSERT INTO task_state (task_id, completed_at) VALUES (?1, 1)")
                .unwrap();
            for id in 0..size {
                let node_id = id.to_string();
                insert
                    .execute(params![node_id, format!("{prefix}{id}/"), open])
                    .unwrap();
                if !open {
                    mark_completed.execute([node_id]).unwrap();
                }
            }
        }
        tx.commit().unwrap();
    }

    #[test]
    fn claim_next_resumes_oldest_authorized_lease_without_extending_it() {
        let db = queue_fixture();
        db.conn.execute_batch(
            "INSERT INTO nodes (id,path,title,accepted_at) VALUES ('next','/task/scope/a-next/','Next',1);
             INSERT INTO task_leases (task_id,owner,token,expires_at) VALUES ('target','caller','same-token',30);",
        ).unwrap();
        let req = Request {
            method: "POST".into(),
            route: "/tasks/claim-next".into(),
            body: br#"{"lease_seconds":60}"#.to_vec(),
            principal: "caller".into(),
            event_id: "resume".into(),
            valid_until: 10,
            now: 10,
            operator: "operator".into(),
        };
        let reply = Operation::new(&db, &req, "project", 10_000_000)
            .claim_next()
            .unwrap();
        assert_eq!(reply["task"]["id"], "target");
        assert_eq!(reply["resumed"], true);
        assert_eq!(reply["token"], "same-token");
        assert_eq!(reply["expires_at"], 30);
    }

    #[test]
    fn ordinary_ready_queue_skips_a_conflicting_adaptive_candidate() {
        let db = queue_fixture();
        db.conn
            .execute_batch(
                r#"INSERT INTO workflow_phases (id, path, accepted_at, accepted_by)
               VALUES ('phase', '/task/scope/adaptive/', 1, 'operator');
               INSERT INTO workflow_phase_schedule_policy VALUES ('phase', 3, 3, 1, 1, 60, 3);
               UPDATE nodes SET priority = 245 WHERE id = 'target';
               INSERT INTO workflow_schedule_scaling_decisions
                 (phase_id, recorded_at, event_id, build_limit, observation, decision)
               VALUES ('phase', 1, 'fixture-tick', 2, '{}', '{}');
               INSERT INTO nodes (id, path, title, accepted_at, priority, document)
               VALUES ('active', '/task/scope/adaptive/active/', 'Active', 1, 245,
                         '{"scaling_scope":{"files":["busy.rs"]}}'),
                      ('blocked', '/task/scope/adaptive/blocked/', 'Blocked', 1, 245,
                         '{"scaling_scope":{"files":["busy.rs"]}}');
               INSERT INTO task_leases (task_id, owner, token, expires_at, claimed_at)
               VALUES ('active', 'other-worker', 'token', 30, 1000000);"#,
            )
            .unwrap();
        queue_steps(&db);
    }

    #[test]
    fn ordinary_ready_queue_bounds_blocked_candidates_across_priorities() {
        let db = queue_fixture();
        db.conn.execute_batch(
            "INSERT INTO workflow_phases (id, path, accepted_at, accepted_by)
             VALUES ('phase', '/task/scope/adaptive/', 1, 'operator');
             INSERT INTO workflow_phase_schedule_policy VALUES ('phase', 3, 3, 1, 1, 60, 3);
             INSERT INTO workflow_schedule_scaling_decisions
               (phase_id, recorded_at, event_id, build_limit, observation, decision)
             VALUES ('phase', 1, 'pause', 0, '{}', '{}');
             WITH RECURSIVE numbers(i) AS (VALUES (1) UNION ALL SELECT i + 1 FROM numbers WHERE i < 513)
             INSERT INTO nodes (id, path, title, accepted_at, priority)
             SELECT printf('blocked-%04d', i), printf('/task/scope/adaptive/%04d/', i),
                    'Paused', 1, 245 + i % 2 FROM numbers;",
        ).unwrap();
        let req = Request {
            method: "GET".into(),
            route: "/tasks/ready".into(),
            body: vec![],
            principal: "caller".into(),
            event_id: String::new(),
            valid_until: 10,
            now: 10,
            operator: "operator".into(),
        };
        let op = Operation::new(&db, &req, "", 10_000_000);
        assert_eq!(
            op.ready_queue("", 1, &Filter::new(&op, None).unwrap())
                .unwrap_err()
                .status,
            413
        );
        db.conn
            .execute(
                "UPDATE nodes SET priority = 0 WHERE id IN ('blocked-0513', 'blocked-0512')",
                [],
            )
            .unwrap();
        assert_eq!(
            op.ready_queue("", 1, &Filter::new(&op, None).unwrap())
                .unwrap()[0]["id"],
            "target"
        );
    }

    #[test]
    fn claim_next_queue_uses_the_granted_path_range() {
        let mut db = queue_fixture();
        let baseline = queue_steps(&db);
        seed_tasks(&mut db, "/task/other/task-", 100_000, true);
        assert!(queue_steps(&db) <= baseline + 20);
    }

    #[test]
    fn claim_next_stops_at_the_first_eligible_task() {
        let mut db = queue_fixture();
        let baseline = queue_steps(&db);
        seed_tasks(&mut db, "/task/scope/z-task-", 50_000, true);
        assert!(queue_steps(&db) <= baseline + 20);
    }

    #[test]
    fn claim_next_skips_the_completed_prefix() {
        let mut db = queue_fixture();
        let baseline = queue_steps(&db);
        seed_tasks(&mut db, "/task/scope/a-done-", 10_000, false);
        assert!(queue_steps(&db) <= baseline + 20);
    }

    #[test]
    fn claim_next_skips_out_of_scope_priorities_across_many_grants() {
        let db = queue_fixture();
        let baseline = queue_steps(&db);
        db.conn.execute_batch(
            "WITH RECURSIVE numbers(i) AS (VALUES (1) UNION ALL SELECT i + 1 FROM numbers WHERE i < 2000)
             INSERT INTO grants (id, issuer, recipient, tree, branch, actions, delegable, depth)
             SELECT printf('grant-%04d', i), 'operator', 'caller', 'task',
                    printf('/task/empty-%04d/', i), 5, 1, 1 FROM numbers;
             UPDATE nodes SET priority = 0 WHERE id = 'target';",
        ).unwrap();
        let grants_only = queue_steps(&db);
        db.conn.execute_batch(
            "WITH RECURSIVE priorities(i) AS (VALUES (1) UNION ALL SELECT i + 1 FROM priorities WHERE i < 255)
             INSERT INTO nodes (id, path, title, priority, accepted_at)
             SELECT printf('hidden-%03d', i), printf('/task/zz-hidden/%03d/', i), 'Fixture', i, 1
             FROM priorities;",
        ).unwrap();
        let with_hidden_priorities = queue_steps(&db);
        assert!(grants_only > baseline);
        assert!(with_hidden_priorities < grants_only + 25_000);
    }

    #[test]
    fn claim_next_bounds_probes_for_interleaved_hidden_tasks() {
        let db = queue_fixture();
        db.conn.execute_batch(
            "WITH RECURSIVE numbers(i) AS (VALUES (1) UNION ALL SELECT i + 1 FROM numbers WHERE i < 64)
             INSERT INTO grants (id, issuer, recipient, tree, branch, actions, delegable, depth)
             SELECT printf('grant-%04d', i), 'operator', 'caller', 'task',
                    printf('/task/g%04d-visible/', i), 5, 1, 1 FROM numbers;
             UPDATE nodes SET priority = 0 WHERE id = 'target';",
        ).unwrap();
        let baseline = queue_steps(&db);
        db.conn.execute_batch(
            "WITH RECURSIVE ranges(i) AS (VALUES (1) UNION ALL SELECT i + 1 FROM ranges WHERE i < 64),
             ranks(j) AS (VALUES (1) UNION ALL SELECT j + 1 FROM ranks WHERE j < 16)
             INSERT INTO nodes (id, path, title, priority, accepted_at)
             SELECT printf('hidden-%04d-%03d', i, j), printf('/task/g%04d-hidden/%03d/', i, j),
                    'Fixture', j, 1 FROM ranges CROSS JOIN ranks;",
        ).unwrap();
        assert!(queue_steps(&db) < baseline + 75_000);
    }

    #[test]
    fn claim_next_combines_grants_without_pairwise_work() {
        let mut db = queue_fixture();
        let tx = db.conn.transaction().unwrap();
        {
            let mut insert = tx.prepare(
                "INSERT INTO grants (id, issuer, recipient, tree, branch, actions, delegable, depth)
                 VALUES (?1, 'operator', 'caller', 'task', ?2, 5, 1, 1)"
            ).unwrap();
            for id in 0..2_000 {
                insert
                    .execute(params![id.to_string(), format!("/task/zz-sibling-{id}/")])
                    .unwrap();
            }
        }
        tx.commit().unwrap();
        // Each grant contributes to one recursive walk and the final ordered
        // result. The first intersecting range supplies the sole candidate.
        assert!(queue_steps(&db) < 200_000);
    }
}
