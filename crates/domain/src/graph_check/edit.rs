//! One native task's dependency set, reviewed through the proposal transaction.
use super::*;
use crate::proposals::Scopes;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Suggestion {
    changes: Vec<Change>,
    expected_revision: String,
}

pub(crate) struct Plan {
    pub(crate) scopes: Scopes,
    pub(crate) before: Value,
    consumer: String,
    version: i64,
    remove: BTreeSet<String>,
    add: BTreeSet<String>,
    after: BTreeSet<String>,
}

fn stale() -> Failure {
    Failure::new(
        409,
        "review the current graph and dependency revision again",
    )
}

fn consumer(changes: &[Change]) -> Option<&str> {
    let id = changes.first()?.from.as_str();
    let mut targets = BTreeSet::new();
    (changes.len() <= MAX_CHANGES
        && changes.iter().all(|c| {
            c.kind == Kind::DependsOn && c.from == id && c.to != id && targets.insert(&c.to)
        }))
    .then_some(id)
}

struct Base {
    revision: String,
    dependencies: BTreeSet<String>,
}

fn base(
    op: &Operation<'_>,
    snapshot: &snapshot::Snapshot,
    changes: &[Change],
    id: &str,
) -> Result<Option<Base>, Failure> {
    let endpoints = changes
        .iter()
        .map(|c| c.to.as_str())
        .chain([id])
        .collect::<Vec<_>>();
    let versions = op.query(
        "SELECT id,path,version FROM nodes WHERE path >= '/task/' AND path < '/task0'
           AND id IN (SELECT value FROM json_each(?1)) ORDER BY id",
        &[json!(json!(endpoints).to_string())],
    )?;
    if versions.len() != endpoints.len() {
        return Ok(None);
    }
    let rows = op.query(
        "SELECT to_id,native FROM edges WHERE from_id=?1 AND kind='depends_on'
         ORDER BY to_id LIMIT 4001",
        &[json!(id)],
    )?;
    if rows.len() > 4000 || rows.iter().any(|r| r["native"] != 1) {
        return Ok(None);
    }
    let dependencies = rows
        .iter()
        .map(|r| {
            r["to_id"]
                .as_str()
                .map(String::from)
                .ok_or_else(Failure::internal)
        })
        .collect::<Result<_, _>>()?;
    let mut hash = Sha256::new();
    hash.update(b"tix-dependency-edit-v1\0");
    hash.update(snapshot.revision_material(op.req.now)?);
    hash.update(
        serde_json::to_vec(&(op.project, versions, &dependencies, changes))
            .map_err(|_| Failure::internal())?,
    );
    Ok(Some(Base {
        revision: format!("{:x}", hash.finalize()),
        dependencies,
    }))
}

fn independent(op: &Operation<'_>, id: &str) -> Result<bool, Failure> {
    let allowed = op.query(
        concat!(
            "SELECT n.id FROM nodes n WHERE n.id=?1 AND n.task_open=1
              AND n.version < 9007199254740991 AND n.accepted_at IS NOT NULL AND ",
            crate::workflow_packages::legacy_workflow_gate!(),
            " AND ",
            crate::workflow_packages::unbudgeted_workflow_gate!(),
            " AND NOT EXISTS(SELECT 1 FROM workflow_phase_members WHERE task_id=?1)
              AND NOT EXISTS(SELECT 1 FROM workflow_task_coverage_latest
                             WHERE covered_task_id=?1 OR covering_task_id=?1)
              AND NOT EXISTS(SELECT 1 FROM workflow_staged_follow_up_approvals
                             WHERE result_task_id=?1)
              AND NOT EXISTS(SELECT 1 FROM import_tasks WHERE task_id=?1)
              AND NOT EXISTS(SELECT 1 FROM task_state WHERE task_id=?1
                             AND (assignee IS NOT NULL OR completed_at IS NOT NULL))
              AND NOT EXISTS(SELECT 1 FROM task_leases WHERE task_id=?1 AND expires_at>?2)
              AND NOT EXISTS(SELECT 1 FROM task_work_state WHERE task_id=?1)"
        ),
        &[json!(id), json!(op.req.now)],
    )?;
    Ok(!allowed.is_empty())
}

fn snapshot_limit() -> Failure {
    Failure::new(
        409,
        "dependency review snapshot limit exceeded (500 tasks, 100 phases or 4000 relationships per set)",
    )
}

pub(super) fn preview(
    op: &Operation<'_>,
    snapshot: &snapshot::Snapshot,
    changes: &[Change],
) -> Result<Option<String>, Failure> {
    let Some(id) = consumer(changes) else {
        return Ok(None);
    };
    if !independent(op, id)? {
        return Ok(None);
    }
    let Some(base) = base(op, snapshot, changes, id)? else {
        return Ok(None);
    };
    for change in changes {
        let exists = base.dependencies.contains(&change.to);
        if exists == matches!(change.op, Edit::Add) {
            return Ok(None);
        }
        if matches!(change.op, Edit::Add)
            && let Err(error) = op.check_dependency_cycle(id, &change.to)
        {
            if error.status == 409 {
                return Ok(None);
            }
            return Err(error);
        }
    }
    Ok(Some(base.revision))
}

impl Suggestion {
    pub(crate) fn prepare(&self, op: &Operation<'_>, approving: bool) -> Result<Plan, Failure> {
        if !op.permitted("task", "/task/", READ)? {
            return Err(Failure::forbidden());
        }
        let id = consumer(&self.changes).ok_or_else(|| {
            Failure::bad_request("expected 1 to 100 distinct dependency edits for one task")
        })?;
        validate_id(id)?;
        for c in &self.changes {
            validate_id(&c.to)?;
        }
        let node = op.load_node(id)?;
        if !node.path.starts_with("/task/") {
            return Err(crate::forest::not_found());
        }
        let mut scopes = Scopes::task(&node);
        scopes.read.insert("/task/".into());
        if approving {
            op.require_mutation(&node.path)?;
        } else {
            op.require_suggestion(&scopes)?;
        }
        op.reject_claimed_mutation(&node)?;
        if !independent(op, id)? {
            return Err(Failure::new(
                409,
                "dependency edits require an open, unassigned, unmanaged native task without retained work",
            ));
        }
        let snapshot = snapshot::load(op, &self.changes, snapshot::DIAGNOSTIC_LIMITS)?
            .ok_or_else(snapshot_limit)?;
        // Check the same projected graph as preview, even for a hand-built request.
        // The final write guard still runs after all edge operations.
        let projected = snapshot
            .project(
                &changed_edges(&snapshot, &self.changes)?,
                op.req.now,
                snapshot::DIAGNOSTIC_LIMITS,
            )
            .ok_or_else(snapshot_limit)?;
        let outcomes = crate::graph_solvability::classify(&projected.graph);
        if outcomes
            .values()
            .any(|outcome| *outcome == crate::graph_solvability::Outcome::Infeasible)
        {
            return Err(Failure::new(409, "proposed dependency graph is infeasible"));
        }
        let base = base(op, &snapshot, &self.changes, id)?.ok_or_else(stale)?;
        if self.expected_revision != base.revision {
            return Err(stale());
        }
        let before = json!({"id":id,"version":node.version,"dependencies":base.dependencies});
        let mut after = base.dependencies;
        let mut add = BTreeSet::new();
        let mut remove = BTreeSet::new();
        for c in &self.changes {
            match c.op {
                Edit::Add if after.insert(c.to.clone()) => {
                    op.check_dependency(id, &c.to)?;
                    add.insert(c.to.clone());
                }
                Edit::Remove if after.remove(&c.to) => {
                    remove.insert(c.to.clone());
                }
                _ => return Err(stale()),
            }
        }
        if after.len() > 4000 {
            return Err(Failure::new(409, "dependency set exceeds review limits"));
        }
        Ok(Plan {
            scopes,
            before,
            consumer: id.to_owned(),
            version: node.version,
            remove,
            add,
            after,
        })
    }
}

impl Plan {
    // Only reached through guarded POST /proposals/{id}/approve.
    pub(crate) fn apply(self, op: &Operation<'_>) -> Result<Value, Failure> {
        for target in self.remove {
            let rows = op.query(
                "DELETE FROM edges WHERE from_id=?1 AND to_id=?2
                 AND kind='depends_on' AND native=1 RETURNING to_id",
                &[json!(self.consumer), json!(target)],
            )?;
            if rows.len() != 1 {
                return Err(stale());
            }
        }
        for target in self.add {
            op.check_dependency(&self.consumer, &target)?;
            op.query(
                "INSERT INTO edges(from_id,to_id,kind) VALUES(?1,?2,'depends_on')",
                &[json!(self.consumer), json!(target)],
            )?;
        }
        let rows = op.query(
            "UPDATE nodes SET version=version+1 WHERE id=?1 AND version=?2 RETURNING version",
            &[json!(self.consumer), json!(self.version)],
        )?;
        let row = rows.first().ok_or_else(stale)?;
        Ok(json!({"id":self.consumer,"version":row["version"],"dependencies":self.after}))
    }
}
