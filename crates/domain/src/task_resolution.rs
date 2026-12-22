use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    Failure, Operation,
    authority::READ,
    forest::{StoredNode, not_found, tree},
    validate_id,
};

const MAX_RECORDS: usize = 32;
const MAX_CHAIN: usize = 128;
const MAX_VERSION: i64 = 9_007_199_254_740_991;

#[derive(Clone, Copy, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Fixed,
    Duplicate,
    Obsolete,
    Rejected,
    Superseded,
    Reopened,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    expected_version: i64,
    expected_resolution: Option<String>,
    outcome: Outcome,
    target: Option<String>,
    reason: String,
    evidence: Vec<String>,
    token: Option<String>,
    revision: Option<i64>,
}

fn conflict(message: &str) -> Failure {
    Failure::new(409, message)
}

impl Input {
    fn validate(&self, id: &str) -> Result<(), Failure> {
        if !(1..=MAX_VERSION).contains(&self.expected_version)
            || self
                .revision
                .is_some_and(|revision| !(1..=MAX_VERSION).contains(&revision))
        {
            return Err(Failure::bad_request("invalid resolution version"));
        }
        if self.reason.len() > 4096 || self.reason.trim().is_empty() {
            return Err(Failure::bad_request(
                "resolution reason requires 1 to 4096 bytes",
            ));
        }
        if self.evidence.is_empty()
            || self.evidence.len() > 16
            || self
                .evidence
                .iter()
                .any(|entry| entry.len() > 2048 || entry.trim().is_empty())
        {
            return Err(Failure::bad_request(
                "resolution requires 1 to 16 evidence entries of at most 2048 bytes",
            ));
        }
        if let Some(event_id) = &self.expected_resolution {
            validate_id(event_id)?;
        }
        match (self.outcome, self.target.as_deref()) {
            (Outcome::Duplicate | Outcome::Superseded, Some(target)) if target != id => {
                validate_id(target)
            }
            (Outcome::Duplicate | Outcome::Superseded, _) => Err(Failure::bad_request(
                "resolution requires a distinct replacement",
            )),
            (_, None) => Ok(()),
            _ => Err(Failure::bad_request(
                "this resolution cannot name a replacement",
            )),
        }
    }

    fn digest(&self) -> String {
        let value = json!([
            "task-resolution-v1",
            self.expected_version,
            self.expected_resolution,
            self.outcome,
            self.target,
            self.reason,
            self.evidence,
            self.revision
        ]);
        format!("{:x}", Sha256::digest(value.to_string()))
    }
}

impl Operation<'_> {
    fn resolution_node(&self, id: &str) -> Result<StoredNode, Failure> {
        let node = self.load_node(id)?;
        if tree(&node.path) != "task" || !self.permitted("task", &node.path, READ)? {
            return Err(not_found());
        }
        Ok(node)
    }

    pub(super) fn has_unsuccessful_resolution(&self, id: &str) -> Result<bool, Failure> {
        Ok(!self
            .query(
                "SELECT 1 FROM task_resolution_current WHERE task_id = ?1 AND outcome <> 'fixed'",
                &[json!(id)],
            )?
            .is_empty())
    }

    pub(super) fn check_replacement(&self, source: &str, target: &str) -> Result<(), Failure> {
        let reached = self.query(
            "WITH RECURSIVE reachable(id) AS (
                 SELECT ?1
                 UNION
                 SELECT resolution.target_id FROM reachable
                 JOIN task_resolution_current resolution ON resolution.task_id = reachable.id
                 WHERE resolution.target_id IS NOT NULL
                 LIMIT ?2
             )
             SELECT id FROM reachable",
            &[json!(target), json!(MAX_CHAIN + 1)],
        )?;
        if reached.len() > MAX_CHAIN || reached.iter().any(|row| row["id"] == source) {
            return Err(conflict("replacement relationship is unavailable"));
        }
        Ok(())
    }

    fn require_resolution_lease(&self, id: &str, input: &Input) -> Result<(), Failure> {
        if self.detached_review_blocks_claim(id)?
            || self
                .work_state(id)?
                .is_some_and(|state| state.pending_revision.is_some())
        {
            return Err(conflict(
                "resolve the retained review or pending revision first",
            ));
        }
        match (
            self.active_work_lease(id)?.is_some(),
            input.token.as_deref(),
        ) {
            (true, Some(token)) => {
                self.check_lease(id, token)?;
                let expected = self
                    .effective_work_revision(id)?
                    .ok_or_else(Failure::internal)?;
                if input.revision != Some(expected) {
                    return Err(conflict("resolution requires the exact active revision"));
                }
            }
            (false, None) if input.revision.is_none() => {}
            _ => {
                return Err(conflict(
                    "resolution requires the current lease and revision",
                ));
            }
        }
        Ok(())
    }

    pub(super) fn resolve_task(&self, id: &str) -> Result<Value, Failure> {
        let input: Input = self.parse()?;
        input.validate(id)?;
        let node = self.resolution_node(id)?;
        self.check_permission("task", &node.path, crate::authority::WRITE, false)?
            .then_some(())
            .ok_or_else(Failure::forbidden)?;
        if let Some(target) = input.target.as_deref() {
            self.resolution_node(target)?;
        }
        let previous = self
            .query(
                "SELECT sequence, event_id, actor, outcome, target_id, request_digest
             FROM task_resolution_events WHERE task_id = ?1 ORDER BY sequence DESC LIMIT 1",
                &[json!(id)],
            )?
            .pop()
            .unwrap_or(Value::Null);
        let digest = input.digest();
        if previous["request_digest"] == digest && previous["actor"] == self.req.principal {
            if let Some(target) = previous["target_id"].as_str() {
                self.resolution_node(target)?;
            }
            return self.read_task_resolution(id);
        }
        if input.expected_resolution.as_deref() != previous["event_id"].as_str() {
            return Err(conflict("task resolution changed before this request"));
        }
        if input.expected_version != node.version {
            return Err(conflict("task version changed before resolution"));
        }
        let open = self
            .query(
                "SELECT task_open AS open FROM nodes WHERE id = ?1",
                &[json!(id)],
            )?
            .pop()
            .and_then(|row| row["open"].as_i64())
            == Some(1);
        let completed = self.task_state(id)?.completed_at.is_some();
        let pending_resolution =
            !previous["outcome"].is_null() && previous["outcome"] != "reopened";
        let mut target = input.target.as_deref();
        match input.outcome {
            Outcome::Reopened => {
                if !pending_resolution || previous["outcome"] == "fixed" || open || completed {
                    return Err(conflict("only an unsuccessful resolution can be reopened"));
                }
                if input.token.is_some() || input.revision.is_some() {
                    return Err(Failure::bad_request("reopen does not take a lease"));
                }
                target = previous["target_id"].as_str();
                if let Some(target) = target {
                    self.resolution_node(target)?;
                }
            }
            Outcome::Fixed if completed && !pending_resolution => {
                if input.token.is_some() || input.revision.is_some() {
                    return Err(Failure::bad_request(
                        "an existing completion does not take a lease",
                    ));
                }
            }
            _ => {
                if !open || completed || pending_resolution {
                    return Err(conflict("task already has a terminal outcome"));
                }
                if self.workflow_pin(id)?.is_some() {
                    return Err(conflict("pinned workflow controls task completion"));
                }
                self.require_resolution_lease(id, &input)?;
                if input.outcome == Outcome::Fixed && input.token.is_none() {
                    return Err(conflict(
                        "fixed resolution requires an existing completion or the current lease",
                    ));
                }
                if let Some(target) = target {
                    self.check_replacement(id, target)?;
                }
            }
        }
        if input.outcome != Outcome::Reopened && !completed {
            let outcome = json!(input.outcome);
            self.enforce_lifecycle_outcome(id, outcome.as_str().ok_or_else(Failure::internal)?)?;
        }
        self.consume_event()?;
        self.require_mutation(&node.path)?;
        self.query(
            "INSERT INTO task_resolution_events
                 (task_id, sequence, event_id, actor, outcome, target_id, reason, evidence,
                  node_version, request_digest, recorded_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
            &[
                json!(id),
                json!(previous["sequence"].as_i64().unwrap_or(0) + 1),
                json!(self.req.event_id),
                json!(self.req.principal),
                json!(input.outcome),
                json!(target),
                json!(input.reason),
                json!(json!(input.evidence).to_string()),
                json!(node.version),
                json!(digest),
                json!(self.now_micros),
            ],
        )?;
        match input.outcome {
            Outcome::Fixed if !completed => {
                let token = input.token.as_deref().ok_or_else(Failure::internal)?;
                self.check_lease(id, token)?;
                self.finish_task(id, &node, input.revision)?;
            }
            Outcome::Fixed => {
                self.record_local_import_revision(id, true)?;
            }
            Outcome::Reopened => {
                self.query("UPDATE nodes SET task_open = 1 WHERE id = ?1", &[json!(id)])?;
                self.record_local_import_revision(id, false)?;
            }
            _ => self.close_unsuccessful_resolution(id)?,
        }
        self.read_task_resolution(id)
    }

    pub(super) fn save_retained_supersession(
        &self,
        node: &StoredNode,
        replacement: Option<&str>,
        reason: &str,
        evidence: &[String],
        digest: &str,
    ) -> Result<(), Failure> {
        let id = &node.id;
        let outcome = if replacement.is_some() {
            "superseded"
        } else {
            "obsolete"
        };
        self.enforce_lifecycle_outcome(id, outcome)?;
        self.require_mutation(&node.path)?;
        self.query(
            "INSERT INTO task_resolution_events
                 (task_id,sequence,event_id,actor,outcome,target_id,reason,evidence,
                  node_version,request_digest,recorded_at)
             SELECT ?1,coalesce(max(sequence),0)+1,?2,?3,?4,?5,?6,?7,?8,?9,?10
             FROM task_resolution_events WHERE task_id=?1",
            &[
                json!(id),
                json!(self.req.event_id),
                json!(self.req.principal),
                json!(outcome),
                json!(replacement),
                json!(reason),
                json!(json!(evidence).to_string()),
                json!(node.version),
                json!(digest),
                json!(self.now_micros),
            ],
        )?;
        self.close_unsuccessful_resolution(id)
    }

    fn close_unsuccessful_resolution(&self, id: &str) -> Result<(), Failure> {
        self.query("UPDATE nodes SET task_open = 0 WHERE id = ?1", &[json!(id)])?;
        self.query("DELETE FROM task_leases WHERE task_id = ?1", &[json!(id)])?;
        self.record_local_import_revision(id, false)
    }

    pub(super) fn read_task_resolution(&self, id: &str) -> Result<Value, Failure> {
        self.resolution_node(id)?;
        let branches = json!(self.read_branches()?).to_string();
        let current = self
            .resolution_records(id, &branches, RecordView::Current)?
            .pop();
        let mut reverse = self.resolution_records(id, &branches, RecordView::Reverse)?;
        let mut history = self.resolution_records(id, &branches, RecordView::History)?;
        let reverse_truncated = reverse.len() > MAX_RECORDS;
        let history_truncated = history.len() > MAX_RECORDS;
        reverse.truncate(MAX_RECORDS);
        history.truncate(MAX_RECORDS);

        let chain = self
            .query(
                "WITH RECURSIVE visible(id, depth) AS (
                 SELECT ?1, 0
                 UNION ALL
                 SELECT target.id, visible.depth + 1
                 FROM visible JOIN task_resolution_current record ON record.task_id = visible.id
                 JOIN nodes target ON target.id = record.target_id
                 WHERE visible.depth < ?3 AND EXISTS (
                     SELECT 1 FROM json_each(?2) branch
                     WHERE substr(target.path, 1, length(branch.value)) = branch.value
                 )
             )
             SELECT id FROM visible ORDER BY depth DESC LIMIT 1",
                &[json!(id), json!(branches), json!(MAX_CHAIN)],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        Ok(json!({
            "version":1,"task_id":id,"canonical":chain["id"],"current":current,
            "reverse":reverse,"reverse_truncated":reverse_truncated,
            "history":history,"history_truncated":history_truncated
        }))
    }

    fn resolution_records(
        &self,
        id: &str,
        branches: &str,
        view: RecordView,
    ) -> Result<Vec<Value>, Failure> {
        let (table, by, other, order) = match view {
            RecordView::Current => (
                "task_resolution_current",
                "task_id",
                "target_id",
                "record.sequence DESC",
            ),
            RecordView::Reverse => (
                "task_resolution_current",
                "target_id",
                "task_id",
                "record.task_id",
            ),
            RecordView::History => (
                "task_resolution_events",
                "task_id",
                "target_id",
                "record.sequence DESC",
            ),
        };
        let sql = format!(
            "SELECT record.task_id, record.target_id AS target, record.event_id, record.actor,
                    record.outcome, record.reason, record.evidence, record.node_version, record.recorded_at
             FROM {table} record LEFT JOIN nodes peer ON peer.id = record.{other}
             WHERE record.{by} = ?1 AND (record.{other} IS NULL OR EXISTS (
                 SELECT 1 FROM json_each(?2) branch
                 WHERE substr(peer.path, 1, length(branch.value)) = branch.value
             )) ORDER BY {order} LIMIT ?3"
        );
        self.query(&sql, &[json!(id), json!(branches), json!(MAX_RECORDS + 1)])?
            .into_iter()
            .map(|mut row| {
                row["evidence"] =
                    serde_json::from_str(row["evidence"].as_str().ok_or_else(Failure::internal)?)
                        .map_err(|_| Failure::internal())?;
                Ok(row)
            })
            .collect()
    }
}

enum RecordView {
    Current,
    Reverse,
    History,
}
