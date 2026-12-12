use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    Failure, Operation,
    authority::{Grant, READ},
    forest::{StoredNode, not_found, tree},
    validate_id,
    workflow_integration_preview::{exact_approval_leaf, independent_of, stored_lineage},
};

const COVERAGE_PAGE_SIZE: usize = 32;
const PUBLIC_DECISION: &str = "event_id, covered_task_id, covering_task_id, covered_revision,
    covering_revision, requirements, decision, previous_event_id, actor, grant_id,
    idempotency_key, recorded_at, workflow_digest, owning_phase_id";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Designation {
    grant_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    covering_task_id: String,
    covered_revision: i64,
    covering_revision: i64,
    workflow_digest: Option<String>,
    owning_phase_id: Option<String>,
    requirements: Vec<String>,
    decision: DecisionKind,
    previous_event_id: Option<String>,
    grant_id: String,
    idempotency_key: String,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum DecisionKind {
    Approve,
    Reject,
    Reopen,
}

impl DecisionKind {
    fn name(&self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Reject => "reject",
            Self::Reopen => "reopen",
        }
    }

    fn follows(&self, prior: Option<&str>) -> bool {
        match self {
            Self::Approve | Self::Reject => matches!(prior, None | Some("reopen")),
            Self::Reopen => matches!(prior, Some("approve" | "reject")),
        }
    }
}

fn conflict(message: &str) -> Failure {
    Failure::new(409, message)
}

fn text<'a>(row: &'a Value, name: &str) -> Result<&'a str, Failure> {
    row[name].as_str().ok_or_else(Failure::internal)
}

fn public_decision(mut row: Value) -> Result<Value, Failure> {
    row["requirements"] =
        serde_json::from_str(text(&row, "requirements")?).map_err(|_| Failure::internal())?;
    let fields = row.as_object_mut().ok_or_else(Failure::internal)?;
    fields.remove("request_digest");
    if fields.get("workflow_digest").is_some_and(Value::is_null) {
        fields.remove("workflow_digest");
        fields.remove("owning_phase_id");
    }
    Ok(row)
}

impl Operation<'_> {
    fn readable_coverage_task(&self, id: &str) -> Result<StoredNode, Failure> {
        validate_id(id)?;
        let node = self.load_node(id)?;
        if tree(&node.path) != "task" || !self.permitted("task", &node.path, READ)? {
            return Err(not_found());
        }
        Ok(node)
    }

    fn coverage_scope(&self, id: &str) -> Result<Value, Failure> {
        let scope = self
            .query(
                "SELECT * FROM workflow_task_coverage_scope WHERE task_id = ?1",
                &[json!(id)],
            )?
            .pop()
            .ok_or_else(|| conflict("task has no current phase child coverage scope"))?;
        if scope["staged"] == 1
            && self
                .qualified_staged_profile(text(&scope, "digest")?)?
                .is_none()
        {
            return Err(conflict(
                "staged task coverage requires a qualified profile",
            ));
        }
        Ok(scope)
    }

    pub(super) fn read_task_coverage(&self, id: &str) -> Result<Value, Failure> {
        self.readable_coverage_task(id)?;
        if self
            .query(
                "SELECT 1 AS visible FROM workflow_task_coverage_scope
             WHERE task_id = ?1 AND requirements IS NOT NULL
             UNION ALL
             SELECT 1 AS visible FROM workflow_task_coverage_latest WHERE covered_task_id = ?1",
                &[json!(id)],
            )?
            .is_empty()
        {
            return Err(not_found());
        }
        let after = if let Some((_, query)) = self.req.route.split_once('?') {
            let cursor = query
                .strip_prefix("after=")
                .ok_or_else(|| Failure::bad_request("invalid coverage cursor"))?;
            validate_id(cursor)?;
            let row = self.query(
                "SELECT rowid AS position, covering_task_id FROM workflow_task_coverage_decisions
                 WHERE covered_task_id = ?1 AND event_id = ?2",
                &[json!(id), json!(cursor)],
            )?.pop().ok_or_else(not_found)?;
            self.readable_coverage_task(text(&row, "covering_task_id")?)?;
            row["position"].clone()
        } else {
            json!(0)
        };
        let mut decisions = Vec::new();
        let mut previous = None;
        for row in self.query(
            &format!(
                "SELECT {PUBLIC_DECISION} FROM workflow_task_coverage_decisions
                      WHERE covered_task_id = ?1 AND rowid > ?2 ORDER BY rowid LIMIT ?3"
            ),
            &[json!(id), after, json!(COVERAGE_PAGE_SIZE)],
        )? {
            // A successor names its predecessor. The cursor confirms access to
            // the predecessor at the start of each later page.
            let covering = text(&row, "covering_task_id")?;
            if previous.as_deref() != Some(covering) {
                self.readable_coverage_task(covering)?;
                previous = Some(covering.to_owned());
            }
            decisions.push(public_decision(row)?);
        }
        let next = (decisions.len() == COVERAGE_PAGE_SIZE)
            .then(|| decisions.last().and_then(|last| last["event_id"].as_str()))
            .flatten();
        let settlement = self.query(
            "SELECT settlement.*, decision.covering_task_id FROM workflow_task_coverage_settlements settlement
             JOIN workflow_task_coverage_decisions decision ON decision.event_id = settlement.decision_event_id
             WHERE settlement.covered_task_id = ?1",
            &[json!(id)],
        )?.pop();
        if let Some(settlement) = &settlement {
            self.readable_coverage_task(text(settlement, "covering_task_id")?)?;
        }
        let current = self.query(
            "SELECT latest.covering_task_id,
                    CASE WHEN settlement.covered_task_id IS NOT NULL THEN 'settled'
                         WHEN latest.decision <> 'approve' THEN latest.decision
                         WHEN active.event_id IS NOT NULL THEN 'active'
                         ELSE 'stale' END AS status
             FROM workflow_task_coverage_latest latest
             LEFT JOIN workflow_task_coverage_active active ON active.event_id = latest.event_id
             LEFT JOIN workflow_task_coverage_settlements settlement ON settlement.decision_event_id = latest.event_id
             WHERE latest.covered_task_id = ?1",
            &[json!(id)],
        )?.pop();
        let status = if let Some(current) = &current {
            self.readable_coverage_task(text(current, "covering_task_id")?)?;
            text(current, "status")?
        } else {
            "open"
        };
        Ok(json!({
            "task_id": id, "decisions": decisions, "settlement": settlement, "next": next, "status": status,
        }))
    }

    pub(super) fn designate_task_coverage(&self, id: &str) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        self.require_project_administrator()?;
        let node = self.readable_coverage_task(id)?;
        self.require_workflow_approval(&node.path)?;
        let scope = self.coverage_scope(id)?;
        if scope["requirements"].is_null() || scope["task_open"] != 1 {
            return Err(conflict("task has no open coverage manifest"));
        }

        let input: Designation = self.parse()?;
        validate_id(&input.grant_id)?;
        let grant = self
            .live_grant(&input.grant_id)?
            .filter(|grant| exact_approval_leaf(grant, &node.path))
            .ok_or_else(Failure::forbidden)?;
        if let Some(prior) = self
            .query(
                "SELECT * FROM workflow_task_coverage_authority WHERE grant_id = ?1",
                &[json!(grant.id)],
            )?
            .pop()
        {
            if prior["task_id"] != id || prior["path"] != node.path {
                return Err(conflict(
                    "grant already designates a different task coverage scope",
                ));
            }
            return Ok(prior);
        }
        self.query(
            "INSERT INTO workflow_task_coverage_authority
                (grant_id, task_id, path, designated_by, event_id, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             RETURNING *",
            &[
                json!(grant.id),
                json!(id),
                json!(node.path),
                json!(self.req.principal),
                json!(self.req.event_id),
                json!(self.now_micros),
            ],
        )?
        .pop()
        .ok_or_else(Failure::internal)
    }

    fn task_coverage_grant(&self, id: &str, node: &StoredNode) -> Result<Grant, Failure> {
        let grant = self
            .live_grant(id)?
            .filter(|grant| {
                grant.recipient == self.req.principal && exact_approval_leaf(grant, &node.path)
            })
            .ok_or_else(Failure::forbidden)?;
        if self
            .query(
                "SELECT grant_id FROM workflow_task_coverage_authority
             WHERE grant_id = ?1 AND task_id = ?2 AND path = ?3",
                &[json!(id), json!(node.id), json!(node.path)],
            )?
            .is_empty()
        {
            return Err(Failure::forbidden());
        }
        Ok(grant)
    }

    fn check_task_coverage_independence(
        &self,
        scope: &Value,
        lineage: &Value,
    ) -> Result<(), Failure> {
        for key in ["author", "acceptance_actor", "initial_enrollment_issuer"] {
            independent_of(&self.req.principal, lineage, text(scope, key)?, None)?;
        }
        let participants = if scope["staged"] == 1 {
            self.query(
                "SELECT DISTINCT actor, authority_lineage FROM workflow_task_coverage_staged_participants
                 WHERE task_id = ?1",
                &[scope["task_id"].clone()],
            )?
        } else {
            self.query(
                "SELECT DISTINCT actor, authority_lineage FROM workflow_task_coverage_participants
                 WHERE task_id = ?1 AND work_revision = ?2",
                &[scope["task_id"].clone(), scope["revision"].clone()],
            )?
        };
        for participant in participants {
            let historical = stored_lineage(&participant, "authority_lineage")?;
            let empty = historical
                .as_array()
                .ok_or_else(Failure::internal)?
                .is_empty();
            independent_of(
                &self.req.principal,
                lineage,
                text(&participant, "actor")?,
                (!empty || scope["staged"] != 1).then_some(historical),
            )?;
        }
        Ok(())
    }

    pub(super) fn record_task_coverage(&self, id: &str) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        let input: Decision = self.parse()?;
        validate_id(&input.grant_id)?;
        validate_id(&input.idempotency_key)?;
        if let Some(previous) = &input.previous_event_id {
            validate_id(previous)?;
        }
        let node = self.readable_coverage_task(id)?;
        let grant = self.task_coverage_grant(&input.grant_id, &node)?;
        let covering_node = self.readable_coverage_task(&input.covering_task_id)?;
        let request = self.integration_request_hash(b"workflow-task-coverage-request/v1\0");
        if let Some(prior) = self
            .query(
                &format!(
                    "SELECT {PUBLIC_DECISION}, request_digest FROM workflow_task_coverage_decisions
                      WHERE covered_task_id = ?1 AND idempotency_key = ?2"
                ),
                &[json!(id), json!(input.idempotency_key)],
            )?
            .pop()
        {
            self.readable_coverage_task(text(&prior, "covering_task_id")?)?;
            if prior["actor"] != self.req.principal || prior["request_digest"] != request {
                return Err(conflict(
                    "task coverage idempotency key already has a different decision",
                ));
            }
            return public_decision(prior);
        }
        if input.requirements.is_empty()
            || input.requirements.len() > 64
            || input
                .requirements
                .iter()
                .any(|item| item.trim().is_empty() || item.len() > 1024)
            || input.requirements.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err(Failure::bad_request(
                "coverage requirements must be nonempty, sorted and unique",
            ));
        }

        let covered = self.coverage_scope(id)?;
        let covering = self.coverage_scope(&covering_node.id)?;
        if covered["phase_id"] != covering["phase_id"] || covered["digest"] != covering["digest"] {
            return Err(not_found());
        }
        if covered["staged"] == 1 {
            if input.workflow_digest.as_deref() != covered["digest"].as_str()
                || input.owning_phase_id.as_deref() != covered["phase_id"].as_str()
            {
                return Err(conflict(
                    "staged task coverage pin or owning phase is stale",
                ));
            }
        } else if input.workflow_digest.is_some() || input.owning_phase_id.is_some() {
            return Err(Failure::bad_request(
                "legacy task coverage does not accept staged scope fields",
            ));
        }
        if id == covering_node.id {
            return Err(conflict("task coverage creates a cycle"));
        }
        if covered["revision"] != input.covered_revision
            || covering["revision"] != input.covering_revision
            || !covered["pending_revision"].is_null()
            || !covering["pending_revision"].is_null()
            || covered["task_open"] != 1
            || covering["task_open"] != 1
            || covered["coverage_ready"] != 1
        {
            return Err(conflict(
                "task coverage revisions or workflow state are stale",
            ));
        }
        let requirements = json!(input.requirements).to_string();
        if covered["requirements"] != requirements {
            return Err(conflict(
                "task coverage must bind the complete requirements manifest",
            ));
        }

        let prior = self.query(
            "SELECT event_id, decision, covering_task_id FROM workflow_task_coverage_latest WHERE covered_task_id = ?1",
            &[json!(id)],
        )?.pop();
        if let Some(prior) = &prior {
            self.readable_coverage_task(text(prior, "covering_task_id")?)?;
        }
        if prior.as_ref().and_then(|row| row["event_id"].as_str())
            != input.previous_event_id.as_deref()
            || !input
                .decision
                .follows(prior.as_ref().and_then(|row| row["decision"].as_str()))
        {
            return Err(conflict("task coverage decision predecessor is stale"));
        }
        let lineage = self.claim_lineage(&grant.id)?;
        self.check_task_coverage_independence(&covered, &lineage)?;
        self.check_task_coverage_independence(&covering, &lineage)?;
        if input.decision == DecisionKind::Approve {
            self.check_task_coverage_approval(id, &covering_node.id, input.covered_revision)?;
        }
        let row = self.query(
            &format!("INSERT INTO workflow_task_coverage_decisions
                   (event_id, covered_task_id, covering_task_id, covered_revision, covering_revision,
                    requirements, decision, previous_event_id, actor, grant_id, lineage, idempotency_key,
                    request_digest, recorded_at, workflow_digest, owning_phase_id)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)
                 RETURNING {PUBLIC_DECISION}"),
            &[json!(self.req.event_id), json!(id), json!(input.covering_task_id), json!(input.covered_revision),
              json!(input.covering_revision), json!(requirements), json!(input.decision.name()),
              json!(input.previous_event_id), json!(self.req.principal), json!(grant.id), json!(lineage.to_string()),
              json!(input.idempotency_key), json!(request), json!(self.now_micros),
              json!(input.workflow_digest), json!(input.owning_phase_id)],
        )?.pop().ok_or_else(Failure::internal)?;
        public_decision(row)
    }

    fn check_task_coverage_approval(
        &self,
        covered: &str,
        covering: &str,
        revision: i64,
    ) -> Result<(), Failure> {
        if !self.workflow_phase_ready(covered)? {
            return Err(conflict("covered task prerequisites are blocked"));
        }
        crate::phase_acceptance::check_workflow_task_cycle(self, covered, covering)?;
        if !self
            .query(
                "SELECT 1 AS blocked FROM workflow_task_coverage_graph
             WHERE covering_task_id = ?1 OR covered_task_id = ?2 LIMIT 1",
                &[json!(covered), json!(covering)],
            )?
            .is_empty()
        {
            return Err(conflict(
                "task coverage requires a directly verified covering task",
            ));
        }
        if !self.query(
            "SELECT 1 AS blocked FROM workflow_role_lease_claims lease
             WHERE lease.task_id = ?1 AND lease.work_revision = ?2 AND lease.expires_at > ?3
               AND lease.role = 'https://tixology.dev/workflows/reviewed-build#builder'
               AND NOT EXISTS (
                   SELECT 1 FROM workflow_role_lease_claims newer
                   WHERE newer.task_id = lease.task_id AND newer.role = lease.role
                     AND (newer.attempt > lease.attempt OR newer.attempt = lease.attempt AND newer.generation > lease.generation)
               )
             UNION ALL
             SELECT 1 FROM workflow_task_coverage_staged_live_builders
              WHERE task_id = ?1 AND work_revision = ?2 AND active_until > ?3",
            &[json!(covered), json!(revision), json!(self.now_micros)],
        )?.is_empty() {
            return Err(conflict("task coverage cannot supersede an active builder lease"));
        }
        Ok(())
    }

    pub(super) fn task_coverage_blocks_builder(&self, id: &str) -> Result<bool, Failure> {
        Ok(!self
            .query(
                "SELECT 1 AS blocked FROM workflow_task_coverage_active WHERE covered_task_id = ?1
             UNION ALL
             SELECT 1 AS blocked FROM workflow_task_coverage_settlements WHERE covered_task_id = ?1",
                &[json!(id)],
            )?
            .is_empty())
    }
}
