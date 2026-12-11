use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tixology_workflow::{AdapterOperation, EventKind, Evidence, Facts};

use crate::{
    Failure, Operation,
    authority::{APPROVE, Grant, READ, WRITE},
    forest::{StoredNode, not_found, tree},
    validate_id,
    workflow_events::digest_json,
    workflow_integration_preview::{independent_of, stored_lineage},
    workflow_registry::AUTHORIZATION_PREVIEW_DIGEST,
};

const INITIAL: &str = "https://tixology.dev/workflows/reviewed-build#phase-dependency-review";
const REQUEST: &str =
    "https://tixology.dev/workflows/reviewed-build#request-task-authorization-transition";
const APPROVE_TRANSITION: &str =
    "https://tixology.dev/workflows/reviewed-build#approve-task-authorization-transition";
const REJECT_TRANSITION: &str =
    "https://tixology.dev/workflows/reviewed-build#reject-task-authorization-transition";

const REQUEST_FIELDS: &str = "task_id, generation, digest AS workflow_digest, work_revision,
    actor, grant_id, previous_request_event AS previous_request_event_id,
    previous_decision_event AS previous_decision_event_id, event_id, recorded_at";
const DECISION_FIELDS: &str = "task_id, generation, digest AS workflow_digest, work_revision,
    actor, grant_id, request_event AS request_event_id,
    CASE outcome WHEN 'approved' THEN 'approve' ELSE 'reject' END AS decision,
    reason, event_id, recorded_at";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Designation {
    task: String,
    grant: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Request {
    workflow_digest: String,
    expected_revision: i64,
    owner_grant_id: String,
    expected_generation: i64,
    previous_request_event_id: Option<String>,
    previous_decision_event_id: Option<String>,
    idempotency_key: String,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Decision {
    Approve,
    Reject,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DecisionInput {
    workflow_digest: String,
    expected_revision: i64,
    authorization_grant_id: String,
    request_event_id: String,
    decision: Decision,
    reason: Option<String>,
    idempotency_key: String,
}

fn conflict(message: &str) -> Failure {
    Failure::new(409, message)
}

fn stale() -> Failure {
    conflict("task authorization revision, generation or state is stale")
}

fn exact_leaf(grant: &Grant, node: &StoredNode, action: u8) -> bool {
    grant.tree == "task"
        && grant.branch == node.path
        && grant.delegable == 0
        && (grant.actions == action || grant.actions == (action | READ))
}

fn field<'a>(row: &'a Value, key: &str) -> Result<&'a str, Failure> {
    row[key].as_str().ok_or_else(Failure::internal)
}

fn status(current: &Value, revision: i64) -> &'static str {
    if current.is_null() {
        "missing_request"
    } else if current["work_revision"] != revision {
        "stale"
    } else {
        match current["outcome"].as_str() {
            Some("approved") => "approved",
            Some("rejected") => "rejected",
            _ => "waiting_for_approval",
        }
    }
}

pub(super) fn authorization_control_transition(transition: &str) -> bool {
    matches!(transition, REQUEST | APPROVE_TRANSITION | REJECT_TRANSITION)
}

pub(super) fn authorization_step_blocker(transition: &str, state: &str) -> Option<&'static str> {
    match (transition, state) {
        (REQUEST, "missing_request" | "stale") => Some("scoped_authorization_owner_required"),
        (REQUEST, _) => Some("new_revision_required"),
        (APPROVE_TRANSITION | REJECT_TRANSITION, "waiting_for_approval") => {
            Some("scoped_task_authorizer_required")
        }
        (APPROVE_TRANSITION | REJECT_TRANSITION, _) => {
            Some("current_authorization_request_required")
        }
        _ => None,
    }
}

impl Operation<'_> {
    fn authorization_node(&self, task: &str) -> Result<(StoredNode, Value), Failure> {
        let node = self.load_node(task)?;
        if tree(&node.path) != "task" || !self.permitted("task", &node.path, READ)? {
            return Err(not_found());
        }
        let pin = self
            .workflow_pin(task)?
            .filter(|row| row["digest"] == AUTHORIZATION_PREVIEW_DIGEST)
            .ok_or_else(|| {
                conflict("task authorization requires the exact authorization preview pin")
            })?;
        self.pinned_workflow_package(AUTHORIZATION_PREVIEW_DIGEST)?;
        Ok((node, pin))
    }

    fn authorization_context(&self, task: &str, revision: i64) -> Result<Value, Failure> {
        self.query(
            "SELECT * FROM workflow_task_authorization_context WHERE task_id = ?1
               AND digest = ?2 AND work_revision = ?3",
            &[
                json!(task),
                json!(AUTHORIZATION_PREVIEW_DIGEST),
                json!(revision),
            ],
        )?
        .pop()
        .ok_or_else(stale)
    }

    fn latest_task_authorization(&self, task: &str) -> Result<Value, Failure> {
        Ok(self
            .query(
                "SELECT * FROM workflow_current_task_authorization WHERE task_id = ?1",
                &[json!(task)],
            )?
            .pop()
            .unwrap_or(Value::Null))
    }

    pub(super) fn task_authorization_status(
        &self,
        task: &str,
        owner: &Value,
        revision: i64,
    ) -> Result<Value, Failure> {
        let current = self.latest_task_authorization(task)?;
        Ok(json!({
            "status": status(&current, revision), "owner": owner, "work_revision": revision,
            "generation": current["generation"].as_i64().unwrap_or_default(),
            "request_revision": current["work_revision"], "request_event_id": current["request_event"],
            "decision_event_id": current["decision_event"], "decision_actor": current["decision_actor"],
            "reason": current["reason"],
        }))
    }

    pub(super) fn approved_task_authorization(
        &self,
        task: &str,
        revision: i64,
    ) -> Result<Value, Failure> {
        let current = self.latest_task_authorization(task)?;
        if status(&current, revision) != "approved"
            || current["digest"] != AUTHORIZATION_PREVIEW_DIGEST
        {
            return Err(conflict(
                "current task revision requires independent authorization",
            ));
        }
        if current["decision_actor"] == self.req.principal {
            return Err(Failure::forbidden());
        }
        Ok(current)
    }

    pub(super) fn independent_authorization_phase_grants(
        &self,
        grants: Vec<Grant>,
        approval: &Value,
    ) -> Result<Vec<Grant>, Failure> {
        let approver = field(approval, "decision_actor")?;
        let decision_lineage = stored_lineage(approval, "decision_lineage")?;
        let mut independent = Vec::new();
        for grant in grants {
            let lineage = self.claim_lineage(&grant.id)?;
            match independent_of(
                &self.req.principal,
                &lineage,
                approver,
                Some(decision_lineage.clone()),
            ) {
                Ok(()) => independent.push(grant),
                Err(failure) if failure.status == 403 => {}
                Err(failure) => return Err(failure),
            }
        }
        Ok(independent)
    }

    pub(super) fn designate_task_authorization(&self) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        self.require_project_administrator()?;
        if !self.has_workflow_root()? {
            return Err(Failure::forbidden());
        }
        let input: Designation = self.parse()?;
        validate_id(&input.grant)?;
        let (node, _) = self.authorization_node(&input.task)?;
        let grant = self.live_grant(&input.grant)?.ok_or_else(not_found)?;
        if !exact_leaf(&grant, &node, APPROVE) {
            return Err(Failure::bad_request(
                "task authorization requires an exact approval leaf",
            ));
        }
        let public = "task_id AS task, grant_id AS grant, designated_by, event_id, recorded_at";
        self.reject_coverage_designated_grant(&input.grant)?;
        self.reject_working_task_approval_designated_grant(&input.grant)?;
        let args = &[json!(input.grant)];
        if let Some(row) = self
            .query(
                &format!(
                    "SELECT {public} FROM workflow_task_authorization_authority WHERE grant_id = ?1"
                ),
                args,
            )?
            .pop()
        {
            if row["task"] != input.task {
                return Err(conflict("grant is already designated on another task"));
            }
            return Ok(row);
        }
        let revision = self
            .effective_work_revision(&input.task)?
            .unwrap_or(node.version);
        let context = self.authorization_context(&input.task, revision)?;
        let lineage = self.claim_lineage(&input.grant)?;
        for excluded in ["owner", "acceptance_actor"] {
            independent_of(&grant.recipient, &lineage, field(&context, excluded)?, None)?;
        }
        if self.working_integration_authority_used(&input.grant)? {
            return Err(conflict(
                "grant is already designated for a working integration role",
            ));
        }
        if !self
            .query(
                "SELECT 1 AS used FROM workflow_phase_authority WHERE grant_id = ?1
             UNION ALL SELECT 1 FROM workflow_review_authority WHERE grant_id = ?1
             UNION ALL SELECT 1 FROM workflow_integration_authority WHERE grant_id = ?1
             UNION ALL SELECT 1 FROM workflow_hold_authority WHERE grant_id = ?1",
                args,
            )?
            .is_empty()
        {
            return Err(conflict(
                "grant is already designated for another workflow role",
            ));
        }
        self.query(
            &format!(
                "INSERT INTO workflow_task_authorization_authority
                 (grant_id, task_id, designated_by, event_id, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5) RETURNING {public}"
            ),
            &[
                json!(input.grant),
                json!(input.task),
                json!(self.req.principal),
                json!(self.req.event_id),
                json!(self.now_micros),
            ],
        )?
        .pop()
        .ok_or_else(Failure::internal)
    }

    fn authorization_leaf(
        &self,
        node: &StoredNode,
        grant: &str,
        action: u8,
    ) -> Result<(), Failure> {
        self.live_grant(grant)?
            .filter(|leaf| leaf.recipient == self.req.principal && exact_leaf(leaf, node, action))
            .ok_or_else(Failure::forbidden)?;
        if action == APPROVE
            && self
                .query(
                    "SELECT 1 AS designated FROM workflow_task_authorization_authority
             WHERE task_id = ?1 AND grant_id = ?2",
                    &[json!(node.id), json!(grant)],
                )?
                .is_empty()
        {
            return Err(Failure::forbidden());
        }
        Ok(())
    }

    fn authorization_replay(
        &self,
        task: &str,
        key: &str,
        fingerprint: &str,
        decision: bool,
    ) -> Result<Option<Value>, Failure> {
        let (table, fields) = if decision {
            ("workflow_task_authorization_decisions", DECISION_FIELDS)
        } else {
            ("workflow_task_authorization_requests", REQUEST_FIELDS)
        };
        let args = &[json!(task), json!(self.req.principal), json!(key)];
        if let Some(mut row) = self
            .query(
                &format!(
                    "SELECT {fields}, request_digest FROM {table}
             WHERE task_id = ?1 AND actor = ?2 AND idempotency_key = ?3"
                ),
                args,
            )?
            .pop()
        {
            if row["request_digest"] != fingerprint {
                return Err(conflict(
                    "workflow operation key was used for different input",
                ));
            }
            row.as_object_mut()
                .ok_or_else(Failure::internal)?
                .remove("request_digest");
            return Ok(Some(row));
        }
        self.require_unused_preview_key(args)?;
        Ok(None)
    }

    fn evaluate_task_authorization(&self, decision: Option<&Decision>) -> Result<(), Failure> {
        use AdapterOperation::{
            ApproveTaskAuthorization, RejectTaskAuthorization, RequestTaskAuthorization,
        };
        let (transition, role, event, operation, evidence) = match decision {
            None => (
                REQUEST,
                "task-authorization-owner",
                "request-task-authorization",
                RequestTaskAuthorization,
                Evidence::TaskAuthorizationRequest,
            ),
            Some(Decision::Approve) => (
                APPROVE_TRANSITION,
                "task-authorizer",
                "approve-task-authorization",
                ApproveTaskAuthorization,
                Evidence::TaskAuthorizationDecision,
            ),
            Some(Decision::Reject) => (
                REJECT_TRANSITION,
                "task-authorizer",
                "reject-task-authorization",
                RejectTaskAuthorization,
                Evidence::TaskAuthorizationDecision,
            ),
        };
        let package = self.pinned_workflow_package(AUTHORIZATION_PREVIEW_DIGEST)?;
        let prefix = "https://tixology.dev/workflows/reviewed-build#";
        let rule = package
            .evaluate(
                INITIAL,
                &format!("{prefix}{role}"),
                &format!("{prefix}{event}"),
                EventKind::Signed,
                Facts {
                    current_revision: true,
                    ..Facts::default()
                },
                &[evidence].into(),
            )
            .map_err(|_| stale())?;
        if rule.id() != transition
            || rule.next_state() != INITIAL
            || rule.operation() != Some(operation)
        {
            return Err(Failure::internal());
        }
        Ok(())
    }

    pub(super) fn request_task_authorization(&self, task: &str) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        let input: Request = self.parse()?;
        validate_id(&input.owner_grant_id)?;
        validate_id(&input.idempotency_key)?;
        if input.expected_revision < 1 || input.expected_generation < 0 {
            return Err(Failure::bad_request(
                "invalid task authorization revision or generation",
            ));
        }
        let (node, pin) = self.authorization_node(task)?;
        if pin["enrollment_issuer"] != self.req.principal {
            return Err(Failure::forbidden());
        }
        self.authorization_leaf(&node, &input.owner_grant_id, WRITE)?;
        let fingerprint = digest_json(b"tixology-task-authorization-request-v1\0", &json!(input));
        if let Some(row) =
            self.authorization_replay(task, &input.idempotency_key, &fingerprint, false)?
        {
            return Ok(row);
        }
        if input.workflow_digest != AUTHORIZATION_PREVIEW_DIGEST {
            return Err(stale());
        }
        let context = self.authorization_context(task, input.expected_revision)?;
        let current = self.latest_task_authorization(task)?;
        if current["generation"].as_i64().unwrap_or_default() != input.expected_generation
            || current["work_revision"]
                .as_i64()
                .is_some_and(|old| old >= input.expected_revision)
            || current["request_event"] != json!(input.previous_request_event_id)
            || current["decision_event"] != json!(input.previous_decision_event_id)
        {
            return Err(stale());
        }
        let generation = input.expected_generation.checked_add(1).ok_or_else(stale)?;
        self.evaluate_task_authorization(None)?;
        let lineage = self.claim_lineage(&input.owner_grant_id)?;
        self.query(
            &format!(
                "INSERT INTO workflow_task_authorization_requests
                 (task_id, generation, digest, work_revision, previous_request_event,
                  previous_decision_event, actor, acceptance_actor, grant_id, authority_lineage,
                  event_id, idempotency_key, request_digest, recorded_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)
             RETURNING {REQUEST_FIELDS}"
            ),
            &[
                json!(task),
                json!(generation),
                json!(input.workflow_digest),
                json!(input.expected_revision),
                json!(input.previous_request_event_id),
                json!(input.previous_decision_event_id),
                json!(self.req.principal),
                context["acceptance_actor"].clone(),
                json!(input.owner_grant_id),
                json!(lineage.to_string()),
                json!(self.req.event_id),
                json!(input.idempotency_key),
                json!(fingerprint),
                json!(self.now_micros),
            ],
        )?
        .pop()
        .ok_or_else(Failure::internal)
    }

    pub(super) fn decide_task_authorization(
        &self,
        task: &str,
        generation: &str,
    ) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        let input: DecisionInput = self.parse()?;
        validate_id(&input.authorization_grant_id)?;
        validate_id(&input.idempotency_key)?;
        let generation = generation
            .parse::<i64>()
            .ok()
            .filter(|generation| *generation > 0)
            .ok_or_else(|| Failure::bad_request("invalid task authorization generation"))?;
        if input.expected_revision < 1
            || input.request_event_id.is_empty()
            || input
                .reason
                .as_ref()
                .is_some_and(|reason| reason.len() > 1024)
            || matches!(input.decision, Decision::Reject)
                && input
                    .reason
                    .as_ref()
                    .is_none_or(|reason| reason.trim().is_empty())
        {
            return Err(Failure::bad_request(
                "invalid task authorization revision, request or reason",
            ));
        }
        let (node, _) = self.authorization_node(task)?;
        self.authorization_leaf(&node, &input.authorization_grant_id, APPROVE)?;
        let fingerprint = digest_json(
            b"tixology-task-authorization-decision-v1\0",
            &json!([generation, input]),
        );
        if let Some(row) =
            self.authorization_replay(task, &input.idempotency_key, &fingerprint, true)?
        {
            return Ok(row);
        }
        if input.workflow_digest != AUTHORIZATION_PREVIEW_DIGEST {
            return Err(stale());
        }
        let context = self.authorization_context(task, input.expected_revision)?;
        let current = self.latest_task_authorization(task)?;
        if current["generation"] != generation
            || current["request_event"] != input.request_event_id
            || status(&current, input.expected_revision) != "waiting_for_approval"
        {
            return Err(stale());
        }
        let lineage = self.claim_lineage(&input.authorization_grant_id)?;
        independent_of(
            &self.req.principal,
            &lineage,
            field(&current, "owner")?,
            Some(stored_lineage(&current, "owner_lineage")?),
        )?;
        independent_of(
            &self.req.principal,
            &lineage,
            field(&context, "acceptance_actor")?,
            None,
        )?;
        self.evaluate_task_authorization(Some(&input.decision))?;
        let outcome = match input.decision {
            Decision::Approve => "approved",
            Decision::Reject => "rejected",
        };
        self.query(
            &format!("INSERT INTO workflow_task_authorization_decisions
                 (task_id, generation, digest, work_revision, request_event, outcome, reason,
                  actor, grant_id, authority_lineage, event_id, idempotency_key, request_digest, recorded_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)
             RETURNING {DECISION_FIELDS}"),
            &[json!(task), json!(generation), json!(input.workflow_digest), json!(input.expected_revision),
              json!(input.request_event_id), json!(outcome), json!(input.reason), json!(self.req.principal),
              json!(input.authorization_grant_id), json!(lineage.to_string()), json!(self.req.event_id),
              json!(input.idempotency_key), json!(fingerprint), json!(self.now_micros)],
        )?.pop().ok_or_else(Failure::internal)
    }
}
