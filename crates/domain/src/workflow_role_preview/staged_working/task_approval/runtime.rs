use serde::Deserialize;
use serde_json::{Map, Value, json};
use tixology_workflow::{Evidence, Facts};

use crate::{
    Failure, Operation, authority::Grant, forest::StoredNode, validate_id,
    workflow_registry::StagedProfile,
};

use super::super::{WorkingEvent, conflict, integration::text};
use super::{
    ApprovalEpoch, ApprovalParticipants, ApprovalRequest, AuthorityRole, Outcome, PriorActor,
    approval_lineage, require_designated_authority, stale,
};

const REQUEST: &str = "request-approval";
const REQUEST_READY: &str = "https://tixology.dev/workflows/reviewed-build#approval-request-ready";
const WAITING: &str = "https://tixology.dev/workflows/reviewed-build#waiting-for-approval";
const PHASE_REVIEWER: &str = "https://tixology.dev/workflows/reviewed-build#phase-reviewer";
const APPROVER: &str = "https://tixology.dev/workflows/reviewed-build#approver";
const APPROVED: &str = "https://tixology.dev/workflows/reviewed-build#ready-to-push";
const REJECTED: &str = "https://tixology.dev/workflows/reviewed-build#rework-enrollment";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Designation {
    task: String,
    grant: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TaskApprovalScope {
    workflow_digest: String,
    expected_state: String,
    expected_revision: i64,
    expected_sequence: u64,
    round: i64,
    enrollment_event_id: String,
    artifact_event_id: String,
    technical_event_id: String,
    head: String,
    grant_id: String,
    idempotency_key: String,
    request_event_id: Option<String>,
    decision: Option<Outcome>,
    reason: Option<String>,
}

impl Outcome {
    fn transition(self) -> &'static str {
        match self {
            Self::Approve => "approve-task",
            Self::Reject => "reject-task",
        }
    }

    fn target(self) -> &'static str {
        match self {
            Self::Approve => APPROVED,
            Self::Reject => REJECTED,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Reject => "reject",
        }
    }

    fn evidence(self) -> &'static [Evidence] {
        match self {
            Self::Approve => &[
                Evidence::TaskAuthorizationDecision,
                Evidence::ApprovedTaskAuthorization,
            ],
            Self::Reject => &[Evidence::TaskAuthorizationDecision],
        }
    }
}

pub(super) fn epoch_from_row(row: &Value) -> Result<ApprovalEpoch<'_>, Failure> {
    Ok(ApprovalEpoch {
        task: text(row, "task_id")?,
        digest: text(row, "digest")?,
        revision: row["work_revision"]
            .as_i64()
            .ok_or_else(Failure::internal)?,
        round: row["round"].as_i64().ok_or_else(Failure::internal)?,
        enrollment_event: text(row, "enrollment_event_id")?,
        artifact_event: text(row, "artifact_event_id")?,
        technical_review_event: text(row, "technical_event_id")?,
        technical_review_sequence: row["technical_sequence"]
            .as_u64()
            .ok_or_else(Failure::internal)?,
        verified_head: text(row, "head")?,
    })
}

fn participants<'a>(
    scope: &'a Value,
    builder: &'a Value,
    ontology: &'a Value,
    technical: &'a Value,
    dispatch: &'a Value,
) -> Result<ApprovalParticipants<'a>, Failure> {
    Ok(ApprovalParticipants {
        enrollment_issuer: PriorActor {
            principal: text(scope, "enrollment_issuer")?,
            lineage: None,
        },
        acceptance_actor: PriorActor {
            principal: text(scope, "acceptance_actor")?,
            lineage: None,
        },
        builder: PriorActor {
            principal: text(scope, "builder")?,
            lineage: Some(builder),
        },
        ontology_reviewer: PriorActor {
            principal: text(scope, "ontology_actor")?,
            lineage: Some(ontology),
        },
        technical_reviewer: PriorActor {
            principal: text(scope, "technical_actor")?,
            lineage: Some(technical),
        },
        dispatcher: PriorActor {
            principal: text(scope, "dispatcher")?,
            lineage: Some(dispatch),
        },
    })
}

impl TaskApprovalScope {
    fn matches(&self, epoch: ApprovalEpoch<'_>) -> bool {
        self.workflow_digest == epoch.digest
            && self.expected_revision == epoch.revision
            && self.round == epoch.round
            && self.enrollment_event_id == epoch.enrollment_event
            && self.artifact_event_id == epoch.artifact_event
            && self.technical_event_id == epoch.technical_review_event
            && self.head == epoch.verified_head
    }

    fn event<'a>(
        &'a self,
        name: &'a str,
        from: &'a str,
        to: &'a str,
        role: &'a str,
        lineage: &'a Value,
    ) -> WorkingEvent<'a> {
        WorkingEvent {
            name,
            from,
            to,
            role,
            lease_generation: None,
            artifact_event_id: Some(&self.artifact_event_id),
            authority_lineage: Some(lineage),
            sequence: self.expected_sequence,
            request_id: &self.idempotency_key,
            grant: &self.grant_id,
        }
    }
}

impl Operation<'_> {
    pub(crate) fn reject_working_task_approval_designated_grant(
        &self,
        grant: &str,
    ) -> Result<(), Failure> {
        if !self.query(
            "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'workflow_working_task_approval_authority'",
            &[],
        )?.is_empty()
            && !self.query(
                "SELECT 1 FROM workflow_working_task_approval_authority WHERE grant_id = ?1",
                &[json!(grant)],
            )?.is_empty()
        {
            return Err(conflict("grant is already designated for working task approval"));
        }
        Ok(())
    }

    fn gated_task_node(&self, task: &str) -> Result<(StoredNode, String), Failure> {
        self.require_preview_signed_body()?;
        let node = self.preview_read_node(task)?;
        let Some(digest) = self.staged_working_pin(task)? else {
            return Err(gate_disabled());
        };
        if !self.working_task_approval_enabled(&digest)? {
            return Err(gate_disabled());
        }
        Ok((node, digest))
    }

    pub(super) fn working_task_approval_enabled(&self, digest: &str) -> Result<bool, Failure> {
        Ok(StagedProfile::working(digest).and_then(StagedProfile::working_approval_gate) == Some(true)
            && self.qualified_staged_profile(digest)?.is_some()
            && !self.query(
                "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'workflow_working_task_approval_authority'",
                &[],
            )?.is_empty()
            && !self.query(
                "SELECT 1 FROM workflow_working_profiles WHERE digest = ?1 AND approval_gate = 1",
                &[json!(digest)],
            )?.is_empty())
    }

    pub(crate) fn designate_working_task_approver(&self) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        self.require_project_administrator()?;
        let designator = self.workflow_root()?.ok_or_else(Failure::forbidden)?;
        let input: Designation = self.parse()?;
        validate_id(&input.grant)?;
        let (node, _) = self.gated_task_node(&input.task)?;
        self.reject_working_task_approval_conflict(&input.grant)?;
        let grant = self
            .live_grant(&input.grant)?
            .ok_or_else(Failure::forbidden)?;
        require_designated_authority(
            AuthorityRole::Approver,
            &grant,
            true,
            &grant.recipient,
            &node.path,
            self.req.now,
        )?;
        if let Some(prior) = self
            .query(
                "SELECT task_id AS task, grant_id AS grant, designated_by, event_id, recorded_at
             FROM workflow_working_task_approval_authority WHERE grant_id = ?1",
                &[json!(input.grant)],
            )?
            .pop()
        {
            if prior["task"] != input.task {
                return Err(conflict("grant is already designated for another task"));
            }
            return Ok(prior);
        }
        let lineage = self.claim_lineage(&designator.id)?;
        self.query(
            "INSERT INTO workflow_working_task_approval_authority
                (task_id, grant_id, designated_by, designator_grant_id, designator_lineage, event_id, recorded_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7)
             RETURNING task_id AS task, grant_id AS grant, designated_by, event_id, recorded_at",
            &[json!(node.id), json!(grant.id), json!(self.req.principal), json!(designator.id),
              json!(lineage.to_string()), json!(self.req.event_id), json!(self.now_micros)],
        )?.pop().ok_or_else(Failure::internal)
    }

    fn reject_working_task_approval_conflict(&self, grant: &str) -> Result<(), Failure> {
        if !self
            .query(
                "SELECT 1 FROM workflow_phase_authority WHERE grant_id = ?1
             UNION ALL SELECT 1 FROM workflow_task_authorization_authority WHERE grant_id = ?1
             UNION ALL SELECT 1 FROM workflow_phase_coverage_authority WHERE grant_id = ?1
             UNION ALL SELECT 1 FROM workflow_working_integration_authority WHERE grant_id = ?1
             UNION ALL SELECT 1 FROM workflow_hold_authority WHERE grant_id = ?1",
                &[json!(grant)],
            )?
            .is_empty()
        {
            return Err(conflict(
                "grant is already designated for another workflow role",
            ));
        }
        Ok(())
    }

    pub(super) fn task_approval_scope(&self, node: &StoredNode) -> Result<Value, Failure> {
        self.query(
            "SELECT * FROM workflow_working_task_approval_context
             WHERE task_id = ?1 ORDER BY technical_sequence DESC LIMIT 1",
            &[json!(node.id)],
        )?
        .pop()
        .ok_or_else(stale)
    }

    fn task_approval_role(
        &self,
        node: &StoredNode,
        id: &str,
        actor: &str,
        role: AuthorityRole,
    ) -> Result<Grant, Failure> {
        validate_id(id)?;
        let rows = match role {
            AuthorityRole::Requester => self.query(
                "SELECT 1 FROM workflow_phase_authority WHERE grant_id = ?1",
                &[json!(id)],
            )?,
            AuthorityRole::Approver => self.query(
                "SELECT 1 FROM workflow_working_task_approval_authority WHERE grant_id = ?1 AND task_id = ?2",
                &[json!(id), json!(node.id)],
            )?,
        };
        let grant = self.live_grant(id)?.ok_or_else(Failure::forbidden)?;
        require_designated_authority(
            role,
            &grant,
            !rows.is_empty(),
            actor,
            &node.path,
            self.req.now,
        )?;
        Ok(grant)
    }

    fn task_approval_participants(
        &self,
        scope: &Value,
        signer: &Value,
        actor: &str,
        requester: Option<PriorActor<'_>>,
    ) -> Result<(), Failure> {
        if !self.query(
            "SELECT 1 FROM workflow_working_role_leases WHERE task_id = ?1 AND holder = ?2 AND role = ?3 LIMIT 1",
            &[scope["task_id"].clone(), json!(actor), json!(super::super::BUILDER)],
        )?.is_empty() {
            return Err(Failure::forbidden());
        }
        let builder = self.claim_lineage(text(scope, "builder_grant")?)?;
        let ontology = super::super::integration::decode(scope, "ontology_lineage")?;
        let technical = super::super::integration::decode(scope, "technical_lineage")?;
        let dispatch = super::super::integration::decode(scope, "dispatch_lineage")?;
        let participants = participants(scope, &builder, &ontology, &technical, &dispatch)?;
        if let Some(requester) = requester {
            participants.require_approver(actor, signer, requester)
        } else {
            participants.require_requester(actor, signer)
        }
    }

    fn available_task_approver(
        &self,
        node: &StoredNode,
        scope: &Value,
        requester: PriorActor<'_>,
    ) -> Result<bool, Failure> {
        let approvers = self.query(
            "SELECT designation.grant_id, grant.recipient
             FROM workflow_working_task_approval_authority designation JOIN grants grant ON grant.id = designation.grant_id
             WHERE designation.task_id = ?1 ORDER BY designation.grant_id",
            &[json!(node.id)],
        )?;
        for row in approvers {
            let id = text(&row, "grant_id")?;
            let actor = text(&row, "recipient")?;
            match self.task_approval_role(node, id, actor, AuthorityRole::Approver) {
                Ok(_) => {}
                Err(error) if error.status == 403 => continue,
                Err(error) => return Err(error),
            }
            let lineage = self.claim_lineage(id)?;
            match self.task_approval_participants(scope, &lineage, actor, Some(requester)) {
                Ok(()) => return Ok(true),
                Err(error) if error.status == 403 => continue,
                Err(error) => return Err(error),
            }
        }
        Ok(false)
    }

    pub(crate) fn request_working_task_approval(&self, task: &str) -> Result<Value, Failure> {
        let (node, digest) = self.gated_task_node(task)?;
        let input: TaskApprovalScope = self.parse()?;
        if input.decision.is_some() || input.reason.is_some() || input.request_event_id.is_some() {
            return Err(Failure::bad_request(
                "approval decision fields are invalid on a request",
            ));
        }
        let binding = self.working_binding(
            &node,
            &input.workflow_digest,
            input.expected_revision,
            &input.idempotency_key,
        )?;
        if input.workflow_digest != digest || input.expected_state != REQUEST_READY {
            return Err(stale());
        }
        let actor = &self.req.principal;
        self.task_approval_role(&node, &input.grant_id, actor, AuthorityRole::Requester)?;
        if let Some(prior) = self.working_receipt(task, &input.idempotency_key, false, REQUEST)? {
            return Ok(prior);
        }
        let scope = self.task_approval_scope(&node)?;
        let epoch = epoch_from_row(&scope)?;
        if !input.matches(epoch)
            || epoch.technical_review_sequence.checked_add(1) != Some(input.expected_sequence)
        {
            return Err(stale());
        }
        if let Some(prior) = self.query(
            "SELECT request.*, request.sequence - 1 AS technical_sequence
             FROM workflow_working_task_approval_requests request
             JOIN workflow_working_task_approval_decisions decision
               ON decision.task_id = request.task_id AND decision.request_event_id = request.event_id
             WHERE request.task_id = ?1 AND request.digest = ?2 AND request.work_revision = ?3
               AND decision.outcome = 'reject'
             ORDER BY request.sequence DESC LIMIT 1",
            &[json!(task), json!(binding.digest), json!(binding.revision)],
        )?.pop()
            && !epoch.follows_rejection(epoch_from_row(&prior)?)
        {
            return Err(stale());
        }
        let lineage = self.claim_lineage(&input.grant_id)?;
        self.task_approval_participants(&scope, &lineage, actor, None)?;
        if !self.available_task_approver(
            &node,
            &scope,
            PriorActor {
                principal: actor,
                lineage: Some(&lineage),
            },
        )? {
            return Err(conflict(
                "working task approval requires a live independent approver",
            ));
        }
        let event = input.event(REQUEST, REQUEST_READY, WAITING, PHASE_REVIEWER, &lineage);
        self.select_working(
            &binding,
            &event,
            None,
            &[Evidence::TaskAuthorizationRequest],
            Facts::new(true, true, true),
        )?;
        self.query(
            "INSERT INTO workflow_working_task_approval_requests
               (task_id, digest, work_revision, round, enrollment_event_id, artifact_event_id, technical_event_id, head,
                sequence, actor, grant_id, authority_lineage, event_id, request_id, request_digest, recorded_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)",
            &[json!(task), json!(binding.digest), json!(binding.revision), json!(input.round),
              json!(input.enrollment_event_id), json!(input.artifact_event_id), json!(input.technical_event_id),
              json!(input.head), json!(input.expected_sequence), json!(actor), json!(input.grant_id),
              json!(lineage.to_string()), json!(self.req.event_id), json!(input.idempotency_key),
              json!(self.body_fingerprint()), json!(self.now_micros)],
        )?;
        self.record_working(&binding, &event, false)
    }

    fn active_task_approval_request(
        &self,
        epoch: ApprovalEpoch<'_>,
        request_event: &str,
    ) -> Result<Value, Failure> {
        self.query(
            "SELECT request.*, ?3 AS technical_sequence
             FROM workflow_working_task_approval_requests request
             WHERE task_id = ?1 AND event_id = ?2",
            &[
                json!(epoch.task),
                json!(request_event),
                json!(epoch.technical_review_sequence),
            ],
        )?
        .pop()
        .ok_or_else(stale)
    }

    pub(crate) fn decide_working_task_approval(&self, task: &str) -> Result<Value, Failure> {
        let (node, digest) = self.gated_task_node(task)?;
        let input: TaskApprovalScope = self.parse()?;
        let decision = input
            .decision
            .ok_or_else(|| Failure::bad_request("approval decision is required"))?;
        let request_event_id = input
            .request_event_id
            .as_deref()
            .ok_or_else(|| Failure::bad_request("approval request event is required"))?;
        let binding = self.working_binding(
            &node,
            &input.workflow_digest,
            input.expected_revision,
            &input.idempotency_key,
        )?;
        if input.workflow_digest != digest || input.expected_state != WAITING {
            return Err(stale());
        }
        match (decision, input.reason.as_deref()) {
            (Outcome::Approve, None) => {}
            (Outcome::Reject, Some(reason))
                if !reason.trim().is_empty() && reason.len() <= 1024 => {}
            _ => {
                return Err(Failure::bad_request(
                    "only a rejection requires a nonempty reason of at most 1024 bytes",
                ));
            }
        }
        let actor = &self.req.principal;
        self.task_approval_role(&node, &input.grant_id, actor, AuthorityRole::Approver)?;
        if let Some(prior) =
            self.working_receipt(task, &input.idempotency_key, false, decision.transition())?
        {
            return self.working_task_decision_receipt(prior);
        }
        let scope = self.task_approval_scope(&node)?;
        let epoch = epoch_from_row(&scope)?;
        if !input.matches(epoch) {
            return Err(stale());
        }
        let row = self.active_task_approval_request(epoch, request_event_id)?;
        let request = request_from_row(&row)?;
        if !request.matches_epoch(epoch)
            || request.sequence.checked_add(1) != Some(input.expected_sequence)
        {
            return Err(stale());
        }
        self.task_approval_role(
            &node,
            request.grant_id,
            request.actor,
            AuthorityRole::Requester,
        )?;
        let requester = approval_lineage(request.lineage, request.actor, request.grant_id)?;
        if self.claim_lineage(request.grant_id)? != requester {
            return Err(stale());
        }
        let lineage = self.claim_lineage(&input.grant_id)?;
        self.task_approval_participants(
            &scope,
            &lineage,
            actor,
            Some(PriorActor {
                principal: request.actor,
                lineage: Some(&requester),
            }),
        )?;
        let event = input.event(
            decision.transition(),
            WAITING,
            decision.target(),
            APPROVER,
            &lineage,
        );
        let mut facts = Facts::new(true, true, true);
        if decision == Outcome::Reject {
            facts.rework_available = self.working_rework_available(task)?;
        }
        self.select_working(&binding, &event, None, decision.evidence(), facts)?;
        self.query(
            "INSERT INTO workflow_working_task_approval_decisions
               (task_id, request_event_id, request_digest, sequence, outcome, reason, actor, grant_id,
                authority_lineage, event_id, decision_id, decision_digest, recorded_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
            &[json!(task), json!(request.event), json!(request.body_digest), json!(input.expected_sequence),
              json!(decision.name()), json!(input.reason), json!(actor), json!(input.grant_id), json!(lineage.to_string()),
              json!(self.req.event_id), json!(input.idempotency_key), json!(self.body_fingerprint()), json!(self.now_micros)],
        )?;
        self.working_task_decision_receipt(self.record_working(&binding, &event, false)?)
    }

    fn working_task_decision_receipt(&self, mut event: Value) -> Result<Value, Failure> {
        let evidence = self.query(
            "SELECT decision_digest, reason FROM workflow_working_task_approval_decisions WHERE event_id = ?1",
            &[event["event_id"].clone()],
        )?.pop().ok_or_else(Failure::internal)?;
        event["decision_digest"] = evidence["decision_digest"].clone();
        if !evidence["reason"].is_null() {
            event["reason"] = evidence["reason"].clone();
        }
        Ok(event)
    }

    pub(crate) fn add_task_approval_steps(
        &self,
        node: &StoredNode,
        digest: &str,
        revision: i64,
        stage: &str,
        steps: &mut Value,
    ) -> Result<bool, Failure> {
        let role = match stage {
            REQUEST_READY => AuthorityRole::Requester,
            WAITING => AuthorityRole::Approver,
            _ => return Ok(false),
        };
        if !self.working_task_approval_enabled(digest)? {
            return Ok(true);
        }
        let steps = steps.as_array_mut().ok_or_else(Failure::internal)?;
        let hint = match self.task_approval_step(node, revision, role) {
            Ok(hint) => Some(hint),
            Err(error) if matches!(error.status, 403 | 409) => None,
            Err(error) => return Err(error),
        };
        for step in steps {
            let expected_role = match role {
                AuthorityRole::Requester => PHASE_REVIEWER,
                AuthorityRole::Approver => APPROVER,
            };
            if step["role"] != expected_role {
                continue;
            }
            if let Some(hint) = hint.as_ref() {
                if step["transition"] == format!("{}reject-task-transition", super::super::NS)
                    && !self.working_rework_available(&node.id)?
                {
                    step["unavailable"] = json!("rework_round_limit");
                } else {
                    step.as_object_mut()
                        .ok_or_else(Failure::internal)?
                        .extend(hint.clone());
                }
            } else {
                step["unavailable"] = json!("scoped_working_task_approval_authority_required");
            }
        }
        Ok(true)
    }

    fn task_approval_step(
        &self,
        node: &StoredNode,
        revision: i64,
        role: AuthorityRole,
    ) -> Result<Map<String, Value>, Failure> {
        if !self.workflow_phase_ready(&node.id)? {
            return Err(stale());
        }
        let scope = self.task_approval_scope(node)?;
        let epoch = epoch_from_row(&scope)?;
        if epoch.revision != revision {
            return Err(stale());
        }
        let actor = &self.req.principal;
        let (rows, request) = match role {
            AuthorityRole::Requester => (
                self.query(
                    "SELECT phase.grant_id FROM workflow_phase_authority phase JOIN grants grant ON grant.id = phase.grant_id
                     WHERE grant.recipient = ?1 AND substr(?2, 1, length(grant.branch)) = grant.branch
                     ORDER BY grant.depth DESC, grant.id",
                    &[json!(actor), json!(node.path)],
                )?,
                None,
            ),
            AuthorityRole::Approver => {
                let request = self.query(
                    "SELECT request.*, ?3 AS technical_sequence FROM workflow_working_task_approval_requests request
                     WHERE task_id = ?1 AND technical_event_id = ?2
                     AND NOT EXISTS (SELECT 1 FROM workflow_working_task_approval_decisions decision
                                     WHERE decision.request_event_id = request.event_id)",
                    &[json!(node.id), json!(epoch.technical_review_event), json!(epoch.technical_review_sequence)],
                )?.pop().ok_or_else(stale)?;
                (
                    self.query(
                        "SELECT designation.grant_id FROM workflow_working_task_approval_authority designation
                         JOIN grants grant ON grant.id = designation.grant_id
                         WHERE designation.task_id = ?1 AND grant.recipient = ?2 ORDER BY grant.id",
                        &[json!(node.id), json!(actor)],
                    )?,
                    Some(request),
                )
            }
        };
        let request = request.as_ref().map(request_from_row).transpose()?;
        let requester_lineage = request
            .map(|request| {
                self.task_approval_role(
                    node,
                    request.grant_id,
                    request.actor,
                    AuthorityRole::Requester,
                )?;
                let lineage = approval_lineage(request.lineage, request.actor, request.grant_id)?;
                if self.claim_lineage(request.grant_id)? != lineage || !request.matches_epoch(epoch)
                {
                    return Err(stale());
                }
                Ok(lineage)
            })
            .transpose()?;
        let requester = request.map(|request| PriorActor {
            principal: request.actor,
            lineage: requester_lineage.as_ref(),
        });
        for row in rows {
            let id = text(&row, "grant_id")?;
            if let Err(error) = self.task_approval_role(node, id, actor, role) {
                if error.status == 403 {
                    continue;
                }
                return Err(error);
            }
            let lineage = self.claim_lineage(id)?;
            if let Err(error) = self.task_approval_participants(&scope, &lineage, actor, requester)
            {
                if error.status == 403 {
                    continue;
                }
                return Err(error);
            }
            let mut hint = Map::new();
            let (path, last_sequence) = if let Some(request) = request {
                hint.insert("request_event_id".into(), json!(request.event));
                ("decision", request.sequence)
            } else {
                if !self.available_task_approver(
                    node,
                    &scope,
                    PriorActor {
                        principal: actor,
                        lineage: Some(&lineage),
                    },
                )? {
                    return Err(stale());
                }
                ("request", epoch.technical_review_sequence)
            };
            hint.insert(
                "route".into(),
                json!(format!(
                    "/tasks/{}/workflow/working-task-approval/{path}",
                    node.id
                )),
            );
            hint.insert("unavailable".into(), Value::Null);
            hint.insert("grant_id".into(), json!(id));
            hint.insert("round".into(), json!(epoch.round));
            hint.insert(
                "expected_sequence".into(),
                json!(last_sequence.checked_add(1).ok_or_else(stale)?),
            );
            return Ok(hint);
        }
        Err(Failure::forbidden())
    }
}

pub(super) fn request_from_row(row: &Value) -> Result<ApprovalRequest<'_>, Failure> {
    Ok(ApprovalRequest {
        epoch: epoch_from_row(row)?,
        event: text(row, "event_id")?,
        body_digest: text(row, "request_digest")?,
        sequence: row["sequence"].as_u64().ok_or_else(Failure::internal)?,
        actor: text(row, "actor")?,
        grant_id: text(row, "grant_id")?,
        lineage: text(row, "authority_lineage")?,
        recorded_at: row["recorded_at"].as_u64().ok_or_else(Failure::internal)?,
    })
}

fn gate_disabled() -> Failure {
    conflict("working task approval requires a gated workflow")
}
