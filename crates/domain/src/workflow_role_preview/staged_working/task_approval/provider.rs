use serde_json::{Value, json};

use crate::{
    Failure, Operation, forest::StoredNode, workflow_enrollment::EnrollmentBinding,
    workflow_integration_preview::Kind, workflow_registry::StagedProfile,
};

use super::super::integration::{decode, text};
use super::{
    ApprovalDecision, ApprovalGate, ApprovalUse, LiveProviderAuthority, MaintainerApproval,
    Outcome, approval_for_use,
    runtime::{epoch_from_row, request_from_row},
    stale,
};

impl Operation<'_> {
    pub(in crate::workflow_role_preview::staged_working) fn task_approval_required(
        &self,
        digest: &str,
    ) -> Result<bool, Failure> {
        StagedProfile::working(digest)
            .and_then(StagedProfile::working_approval_gate)
            .ok_or_else(stale)
    }

    /// Verify the decision stored for the current artifact even when the caller
    /// only asks for the next route. A provider observation must still be
    /// checked separately at the mutation boundary.
    pub(in crate::workflow_role_preview::staged_working) fn require_task_approval_for_provider(
        &self,
        node: &StoredNode,
        binding: &EnrollmentBinding,
        authorization: &Value,
        observed_head: Option<&str>,
    ) -> Result<bool, Failure> {
        self.verify_task_approval(node, binding, authorization, observed_head, None)
    }

    pub(in crate::workflow_role_preview::staged_working) fn verify_task_approval(
        &self,
        node: &StoredNode,
        binding: &EnrollmentBinding,
        authorization: &Value,
        observed_head: Option<&str>,
        integrator: Option<&Value>,
    ) -> Result<bool, Failure> {
        if !self.task_approval_required(&binding.digest)? {
            return approval_for_use(ApprovalGate::Disabled, empty_epoch(binding), None)
                .map(|()| true);
        }
        if !self.working_task_approval_enabled(&binding.digest)? {
            return Err(stale());
        }
        let receipt = decode(authorization, "receipt")?;
        let event = receipt["task_approval_event_id"]
            .as_str()
            .ok_or_else(stale)?;
        let digest = receipt["task_approval_digest"].as_str().ok_or_else(stale)?;
        let head = text(&receipt["pull_request"], "head")?;
        let scope = self.task_approval_scope(node)?;
        let epoch = epoch_from_row(&scope)?;
        if epoch.digest != binding.digest
            || epoch.revision != binding.revision
            || authorization["artifact_event_id"] != epoch.artifact_event
            || authorization["technical_event_id"] != epoch.technical_review_event
        {
            return Err(stale());
        }
        let row = self.query(
            "SELECT request.*, ?6 AS technical_sequence, decision.event_id AS decision_event,
                    decision.decision_digest, decision.request_digest AS decision_request_digest,
                    decision.sequence AS decision_sequence, decision.actor AS decision_actor,
                    decision.grant_id AS decision_grant, decision.authority_lineage AS decision_lineage,
                    decision.recorded_at AS decision_at
             FROM workflow_working_task_approval_decisions decision
             JOIN workflow_working_task_approval_requests request
               ON request.task_id = decision.task_id AND request.event_id = decision.request_event_id
             WHERE decision.task_id = ?1 AND decision.event_id = ?2 AND decision.decision_digest = ?3
               AND decision.outcome = 'approve' AND request.artifact_event_id = ?4 AND request.technical_event_id = ?5",
            &[json!(node.id), json!(event), json!(digest), json!(epoch.artifact_event),
              json!(epoch.technical_review_event), json!(epoch.technical_review_sequence)],
        )?.pop().ok_or_else(stale)?;
        let request = request_from_row(&row)?;
        let decision = ApprovalDecision {
            epoch: request.epoch,
            request_event: request.event,
            request_digest: text(&row, "decision_request_digest")?,
            event: text(&row, "decision_event")?,
            digest: text(&row, "decision_digest")?,
            sequence: row["decision_sequence"]
                .as_u64()
                .ok_or_else(Failure::internal)?,
            actor: text(&row, "decision_actor")?,
            grant_id: text(&row, "decision_grant")?,
            lineage: text(&row, "decision_lineage")?,
            recorded_at: row["decision_at"].as_u64().ok_or_else(Failure::internal)?,
            outcome: Outcome::Approve,
        };
        let maintainer = MaintainerApproval {
            epoch,
            event: text(authorization, "event_id")?,
            decision_event: event,
            decision_digest: digest,
            expected_head: head,
            actor: text(authorization, "actor")?,
            grant_id: text(authorization, "grant_id")?,
            lineage: text(authorization, "authority_lineage")?,
            recorded_at: authorization["recorded_at"]
                .as_u64()
                .ok_or_else(Failure::internal)?,
        };
        self.check_live_authorization(node, authorization)?;
        let grant = self.integration_grant(
            node,
            Kind::Maintainer,
            maintainer.grant_id,
            maintainer.actor,
        )?;
        let lineage = self.claim_lineage(&grant.id)?;
        let now_micros = u64::try_from(self.now_micros).map_err(|_| Failure::internal())?;
        approval_for_use(
            ApprovalGate::Required,
            epoch,
            Some(ApprovalUse {
                request,
                decision,
                maintainer,
                observed_head: observed_head.unwrap_or(head),
                provider_authority: Some(LiveProviderAuthority {
                    grant: &grant,
                    lineage: &lineage,
                    task_path: &node.path,
                    designated: true,
                    now_micros,
                }),
            }),
        )?;
        if let Some(lineage) = integrator {
            super::independent_integrator(&self.req.principal, lineage, request, decision)?;
        }
        Ok(true)
    }
}

// The gate-off selector never reads an epoch. Its placeholder carries the
// existing task and pin identity without consulting the optional tables.
fn empty_epoch(binding: &EnrollmentBinding) -> super::ApprovalEpoch<'_> {
    super::ApprovalEpoch {
        task: &binding.task,
        digest: &binding.digest,
        revision: binding.revision,
        round: 0,
        enrollment_event: "",
        artifact_event: "",
        technical_review_event: "",
        technical_review_sequence: 0,
        verified_head: "",
    }
}
