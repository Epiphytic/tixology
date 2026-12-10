use serde::Deserialize;
use serde_json::{Value, json};
use tixology_workflow::{Evidence, Facts};

use super::{
    WorkingEvent,
    integration::{ACTIVE, ROLE, decode, text},
    stale,
};
use crate::{
    Failure, Operation,
    forest::StoredNode,
    validate_id,
    workflow_enrollment::EnrollmentBinding,
    workflow_events::digest_json,
    workflow_integration_preview::{
        INVALIDATE_HEAD, Kind, OpenPullObservation, github_commit_id, independent_of,
    },
};

pub(super) const NAME: &str = "invalidate-integration-head";
pub(crate) const MAINTAINER: &str = "https://tixology.dev/workflows/reviewed-build#maintainer";
const REWORK: &str = "https://tixology.dev/workflows/reviewed-build#rework-enrollment";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Invalidation {
    workflow_digest: String,
    expected_revision: i64,
    expected_sequence: u64,
    grant_id: String,
    authorization_event_id: String,
    approval_digest: String,
    lease_event_id: String,
    lease_generation: i64,
    idempotency_key: String,
    pull_request: OpenPullObservation,
}

impl Operation<'_> {
    fn working_invalidation_schema(&self) -> Result<bool, Failure> {
        Ok(!self.query(
            "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'workflow_working_integration_invalidations'",
            &[],
        )?.is_empty())
    }

    fn working_invalidation_scope(
        &self,
        node: &StoredNode,
        binding: &EnrollmentBinding,
        approval: &Value,
        grant: &str,
    ) -> Result<Value, Failure> {
        if approval["actor"] != self.req.principal || approval["grant_id"] != grant {
            return Err(Failure::forbidden());
        }
        self.check_live_authorization(node, approval)?;
        let context = self.working_authorized_context(node, binding, approval)?;
        if context["state"] != ACTIVE || !self.working_rework_available(&node.id)? {
            return Err(stale());
        }
        let lineage = self.claim_lineage(grant)?;
        self.require_independent_working_integrator(node, &lineage, &context, None)?;
        for prior in self.query(
            "SELECT DISTINCT holder, grant_id FROM workflow_working_role_leases WHERE task_id = ?1 AND role = ?2",
            &[json!(node.id), json!(ROLE)],
        )? {
            let holder = text(&prior, "holder")?;
            // A historical lease keeps its grant even when it is revoked.
            independent_of(&self.req.principal, &lineage, holder,
                Some(self.claim_lineage(text(&prior, "grant_id")?)?))?;
        }
        let lease = self.query(
            "SELECT lease.event_id AS lease_event_id, lease.generation AS lease_generation,
                    lease.grant_id AS integrator_grant, lease.holder AS integrator,
                    claim.sequence + 1 AS expected_sequence
             FROM workflow_working_lease_fences lease
             JOIN workflow_working_role_events claim ON claim.task_id = lease.task_id AND claim.event_id = lease.event_id
             WHERE lease.task_id = ?1 AND lease.role = ?2 AND lease.work_revision = ?3 AND lease.digest = ?4
               AND claim.artifact_event_id = ?5 AND claim.transition = 'https://tixology.dev/workflows/reviewed-build#claim-integration-transition'
               AND claim.sequence = (SELECT MAX(sequence) FROM workflow_working_role_events WHERE task_id = ?1)
               AND lease.recorded_at <= ?6 AND ?6 < lease.active_until
               AND NOT EXISTS (SELECT 1 FROM workflow_working_integration_proofs WHERE task_id = ?1)",
            &[json!(node.id), json!(ROLE), json!(binding.revision), json!(binding.digest),
              approval["artifact_event_id"].clone(), json!(self.now_micros)],
        )?.pop().ok_or_else(stale)?;
        self.integration_grant(
            node,
            Kind::Integrator,
            text(&lease, "integrator_grant")?,
            text(&lease, "integrator")?,
        )?;
        Ok(json!({
            "grant_id": grant, "authorization_event_id": approval["event_id"],
            "approval_digest": approval["approval_digest"], "artifact_event_id": approval["artifact_event_id"],
            "lease_event_id": lease["lease_event_id"], "lease_generation": lease["lease_generation"],
            "expected_sequence": lease["expected_sequence"],
        }))
    }

    pub(super) fn working_invalidation_step(
        &self,
        node: &StoredNode,
        binding: &EnrollmentBinding,
    ) -> Result<Option<Value>, Failure> {
        if !self.working_invalidation_schema()? {
            return Ok(None);
        }
        let Some(approval) = self.live_working_integration_approval(binding)? else {
            return Ok(None);
        };
        match self.working_invalidation_scope(
            node,
            binding,
            &approval,
            text(&approval, "grant_id")?,
        ) {
            Ok(witness) => Ok(Some(witness)),
            Err(error) if matches!(error.status, 403 | 409) => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub(crate) fn invalidate_working_integration(
        &self,
        node: &StoredNode,
        attempt: i64,
    ) -> Result<Value, Failure> {
        if attempt != 1 || !self.working_invalidation_schema()? {
            return Err(stale());
        }
        let input: Invalidation = self.parse()?;
        validate_id(&input.authorization_event_id)?;
        validate_id(&input.lease_event_id)?;
        let binding = self.working_binding(
            node,
            &input.workflow_digest,
            input.expected_revision,
            &input.idempotency_key,
        )?;
        self.integration_grant(node, Kind::Maintainer, &input.grant_id, &self.req.principal)?;
        if let Some(prior) = self.working_receipt(&node.id, &input.idempotency_key, false, NAME)? {
            return self.working_invalidation_receipt(&node.id, &prior["event_id"]);
        }
        let approval = self.exact_working_integration_approval(
            node,
            &input.authorization_event_id,
            &input.approval_digest,
        )?;
        let witness =
            self.working_invalidation_scope(node, &binding, &approval, &input.grant_id)?;
        let authorized = decode(&approval, "receipt")?;
        let old_pull = &authorized["pull_request"];
        let pull = &input.pull_request;
        let observed = json!(pull);
        if !github_commit_id(&pull.head) || pull.head == "0".repeat(40) {
            return Err(Failure::bad_request("invalid integration head observation"));
        }
        if witness["lease_event_id"] != input.lease_event_id
            || witness["lease_generation"] != input.lease_generation
            || witness["expected_sequence"] != input.expected_sequence
            || pull.state != "open"
            || pull.merged
            || pull.draft
            || old_pull["head"] == pull.head
            || [
                "id",
                "number",
                "base_repository_id",
                "head_repository_id",
                "target_ref",
                "base",
            ]
            .iter()
            .any(|field| observed[field] != old_pull[field])
        {
            return Err(stale());
        }
        let lineage = self.claim_lineage(&input.grant_id)?;
        let event = WorkingEvent {
            name: NAME,
            from: ACTIVE,
            to: REWORK,
            role: MAINTAINER,
            lease_generation: None,
            artifact_event_id: Some(text(&approval, "artifact_event_id")?),
            authority_lineage: Some(&lineage),
            sequence: input.expected_sequence,
            request_id: &input.idempotency_key,
            grant: &input.grant_id,
        };
        self.select_working(
            &binding,
            &event,
            None,
            &[Evidence::ObservedIntegrationHeadChange],
            Facts {
                independent_maintainer: true,
                rework_available: true,
                ..Facts::new(true, true, false)
            },
        )?;
        let evidence_digest = digest_json(
            b"staged-working-integration-invalidation/v1\0",
            &json!({
                "task": node.id, "workflow_digest": binding.digest, "work_revision": binding.revision,
                "witness": witness, "pull_request": observed,
            }),
        );
        self.query(
            "INSERT INTO workflow_working_integration_invalidations
             (task_id, event_id, authorization_event_id, approval_digest, lease_event_id, lease_generation,
              expected_sequence, recorded_at, observation, evidence_digest)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            &[json!(node.id), json!(self.req.event_id), json!(input.authorization_event_id),
              json!(input.approval_digest), json!(input.lease_event_id), json!(input.lease_generation),
              json!(input.expected_sequence), json!(self.now_micros), json!(observed.to_string()), json!(evidence_digest)],
        )?;
        self.record_working(&binding, &event, false)?;
        self.working_invalidation_receipt(&node.id, &json!(self.req.event_id))
    }

    pub(crate) fn read_working_invalidation(
        &self,
        node: &StoredNode,
        attempt: i64,
        grant: &str,
        key: &str,
    ) -> Result<Value, Failure> {
        let missing = || Failure::new(404, "integration invalidation receipt does not exist");
        if attempt != 1 || !self.working_invalidation_schema()? {
            return Err(missing());
        }
        validate_id(key)?;
        self.integration_grant(node, Kind::Maintainer, grant, &self.req.principal)?;
        let event = self.query(
            "SELECT event_id FROM workflow_working_role_events
             WHERE task_id = ?1 AND actor = ?2 AND grant_id = ?3 AND request_id = ?4 AND transition = ?5",
            &[json!(node.id), json!(self.req.principal), json!(grant), json!(key), json!(INVALIDATE_HEAD)],
        )?.pop().ok_or_else(missing)?;
        self.working_invalidation_receipt(&node.id, &event["event_id"])
    }

    fn working_invalidation_receipt(&self, task: &str, event: &Value) -> Result<Value, Failure> {
        let mut row = self.query(
            "SELECT event.task_id AS task, 1 AS attempt, event.transition, event.digest AS workflow_digest,
                    event.work_revision, event.sequence, event.from_state, event.to_state, event.artifact_event_id,
                    event.actor, event.grant_id, event.event_id, event.request_id AS idempotency_key, event.recorded_at,
                    proof.authorization_event_id, proof.approval_digest, proof.lease_event_id, proof.lease_generation,
                    proof.evidence_digest, proof.observation AS pull_request,
                    json_extract(proof.observation, '$.number') AS pull_request_number,
                    json_extract(proof.observation, '$.head') AS observed_head,
                    json_extract(approval.receipt, '$.pull_request.head') AS old_head, rounds.round AS rework_round
             FROM workflow_working_integration_invalidations proof
             JOIN workflow_working_role_events event USING (task_id, event_id)
             JOIN workflow_working_rework_rounds rounds USING (task_id, event_id)
             JOIN workflow_working_integration_authorizations approval ON approval.event_id = proof.authorization_event_id
             WHERE proof.task_id = ?1 AND proof.event_id = ?2",
            &[json!(task), event.clone()],
        )?.pop().ok_or_else(Failure::internal)?;
        row["role"] = json!(MAINTAINER);
        row["pull_request"] = decode(&row, "pull_request")?;
        Ok(row)
    }
}
