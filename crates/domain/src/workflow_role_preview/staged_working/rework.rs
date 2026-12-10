use serde::Deserialize;
use serde_json::{Value, json};
use tixology_workflow::{Evidence, Facts};

use crate::{
    Failure, Operation,
    authority::Grant,
    forest::StoredNode,
    validate_id,
    workflow_enrollment::EnrollmentBinding,
    workflow_registry::LIFECYCLE_WORKING_DIGEST,
    workflow_rework_preview::{ReworkBasis, ReworkKind, present},
};

use super::{BUILDER, NS, STAGED_INVALIDATING_ROLE, WorkingEvent, stale};

const REWORK_STATE: &str = "https://tixology.dev/workflows/reviewed-build#rework-enrollment";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkingEnrollment {
    workflow_digest: String,
    expected_state: String,
    expected_revision: i64,
    expected_sequence: u64,
    expected_binding_generation: i64,
    #[serde(default, deserialize_with = "present")]
    rejected_attempt: Option<i64>,
    #[serde(default, deserialize_with = "present")]
    rejection_event_id: Option<String>,
    #[serde(default, deserialize_with = "present")]
    invalidated_attempt: Option<i64>,
    #[serde(default, deserialize_with = "present")]
    invalidation_event_id: Option<String>,
    enrollment_grant_id: String,
    idempotency_key: String,
}

impl Operation<'_> {
    pub(crate) fn enroll_workflow_attempt(
        &self,
        task: &str,
        attempt: i64,
    ) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        let node = self.preview_read_node(task)?;
        if self
            .workflow_pin(task)?
            .is_some_and(|pin| pin["digest"] == LIFECYCLE_WORKING_DIGEST)
        {
            return self.enroll_working_replacement(&node, attempt);
        }
        self.enroll_rework_preview(task, attempt)
    }

    fn enroll_working_replacement(
        &self,
        node: &StoredNode,
        attempt: i64,
    ) -> Result<Value, Failure> {
        let input: WorkingEnrollment = self.parse()?;
        validate_id(&input.enrollment_grant_id)?;
        let basis = ReworkBasis::resolve(
            (input.rejected_attempt, input.rejection_event_id.as_deref()),
            (
                input.invalidated_attempt,
                input.invalidation_event_id.as_deref(),
            ),
            &input.workflow_digest,
        )?;
        validate_id(basis.event)?;
        if attempt != 1
            || input.expected_state != REWORK_STATE
            || !(1..=7).contains(&basis.prior_attempt)
            || input.expected_binding_generation < 1
        {
            return Err(stale());
        }
        let binding = self.working_binding(
            node,
            &input.workflow_digest,
            input.expected_revision,
            &input.idempotency_key,
        )?;
        if !self.working_rework_schema()? {
            return Err(stale());
        }
        let grant = self.enrollment_grant(&binding, node, &input.enrollment_grant_id)?;
        if let Some(prior) =
            self.working_receipt(&node.id, &input.idempotency_key, false, "enroll-rework")?
        {
            return Ok(input.receipt(prior, basis));
        }

        let scope = self
            .current_working_replacement(&binding)?
            .ok_or_else(stale)?;
        if scope["generation"] != input.expected_binding_generation
            || scope["round"] != basis.prior_attempt
            || scope["grant_id"] != grant.id
            || scope["recorded_at"]
                .as_i64()
                .is_none_or(|at| at > self.now_micros)
            || scope["event_id"] != basis.event
            || (scope["role"] == STAGED_INVALIDATING_ROLE)
                != (basis.kind == ReworkKind::ChangedHead)
            || scope["sequence"]
                .as_u64()
                .and_then(|seq| seq.checked_add(1))
                != Some(input.expected_sequence)
        {
            return Err(stale());
        }
        self.authorize_working_replacement(node, &binding, &scope, &grant)?;
        let to = format!("{NS}ready");
        let event = WorkingEvent {
            name: "enroll-rework",
            from: REWORK_STATE,
            to: &to,
            role: BUILDER,
            lease_generation: None,
            artifact_event_id: None,
            authority_lineage: None,
            sequence: input.expected_sequence,
            request_id: &input.idempotency_key,
            grant: &input.enrollment_grant_id,
        };
        self.select_working(
            &binding,
            &event,
            None,
            &[Evidence::WorktreeEnrollment, Evidence::ReworkBasis],
            Facts {
                rework_available: true,
                ..Facts::new(true, true, false)
            },
        )?;
        self.query(
            "INSERT INTO workflow_working_rework_enrollments
             (task_id, round, generation, digest, work_revision, builder, grant_id, event_id, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            &[json!(node.id), json!(basis.prior_attempt), json!(input.expected_binding_generation),
              json!(binding.digest), json!(binding.revision), json!(self.req.principal),
              json!(input.enrollment_grant_id), json!(self.req.event_id), json!(self.now_micros)],
        )?;
        Ok(input.receipt(self.record_working(&binding, &event, false)?, basis))
    }

    pub(super) fn current_working_replacement(
        &self,
        binding: &EnrollmentBinding,
    ) -> Result<Option<Value>, Failure> {
        Ok(self.query(
            "SELECT scope.generation, scope.grant_id, scope.issuer, scope.builder, scope.recorded_at,
                    rejection.event_id, rejection.sequence, rejection.round,
                    rejection.artifact_event_id, rejection.role, review.findings
             FROM workflow_working_rework_rounds rejection
             LEFT JOIN workflow_working_reviews review ON review.task_id = rejection.task_id
               AND review.event_id = rejection.event_id
             JOIN workflow_working_rework_bindings scope ON scope.task_id = rejection.task_id
               AND scope.round = rejection.round AND scope.rejection_event_id = rejection.event_id
               AND scope.artifact_event_id = rejection.artifact_event_id AND scope.origin_role = rejection.role
               AND scope.digest = rejection.digest AND scope.work_revision = rejection.work_revision
             WHERE rejection.task_id = ?1 AND rejection.digest = ?2 AND rejection.work_revision = ?3
               AND rejection.recorded_at <= ?4
               AND rejection.sequence = (SELECT MAX(sequence) FROM workflow_working_role_events WHERE task_id = ?1)
             ORDER BY scope.generation DESC LIMIT 1",
            &[json!(binding.task), json!(binding.digest), json!(binding.revision), json!(self.now_micros)],
        )?.pop())
    }

    pub(super) fn authorize_working_replacement(
        &self,
        node: &StoredNode,
        binding: &EnrollmentBinding,
        scope: &Value,
        grant: &Grant,
    ) -> Result<(), Failure> {
        if scope["issuer"] != grant.issuer || scope["builder"] != self.req.principal {
            return Err(Failure::forbidden());
        }
        let (pin, phase) = self.enrollment_review(binding, node, &self.req.principal)?;
        if pin["state"] != REWORK_STATE || phase["digest"] != binding.digest {
            return Err(stale());
        }
        self.enrollment_lineage(&phase, grant)?;
        Ok(())
    }

    pub(super) fn working_rework_schema(&self) -> Result<bool, Failure> {
        // A qualified 0.5 pin can predate the replacement enrollment migration.
        Ok(!self.query(
            "SELECT 1 FROM sqlite_schema WHERE type = 'view' AND name = 'workflow_working_current_enrollments'",
            &[],
        )?.is_empty())
    }
}

impl WorkingEnrollment {
    fn receipt(&self, mut receipt: Value, basis: ReworkBasis<'_>) -> Value {
        receipt["attempt"] = json!(1);
        receipt["role"] = json!(BUILDER);
        match basis.kind {
            ReworkKind::ReviewRejection => {
                receipt["rejected_attempt"] = json!(basis.prior_attempt);
                receipt["rejection_event_id"] = json!(basis.event);
            }
            ReworkKind::ChangedHead => {
                receipt["invalidated_attempt"] = json!(basis.prior_attempt);
                receipt["invalidation_event_id"] = json!(basis.event);
            }
        }
        receipt["binding_generation"] = json!(self.expected_binding_generation);
        receipt
    }
}
