use serde::Deserialize;
use serde_json::{Map, Value, json};
use tixology_workflow::{Evidence, Facts};

use crate::{
    Failure, Operation,
    forest::StoredNode,
    workflow_enrollment::EnrollmentBinding,
    workflow_integration_preview::{Kind, independent_of},
    workflow_integration_target::IntegrationTarget,
};

use super::{
    WorkingEvent,
    integration::{RECONCILED, ROLE, decode, text},
    stale,
};

const DONE: &str = "https://tixology.dev/workflows/reviewed-build#done";
const NAME: &str = "closeout";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Closeout {
    workflow_digest: String,
    expected_revision: i64,
    expected_sequence: u64,
    grant_id: String,
    idempotency_key: String,
    integration_event_id: String,
    approval_digest: String,
    lease_event_id: String,
    lease_generation: i64,
    merge_commit: String,
    reviewed_head: String,
    integration_target: IntegrationTarget,
}

fn closeout_fields(row: &Value) -> Result<Map<String, Value>, Failure> {
    let mut fields = Map::new();
    for name in [
        "integration_event_id",
        "approval_digest",
        "lease_event_id",
        "lease_generation",
        "merge_commit",
        "reviewed_head",
    ] {
        fields.insert(name.into(), row[name].clone());
    }
    fields.insert(
        "integration_target".into(),
        decode(row, "integration_target")?,
    );
    Ok(fields)
}

impl Operation<'_> {
    pub(crate) fn working_closeout_schema(&self) -> Result<bool, Failure> {
        Ok(!self
            .query(
                "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'workflow_working_closeouts'",
                &[],
            )?
            .is_empty())
    }

    pub(crate) fn working_closeout_enabled(&self, digest: &str) -> Result<bool, Failure> {
        Ok(self.working_closeout_schema()? && self.working_integration_enabled(digest)?)
    }

    pub(crate) fn working_closeout_designation_available(
        &self,
        task: &str,
        digest: &str,
        recipient: &str,
    ) -> Result<bool, Failure> {
        Ok(self.working_closeout_enabled(digest)?
            && !self
                .query(
                    "SELECT 1 FROM workflow_working_closeout_context
                 WHERE task_id = ?1 AND actor <> ?2 AND recorded_at <= ?3",
                    &[json!(task), json!(recipient), json!(self.now_micros)],
                )?
                .is_empty())
    }

    fn working_closeout_context(
        &self,
        binding: &EnrollmentBinding,
    ) -> Result<Option<Value>, Failure> {
        Ok(self
            .query(
                "SELECT context.*, authorization.technical_event_id FROM workflow_working_closeout_context context
                 JOIN workflow_working_integration_authorizations authorization
                   ON authorization.task_id = context.task_id AND authorization.event_id = context.authorization_event_id
                 WHERE context.task_id = ?1 AND context.work_revision = ?2 AND context.recorded_at <= ?3",
                &[
                    json!(binding.task),
                    json!(binding.revision),
                    json!(self.now_micros),
                ],
            )?
            .pop())
    }

    fn working_closeout_scope(
        &self,
        node: &StoredNode,
        binding: &EnrollmentBinding,
        grant: &str,
        context: &Value,
    ) -> Result<Value, Failure> {
        let lineage = self.claim_lineage(grant)?;
        independent_of(
            &self.req.principal,
            &lineage,
            text(context, "actor")?,
            Some(self.claim_lineage(text(context, "grant_id")?)?),
        )?;
        let authorization = self.exact_working_integration_approval(
            node,
            text(context, "authorization_event_id")?,
            text(context, "approval_digest")?,
        )?;
        let approved = self.working_authorized_context(node, binding, &authorization)?;
        self.require_task_approval_for_provider(
            node,
            binding,
            &authorization,
            Some(text(context, "reviewed_head")?),
        )?;
        self.require_independent_working_integrator(
            node,
            &lineage,
            &approved,
            Some(&authorization),
        )?;
        self.require_recovered_integrator(node, grant, &authorization)?;
        Ok(lineage)
    }

    pub(crate) fn close_working_workflow(
        &self,
        node: &StoredNode,
        attempt: i64,
    ) -> Result<Value, Failure> {
        let input: Closeout = self.parse()?;
        if attempt != 1 {
            return Err(stale());
        }
        let binding = self.working_binding(
            node,
            &input.workflow_digest,
            input.expected_revision,
            &input.idempotency_key,
        )?;
        let grant =
            self.integration_grant(node, Kind::Integrator, &input.grant_id, &self.req.principal)?;
        if let Some(receipt) =
            self.working_receipt(&node.id, &input.idempotency_key, false, NAME)?
        {
            return self.add_working_closeout_fields(receipt);
        }
        let context = self.working_closeout_context(&binding)?.ok_or_else(stale)?;
        if context["integration_event_id"] != input.integration_event_id
            || context["approval_digest"] != input.approval_digest
            || context["lease_event_id"] != input.lease_event_id
            || context["lease_generation"] != input.lease_generation
            || context["merge_commit"] != input.merge_commit
            || context["reviewed_head"] != input.reviewed_head
            || decode(&context, "integration_target")? != json!(input.integration_target)
        {
            return Err(stale());
        }
        self.enforce_lifecycle_outcome(&node.id, "fixed")?;
        self.require_lifecycle_review(&node.id, json!(["working", context["technical_event_id"]]))?;
        let lineage = self.working_closeout_scope(node, &binding, &grant.id, &context)?;
        let event = WorkingEvent {
            name: NAME,
            from: RECONCILED,
            to: DONE,
            role: ROLE,
            lease_generation: None,
            artifact_event_id: Some(text(&context, "artifact_event_id")?),
            authority_lineage: Some(&lineage),
            sequence: input.expected_sequence,
            request_id: &input.idempotency_key,
            grant: &grant.id,
        };
        self.select_working(
            &binding,
            &event,
            None,
            &[Evidence::VerifiedTaskCloseout],
            Facts {
                phase_ready: true,
                current_revision: true,
                independent_integrator: true,
                ..Facts::default()
            },
        )?;
        self.query(
            "INSERT INTO workflow_working_closeouts
             (task_id, event_id, integration_event_id, approval_digest, lease_event_id,
              lease_generation, merge_commit, reviewed_head, integration_target)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            &[
                json!(node.id),
                json!(self.req.event_id),
                context["integration_event_id"].clone(),
                context["approval_digest"].clone(),
                context["lease_event_id"].clone(),
                context["lease_generation"].clone(),
                context["merge_commit"].clone(),
                context["reviewed_head"].clone(),
                context["integration_target"].clone(),
            ],
        )?;
        self.add_working_closeout_fields(self.record_working(&binding, &event, false)?)
    }

    fn add_working_closeout_fields(&self, mut receipt: Value) -> Result<Value, Failure> {
        let row = self
            .query(
                "SELECT * FROM workflow_working_closeouts WHERE task_id = ?1 AND event_id = ?2",
                &[receipt["task_id"].clone(), receipt["event_id"].clone()],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        receipt
            .as_object_mut()
            .ok_or_else(Failure::internal)?
            .extend(closeout_fields(&row)?);
        Ok(receipt)
    }

    pub(super) fn working_closeout_step(
        &self,
        node: &StoredNode,
        binding: &EnrollmentBinding,
    ) -> Result<Option<Map<String, Value>>, Failure> {
        let Some(context) = self.working_closeout_context(binding)? else {
            return Ok(None);
        };
        for candidate in self.working_integrator_candidates(node)? {
            let grant = text(&candidate, "grant_id")?;
            match self
                .integration_grant(node, Kind::Integrator, grant, &self.req.principal)
                .and_then(|grant| self.working_closeout_scope(node, binding, &grant.id, &context))
            {
                Ok(_) => {
                    let mut fields = closeout_fields(&context)?;
                    fields.insert("grant_id".into(), json!(grant));
                    return Ok(Some(fields));
                }
                Err(error) if matches!(error.status, 403 | 409) => continue,
                Err(error) => return Err(error),
            }
        }
        Ok(None)
    }

    pub(crate) fn working_closeout_completion(
        &self,
        id: &str,
        revision: i64,
    ) -> Result<Option<Value>, Failure> {
        if !self.working_closeout_schema()? {
            return Ok(None);
        }
        Ok(self
            .query(
                "SELECT actor AS owner, completed_at, event_id AS closeout_event_id,
                        integration_event_id, merge_commit, 1 AS attempt
                 FROM workflow_working_closeout_completion
                 WHERE task_id = ?1 AND work_revision = ?2",
                &[json!(id), json!(revision)],
            )?
            .pop())
    }
}
