use serde::Deserialize;
use serde_json::{Value, json};
use tixology_workflow::{AdapterOperation, EventKind, Evidence, Facts};

use super::{
    CLOSEOUT_READY, INTEGRATOR, Kind, MICROS, check_independence, conflict, github_commit_id, hash,
    independent_of, key_conflict, query_i64, query_text, stale, stored_lineage,
};
use crate::{
    Failure, Operation,
    workflow_registry::{StagedProfile, closeout_preview_digest},
    workflow_role_preview::attempt_number,
};

pub(crate) const CLOSEOUT: &str =
    "https://tixology.dev/workflows/reviewed-build#closeout-transition";
const DONE: &str = "https://tixology.dev/workflows/reviewed-build#done";
const TABLE: &str = "workflow_attempt_closeout_receipts";
const PUBLIC_RECEIPT: &str = "task_id AS task, attempt, transition, digest AS workflow_digest,
    work_revision, from_state, to_state, role, integration_event AS integration_event_id,
    merge_commit, repository_id, target_ref, actor, grant_id, event_id, idempotency_key,
    evidence_digest, recorded_at";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Closeout {
    workflow_digest: String,
    expected_revision: i64,
    grant_id: String,
    integration_event_id: String,
    merge_commit: String,
    idempotency_key: String,
}

fn check_closeout_independence(
    actor: &str,
    lineage: &Value,
    context: &Value,
) -> Result<(), Failure> {
    check_independence(actor, lineage, context, None)?;
    independent_of(
        actor,
        lineage,
        query_text(context, "maintainer")?,
        Some(stored_lineage(context, "maintainer_lineage")?),
    )
}

impl Operation<'_> {
    fn closeout_context(&self, task: &str, digest: &str) -> Result<Option<Value>, Failure> {
        Ok(self.query(
            "SELECT * FROM workflow_current_closeout_context WHERE task_id = ?1 AND digest = ?2",
            &[json!(task), json!(digest)],
        )?.pop())
    }

    pub(crate) fn closeout_readiness(
        &self,
        task: &str,
        digest: &str,
    ) -> Result<Option<&'static str>, Failure> {
        if self.phase_child_forward_blocked(task, digest)? {
            return Ok(Some("prerequisite_blocked"));
        }
        let Some(context) = self.closeout_context(task, digest)? else {
            return Ok(Some("closeout_integration_evidence_required"));
        };
        if query_i64(&context, "integration_recorded_at")? > self.now_micros {
            return Ok(Some("closeout_integration_evidence_required"));
        }
        if !self.workflow_phase_ready(task)? {
            return Ok(Some("prerequisite_blocked"));
        }
        let node = self.load_node(task)?;
        let grants = self.query(
            "SELECT grant_id FROM workflow_integration_authority WHERE task_id = ?1 AND kind = 'integrator'",
            &[json!(task)],
        )?;
        for row in grants {
            let grant_id = query_text(&row, "grant_id")?;
            match self.integration_grant(&node, Kind::Integrator, grant_id, &self.req.principal) {
                Ok(_) => {}
                Err(failure) if failure.status == 403 => continue,
                Err(failure) => return Err(failure),
            }
            let lineage = self.claim_lineage(grant_id)?;
            match check_closeout_independence(&self.req.principal, &lineage, &context) {
                Ok(()) => return Ok(None),
                Err(failure) if failure.status == 403 => {}
                Err(failure) => return Err(failure),
            }
        }
        Ok(Some("scoped_workflow_closeout_required"))
    }

    pub(crate) fn add_closeout_readback(
        &self,
        task: &str,
        digest: &str,
        result: &mut Value,
    ) -> Result<(), Failure> {
        result["closeout_receipts"] = json!(self.query(
            &format!(
                "SELECT {PUBLIC_RECEIPT} FROM {TABLE}
             WHERE task_id = ?1 AND digest = ?2 ORDER BY attempt"
            ),
            &[json!(task), json!(digest)],
        )?);
        Ok(())
    }

    pub(crate) fn workflow_closeout_completion(
        &self,
        id: &str,
        revision: i64,
    ) -> Result<Option<Value>, Failure> {
        let Some(pin) = self.workflow_pin(id)? else {
            return Ok(None);
        };
        let digest = query_text(&pin, "digest")?;
        if StagedProfile::working(digest).is_some() {
            return self.working_closeout_completion(id, revision);
        }
        if !closeout_preview_digest(digest) {
            return Ok(None);
        }
        Ok(self.query(
            &format!("SELECT receipt.actor AS owner, receipt.recorded_at / {MICROS} AS completed_at,
                receipt.event_id AS closeout_event_id, receipt.integration_event AS integration_event_id,
                receipt.merge_commit, receipt.attempt
             FROM {TABLE} receipt JOIN workflow_attempt_pin_applications applied
                ON applied.task_id = receipt.task_id AND applied.attempt = receipt.attempt
               AND applied.event_id = receipt.event_id AND applied.transition = receipt.transition
             WHERE receipt.task_id = ?1 AND receipt.digest = ?2 AND receipt.work_revision = ?3"),
            &[json!(id), json!(digest), json!(revision)],
        )?.pop())
    }

    pub(crate) fn close_preview_workflow(
        &self,
        task: &str,
        attempt: &str,
    ) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        let attempt = attempt_number(attempt)?;
        if self.working_closeout_schema()?
            && let Some(digest) = self.working_integration_pin(task)?
        {
            let (node, _) = self.integration_node(task, Some(&digest))?;
            return self.close_working_workflow(&node, attempt);
        }
        let input: Closeout = self.parse()?;
        super::exact_input(
            &input.workflow_digest,
            input.expected_revision,
            &input.grant_id,
            &input.idempotency_key,
        )?;
        let digest = &input.workflow_digest;
        if !closeout_preview_digest(digest) {
            return Err(stale());
        }
        if input.integration_event_id.is_empty() || !github_commit_id(&input.merge_commit) {
            return Err(Failure::bad_request("invalid workflow closeout evidence"));
        }
        let (node, _) = self.integration_node(task, Some(digest))?;
        let grant = self.integration_grant(
            &node,
            Kind::Integrator,
            &input.grant_id,
            &self.req.principal,
        )?;
        let request = self.integration_request_hash(b"workflow-task-closeout-request/v1\0");
        if let Some(row) =
            self.prior_integration_operation(TABLE, &node, attempt, &grant, &input.idempotency_key)?
        {
            if row["request_digest"] != request {
                return Err(key_conflict());
            }
            return self.query(
                &format!("SELECT {PUBLIC_RECEIPT} FROM {TABLE} WHERE task_id = ?1 AND attempt = ?2 AND event_id = ?3"),
                &[json!(task), json!(attempt), row["event_id"].clone()],
            )?.pop().ok_or_else(Failure::internal);
        }
        self.require_phase_child_forward(task, digest)?;
        let context = self.closeout_context(task, digest)?.ok_or_else(stale)?;
        if context["attempt"] != attempt
            || context["work_revision"] != input.expected_revision
            || context["integration_event"] != input.integration_event_id
            || context["merge_commit"] != input.merge_commit
            || query_i64(&context, "integration_recorded_at")? > self.now_micros
        {
            return Err(stale());
        }
        self.enforce_lifecycle_outcome(task, "fixed")?;
        self.require_lifecycle_review(task, json!(["preview", context["technical_event"]]))?;
        let lineage = self.claim_lineage(&grant.id)?;
        check_closeout_independence(&self.req.principal, &lineage, &context)?;
        if !self.workflow_phase_ready(task)? {
            return Err(conflict("workflow phase or task prerequisite is blocked"));
        }
        let package = self.pinned_workflow_package(digest)?;
        let edge = package
            .evaluate(
                CLOSEOUT_READY,
                INTEGRATOR,
                "https://tixology.dev/workflows/reviewed-build#closeout",
                EventKind::Signed,
                Facts {
                    current_revision: true,
                    phase_ready: true,
                    independent_integrator: true,
                    ..Facts::default()
                },
                &[Evidence::VerifiedTaskCloseout].into(),
            )
            .map_err(|_| stale())?;
        if edge.id() != CLOSEOUT
            || edge.next_state() != DONE
            || edge.operation() != Some(AdapterOperation::Closeout)
        {
            return Err(Failure::internal());
        }
        let proof = json!({
            "integration_event_id": context["integration_event"], "merge_commit": context["merge_commit"],
            "repository_id": context["repository_id"], "target_ref": context["target_ref"],
            "integration_recorded_at": context["integration_recorded_at"],
        });
        let evidence = hash(
            b"workflow-task-closeout-evidence/v1\0",
            proof.to_string().as_bytes(),
        );
        self.query(
            &format!("INSERT INTO {TABLE}
                (task_id,attempt,transition,digest,work_revision,from_state,to_state,role,integration_event,
                 merge_commit,repository_id,target_ref,actor,grant_id,authority_lineage,event_id,
                 idempotency_key,request_digest,evidence_digest,recorded_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20)
             RETURNING {PUBLIC_RECEIPT}"),
            &[json!(task), json!(attempt), json!(CLOSEOUT), json!(digest),
              json!(input.expected_revision), json!(CLOSEOUT_READY), json!(DONE), json!(INTEGRATOR),
              json!(input.integration_event_id), json!(input.merge_commit), context["repository_id"].clone(),
              context["target_ref"].clone(), json!(self.req.principal), json!(grant.id), json!(lineage.to_string()),
              json!(self.req.event_id), json!(input.idempotency_key), json!(request), json!(evidence), json!(self.now_micros)],
        )?.pop().ok_or_else(Failure::internal)
    }
}
