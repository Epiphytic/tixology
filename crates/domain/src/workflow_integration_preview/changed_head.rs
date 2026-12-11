use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tixology_workflow::{AdapterOperation, EventKind, Evidence, Facts};

use super::{
    INTEGRATION_READY, Kind, check_independence, conflict, github_commit_id, hash, independent_of,
    key_conflict, query_i64, query_text, stale, stored_lineage,
};
use crate::{
    Failure, Operation, workflow_integration_target::decimal_id,
    workflow_registry::changed_head_preview_digest, workflow_role_preview::attempt_number,
};

pub(crate) const INVALIDATE_HEAD: &str =
    "https://tixology.dev/workflows/reviewed-build#invalidate-integration-head-transition";
const MAINTAINER: &str = "https://tixology.dev/workflows/reviewed-build#maintainer";
const REWORK: &str = "https://tixology.dev/workflows/reviewed-build#rework-enrollment";
const TABLE: &str = "workflow_attempt_changed_head_receipts";
const PUBLIC_RECEIPT: &str = "task_id AS task, attempt, transition, digest AS workflow_digest,
    work_revision, from_state, to_state, role, authorization_event AS authorization_event_id,
    repository_id, target_ref, pull_request_id, pull_request_number, expected_base AS base,
    expected_head AS old_head, observed_head, actor, grant_id, event_id, idempotency_key,
    evidence_digest, recorded_at";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OpenPullObservation {
    pub(crate) id: String,
    pub(crate) number: String,
    pub(crate) base_repository_id: String,
    pub(crate) head_repository_id: String,
    pub(crate) target_ref: String,
    pub(crate) base: String,
    pub(crate) head: String,
    pub(crate) state: String,
    pub(crate) merged: bool,
    pub(crate) draft: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InvalidateHead {
    workflow_digest: String,
    expected_revision: i64,
    grant_id: String,
    authorization_event_id: String,
    idempotency_key: String,
    pull_request: OpenPullObservation,
}

impl Operation<'_> {
    fn invalidation_independence(
        &self,
        actor: &str,
        lineage: &Value,
        context: &Value,
    ) -> Result<(), Failure> {
        check_independence(actor, lineage, context, None)?;
        for prior in self.query(
            "SELECT DISTINCT actor, authority_lineage FROM workflow_attempt_integration_claims
             WHERE task_id = ?1 AND attempt = ?2 AND authorization_event = ?3",
            &[
                context["task_id"].clone(),
                context["attempt"].clone(),
                context["authorization_event"].clone(),
            ],
        )? {
            independent_of(
                actor,
                lineage,
                query_text(&prior, "actor")?,
                Some(stored_lineage(&prior, "authority_lineage")?),
            )?;
        }
        Ok(())
    }

    fn changed_head_context(&self, task: &str, digest: &str) -> Result<Option<Value>, Failure> {
        Ok(self.query(
            "SELECT * FROM workflow_current_changed_head_context WHERE task_id = ?1 AND digest = ?2",
            &[json!(task), json!(digest)],
        )?.pop())
    }

    pub(crate) fn changed_head_readiness(
        &self,
        task: &str,
        digest: &str,
    ) -> Result<Option<&'static str>, Failure> {
        let Some(context) = self.changed_head_context(task, digest)? else {
            return Ok(Some("integration_authorization_required"));
        };
        if query_i64(&context, "attempt")? >= 8 {
            return Ok(Some("attempt_limit_reached"));
        }
        let node = self.load_node(task)?;
        let grants = self.query(
            "SELECT grant_id FROM workflow_integration_authority
             WHERE task_id = ?1 AND kind = 'maintainer' AND recorded_at <= ?2",
            &[json!(task), json!(self.now_micros)],
        )?;
        for row in grants {
            let grant = query_text(&row, "grant_id")?;
            match self.integration_grant(&node, Kind::Maintainer, grant, &self.req.principal) {
                Ok(_) => {}
                Err(failure) if failure.status == 403 => continue,
                Err(failure) => return Err(failure),
            }
            match self.invalidation_independence(
                &self.req.principal,
                &self.claim_lineage(grant)?,
                &context,
            ) {
                Ok(()) => return Ok(None),
                Err(failure) if failure.status == 403 => {}
                Err(failure) => return Err(failure),
            }
        }
        Ok(Some("scoped_workflow_invalidation_required"))
    }

    pub(crate) fn add_invalidation_readback(
        &self,
        task: &str,
        digest: &str,
        result: &mut Value,
    ) -> Result<(), Failure> {
        result["integration_invalidations"] = json!(self.query(
            &format!(
                "SELECT {PUBLIC_RECEIPT} FROM {TABLE}
                      WHERE task_id = ?1 AND digest = ?2 ORDER BY attempt"
            ),
            &[json!(task), json!(digest)],
        )?);
        Ok(())
    }

    fn invalidation_receipt(
        &self,
        task: &str,
        attempt: i64,
        event: &Value,
    ) -> Result<Value, Failure> {
        self.query(
            &format!(
                "SELECT {PUBLIC_RECEIPT} FROM {TABLE}
                       WHERE task_id = ?1 AND attempt = ?2 AND event_id = ?3"
            ),
            &[json!(task), json!(attempt), event.clone()],
        )?
        .pop()
        .ok_or_else(Failure::internal)
    }

    pub(crate) fn read_invalidation_receipt(
        &self,
        task: &str,
        attempt: &str,
        grant: &str,
        key: &str,
    ) -> Result<Value, Failure> {
        let attempt = attempt_number(attempt)?;
        let (node, digest) = self.integration_node(task, None)?;
        if self.working_integration_enabled(&digest)? {
            return self.read_working_invalidation(&node, attempt, grant, key);
        }
        if !changed_head_preview_digest(&digest) {
            return Err(stale());
        }
        let grant = self.integration_grant(&node, Kind::Maintainer, grant, &self.req.principal)?;
        let receipt = self
            .prior_integration_operation(TABLE, &node, attempt, &grant, key)?
            .ok_or_else(|| Failure::new(404, "integration invalidation receipt does not exist"))?;
        self.invalidation_receipt(task, attempt, &receipt["event_id"])
    }

    pub(crate) fn invalidate_workflow_integration_head(
        &self,
        task: &str,
        attempt: &str,
    ) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        let attempt = attempt_number(attempt)?;
        if let Some(digest) = self.working_integration_pin(task)? {
            let (node, _) = self.integration_node(task, Some(&digest))?;
            return self.invalidate_working_integration(&node, attempt);
        }
        let input: InvalidateHead = self.parse()?;
        super::exact_input(
            &input.workflow_digest,
            input.expected_revision,
            &input.grant_id,
            &input.idempotency_key,
        )?;
        let digest = &input.workflow_digest;
        if !changed_head_preview_digest(digest) {
            return Err(stale());
        }
        let pull = &input.pull_request;
        if input.authorization_event_id.is_empty()
            || !decimal_id(&pull.id)
            || !decimal_id(&pull.number)
            || !decimal_id(&pull.base_repository_id)
            || !decimal_id(&pull.head_repository_id)
            || !github_commit_id(&pull.base)
            || !github_commit_id(&pull.head)
            || pull.head == "0000000000000000000000000000000000000000"
        {
            return Err(Failure::bad_request("invalid integration head observation"));
        }

        let (node, _) = self.integration_node(task, Some(digest))?;
        let grant = self.integration_grant(
            &node,
            Kind::Maintainer,
            &input.grant_id,
            &self.req.principal,
        )?;
        let request =
            self.integration_request_hash(b"workflow-invalidate-integration-head-request/v1\0");
        if let Some(row) =
            self.prior_integration_operation(TABLE, &node, attempt, &grant, &input.idempotency_key)?
        {
            if row["request_digest"] != request {
                return Err(key_conflict());
            }
            return self.invalidation_receipt(task, attempt, &row["event_id"]);
        }
        if attempt >= 8 {
            return Err(conflict("workflow attempt limit reached"));
        }
        let context = self.changed_head_context(task, digest)?.ok_or_else(stale)?;
        if context["attempt"] != attempt
            || context["work_revision"] != input.expected_revision
            || context["authorization_event"] != input.authorization_event_id
            || query_i64(&context, "authorized_at")? > self.now_micros
            || context["integration_claim_recorded_at"]
                .as_i64()
                .is_some_and(|at| at > self.now_micros)
        {
            return Err(stale());
        }
        if pull.state != "open"
            || pull.merged
            || pull.draft
            || context["pull_request_id"] != pull.id
            || context["pull_request_number"] != pull.number
            || context["repository_id"] != pull.base_repository_id
            || context["repository_id"] != pull.head_repository_id
            || context["target_ref"] != pull.target_ref
            || context["base"] != pull.base
            || context["head"] == pull.head
        {
            return Err(conflict(
                "observation requires a changed head on the exact authorized open pull request",
            ));
        }
        let lineage = self.claim_lineage(&grant.id)?;
        self.invalidation_independence(&self.req.principal, &lineage, &context)?;
        if self
            .query(
                "SELECT 1 AS designated FROM workflow_integration_authority
             WHERE task_id = ?1 AND grant_id = ?2 AND kind = 'maintainer' AND recorded_at <= ?3",
                &[json!(task), json!(grant.id), json!(self.now_micros)],
            )?
            .is_empty()
        {
            return Err(stale());
        }

        let package = self.pinned_workflow_package(digest)?;
        let edge = package
            .evaluate(
                INTEGRATION_READY,
                MAINTAINER,
                "https://tixology.dev/workflows/reviewed-build#integration-head-changed",
                EventKind::Signed,
                Facts {
                    current_revision: true,
                    independent_maintainer: true,
                    rework_available: true,
                    ..Facts::default()
                },
                &[Evidence::ObservedIntegrationHeadChange].into(),
            )
            .map_err(|_| stale())?;
        if edge.id() != INVALIDATE_HEAD
            || edge.next_state() != REWORK
            || edge.operation() != Some(AdapterOperation::InvalidateIntegrationHead)
        {
            return Err(Failure::internal());
        }

        let proof = json!({
            "authorization_event_id": context["authorization_event"], "old_head": context["head"],
            "pull_request": pull,
        });
        let evidence = hash(
            b"workflow-invalidate-integration-head-evidence/v1\0",
            proof.to_string().as_bytes(),
        );
        self.query(
            &format!("INSERT INTO {TABLE}
                 (task_id,attempt,transition,digest,work_revision,from_state,to_state,role,
                  authorization_event,repository_id,target_ref,base_repository_id,head_repository_id,
                  pull_request_id,pull_request_number,pull_state,pull_merged,pull_draft,expected_base,
                  expected_head,observed_base,observed_head,actor,grant_id,authority_lineage,
                  event_id,idempotency_key,request_digest,evidence_digest,recorded_at)
              VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,
                      ?16,?17,?18,?19,?20,?21,?22,?23,?24,?25,?26,?27,?28,?29,?30)
              RETURNING {PUBLIC_RECEIPT}"),
            &[json!(task), json!(attempt), json!(INVALIDATE_HEAD), json!(digest),
              json!(input.expected_revision), json!(INTEGRATION_READY), json!(REWORK), json!(MAINTAINER),
              json!(input.authorization_event_id), context["repository_id"].clone(), json!(pull.target_ref),
              json!(pull.base_repository_id), json!(pull.head_repository_id), json!(pull.id),
              json!(pull.number), json!(pull.state), json!(i64::from(pull.merged)), json!(i64::from(pull.draft)),
              context["base"].clone(), context["head"].clone(), json!(pull.base), json!(pull.head),
              json!(self.req.principal), json!(grant.id), json!(lineage.to_string()), json!(self.req.event_id),
              json!(input.idempotency_key), json!(request), json!(evidence), json!(self.now_micros)],
        )?.pop().ok_or_else(Failure::internal)
    }
}
