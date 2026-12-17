use serde::Deserialize;
use serde_json::{Value, json};
use tixology_workflow::{Evidence, Facts};

use super::{NS, WorkingEvent, WorkingLease, conflict, key_conflict, stale};
use crate::{
    Failure, Operation,
    forest::{StoredNode, not_found},
    validate_id,
    workflow_enrollment::EnrollmentBinding,
    workflow_events::digest_json,
    workflow_integration_preview::{
        IntegrationProof, Kind, PullRequest, check_independence, github_commit_id, independent_of,
    },
    workflow_integration_target::{IntegrationTarget, decimal_id},
    workflow_registry::StagedProfile,
    workflow_rework_preview::present,
};

pub(super) const ROLE: &str = "https://tixology.dev/workflows/reviewed-build#integrator";
pub(super) const READY: &str = "https://tixology.dev/workflows/reviewed-build#ready-to-push";
pub(super) const ACTIVE: &str = "https://tixology.dev/workflows/reviewed-build#integrating";
pub(super) const RECONCILED: &str = "https://tixology.dev/workflows/reviewed-build#closeout-ready";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Authorization {
    workflow_digest: String,
    expected_revision: i64,
    grant_id: String,
    idempotency_key: String,
    artifact_event_id: String,
    ontology_event_id: String,
    technical_event_id: String,
    integration_target: IntegrationTarget,
    pull_request: PullRequest,
    #[serde(default, deserialize_with = "present")]
    task_approval_event_id: Option<String>,
    #[serde(default, deserialize_with = "present")]
    task_approval_digest: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Claim {
    worker_selection: Option<tixology::execution_capabilities::WorkerSelection>,
    workflow_digest: String,
    expected_revision: i64,
    expected_sequence: u64,
    grant_id: String,
    idempotency_key: String,
    authorization_event_id: String,
    approval_digest: String,
    expected_generation: i64,
    lease_seconds: i64,
    #[serde(default, deserialize_with = "present")]
    provider_observation: Option<ClaimObservation>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimObservation {
    observed_at: i64,
    observation: super::integrator_recovery::ProviderObservation,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reconciliation {
    workflow_digest: String,
    expected_revision: i64,
    expected_sequence: u64,
    grant_id: String,
    idempotency_key: String,
    authorization_event_id: String,
    approval_digest: String,
    lease_generation: i64,
    lease_event_id: String,
    proof: IntegrationProof,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Investigation {
    workflow_digest: String,
    expected_revision: i64,
    expected_sequence: u64,
    grant_id: String,
    idempotency_key: String,
    authorization_event_id: String,
    approval_digest: String,
    reason: String,
    evidence_digest: String,
}

const INVESTIGATION_FIELDS: &str =
    "task_id, authorization_event_id, approval_digest, work_revision, expected_sequence, actor, grant_id,
     request_id AS idempotency_key, reason, evidence_digest, event_id, recorded_at";

pub(super) fn text<'a>(row: &'a Value, field: &str) -> Result<&'a str, Failure> {
    row[field].as_str().ok_or_else(Failure::internal)
}

pub(super) fn decode(row: &Value, field: &str) -> Result<Value, Failure> {
    serde_json::from_str(text(row, field)?).map_err(|_| Failure::internal())
}

impl Operation<'_> {
    pub(super) fn integration_investigation_schema(&self) -> Result<bool, Failure> {
        Ok(!self.query(
            "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'workflow_working_integration_investigations'",
            &[],
        )?.is_empty())
    }

    fn working_integration_schema(&self) -> Result<bool, Failure> {
        Ok(!self.query(
            "SELECT 1 FROM sqlite_schema WHERE type = 'trigger' AND name = 'workflow_working_integration_event_guard'",
            &[],
        )?.is_empty())
    }

    pub(crate) fn working_integration_enabled(&self, digest: &str) -> Result<bool, Failure> {
        Ok(StagedProfile::working(digest).is_some()
            && self.working_integration_schema()?
            && self.qualified_staged_profile(digest)?.is_some())
    }

    pub(crate) fn working_integration_pin(&self, task: &str) -> Result<Option<String>, Failure> {
        let Some(digest) = self.staged_working_pin(task)? else {
            return Ok(None);
        };
        Ok(self.working_integration_enabled(&digest)?.then_some(digest))
    }

    fn working_integration_context(
        &self,
        node: &StoredNode,
        binding: &EnrollmentBinding,
    ) -> Result<Value, Failure> {
        if self.work_state(&node.id)?.is_none_or(|work| {
            work.effective_revision != binding.revision || work.pending_revision.is_some()
        }) || !self.workflow_phase_ready(&node.id)?
        {
            return Err(stale());
        }
        let artifact = self.working_dispatch_artifact(binding)?.ok_or_else(stale)?;
        let mut row = self.query(
            "SELECT pin.state, pin.enrollment_issuer, intake.actor AS intake_actor,
                    intake.authority_lineage AS intake_lineage, dispatch.actor AS dispatcher,
                    dispatch.authority_lineage AS dispatch_lineage,
                    ontology.actor AS ontology_actor, ontology.authority_lineage AS ontology_lineage,
                    technical.actor AS technical_actor, technical.authority_lineage AS technical_lineage,
                    ontology.event_id AS ontology_event_id, technical.event_id AS technical_event_id
             FROM task_workflow_pins pin
             JOIN nodes node ON node.id = pin.task_id AND node.task_open = 1
             JOIN workflow_transition_receipts intake ON intake.task_id = pin.task_id AND intake.digest = pin.digest
                 AND intake.work_revision = ?2 AND intake.transition = ?4
             JOIN workflow_working_role_events dispatch ON dispatch.task_id = pin.task_id
                 AND dispatch.artifact_event_id = ?3 AND dispatch.transition = ?5
             JOIN workflow_working_role_events approved ON approved.task_id = pin.task_id
                 AND approved.artifact_event_id = ?3 AND approved.transition = ?6
             JOIN workflow_working_reviews technical ON technical.task_id = approved.task_id
                 AND technical.event_id = approved.event_id
             JOIN workflow_working_reviews ontology ON ontology.task_id = technical.task_id
                 AND ontology.event_id = technical.ontology_event_id
             WHERE pin.task_id = ?1
             ORDER BY approved.sequence DESC LIMIT 1",
            &[json!(node.id), json!(binding.revision), artifact["event_id"].clone(),
              json!(super::working_intake_transition(binding)?), json!(format!("{NS}dispatch-artifact-transition")),
              json!(format!("{NS}{}-transition", super::reviews::Stage::Technical.approval_edge(&binding.digest).0))],
        )?.pop().ok_or_else(stale)?;
        for (output, input) in [
            ("artifact_event_id", "event_id"),
            ("builder", "actor"),
            ("builder_lineage", "authority_lineage"),
            ("acceptance_actor", "acceptance_actor"),
            ("base", "base"),
            ("head", "head"),
            ("sha256", "sha256"),
        ] {
            row[output] = artifact[input].clone();
        }
        Ok(row)
    }

    fn working_integration_approval_by_request(
        &self,
        task: &str,
        key: &str,
    ) -> Result<Option<Value>, Failure> {
        Ok(self
            .query(
                "SELECT * FROM workflow_working_integration_authorizations
             WHERE task_id = ?1 AND actor = ?2 AND request_id = ?3",
                &[json!(task), json!(self.req.principal), json!(key)],
            )?
            .pop())
    }

    pub(super) fn live_working_integration_approval(
        &self,
        binding: &EnrollmentBinding,
    ) -> Result<Option<Value>, Failure> {
        Ok(self.query(
            "SELECT approval.* FROM workflow_working_live_integration_authorizations approval
             WHERE approval.task_id = ?1 AND approval.work_revision = ?2
               AND approval.artifact_event_id = (
                   SELECT event_id FROM workflow_working_role_events WHERE task_id = ?1 AND transition = ?3
                   ORDER BY sequence DESC LIMIT 1
               )",
            &[json!(binding.task), json!(binding.revision), json!(format!("{NS}submit-transition"))],
        )?.pop())
    }

    pub(super) fn require_independent_working_integrator(
        &self,
        node: &StoredNode,
        lineage: &Value,
        context: &Value,
        authorization: Option<&Value>,
    ) -> Result<(), Failure> {
        check_independence(&self.req.principal, lineage, context, authorization)?;
        if !self.query(
            "SELECT 1 FROM workflow_working_role_leases WHERE task_id = ?1 AND role = ?2 AND holder = ?3 LIMIT 1",
            &[json!(node.id), json!(super::BUILDER), json!(self.req.principal)],
        )?.is_empty() {
            return Err(Failure::forbidden());
        }
        Ok(())
    }

    pub(super) fn require_independent_working_maintainer(
        &self,
        node: &StoredNode,
        lineage: &Value,
        context: &Value,
    ) -> Result<(), Failure> {
        self.require_independent_working_integrator(node, lineage, context, None)?;
        for prior in self.query(
            "SELECT DISTINCT holder, grant_id FROM workflow_working_role_leases WHERE task_id = ?1 AND role = ?2",
            &[json!(node.id), json!(ROLE)],
        )? {
            // A historical lease keeps its grant even when it is revoked.
            independent_of(
                &self.req.principal,
                lineage,
                text(&prior, "holder")?,
                Some(self.claim_lineage(text(&prior, "grant_id")?)?),
            )?;
        }
        Ok(())
    }

    fn working_integration_scope(
        &self,
        node: &StoredNode,
        binding: &EnrollmentBinding,
        grant: &str,
        authorization: &Value,
    ) -> Result<Value, Failure> {
        let context = self.working_authorized_context(node, binding, authorization)?;
        self.check_live_authorization(node, authorization)?;
        let lineage = self.claim_lineage(grant)?;
        self.verify_task_approval(node, binding, authorization, None, Some(&lineage))?;
        self.require_independent_working_integrator(node, &lineage, &context, Some(authorization))?;
        Ok(context)
    }

    pub(super) fn working_authorized_context(
        &self,
        node: &StoredNode,
        binding: &EnrollmentBinding,
        authorization: &Value,
    ) -> Result<Value, Failure> {
        let context = self.working_integration_context(node, binding)?;
        if authorization["work_revision"] != binding.revision
            || [
                "artifact_event_id",
                "ontology_event_id",
                "technical_event_id",
            ]
            .iter()
            .any(|field| context[field] != authorization[field])
        {
            return Err(stale());
        }
        Ok(context)
    }

    pub(crate) fn authorize_working_integration(
        &self,
        node: &StoredNode,
        attempt: i64,
    ) -> Result<Value, Failure> {
        let input: Authorization = self.parse()?;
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
            self.integration_grant(node, Kind::Maintainer, &input.grant_id, &self.req.principal)?;
        let gated = self.task_approval_required(&binding.digest)?;
        match (
            &input.task_approval_event_id,
            &input.task_approval_digest,
            gated,
        ) {
            (Some(_), Some(_), true) | (None, None, false) => {}
            (_, _, true) => return Err(stale()),
            (_, _, false) => {
                return Err(Failure::bad_request("unexpected task approval reference"));
            }
        }
        if let Some(prior) =
            self.working_integration_approval_by_request(&node.id, &input.idempotency_key)?
        {
            if prior["request_digest"] != self.body_fingerprint() {
                return Err(key_conflict());
            }
            self.check_live_authorization(node, &prior)?;
            return decode(&prior, "receipt");
        }
        self.require_unused_working_request(&node.id, &input.idempotency_key)?;
        let context = self.working_integration_context(node, &binding)?;
        if !self.query(
            "SELECT 1 FROM workflow_working_integration_authorizations WHERE task_id = ?1 AND artifact_event_id = ?2",
            &[json!(node.id), json!(input.artifact_event_id)],
        )?.is_empty() {
            return Err(stale());
        }
        let pr = &input.pull_request;
        let target = &input.integration_target;
        target.validate()?;
        if pr.state != "open"
            || !decimal_id(&pr.id)
            || !decimal_id(&pr.number)
            || !github_commit_id(&pr.base)
            || !github_commit_id(&pr.head)
        {
            return Err(Failure::bad_request(
                "invalid open GitHub pull request evidence",
            ));
        }
        if context["state"] != READY
            || context["artifact_event_id"] != input.artifact_event_id
            || context["ontology_event_id"] != input.ontology_event_id
            || context["technical_event_id"] != input.technical_event_id
            || context["base"] != pr.base
            || context["head"] != pr.head
            || target.repository_id != pr.base_repository_id
            || target.repository_id != pr.head_repository_id
            || target.target_ref != pr.target_ref
        {
            return Err(conflict(
                "GitHub pull request differs from the authorized reviewed change",
            ));
        }
        let lineage = self.claim_lineage(&grant.id)?;
        self.require_independent_working_maintainer(node, &lineage, &context)?;
        let mut receipt = json!({
            "task": node.id, "attempt": attempt, "workflow_digest": binding.digest,
            "work_revision": binding.revision, "actor": self.req.principal, "grant_id": grant.id,
            "idempotency_key": input.idempotency_key, "event_id": self.req.event_id,
            "recorded_at": self.now_micros, "artifact_event_id": input.artifact_event_id,
            "ontology_event_id": input.ontology_event_id, "technical_event_id": input.technical_event_id,
            "artifact_sha256": context["sha256"], "integration_target": target, "pull_request": pr,
        });
        if gated {
            receipt["task_approval_event_id"] = json!(input.task_approval_event_id);
            receipt["task_approval_digest"] = json!(input.task_approval_digest);
            let authority = json!({
                "artifact_event_id": input.artifact_event_id, "technical_event_id": input.technical_event_id,
                "receipt": receipt.to_string(), "event_id": self.req.event_id, "actor": self.req.principal,
                "grant_id": grant.id, "authority_lineage": lineage.to_string(), "recorded_at": self.now_micros,
            });
            self.require_task_approval_for_provider(node, &binding, &authority, Some(&pr.head))?;
        }
        let digest = digest_json(b"staged-working-integration-approval/v1\0", &receipt);
        receipt["approval_digest"] = json!(digest);
        self.query(
            "INSERT INTO workflow_working_integration_authorizations
             (task_id, work_revision, event_id, artifact_event_id, ontology_event_id, technical_event_id,
              actor, grant_id, authority_lineage, request_id, request_digest, approval_digest, receipt, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            &[json!(node.id), json!(binding.revision), json!(self.req.event_id), json!(input.artifact_event_id),
              json!(input.ontology_event_id), json!(input.technical_event_id), json!(self.req.principal),
              json!(grant.id), json!(lineage.to_string()), json!(input.idempotency_key), json!(self.body_fingerprint()),
              json!(digest), json!(receipt.to_string()), json!(self.now_micros)],
        )?;
        Ok(receipt)
    }

    pub(super) fn exact_working_integration_approval(
        &self,
        node: &StoredNode,
        event: &str,
        digest: &str,
    ) -> Result<Value, Failure> {
        self.query(
            "SELECT * FROM workflow_working_integration_authorizations
             WHERE task_id = ?1 AND event_id = ?2 AND approval_digest = ?3",
            &[json!(node.id), json!(event), json!(digest)],
        )?
        .pop()
        .ok_or_else(stale)
    }

    fn expired_working_integrator(
        &self,
        binding: &EnrollmentBinding,
        authorization: &Value,
    ) -> Result<Option<Value>, Failure> {
        if self.query(
            "SELECT 1 FROM sqlite_schema WHERE type = 'view' AND name = 'workflow_working_integrator_predecessors'",
            &[],
        )?.is_empty() {
            return Ok(None);
        }
        Ok(self
            .query(
                "SELECT holder, grant_id, generation, sequence + 1 AS expected_sequence
             FROM workflow_working_integrator_predecessors
             WHERE task_id = ?1 AND digest = ?2 AND work_revision = ?3
               AND authorization_event_id = ?4 AND approval_digest = ?5
               AND effective_expires_at <= ?6",
                &[
                    json!(binding.task),
                    json!(binding.digest),
                    json!(binding.revision),
                    authorization["event_id"].clone(),
                    authorization["approval_digest"].clone(),
                    json!(self.now_micros),
                ],
            )?
            .pop())
    }

    fn require_independent_successor(&self, grant: &str, prior: &Value) -> Result<(), Failure> {
        let prior_grant = text(prior, "grant_id")?;
        if grant == prior_grant {
            return Err(Failure::forbidden());
        }
        independent_of(
            &self.req.principal,
            &self.claim_lineage(grant)?,
            text(prior, "holder")?,
            Some(self.claim_lineage(prior_grant)?),
        )
    }

    pub(crate) fn claim_working_integration(
        &self,
        node: &StoredNode,
        attempt: i64,
    ) -> Result<Value, Failure> {
        let input: Claim = self.parse()?;
        if attempt != 1 {
            return Err(stale());
        }
        if !(1..=300).contains(&input.lease_seconds) || input.expected_generation < 0 {
            return Err(Failure::bad_request(
                "invalid integration lease duration or generation",
            ));
        }
        let binding = self.working_binding(
            node,
            &input.workflow_digest,
            input.expected_revision,
            &input.idempotency_key,
        )?;
        let grant =
            self.integration_grant(node, Kind::Integrator, &input.grant_id, &self.req.principal)?;
        if let Some(prior) =
            self.working_receipt(&node.id, &input.idempotency_key, true, "claim-integration")?
        {
            return Ok(prior);
        }
        self.require_worker_selection(node, input.worker_selection.clone())?;
        let authorization = self.exact_working_integration_approval(
            node,
            &input.authorization_event_id,
            &input.approval_digest,
        )?;
        let context = self.working_integration_scope(node, &binding, &grant.id, &authorization)?;
        let observed_head = match (
            self.task_approval_required(&binding.digest)?,
            input.provider_observation.as_ref(),
        ) {
            (true, Some(observation)) => {
                Some(self.working_claim_provider_head(&binding, &authorization, observation)?)
            }
            (false, None) => None,
            (true, None) => return Err(stale()),
            (false, Some(_)) => {
                return Err(Failure::bad_request(
                    "unexpected task approval provider observation",
                ));
            }
        };
        let approval =
            self.require_task_approval_for_provider(node, &binding, &authorization, observed_head)?;
        let now = u64::try_from(self.now_micros).map_err(|_| Failure::internal())?;
        let previous = self.working_claim_lease(&node.id, ROLE)?;
        if previous.as_ref().map_or(0, |lease| lease.generation) != input.expected_generation
            || previous.is_some_and(|lease| lease.active_until > now)
        {
            return Err(stale());
        }
        let from = match context["state"].as_str() {
            Some(READY) => READY,
            Some(ACTIVE) => {
                let prior = self
                    .expired_working_integrator(&binding, &authorization)?
                    .filter(|prior| {
                        prior["expected_sequence"] == input.expected_sequence
                            && prior["generation"] == input.expected_generation
                    })
                    .ok_or_else(stale)?;
                self.require_independent_successor(&grant.id, &prior)?;
                ACTIVE
            }
            _ => return Err(stale()),
        };
        self.require_recovered_integrator(node, &grant.id, &authorization)?;
        let generation = input.expected_generation.checked_add(1).ok_or_else(stale)?;
        let expiration = self
            .now_micros
            .checked_add(input.lease_seconds * super::MICROS_PER_SECOND)
            .ok_or_else(Failure::internal)?;
        if grant
            .expires_at
            .is_some_and(|deadline| (expiration - 1) / super::MICROS_PER_SECOND >= deadline)
        {
            return Err(conflict("working integration lease exceeds its grant"));
        }
        let lease = WorkingLease {
            generation,
            recorded_at: now,
            effective_expires_at: expiration as u64,
            active_until: expiration as u64,
            event_id: self.req.event_id.to_owned(),
        };
        let event = WorkingEvent {
            name: "claim-integration",
            from,
            to: ACTIVE,
            role: ROLE,
            lease_generation: Some(generation),
            artifact_event_id: Some(text(&context, "artifact_event_id")?),
            authority_lineage: None,
            sequence: input.expected_sequence,
            request_id: &input.idempotency_key,
            grant: &grant.id,
        };
        // The digest-pinned package defines the initial claim. The successor
        // keeps that approval and uses the expired predecessor ledger as its fence.
        if from == READY {
            self.select_working(
                &binding,
                &event,
                Some(&lease),
                &[],
                integration_facts(approval),
            )?;
        }
        if let Some(observation) = input.provider_observation.as_ref() {
            self.query(
                "INSERT INTO workflow_working_task_approval_claim_observations
                    (task_id, event_id, authorization_event_id, actor, observed_at, evidence, recorded_at)
                 VALUES (?1,?2,?3,?4,?5,?6,?7)",
                &[json!(node.id), json!(self.req.event_id), authorization["event_id"].clone(),
                  json!(self.req.principal), json!(observation.observed_at),
                  json!(json!(observation.observation).to_string()), json!(self.now_micros)],
            )?;
        }
        self.require_schedule_role_capacity(
            &node.id,
            ROLE,
            crate::workflow_schedule::ScheduleStage::Integration,
        )?;
        self.query(
            "INSERT INTO workflow_working_role_leases
             (task_id, role, generation, digest, work_revision, holder, grant_id, event_id, recorded_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            &[json!(node.id), json!(ROLE), json!(generation), json!(binding.digest), json!(binding.revision),
              json!(self.req.principal), json!(grant.id), json!(self.req.event_id), json!(self.now_micros), json!(expiration)],
        )?;
        self.reserve_working_budget(
            &node.id,
            &node.path,
            ROLE,
            binding.revision,
            input.lease_seconds,
        )?;
        self.record_working(&binding, &event, true)
    }

    fn working_claim_provider_head<'a>(
        &self,
        binding: &EnrollmentBinding,
        authorization: &Value,
        input: &'a ClaimObservation,
    ) -> Result<&'a str, Failure> {
        use super::{
            integration_hold::{fresh_observation, open_kind},
            integrator_recovery::ProviderObservation,
        };
        let earliest = self
            .query(
                "SELECT MAX(?4, COALESCE(MAX(recorded_at), ?4)) AS observed_after
             FROM workflow_working_role_events
             WHERE task_id = ?1 AND work_revision = ?2 AND artifact_event_id = ?3
               AND transition IN (?5, ?6) AND digest = ?7",
                &[
                    json!(binding.task),
                    json!(binding.revision),
                    authorization["artifact_event_id"].clone(),
                    authorization["recorded_at"].clone(),
                    json!(format!("{NS}integrating-hold-resume-confirmed-transition")),
                    json!(format!(
                        "{NS}integrating-hold-resume-unconfirmed-transition"
                    )),
                    json!(binding.digest),
                ],
            )?
            .pop()
            .and_then(|row| row["observed_after"].as_i64())
            .ok_or_else(Failure::internal)?;
        if !fresh_observation(earliest, input.observed_at, self.now_micros) {
            return Err(stale());
        }
        let receipt = decode(authorization, "receipt")?;
        let pull = &receipt["pull_request"];
        let pinned = self.pinned_working_recovery_proof(authorization)?;
        match &input.observation {
            ProviderObservation::Open { pull_request }
                if pinned.is_none() && open_kind(pull_request, pull)? == "open" =>
            {
                Ok(&pull_request.head)
            }
            ProviderObservation::Merged {
                draft: false,
                proof,
            } if pinned
                .as_ref()
                .is_some_and(|pinned| *pinned == json!(proof)) =>
            {
                validate_proof(proof, pull, authorization, input.observed_at)?;
                Ok(&proof.head)
            }
            _ => Err(stale()),
        }
    }

    pub(super) fn working_live_integrator_lease(
        &self,
        task: &str,
        grant: &str,
    ) -> Result<Option<WorkingLease>, Failure> {
        self.query(
            "SELECT lease.generation, lease.recorded_at, lease.effective_expires_at, lease.event_id, lease.active_until
             FROM workflow_working_lease_fences lease
             WHERE lease.task_id = ?1 AND lease.role = ?2 AND lease.grant_id = ?3 AND lease.holder = ?4
               AND lease.recorded_at <= ?5 AND ?5 < lease.active_until
               AND lease.generation = (SELECT MAX(generation) FROM workflow_working_role_leases WHERE task_id = ?1 AND role = ?2)",
            &[json!(task), json!(ROLE), json!(grant), json!(self.req.principal), json!(self.now_micros)],
        )?.pop().map(serde_json::from_value).transpose().map_err(|_| Failure::internal())
    }

    pub(crate) fn record_integration_investigation(
        &self,
        id: &str,
        attempt: &str,
    ) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        let node = self.preview_read_node(id)?;
        if attempt != "1" {
            return Err(not_found());
        }
        let input: Investigation = self.parse()?;
        if !matches!(
            input.reason.as_str(),
            "unverified_merge" | "wrong_target" | "ambiguous_merge"
        ) || !crate::workflow_artifacts::valid_sha256(&input.evidence_digest)
        {
            return Err(Failure::bad_request(
                "invalid integration investigation evidence",
            ));
        }
        let binding = self.working_binding(
            &node,
            &input.workflow_digest,
            input.expected_revision,
            &input.idempotency_key,
        )?;
        let grant = self.integration_grant(
            &node,
            Kind::Integrator,
            &input.grant_id,
            &self.req.principal,
        )?;
        let fingerprint = self.body_fingerprint();
        if let Some(mut receipt) = self.query(
            &format!("SELECT {INVESTIGATION_FIELDS}, request_digest FROM workflow_working_integration_investigations
                      WHERE task_id = ?1 AND actor = ?2 AND request_id = ?3"),
            &[json!(id), json!(self.req.principal), json!(input.idempotency_key)],
        )?.pop() {
            if receipt["request_digest"] != fingerprint {
                return Err(key_conflict());
            }
            receipt.as_object_mut().ok_or_else(Failure::internal)?.remove("request_digest");
            return Ok(receipt);
        }
        self.require_unused_working_request(id, &input.idempotency_key)?;
        let approval = self.exact_working_integration_approval(
            &node,
            &input.authorization_event_id,
            &input.approval_digest,
        )?;
        let context = self.working_integration_scope(&node, &binding, &grant.id, &approval)?;
        if !matches!(
            context["state"].as_str(),
            Some(
                READY
                    | ACTIVE
                    | "https://tixology.dev/workflows/reviewed-build#integrating-hold-unconfirmed"
                    | "https://tixology.dev/workflows/reviewed-build#integrating-hold-confirmed"
            )
        ) {
            return Err(stale());
        }
        self.query(
            &format!(
                "INSERT INTO workflow_working_integration_investigations (task_id, authorization_event_id,
                   approval_digest, work_revision, expected_sequence, actor, grant_id, request_id,
                   request_digest, reason, evidence_digest, event_id, recorded_at)
                 SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13
                 WHERE ?5 = (SELECT COALESCE(MAX(sequence), 0) + 1 FROM workflow_working_role_events
                             WHERE task_id = ?1)
                   AND NOT EXISTS (SELECT 1 FROM workflow_working_integration_investigations
                                   WHERE task_id = ?1 AND authorization_event_id = ?2)
                 RETURNING {INVESTIGATION_FIELDS}"
            ),
            &[json!(id), json!(input.authorization_event_id), json!(input.approval_digest),
              json!(input.expected_revision), json!(input.expected_sequence), json!(self.req.principal),
              json!(grant.id), json!(input.idempotency_key), json!(fingerprint), json!(input.reason),
              json!(input.evidence_digest), json!(self.req.event_id), json!(self.now_micros)],
        )?.pop().ok_or_else(stale)
    }

    pub(crate) fn list_integration_investigations(
        &self,
        after: Option<&str>,
    ) -> Result<Value, Failure> {
        self.require_project_administrator()?;
        if let Some(after) = after {
            crate::validate_id(after)?;
        }
        let mut items = self.query(
            &format!("SELECT {INVESTIGATION_FIELDS}, status FROM workflow_working_integration_investigation_status
                      WHERE status IN ('open', 'authority_lost') AND event_id > ?1 ORDER BY event_id LIMIT 33"),
            &[json!(after.unwrap_or_default())],
        )?;
        let next = (items.len() > 32).then(|| items[31]["event_id"].clone());
        items.truncate(32);
        Ok(json!({"investigations": items, "next": next}))
    }

    pub(crate) fn record_working_integration(
        &self,
        node: &StoredNode,
        attempt: i64,
    ) -> Result<Value, Failure> {
        let input: Reconciliation = self.parse()?;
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
        if let Some(prior) =
            self.working_receipt(&node.id, &input.idempotency_key, false, "integrate")?
        {
            return self.add_working_integration_proof(prior);
        }
        let auth = self.exact_working_integration_approval(
            node,
            &input.authorization_event_id,
            &input.approval_digest,
        )?;
        let context = self.working_integration_scope(node, &binding, &grant.id, &auth)?;
        let lease = self
            .working_live_integrator_lease(&node.id, &grant.id)?
            .filter(|lease| {
                lease.generation == input.lease_generation && lease.event_id == input.lease_event_id
            })
            .ok_or_else(stale)?;
        validate_proof(
            &input.proof,
            &decode(&auth, "receipt")?["pull_request"],
            &auth,
            self.now_micros,
        )?;
        let approval = self.require_task_approval_for_provider(
            node,
            &binding,
            &auth,
            Some(&input.proof.head),
        )?;
        if let Some(proof) = self.pinned_working_recovery_proof(&auth)?
            && proof != json!(input.proof)
        {
            return Err(stale());
        }
        let event = WorkingEvent {
            name: "integrate",
            from: ACTIVE,
            to: RECONCILED,
            role: ROLE,
            lease_generation: Some(lease.generation),
            artifact_event_id: Some(text(&context, "artifact_event_id")?),
            authority_lineage: None,
            sequence: input.expected_sequence,
            request_id: &input.idempotency_key,
            grant: &grant.id,
        };
        let evidence = if binding.digest == crate::workflow_registry::MERGE_RECOVERY_DIGEST {
            Evidence::VerifiedTaskReplayedIntegration
        } else {
            Evidence::VerifiedTaskSingleParentIntegration
        };
        self.select_working(
            &binding,
            &event,
            Some(&lease),
            &[evidence],
            integration_facts(approval),
        )?;
        self.query(
            "INSERT INTO workflow_working_integration_proofs
             (task_id, event_id, authorization_event_id, approval_digest, lease_event_id, proof)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            &[
                json!(node.id),
                json!(self.req.event_id),
                json!(input.authorization_event_id),
                json!(input.approval_digest),
                json!(input.lease_event_id),
                json!(json!(input.proof).to_string()),
            ],
        )?;
        self.add_working_integration_proof(self.record_working(&binding, &event, false)?)
    }

    fn add_working_integration_proof(&self, mut receipt: Value) -> Result<Value, Failure> {
        let proof = self.query(
            "SELECT proof, approval_digest, authorization_event_id FROM workflow_working_integration_proofs
             WHERE task_id = ?1 AND event_id = ?2",
            &[receipt["task_id"].clone(), receipt["event_id"].clone()],
        )?.pop().ok_or_else(Failure::internal)?;
        receipt["proof"] = decode(&proof, "proof")?;
        receipt["approval_digest"] = proof["approval_digest"].clone();
        receipt["authorization_event_id"] = proof["authorization_event_id"].clone();
        Ok(receipt)
    }

    pub(crate) fn read_working_integration_receipt(
        &self,
        node: &StoredNode,
        attempt: i64,
        kind: Kind,
        grant: &str,
        key: &str,
    ) -> Result<Value, Failure> {
        if attempt != 1 {
            return Err(not_found());
        }
        validate_id(key)?;
        let grant = self.integration_grant(node, kind, grant, &self.req.principal)?;
        match kind {
            Kind::Maintainer => {
                let row = self
                    .working_integration_approval_by_request(&node.id, key)?
                    .filter(|row| row["grant_id"] == grant.id)
                    .ok_or_else(not_found)?;
                self.check_live_authorization(node, &row)?;
                decode(&row, "receipt")
            }
            Kind::Integrator => {
                let row = self.query(
                    &format!("SELECT {} FROM workflow_working_role_events event
                     JOIN workflow_working_role_leases lease ON lease.task_id = event.task_id
                         AND lease.role = event.lease_role AND lease.generation = event.lease_generation
                     WHERE event.task_id = ?1 AND event.actor = ?2 AND event.grant_id = ?3
                       AND event.request_id = ?4 AND event.transition = ?5", super::EVENT_FIELDS),
                    &[json!(node.id), json!(self.req.principal), json!(grant.id), json!(key), json!(format!("{NS}integrate-transition"))],
                )?.pop().ok_or_else(not_found)?;
                self.add_working_integration_proof(row)
            }
        }
    }

    pub(crate) fn read_working_integration_context(
        &self,
        node: &StoredNode,
        digest: String,
        attempt: i64,
        kind: Kind,
        grant: &str,
    ) -> Result<Value, Failure> {
        if attempt != 1 {
            return Err(not_found());
        }
        let grant = self.integration_grant(node, kind, grant, &self.req.principal)?;
        let revision = self
            .work_state(&node.id)?
            .ok_or_else(stale)?
            .effective_revision;
        let binding = EnrollmentBinding {
            task: node.id.clone(),
            digest,
            revision,
        };
        let context = self.working_integration_context(node, &binding)?;
        let auth = self.live_working_integration_approval(&binding)?;
        if matches!(kind, Kind::Integrator) {
            let row = auth.as_ref().ok_or_else(stale)?;
            self.working_integration_scope(node, &binding, &grant.id, row)?;
        } else {
            check_independence(
                &self.req.principal,
                &self.claim_lineage(&grant.id)?,
                &context,
                None,
            )?;
        }
        let hold_observation = if matches!(kind, Kind::Maintainer) {
            self.working_integrator_observation_hint(node, &binding, &grant.id, auth.as_ref())?
        } else {
            None
        };
        let authorization = auth.map(|row| decode(&row, "receipt")).transpose()?;
        let mut result = json!({
            "task": node.id, "attempt": 1, "state": context["state"], "workflow_digest": binding.digest,
            "work_revision": revision, "artifact_event_id": context["artifact_event_id"],
            "ontology_event_id": context["ontology_event_id"], "technical_event_id": context["technical_event_id"],
            "base": context["base"], "head": context["head"], "sha256": context["sha256"],
            "integration_target": authorization.as_ref().map(|row| &row["integration_target"]),
            "authorization": authorization,
        });
        if matches!(kind, Kind::Integrator)
            && self.integration_investigation_schema()?
            && let Some(authorization) = result["authorization"]["event_id"].as_str()
            && let Some(investigation) = self
                .query(
                    &format!(
                        "SELECT {INVESTIGATION_FIELDS}, status, resolution_event_id
                          FROM workflow_working_integration_investigation_status
                          WHERE task_id = ?1 AND authorization_event_id = ?2"
                    ),
                    &[json!(node.id), json!(authorization)],
                )?
                .pop()
        {
            result["investigation"] = investigation;
        }
        if let Some(witness) = hold_observation {
            result["hold_observation"] = witness;
        }
        if matches!(kind, Kind::Maintainer)
            && context["state"] == ACTIVE
            && let Some(witness) = self.working_invalidation_step(node, &binding)?
            && witness["grant_id"] == grant.id
        {
            result["invalidation"] = witness;
        }
        Ok(result)
    }

    pub(super) fn working_integrator_candidates(
        &self,
        node: &StoredNode,
    ) -> Result<Vec<Value>, Failure> {
        self.query(
            "SELECT designation.grant_id FROM workflow_working_integration_authority designation
             JOIN grants grant ON grant.id = designation.grant_id
             WHERE designation.task_id = ?1 AND designation.kind = 'integrator' AND grant.recipient = ?2
             ORDER BY designation.grant_id",
            &[json!(node.id), json!(self.req.principal)],
        )
    }

    pub(super) fn working_integration_step(
        &self,
        node: &StoredNode,
        binding: &EnrollmentBinding,
        stage: &str,
        claim: bool,
    ) -> Result<Option<Value>, Failure> {
        let Some(auth) = self.live_working_integration_approval(binding)? else {
            return Ok(None);
        };
        let predecessor = if claim && stage == ACTIVE {
            let Some(prior) = self.expired_working_integrator(binding, &auth)? else {
                return Ok(None);
            };
            Some(prior)
        } else {
            None
        };
        for candidate in self.working_integrator_candidates(node)? {
            let grant = text(&candidate, "grant_id")?;
            if let Err(error) = self
                .integration_grant(node, Kind::Integrator, grant, &self.req.principal)
                .and_then(|_| self.working_integration_scope(node, binding, grant, &auth))
                .and_then(|_| {
                    if claim {
                        self.require_recovered_integrator(node, grant, &auth)?;
                    }
                    predecessor.as_ref().map_or(Ok(()), |prior| {
                        self.require_independent_successor(grant, prior)
                    })
                })
            {
                if matches!(error.status, 403 | 409) {
                    continue;
                }
                return Err(error);
            }
            let mut hints = json!({
                "grant_id": grant, "authorization_event_id": auth["event_id"], "approval_digest": auth["approval_digest"],
                "artifact_event_id": auth["artifact_event_id"], "ontology_event_id": auth["ontology_event_id"],
                "technical_event_id": auth["technical_event_id"],
            });
            if claim && self.pinned_working_recovery_proof(&auth)?.is_some() {
                hints["recovery_mode"] = json!("reconcile_existing_merge");
            }
            if let Some(prior) = predecessor.as_ref() {
                hints["expected_generation"] = prior["generation"].clone();
            } else if claim {
                let previous = self.working_claim_lease(&node.id, ROLE)?;
                let now = u64::try_from(self.now_micros).map_err(|_| Failure::internal())?;
                if previous
                    .as_ref()
                    .is_some_and(|lease| lease.active_until > now)
                {
                    continue;
                }
                hints["expected_generation"] = json!(previous.map_or(0, |lease| lease.generation));
            } else {
                if let Some(proof) = self.pinned_working_recovery_proof(&auth)? {
                    hints["reconciliation_proof"] = proof;
                }
                let Some(lease) = self.working_live_integrator_lease(&node.id, grant)? else {
                    continue;
                };
                hints["lease_event_id"] = json!(lease.event_id);
                hints["lease_generation"] = json!(lease.generation);
                hints["lease_expires_at"] = json!(lease.effective_expires_at);
            }
            return Ok(Some(hints));
        }
        Ok(None)
    }
}

fn integration_facts(authorized: bool) -> Facts {
    Facts {
        phase_ready: true,
        current_revision: true,
        active_role_lease: true,
        independent_integrator: true,
        integration_authorized: authorized,
        ..Facts::default()
    }
}

pub(super) fn validate_proof(
    proof: &IntegrationProof,
    pr: &Value,
    authorization: &Value,
    now: i64,
) -> Result<(), Failure> {
    let receipt = decode(authorization, "receipt")?;
    let base = if receipt["workflow_digest"] == crate::workflow_registry::MERGE_RECOVERY_DIGEST {
        proof.validate_replayed()?
    } else {
        proof.validate_single_parent()?;
        &proof.first_parent
    };
    if pr["id"] != proof.pull_request_id
        || pr["number"] != proof.pull_request_number
        || pr["base_repository_id"] != proof.base_repository_id
        || pr["head_repository_id"] != proof.head_repository_id
        || pr["target_ref"] != proof.target_ref
        || pr["head"] != proof.head
        || pr["base"] != base
    {
        return Err(conflict(
            "GitHub proof differs from the authorized reviewed change",
        ));
    }
    let merged = proof
        .reported_merged_at
        .checked_mul(super::MICROS_PER_SECOND)
        .filter(|value| *value > 0 && *value <= now)
        .ok_or_else(|| Failure::bad_request("invalid GitHub merge timestamp"))?;
    if authorization["recorded_at"]
        .as_i64()
        .is_none_or(|at| merged <= at)
    {
        return Err(conflict(
            "GitHub merge time must be strictly after workflow authorization",
        ));
    }
    Ok(())
}
