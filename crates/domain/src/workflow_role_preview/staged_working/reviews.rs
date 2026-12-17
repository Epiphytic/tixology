use super::{NS, WorkingEvent, WorkingLease, conflict, stale, task_approval::GATED_TECHNICAL};
use crate::{
    Failure, Operation,
    authority::Grant,
    forest::StoredNode,
    workflow_enrollment::EnrollmentBinding,
    workflow_registry::{StagedProfile, WorkflowAdapter},
    workflow_reviews::Review,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tixology_workflow::{Evidence, Facts};

const REQUEST_ONTOLOGY_CHANGES: &str = "request-ontology-changes";
const REQUEST_TECHNICAL_CHANGES: &str = "request-technical-changes";
const MAX_WORKING_REWORK_ROUNDS: u64 = 7;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Claim {
    worker_selection: Option<tixology::execution_capabilities::WorkerSelection>,
    workflow_digest: String,
    expected_revision: i64,
    expected_state: String,
    expected_sequence: u64,
    attempt: i64,
    role: String,
    review_grant_id: String,
    enrollment_event_id: String,
    artifact_event_id: String,
    ontology_event_id: Option<String>,
    expected_generation: i64,
    lease_seconds: i64,
    idempotency_key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    workflow_digest: String,
    expected_revision: i64,
    expected_state: String,
    expected_sequence: u64,
    role: String,
    transition: String,
    review_grant_id: String,
    lease_generation: i64,
    lease_event_id: String,
    enrollment_event_id: String,
    review: Review,
    policy_evidence: Option<crate::knowledge_policy::ReviewEvidence>,
    idempotency_key: String,
}

#[derive(Clone, Copy)]
pub(super) enum Stage {
    Ontology,
    Technical,
}

impl Stage {
    pub(super) fn parse(role: &str) -> Result<Self, Failure> {
        match role.strip_prefix(NS) {
            Some("ontology-reviewer") => Ok(Self::Ontology),
            Some("technical-reviewer") => Ok(Self::Technical),
            _ => Err(Failure::bad_request("invalid working review role")),
        }
    }

    pub(super) fn technical(self) -> bool {
        matches!(self, Self::Technical)
    }

    fn names(
        self,
    ) -> (
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        &'static str,
    ) {
        match self {
            Self::Ontology => (
                "claim-ontology-review",
                "approve-ontology",
                "ontology-ready",
                "ontology-in-review",
                "technical-review-ready",
            ),
            Self::Technical => (
                "claim-technical-review",
                "approve-technical",
                "technical-review-ready",
                "technical-in-review",
                "ready-to-push",
            ),
        }
    }

    fn decision(
        self,
        transition: &str,
        digest: &str,
    ) -> Result<(&'static str, &'static str, &'static str), Failure> {
        let (approval, next) = self.approval_edge(digest);
        let rejection = match self {
            Self::Ontology => REQUEST_ONTOLOGY_CHANGES,
            Self::Technical => REQUEST_TECHNICAL_CHANGES,
        };
        if transition == format!("{NS}{approval}-transition") {
            Ok((approval, "approve", next))
        } else if transition == format!("{NS}{rejection}-transition") {
            Ok((rejection, "request-changes", "rework-enrollment"))
        } else {
            Err(stale())
        }
    }

    pub(super) fn approval_edge(self, digest: &str) -> (&'static str, &'static str) {
        if self.technical()
            && StagedProfile::working(digest).and_then(StagedProfile::working_approval_gate)
                == Some(true)
        {
            (GATED_TECHNICAL, "approval-request-ready")
        } else {
            let (_, approval, _, _, next) = self.names();
            (approval, next)
        }
    }
}

pub(super) struct ReviewWitness<'a> {
    pub(super) enrollment: &'a str,
    pub(super) artifact_event: &'a str,
    pub(super) ontology_event: &'a Value,
}

impl Operation<'_> {
    pub(super) fn working_review_evidence(
        &self,
        binding: &EnrollmentBinding,
        node: &StoredNode,
        stage: Stage,
        witness: ReviewWitness<'_>,
        grant: &Grant,
        historical: bool,
    ) -> Result<(Value, Value), Failure> {
        let ReviewWitness {
            enrollment,
            artifact_event,
            ontology_event,
        } = witness;
        // Receipt replay uses the enrollment that signed this artifact, even after a later round.
        let historical_witness = historical.then_some((artifact_event, enrollment));
        let mut artifact = self
            .working_artifact(binding, historical_witness, true)?
            .ok_or_else(stale)?;
        let pin = self.workflow_pin(&node.id)?.ok_or_else(stale)?;
        artifact["enrollment_issuer"] = pin["enrollment_issuer"].clone();
        if artifact["event_id"] != artifact_event || artifact["enrollment_event"] != enrollment {
            return Err(stale());
        }
        let previous = if stage.technical() {
            let proof = self
                .query(
                    "SELECT review.event_id, review.actor, review.authority_lineage
                 FROM workflow_working_reviews review
                 JOIN workflow_working_role_events accepted ON accepted.task_id = review.task_id
                    AND accepted.event_id = review.event_id AND accepted.transition = ?3
                 WHERE review.task_id = ?1 AND review.artifact_event_id = ?2
                 ORDER BY accepted.sequence DESC LIMIT 1",
                    &[
                        json!(binding.task),
                        json!(artifact_event),
                        json!(format!("{NS}approve-ontology-transition")),
                    ],
                )?
                .pop()
                .ok_or_else(stale)?;
            if proof["event_id"] != *ontology_event {
                return Err(stale());
            }
            Some(proof)
        } else {
            if !ontology_event.is_null() {
                return Err(stale());
            }
            None
        };
        let lineage = self.preview_reviewer_lineage(node, &artifact, previous.as_ref(), grant)?;
        if !historical && self.working_rework_schema()? && !self.query(
            "SELECT 1 FROM workflow_working_role_leases WHERE task_id = ?1 AND role = ?2 AND holder = ?3 LIMIT 1",
            &[json!(binding.task), json!(super::BUILDER), json!(self.req.principal)],
        )?.is_empty() {
            return Err(Failure::forbidden());
        }
        Ok((artifact, lineage))
    }

    pub(crate) fn claim_working_review(&self, node: &StoredNode) -> Result<Value, Failure> {
        let input: Claim = self.parse()?;
        let stage = Stage::parse(&input.role)?;
        let (name, _, ready, active, _) = stage.names();
        let target = format!("{NS}{active}");
        if input.attempt != 1
            || input.expected_state != format!("{NS}{ready}")
            || input.expected_generation < 0
            || !(1..=300).contains(&input.lease_seconds)
        {
            return Err(stale());
        }
        let binding = self.working_binding(
            node,
            &input.workflow_digest,
            input.expected_revision,
            &input.idempotency_key,
        )?;
        let grant = self
            .scoped_preview_review_grants(
                &node.path,
                stage.technical(),
                Some(&input.review_grant_id),
            )?
            .pop()
            .ok_or_else(Failure::forbidden)?;
        self.require_fresh_review_claim_key(&binding, &input.idempotency_key)?;
        let prior = self.working_receipt(&binding.task, &input.idempotency_key, true, name)?;
        self.working_review_evidence(
            &binding,
            node,
            stage,
            ReviewWitness {
                enrollment: &input.enrollment_event_id,
                artifact_event: &input.artifact_event_id,
                ontology_event: &json!(input.ontology_event_id),
            },
            &grant,
            prior.is_some(),
        )?;
        if let Some(prior) = prior {
            return Ok(prior);
        }
        self.require_worker_selection(node, input.worker_selection.clone())?;
        let now = u64::try_from(self.now_micros).map_err(|_| Failure::internal())?;
        let previous = self.working_claim_lease(&binding.task, &input.role)?;
        if previous.as_ref().map_or(0, |lease| lease.generation) != input.expected_generation
            || previous.is_some_and(|lease| lease.active_until > now)
        {
            return Err(conflict("working reviewer lease is stale or active"));
        }
        let generation = input.expected_generation.checked_add(1).ok_or_else(stale)?;
        let expiration = self
            .now_micros
            .checked_add(input.lease_seconds * super::MICROS_PER_SECOND)
            .ok_or_else(Failure::internal)?;
        if grant
            .expires_at
            .is_some_and(|deadline| (expiration - 1) / super::MICROS_PER_SECOND >= deadline)
        {
            return Err(conflict("working reviewer lease exceeds its grant"));
        }
        let lease = WorkingLease {
            generation,
            recorded_at: now,
            effective_expires_at: expiration as u64,
            active_until: expiration as u64,
            event_id: self.req.event_id.to_owned(),
        };
        let event = WorkingEvent {
            name,
            from: &input.expected_state,
            to: &target,
            role: &input.role,
            lease_generation: Some(generation),
            artifact_event_id: Some(&input.artifact_event_id),
            authority_lineage: None,
            sequence: input.expected_sequence,
            request_id: &input.idempotency_key,
            grant: &grant.id,
        };
        self.select_working(
            &binding,
            &event,
            Some(&lease),
            &[],
            Facts::new(true, true, true),
        )?;
        self.require_schedule_role_capacity(
            &binding.task,
            &input.role,
            crate::workflow_schedule::ScheduleStage::Review,
        )?;
        self.query(
            "INSERT INTO workflow_working_role_leases
             (task_id, role, generation, digest, work_revision, holder, grant_id, event_id, recorded_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            &[json!(binding.task), json!(input.role), json!(generation), json!(binding.digest), json!(binding.revision),
              json!(self.req.principal), json!(grant.id), json!(self.req.event_id), json!(self.now_micros), json!(expiration)],
        )?;
        self.reserve_working_budget(
            &binding.task,
            &node.path,
            &input.role,
            binding.revision,
            input.lease_seconds,
        )?;
        self.record_working(&binding, &event, true)
    }

    pub(crate) fn decide_working_review(
        &self,
        node: &StoredNode,
        attempt: i64,
    ) -> Result<Value, Failure> {
        let input: Decision = self.parse()?;
        let stage = Stage::parse(&input.role)?;
        let (_, _, _, active, _) = stage.names();
        if attempt != 1 || input.expected_state != format!("{NS}{active}") {
            return Err(stale());
        }
        let (name, disposition, next) =
            stage.decision(&input.transition, &input.workflow_digest)?;
        let binding = self.working_binding(
            node,
            &input.workflow_digest,
            input.expected_revision,
            &input.idempotency_key,
        )?;
        let (adapter, proof) = if stage.technical() {
            (WorkflowAdapter::TechnicalReview, Evidence::TechnicalReview)
        } else {
            (WorkflowAdapter::OntologyReview, Evidence::OntologyReview)
        };
        input.review.validate(adapter)?;
        let attestation = input.review.attestation();
        let artifact_id = attestation["artifact_event_id"]
            .as_str()
            .ok_or_else(Failure::internal)?;
        let grant = self
            .scoped_preview_review_grants(
                &node.path,
                stage.technical(),
                Some(&input.review_grant_id),
            )?
            .pop()
            .ok_or_else(Failure::forbidden)?;
        let prior = self.working_receipt(&binding.task, &input.idempotency_key, false, name)?;
        let (artifact, lineage) = self.working_review_evidence(
            &binding,
            node,
            stage,
            ReviewWitness {
                enrollment: &input.enrollment_event_id,
                artifact_event: artifact_id,
                ontology_event: &attestation["ontology_event_id"],
            },
            &grant,
            prior.is_some(),
        )?;
        if ["base", "head", "sha256"]
            .into_iter()
            .any(|field| attestation[field] != artifact[field])
        {
            return Err(stale());
        }
        if let Some(prior) = prior {
            return Ok(prior);
        }
        let lease = self
            .working_lease(&binding.task, &input.role)?
            .filter(|lease| {
                lease.generation == input.lease_generation && lease.event_id == input.lease_event_id
            })
            .ok_or_else(stale)?;
        let now = u64::try_from(self.now_micros).map_err(|_| Failure::internal())?;
        if lease.effective_expires_at <= now {
            return Err(stale());
        }
        let to = format!("{NS}{next}");
        let event = WorkingEvent {
            name,
            from: &input.expected_state,
            to: &to,
            role: &input.role,
            lease_generation: Some(lease.generation),
            artifact_event_id: Some(artifact_id),
            authority_lineage: None,
            sequence: input.expected_sequence,
            request_id: &input.idempotency_key,
            grant: &input.review_grant_id,
        };
        let mut facts = Facts::new(true, true, true);
        if disposition == "request-changes" {
            facts.rework_available = self.working_rework_available(&binding.task)?;
        }
        self.select_working(&binding, &event, Some(&lease), &[proof], facts)?;
        if stage.technical() && disposition != "request-changes" {
            self.record_lifecycle_review(
                &binding.task,
                json!(["working", self.req.event_id]),
                input.policy_evidence.as_ref(),
            )?;
        } else if input.policy_evidence.is_some() {
            return Err(Failure::bad_request(
                "policy evidence requires technical approval",
            ));
        }
        self.query(
            "INSERT INTO workflow_working_reviews
             (task_id, event_id, artifact_event_id, ontology_event_id, work_revision, role, actor, grant_id,
              authority_lineage, disposition, base, head, sha256, findings, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            &[json!(binding.task), json!(self.req.event_id), json!(artifact_id), attestation["ontology_event_id"].clone(),
              json!(binding.revision), json!(input.role), json!(self.req.principal), json!(input.review_grant_id),
              json!(lineage.to_string()), json!(disposition), attestation["base"].clone(), attestation["head"].clone(),
              attestation["sha256"].clone(), attestation["findings"].clone(), json!(self.now_micros)],
        )?;
        self.record_working(&binding, &event, false)
    }

    pub(super) fn working_rework_available(&self, task: &str) -> Result<bool, Failure> {
        if !self.working_rework_schema()? {
            return Ok(false);
        }
        let count = self
            .query(
                "SELECT COUNT(*) AS total FROM workflow_working_rework_rounds WHERE task_id = ?1",
                &[json!(task)],
            )?
            .pop()
            .and_then(|row| row["total"].as_u64())
            .ok_or_else(Failure::internal)?;
        Ok(count < MAX_WORKING_REWORK_ROUNDS)
    }
}
