use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_workflow::{AdapterOperation, EventKind, Evidence, Facts, Package};

use crate::{
    Failure, Operation,
    authority::{Grant, READ},
    forest::{StoredNode, not_found, tree},
    validate_id,
    workflow_artifacts::valid_sha256,
    workflow_events::{
        ARTIFACT_READY, ENROLL_TRANSITION, ENROLLMENT, SUBMIT_TRANSITION, digest_json,
    },
    workflow_registry::{
        WorkflowAdapter, build_dispatch_preview_digest, changed_head_preview_digest,
        qualified_family, rework_preview_digest, role_preview_family,
    },
    workflow_reviews::{ONTOLOGY_APPROVE, Review, valid_event_id},
    workflow_role_preview::ARTIFACT_COMMITTED,
};

const ONTOLOGY_ROLE: &str = "https://tixology.dev/workflows/reviewed-build#ontology-reviewer";
const TECHNICAL_ROLE: &str = "https://tixology.dev/workflows/reviewed-build#technical-reviewer";
const ONTOLOGY_READY: &str = "https://tixology.dev/workflows/reviewed-build#ontology-ready";
const TECHNICAL_READY: &str =
    "https://tixology.dev/workflows/reviewed-build#technical-review-ready";
const INTEGRATION_READY: &str = "https://tixology.dev/workflows/reviewed-build#integration-ready";
const TECHNICAL_APPROVE: &str =
    "https://tixology.dev/workflows/reviewed-build#approve-technical-transition";
const ONTOLOGY_CHANGES: &str =
    "https://tixology.dev/workflows/reviewed-build#request-ontology-changes-transition";
const TECHNICAL_CHANGES: &str =
    "https://tixology.dev/workflows/reviewed-build#request-technical-changes-transition";
const REWORK_ENROLLMENT: &str = "https://tixology.dev/workflows/reviewed-build#rework-enrollment";
const MAX_REWORK_ATTEMPTS: i64 = 8;
const PHASE_INTAKE: &str = "https://tixology.dev/workflows/reviewed-build#accept-phase-transition";
const MICROS_PER_SECOND: i64 = 1_000_000;

const CLAIM_TABLE: &str = "workflow_attempt_review_claims";
const RECEIPT_TABLE: &str = "workflow_attempt_review_receipts";
const CLAIM_COLUMNS: &str = "task_id, attempt, role, generation, digest AS workflow_digest,
    work_revision, state, actor AS holder, grant_id, expires_at, enrollment_event,
    artifact_event, base, head, sha256, ontology_event, event_id, recorded_at";
const RECEIPT_COLUMNS: &str = "task_id, attempt, transition, digest AS workflow_digest,
    work_revision, from_state, to_state, role, generation, actor, grant_id, enrollment_event,
    artifact_event, base, head, sha256, ontology_event, event_id, verification, findings,
    evidence_digest, recorded_at";

#[derive(Clone, Copy)]
pub(super) enum PreviewReviewStage {
    Ontology,
    Technical,
}

impl PreviewReviewStage {
    pub(super) fn for_transition(transition: &str) -> Option<PreviewReviewStep> {
        let (stage, requests_changes) = match transition {
            ONTOLOGY_APPROVE => (Self::Ontology, false),
            TECHNICAL_APPROVE => (Self::Technical, false),
            ONTOLOGY_CHANGES => (Self::Ontology, true),
            TECHNICAL_CHANGES => (Self::Technical, true),
            _ => return None,
        };
        Some(PreviewReviewStep {
            stage,
            requests_changes,
        })
    }

    fn for_role(role: &str) -> Result<Self, Failure> {
        match role {
            ONTOLOGY_ROLE => Ok(Self::Ontology),
            TECHNICAL_ROLE => Ok(Self::Technical),
            _ => Err(Failure::bad_request("invalid workflow reviewer role")),
        }
    }

    fn technical(self) -> bool {
        matches!(self, Self::Technical)
    }

    fn role(self) -> &'static str {
        match self {
            Self::Ontology => ONTOLOGY_ROLE,
            Self::Technical => TECHNICAL_ROLE,
        }
    }

    fn state(self) -> &'static str {
        match self {
            Self::Ontology => ONTOLOGY_READY,
            Self::Technical => TECHNICAL_READY,
        }
    }

    fn evidence(self) -> Evidence {
        match self {
            Self::Ontology => Evidence::OntologyReview,
            Self::Technical => Evidence::TechnicalReview,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct PreviewReviewStep {
    stage: PreviewReviewStage,
    requests_changes: bool,
}

impl PreviewReviewStep {
    fn for_decision(
        transition: &str,
        stage: PreviewReviewStage,
        digest: &str,
    ) -> Result<Self, Failure> {
        PreviewReviewStage::for_transition(transition)
            .filter(|step| {
                step.stage.role() == stage.role()
                    && (!step.requests_changes || rework_preview_digest(digest))
            })
            .ok_or_else(|| Failure::bad_request("invalid workflow review approval"))
    }

    pub(super) fn name(self) -> &'static str {
        match self.stage {
            PreviewReviewStage::Ontology => "ontology",
            PreviewReviewStage::Technical => "technical",
        }
    }

    fn transition(self) -> &'static str {
        match (self.stage, self.requests_changes) {
            (PreviewReviewStage::Ontology, false) => ONTOLOGY_APPROVE,
            (PreviewReviewStage::Technical, false) => TECHNICAL_APPROVE,
            (PreviewReviewStage::Ontology, true) => ONTOLOGY_CHANGES,
            (PreviewReviewStage::Technical, true) => TECHNICAL_CHANGES,
        }
    }

    fn next(self) -> &'static str {
        match (self.stage, self.requests_changes) {
            (_, true) => REWORK_ENROLLMENT,
            (PreviewReviewStage::Ontology, false) => TECHNICAL_READY,
            (PreviewReviewStage::Technical, false) => INTEGRATION_READY,
        }
    }

    fn operation(self) -> AdapterOperation {
        match (self.stage, self.requests_changes) {
            (_, true) => AdapterOperation::RequestReviewChanges,
            (PreviewReviewStage::Ontology, false) => AdapterOperation::ReviewOntology,
            (PreviewReviewStage::Technical, false) => AdapterOperation::ReviewTechnical,
        }
    }

    fn evaluate(self, package: &Package, rework_available: bool) -> Result<(), Failure> {
        if self.requests_changes && !rework_available {
            return Err(conflict("workflow rework attempt limit reached"));
        }
        let stage = self.stage;
        let (_, event, _) = package
            .steps_at(stage.state())
            .find(|(role, _, transition)| {
                *role == stage.role()
                    && transition.id() == self.transition()
                    && transition.operation() == Some(self.operation())
            })
            .ok_or_else(Failure::internal)?;
        let mut facts = Facts::new(true, true, true);
        facts.active_role_lease = true;
        facts.rework_available = rework_available;
        let transition = package
            .evaluate(
                stage.state(),
                stage.role(),
                event,
                EventKind::Signed,
                facts,
                &[stage.evidence()].into_iter().collect(),
            )
            .map_err(|_| conflict("workflow review transition guard did not match"))?;
        if transition.id() != self.transition() || transition.next_state() != self.next() {
            return Err(Failure::internal());
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LeaseClaim {
    worker_selection: Option<tixology::execution_capabilities::WorkerSelection>,
    workflow_digest: String,
    expected_revision: i64,
    expected_state: String,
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
struct ReviewDecision {
    workflow_digest: String,
    expected_revision: i64,
    expected_state: String,
    role: String,
    transition: String,
    review_grant_id: String,
    lease_generation: i64,
    enrollment_event_id: String,
    review: Review,
    policy_evidence: Option<crate::knowledge_policy::ReviewEvidence>,
    idempotency_key: String,
}

struct ReviewContext {
    artifact: Value,
    ontology: Option<Value>,
}

impl ReviewContext {
    fn rework_available(&self) -> bool {
        self.artifact["digest"]
            .as_str()
            .is_some_and(rework_preview_digest)
            && self.artifact["attempt"]
                .as_i64()
                .is_some_and(|attempt| (1..MAX_REWORK_ATTEMPTS).contains(&attempt))
    }

    fn ontology_event(&self) -> &Value {
        self.ontology
            .as_ref()
            .map_or(&Value::Null, |receipt| &receipt["event_id"])
    }

    fn matches_events(&self, enrollment: &str, artifact: &Value, ontology: &Value) -> bool {
        self.artifact["enrollment_event"] == enrollment
            && &self.artifact["event_id"] == artifact
            && self.ontology_event() == ontology
    }

    fn matches_lease(
        &self,
        lease: &Value,
        stage: PreviewReviewStage,
        grant: &Grant,
        now: i64,
    ) -> bool {
        lease["actor"] == grant.recipient
            && lease["grant_id"] == grant.id
            && lease["digest"] == self.artifact["digest"]
            && lease["work_revision"] == self.artifact["work_revision"]
            && lease["state"] == stage.state()
            && lease_is_live(lease, now)
            && lease["enrollment_event"] == self.artifact["enrollment_event"]
            && lease["artifact_event"] == self.artifact["event_id"]
            && lease["base"] == self.artifact["base"]
            && lease["head"] == self.artifact["head"]
            && lease["sha256"] == self.artifact["sha256"]
            && &lease["ontology_event"] == self.ontology_event()
    }
}

fn conflict(message: &str) -> Failure {
    Failure::new(409, message)
}

fn stale() -> Failure {
    conflict("workflow review attempt, digest, state or revision is stale")
}

fn key_conflict() -> Failure {
    conflict("workflow operation key was used for different input")
}

fn validate_binding(digest: &str, revision: i64, grant: &str, key: &str) -> Result<(), Failure> {
    validate_id(grant)?;
    validate_id(key)?;
    if !valid_sha256(digest) || revision <= 0 {
        return Err(Failure::bad_request("invalid workflow digest or revision"));
    }
    Ok(())
}

impl Operation<'_> {
    fn preview_review_node(&self, id: &str) -> Result<StoredNode, Failure> {
        let node = self.load_node(id)?;
        if tree(&node.path) != "task" || !self.permitted("task", &node.path, READ)? {
            return Err(not_found());
        }
        Ok(node)
    }

    fn preview_review_digest(&self, id: &str) -> Result<String, Failure> {
        self.workflow_pin(id)?
            .and_then(|pin| pin["digest"].as_str().map(str::to_owned))
            .ok_or_else(stale)
    }

    fn preview_review_package(&self, id: &str, digest: &str) -> Result<Package, Failure> {
        let family = role_preview_family(digest)
            .filter(|family| family.is_review_role_preview())
            .ok_or_else(stale)?;
        if self.preview_review_digest(id)? != digest {
            return Err(stale());
        }
        let package = self.pinned_workflow_package(digest)?;
        if qualified_family(&package) != Some(family) {
            return Err(stale());
        }
        Ok(package)
    }

    fn signed_preview_review_node(&self, id: &str) -> Result<StoredNode, Failure> {
        let node = self.preview_review_node(id)?;
        self.require_preview_signed_body()?;
        Ok(node)
    }

    fn require_review_grant(
        &self,
        node: &StoredNode,
        stage: PreviewReviewStage,
        exact: &str,
    ) -> Result<Grant, Failure> {
        self.scoped_preview_review_grants(&node.path, stage.technical(), Some(exact))?
            .pop()
            .ok_or_else(Failure::forbidden)
    }

    fn preview_current_reviewer_lineage(
        &self,
        node: &StoredNode,
        context: &ReviewContext,
        grant: &Grant,
    ) -> Result<Value, Failure> {
        let lineage = self.preview_reviewer_lineage(
            node,
            &context.artifact,
            context.ontology.as_ref(),
            grant,
        )?;
        if context.artifact["digest"]
            .as_str()
            .is_some_and(changed_head_preview_digest)
        {
            let attempt = context.artifact["attempt"]
                .as_i64()
                .ok_or_else(Failure::internal)?;
            self.require_independent_replacement_reviewer(
                &node.id,
                attempt,
                &grant.recipient,
                &lineage,
            )?;
        }
        Ok(lineage)
    }

    fn review_context(
        &self,
        node: &StoredNode,
        attempt: Option<i64>,
        digest: &str,
        revision: i64,
        stage: PreviewReviewStage,
    ) -> Result<ReviewContext, Failure> {
        let work = self.work_state(&node.id)?;
        if work
            .as_ref()
            .map_or(node.version, |work| work.effective_revision)
            != revision
            || work.is_some_and(|work| work.pending_revision.is_some())
        {
            return Err(stale());
        }

        // Resolve the exact immutable builder submission, enrollment and intake.
        // No historical grant is reloaded from current authority.
        let (build_destination, dispatch_witness) = if build_dispatch_preview_digest(digest) {
            (
                ARTIFACT_COMMITTED,
                "AND EXISTS (
                    SELECT 1 FROM workflow_attempt_dispatch_receipts dispatch
                    JOIN workflow_attempt_pin_applications applied
                       ON applied.task_id = dispatch.task_id AND applied.attempt = dispatch.attempt
                      AND applied.event_id = dispatch.event_id AND applied.transition = dispatch.transition
                    WHERE dispatch.task_id = a.task_id AND dispatch.attempt = a.attempt
                      AND dispatch.digest = a.digest AND dispatch.work_revision = a.work_revision
                      AND dispatch.enrollment_event = a.enrollment_event AND dispatch.artifact_event = f.event_id
                      AND dispatch.generation = r.generation AND dispatch.base = f.base AND dispatch.head = f.head
                      AND dispatch.sha256 = f.sha256 AND dispatch.recorded_at >= r.recorded_at
                      AND dispatch.recorded_at <= ?11
                )",
            )
        } else {
            (ONTOLOGY_READY, "")
        };
        let mut args = vec![
            json!(node.id),
            json!(digest),
            json!(revision),
            json!(stage.state()),
            json!(attempt),
            json!(SUBMIT_TRANSITION),
            json!(PHASE_INTAKE),
            json!(ARTIFACT_READY),
            json!(build_destination),
        ];
        let (enrollment, intake_state) = if rework_preview_digest(digest) {
            args.push(json!(ENROLLMENT));
            (
                "JOIN workflow_attempt_effective_enrollments e
                    ON e.task_id = a.task_id AND e.attempt = a.attempt AND e.digest = a.digest
                   AND e.work_revision = a.work_revision AND e.enrollment_event = a.enrollment_event
                   AND e.actor = b.actor AND e.grant_id = b.grant_id
                   AND e.enrollment_issuer = b.enrollment_issuer AND e.intake_event = b.intake_event
                   AND e.acceptance_actor = b.acceptance_actor",
                "AND i.to_state = ?10",
            )
        } else {
            args.push(json!(ENROLL_TRANSITION));
            (
                "JOIN workflow_transition_receipts e ON e.task_id = a.task_id AND e.digest = a.digest
                 AND e.work_revision = a.work_revision AND e.event_id = a.enrollment_event
                 AND e.actor = b.actor AND e.authority_grant = b.grant_id
                 AND json_extract(e.evidence, '$.issuer') = b.enrollment_issuer
                 AND json_extract(e.evidence, '$.intake_event_id') = b.intake_event
                 AND e.transition = ?10",
                "AND i.to_state = e.from_state",
            )
        };
        if build_dispatch_preview_digest(digest) {
            args.push(json!(self.now_micros));
        }
        let artifact = self.query(
            &format!(
                "SELECT a.attempt, a.digest, a.enrollment_event, a.work_revision, b.actor,
                        b.acceptance_actor, b.enrollment_issuer, b.authority_lineage,
                        f.event_id, f.base, f.head, f.sha256
                 FROM workflow_attempts a
                 JOIN task_workflow_pins p ON p.task_id = a.task_id AND p.digest = a.digest
                 JOIN workflow_attempt_receipts r ON r.task_id = a.task_id AND r.attempt = a.attempt
                     AND r.digest = a.digest AND r.work_revision = a.work_revision
                 JOIN workflow_attempt_artifacts f ON f.task_id = r.task_id AND f.attempt = r.attempt
                     AND f.event_id = r.artifact_event AND f.event_id = r.event_id
                 JOIN workflow_attempt_builder_evidence b ON b.task_id = a.task_id AND b.attempt = a.attempt
                     AND b.digest = a.digest AND b.work_revision = a.work_revision
                     AND b.enrollment_event = a.enrollment_event AND b.event_id = f.event_id
                     AND b.generation = r.generation AND b.actor = r.actor AND b.grant_id = r.grant_id
                     AND b.enrollment_issuer = p.enrollment_issuer AND b.recorded_at = r.recorded_at
                 {enrollment}
                 JOIN workflow_transition_receipts i ON i.task_id = a.task_id AND i.digest = a.digest
                     AND i.work_revision = a.work_revision AND i.event_id = b.intake_event
                     AND i.acceptance_actor = b.acceptance_actor {intake_state}
                 WHERE a.task_id = ?1 AND a.digest = ?2 AND a.work_revision = ?3 AND p.state = ?4
                   AND (?5 IS NULL OR a.attempt = ?5) AND r.transition = ?6 AND i.transition = ?7
                   AND r.from_state = ?8 AND r.to_state = ?9
                   {dispatch_witness}
                   AND NOT EXISTS (SELECT 1 FROM workflow_attempts newer
                                   WHERE newer.task_id = a.task_id AND newer.attempt > a.attempt)"
            ),
            &args,
        )?.pop().ok_or_else(stale)?;

        let ontology = if stage.technical() {
            Some(self.query(
                "SELECT actor, authority_lineage, event_id FROM workflow_attempt_review_receipts
                 WHERE task_id = ?1 AND attempt = ?2 AND digest = ?3 AND work_revision = ?4
                   AND transition = ?5 AND role = ?6 AND from_state = ?7 AND to_state = ?8
                   AND enrollment_event = ?9 AND artifact_event = ?10
                   AND base = ?11 AND head = ?12 AND sha256 = ?13 AND ontology_event IS NULL",
                &[
                    json!(node.id), artifact["attempt"].clone(), json!(digest),
                    json!(revision), json!(ONTOLOGY_APPROVE), json!(ONTOLOGY_ROLE), json!(ONTOLOGY_READY),
                    json!(TECHNICAL_READY), artifact["enrollment_event"].clone(), artifact["event_id"].clone(),
                    artifact["base"].clone(), artifact["head"].clone(), artifact["sha256"].clone(),
                ],
            )?.pop().ok_or_else(|| conflict("technical review requires current ontology review"))?)
        } else {
            None
        };
        Ok(ReviewContext { artifact, ontology })
    }

    fn require_review_ready(&self, id: &str) -> Result<(), Failure> {
        self.load_workflow_intake(id)?;
        if !self.workflow_phase_ready(id)? {
            return Err(conflict("workflow phase or task prerequisite is blocked"));
        }
        Ok(())
    }

    fn review_replay(
        &self,
        key: &[Value],
        claiming: bool,
        request_digest: &str,
    ) -> Result<Option<Value>, Failure> {
        let (table, columns) = if claiming {
            (CLAIM_TABLE, CLAIM_COLUMNS)
        } else {
            (RECEIPT_TABLE, RECEIPT_COLUMNS)
        };
        if let Some(mut row) = self
            .query(
                &format!(
                    "SELECT {columns}, request_digest FROM {table}
                      WHERE task_id = ?1 AND actor = ?2 AND idempotency_key = ?3"
                ),
                key,
            )?
            .pop()
        {
            if row["request_digest"] != request_digest {
                return Err(key_conflict());
            }
            row.as_object_mut()
                .ok_or_else(Failure::internal)?
                .remove("request_digest");
            return Ok(Some(row));
        }
        self.require_unused_preview_key(key)?;
        Ok(None)
    }

    fn latest_review_claim(
        &self,
        id: &str,
        context: &ReviewContext,
        stage: PreviewReviewStage,
    ) -> Result<Option<Value>, Failure> {
        Ok(self
            .query(
                "SELECT generation, actor, grant_id, digest, work_revision, state, recorded_at,
                    authority_lineage, expires_at, enrollment_event, artifact_event, base, head,
                    sha256, ontology_event, event_id
             FROM workflow_attempt_review_claims WHERE task_id = ?1 AND attempt = ?2 AND role = ?3
             ORDER BY generation DESC LIMIT 1",
                &[
                    json!(id),
                    context.artifact["attempt"].clone(),
                    json!(stage.role()),
                ],
            )?
            .pop())
    }

    pub(super) fn claim_preview_review_lease(&self, id: &str) -> Result<Value, Failure> {
        let node = self.signed_preview_review_node(id)?;
        if self.staged_working_pin(id)?.is_some() {
            return self.claim_working_review(&node);
        }
        self.require_unbudgeted_adapter(&node.path)?;
        let input: LeaseClaim = self.parse()?;
        let stage = PreviewReviewStage::for_role(&input.role)?;
        validate_binding(
            &input.workflow_digest,
            input.expected_revision,
            &input.review_grant_id,
            &input.idempotency_key,
        )?;
        if input.attempt <= 0
            || input.expected_generation < 0
            || !(1..=300).contains(&input.lease_seconds)
            || !valid_event_id(&input.enrollment_event_id)
            || !valid_event_id(&input.artifact_event_id)
            || input
                .ontology_event_id
                .as_deref()
                .is_some_and(|id| !valid_event_id(id))
            || input.ontology_event_id.is_some() != stage.technical()
        {
            return Err(Failure::bad_request(
                "invalid workflow reviewer lease request",
            ));
        }
        self.preview_review_package(id, &input.workflow_digest)?;
        let grant = self.require_review_grant(&node, stage, &input.review_grant_id)?;
        let key = [
            json!(id),
            json!(self.req.principal),
            json!(input.idempotency_key),
        ];
        let mut hash = Sha256::new();
        hash.update(b"workflow-preview-review-lease/v1\0");
        hash.update(&self.req.body);
        let request_digest = format!("{:x}", hash.finalize());
        if let Some(row) = self.review_replay(&key, true, &request_digest)? {
            return Ok(row);
        }
        self.require_task_not_deferred(id)?;
        self.require_worker_selection(&node, input.worker_selection.clone())?;

        if input.expected_state != stage.state() {
            return Err(stale());
        }
        let context = self.review_context(
            &node,
            Some(input.attempt),
            &input.workflow_digest,
            input.expected_revision,
            stage,
        )?;
        if !context.matches_events(
            &input.enrollment_event_id,
            &json!(input.artifact_event_id),
            &json!(input.ontology_event_id),
        ) {
            return Err(conflict(
                "workflow review claim refers to different attempt evidence",
            ));
        }
        self.require_review_ready(id)?;
        let lineage = self.preview_current_reviewer_lineage(&node, &context, &grant)?;
        let latest = self.latest_review_claim(id, &context, stage)?;
        let expected = if let Some(row) = latest {
            if row["expires_at"].as_i64().ok_or_else(Failure::internal)? > self.now_micros {
                return Err(conflict("workflow reviewer lease is still active"));
            }
            row["generation"].as_i64().ok_or_else(Failure::internal)?
        } else {
            0
        };
        if input.expected_generation != expected {
            return Err(conflict("workflow reviewer lease generation is stale"));
        }
        let generation = expected
            .checked_add(1)
            .ok_or_else(|| conflict("lease generation is exhausted"))?;
        let cap = self
            .query(
                "SELECT min(g.expires_at) AS cap FROM json_each(?1) l
             JOIN grants g ON g.id = json_extract(l.value, '$.id')",
                &[json!(lineage.to_string())],
            )?
            .pop()
            .ok_or_else(Failure::internal)?["cap"]
            .as_i64();
        let requested = self
            .now_micros
            .checked_add(input.lease_seconds * MICROS_PER_SECOND)
            .ok_or_else(Failure::internal)?;
        let expires = cap.map_or(requested, |seconds| {
            requested.min(seconds.saturating_mul(MICROS_PER_SECOND))
        });
        if expires <= self.now_micros {
            return Err(Failure::forbidden());
        }

        self.query(
            &format!(
                "INSERT INTO {CLAIM_TABLE}
                (task_id, attempt, role, generation, digest, work_revision, state, actor,
                 grant_id, authority_lineage, authority_expires_at, expires_at, enrollment_event,
                 artifact_event, base, head, sha256, ontology_event, event_id, idempotency_key,
                 request_digest, recorded_at)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                        ?17, ?18, ?19, ?20, ?21, ?22) RETURNING {CLAIM_COLUMNS}"
            ),
            &[
                json!(id),
                json!(input.attempt),
                json!(stage.role()),
                json!(generation),
                json!(input.workflow_digest),
                json!(input.expected_revision),
                json!(stage.state()),
                json!(self.req.principal),
                json!(grant.id),
                json!(lineage.to_string()),
                json!(cap),
                json!(expires),
                context.artifact["enrollment_event"].clone(),
                context.artifact["event_id"].clone(),
                context.artifact["base"].clone(),
                context.artifact["head"].clone(),
                context.artifact["sha256"].clone(),
                context.ontology_event().clone(),
                json!(self.req.event_id),
                json!(input.idempotency_key),
                json!(request_digest),
                json!(self.now_micros),
            ],
        )?
        .pop()
        .ok_or_else(Failure::internal)
    }

    pub(super) fn approve_preview_review(&self, id: &str, segment: &str) -> Result<Value, Failure> {
        let node = self.signed_preview_review_node(id)?;
        let attempt = segment.parse::<i64>().map_err(|_| not_found())?;
        if attempt <= 0 || segment != attempt.to_string() {
            return Err(not_found());
        }
        if self.staged_working_pin(id)?.is_some() {
            return self.decide_working_review(&node, attempt);
        }
        let input: ReviewDecision = self.parse()?;
        let stage = PreviewReviewStage::for_role(&input.role)?;
        validate_binding(
            &input.workflow_digest,
            input.expected_revision,
            &input.review_grant_id,
            &input.idempotency_key,
        )?;
        if input.lease_generation <= 0 || !valid_event_id(&input.enrollment_event_id) {
            return Err(Failure::bad_request("invalid workflow review approval"));
        }
        let step =
            PreviewReviewStep::for_decision(&input.transition, stage, &input.workflow_digest)?;
        input.review.validate(if stage.technical() {
            WorkflowAdapter::TechnicalReview
        } else {
            WorkflowAdapter::OntologyReview
        })?;
        let package = self.preview_review_package(id, &input.workflow_digest)?;
        let grant = self.require_review_grant(&node, stage, &input.review_grant_id)?;
        let attestation = input.review.attestation();
        let mut exact = json!([
            self.project,
            id,
            self.req.principal,
            input.idempotency_key,
            grant.id,
            input.workflow_digest,
            attempt,
            input.expected_revision,
            input.expected_state,
            input.role,
            input.transition,
            input.lease_generation,
            input.enrollment_event_id,
            attestation,
        ]);
        if let Some(policy) = &input.policy_evidence {
            exact
                .as_array_mut()
                .ok_or_else(Failure::internal)?
                .push(json!(policy));
        }
        let request_digest = digest_json(b"workflow-preview-review-approval/v1\0", &exact);
        let key = [
            json!(id),
            json!(self.req.principal),
            json!(input.idempotency_key),
        ];
        if let Some(row) = self.review_replay(&key, false, &request_digest)? {
            return Ok(row);
        }

        if input.expected_state != stage.state() {
            return Err(stale());
        }
        let context = self.review_context(
            &node,
            Some(attempt),
            &input.workflow_digest,
            input.expected_revision,
            stage,
        )?;
        if !context.matches_events(
            &input.enrollment_event_id,
            &attestation["artifact_event_id"],
            &attestation["ontology_event_id"],
        ) || ["base", "head", "sha256"]
            .iter()
            .any(|field| attestation[*field] != context.artifact[*field])
        {
            return Err(conflict("review attests to a different workflow artifact"));
        }
        self.require_review_ready(id)?;
        let lineage = self.preview_current_reviewer_lineage(&node, &context, &grant)?;
        let lease = self
            .latest_review_claim(id, &context, stage)?
            .filter(|lease| {
                lease["generation"] == input.lease_generation
                    && context.matches_lease(lease, stage, &grant, self.now_micros)
            })
            .ok_or_else(|| conflict("workflow reviewer lease is stale or expired"))?;
        let lineage = lineage.to_string();
        if lease["authority_lineage"].as_str() != Some(lineage.as_str()) {
            return Err(conflict("workflow reviewer lease authority has changed"));
        }
        step.evaluate(&package, context.rework_available())?;

        if stage.technical() && !step.requests_changes {
            self.record_lifecycle_review(
                id,
                json!(["preview", self.req.event_id]),
                input.policy_evidence.as_ref(),
            )?;
        } else if input.policy_evidence.is_some() {
            return Err(Failure::bad_request(
                "policy evidence requires technical approval",
            ));
        }

        let evidence_digest = digest_json(
            b"workflow-preview-review-evidence/v1\0",
            &json!([input.enrollment_event_id, lease["event_id"], attestation]),
        );
        // The receipt trigger applies the exact state edge in the same write.
        self.query(
            &format!(
                "INSERT INTO {RECEIPT_TABLE}
                (task_id, attempt, transition, digest, work_revision, from_state, to_state, role,
                 generation, actor, grant_id, authority_lineage, enrollment_event, artifact_event,
                 base, head, sha256, ontology_event, event_id, idempotency_key, request_digest,
                 verification, findings, evidence_digest, recorded_at)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17,
                        ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25) RETURNING {RECEIPT_COLUMNS}"
            ),
            &[
                json!(id),
                json!(attempt),
                json!(step.transition()),
                json!(input.workflow_digest),
                json!(input.expected_revision),
                json!(stage.state()),
                json!(step.next()),
                json!(stage.role()),
                json!(input.lease_generation),
                json!(self.req.principal),
                json!(grant.id),
                json!(lineage),
                context.artifact["enrollment_event"].clone(),
                context.artifact["event_id"].clone(),
                context.artifact["base"].clone(),
                context.artifact["head"].clone(),
                context.artifact["sha256"].clone(),
                context.ontology_event().clone(),
                json!(self.req.event_id),
                json!(input.idempotency_key),
                json!(request_digest),
                attestation["verification"].clone(),
                attestation["findings"].clone(),
                json!(evidence_digest),
                json!(self.now_micros),
            ],
        )?
        .pop()
        .ok_or_else(Failure::internal)
    }

    pub(super) fn preview_review_blocker(
        &self,
        node: &StoredNode,
        revision: i64,
        step: PreviewReviewStep,
    ) -> Result<Option<&'static str>, Failure> {
        let stage = step.stage;
        let grants = self.scoped_preview_review_grants(&node.path, stage.technical(), None)?;
        if grants.is_empty() {
            return Ok(Some("permission_denied"));
        }
        if self
            .work_state(&node.id)?
            .is_some_and(|work| work.pending_revision.is_some())
        {
            return Ok(Some("revision_pending"));
        }
        let digest = self.preview_review_digest(&node.id)?;
        let context = match self.review_context(node, None, &digest, revision, stage) {
            Ok(context) => context,
            Err(error) if error.status == 409 => return Ok(Some("revision_stale")),
            Err(error) => return Err(error),
        };
        if !self.workflow_phase_ready(&node.id)? {
            return Ok(Some("prerequisite_blocked"));
        }
        let lease = self.latest_review_claim(&node.id, &context, stage)?;
        let mut independent = false;
        for grant in &grants {
            let lineage = match self.preview_current_reviewer_lineage(node, &context, grant) {
                Ok(lineage) => lineage,
                Err(error) if error.status == 403 => continue,
                Err(error) => return Err(error),
            };
            independent = true;
            if step.requests_changes && !context.rework_available() {
                return Ok(Some("attempt_limit_reached"));
            }
            if lease.as_ref().is_some_and(|row| {
                context.matches_lease(row, stage, grant, self.now_micros)
                    && row["authority_lineage"].as_str() == Some(lineage.to_string().as_str())
            }) {
                return Ok(Some("review_evidence_required"));
            }
        }
        Ok(Some(if independent {
            "role_lease_required"
        } else {
            "not_independent"
        }))
    }

    pub(super) fn add_preview_review_readback(
        &self,
        id: &str,
        result: &mut Value,
    ) -> Result<(), Failure> {
        self.preview_review_node(id)?;
        let digest = self.preview_review_digest(id)?;
        self.preview_review_package(id, &digest)?;
        let args = [json!(id), json!(digest)];
        result["review_leases"] = json!(self.query(
            &format!(
                "SELECT {CLAIM_COLUMNS} FROM {CLAIM_TABLE} WHERE task_id = ?1 AND digest = ?2
                      ORDER BY attempt, role, generation"
            ),
            &args,
        )?);
        result["review_receipts"] = json!(self.query(
            &format!(
                "SELECT {RECEIPT_COLUMNS} FROM {RECEIPT_TABLE} WHERE task_id = ?1 AND digest = ?2
                      ORDER BY attempt, recorded_at, transition"
            ),
            &args,
        )?);
        Ok(())
    }
}

fn lease_is_live(lease: &Value, now: i64) -> bool {
    lease["recorded_at"]
        .as_i64()
        .is_some_and(|time| time <= now)
        && lease["expires_at"].as_i64().is_some_and(|time| time > now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workflow_registry::{REVIEWED_PREVIEW_DIGEST, REWORK_PREVIEW_DIGEST};

    #[test]
    fn preview_review_maps_both_signed_rejection_outcomes() {
        for (transition, stage) in [
            (
                "https://tixology.dev/workflows/reviewed-build#request-ontology-changes-transition",
                "ontology",
            ),
            (
                "https://tixology.dev/workflows/reviewed-build#request-technical-changes-transition",
                "technical",
            ),
        ] {
            assert_eq!(
                PreviewReviewStage::for_transition(transition).map(|step| step.name()),
                Some(stage)
            );
        }
    }

    #[test]
    fn preview_two_and_other_reviewer_roles_cannot_request_changes() {
        for (transition, stage, wrong) in [
            (
                ONTOLOGY_CHANGES,
                PreviewReviewStage::Ontology,
                PreviewReviewStage::Technical,
            ),
            (
                TECHNICAL_CHANGES,
                PreviewReviewStage::Technical,
                PreviewReviewStage::Ontology,
            ),
        ] {
            for (stage, digest) in [
                (stage, REVIEWED_PREVIEW_DIGEST),
                (wrong, REWORK_PREVIEW_DIGEST),
            ] {
                let error = PreviewReviewStep::for_decision(transition, stage, digest)
                    .err()
                    .expect("rejection needs the exact preview and role");
                assert_eq!(error.status, 400);
            }
            assert!(
                PreviewReviewStep::for_decision(transition, stage, REWORK_PREVIEW_DIGEST).is_ok()
            );
        }
    }

    #[test]
    fn preview_review_attempt_cap_denies_changes_but_keeps_both_approvals() {
        let package = &crate::workflow_packages::builtin(REWORK_PREVIEW_DIGEST)
            .unwrap()
            .unwrap()
            .package;
        for (attempt, expected) in [(7, true), (8, false)] {
            let context = ReviewContext {
                artifact: json!({"attempt": attempt, "digest": REWORK_PREVIEW_DIGEST}),
                ontology: None,
            };
            assert_eq!(context.rework_available(), expected);
            for edge in [ONTOLOGY_CHANGES, TECHNICAL_CHANGES] {
                let step = PreviewReviewStage::for_transition(edge).unwrap();
                let result = step.evaluate(package, context.rework_available());
                if expected {
                    assert!(result.is_ok(), "{edge}");
                } else {
                    let error = result.unwrap_err();
                    assert_eq!(error.status, 409);
                    assert_eq!(error.body["error"], "workflow rework attempt limit reached");
                }
            }
            for edge in [ONTOLOGY_APPROVE, TECHNICAL_APPROVE] {
                let step = PreviewReviewStage::for_transition(edge).unwrap();
                assert!(
                    step.evaluate(package, context.rework_available()).is_ok(),
                    "{edge}"
                );
            }
        }
    }
}
