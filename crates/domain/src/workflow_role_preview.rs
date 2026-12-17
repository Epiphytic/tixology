use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_workflow::{AdapterOperation, EventKind, Evidence, Facts};

use crate::{
    Failure, Operation,
    authority::{CLAIM, Grant, READ},
    forest::{StoredNode, not_found, tree},
    validate_id,
    workflow_artifacts::{Artifact, valid_sha256},
    workflow_enrollment::EnrollmentBinding,
    workflow_events::{ARTIFACT_READY, SUBMIT_TRANSITION, digest_json},
    workflow_packages::{CLAIM_RECEIPT, SUBMIT_RECEIPT, builtin},
    workflow_registry::{
        AdapterFamily, ENROLL_TRANSITION, REVIEWED_PREVIEW_DIGEST, StagedProfile,
        build_dispatch_preview_digest, integration_preview_digest, qualified_family,
        rework_preview_digest, role_preview_family,
    },
};

mod build_dispatch;
mod builder_ready;
mod builder_wake;
mod staged_claim;
mod staged_working;
pub(super) use staged_claim::{
    CLAIM_TRANSITION as STAGED_CLAIM_TRANSITION, EXPIRY_TRANSITION as STAGED_EXPIRY_TRANSITION,
};
pub(crate) use staged_working::STAGED_INVALIDATING_ROLE;

pub(super) use build_dispatch::{ARTIFACT_COMMITTED, START_BUILD, build_dispatch_transition};
pub use builder_wake::{expire_due_builder_wakes, next_builder_wake_deadline};

const BUILDER: &str = "https://tixology.dev/workflows/reviewed-build#builder";
const ONTOLOGY_READY: &str = "https://tixology.dev/workflows/reviewed-build#ontology-ready";
const MICROS_PER_SECOND: i64 = 1_000_000;
const MAX_REWORK_ATTEMPTS: i64 = 8;
const MAX_ATTEMPT_PATCH_BYTES: i64 = 256 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LeaseClaim {
    worker_selection: Option<tixology::execution_capabilities::WorkerSelection>,
    workflow_digest: String,
    expected_revision: i64,
    expected_state: String,
    attempt: i64,
    role: String,
    enrollment_grant_id: String,
    expected_generation: i64,
    #[serde(default, deserialize_with = "staged_claim::read_optional_sequence")]
    expected_sequence: Option<u64>,
    lease_seconds: i64,
    idempotency_key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttemptSubmit {
    workflow_digest: String,
    expected_revision: i64,
    expected_state: String,
    transition: String,
    role: String,
    lease_generation: i64,
    enrollment_grant_id: String,
    artifact: Artifact,
    idempotency_key: String,
}

#[derive(Deserialize)]
struct ReworkBuilderEnrollment {
    attempt: i64,
    enrollment_event: String,
    actor: String,
    grant_id: String,
    enrollment_issuer: String,
    intake_event: String,
    acceptance_actor: String,
    authority_lineage: String,
}

struct BuilderScope {
    grant: Grant,
    enrollment_event: String,
    rework: Option<ReworkBuilderEnrollment>,
}

struct FreshBuilderClaim<'a> {
    attempt: i64,
    state: &'a str,
    expected_generation: Option<i64>,
    lease_seconds: i64,
}

struct FreshBuilderLease {
    generation: i64,
    expires_at: i64,
}

fn conflict(message: &str) -> Failure {
    Failure::new(409, message)
}

fn stale() -> Failure {
    conflict("workflow attempt, digest, state or revision is stale")
}

fn key_conflict() -> Failure {
    conflict("workflow operation key was used for different input")
}

pub(super) fn attempt_number(segment: &str) -> Result<i64, Failure> {
    let value = segment.parse::<i64>().map_err(|_| not_found())?;
    if value <= 0 || segment != value.to_string() {
        return Err(not_found());
    }
    Ok(value)
}

fn replay(mut row: Value, request_digest: &str) -> Result<Value, Failure> {
    if row["request_digest"] != request_digest {
        return Err(key_conflict());
    }
    row.as_object_mut()
        .ok_or_else(Failure::internal)?
        .remove("request_digest");
    Ok(row)
}

impl Operation<'_> {
    pub(super) fn open_preview_attempt(
        &self,
        id: &str,
        digest: &str,
        revision: i64,
    ) -> Result<(), Failure> {
        self.query(
            "INSERT INTO workflow_attempts
             (task_id, attempt, digest, work_revision, enrollment_event, opened_at)
             VALUES (?1, 1, ?2, ?3, ?4, ?5)",
            &[
                json!(id),
                json!(digest),
                json!(revision),
                json!(self.req.event_id),
                json!(self.now_micros),
            ],
        )?;
        Ok(())
    }

    pub(super) fn preview_attempt_exists(&self, id: &str) -> Result<bool, Failure> {
        Ok(!self
            .query(
                "SELECT attempt FROM workflow_attempts WHERE task_id = ?1",
                &[json!(id)],
            )?
            .is_empty())
    }

    pub(super) fn preview_read_node(&self, id: &str) -> Result<StoredNode, Failure> {
        let node = self.load_node(id)?;
        if tree(&node.path) != "task" || !self.permitted("task", &node.path, READ)? {
            return Err(not_found());
        }
        Ok(node)
    }

    fn preview_pin_digest(&self, id: &str) -> Result<Option<String>, Failure> {
        let Some(pin) = self.workflow_pin(id)? else {
            return Ok(None);
        };
        let digest = pin["digest"].as_str().ok_or_else(Failure::internal)?;
        if role_preview_family(digest).is_none() {
            return Ok(None);
        }
        if rework_preview_digest(digest) {
            let package = self.pinned_workflow_package(digest)?;
            if !qualified_family(&package).is_some_and(AdapterFamily::supports_rework) {
                return Ok(None);
            }
        } else if digest == REVIEWED_PREVIEW_DIGEST {
            self.pinned_workflow_package(digest)?;
        }
        Ok(Some(digest.to_owned()))
    }

    pub(super) fn require_preview_signed_body(&self) -> Result<(), Failure> {
        if !matches!(self.mechanism, Some("nostr" | "jwt_dpop" | "oidc_dpop")) {
            return Err(Failure::new(
                403,
                "preview workflow requires a signed request body",
            ));
        }
        Ok(())
    }

    fn preview_binding(
        &self,
        id: &str,
        digest: String,
        revision: i64,
        grant_id: &str,
        key: &str,
    ) -> Result<EnrollmentBinding, Failure> {
        validate_id(grant_id)?;
        validate_id(key)?;
        if !valid_sha256(&digest) || revision <= 0 {
            return Err(Failure::bad_request("invalid workflow digest or revision"));
        }
        if role_preview_family(&digest).is_none()
            || self.preview_pin_digest(id)?.as_deref() != Some(digest.as_str())
        {
            return Err(stale());
        }
        if role_preview_family(&digest).is_some_and(AdapterFamily::is_review_role_preview) {
            self.require_preview_signed_body()?;
        }
        Ok(EnrollmentBinding {
            task: id.to_owned(),
            digest,
            revision,
        })
    }

    fn rework_builder_enrollment(
        &self,
        binding: &EnrollmentBinding,
        attempt: Option<i64>,
    ) -> Result<ReworkBuilderEnrollment, Failure> {
        let row = self
            .query(
                "SELECT e.attempt, e.enrollment_event, e.actor, e.grant_id, e.enrollment_issuer,
                        e.intake_event, e.acceptance_actor, e.authority_lineage
                 FROM workflow_attempt_effective_enrollments e
                 JOIN task_workflow_pins p ON p.task_id = e.task_id AND p.digest = e.digest
                    AND p.enrollment_issuer = e.enrollment_issuer
                 WHERE e.task_id = ?1 AND e.digest = ?2 AND e.work_revision = ?3
                   AND e.attempt = COALESCE(?4, (
                       SELECT MAX(attempt) FROM workflow_attempts WHERE task_id = ?1
                   ))",
                &[
                    json!(binding.task),
                    json!(binding.digest),
                    json!(binding.revision),
                    json!(attempt),
                ],
            )?
            .pop()
            .ok_or_else(stale)?;
        serde_json::from_value(row).map_err(|_| Failure::internal())
    }

    fn live_rework_builder_grant(
        &self,
        node: &StoredNode,
        enrollment: &ReworkBuilderEnrollment,
        grant_id: &str,
        actor: &str,
    ) -> Result<Grant, Failure> {
        if enrollment.actor != actor || enrollment.grant_id != grant_id {
            return Err(Failure::forbidden());
        }
        let grant = self
            .live_grant(grant_id)?
            .filter(|grant| {
                grant.recipient == enrollment.actor
                    && grant.issuer == enrollment.enrollment_issuer
                    && grant.tree == "task"
                    && grant.branch == node.path
                    && grant.actions == CLAIM
                    && grant.delegable == 0
            })
            .ok_or_else(Failure::forbidden)?;
        let lineage: Value =
            serde_json::from_str(&enrollment.authority_lineage).map_err(|_| Failure::internal())?;
        if self.claim_lineage(grant_id)? != lineage {
            return Err(Failure::forbidden());
        }
        Ok(grant)
    }

    pub(super) fn hold_builder_authority(
        &self,
        node: &StoredNode,
        revision: i64,
        grant_id: &str,
        actor: &str,
    ) -> Result<Grant, Failure> {
        let binding = EnrollmentBinding {
            task: node.id.clone(),
            digest: crate::workflow_registry::HOLD_PREVIEW_DIGEST.to_owned(),
            revision,
        };
        let enrollment = self.rework_builder_enrollment(&binding, Some(1))?;
        self.live_rework_builder_grant(node, &enrollment, grant_id, actor)
    }

    fn scoped_preview_builder(
        &self,
        binding: &EnrollmentBinding,
        node: &StoredNode,
        attempt: i64,
        grant_id: &str,
    ) -> Result<BuilderScope, Failure> {
        // Authorize the requested attempt before reading any cached receipt.
        // An exact replay may still be authorized after a replacement opens.
        if rework_preview_digest(&binding.digest) {
            return self.scoped_rework_builder(binding, node, Some(attempt), grant_id);
        }
        let (grant, enrollment) = self.scoped_artifact_enrollment(binding, node, grant_id)?;
        Ok(BuilderScope {
            grant,
            enrollment_event: enrollment["event_id"]
                .as_str()
                .ok_or_else(Failure::internal)?
                .to_owned(),
            rework: None,
        })
    }

    fn scoped_rework_builder(
        &self,
        binding: &EnrollmentBinding,
        node: &StoredNode,
        attempt: Option<i64>,
        grant_id: &str,
    ) -> Result<BuilderScope, Failure> {
        let enrollment = self.rework_builder_enrollment(binding, attempt)?;
        let grant =
            self.live_rework_builder_grant(node, &enrollment, grant_id, &self.req.principal)?;
        Ok(BuilderScope {
            grant,
            enrollment_event: enrollment.enrollment_event.clone(),
            rework: Some(enrollment),
        })
    }

    fn require_preview_attempt(
        &self,
        node: &StoredNode,
        binding: &EnrollmentBinding,
        attempt: i64,
        enrollment_event: &str,
        state: &str,
    ) -> Result<(), Failure> {
        if state != ARTIFACT_READY
            || (rework_preview_digest(&binding.digest) && attempt > MAX_REWORK_ATTEMPTS)
        {
            return Err(stale());
        }
        if binding.digest == crate::workflow_registry::PHASE_CHILD_PREVIEW_DIGEST
            && self.task_coverage_blocks_builder(&node.id)?
        {
            return Err(conflict("approved task coverage blocks the builder claim"));
        }
        if let Some(reason) = self.hold_blocks_builder(&node.id, attempt, &binding.digest)? {
            return Err(conflict(reason));
        }
        let work = self.work_state(&node.id)?;
        if work
            .as_ref()
            .map_or(node.version, |work| work.effective_revision)
            != binding.revision
            || work.is_some_and(|work| work.pending_revision.is_some())
        {
            return Err(stale());
        }
        self.load_workflow_intake(&node.id)?;
        if !self.workflow_phase_ready(&node.id)? {
            return Err(conflict("workflow phase or task prerequisite is blocked"));
        }
        let current = self.query(
            "SELECT a.attempt FROM workflow_attempts a
             JOIN task_workflow_pins p ON p.task_id = a.task_id AND p.digest = a.digest
             WHERE a.task_id = ?1 AND a.attempt = ?2 AND a.digest = ?3 AND a.work_revision = ?4
               AND a.enrollment_event = ?5 AND p.state = ?6
               AND NOT EXISTS (SELECT 1 FROM workflow_attempts newer
                               WHERE newer.task_id = a.task_id AND newer.attempt > a.attempt)
               AND NOT EXISTS (SELECT 1 FROM workflow_attempt_receipts receipt
                               WHERE receipt.task_id = a.task_id AND receipt.attempt = a.attempt
                                 AND receipt.transition = ?7)",
            &[
                json!(node.id),
                json!(attempt),
                json!(binding.digest),
                json!(binding.revision),
                json!(enrollment_event),
                json!(ARTIFACT_READY),
                json!(SUBMIT_TRANSITION),
            ],
        )?;
        if current.is_empty() {
            return Err(stale());
        }
        Ok(())
    }

    // A receipt is replayed only by its original route. Every route shares
    // one operation key namespace for subsequent writes.
    pub(super) fn require_unused_preview_key(&self, args: &[Value]) -> Result<(), Failure> {
        let used = self.query(
            "SELECT 1 AS used FROM workflow_attempt_operation_keys
             WHERE task_id = ?1 AND actor = ?2 AND idempotency_key = ?3 LIMIT 1",
            args,
        )?;
        if !used.is_empty() {
            return Err(key_conflict());
        }
        Ok(())
    }

    fn fresh_builder_lease(
        &self,
        node: &StoredNode,
        binding: &EnrollmentBinding,
        scope: &BuilderScope,
        claim: FreshBuilderClaim<'_>,
    ) -> Result<FreshBuilderLease, Failure> {
        self.require_task_not_deferred(&node.id)?;
        self.require_preview_attempt(
            node,
            binding,
            claim.attempt,
            &scope.enrollment_event,
            claim.state,
        )?;

        let latest = self
            .query(
                "SELECT generation, expires_at FROM workflow_role_lease_claims
             WHERE task_id = ?1 AND attempt = ?2 AND role = ?3
             ORDER BY generation DESC LIMIT 1",
                &[json!(node.id), json!(claim.attempt), json!(BUILDER)],
            )?
            .pop();
        let expected = if let Some(latest) = latest {
            let generation = latest["generation"]
                .as_i64()
                .ok_or_else(Failure::internal)?;
            if latest["expires_at"]
                .as_i64()
                .ok_or_else(Failure::internal)?
                > self.now_micros
                && !self.builder_hold_fenced(
                    &node.id,
                    claim.attempt,
                    generation,
                    &binding.digest,
                )?
            {
                return Err(conflict("workflow builder lease is still active"));
            }
            generation
        } else {
            0
        };
        if claim
            .expected_generation
            .is_some_and(|requested| requested != expected)
        {
            return Err(conflict("workflow builder lease generation is stale"));
        }
        let generation = expected
            .checked_add(1)
            .ok_or_else(|| conflict("lease generation is exhausted"))?;
        let requested = self
            .now_micros
            .checked_add(claim.lease_seconds * MICROS_PER_SECOND)
            .ok_or_else(Failure::internal)?;
        let expires_at = scope.grant.expires_at.map_or(requested, |seconds| {
            requested.min(seconds.saturating_mul(MICROS_PER_SECOND))
        });
        if expires_at <= self.now_micros {
            return Err(Failure::forbidden());
        }
        Ok(FreshBuilderLease {
            generation,
            expires_at,
        })
    }

    pub(super) fn claim_preview_lease(&self, id: &str) -> Result<Value, Failure> {
        let node = self.preview_read_node(id)?;
        let input: LeaseClaim = self.parse()?;
        if input.attempt <= 0
            || input.expected_generation < 0
            || !(1..=300).contains(&input.lease_seconds)
            || input.role != BUILDER
        {
            return Err(Failure::bad_request("invalid builder lease request"));
        }
        match StagedProfile::recognize(&input.workflow_digest) {
            Some(profile) if profile.supports_working_roles() => {
                return self.claim_working_builder(&node, &input);
            }
            Some(StagedProfile::BuilderClaim) => {
                self.require_unbudgeted_adapter(&node.path)?;
                return self.claim_staged_builder(&node, &input);
            }
            _ => {}
        }
        self.require_unbudgeted_adapter(&node.path)?;
        if input.expected_sequence.is_some() {
            return Err(Failure::bad_request(
                "expected_sequence requires a staged workflow claim",
            ));
        }
        let binding = self.preview_binding(
            id,
            input.workflow_digest,
            input.expected_revision,
            &input.enrollment_grant_id,
            &input.idempotency_key,
        )?;
        let scope = self.scoped_preview_builder(
            &binding,
            &node,
            input.attempt,
            &input.enrollment_grant_id,
        )?;
        let key = [
            json!(id),
            json!(self.req.principal),
            json!(input.idempotency_key),
        ];
        let request_digest = format!("{:x}", Sha256::digest(&self.req.body));
        if let Some(prior) = self
            .query(
                &format!(
                    "SELECT {CLAIM_RECEIPT}, request_digest FROM workflow_role_lease_claims
                       WHERE task_id = ?1 AND holder = ?2 AND idempotency_key = ?3"
                ),
                &key,
            )?
            .pop()
        {
            return replay(prior, &request_digest);
        }
        self.require_unused_preview_key(&key)?;
        self.require_worker_selection(&node, input.worker_selection.clone())?;
        self.enforce_lifecycle_claim(id)?;
        let lease = self.fresh_builder_lease(
            &node,
            &binding,
            &scope,
            FreshBuilderClaim {
                attempt: input.attempt,
                state: &input.expected_state,
                expected_generation: Some(input.expected_generation),
                lease_seconds: input.lease_seconds,
            },
        )?;
        self.query(
            &format!(
                "INSERT INTO workflow_role_lease_claims
             (task_id, attempt, role, generation, digest, work_revision, state,
              holder, grant_id, expires_at, event_id, idempotency_key, request_digest, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
             RETURNING {CLAIM_RECEIPT}"
            ),
            &[
                json!(id),
                json!(input.attempt),
                json!(BUILDER),
                json!(lease.generation),
                json!(binding.digest),
                json!(binding.revision),
                json!(ARTIFACT_READY),
                json!(self.req.principal),
                json!(scope.grant.id),
                json!(lease.expires_at),
                json!(self.req.event_id),
                json!(input.idempotency_key),
                json!(request_digest),
                json!(self.now_micros),
            ],
        )?
        .pop()
        .ok_or_else(Failure::internal)
    }

    pub(super) fn submit_preview_artifact(
        &self,
        id: &str,
        segment: &str,
    ) -> Result<Value, Failure> {
        let node = self.preview_read_node(id)?;
        let attempt = attempt_number(segment)?;
        if self.staged_working_pin(id)?.is_some() {
            return self.submit_working_artifact(&node, attempt, &self.parse()?);
        }
        let input: AttemptSubmit = self.parse()?;
        if input.lease_generation <= 0
            || input.role != BUILDER
            || input.transition != SUBMIT_TRANSITION
        {
            return Err(Failure::bad_request("invalid workflow builder submission"));
        }
        let binding = self.preview_binding(
            id,
            input.workflow_digest,
            input.expected_revision,
            &input.enrollment_grant_id,
            &input.idempotency_key,
        )?;
        let scope =
            self.scoped_preview_builder(&binding, &node, attempt, &input.enrollment_grant_id)?;
        let grant = &scope.grant;
        input.artifact.validate()?;
        if integration_preview_digest(&binding.digest)
            && (!crate::workflow_integration_preview::github_commit_id(&input.artifact.base)
                || !crate::workflow_integration_preview::github_commit_id(&input.artifact.head))
        {
            return Err(Failure::bad_request(
                "integration preview requires SHA-1 artifact commits",
            ));
        }
        let key = [
            json!(id),
            json!(self.req.principal),
            json!(input.idempotency_key),
        ];
        let mut evidence = input.artifact.evidence();
        let request_digest = digest_json(
            b"tixology-workflow-attempt-submit-v1\0",
            &json!([
                id,
                self.req.principal,
                attempt,
                input.lease_generation,
                input.role,
                grant.id,
                binding.digest,
                binding.revision,
                input.expected_state,
                input.transition,
                evidence,
            ]),
        );
        if let Some(prior) = self
            .query(
                &format!(
                    "SELECT {SUBMIT_RECEIPT}, request_digest FROM workflow_attempt_receipts
                      WHERE task_id = ?1 AND actor = ?2 AND idempotency_key = ?3"
                ),
                &key,
            )?
            .pop()
        {
            return replay(prior, &request_digest);
        }
        self.require_unused_preview_key(&key)?;
        self.enforce_lifecycle_claim(id)?;
        self.require_preview_attempt(
            &node,
            &binding,
            attempt,
            &scope.enrollment_event,
            &input.expected_state,
        )?;
        let lease_event = self
            .active_builder_lease_event(&binding, attempt, Some(input.lease_generation), &grant.id)?
            .ok_or_else(|| conflict("workflow builder lease is stale or expired"))?;

        let build_start = if build_dispatch_preview_digest(&binding.digest) {
            Some(
                self.build_start_event(id, attempt, &lease_event)?
                    .ok_or_else(|| {
                        conflict("workflow builder lease must start before artifact submission")
                    })?,
            )
        } else {
            None
        };
        let (next, required_evidence) = if build_start.is_some() {
            (
                ARTIFACT_COMMITTED,
                [Evidence::Artifact, Evidence::BuilderStart]
                    .into_iter()
                    .collect(),
            )
        } else {
            (ONTOLOGY_READY, [Evidence::Artifact].into_iter().collect())
        };
        let package = &builtin(&binding.digest)?
            .ok_or_else(Failure::internal)?
            .package;
        let (_, event, _) = package
            .steps_at(ARTIFACT_READY)
            .find(|(role, _, rule)| {
                *role == BUILDER
                    && rule.id() == SUBMIT_TRANSITION
                    && rule.operation() == Some(AdapterOperation::SubmitArtifact)
            })
            .ok_or_else(Failure::internal)?;
        let mut facts = Facts::new(true, true, true);
        facts.active_role_lease = true;
        let transition = package
            .evaluate(
                ARTIFACT_READY,
                BUILDER,
                event,
                EventKind::Signed,
                facts,
                &required_evidence,
            )
            .map_err(|_| conflict("workflow transition guard did not match"))?;
        if transition.id() != SUBMIT_TRANSITION || transition.next_state() != next {
            return Err(Failure::internal());
        }

        if let Some(build_start) = build_start {
            evidence["build_start_event_id"] = json!(build_start);
        }
        evidence["enrollment_event_id"] = json!(scope.enrollment_event);
        evidence["lease_event_id"] = json!(lease_event);
        let evidence_digest = digest_json(b"tixology-workflow-attempt-evidence-v1\0", &evidence);
        let artifact = input.artifact;
        if scope.rework.is_some() {
            self.require_fresh_rework_artifact(id, attempt, &artifact)?;
        }
        self.query(
            "INSERT INTO workflow_attempt_artifacts (task_id, attempt, event_id, sha256, base, head, bytes, patch)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            &[
                json!(id), json!(attempt), json!(self.req.event_id), json!(artifact.sha256),
                json!(artifact.base), json!(artifact.head), json!(artifact.patch.len()), json!(artifact.patch),
            ],
        )?;
        if let Some(enrollment) = scope.rework {
            self.query(
                "INSERT INTO workflow_attempt_builder_evidence
                 (task_id, attempt, digest, work_revision, generation, actor, grant_id, event_id,
                  enrollment_event, intake_event, acceptance_actor, enrollment_issuer,
                  authority_lineage, recorded_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                &[
                    json!(id),
                    json!(attempt),
                    json!(binding.digest),
                    json!(binding.revision),
                    json!(input.lease_generation),
                    json!(enrollment.actor),
                    json!(enrollment.grant_id),
                    json!(self.req.event_id),
                    json!(enrollment.enrollment_event),
                    json!(enrollment.intake_event),
                    json!(enrollment.acceptance_actor),
                    json!(enrollment.enrollment_issuer),
                    json!(enrollment.authority_lineage),
                    json!(self.now_micros),
                ],
            )?;
        } else if binding.digest == REVIEWED_PREVIEW_DIGEST {
            let lineage = self.claim_lineage(&grant.id)?;
            let staged = self.query(
                "INSERT INTO workflow_attempt_builder_evidence
                 (task_id, attempt, digest, work_revision, generation, actor, grant_id, event_id,
                  enrollment_event, intake_event, acceptance_actor, enrollment_issuer,
                  authority_lineage, recorded_at)
                 SELECT e.task_id, ?2, e.digest, e.work_revision, ?5, e.actor, e.authority_grant, ?8,
                        e.event_id, i.event_id, i.acceptance_actor, p.enrollment_issuer, ?10, ?11
                 FROM workflow_transition_receipts e
                 JOIN task_workflow_pins p ON p.task_id = e.task_id AND p.digest = e.digest
                 JOIN workflow_transition_receipts i
                   ON i.task_id = e.task_id AND i.digest = e.digest
                  AND i.work_revision = e.work_revision AND i.transition = ?12 AND i.to_state = e.from_state
                  AND i.event_id = json_extract(e.evidence, '$.intake_event_id')
                 WHERE e.task_id = ?1 AND e.digest = ?3 AND e.work_revision = ?4
                   AND e.transition = ?13 AND e.event_id = ?9 AND e.actor = ?6
                   AND e.authority_grant = ?7 AND e.acceptance_actor = i.acceptance_actor
                   AND p.enrollment_issuer = json_extract(e.evidence, '$.issuer')
                 RETURNING task_id",
                &[
                    json!(id), json!(attempt), json!(binding.digest), json!(binding.revision),
                    json!(input.lease_generation), json!(self.req.principal), json!(grant.id),
                    json!(self.req.event_id), json!(scope.enrollment_event),
                    json!(lineage.to_string()), json!(self.now_micros),
                    json!(AdapterFamily::ReviewedRolePreview.intake_transition()),
                    json!(ENROLL_TRANSITION),
                ],
            )?;
            if staged.is_empty() {
                return Err(conflict(
                    "workflow builder evidence requires the exact enrollment and intake",
                ));
            }
        }
        // This insert applies the state change through the receipt trigger.
        self.query(
            &format!(
                "INSERT INTO workflow_attempt_receipts
             (task_id, attempt, transition, digest, work_revision, from_state, to_state, role,
              generation, actor, grant_id, event_id, artifact_event, idempotency_key,
              request_digest, evidence_digest, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?12, ?13, ?14, ?15, ?16)
             RETURNING {SUBMIT_RECEIPT}"
            ),
            &[
                json!(id),
                json!(attempt),
                json!(SUBMIT_TRANSITION),
                json!(binding.digest),
                json!(binding.revision),
                json!(ARTIFACT_READY),
                json!(next),
                json!(BUILDER),
                json!(input.lease_generation),
                json!(self.req.principal),
                json!(grant.id),
                json!(self.req.event_id),
                json!(input.idempotency_key),
                json!(request_digest),
                json!(evidence_digest),
                json!(self.now_micros),
            ],
        )?
        .pop()
        .ok_or_else(Failure::internal)
    }

    fn active_builder_lease_event(
        &self,
        binding: &EnrollmentBinding,
        attempt: i64,
        generation: Option<i64>,
        grant_id: &str,
    ) -> Result<Option<String>, Failure> {
        let lease = self
            .query(
                "SELECT l.event_id, l.generation FROM workflow_role_lease_claims l
             WHERE l.task_id = ?1 AND l.attempt = ?2 AND l.role = ?3 AND l.generation = COALESCE(?4, l.generation)
               AND l.holder = ?5 AND l.grant_id = ?6 AND l.recorded_at <= ?7 AND l.expires_at > ?7
               AND l.digest = ?8 AND l.work_revision = ?9 AND l.state = ?10
               AND NOT EXISTS (SELECT 1 FROM workflow_role_lease_claims newer
                               WHERE newer.task_id = l.task_id AND newer.attempt = l.attempt
                                 AND newer.role = l.role AND newer.generation > l.generation)",
                &[
                    json!(binding.task),
                    json!(attempt),
                    json!(BUILDER),
                    json!(generation),
                    json!(self.req.principal),
                    json!(grant_id),
                    json!(self.now_micros),
                    json!(binding.digest),
                    json!(binding.revision),
                    json!(ARTIFACT_READY),
                ],
            )?
            .pop();
        let Some(lease) = lease else {
            return Ok(None);
        };
        let generation = lease["generation"].as_i64().ok_or_else(Failure::internal)?;
        if self.builder_hold_fenced(&binding.task, attempt, generation, &binding.digest)? {
            return Ok(None);
        }
        Ok(Some(
            lease["event_id"]
                .as_str()
                .ok_or_else(Failure::internal)?
                .to_owned(),
        ))
    }

    fn rework_submit_blocker(
        &self,
        node: &StoredNode,
        digest: &str,
        revision: i64,
    ) -> Result<Option<&'static str>, Failure> {
        let binding = EnrollmentBinding {
            task: node.id.clone(),
            digest: digest.to_owned(),
            revision,
        };
        let enrollment = match self.rework_builder_enrollment(&binding, None) {
            Ok(enrollment) => enrollment,
            Err(error) if error.status == 409 => return Ok(Some("revision_stale")),
            Err(error) => return Err(error),
        };
        match self.live_rework_builder_grant(
            node,
            &enrollment,
            &enrollment.grant_id,
            &self.req.principal,
        ) {
            Ok(_) => {}
            Err(error) if error.status == 403 => return Ok(Some("permission_denied")),
            Err(error) => return Err(error),
        }
        if self
            .work_state(&node.id)?
            .is_some_and(|work| work.pending_revision.is_some())
        {
            return Ok(Some("revision_pending"));
        }
        if !self.workflow_phase_ready(&node.id)? {
            return Ok(Some("prerequisite_blocked"));
        }
        let Some(lease) = self.active_builder_lease_event(
            &binding,
            enrollment.attempt,
            None,
            &enrollment.grant_id,
        )?
        else {
            return Ok(Some("role_lease_required"));
        };
        if build_dispatch_preview_digest(digest)
            && self
                .build_start_event(&node.id, enrollment.attempt, &lease)?
                .is_none()
        {
            return Ok(Some("start_required"));
        }
        Ok(Some("artifact_evidence_required"))
    }

    fn require_fresh_rework_artifact(
        &self,
        id: &str,
        attempt: i64,
        artifact: &Artifact,
    ) -> Result<(), Failure> {
        let history = self
            .query(
                "SELECT COALESCE(SUM(artifact.bytes), 0) AS bytes,
                        COALESCE(MAX(CASE
                            WHEN artifact.attempt < ?2 AND (artifact.head = ?3 OR artifact.sha256 = ?4)
                            AND (reusable.event_id IS NULL OR NOT EXISTS (
                                SELECT 1 FROM workflow_changed_head_rework_enrollments
                                WHERE task_id = ?1 AND attempt = ?2
                            )) THEN 1 ELSE 0 END), 0) AS reused
                 FROM workflow_attempt_artifacts artifact
                 LEFT JOIN workflow_changed_head_reusable_artifacts reusable
                   ON reusable.task_id = artifact.task_id AND reusable.attempt = artifact.attempt
                  AND reusable.event_id = artifact.event_id
                  AND reusable.head = ?3 AND reusable.sha256 = ?4 AND reusable.base = ?5
                 WHERE artifact.task_id = ?1",
                &[
                    json!(id),
                    json!(attempt),
                    json!(artifact.head),
                    json!(artifact.sha256),
                    json!(artifact.base),
                ],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        if history["reused"] == 1 {
            return Err(conflict(
                "workflow rework requires a fresh head and patch SHA-256",
            ));
        }
        let bytes = history["bytes"].as_i64().ok_or_else(Failure::internal)?;
        if bytes > MAX_ATTEMPT_PATCH_BYTES - artifact.patch.len() as i64 {
            return Err(conflict(
                "workflow attempt patches exceed the task byte limit",
            ));
        }
        Ok(())
    }

    pub(super) fn preview_submit_blocker(
        &self,
        node: &StoredNode,
        digest: &str,
        revision: i64,
    ) -> Result<Option<&'static str>, Failure> {
        if let Some(reason) = self.hold_blocks_builder(&node.id, 1, digest)? {
            return Ok(Some(reason));
        }
        if rework_preview_digest(digest) {
            return self.rework_submit_blocker(node, digest, revision);
        }
        let blocker = self.artifact_blocker(node, digest, revision)?;
        if blocker != Some("artifact_evidence_required") {
            return Ok(blocker);
        }
        let live = self.query(
            "SELECT l.generation FROM workflow_role_lease_claims l
             JOIN workflow_attempts a USING (task_id, attempt)
             JOIN workflow_transition_receipts enrollment
               ON enrollment.task_id = a.task_id AND enrollment.event_id = a.enrollment_event
             WHERE l.task_id = ?1 AND l.role = ?2 AND l.holder = ?3 AND l.recorded_at <= ?4 AND l.expires_at > ?4
               AND l.work_revision = ?5 AND l.grant_id = enrollment.authority_grant
               AND l.digest = ?7 AND a.digest = l.digest
               AND NOT EXISTS (SELECT 1 FROM workflow_attempt_receipts receipt
                               WHERE receipt.task_id = l.task_id AND receipt.attempt = l.attempt
                                 AND receipt.transition = ?6)
               AND NOT EXISTS (SELECT 1 FROM workflow_attempts newer
                               WHERE newer.task_id = a.task_id AND newer.attempt > a.attempt)
               AND NOT EXISTS (SELECT 1 FROM workflow_role_lease_claims newer
                               WHERE newer.task_id = l.task_id AND newer.attempt = l.attempt
                                 AND newer.role = l.role AND newer.generation > l.generation)",
            &[
                json!(node.id),
                json!(BUILDER),
                json!(self.req.principal),
                json!(self.now_micros),
                json!(revision),
                json!(SUBMIT_TRANSITION),
                json!(digest),
            ],
        )?;
        if live.is_empty() {
            return Ok(Some("role_lease_required"));
        }
        Ok(blocker)
    }

    pub(super) fn read_preview_artifact(
        &self,
        id: &str,
        segment: &str,
        sha: &str,
    ) -> Result<Value, Failure> {
        self.preview_read_node(id)?;
        let attempt = attempt_number(segment)?;
        if !valid_sha256(sha) {
            return Err(not_found());
        }
        if self.staged_working_pin(id)?.is_some() {
            if attempt != 1 {
                return Err(not_found());
            }
            let mut artifact = self.query(
                "SELECT a.task_id, 1 AS attempt, a.event_id, a.sha256, a.base, a.head, a.bytes, a.patch,
                        e.digest AS workflow_digest, e.work_revision
                 FROM workflow_working_artifacts a JOIN workflow_working_role_events e
                   ON e.task_id = a.task_id AND e.event_id = a.event_id AND e.artifact_event_id = a.event_id
                 JOIN task_workflow_pins p ON p.task_id = e.task_id AND p.digest = e.digest
                 WHERE a.task_id = ?1 AND a.sha256 = ?2 AND e.transition = ?3
                 ORDER BY e.sequence DESC LIMIT 1",
                &[json!(id), json!(sha), json!(SUBMIT_TRANSITION)],
            )?.pop().ok_or_else(not_found)?;
            self.project_working_artifact_attachment(&mut artifact)?;
            return Ok(artifact);
        }
        let digest = self.preview_pin_digest(id)?.ok_or_else(not_found)?;
        self.query(
            "SELECT a.task_id, a.attempt, a.event_id, a.sha256, a.base, a.head, a.bytes, a.patch,
                    r.digest AS workflow_digest, r.work_revision
             FROM workflow_attempt_artifacts a JOIN workflow_attempt_receipts r
               ON r.task_id = a.task_id AND r.attempt = a.attempt AND r.artifact_event = a.event_id
             JOIN task_workflow_pins p ON p.task_id = a.task_id AND p.digest = r.digest
             WHERE a.task_id = ?1 AND a.attempt = ?2 AND a.sha256 = ?3 AND r.digest = ?4
               AND r.transition = ?5",
            &[
                json!(id),
                json!(attempt),
                json!(sha),
                json!(digest),
                json!(SUBMIT_TRANSITION),
            ],
        )?
        .pop()
        .ok_or_else(not_found)
    }
}
