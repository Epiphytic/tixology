use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use tixology_workflow::{AdapterOperation, EventKind, Evidence, Facts, Package};

use crate::{
    Failure, Operation,
    authority::READ,
    forest::{StoredNode, not_found, tree},
    validate_id,
    workflow_artifacts::valid_sha256,
    workflow_enrollment::EnrollmentBinding,
    workflow_events::{ARTIFACT_READY, digest_json},
    workflow_integration_preview::{independent_of, lineage_mentions, stored_lineage},
    workflow_packages::StoredWorkflowPackage,
    workflow_registry::{
        AdapterFamily, StagedProfile, changed_head_preview_digest, qualified_family,
        rework_preview_digest,
    },
};

const REWORK_STATE: &str = "https://tixology.dev/workflows/reviewed-build#rework-enrollment";
const ENROLL_EVENT: &str = "https://tixology.dev/workflows/reviewed-build#enroll-rework";
pub(super) const ENROLL_TRANSITION: &str =
    "https://tixology.dev/workflows/reviewed-build#enroll-rework-transition";
pub(super) const BUILDER_ROLE: &str = "https://tixology.dev/workflows/reviewed-build#builder";
const MAX_ATTEMPTS: i64 = 8;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ReworkKind {
    ReviewRejection,
    ChangedHead,
}

impl ReworkKind {
    fn name(self) -> &'static str {
        match self {
            Self::ReviewRejection => "review_rejection",
            Self::ChangedHead => "changed_head",
        }
    }

    pub(super) fn binding_table(self) -> &'static str {
        match self {
            Self::ReviewRejection => "workflow_rework_grant_bindings",
            Self::ChangedHead => "workflow_changed_head_rework_grant_bindings",
        }
    }

    fn enrollment_table(self) -> &'static str {
        match self {
            Self::ReviewRejection => "workflow_rework_enrollments",
            Self::ChangedHead => "workflow_changed_head_rework_enrollments",
        }
    }

    pub(super) fn source_columns(self) -> (&'static str, &'static str) {
        match self {
            Self::ReviewRejection => ("rejected_attempt", "rejection_event"),
            Self::ChangedHead => ("invalidated_attempt", "invalidation_event"),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct ReworkBasis<'a> {
    pub(super) kind: ReworkKind,
    pub(super) prior_attempt: i64,
    pub(super) event: &'a str,
}

impl<'a> ReworkBasis<'a> {
    pub(super) fn resolve(
        rejection: (Option<i64>, Option<&'a str>),
        invalidation: (Option<i64>, Option<&'a str>),
        digest: &str,
    ) -> Result<Self, Failure> {
        match (rejection, invalidation) {
            ((Some(prior_attempt), Some(event)), (None, None)) => Ok(Self {
                kind: ReworkKind::ReviewRejection,
                prior_attempt,
                event,
            }),
            ((None, None), (Some(prior_attempt), Some(event)))
                if changed_head_preview_digest(digest)
                    || StagedProfile::working(digest).is_some() =>
            {
                Ok(Self {
                    kind: ReworkKind::ChangedHead,
                    prior_attempt,
                    event,
                })
            }
            _ => Err(Failure::bad_request(
                "provide one complete rework basis for the pinned workflow",
            )),
        }
    }
}

// Treat a missing field as absent while refusing an explicit null.
pub(super) fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReworkBinding {
    pub(super) task: String,
    pub(super) digest: String,
    pub(super) revision: i64,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    rejected_attempt: Option<i64>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    rejection_event_id: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    invalidated_attempt: Option<i64>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    invalidation_event_id: Option<String>,
    pub(super) next_attempt: i64,
    pub(super) expected_binding_generation: i64,
}

impl ReworkBinding {
    pub(super) fn enrollment_binding(&self) -> EnrollmentBinding {
        EnrollmentBinding {
            task: self.task.clone(),
            digest: self.digest.clone(),
            revision: self.revision,
        }
    }

    pub(super) fn basis(&self) -> Result<ReworkBasis<'_>, Failure> {
        ReworkBasis::resolve(
            (self.rejected_attempt, self.rejection_event_id.as_deref()),
            (
                self.invalidated_attempt,
                self.invalidation_event_id.as_deref(),
            ),
            &self.digest,
        )
    }

    pub(super) fn validate(&self) -> Result<(), Failure> {
        let basis = self.basis()?;
        validate_attempt(basis.prior_attempt, self.next_attempt, basis.event)?;
        if self.expected_binding_generation < 0 || self.revision < 0 {
            return Err(Failure::bad_request(
                "invalid rework revision or generation",
            ));
        }
        Ok(())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ReworkEnrollment {
    workflow_digest: String,
    expected_state: String,
    expected_revision: i64,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    rejected_attempt: Option<i64>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    rejection_event_id: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    invalidated_attempt: Option<i64>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    invalidation_event_id: Option<String>,
    enrollment_grant_id: String,
    idempotency_key: String,
}

impl ReworkEnrollment {
    fn basis(&self) -> Result<ReworkBasis<'_>, Failure> {
        ReworkBasis::resolve(
            (self.rejected_attempt, self.rejection_event_id.as_deref()),
            (
                self.invalidated_attempt,
                self.invalidation_event_id.as_deref(),
            ),
            &self.workflow_digest,
        )
    }
}

struct ReworkIntake {
    issuer: String,
    intake_event: String,
    acceptance_actor: String,
    review: Value,
}

fn validate_attempt(rejected: i64, next: i64, event: &str) -> Result<(), Failure> {
    if !(1..MAX_ATTEMPTS).contains(&rejected) || next != rejected + 1 || !valid_sha256(event) {
        return Err(Failure::bad_request(
            "invalid rework attempt or rejection event",
        ));
    }
    Ok(())
}

fn stale() -> Failure {
    Failure::new(
        409,
        "workflow rework state, revision, rejection or binding is stale",
    )
}

fn text_field(row: &Value, key: &str) -> Result<String, Failure> {
    row[key]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(Failure::internal)
}

impl Operation<'_> {
    fn changed_head_participants(
        &self,
        task: &str,
        invalidated_attempt: i64,
    ) -> Result<Vec<Value>, Failure> {
        self.query(
            "SELECT DISTINCT actor, authority_lineage FROM workflow_changed_head_prior_participants
             WHERE task_id = ?1 AND invalidated_attempt <= ?2",
            &[json!(task), json!(invalidated_attempt)],
        )
    }

    fn check_prospective_replacement_roles(
        &self,
        task: &str,
        basis: ReworkBasis<'_>,
        issuer: &str,
        builder: &str,
    ) -> Result<(), Failure> {
        for prior in self.changed_head_participants(task, basis.prior_attempt)? {
            let lineage = stored_lineage(&prior, "authority_lineage")?;
            for actor in [issuer, builder] {
                if prior["actor"] == actor || lineage_mentions(&lineage, actor)? {
                    return Err(Failure::forbidden());
                }
            }
        }
        Ok(())
    }

    fn require_independent_replacement_role(
        &self,
        task: &str,
        invalidated_attempt: i64,
        actor: &str,
        lineage: &Value,
    ) -> Result<(), Failure> {
        for prior in self.changed_head_participants(task, invalidated_attempt)? {
            independent_of(
                actor,
                lineage,
                &text_field(&prior, "actor")?,
                Some(stored_lineage(&prior, "authority_lineage")?),
            )?;
        }
        Ok(())
    }

    pub(super) fn require_independent_replacement_reviewer(
        &self,
        task: &str,
        attempt: i64,
        actor: &str,
        lineage: &Value,
    ) -> Result<(), Failure> {
        if attempt > 1 {
            self.require_independent_replacement_role(task, attempt - 1, actor, lineage)?;
        }
        Ok(())
    }

    pub(super) fn rework_preview_package(
        &self,
        task: &str,
        digest: &str,
    ) -> Result<Package, Failure> {
        if !rework_preview_digest(digest) {
            return Err(stale());
        }
        match self.task_pinned_workflow_package(task, digest)? {
            Some(StoredWorkflowPackage::Executable(package))
                if qualified_family(&package).is_some_and(AdapterFamily::supports_rework) =>
            {
                Ok(package)
            }
            _ => Err(stale()),
        }
    }

    fn current_rework_intake(
        &self,
        node: &StoredNode,
        binding: &EnrollmentBinding,
        builder: &str,
        basis: ReworkBasis<'_>,
    ) -> Result<ReworkIntake, Failure> {
        let (pin, review) = self.enrollment_review(binding, node, builder)?;
        if pin["state"] != REWORK_STATE || review["digest"] != binding.digest {
            return Err(stale());
        }
        let original = self
            .query(
                "SELECT enrollment_issuer, intake_event, acceptance_actor
             FROM workflow_current_rework_gate
             WHERE task_id = ?1 AND digest = ?2 AND work_revision = ?3
               AND prior_attempt = ?4 AND cause_event = ?5 AND cause = ?6
               AND cause_recorded_at <= ?7",
                &[
                    json!(node.id),
                    json!(binding.digest),
                    json!(binding.revision),
                    json!(basis.prior_attempt),
                    json!(basis.event),
                    json!(basis.kind.name()),
                    json!(self.now_micros),
                ],
            )?
            .pop()
            .ok_or_else(stale)?;
        if pin["enrollment_issuer"] != original["enrollment_issuer"]
            || review["event_id"] != original["intake_event"]
        {
            return Err(stale());
        }
        Ok(ReworkIntake {
            issuer: text_field(&original, "enrollment_issuer")?,
            intake_event: text_field(&original, "intake_event")?,
            acceptance_actor: text_field(&original, "acceptance_actor")?,
            review,
        })
    }

    pub(super) fn authorize_rework_issuance(
        &self,
        input: &ReworkBinding,
        binding: &EnrollmentBinding,
        node: &StoredNode,
        builder: &str,
    ) -> Result<(String, i64), Failure> {
        let basis = input.basis()?;
        let intake = self.current_rework_intake(node, binding, builder, basis)?;
        if intake.issuer != self.req.principal {
            return Err(Failure::forbidden());
        }
        self.check_enrollment_independence(&intake.review, &intake.issuer, builder)?;
        if changed_head_preview_digest(&binding.digest) {
            self.check_prospective_replacement_roles(&node.id, basis, &intake.issuer, builder)?;
        }
        let previous = self
            .query(
                "SELECT binding.generation, binding.recorded_at, grant.expires_at, grant.revoked_at
               FROM workflow_rework_binding_history binding
               JOIN grants grant ON grant.id = binding.grant_id
              WHERE binding.task_id = ?1 AND binding.attempt = ?2
              ORDER BY binding.generation DESC LIMIT 1",
                &[json!(node.id), json!(input.next_attempt)],
            )?
            .pop();
        let generation = match previous {
            Some(prior) => {
                if prior["recorded_at"]
                    .as_i64()
                    .is_none_or(|at| at > self.now_micros)
                {
                    return Err(stale());
                }
                if prior["revoked_at"].is_null()
                    && prior["expires_at"]
                        .as_i64()
                        .is_none_or(|expiry| expiry > self.req.now)
                {
                    return Err(Failure::new(
                        409,
                        "the previous rework claim grant is still active",
                    ));
                }
                prior["generation"].as_i64().ok_or_else(Failure::internal)?
            }
            None => 0,
        };
        if input.expected_binding_generation != generation {
            return Err(stale());
        }
        Ok((
            text_field(&intake.review, "actor")?,
            generation.checked_add(1).ok_or_else(stale)?,
        ))
    }

    pub(super) fn require_bound_rework_provision(
        &self,
        input: &ReworkBinding,
        key: &str,
        prior: &Value,
        response: &Value,
    ) -> Result<(), Failure> {
        let basis = input.basis()?;
        let generation = input
            .expected_binding_generation
            .checked_add(1)
            .ok_or_else(stale)?;
        let bound = self
            .query(
                "SELECT grant_id, scoped_grants FROM workflow_rework_binding_history
              WHERE task_id = ?1 AND attempt = ?2 AND generation = ?3
                AND issuer = ?4 AND provision_key = ?5 AND provision_event = ?6
                AND prior_attempt = ?7 AND cause_event = ?8
                AND digest = ?9 AND work_revision = ?10 AND cause = ?11",
                &[
                    json!(input.task),
                    json!(input.next_attempt),
                    json!(generation),
                    json!(self.req.principal),
                    json!(key),
                    prior["workflow_event_id"].clone(),
                    json!(basis.prior_attempt),
                    json!(basis.event),
                    json!(input.digest),
                    json!(input.revision),
                    json!(basis.kind.name()),
                ],
            )?
            .pop()
            .ok_or_else(Failure::forbidden)?;
        let scoped = text_field(&bound, "scoped_grants")?;
        let stored =
            serde_json::from_str::<Vec<String>>(&scoped).map_err(|_| Failure::internal())?;
        let grants = response["grants"]
            .as_array()
            .ok_or_else(Failure::internal)?;
        if !stored
            .iter()
            .map(|id| Some(id.as_str()))
            .eq(grants.iter().map(|grant| grant["id"].as_str()))
            || !grants.iter().any(|grant| {
                grant["id"] == bound["grant_id"] && grant["actions"] == json!(["claim"])
            })
        {
            return Err(Failure::forbidden());
        }
        Ok(())
    }

    pub(super) fn enroll_rework_preview(&self, task: &str, attempt: i64) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        let node = self.load_node(task)?;
        if tree(&node.path) != "task" || !self.permitted("task", &node.path, READ)? {
            return Err(not_found());
        }
        let input: ReworkEnrollment = self.parse()?;
        validate_id(&input.idempotency_key)?;
        validate_id(&input.enrollment_grant_id)?;
        let basis = input.basis()?;
        validate_attempt(basis.prior_attempt, attempt, basis.event)?;
        if input.expected_revision < 0 || input.expected_state != REWORK_STATE {
            return Err(stale());
        }
        let package = self.rework_preview_package(task, &input.workflow_digest)?;
        let grant = self.exact_enrollment_leaf(&node, &input.enrollment_grant_id)?;
        let bound = self
            .query(
                "SELECT * FROM workflow_rework_binding_history WHERE task_id = ?1 AND grant_id = ?2",
                &[json!(task), json!(grant.id)],
            )?
            .pop()
            .ok_or_else(Failure::forbidden)?;
        if bound["issuer"] != grant.issuer || bound["builder"] != self.req.principal {
            return Err(Failure::forbidden());
        }
        let operation = [
            json!(task),
            json!(self.req.principal),
            json!(input.idempotency_key),
        ];
        let fingerprint = digest_json(
            b"workflow-preview-rework-enrollment/v1\0",
            &json!([
                self.project,
                task,
                self.req.principal,
                attempt,
                BUILDER_ROLE,
                input
            ]),
        );
        if let Some(receipt) = self
            .query(
                "SELECT * FROM workflow_rework_enrollment_history
              WHERE task_id = ?1 AND actor = ?2 AND idempotency_key = ?3",
                &operation,
            )?
            .pop()
        {
            if receipt["request_digest"] != fingerprint {
                return Err(Failure::new(
                    409,
                    "workflow operation key was used for different input",
                ));
            }
            if receipt["grant_id"] != grant.id
                || receipt["binding_generation"] != bound["generation"]
            {
                return Err(Failure::forbidden());
            }
            return Ok(rework_receipt(&receipt, basis));
        }
        self.require_unused_preview_key(&operation)?;
        if bound["attempt"] != attempt
            || bound["prior_attempt"] != basis.prior_attempt
            || bound["cause_event"] != basis.event
            || bound["cause"] != basis.kind.name()
            || bound["digest"] != input.workflow_digest
            || bound["work_revision"] != input.expected_revision
            || bound["recorded_at"]
                .as_i64()
                .is_none_or(|at| at > self.now_micros)
        {
            return Err(stale());
        }
        let latest = self
            .query(
                "SELECT MAX(generation) AS generation FROM workflow_rework_binding_history
              WHERE task_id = ?1 AND attempt = ?2",
                &[json!(task), json!(attempt)],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        if latest["generation"] != bound["generation"] {
            return Err(stale());
        }
        let binding = EnrollmentBinding {
            task: task.to_owned(),
            digest: input.workflow_digest.clone(),
            revision: input.expected_revision,
        };
        let intake = self.current_rework_intake(&node, &binding, &self.req.principal, basis)?;
        if intake.issuer != grant.issuer {
            return Err(Failure::forbidden());
        }
        let lineage = self.enrollment_lineage(&intake.review, &grant)?;
        if changed_head_preview_digest(&binding.digest) {
            self.check_prospective_replacement_roles(task, basis, &grant.issuer, &grant.recipient)?;
            self.require_independent_replacement_role(
                task,
                basis.prior_attempt,
                &grant.recipient,
                &lineage,
            )?;
        }
        let basis_evidence = if changed_head_preview_digest(&binding.digest) {
            Evidence::ReworkBasis
        } else {
            Evidence::RejectedAttempt
        };
        let transition = package
            .evaluate(
                REWORK_STATE,
                BUILDER_ROLE,
                ENROLL_EVENT,
                EventKind::Signed,
                Facts {
                    rework_available: true,
                    ..Facts::new(true, true, false)
                },
                &[Evidence::WorktreeEnrollment, basis_evidence]
                    .into_iter()
                    .collect(),
            )
            .map_err(|_| stale())?;
        if transition.id() != ENROLL_TRANSITION
            || transition.operation() != Some(AdapterOperation::EnrollRework)
            || transition.next_state() != ARTIFACT_READY
        {
            return Err(stale());
        }

        let (attempt_column, event_column) = basis.kind.source_columns();
        let evidence = digest_json(
            b"workflow-preview-rework-enrollment-evidence/v1\0",
            &json!({
                "task": task, "attempt": attempt, "binding_generation": bound["generation"],
                "workflow_digest": binding.digest, "work_revision": binding.revision,
                (attempt_column): basis.prior_attempt, (event_column): basis.event,
                "role": BUILDER_ROLE, "actor": self.req.principal, "grant_id": grant.id,
                "enrollment_issuer": intake.issuer, "intake_event": intake.intake_event,
                "acceptance_actor": intake.acceptance_actor, "authority_lineage": lineage,
            }),
        );
        let table = basis.kind.enrollment_table();
        let receipt = self.query(
            &format!("INSERT INTO {table}
               (task_id, attempt, binding_generation, {attempt_column}, {event_column},
                digest, work_revision, actor, grant_id, enrollment_issuer, intake_event, acceptance_actor,
                authority_lineage, event_id, idempotency_key, request_digest, evidence_digest, recorded_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)
             RETURNING *"),
            &[
                json!(task), json!(attempt), bound["generation"].clone(),
                json!(basis.prior_attempt), json!(basis.event), json!(binding.digest),
                json!(binding.revision), json!(self.req.principal), json!(grant.id),
                json!(intake.issuer), json!(intake.intake_event), json!(intake.acceptance_actor),
                json!(lineage.to_string()), json!(self.req.event_id), json!(input.idempotency_key),
                json!(fingerprint), json!(evidence), json!(self.now_micros),
            ],
        )?.pop().ok_or_else(Failure::internal)?;
        Ok(rework_receipt(&receipt, basis))
    }
}

fn rework_receipt(receipt: &Value, basis: ReworkBasis<'_>) -> Value {
    let mut result = json!({
        "task_id": receipt["task_id"],
        "transition": ENROLL_TRANSITION,
        "workflow_digest": receipt["digest"],
        "from_state": REWORK_STATE,
        "to_state": ARTIFACT_READY,
        "attempt": receipt["attempt"],
        "role": BUILDER_ROLE,
        "actor": receipt["actor"],
        "event_id": receipt["event_id"],
        "work_revision": receipt["work_revision"],
        "recorded_at": receipt["recorded_at"],
    });
    match basis.kind {
        ReworkKind::ReviewRejection => {
            result["rejected_attempt"] = json!(basis.prior_attempt);
            result["rejection_event_id"] = json!(basis.event);
        }
        ReworkKind::ChangedHead => {
            result["invalidated_attempt"] = json!(basis.prior_attempt);
            result["invalidation_event_id"] = json!(basis.event);
        }
    }
    result
}
