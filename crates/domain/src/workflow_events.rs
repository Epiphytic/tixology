use std::fmt::Write;

use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_workflow::{AdapterOperation, EventKind, Evidence, Facts, Package};
#[cfg(feature = "workflow-role-preview")]
use tixology_workflow::{Denied, SelectionEvent, SelectionState};

use crate::{
    Failure, Operation,
    authority::{CLAIM, Grant, READ, SUGGEST},
    forest::{not_found, tree},
    phase_acceptance::accepted_phase_gate,
    validate_id,
    workflow_artifacts::Artifact,
    workflow_enrollment::EnrollmentBinding,
    workflow_packages::{StoredWorkflowPackage, preview_host_required},
    workflow_registry::{AdapterFamily, StagedProfile, family_for_digest, qualified_family},
    workflow_reviews::Review,
};

pub(super) use crate::workflow_registry::{ENROLL_TRANSITION, SUBMIT_TRANSITION, WorkflowAdapter};
pub(super) const ENROLLMENT: &str = "https://tixology.dev/workflows/reviewed-build#enrollment";
pub(super) const ARTIFACT_READY: &str =
    "https://tixology.dev/workflows/reviewed-build#artifact-ready";
const SNAPSHOT_LIMIT: usize = 256;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedStep {
    idempotency_key: String,
    workflow_digest: String,
    transition: String,
    expected_state: String,
    expected_revision: i64,
    #[serde(default, deserialize_with = "read_sequence")]
    expected_sequence: Option<u64>,
    proposal_id: Option<String>,
    enrollment_grant_id: Option<String>,
    artifact: Option<Artifact>,
    review: Option<Review>,
}

#[cfg(feature = "workflow-role-preview")]
struct LifecycleSnapshot<'a> {
    task: &'a str,
    profile: StagedProfile,
    pin: &'a Value,
    revision: i64,
    accepted_at: u64,
}

fn read_sequence<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Option<u64>, D::Error> {
    u64::deserialize(de).map(Some)
}

#[derive(Deserialize)]
pub(super) struct Intake {
    pub(super) accepted_by: String,
    #[cfg(feature = "workflow-role-preview")]
    accepted_at: u64,
    pub(super) assignee: Option<String>,
}

const PUBLIC_RECEIPT: &str = "task_id, transition, digest AS workflow_digest,
    from_state, to_state, actor, event_id, work_revision, recorded_at";

fn public_receipt(mut receipt: Value) -> Value {
    if let Some(profile) = receipt["workflow_digest"]
        .as_str()
        .and_then(StagedProfile::recognize)
        && let Some((_, sequence)) = receipt["transition"]
            .as_str()
            .and_then(|transition| profile.step(transition))
    {
        receipt["sequence"] = json!(sequence);
    }
    receipt
}

pub(super) fn digest_json(domain: &[u8], value: &Value) -> String {
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(value.to_string().as_bytes());
    let mut result = String::with_capacity(64);
    for byte in hash.finalize() {
        let _ = write!(result, "{byte:02x}");
    }
    result
}

impl Operation<'_> {
    pub(super) fn workflow_receipts(&self, id: &str) -> Result<Vec<Value>, Failure> {
        let mut receipts: Vec<Value> = self
            .query(
                &format!(
                    "SELECT {PUBLIC_RECEIPT} FROM workflow_transition_receipts
                      WHERE task_id = ?1 ORDER BY recorded_at, transition"
                ),
                &[json!(id)],
            )?
            .into_iter()
            .map(public_receipt)
            .collect();
        // Intake comes before other receipts sharing its recorded time. The
        // database already orders all other ties by transition.
        receipts.sort_by_key(|receipt| (receipt["recorded_at"].as_i64(), receipt["sequence"] != 1));
        let profile = receipts
            .first()
            .and_then(|receipt| receipt["workflow_digest"].as_str())
            .and_then(StagedProfile::recognize);
        if profile == Some(StagedProfile::BuilderClaim) {
            receipts.extend(self.query(
                "SELECT task_id, transition, digest AS workflow_digest, from_state, to_state,
                        actor, event_id, work_revision, recorded_at, sequence
                 FROM workflow_staged_role_events WHERE task_id = ?1 ORDER BY sequence",
                &[json!(id)],
            )?);
        }
        if profile.is_some_and(StagedProfile::supports_working_roles) {
            receipts.extend(self.query(
                "SELECT task_id, transition, digest AS workflow_digest, from_state, to_state,
                        actor, event_id, work_revision, recorded_at, sequence
                 FROM workflow_working_role_events WHERE task_id = ?1 ORDER BY sequence",
                &[json!(id)],
            )?);
        }
        Ok(receipts)
    }

    pub(super) fn apply_workflow_event(&self, id: &str) -> Result<Value, Failure> {
        let node = self.load_node(id)?;
        if tree(&node.path) != "task" || !self.permitted("task", &node.path, READ)? {
            return Err(not_found());
        }
        let step: SignedStep = self.parse()?;
        validate_id(&step.idempotency_key)?;
        let profile = StagedProfile::recognize(&step.workflow_digest);
        if profile.is_some() {
            #[cfg(not(feature = "workflow-role-preview"))]
            return Err(preview_host_required());
            #[cfg(feature = "workflow-role-preview")]
            {
                self.require_preview_signed_body()?;
                if step.expected_sequence.is_none() {
                    return Err(Failure::bad_request(
                        "staged lifecycle event requires expected_sequence",
                    ));
                }
            }
        } else if step.expected_sequence.is_some() {
            return Err(Failure::bad_request(
                "expected_sequence requires a staged lifecycle event",
            ));
        }
        let previous = self
            .query(
                &format!(
                    "SELECT {PUBLIC_RECEIPT}, request_digest FROM workflow_transition_receipts
                     WHERE task_id = ?1 AND actor = ?2 AND idempotency_key = ?3"
                ),
                &[
                    json!(id),
                    json!(self.req.principal),
                    json!(step.idempotency_key),
                ],
            )?
            .pop();
        let mut alternate_package = None;
        let mut archived_package = None;
        let mut historical_replay = false;
        let family = if let Some(family) = family_for_digest(&step.workflow_digest) {
            Some(family)
        } else if let Some(package) =
            self.task_pinned_workflow_package(id, &step.workflow_digest)?
        {
            #[cfg(feature = "workflow-role-preview")]
            if profile.is_some()
                && self
                    .qualified_staged_profile(&step.workflow_digest)?
                    .is_none()
            {
                return Err(Failure::new(
                    409,
                    "staged lifecycle qualification does not match this build",
                ));
            }
            match package {
                StoredWorkflowPackage::Executable(package) => {
                    let family = qualified_family(&package);
                    alternate_package = Some(package);
                    family
                }
                StoredWorkflowPackage::Archived(package) => {
                    archived_package = Some(package);
                    None
                }
            }
        } else if let Some(receipt) = previous.as_ref().filter(|receipt| {
            receipt["workflow_digest"] == step.workflow_digest
                && receipt["transition"] == step.transition
                && receipt["to_state"] == ENROLLMENT
        }) {
            historical_replay = true;
            self.historical_intake_replay_family(id, receipt)?
        } else {
            None
        };
        #[cfg(feature = "workflow-role-preview")]
        if family.is_some_and(AdapterFamily::is_review_role_preview) {
            self.require_preview_signed_body()?;
        }
        let adapter = if let Some(archive) = &archived_package {
            // Archived graphs can authorize replay of their original shared
            // intake and enrollment receipts through the same live checks.
            if !matches!(self.mechanism, Some("nostr" | "jwt_dpop" | "oidc_dpop")) {
                return Err(Failure::forbidden());
            }
            if previous.is_none()
                || !archive
                    .steps
                    .iter()
                    .any(|edge| edge.id == step.transition && edge.from == step.expected_state)
            {
                return Err(preview_host_required());
            }
            match step.transition.as_str() {
                transition if transition == AdapterFamily::Phase.intake_transition() => {
                    WorkflowAdapter::Phase
                }
                ENROLL_TRANSITION => WorkflowAdapter::Enrollment,
                _ => return Err(preview_host_required()),
            }
        } else if let Some(profile) = profile.filter(|_| alternate_package.is_some()) {
            profile
                .step(&step.transition)
                .map(|(adapter, _)| adapter)
                .ok_or_else(|| Failure::new(409, "workflow transition has no installed adapter"))?
        } else {
            family
                .and_then(|family| family.adapter(&step.transition))
                .ok_or_else(|| Failure::new(409, "workflow transition has no installed adapter"))?
        };
        if matches!(adapter, WorkflowAdapter::Suggestion) != step.proposal_id.is_some() {
            return Err(Failure::bad_request(
                "only suggestion review requires a proposal ID",
            ));
        }
        if matches!(adapter, WorkflowAdapter::Artifact) != step.artifact.is_some() {
            return Err(Failure::bad_request(
                "only artifact submission requires an artifact",
            ));
        }
        if adapter.is_artifact_review() != step.review.is_some() {
            return Err(Failure::bad_request(
                "only artifact review requires a review attestation",
            ));
        }
        if let Some(review) = &step.review {
            if !matches!(self.mechanism, Some("nostr" | "jwt_dpop" | "oidc_dpop")) {
                return Err(Failure::forbidden());
            }
            review.validate(adapter)?;
        }
        let builder_scope = if matches!(
            adapter,
            WorkflowAdapter::Enrollment | WorkflowAdapter::Artifact
        ) {
            let grant = step.enrollment_grant_id.as_deref().ok_or_else(|| {
                Failure::bad_request("builder transition requires an enrollment grant ID")
            })?;
            validate_id(grant)?;
            let binding = EnrollmentBinding {
                task: id.to_owned(),
                digest: step.workflow_digest.clone(),
                revision: step.expected_revision,
            };
            Some((binding, grant))
        } else {
            if step.enrollment_grant_id.is_some() {
                return Err(Failure::bad_request(
                    "only builder transitions accept an enrollment grant ID",
                ));
            }
            None
        };
        let artifact_enrollment = match (&step.artifact, &builder_scope) {
            (Some(artifact), Some((binding, grant))) => {
                let enrollment = self.artifact_authority(binding, &node, grant)?;
                artifact.validate()?;
                Some(enrollment)
            }
            _ => None,
        };
        let enrollment = if matches!(adapter, WorkflowAdapter::Enrollment) {
            let (binding, grant) = builder_scope.as_ref().ok_or_else(Failure::internal)?;
            Some(self.enrollment_grant(binding, &node, grant)?)
        } else {
            None
        };
        let grants = if builder_scope.is_none() {
            let grants = if adapter.is_artifact_review() {
                self.workflow_review_grants(&node.path, adapter)?
            } else {
                self.workflow_approval_grants(&node.path)?
            };
            if grants.is_empty() {
                if profile.is_some() {
                    return Err(Failure::new(
                        409,
                        "staged lifecycle event requires phase reviewer authority",
                    ));
                }
                return Err(Failure::forbidden());
            }
            grants
        } else {
            Vec::new()
        };
        let selected_suggestion: Option<(String, Value, Value)> = None;
        #[cfg(feature = "workflow-role-preview")]
        let selected_suggestion = if profile == Some(StagedProfile::SuggestionWorking)
            && matches!(adapter, WorkflowAdapter::Suggestion)
        {
            Some(self.selected_suggestion_authority(
                &node,
                step.proposal_id.as_deref(),
                step.expected_revision,
            )?)
        } else {
            selected_suggestion
        };
        let artifact_review = if let Some(review) = &step.review {
            let artifact =
                self.review_artifact(id, &step.workflow_digest, step.expected_revision)?;
            let authority = self.artifact_review_authority(&node, adapter, &artifact, &grants)?;
            let mut evidence = review.evidence(adapter, &artifact, &authority)?;
            evidence["credential_mechanism"] = json!(self.mechanism);
            Some((
                authority.grant,
                authority.lineage,
                evidence,
                Some(authority.builder),
            ))
        } else {
            None
        };
        let mut fingerprint_fields = vec![
            json!(id),
            json!(self.req.principal),
            json!(step.workflow_digest),
            json!(step.transition),
            json!(step.expected_state),
            json!(step.expected_revision),
        ];
        if let Some(proposal_id) = &step.proposal_id {
            fingerprint_fields.push(json!(proposal_id));
        }
        if let Some(grant) = &step.enrollment_grant_id {
            fingerprint_fields.push(json!(grant));
        }
        if let Some(artifact) = &step.artifact {
            fingerprint_fields.push(artifact.evidence());
        }
        if let Some(review) = &step.review {
            fingerprint_fields.push(review.attestation());
        }
        if let Some(sequence) = step.expected_sequence {
            fingerprint_fields.push(json!(sequence));
        }
        let fingerprint = digest_json(
            b"tixology-workflow-request-v1\0",
            &json!(fingerprint_fields),
        );
        if let Some(previous) = previous {
            if previous["request_digest"] != fingerprint {
                return Err(Failure::new(
                    409,
                    "workflow operation key was used for different input",
                ));
            }
            let mut receipt = previous;
            receipt
                .as_object_mut()
                .ok_or_else(Failure::internal)?
                .remove("request_digest");
            return Ok(public_receipt(receipt));
        }

        // The archived package is available only to validate and return a held receipt.
        if historical_replay {
            return Err(Failure::new(
                409,
                "historical intake requires an exact replay",
            ));
        }

        let pin = self
            .workflow_pin(id)?
            .ok_or_else(|| Failure::new(409, "task has no workflow pin"))?;
        if pin["digest"] != step.workflow_digest || pin["state"] != step.expected_state {
            return Err(Failure::new(409, "workflow state or digest is stale"));
        }
        #[cfg(feature = "workflow-role-preview")]
        if family.is_some_and(AdapterFamily::is_role_preview) && self.preview_attempt_exists(id)? {
            return Err(Failure::new(
                409,
                "workflow attempt requires the preview event route",
            ));
        }
        let intake = self.load_workflow_intake(id)?;
        let work = self.work_state(id)?;
        let revision = work
            .as_ref()
            .map_or(node.version, |work| work.effective_revision);
        if (profile.is_none() && revision != step.expected_revision)
            || work.is_some_and(|work| work.pending_revision.is_some())
        {
            return Err(Failure::new(
                409,
                "workflow work revision is stale or pending",
            ));
        }
        let task_authorization: Option<Value> = None;
        #[cfg(feature = "workflow-role-preview")]
        let task_authorization = if family == Some(AdapterFamily::AuthorizationRolePreview)
            && matches!(adapter, WorkflowAdapter::Phase)
        {
            self.require_unused_preview_key(&[
                json!(id),
                json!(self.req.principal),
                json!(step.idempotency_key),
            ])?;
            Some(self.approved_task_authorization(id, revision)?)
        } else {
            task_authorization
        };
        let package = match alternate_package {
            Some(package) => package,
            None => self.pinned_workflow_package(&step.workflow_digest)?,
        };
        #[cfg(feature = "workflow-role-preview")]
        let lifecycle = profile.map(|profile| LifecycleSnapshot {
            task: id,
            profile,
            pin: &pin,
            revision,
            accepted_at: intake.accepted_at,
        });
        #[cfg(feature = "workflow-role-preview")]
        let mut lifecycle_next = None;
        let (grant, lineage, mut evidence, builder) = if let Some(enrollment) = artifact_enrollment
        {
            if !self.workflow_phase_ready(id)? {
                return Err(Failure::new(
                    409,
                    "workflow phase or task prerequisite is blocked",
                ));
            }
            let grant = enrollment["authority_grant"]
                .as_str()
                .ok_or_else(Failure::internal)?;
            let lineage = self.claim_lineage(grant)?;
            let artifact = step.artifact.as_ref().ok_or_else(Failure::internal)?;
            let mut evidence = artifact.evidence();
            evidence["enrollment_event_id"] = enrollment["event_id"].clone();
            (
                grant.to_owned(),
                lineage,
                evidence,
                Some(self.req.principal.clone()),
            )
        } else if let Some(grant) = enrollment {
            let (binding, _) = builder_scope.as_ref().ok_or_else(Failure::internal)?;
            #[cfg(feature = "workflow-role-preview")]
            if profile == Some(StagedProfile::SuggestionWorking) {
                self.check_selected_suggestion_enrollment(id, &grant)?;
            }
            let enrollment = self.enrollment_evidence(binding, &node, grant)?;
            #[cfg(feature = "workflow-role-preview")]
            if let Some(lifecycle) = &lifecycle {
                lifecycle_next = Some(self.evaluate_lifecycle_event(
                    lifecycle,
                    &package,
                    &step,
                    WorkflowAdapter::Enrollment,
                    true,
                    true,
                )?);
            }

            (
                enrollment.grant,
                enrollment.lineage,
                enrollment.evidence,
                Some(self.req.principal.clone()),
            )
        } else if let Some((grant, lineage, evidence)) = selected_suggestion {
            if !self.workflow_phase_ready(id)? {
                return Err(Failure::new(
                    409,
                    "workflow phase or task prerequisite is blocked",
                ));
            }
            #[cfg(feature = "workflow-role-preview")]
            if let Some(lifecycle) = &lifecycle {
                lifecycle_next = Some(self.evaluate_lifecycle_event(
                    lifecycle,
                    &package,
                    &step,
                    WorkflowAdapter::Suggestion,
                    true,
                    true,
                )?);
            }
            (grant, lineage, evidence, None)
        } else if let Some(artifact_review) = artifact_review {
            if !self.workflow_phase_ready(id)? {
                return Err(Failure::new(
                    409,
                    "workflow phase or task prerequisite is blocked",
                ));
            }
            artifact_review
        } else {
            let proposal = step
                .proposal_id
                .as_deref()
                .map(|id_ref| self.approved_suggestion(id_ref, id, revision))
                .transpose()?;
            let excluded = match &proposal {
                Some(proof) => proof["proposer"].as_str(),
                None => Some(intake.accepted_by.as_str()),
            };
            #[cfg(feature = "workflow-role-preview")]
            let grants = if let Some(approval) = &task_authorization {
                self.independent_authorization_phase_grants(grants, approval)?
            } else {
                grants
            };
            let verified = self.independent_intake_grant(
                &intake,
                &node.path,
                grants,
                excluded,
                proposal.is_some(),
            )?;
            let evidence = match proposal {
                Some(proposal) => Some(json!({"kind":"tixReview", "proposal":proposal})),
                None if verified.is_some() => Some(self.workflow_phase_evidence(id)?),
                None => None,
            };
            #[cfg(feature = "workflow-role-preview")]
            if let Some(lifecycle) = &lifecycle {
                lifecycle_next = Some(self.evaluate_lifecycle_event(
                    lifecycle,
                    &package,
                    &step,
                    WorkflowAdapter::Phase,
                    evidence.is_some(),
                    verified.is_some(),
                )?);
            }
            let (grant, lineage) = verified.ok_or_else(Failure::forbidden)?;
            let evidence = evidence.ok_or_else(Failure::internal)?;
            (grant, lineage, evidence, intake.assignee)
        };
        if let Some(approval) = &task_authorization {
            evidence["task_authorization"] = json!({
                "generation": approval["generation"], "request_event": approval["request_event"],
                "decision_event": approval["decision_event"],
            });
        }
        let evidence_domain: &[u8] = match adapter {
            WorkflowAdapter::Phase => b"tixology-workflow-phase-evidence-v1\0",
            WorkflowAdapter::Suggestion => b"tixology-workflow-suggestion-evidence-v1\0",
            WorkflowAdapter::Enrollment => b"tixology-workflow-enrollment-evidence-v1\0",
            WorkflowAdapter::Artifact => b"tixology-workflow-artifact-evidence-v1\0",
            WorkflowAdapter::OntologyReview | WorkflowAdapter::TechnicalReview => {
                b"tixology-workflow-artifact-review-evidence-v1\0"
            }
        };
        let evidence_digest = digest_json(evidence_domain, &evidence);
        let receipt_applies_transition =
            task_authorization.is_some() || profile == Some(StagedProfile::SuggestionWorking);
        #[cfg(not(feature = "workflow-role-preview"))]
        let lifecycle_next = None;
        let next = match lifecycle_next {
            Some(next) => next,
            None => {
                self.evaluate_workflow_step(&package, &step, adapter, receipt_applies_transition)?
            }
        };

        if matches!(
            adapter,
            WorkflowAdapter::Enrollment | WorkflowAdapter::Artifact
        ) {
            self.enforce_lifecycle_claim(id)?;
        }
        if matches!(adapter, WorkflowAdapter::TechnicalReview)
            && self.lifecycle_review_required(id)?
        {
            return Err(Failure::new(
                409,
                "review policy requires an attempt-specific workflow review",
            ));
        }
        self.ensure_work_revision(&node)?;
        if !receipt_applies_transition {
            let moved = self.query(
                "UPDATE task_workflow_pins SET state = ?4
                 WHERE task_id = ?1 AND digest = ?2 AND state = ?3 RETURNING state",
                &[
                    json!(id),
                    json!(step.workflow_digest),
                    json!(step.expected_state),
                    json!(next),
                ],
            )?;
            if moved.is_empty() {
                return Err(Failure::new(409, "workflow state or digest is stale"));
            }
        }
        let receipt = self.query(
            &format!("INSERT INTO workflow_transition_receipts
                (task_id,transition,digest,from_state,to_state,actor,event_id,idempotency_key,request_digest,
                 work_revision,acceptance_actor,builder,authority_grant,authority_lineage,evidence,evidence_digest,recorded_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)
             RETURNING {PUBLIC_RECEIPT}"),
            &[
                json!(id), json!(step.transition), json!(step.workflow_digest), json!(step.expected_state),
                json!(next), json!(self.req.principal), json!(self.req.event_id), json!(step.idempotency_key),
                json!(fingerprint), json!(revision), json!(intake.accepted_by), json!(builder),
                json!(grant), json!(lineage.to_string()), json!(evidence.to_string()),
                json!(evidence_digest), json!(self.now_micros),
            ],
        )?.pop().ok_or_else(Failure::internal)?;
        #[cfg(feature = "workflow-role-preview")]
        if family.is_some_and(AdapterFamily::is_role_preview)
            && matches!(adapter, WorkflowAdapter::Enrollment)
        {
            self.open_preview_attempt(id, &step.workflow_digest, revision)?;
        }
        if let Some(artifact) = &step.artifact {
            self.record_workflow_artifact(id, artifact)?;
        }
        #[cfg(feature = "workflow-role-preview")]
        if profile.is_some() {
            self.query(
                "INSERT INTO workflow_handoff_notifications
                    (task_id, workflow_digest, attempt, work_revision, transition,
                     from_state, to_state, actor, request_id, event_id, recorded_at)
                 SELECT task_id, digest, 1, work_revision, transition,
                        from_state, to_state, actor, idempotency_key, event_id, recorded_at
                 FROM workflow_transition_receipts WHERE task_id = ?1 AND transition = ?2
                 RETURNING sequence",
                &[json!(id), json!(step.transition)],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        }
        Ok(public_receipt(receipt))
    }

    fn historical_intake_replay_family(
        &self,
        id: &str,
        receipt: &Value,
    ) -> Result<Option<AdapterFamily>, Failure> {
        let linked = self.query(
            "SELECT 1 AS linked FROM task_workflow_pins pin
             JOIN workflow_pin_migrations migration
               ON migration.task_id = pin.task_id AND migration.generation = pin.migration_generation
              AND migration.new_digest = pin.digest
             WHERE pin.task_id = ?1 AND migration.source_transition = ?2
               AND migration.state = ?3 AND migration.work_revision = ?4",
            &[
                json!(id),
                receipt["transition"].clone(),
                receipt["to_state"].clone(),
                receipt["work_revision"].clone(),
            ],
        )?;
        if linked.is_empty() {
            return Ok(None);
        }
        let digest = receipt["workflow_digest"]
            .as_str()
            .ok_or_else(Failure::internal)?;
        let package = self.pinned_workflow_package(digest)?;
        Ok(qualified_family(&package).filter(|family| {
            receipt["transition"] == family.intake_transition()
                && receipt["from_state"] == package.initial()
        }))
    }

    pub(super) fn load_workflow_intake(&self, id: &str) -> Result<Intake, Failure> {
        let row = self
            .query(
                "SELECT n.accepted_by, n.accepted_at, task.assignee
             FROM nodes n LEFT JOIN task_state task ON task.task_id = n.id
             WHERE n.id = ?1 AND n.task_open = 1 AND n.accepted_by IS NOT NULL
               AND NOT EXISTS (SELECT 1 FROM task_leases l WHERE l.task_id = n.id)
               AND NOT EXISTS (SELECT 1 FROM task_claim_acquisitions a WHERE a.task_id = n.id)",
                &[json!(id)],
            )?
            .pop()
            .ok_or_else(|| Failure::new(409, "workflow intake requires an unclaimed open task"))?;
        serde_json::from_value(row).map_err(|_| Failure::internal())
    }

    fn independent_intake_grant(
        &self,
        intake: &Intake,
        path: &str,
        grants: Vec<Grant>,
        excluded: Option<&str>,
        exclude_from_lineage: bool,
    ) -> Result<Option<(String, Value)>, Failure> {
        if excluded == Some(&self.req.principal)
            || intake.assignee.as_deref() == Some(&self.req.principal)
        {
            return Ok(None);
        }
        if let Some(builder) = intake.assignee.as_deref()
            && self.reviewer_conferred_action(builder, path, CLAIM)?
        {
            return Ok(None);
        }
        for grant in grants {
            let lineage = self.claim_lineage(&grant.id)?;
            let entries = lineage.as_array().ok_or_else(Failure::internal)?;
            if entries.iter().any(|entry| {
                let includes = |principal: &str| {
                    entry["recipient"] == principal
                        || (!entry["parent_id"].is_null() && entry["issuer"] == principal)
                };
                intake.assignee.as_deref().is_some_and(includes)
                    || (exclude_from_lineage && excluded.is_some_and(includes))
            }) {
                continue;
            }
            return Ok(Some((grant.id, lineage)));
        }
        Ok(None)
    }

    pub(super) fn reviewer_conferred_action(
        &self,
        subject: &str,
        path: &str,
        action: u8,
    ) -> Result<bool, Failure> {
        let candidates = self.query(
            "SELECT id FROM grants
             WHERE recipient = ?1 AND tree = 'task' AND (actions & ?2) != 0
               AND substr(?3, 1, length(branch)) = branch",
            &[json!(subject), json!(action), json!(path)],
        )?;
        for candidate in candidates {
            let id = candidate["id"].as_str().ok_or_else(Failure::internal)?;
            // An approved proposal keeps its historical provenance after revocation.
            // For a future builder claim only live authority can affect the intake.
            if action == CLAIM && self.live_grant(id)?.is_none() {
                continue;
            }
            let lineage = self.claim_lineage(id)?;
            if lineage
                .as_array()
                .ok_or_else(Failure::internal)?
                .iter()
                .any(|entry| {
                    entry["recipient"] == self.req.principal
                        || (!entry["parent_id"].is_null() && entry["issuer"] == self.req.principal)
                })
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(super) fn intake_blocker(
        &self,
        id: &str,
        path: &str,
        adapter: WorkflowAdapter,
        _task_authorization: Option<&Value>,
    ) -> Result<Option<&'static str>, Failure> {
        let grants = self.workflow_approval_grants(path)?;
        if grants.is_empty() {
            return Ok(Some("permission_denied"));
        }
        #[cfg(feature = "workflow-role-preview")]
        let grants = if let Some(approval) = _task_authorization {
            self.independent_authorization_phase_grants(grants, approval)?
        } else {
            grants
        };
        let intake = match self.load_workflow_intake(id) {
            Ok(intake) => intake,
            Err(failure) if failure.status == 409 => return Ok(Some("not_eligible")),
            Err(failure) => return Err(failure),
        };
        let excluded = match adapter {
            WorkflowAdapter::Phase => Some(intake.accepted_by.as_str()),
            WorkflowAdapter::Suggestion => None,
            _ => return Err(Failure::internal()),
        };
        if self
            .independent_intake_grant(&intake, path, grants, excluded, false)?
            .is_none()
        {
            return Ok(Some("not_independent"));
        }
        if self
            .work_state(id)?
            .is_some_and(|state| state.pending_revision.is_some())
        {
            return Ok(Some("revision_pending"));
        }
        if matches!(adapter, WorkflowAdapter::Suggestion) {
            return Ok(Some("proposal_evidence_required"));
        }
        match self.workflow_phase_evidence(id) {
            Ok(_) => Ok(None),
            Err(failure) if failure.status == 409 => Ok(Some("prerequisite_blocked")),
            Err(failure) if failure.status == 413 => Ok(Some("evidence_too_large")),
            Err(failure) => Err(failure),
        }
    }

    fn approved_suggestion(
        &self,
        proposal_id: &str,
        task: &str,
        revision: i64,
    ) -> Result<Value, Failure> {
        let proposal = self.inspect_proposal(proposal_id)?;
        if proposal["reviewer"] != self.req.principal || proposal["proposer"] == self.req.principal
        {
            return Err(Failure::forbidden());
        }
        if proposal["outcome"] != "approved"
            || proposal["change"]["kind"] != "follow_up"
            || proposal["change"]["id"] != task
            || proposal["resulting_revisions"] != json!([{"id":task,"version":revision}])
        {
            return Err(Failure::new(
                409,
                "proposal does not approve this task revision",
            ));
        }
        if !self.query(
            "SELECT proposal_id FROM workflow_staged_follow_up_approvals WHERE proposal_id = ?1",
            &[json!(proposal_id)],
        )?.is_empty() {
            return Err(Failure::new(
                409,
                "staged follow-up approval requires staged suggestion intake",
            ));
        }
        let proposer = proposal["proposer"]
            .as_str()
            .ok_or_else(Failure::internal)?;
        let parent_id = proposal["change"]["parent_id"]
            .as_str()
            .ok_or_else(Failure::internal)?;
        let parent = self.load_node(parent_id)?;
        if self.reviewer_conferred_action(proposer, &parent.path, SUGGEST)? {
            return Err(Failure::forbidden());
        }
        Ok(json!({
            "id":proposal["id"],
            "reviewed_at":proposal["reviewed_at"],
            "proposer":proposal["proposer"],
            "reviewer":proposal["reviewer"],
            "revision":revision,
        }))
    }

    #[cfg(feature = "workflow-role-preview")]
    fn evaluate_lifecycle_event<'a>(
        &self,
        snapshot: &LifecycleSnapshot<'_>,
        package: &'a Package,
        step: &SignedStep,
        adapter: WorkflowAdapter,
        evidence_verified: bool,
        independent: bool,
    ) -> Result<&'a str, Failure> {
        let stage = snapshot.pin["state"]
            .as_str()
            .ok_or_else(Failure::internal)?;
        let checkpoints = self.query(
            "SELECT transition, actor, recorded_at, idempotency_key FROM workflow_transition_receipts
             WHERE task_id = ?1 AND digest = ?2 LIMIT 3",
            &[json!(snapshot.task), json!(step.workflow_digest)],
        )?;
        if checkpoints.len() > 2
            || checkpoints.iter().any(|receipt| {
                receipt["transition"]
                    .as_str()
                    .and_then(|transition| snapshot.profile.step(transition))
                    .is_none()
            })
        {
            return Err(Failure::internal());
        }
        let mut accepted_requests = std::collections::BTreeSet::new();
        let mut last_event_at = snapshot.accepted_at;
        for receipt in &checkpoints {
            if receipt["actor"] == self.req.principal {
                accepted_requests.insert(
                    receipt["idempotency_key"]
                        .as_str()
                        .ok_or_else(Failure::internal)?
                        .to_owned(),
                );
            }
            last_event_at = last_event_at.max(
                receipt["recorded_at"]
                    .as_u64()
                    .ok_or_else(Failure::internal)?,
            );
        }
        let evidence = match adapter {
            WorkflowAdapter::Phase => Evidence::PhaseReview,
            WorkflowAdapter::Suggestion => Evidence::TixReview,
            WorkflowAdapter::Enrollment => Evidence::WorktreeEnrollment,
            _ => return Err(Failure::internal()),
        };
        let (role, event, _) = package
            .steps_at(stage)
            .find(|(_, _, transition)| transition.id() == step.transition)
            .ok_or_else(|| {
                Failure::new(
                    409,
                    "workflow lifecycle transition is unavailable in this state",
                )
            })?;
        let transition = package
            .evaluate_event(
                SelectionState {
                    stage,
                    revision: snapshot
                        .revision
                        .try_into()
                        .map_err(|_| Failure::internal())?,
                    now: self
                        .now_micros
                        .try_into()
                        .map_err(|_| Failure::internal())?,
                    last_event_at,
                    last_sequence: checkpoints.len() as u64,
                    lease: None,
                    accepted_requests: &accepted_requests,
                },
                SelectionEvent {
                    role,
                    event,
                    kind: EventKind::Signed,
                    revision: step
                        .expected_revision
                        .try_into()
                        .map_err(|_| Failure::new(409, "workflow work revision is stale"))?,
                    sequence: step.expected_sequence.ok_or_else(Failure::internal)?,
                    request_id: &step.idempotency_key,
                    lease_generation: None,
                },
                Facts::new(evidence_verified, false, independent),
                &evidence_verified.then_some(evidence).into_iter().collect(),
            )
            .map_err(|denied| {
                Failure::new(
                    409,
                    match denied {
                        Denied::Unavailable => {
                            "workflow lifecycle transition is unavailable in this state"
                        }
                        Denied::EventKind => "workflow lifecycle event kind is unavailable",
                        Denied::Guard if !independent => {
                            "workflow lifecycle phase reviewer is not independent"
                        }
                        Denied::Guard if snapshot.revision != step.expected_revision => {
                            "workflow work revision is stale"
                        }
                        Denied::Guard => "workflow lifecycle event sequence or clock is stale",
                        Denied::Evidence => "workflow lifecycle phase review evidence is required",
                    },
                )
            })?;
        if transition.id() != step.transition {
            return Err(Failure::new(
                409,
                "requested workflow transition was not selected",
            ));
        }
        Ok(transition.next_state())
    }

    fn evaluate_workflow_step<'a>(
        &self,
        package: &'a Package,
        step: &SignedStep,
        adapter: WorkflowAdapter,
        _task_authorization_verified: bool,
    ) -> Result<&'a str, Failure> {
        let (operation, evidence) = match adapter {
            WorkflowAdapter::Phase => (
                AdapterOperation::ReviewPhaseDependencies,
                Evidence::PhaseReview,
            ),
            WorkflowAdapter::Suggestion => (AdapterOperation::ReviewTix, Evidence::TixReview),
            WorkflowAdapter::Enrollment => (
                AdapterOperation::EnrollWorktree,
                Evidence::WorktreeEnrollment,
            ),
            WorkflowAdapter::Artifact => (AdapterOperation::SubmitArtifact, Evidence::Artifact),
            WorkflowAdapter::OntologyReview => {
                (AdapterOperation::ReviewOntology, Evidence::OntologyReview)
            }
            WorkflowAdapter::TechnicalReview => (AdapterOperation::ReviewTix, Evidence::TixReview),
        };
        let (role, event, _) = package
            .steps_at(&step.expected_state)
            .find(|(_, _, rule)| {
                rule.id() == step.transition && rule.operation() == Some(operation)
            })
            .ok_or_else(|| Failure::new(409, "workflow transition is unavailable in this state"))?;
        let facts = Facts::new(!matches!(adapter, WorkflowAdapter::Suggestion), true, true);
        let evidence = [evidence].into_iter().collect();
        #[cfg(feature = "workflow-role-preview")]
        let evidence = if _task_authorization_verified {
            [Evidence::PhaseReview, Evidence::ApprovedTaskAuthorization]
                .into_iter()
                .collect()
        } else {
            evidence
        };
        let transition = package
            .evaluate(
                &step.expected_state,
                role,
                event,
                EventKind::Signed,
                facts,
                &evidence,
            )
            .map_err(|_| Failure::new(409, "workflow transition guard did not match"))?;
        if transition.id() != step.transition {
            return Err(Failure::new(
                409,
                "requested workflow transition was not selected",
            ));
        }
        Ok(transition.next_state())
    }

    pub(super) fn workflow_phase_ready(&self, id: &str) -> Result<bool, Failure> {
        let eligible = self.query(
            concat!(
                "SELECT n.id FROM nodes n WHERE n.id = ?1 AND ",
                accepted_phase_gate!(),
                " AND ",
                crate::tasks::task_dependency_gate!(strict)
            ),
            &[json!(id)],
        )?;
        Ok(!eligible.is_empty())
    }

    fn workflow_phase_evidence(&self, id: &str) -> Result<Value, Failure> {
        if !self.workflow_phase_ready(id)? {
            return Err(Failure::new(
                409,
                "workflow phase or task prerequisite is blocked",
            ));
        }
        let tasks = self.query(
            "SELECT n.id, n.version, d.completed_at FROM edges e
             JOIN nodes n ON n.id = e.to_id JOIN task_state d ON d.task_id = n.id
             WHERE e.from_id = ?1 AND e.kind = 'depends_on' ORDER BY n.id LIMIT ?2",
            &[json!(id), json!(SNAPSHOT_LIMIT + 1)],
        )?;
        let phases = self.query(
            "SELECT e.consumer_id, e.producer_id, e.override_revision, p.revision, p.stage, p.merge_commit
             FROM workflow_phase_members m JOIN workflow_phase_prerequisites e ON e.consumer_id = m.phase_id
             JOIN workflow_phases p ON p.id = e.producer_id
             WHERE m.task_id = ?1 ORDER BY e.consumer_id, e.producer_id LIMIT ?2",
            &[json!(id), json!(SNAPSHOT_LIMIT+1)],
        )?;
        if tasks.len() + phases.len() > SNAPSHOT_LIMIT {
            return Err(Failure::new(
                413,
                "workflow dependency evidence exceeds the snapshot limit",
            ));
        }
        Ok(json!({"kind": "phaseReview", "tasks": tasks, "phases": phases}))
    }
}

#[cfg(test)]
mod retained_disposition_tests {
    use super::*;
    use crate::{MIGRATIONS, Request, authority::rdf_validation_tests::Sqlite};
    use rusqlite::Connection;

    #[test]
    fn replacement_does_not_supply_workflow_phase_completion_evidence() {
        let db = Sqlite(Connection::open_in_memory().unwrap());
        for migration in MIGRATIONS {
            db.0.execute_batch(migration).unwrap();
        }
        db.0.execute_batch(
            "INSERT INTO nodes(id,path,title,document,accepted_at) VALUES
                 ('work','/task/phase/work/','Work','{}',1),
                 ('retired','/task/retired/','Retired','{}',1);
             INSERT INTO workflow_phases(id,path) VALUES ('phase','/task/phase/');
             INSERT INTO workflow_phase_members(phase_id,task_id) VALUES ('phase','work');
             INSERT INTO edges(from_id,to_id,kind) VALUES ('work','retired','depends_on');
             DROP VIEW task_retained_review_satisfied;
             CREATE VIEW task_retained_review_satisfied AS SELECT 'retired' task_id;",
        )
        .unwrap();
        let request = Request {
            method: "GET".into(),
            route: "/".into(),
            body: Vec::new(),
            principal: "fixture".into(),
            event_id: "fixture".into(),
            valid_until: 100,
            now: 1,
            operator: "fixture".into(),
        };
        let operation = Operation::new(&db, &request, "fixture", 1_000_000);
        assert!(!operation.workflow_phase_ready("work").unwrap());
        assert_eq!(
            operation
                .workflow_phase_evidence("work")
                .unwrap_err()
                .status,
            409
        );
    }
}
