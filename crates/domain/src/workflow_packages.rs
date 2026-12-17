use std::sync::OnceLock;

use serde::Deserialize;

use serde_json::{Value, json};
use tixology_workflow::{
    AdapterOperation, ArchivedPackage, OFFICIAL_PACKAGE_SOURCES, Package, WORKFLOW_VOCABULARY,
};

use crate::{
    Failure, Operation,
    authority::READ,
    forest::{not_found, tree},
    workflow_artifacts::valid_sha256,
    workflow_registry::{
        StagedProfile, WorkflowAdapter, family_for_digest, hex_digest, project_version,
        qualified_family,
    },
};

#[cfg(feature = "workflow-role-preview")]
use crate::workflow_registry::{
    AUTHORIZATION_PREVIEW_DIGEST, AdapterFamily, BUILD_DISPATCH_PREVIEW_DIGEST,
    CHANGED_HEAD_PREVIEW_DIGEST, CLOSEOUT_PREVIEW_DIGEST, HOLD_PREVIEW_DIGEST,
    INTEGRATION_PREVIEW_DIGEST, PHASE_CHILD_PREVIEW_DIGEST, REVIEWED_PREVIEW_DIGEST,
    REWORK_PREVIEW_DIGEST, SINGLE_PARENT_INTEGRATION_PREVIEW_DIGEST, build_dispatch_preview_digest,
    rework_preview_digest, role_preview_family,
};

// The legacy builder queue cannot select managed tasks. Workflow dispatch
// will authorize their distinct builder state using the pinned package.
macro_rules! legacy_workflow_gate {
    () => {
        "NOT EXISTS (SELECT 1 FROM task_workflow_pins pin WHERE pin.task_id = n.id)"
    };
}
pub(super) use legacy_workflow_gate;

macro_rules! unbudgeted_workflow_gate {
    () => {
        "NOT EXISTS (SELECT 1 FROM workflow_root_budgets budget JOIN nodes root ON root.id=budget.root_id
                    WHERE substr(n.path,1,length(root.path))=root.path)"
    };
}
pub(super) use unbudgeted_workflow_gate;

pub(super) struct BuiltinPackage {
    digest: String,
    source: &'static str,
    pub(super) package: Package,
}

pub(super) const CLAIM_RECEIPT: &str =
    "task_id, attempt, role, generation, digest AS workflow_digest,
    work_revision, state, holder, grant_id, expires_at, event_id, recorded_at";
pub(super) const SUBMIT_RECEIPT: &str = "task_id, attempt, transition, digest AS workflow_digest,
    work_revision, from_state, to_state, role, generation, actor, grant_id,
    event_id, artifact_event, evidence_digest, recorded_at";

const ADMISSION_RECEIPT: &str =
    "workflow_id AS workflow, version, digest, actor, event_id, recorded_at";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Admission {
    digest: String,
    turtle: String,
    #[cfg(feature = "workflow-role-preview")]
    staged_qualification: Option<crate::workflow_lifecycle_admission::StagedQualification>,
}

fn qualified_builtin_digest(package: &Package) -> Option<String> {
    let digest = hex_digest(package.digest());
    family_for_digest(&digest).map(|_| digest)
}

fn builtins() -> Result<&'static [BuiltinPackage], Failure> {
    static BUILTINS: OnceLock<Result<Vec<BuiltinPackage>, tixology_workflow::ValidationError>> =
        OnceLock::new();
    BUILTINS
        .get_or_init(|| {
            OFFICIAL_PACKAGE_SOURCES
                .into_iter()
                .map(|source| {
                    let package = Package::parse_turtle(source)?;
                    Ok(
                        qualified_builtin_digest(&package).map(|digest| BuiltinPackage {
                            digest,
                            source,
                            package,
                        }),
                    )
                })
                .filter_map(Result::transpose)
                .collect()
        })
        .as_ref()
        .map(Vec::as_slice)
        .map_err(|_| Failure::internal())
}

pub(super) fn known_workflow(iri: &str) -> Result<bool, Failure> {
    Ok(builtins()?.iter().any(|entry| entry.package.id() == iri))
}

pub(super) fn builtin(digest: &str) -> Result<Option<&'static BuiltinPackage>, Failure> {
    #[cfg(feature = "workflow-role-preview")]
    if role_preview_family(digest).is_some() {
        return preview_builtin(digest).map(Some);
    }
    Ok(builtins()?.iter().find(|entry| entry.digest == digest))
}

#[cfg(feature = "workflow-role-preview")]
fn preview_builtin(digest: &str) -> Result<&'static BuiltinPackage, Failure> {
    use crate::workflow_registry::PREVIEW_DIGEST;

    static PREVIEW: OnceLock<Result<BuiltinPackage, Failure>> = OnceLock::new();
    static REVIEWED_PREVIEW: OnceLock<Result<BuiltinPackage, Failure>> = OnceLock::new();
    static REWORK_PREVIEW: OnceLock<Result<BuiltinPackage, Failure>> = OnceLock::new();
    static INTEGRATION_PREVIEW: OnceLock<Result<BuiltinPackage, Failure>> = OnceLock::new();
    static HOLD_PREVIEW: OnceLock<Result<BuiltinPackage, Failure>> = OnceLock::new();
    static AUTHORIZATION_PREVIEW: OnceLock<Result<BuiltinPackage, Failure>> = OnceLock::new();
    static BUILD_DISPATCH_PREVIEW: OnceLock<Result<BuiltinPackage, Failure>> = OnceLock::new();
    static SINGLE_PARENT_INTEGRATION: OnceLock<Result<BuiltinPackage, Failure>> = OnceLock::new();
    static CLOSEOUT_PREVIEW: OnceLock<Result<BuiltinPackage, Failure>> = OnceLock::new();
    static CHANGED_HEAD_PREVIEW: OnceLock<Result<BuiltinPackage, Failure>> = OnceLock::new();
    static PHASE_CHILD_PREVIEW: OnceLock<Result<BuiltinPackage, Failure>> = OnceLock::new();
    let (source, cache) = match digest {
        PREVIEW_DIGEST => (
            include_str!("../fixtures/role-lease-predetermined-tree.ttl"),
            &PREVIEW,
        ),
        REVIEWED_PREVIEW_DIGEST => (
            include_str!("../fixtures/role-lease-reviewed-predetermined-tree.ttl"),
            &REVIEWED_PREVIEW,
        ),
        REWORK_PREVIEW_DIGEST => (
            include_str!("../fixtures/role-lease-rework-predetermined-tree.ttl"),
            &REWORK_PREVIEW,
        ),
        INTEGRATION_PREVIEW_DIGEST => (
            include_str!("../fixtures/role-lease-integration-predetermined-tree.ttl"),
            &INTEGRATION_PREVIEW,
        ),
        HOLD_PREVIEW_DIGEST => (
            include_str!("../fixtures/role-lease-hold-predetermined-tree.ttl"),
            &HOLD_PREVIEW,
        ),
        AUTHORIZATION_PREVIEW_DIGEST => (
            include_str!("../fixtures/role-lease-task-authorization-predetermined-tree.ttl"),
            &AUTHORIZATION_PREVIEW,
        ),
        BUILD_DISPATCH_PREVIEW_DIGEST => (
            include_str!("../fixtures/role-lease-build-dispatch-predetermined-tree.ttl"),
            &BUILD_DISPATCH_PREVIEW,
        ),
        SINGLE_PARENT_INTEGRATION_PREVIEW_DIGEST => (
            include_str!("../fixtures/role-lease-squash-integration-predetermined-tree.ttl"),
            &SINGLE_PARENT_INTEGRATION,
        ),
        CLOSEOUT_PREVIEW_DIGEST => (
            include_str!("../fixtures/role-lease-closeout-predetermined-tree.ttl"),
            &CLOSEOUT_PREVIEW,
        ),
        CHANGED_HEAD_PREVIEW_DIGEST => (
            include_str!("../fixtures/role-lease-changed-head-predetermined-tree.ttl"),
            &CHANGED_HEAD_PREVIEW,
        ),
        PHASE_CHILD_PREVIEW_DIGEST => (
            include_str!("../fixtures/role-lease-phase-child-predetermined-tree.ttl"),
            &PHASE_CHILD_PREVIEW,
        ),
        _ => return Err(unknown_digest()),
    };
    cache
        .get_or_init(|| {
            let package = Package::parse_turtle(source).map_err(|_| Failure::internal())?;
            if hex_digest(package.digest()) != digest
                || !qualified_family(&package).is_some_and(AdapterFamily::is_role_preview)
            {
                return Err(Failure::internal());
            }
            Ok(BuiltinPackage {
                digest: digest.to_owned(),
                source,
                package,
            })
        })
        .as_ref()
        .map_err(|_| Failure::internal())
}

pub(super) fn unknown_digest() -> Failure {
    Failure::bad_request("unknown workflow package digest")
}

fn checked_package(source: &Value, digest: &str) -> Result<Package, Failure> {
    let turtle = source["turtle"].as_str().ok_or_else(Failure::internal)?;
    #[cfg(feature = "workflow-role-preview")]
    if role_preview_family(digest).is_some_and(AdapterFamily::is_review_role_preview) {
        let entry = preview_builtin(digest)?;
        if turtle != entry.source
            || (rework_preview_digest(digest)
                && (source["workflow_id"] != entry.package.id()
                    || source["version"] != entry.package.version()))
        {
            return Err(Failure::internal());
        }
    }
    let package = Package::parse_turtle(turtle).map_err(|_| Failure::internal())?;
    if hex_digest(package.digest()) != digest {
        return Err(Failure::internal());
    }
    Ok(package)
}

pub(super) enum StoredWorkflowPackage {
    Executable(Package),
    Archived(ArchivedPackage),
}

pub(super) fn parked_preview(record: &Value, id_field: &str) -> bool {
    !cfg!(feature = "workflow-role-preview")
        && record[id_field] == "https://tixology.dev/workflows/predetermined-tree"
        && matches!(
            record["version"]
                .as_str()
                .and_then(|version| version.strip_prefix("2.0.0-role-lease-preview.")),
            Some("1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "10" | "11")
        )
}

fn checked_stored_package(source: &Value, digest: &str) -> Result<StoredWorkflowPackage, Failure> {
    let parked_lifecycle =
        !cfg!(feature = "workflow-role-preview") && StagedProfile::recognize(digest).is_some();
    if !parked_lifecycle && !parked_preview(source, "workflow_id") {
        return checked_package(source, digest).map(StoredWorkflowPackage::Executable);
    }
    let turtle = source["turtle"].as_str().ok_or_else(Failure::internal)?;
    let archive = ArchivedPackage::parse_turtle(turtle).map_err(|_| Failure::internal())?;
    if hex_digest(&archive.digest) != digest
        || source["workflow_id"] != archive.id
        || source["version"] != archive.version
    {
        return Err(Failure::internal());
    }
    Ok(StoredWorkflowPackage::Archived(archive))
}

pub(super) fn preview_host_required() -> Failure {
    conflict("workflow execution requires a workflow-role-preview host")
}

fn conflict(message: &str) -> Failure {
    Failure::new(409, message)
}

impl Operation<'_> {
    pub(super) fn read_workflow(&self, id: &str) -> Result<Value, Failure> {
        self.workflow_readback(id, true)
    }

    pub(super) fn read_workflow_assignment(&self, id: &str) -> Result<Value, Failure> {
        self.workflow_readback(id, false)
    }

    fn workflow_readback(&self, id: &str, include_history: bool) -> Result<Value, Failure> {
        let node = self.load_node(id)?;
        if tree(&node.path) != "task" || !self.permitted("task", &node.path, READ)? {
            return Err(not_found());
        }
        let pin = self.workflow_pin(id)?;
        let mut result = json!({"id": id, "workflow": pin});
        if let Some(pin) = pin {
            let digest = pin["digest"].as_str().ok_or_else(Failure::internal)?;
            let state = pin["state"].as_str().ok_or_else(Failure::internal)?;
            let revision = self.effective_work_revision(id)?.unwrap_or(node.version);
            result["work_revision"] = json!(revision);
            let package = match self.stored_workflow_package(digest)? {
                StoredWorkflowPackage::Executable(package) => package,
                StoredWorkflowPackage::Archived(archive) => {
                    result["steps"] = json!(archive.steps.iter().filter(|step| step.from == state).map(|step| {
                        json!({
                            "transition": step.id,
                            "role": step.role,
                            "event": step.event,
                            "operation": step.operation.as_deref().and_then(|iri| iri.strip_prefix(WORKFLOW_VOCABULARY)),
                            "required_evidence": step.evidence.iter().filter_map(|iri| iri.strip_prefix(WORKFLOW_VOCABULARY)).collect::<Vec<_>>(),
                            "unavailable": "preview_host_required",
                            "required_host_feature": "workflow-role-preview",
                        })
                    }).collect::<Vec<_>>());
                    if !include_history {
                        return Ok(result);
                    }
                    result["receipts"] = json!(self.workflow_receipts(id)?);
                    self.add_preview_readback(id, &mut result)?;
                    if let Some(target) = self.integration_target(id)? {
                        result["workflow"]["integration_target"] = target;
                        self.add_integration_owning_phase(id, &mut result["workflow"])?;
                    }
                    return Ok(result);
                }
            };
            let family = qualified_family(&package);
            #[cfg(feature = "workflow-role-preview")]
            if family.is_some_and(AdapterFamily::supports_hosted_integration) {
                result["workflow"]["integration_target"] =
                    self.integration_target(id)?.ok_or_else(Failure::internal)?;
            }
            #[cfg(feature = "workflow-role-preview")]
            if digest == PHASE_CHILD_PREVIEW_DIGEST {
                self.add_integration_owning_phase(id, &mut result["workflow"])?;
            }
            #[cfg(feature = "workflow-role-preview")]
            if family == Some(AdapterFamily::HoldRolePreview) {
                result["hold"] = json!(self.current_builder_hold(id)?);
            }
            #[cfg(feature = "workflow-role-preview")]
            if family.is_some_and(AdapterFamily::supports_closeout) {
                self.add_closeout_readback(id, digest, &mut result)?;
            }
            #[cfg(feature = "workflow-role-preview")]
            if family.is_some_and(AdapterFamily::supports_changed_head) {
                self.add_invalidation_readback(id, digest, &mut result)?;
            }

            #[cfg(feature = "workflow-role-preview")]
            if family.is_some_and(AdapterFamily::supports_build_dispatch) {
                self.add_build_dispatch_readback(id, digest, &mut result)?;
            }

            #[cfg(feature = "workflow-role-preview")]
            let authorization_status = if family == Some(AdapterFamily::AuthorizationRolePreview) {
                let status =
                    self.task_authorization_status(id, &pin["enrollment_issuer"], revision)?;
                result["task_authorization"] = status.clone();
                Some(status)
            } else {
                None
            };

            #[cfg(feature = "workflow-role-preview")]
            let recognized_profile = StagedProfile::recognize(digest);
            #[cfg(feature = "workflow-role-preview")]
            let profile = self.qualified_staged_profile(digest)?;
            #[cfg(feature = "workflow-role-preview")]
            let staged_claim_package = profile == Some(StagedProfile::BuilderClaim);
            #[cfg(feature = "workflow-role-preview")]
            let staged_prerequisite_blocked =
                staged_claim_package && !self.workflow_phase_ready(id)?;
            #[cfg(feature = "workflow-role-preview")]
            let staged_deferred = staged_claim_package && self.task_is_deferred(id)?;
            #[cfg(feature = "workflow-role-preview")]
            let builder_claim = if staged_claim_package
                && !staged_prerequisite_blocked
                && !staged_deferred
                && self.permitted("task", &node.path, crate::authority::CLAIM)?
            {
                self.staged_builder_claim_readback(&node, digest, revision, state)?
            } else {
                None
            };
            let steps = package
                .steps_at(state)
                .map(|(role, event, transition)| {
                    let adapter = family.and_then(|family| family.adapter(transition.id()));
                    #[cfg(feature = "workflow-role-preview")]
                    let adapter = match profile {
                        Some(profile) => profile.step(transition.id()).map(|(adapter, _)| adapter),
                        None => adapter,
                    };
                    #[cfg(feature = "workflow-role-preview")]
                    let preview_submit =
                        crate::workflow_registry::preview_attempt_adapter(family, transition.id());
                    #[cfg(feature = "workflow-role-preview")]
                    let preview_review = family
                        .is_some_and(AdapterFamily::is_review_role_preview)
                        .then(|| {
                            crate::workflow_review_role_preview::PreviewReviewStage::for_transition(
                                transition.id(),
                            )
                        })
                        .flatten();
                    let unavailable = match adapter {
                        #[cfg(feature = "workflow-role-preview")]
                        None if recognized_profile.is_some() && profile.is_none() => {
                            Some("lifecycle_qualification_required")
                        }
                        #[cfg(feature = "workflow-role-preview")]
                        None if staged_claim_package
                            && transition.id()
                                == crate::workflow_role_preview::STAGED_CLAIM_TRANSITION =>
                        {
                            builder_claim.is_none().then_some(if staged_deferred {
                                "deferred"
                            } else if staged_prerequisite_blocked {
                                "prerequisite_blocked"
                            } else {
                                "builder_enrollment_required"
                            })
                        }
                        #[cfg(feature = "workflow-role-preview")]
                        None if staged_claim_package
                            && transition.id()
                                == crate::workflow_role_preview::STAGED_EXPIRY_TRANSITION =>
                        {
                            if staged_prerequisite_blocked {
                                Some("prerequisite_blocked")
                            } else {
                                builder_claim
                                    .as_ref()
                                    .and_then(|claim| claim["available_after"].as_i64())
                                    .filter(|deadline| *deadline > self.now_micros)
                                    .map(|_| "lease_active")
                            }
                        }
                        #[cfg(feature = "workflow-role-preview")]
                        None if staged_claim_package
                            && transition.id() == crate::workflow_role_preview::START_BUILD =>
                        {
                            match builder_claim.as_ref() {
                                Some(claim)
                                    if claim["available_after"]
                                        .as_i64()
                                        .is_some_and(|deadline| deadline > self.now_micros) =>
                                {
                                    None
                                }
                                Some(_) => Some("lease_expired"),
                                None if staged_prerequisite_blocked => Some("prerequisite_blocked"),
                                None => Some("builder_enrollment_required"),
                            }
                        }
                        Some(WorkflowAdapter::Enrollment) => {
                            self.enrollment_blocker(id, &node.path, &pin)?
                        }
                        Some(WorkflowAdapter::Artifact) => {
                            self.artifact_blocker(&node, digest, revision)?
                        }
                        Some(adapter) if adapter.is_artifact_review() => {
                            self.artifact_review_blocker(&node, digest, revision, adapter)?
                        }
                        #[cfg(feature = "workflow-role-preview")]
                        Some(WorkflowAdapter::Phase) if authorization_status.is_some() => {
                            match self.approved_task_authorization(id, revision) {
                                Ok(approval) => self.intake_blocker(
                                    id,
                                    &node.path,
                                    WorkflowAdapter::Phase,
                                    Some(&approval),
                                )?,
                                Err(failure) if failure.status == 409 => {
                                    Some("task_authorization_required")
                                }
                                Err(failure) if failure.status == 403 => Some("not_independent"),
                                Err(failure) => return Err(failure),
                            }
                        }
                        #[cfg(feature = "workflow-role-preview")]
                        Some(WorkflowAdapter::Suggestion)
                            if profile == Some(StagedProfile::SuggestionWorking) =>
                        {
                            self.selected_suggestion_blocker(&node, revision)?
                        }
                        Some(adapter) => self.intake_blocker(id, &node.path, adapter, None)?,
                        #[cfg(feature = "workflow-role-preview")]
                        None if authorization_status.is_some()
                            && matches!(
                                transition.operation(),
                                Some(
                                    AdapterOperation::RequestTaskAuthorization
                                        | AdapterOperation::ApproveTaskAuthorization
                                        | AdapterOperation::RejectTaskAuthorization
                                )
                            ) =>
                        {
                            crate::workflow_task_authorization_preview::authorization_step_blocker(
                                transition.id(),
                                authorization_status
                                    .as_ref()
                                    .and_then(|status| status["status"].as_str())
                                    .ok_or_else(Failure::internal)?,
                            )
                        }
                        #[cfg(feature = "workflow-role-preview")]
                        None if family.is_some_and(AdapterFamily::supports_build_dispatch)
                            && crate::workflow_role_preview::build_dispatch_transition(
                                transition.id(),
                            ) =>
                        {
                            self.build_dispatch_step_blocker(&node, digest, transition.id())?
                        }
                        #[cfg(feature = "workflow-role-preview")]
                        None if preview_submit => {
                            self.preview_submit_blocker(&node, digest, revision)?
                        }
                        #[cfg(feature = "workflow-role-preview")]
                        None if family.is_some_and(AdapterFamily::supports_rework)
                            && transition.id()
                                == crate::workflow_rework_preview::ENROLL_TRANSITION =>
                        {
                            Some("rework_enrollment_required")
                        }
                        #[cfg(feature = "workflow-role-preview")]
                        None if family == Some(AdapterFamily::HoldRolePreview)
                            && crate::workflow_hold_preview::hold_control_transition(
                                transition.id(),
                            ) =>
                        {
                            self.preview_hold_blocker(&node, transition.id())?
                        }
                        #[cfg(feature = "workflow-role-preview")]
                        None if family.is_some_and(AdapterFamily::supports_closeout)
                            && transition.id() == crate::workflow_integration_preview::CLOSEOUT =>
                        {
                            self.closeout_readiness(id, digest)?
                        }
                        #[cfg(feature = "workflow-role-preview")]
                        None if family.is_some_and(AdapterFamily::supports_changed_head)
                            && transition.id()
                                == crate::workflow_integration_preview::INVALIDATE_HEAD =>
                        {
                            self.changed_head_readiness(id, digest)?
                        }
                        #[cfg(feature = "workflow-role-preview")]
                        None if family.is_some_and(AdapterFamily::supports_hosted_integration)
                            && transition.id()
                                == crate::workflow_integration_preview::INTEGRATE =>
                        {
                            self.integration_readiness(id)?
                        }
                        #[cfg(feature = "workflow-role-preview")]
                        None => match preview_review {
                            Some(stage) => self.preview_review_blocker(&node, revision, stage)?,
                            None => Some("missing_adapter"),
                        },
                        #[cfg(not(feature = "workflow-role-preview"))]
                        None => Some("missing_adapter"),
                    };
                    let mut step = json!({
                        "transition": transition.id(),
                        "role": role,
                        "event": event,
                        "operation": transition.operation().map(AdapterOperation::name),
                        "required_evidence": transition.evidence().iter()
                            .map(|item| item.name()).collect::<Vec<_>>(),
                        "unavailable": unavailable,
                    });
                    #[cfg(feature = "workflow-role-preview")]
                    if let Some((_, sequence)) =
                        profile.and_then(|profile| profile.step(transition.id()))
                    {
                        step["expected_sequence"] = json!(sequence);
                    }
                    #[cfg(feature = "workflow-role-preview")]
                    if staged_claim_package
                        && transition.id() == crate::workflow_role_preview::STAGED_EXPIRY_TRANSITION
                    {
                        step["automatic"] = json!(true);
                    }
                    #[cfg(feature = "workflow-role-preview")]
                    if staged_claim_package
                        && transition.id() == crate::workflow_role_preview::START_BUILD
                        && let Some(claim) = builder_claim.as_ref()
                    {
                        step["route"] = json!(format!("/tasks/{id}/workflow/attempts/1/start"));
                        step["expected_sequence"] = claim["expected_sequence"].clone();
                        step["lease_event_id"] = claim["lease_event_id"].clone();
                        step["lease_generation"] = claim["expected_generation"].clone();
                    }
                    match adapter {
                        Some(WorkflowAdapter::OntologyReview) => {
                            step["review_stage"] = json!("ontology")
                        }
                        Some(WorkflowAdapter::TechnicalReview) => {
                            step["review_stage"] = json!("technical")
                        }
                        _ => {}
                    }
                    #[cfg(feature = "workflow-role-preview")]
                    if let Some(stage) = preview_review {
                        step["review_stage"] = json!(stage.name());
                    }
                    Ok(step)
                })
                .collect::<Result<Vec<_>, Failure>>()?;
            result["steps"] = json!(steps);
            #[cfg(feature = "workflow-role-preview")]
            if profile.is_some_and(StagedProfile::supports_working_roles) {
                self.add_working_step_readback(
                    &node,
                    digest,
                    revision,
                    state,
                    &mut result["steps"],
                )?;
            }
            if !include_history {
                return Ok(result);
            }
            result["receipts"] = json!(self.workflow_receipts(id)?);
            #[cfg(feature = "workflow-role-preview")]
            if let Some(claim) = builder_claim {
                result["builder_claim"] = claim;
            }
            #[cfg(feature = "workflow-role-preview")]
            if family.is_some_and(AdapterFamily::is_role_preview) {
                self.add_preview_readback(id, &mut result)?;
                if family.is_some_and(AdapterFamily::is_review_role_preview) {
                    self.add_preview_review_readback(id, &mut result)?;
                }
                return Ok(result);
            }
            let migrations = self.workflow_pin_migrations(id)?;
            if let Some(latest) = migrations.last() {
                result["pin_migration_generation"] = latest["generation"].clone();
                result["pin_migrations"] = json!(migrations);
            }
            if let Some(artifact) = self.workflow_artifact_metadata(id)? {
                result["artifact"] = artifact;
                result["artifact_reviews"] = json!(self.workflow_artifact_reviews(id)?);
            }
        }
        Ok(result)
    }

    pub(super) fn add_preview_readback(&self, id: &str, result: &mut Value) -> Result<(), Failure> {
        let args = [json!(id)];
        result["attempts"] = json!(self.query(
            "SELECT task_id, attempt, digest AS workflow_digest, work_revision, enrollment_event, opened_at
             FROM workflow_attempts WHERE task_id = ?1 ORDER BY attempt",
            &args,
        )?);
        result["role_leases"] = json!(self.query(
            &format!(
                "SELECT {CLAIM_RECEIPT} FROM workflow_role_lease_claims
                      WHERE task_id = ?1 ORDER BY attempt, role, generation"
            ),
            &args,
        )?);
        result["attempt_receipts"] = json!(self.query(
            &format!(
                "SELECT {SUBMIT_RECEIPT} FROM workflow_attempt_receipts
                      WHERE task_id = ?1 ORDER BY attempt, transition"
            ),
            &args,
        )?);
        Ok(())
    }

    pub(super) fn stored_workflow_package(
        &self,
        digest: &str,
    ) -> Result<StoredWorkflowPackage, Failure> {
        let source = self
            .query(
                "SELECT turtle, workflow_id, version FROM workflow_packages WHERE digest = ?1",
                &[json!(digest)],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        checked_stored_package(&source, digest)
    }

    pub(super) fn pinned_workflow_package(&self, digest: &str) -> Result<Package, Failure> {
        match self.stored_workflow_package(digest)? {
            StoredWorkflowPackage::Executable(package) => Ok(package),
            StoredWorkflowPackage::Archived(_) => Err(preview_host_required()),
        }
    }

    pub(super) fn task_pinned_workflow_package(
        &self,
        task: &str,
        digest: &str,
    ) -> Result<Option<StoredWorkflowPackage>, Failure> {
        // Scope to the authorized task's exact pin.
        self.query(
            "SELECT turtle, workflow_id, version FROM task_workflow_pins
             JOIN workflow_packages USING (digest) WHERE task_id = ?1 AND digest = ?2",
            &[json!(task), json!(digest)],
        )?
        .pop()
        .map(|source| checked_stored_package(&source, digest))
        .transpose()
    }

    pub(super) fn admitted_workflow_package(&self, digest: &str) -> Result<Package, Failure> {
        let source = self.query(
            "SELECT turtle FROM workflow_package_admissions JOIN workflow_packages USING (digest)
             WHERE digest = ?1",
            &[json!(digest)],
        )?.pop().ok_or_else(unknown_digest)?;
        Self::checked_admitted_package(&source, digest)
    }

    fn checked_admitted_package(source: &Value, digest: &str) -> Result<Package, Failure> {
        let package = checked_package(source, digest)?;
        if !project_version(package.version()) || qualified_family(&package).is_none() {
            return Err(Failure::internal());
        }
        Ok(package)
    }

    pub(super) fn admit_workflow_package(&self) -> Result<Value, Failure> {
        self.require_project_administrator()?;
        let input: Admission = self.parse()?;
        if !valid_sha256(&input.digest) {
            return Err(Failure::bad_request("invalid workflow package digest"));
        }
        let package = Package::parse_turtle(&input.turtle)
            .map_err(|_| Failure::bad_request("invalid workflow package"))?;
        if hex_digest(package.digest()) != input.digest {
            return Err(Failure::bad_request(
                "workflow package digest does not match source",
            ));
        }
        #[cfg(feature = "workflow-role-preview")]
        if let Some(qualification) = input.staged_qualification {
            use crate::workflow_registry::exact_staged_source;

            self.require_preview_signed_body()?;
            let available = match StagedProfile::recognize(&input.digest) {
                Some(profile) => self.held_successor_available(profile, &input.digest)?,
                None => true,
            };
            if !available || !exact_staged_source(&input.digest, &input.turtle) {
                return Err(Failure::bad_request(
                    "unrecognized staged lifecycle package source",
                ));
            }
            return self.stage_lifecycle_admission(
                &input.digest,
                &package,
                &input.turtle,
                qualification,
            );
        }
        if !project_version(package.version()) {
            return Err(Failure::bad_request(
                "workflow package requires a reserved +project. version",
            ));
        }
        if qualified_family(&package).is_none() {
            return Err(Failure::bad_request(
                "workflow package contract is not approved",
            ));
        }

        if let Some(receipt) = self.workflow_admission_receipt(&input.digest)? {
            return Ok(receipt);
        }
        self.store_workflow_package(&input.digest, &package, &input.turtle)?;
        self.query(
            "INSERT INTO workflow_package_admissions (digest, actor, event_id, recorded_at)
             VALUES (?1, ?2, ?3, ?4)",
            &[
                json!(input.digest),
                json!(self.req.principal),
                json!(self.req.event_id),
                json!(self.now_micros),
            ],
        )?;
        self.workflow_admission_receipt(&input.digest)?
            .ok_or_else(Failure::internal)
    }

    #[cfg(feature = "workflow-role-preview")]
    fn stage_lifecycle_admission(
        &self,
        digest: &str,
        package: &Package,
        turtle: &str,
        qualification: crate::workflow_lifecycle_admission::StagedQualification,
    ) -> Result<Value, Failure> {
        use crate::workflow_lifecycle_admission::invalid_binding;

        let matches_build = qualification.matches_configured_build()?;
        if let Some(receipt) = self.staged_lifecycle_receipt(digest)? {
            if receipt["staged_qualification"] != json!(qualification) {
                return Err(conflict(
                    "staged lifecycle admission has a different qualification binding",
                ));
            }
            return matches_build.then_some(receipt).ok_or_else(invalid_binding);
        }
        if !matches_build {
            return Err(invalid_binding());
        }

        self.store_workflow_package(digest, package, turtle)?;
        if self
            .query(
                "SELECT digest FROM workflow_packages WHERE digest = ?1 AND turtle = ?2",
                &[json!(digest), json!(turtle)],
            )?
            .is_empty()
        {
            return Err(conflict(
                "workflow package source conflicts with an immutable package",
            ));
        }
        // This receipt is intentionally outside the admission relation used by activation.
        self.query(
            "INSERT INTO workflow_lifecycle_staged_admissions
             (digest, harness_revision, harness_sha256, engine_revision, engine_version,
              actor, event_id, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            &[
                json!(digest),
                json!(qualification.harness_revision),
                json!(qualification.harness_sha256),
                json!(qualification.engine_revision),
                json!(qualification.engine_version),
                json!(self.req.principal),
                json!(self.req.event_id),
                json!(self.now_micros),
            ],
        )?;
        self.staged_lifecycle_receipt(digest)?
            .ok_or_else(Failure::internal)
    }

    #[cfg(feature = "workflow-role-preview")]
    pub(super) fn read_staged_lifecycle_admission(&self, digest: &str) -> Result<Value, Failure> {
        self.require_project_administrator()?;
        self.require_preview_signed_body()?;
        if !valid_sha256(digest) {
            return Err(Failure::bad_request("invalid workflow package digest"));
        }
        self.staged_lifecycle_receipt(digest)?
            .ok_or_else(|| Failure::new(404, "staged lifecycle admission not found"))
    }

    #[cfg(feature = "workflow-role-preview")]
    fn staged_lifecycle_receipt(&self, digest: &str) -> Result<Option<Value>, Failure> {
        let row = self
            .query(
                &format!(
                    "SELECT {ADMISSION_RECEIPT}, harness_revision, harness_sha256,
                        engine_revision, engine_version
                 FROM workflow_lifecycle_staged_admissions
                 JOIN workflow_packages USING (digest) WHERE digest = ?1"
                ),
                &[json!(digest)],
            )?
            .pop();
        Ok(row.map(|row| {
            json!({
                "status": "staged",
                "workflow": row["workflow"],
                "version": row["version"],
                "digest": row["digest"],
                "actor": row["actor"],
                "event_id": row["event_id"],
                "recorded_at": row["recorded_at"],
                "staged_qualification": {
                    "harness_revision": row["harness_revision"],
                    "harness_sha256": row["harness_sha256"],
                    "engine_revision": row["engine_revision"],
                    "engine_version": row["engine_version"],
                },
            })
        }))
    }

    fn workflow_admission_receipt(&self, digest: &str) -> Result<Option<Value>, Failure> {
        Ok(self
            .query(
                &format!(
                    "SELECT {ADMISSION_RECEIPT} FROM workflow_package_admissions
                      JOIN workflow_packages USING (digest) WHERE digest = ?1"
                ),
                &[json!(digest)],
            )?
            .pop())
    }

    pub(super) fn workflow_pin(&self, id: &str) -> Result<Option<Value>, Failure> {
        Ok(self
            .query(
                "SELECT package.workflow_id AS id, package.version, pin.digest, pin.state, pin.enrollment_issuer
                 FROM task_workflow_pins pin
                 JOIN workflow_packages package ON package.digest = pin.digest
                 WHERE pin.task_id = ?1",
                &[json!(id)],
            )?
            .pop())
    }

    pub(super) fn pin_new_workflow(
        &self,
        id: &str,
        digest: &str,
        issuer: Option<&str>,
    ) -> Result<(), Failure> {
        let recognized_profile = StagedProfile::recognize(digest);
        if recognized_profile == Some(StagedProfile::SuggestionWorking) {
            return Err(conflict(
                "workflow requires signed staged suggestion selection",
            ));
        }
        #[cfg(feature = "workflow-role-preview")]
        if rework_preview_digest(digest) || recognized_profile.is_some() {
            self.require_preview_signed_body()?;
        }
        if let Some(current) = self.workflow_pin(id)? {
            if current["digest"] != digest {
                return Err(conflict("task already has a different pinned workflow"));
            }
            #[cfg(feature = "workflow-role-preview")]
            if rework_preview_digest(digest) {
                self.pinned_workflow_package(digest)?;
            }
            if let Some(issuer) = issuer
                && current["enrollment_issuer"] != issuer
            {
                if !current["enrollment_issuer"].is_null() {
                    return Err(conflict("task already has an enrollment issuer"));
                }
                if parked_preview(&current, "id")
                    || (!cfg!(feature = "workflow-role-preview") && recognized_profile.is_some())
                {
                    return Err(preview_host_required());
                }
                #[cfg(feature = "workflow-role-preview")]
                if recognized_profile.is_some() && self.qualified_staged_profile(digest)?.is_none()
                {
                    return Err(unknown_digest());
                }
                let designated = self.query(
                    "UPDATE task_workflow_pins SET enrollment_issuer = ?2
                     WHERE task_id = ?1 AND enrollment_issuer IS NULL
                       AND EXISTS (SELECT 1 FROM nodes
                                   WHERE id = ?1 AND task_open = 1 AND accepted_by = ?3)
                     RETURNING task_id",
                    &[json!(id), json!(issuer), json!(self.req.principal)],
                )?;
                if designated.is_empty() {
                    return Err(Failure::forbidden());
                }
            }
            return Ok(());
        }
        #[cfg(feature = "workflow-role-preview")]
        if digest == AUTHORIZATION_PREVIEW_DIGEST && issuer.is_none() {
            return Err(Failure::bad_request(
                "task authorization preview requires an enrollment issuer",
            ));
        }
        #[cfg(feature = "workflow-role-preview")]
        if build_dispatch_preview_digest(digest) && issuer.is_none() {
            return Err(Failure::bad_request(
                "build dispatch preview requires an enrollment issuer",
            ));
        }
        let acceptance = self
            .query(
                "SELECT accepted_at, EXISTS (
                    SELECT 1 FROM task_claim_acquisitions WHERE task_id = ?1
                 ) AS prior_claim FROM nodes WHERE id = ?1 AND task_open = 1",
                &[json!(id)],
            )?
            .pop()
            .ok_or_else(|| conflict("task cannot be accepted"))?;
        if !acceptance["accepted_at"].is_null() {
            return Err(conflict("accepted task cannot be assigned a workflow"));
        }
        if acceptance["prior_claim"]
            .as_u64()
            .ok_or_else(Failure::internal)?
            != 0
        {
            return Err(conflict(
                "previously claimed task cannot be assigned a workflow",
            ));
        }
        self.require_qualified_managed_workflow(digest)?;
        let built_in = builtin(digest)?;
        #[cfg(feature = "workflow-role-preview")]
        let staged_profile = self.qualified_staged_profile(digest)?;
        #[cfg(not(feature = "workflow-role-preview"))]
        let staged_profile: Option<StagedProfile> = None;
        if recognized_profile.is_some() && staged_profile.is_none() {
            return Err(unknown_digest());
        }
        if !staged_profile.is_some_and(StagedProfile::supports_working_roles)
            && !self
                .query(
                    "SELECT 1 FROM workflow_phase_members member
                 JOIN workflow_phase_schedule_policy policy USING (phase_id)
                 WHERE member.task_id = ?1 LIMIT 1",
                    &[json!(id)],
                )?
                .is_empty()
        {
            return Err(conflict(
                "phase schedule requires a staged working workflow",
            ));
        }
        #[cfg(feature = "workflow-role-preview")]
        if staged_profile == Some(StagedProfile::PhasedCoordinator) {
            self.require_accepted_phased_owner(id)?;
        }
        let alternate;
        let package = if staged_profile.is_some() {
            alternate = self.pinned_workflow_package(digest)?;
            &alternate
        } else if let Some(entry) = built_in {
            let active = self.current_workflow_activation(entry.package.id())?;
            #[cfg(feature = "workflow-role-preview")]
            if role_preview_family(digest).is_some() && active.is_none() {
                return Err(conflict("preview workflow requires explicit activation"));
            }
            if active.is_some_and(|current| current["digest"] != digest) {
                return Err(conflict("workflow digest is not active for this project"));
            }
            &entry.package
        } else {
            let source = self
                .query(
                    "SELECT package.turtle FROM workflow_packages package
                 JOIN workflow_package_admissions admission USING (digest)
                 JOIN workflow_activations active
                   ON active.workflow_id = package.workflow_id AND active.digest = package.digest
                 WHERE package.digest = ?1 AND active.generation = (
                     SELECT MAX(generation) FROM workflow_activations
                     WHERE workflow_id = package.workflow_id
                 )",
                    &[json!(digest)],
                )?
                .pop()
                .ok_or_else(unknown_digest)?;
            alternate = Self::checked_admitted_package(&source, digest)?;
            &alternate
        };
        if !cfg!(feature = "workflow-role-preview") {
            return Err(conflict(
                "new workflow pins require a workflow-role-preview host",
            ));
        }
        if let Some(entry) = built_in {
            self.store_builtin_workflow(entry)?;
        }
        #[cfg(feature = "workflow-role-preview")]
        let initial = match staged_profile {
            Some(profile) => profile.initial_state(),
            None => package.initial(),
        };
        #[cfg(not(feature = "workflow-role-preview"))]
        let initial = package.initial();
        self.require_unprotected_workflow(id)?;
        self.query(
            "INSERT INTO task_workflow_pins (task_id, digest, state, enrollment_issuer) VALUES (?1, ?2, ?3, ?4)",
            &[
                json!(id),
                json!(digest),
                json!(initial),
                json!(issuer),
            ],
        )?;
        Ok(())
    }

    pub(super) fn store_builtin_workflow(&self, entry: &BuiltinPackage) -> Result<(), Failure> {
        self.store_workflow_package(&entry.digest, &entry.package, entry.source)?;
        #[cfg(feature = "workflow-role-preview")]
        if matches!(
            entry.digest.as_str(),
            REVIEWED_PREVIEW_DIGEST
                | REWORK_PREVIEW_DIGEST
                | INTEGRATION_PREVIEW_DIGEST
                | HOLD_PREVIEW_DIGEST
                | AUTHORIZATION_PREVIEW_DIGEST
                | BUILD_DISPATCH_PREVIEW_DIGEST
                | SINGLE_PARENT_INTEGRATION_PREVIEW_DIGEST
                | CLOSEOUT_PREVIEW_DIGEST
                | CHANGED_HEAD_PREVIEW_DIGEST
                | PHASE_CHILD_PREVIEW_DIGEST
        ) && self
            .query(
                "SELECT digest FROM workflow_packages WHERE digest = ?1 AND turtle = ?2",
                &[json!(entry.digest), json!(entry.source)],
            )?
            .is_empty()
        {
            return Err(conflict(
                "workflow package source conflicts with an immutable package",
            ));
        }
        Ok(())
    }

    fn store_workflow_package(
        &self,
        digest: &str,
        package: &Package,
        turtle: &str,
    ) -> Result<(), Failure> {
        // The project write transaction serializes this insert and conflict check.
        // Suppress uniqueness errors only, so other storage errors still fail closed.
        let inserted = self.query(
            "INSERT INTO workflow_packages (digest, workflow_id, version, turtle)
             VALUES (?1, ?2, ?3, ?4) ON CONFLICT DO NOTHING RETURNING digest",
            &[
                json!(digest),
                json!(package.id()),
                json!(package.version()),
                json!(turtle),
            ],
        )?;
        if inserted.is_empty()
            && self
                .query(
                    "SELECT digest FROM workflow_packages
             WHERE digest = ?1 AND workflow_id = ?2 AND version = ?3",
                    &[json!(digest), json!(package.id()), json!(package.version())],
                )?
                .is_empty()
        {
            return Err(conflict(
                "workflow package identity conflicts with an immutable package",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_bundled_source_has_a_qualified_adapter_registration() {
        for source in OFFICIAL_PACKAGE_SOURCES {
            let package = Package::parse_turtle(source).unwrap();
            assert!(
                qualified_builtin_digest(&package).is_some(),
                "{} {} is bundled without a qualified adapter registration",
                package.id(),
                package.version()
            );
        }
        assert_eq!(builtins().unwrap().len(), OFFICIAL_PACKAGE_SOURCES.len());
    }

    #[cfg(feature = "workflow-role-preview")]
    #[test]
    fn preview_has_an_exact_registration_and_separate_attempt_adapter() {
        use crate::workflow_registry::{
            AdapterFamily, ENROLL_TRANSITION, PREVIEW_DIGEST, SUBMIT_TRANSITION,
            preview_attempt_adapter,
        };

        let entry = preview_builtin(PREVIEW_DIGEST).unwrap();
        assert_eq!(entry.digest, PREVIEW_DIGEST);
        assert!(std::ptr::eq(
            builtin(PREVIEW_DIGEST).unwrap().unwrap(),
            entry
        ));
        assert!(qualified_builtin_digest(&entry.package).is_none());
        let family = qualified_family(&entry.package);
        assert_eq!(family, Some(AdapterFamily::RolePreview));
        let family = family.unwrap();
        assert_eq!(
            family.intake_transition(),
            "https://tixology.dev/workflows/reviewed-build#accept-phase-transition"
        );
        assert!(matches!(
            family.adapter(family.intake_transition()),
            Some(WorkflowAdapter::Phase)
        ));
        assert!(matches!(
            family.adapter(ENROLL_TRANSITION),
            Some(WorkflowAdapter::Enrollment)
        ));
        assert!(family.adapter(SUBMIT_TRANSITION).is_none());
        assert!(preview_attempt_adapter(Some(family), SUBMIT_TRANSITION));
        for transition in entry.package.transitions() {
            let id = transition.id();
            if ![
                family.intake_transition(),
                ENROLL_TRANSITION,
                SUBMIT_TRANSITION,
            ]
            .contains(&id)
            {
                assert!(family.adapter(id).is_none());
                assert!(!preview_attempt_adapter(Some(family), id));
            }
        }
        let relabeled = entry.source.replace(
            "2.0.0-role-lease-preview.1",
            "2.0.0-role-lease-preview.1+project.canary",
        );
        let package = Package::parse_turtle(&relabeled).unwrap();
        assert!(qualified_family(&package).is_none());
    }

    #[cfg(feature = "workflow-role-preview")]
    #[test]
    fn rework_preview_requires_exact_stored_source_and_identity() {
        let source = include_str!("../fixtures/role-lease-rework-predetermined-tree.ttl");
        let package = Package::parse_turtle(source).unwrap();
        let digest = hex_digest(package.digest());
        let row = json!({
            "turtle": source,
            "workflow_id": package.id(),
            "version": package.version(),
        });
        assert!(checked_package(&row, &digest).is_ok());

        let alternate = format!("# alternate serialization\n{source}");
        assert_eq!(
            Package::parse_turtle(&alternate).unwrap().digest(),
            package.digest()
        );
        for (field, value) in [
            ("turtle", alternate.as_str()),
            ("workflow_id", "urn:other"),
            ("version", "2.0.0-role-lease-preview.2"),
        ] {
            let mut changed = row.clone();
            changed[field] = json!(value);
            assert!(checked_package(&changed, &digest).is_err(), "{field}");
        }
    }

    #[test]
    fn bundled_source_requires_an_exact_qualified_identity() {
        let source = OFFICIAL_PACKAGE_SOURCES[0];
        let approved = Package::parse_turtle(source).unwrap();
        assert_eq!(
            qualified_builtin_digest(&approved),
            Some(hex_digest(approved.digest()))
        );
        for variant in [
            source.replacen("w:independentReviewer", "w:phaseReady", 1),
            source.replacen("w:version \"1.0.0\"", "w:version \"1.0.1\"", 1),
        ] {
            let parsed = Package::parse_turtle(&variant).unwrap();
            assert_eq!(qualified_builtin_digest(&parsed), None);
        }
    }
}
