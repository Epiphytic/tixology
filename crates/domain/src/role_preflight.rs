use serde_json::Value;
use tixology::role_preflight::{Check, Report, Role};

use crate::{
    Failure, Operation,
    authority::{APPROVE, CLAIM, READ},
    forest::{StoredNode, not_found, tree},
    tasks::MAX_SAFE_INTEGER,
};

const WORKING: &str = "https://tixology.dev/workflows/reviewed-build#";
const COORDINATOR: &str = "https://tixology.dev/workflows/phased-coordinator#coordinator";

fn requested(query: &str) -> Result<(Role, i64), Failure> {
    let mut role = None;
    let mut revision = None;
    for part in query.split('&') {
        match part.split_once('=') {
            Some(("role", value)) if role.is_none() => {
                role = Some(value.parse().map_err(Failure::bad_request)?);
            }
            Some(("revision", value)) if revision.is_none() => {
                revision = value
                    .parse::<i64>()
                    .ok()
                    .filter(|n| (1..=MAX_SAFE_INTEGER).contains(n) && n.to_string() == value);
                if revision.is_none() {
                    return Err(Failure::bad_request(
                        "preflight requires an exact positive revision",
                    ));
                }
            }
            _ => return Err(Failure::bad_request("preflight requires role and revision")),
        }
    }
    role.zip(revision)
        .ok_or_else(|| Failure::bad_request("preflight requires role and revision"))
}

fn relevant(role: Role, step: &Value) -> bool {
    let declared = step["role"].as_str();
    if role == Role::Coordinator {
        return declared == Some(COORDINATOR)
            || declared.is_none()
                && step["event"]
                    .as_str()
                    .and_then(|event| event.strip_prefix(WORKING))
                    == Some("dispatch-artifact");
    }
    declared.and_then(|value| value.strip_prefix(WORKING)) == Some(role.name())
}

fn defer_gates(report: &mut Report) {
    for check in ["prerequisites", "authority", "evidence", "handoff"] {
        report.checks.push(Check::unavailable(
            check,
            "revision_not_current",
            "Use the effective revision after the assignment is reconciled.",
        ));
    }
}

impl Operation<'_> {
    pub(super) fn read_role_preflight(&self, id: &str, query: &str) -> Result<Report, Failure> {
        let (role, revision) = requested(query)?;
        let node = self.load_node(id)?;
        if tree(&node.path) != "task" || !self.permitted("task", &node.path, READ)? {
            return Err(not_found());
        }
        let mut report = Report::new(id, role, revision);
        report.principal = Some(self.req.principal.clone());
        let state = self.work_state(id)?;
        let current = state
            .as_ref()
            .map_or(node.version, |work| work.effective_revision);
        report.effective_revision = Some(current);
        if current != revision
            || state
                .as_ref()
                .is_some_and(|work| work.pending_revision.is_some())
        {
            report.checks.push(Check::failed(
                "revision",
                "revision_mismatch",
                "Read the ticket again and reconcile any pending work revision.",
            ));
            defer_gates(&mut report);
            return Ok(report);
        }
        report
            .checks
            .push(Check::pass("revision", "revision_current"));
        let status = self.get_task_status(id, false)?;
        let blocked = match status["status"].as_str() {
            Some("completed" | "resolved") => Some(Check::failed(
                "prerequisites",
                "task_closed",
                "Select an open ticket.",
            )),
            Some("deferred") => Some(Check::failed(
                "prerequisites",
                "task_deferred",
                "Wait until the task deferral ends.",
            )),
            _ if !self.workflow_phase_ready(id)? => Some(Check::failed(
                "prerequisites",
                "prerequisite_blocked",
                "Resolve the task or phase prerequisites.",
            )),
            _ => None,
        };
        if let Some(blocked) = blocked {
            report.checks.push(blocked);
            unavailable_after_prerequisites(&mut report);
            return Ok(report);
        }
        report
            .checks
            .push(Check::pass("prerequisites", "prerequisites_satisfied"));
        let workflow = self.read_workflow_assignment(id)?;
        if let Some(digest) = workflow["workflow"]["digest"].as_str() {
            report.workflow_digest = Some(digest.to_owned());
            self.workflow_preflight(&node, &workflow, &mut report)?;
        } else if role == Role::Builder {
            self.ordinary_builder_preflight(&node, &status, &mut report)?;
        } else {
            report.checks.extend([
                Check::unavailable(
                    "authority",
                    "role_workflow_missing",
                    "Use a ticket with a pinned workflow for this role.",
                ),
                Check::unavailable(
                    "evidence",
                    "role_workflow_missing",
                    "Use a ticket with a pinned workflow for this role.",
                ),
                Check::unavailable(
                    "handoff",
                    "role_workflow_missing",
                    "Use a ticket with a pinned workflow for this role.",
                ),
            ]);
        }
        Ok(report)
    }

    fn ordinary_builder_preflight(
        &self,
        node: &StoredNode,
        status: &Value,
        report: &mut Report,
    ) -> Result<(), Failure> {
        if !self.permitted("task", &node.path, CLAIM)? {
            report.checks.push(Check::failed(
                "authority",
                "claim_grant_required",
                "Use the signer with claim permission for this ticket.",
            ));
        } else {
            report
                .checks
                .push(Check::pass("authority", "claim_grant_current"));
        }
        let owned = status["status"] == "claimed" && status["claimant"] == self.req.principal;
        if owned && self.lifecycle_claim_eligible(&node.id)? || self.exact_ready_task(node)? {
            report
                .checks
                .push(Check::pass("evidence", "builder_claim_eligible"));
        } else {
            report.checks.push(Check::failed(
                "evidence",
                "builder_claim_unavailable",
                "Check worker requirements, the current lease, assignee, lifecycle policy and queue capacity.",
            ));
        }
        let handoff = self.latest_handoff(&node.id, None)?;
        if let Some(handoff) = handoff {
            let progress = self.reconcile_task_progress(crate::task_progress::ProgressInputs {
                task: node,
                revision: report.expected_revision,
                pending_revision: None,
                handoff: Some(&handoff),
                review_feedback: None,
                observed_head: None,
            })?;
            if progress["state"]["dirty"] == true {
                report.checks.push(Check::failed(
                    "handoff",
                    "handoff_worktree_dirty",
                    "Preserve and reconcile the previous worktree's reported changes.",
                ));
            } else if progress["conflicts"]
                .as_array()
                .is_some_and(|items| !items.is_empty())
            {
                report.checks.push(Check::failed(
                    "handoff",
                    "handoff_conflict",
                    "Reconcile the latest handoff against the current ticket revision.",
                ));
            } else {
                report
                    .checks
                    .push(Check::pass("handoff", "handoff_current"));
            }
        } else {
            report
                .checks
                .push(Check::pass("handoff", "initial_builder_has_no_handoff"));
        }
        Ok(())
    }

    fn workflow_preflight(
        &self,
        node: &StoredNode,
        workflow: &Value,
        report: &mut Report,
    ) -> Result<(), Failure> {
        if !cfg!(feature = "workflow-role-preview") {
            for check in ["authority", "evidence", "handoff"] {
                report.checks.push(Check::unavailable(
                    check,
                    "preview_host_required",
                    "Use a host with the qualified workflow adapter.",
                ));
            }
            return Ok(());
        }
        let relevant_steps: Vec<_> = workflow["steps"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|step| {
                relevant(report.role, step)
                    && (step["automatic"] != true
                        || step["event"]
                            .as_str()
                            .and_then(|event| event.strip_prefix(WORKING))
                            == Some("expire-builder-claim"))
            })
            .collect();
        let positive = relevant_steps
            .iter()
            .copied()
            .find(|step| step["unavailable"].is_null() && step["route"].is_string());
        let Some(step) = positive.or_else(|| relevant_steps.first().copied()) else {
            report.checks.extend([
                Check::unavailable(
                    "authority",
                    "role_step_missing",
                    "Check which role can act in the current workflow state.",
                ),
                Check::unavailable(
                    "evidence",
                    "role_step_missing",
                    "Wait for the preceding role or select its current step.",
                ),
                Check::unavailable(
                    "handoff",
                    "role_step_missing",
                    "Read the current workflow state before starting this role.",
                ),
            ]);
            return Ok(());
        };
        report.transition = step["transition"].as_str().map(str::to_owned);
        if positive.is_none() {
            workflow_blocker(step, report);
            return Ok(());
        }
        #[cfg(feature = "workflow-role-preview")]
        if self.require_preview_signed_body().is_err() {
            report.checks.push(Check::failed(
                "authority",
                "signed_workflow_credential_required",
                "Use a signed role credential supported by the workflow.",
            ));
            unavailable_after_authority(report);
            return Ok(());
        }
        let needed = if report.role == Role::Builder {
            CLAIM
        } else {
            APPROVE
        };
        let Some(grant_id) = step["grant_id"].as_str() else {
            report.checks.push(Check::unavailable(
                "authority",
                "step_grant_unverified",
                "Use an adapter that reports the current role grant.",
            ));
            unavailable_after_authority(report);
            return Ok(());
        };
        if !self.live_grant(grant_id)?.is_some_and(|grant| {
            grant.recipient == self.req.principal
                && grant.tree == "task"
                && node.path.starts_with(&grant.branch)
                && grant.actions & needed != 0
        }) {
            report.checks.push(Check::failed(
                "authority",
                "role_grant_mismatch",
                "Use the current scoped signer for this workflow role.",
            ));
            unavailable_after_authority(report);
            return Ok(());
        }
        report
            .checks
            .push(Check::pass("authority", "scoped_workflow_step_current"));
        self.workflow_preflight_evidence(node, step, report)?;
        if let Some(event) = step["artifact_event_id"].as_str() {
            let artifact = self.query(
                "SELECT head FROM workflow_working_artifacts WHERE task_id = ?1 AND event_id = ?2 AND work_revision = ?3",
                &[serde_json::json!(node.id), serde_json::json!(event), serde_json::json!(report.expected_revision)],
            )?.pop();
            report.artifact_head = artifact.and_then(|row| row["head"].as_str().map(str::to_owned));
            if report.artifact_head.is_none() {
                report.checks.push(Check::unavailable(
                    "handoff",
                    "artifact_head_unverified",
                    "Read the exact committed artifact for this revision.",
                ));
            } else {
                report
                    .checks
                    .push(Check::pass("handoff", "artifact_revision_current"));
            }
        } else if report.role == Role::Builder {
            report
                .checks
                .push(Check::pass("handoff", "workflow_step_witness_current"));
        } else {
            report.checks.push(Check::unavailable(
                "handoff",
                "artifact_witness_missing",
                "Read the exact committed artifact and its recorded handoff.",
            ));
        }
        Ok(())
    }

    #[cfg(feature = "workflow-role-preview")]
    fn workflow_preflight_evidence(
        &self,
        node: &StoredNode,
        step: &Value,
        report: &mut Report,
    ) -> Result<(), Failure> {
        use crate::workflow_schedule::ScheduleStage;
        let event = step["event"]
            .as_str()
            .and_then(|event| event.strip_prefix(WORKING));
        let stage = match event {
            Some("claim-build" | "expire-builder-claim") => Some(ScheduleStage::Build),
            Some("claim-ontology-review" | "claim-technical-review") => Some(ScheduleStage::Review),
            Some("claim-integration") => Some(ScheduleStage::Integration),
            _ => None,
        };
        if let Some(stage) = stage {
            let role = step["role"].as_str().ok_or_else(Failure::internal)?;
            match self.require_schedule_role_capacity(&node.id, role, stage) {
                Err(error) if error.status == 409 => {
                    report.checks.push(Check::failed(
                        "evidence",
                        "schedule_capacity_or_retry_limit",
                        "Wait for schedule capacity or reconcile exhausted lease retries.",
                    ));
                    return Ok(());
                }
                Err(error) => return Err(error),
                Ok(()) => {}
            }
            if !self.dispatch_budget_available(
                &node.id,
                &node.path,
                role,
                report.expected_revision as u64,
                1,
            )? {
                report.checks.push(Check::failed(
                    "evidence",
                    "budget_unavailable",
                    "Read the workflow budget and resolve the exhausted limit.",
                ));
                return Ok(());
            }
        }
        add_workflow_evidence(event, report);
        Ok(())
    }

    #[cfg(not(feature = "workflow-role-preview"))]
    fn workflow_preflight_evidence(
        &self,
        _: &StoredNode,
        step: &Value,
        report: &mut Report,
    ) -> Result<(), Failure> {
        add_workflow_evidence(
            step["event"]
                .as_str()
                .and_then(|event| event.strip_prefix(WORKING)),
            report,
        );
        Ok(())
    }
}

fn add_workflow_evidence(event: Option<&str>, report: &mut Report) {
    if matches!(event, Some("integrate" | "closeout")) {
        report.checks.push(Check::unavailable("evidence", "provider_attestation_unverified", "Read the provider attestation for the approved head before using the integration adapter."));
    } else {
        report
            .checks
            .push(Check::pass("evidence", "workflow_step_evidence_current"));
    }
}

fn unavailable_after_prerequisites(report: &mut Report) {
    for check in ["authority", "evidence", "handoff"] {
        report.checks.push(Check::unavailable(
            check,
            "prerequisites_blocked",
            "Resolve the current ticket or phase prerequisites.",
        ));
    }
}

fn unavailable_after_authority(report: &mut Report) {
    for check in ["evidence", "handoff"] {
        report.checks.push(Check::unavailable(
            check,
            "role_authority_unverified",
            "Verify the signed authority for this role.",
        ));
    }
}

fn workflow_blocker(step: &Value, report: &mut Report) {
    let blocker = step["unavailable"].as_str().unwrap_or("scope_not_reported");
    let check = match blocker {
        "preview_host_required"
        | "lifecycle_qualification_required"
        | "missing_adapter"
        | "scope_not_reported" => Check::unavailable(
            "authority",
            blocker,
            "Use a host with the qualified workflow adapter.",
        ),
        "builder_enrollment_required"
        | "eligible_review_grant_or_lease_required"
        | "eligible_integration_grant_or_lease_required"
        | "independent_dispatch_grant_required"
        | "phase_coordinator_required"
        | "scoped_workflow_closeout_required" => Check::failed(
            "authority",
            blocker,
            "Check the role's signed grant, lease and required witnesses.",
        ),
        _ => {
            if let Some(prerequisites) = report
                .checks
                .iter_mut()
                .find(|item| item.check == "prerequisites")
            {
                *prerequisites = Check::failed(
                    "prerequisites",
                    blocker,
                    "Read the current workflow step and resolve its blocker.",
                );
            }
            Check::unavailable(
                "authority",
                "step_blocked",
                "Resolve the workflow step blocker before checking authority.",
            )
        }
    };
    report.checks.push(check);
    unavailable_after_authority(report);
}
