use serde_json::{Value, json};

use crate::{
    Failure, Operation,
    forest::StoredNode,
    workflow_enrollment::EnrollmentBinding,
    workflow_integration_preview::{independent_of, stored_lineage},
};

use super::{
    BUILDER, NS, STAGED_INVALIDATING_ROLE,
    integration::ROLE as INTEGRATOR,
    integrator_recovery::{HELD as INTEGRATOR_HELD, RESUME as INTEGRATOR_RESUME},
    invalidation::NAME as INVALIDATION,
    resume::{HELD_STAGE, RESUME_NAME, ReviewHold, TECHNICAL_HELD_STAGE, TECHNICAL_RESUME_NAME},
    reviews::{ReviewWitness, Stage},
    task_approval::GATED_TECHNICAL,
};

impl Operation<'_> {
    pub(crate) fn add_working_step_readback(
        &self,
        node: &StoredNode,
        digest: &str,
        revision: i64,
        stage: &str,
        steps: &mut Value,
    ) -> Result<(), Failure> {
        if self.add_task_approval_steps(node, digest, revision, stage, steps)? {
            return Ok(());
        }
        let entry = match stage.strip_prefix(NS) {
            Some("ready") => ("claim-build", "leases"),
            Some("claimed") => ("expire-builder-claim", "leases"),
            Some("in-progress") => ("submit", "attempts/1/events"),
            Some(
                "hold-requested"
                | "on-hold"
                | "builder-hold-unconfirmed"
                | "integrating-hold-requested"
                | "integrating-hold-confirmed",
            ) => ("", ""),
            Some("committed") => ("dispatch-artifact", "attempts/1/dispatch"),
            Some("ontology-ready") => ("claim-ontology-review", "review-leases"),
            Some("technical-review-ready") => ("claim-technical-review", "review-leases"),
            Some("ontology-in-review") => ("approve-ontology", "attempts/1/reviews"),
            Some(
                "ontology-in-review-hold-requested"
                | "ontology-in-review-hold-confirmed"
                | "technical-in-review-hold-requested"
                | "technical-in-review-hold-confirmed",
            ) => ("", ""),
            Some("technical-in-review") => (
                Stage::Technical.approval_edge(digest).0,
                "attempts/1/reviews",
            ),
            Some("ready-to-push") if self.working_integration_enabled(digest)? => {
                ("claim-integration", "attempts/1/integration-leases")
            }
            Some("integrating") if self.working_integration_enabled(digest)? => {
                ("integrate", "attempts/1/integrations")
            }
            Some("closeout-ready") if self.working_closeout_enabled(digest)? => {
                ("closeout", "attempts/1/closeout")
            }
            Some("rework-enrollment") if self.working_rework_schema()? => {
                ("enroll-rework", "attempts/1/enroll")
            }
            Some(INTEGRATOR_HELD) if self.working_integrator_recovery_schema()? => {
                (INTEGRATOR_RESUME, "working-integrator-resume")
            }
            Some(HELD_STAGE) if self.working_ontology_resume_schema()? => {
                (RESUME_NAME, "working-role-resume")
            }
            Some(TECHNICAL_HELD_STAGE) if self.working_technical_resume_schema()? => {
                (TECHNICAL_RESUME_NAME, "working-role-resume")
            }
            _ => return Ok(()),
        };
        let rejection = match stage.strip_prefix(NS) {
            Some("ontology-in-review") => "request-ontology-changes",
            Some("technical-in-review") => "request-technical-changes",
            _ => "",
        };
        let rejection =
            (!rejection.is_empty() && self.working_rework_schema()?).then_some(rejection);
        if self.work_state(&node.id)?.is_none_or(|work| {
            work.effective_revision != revision || work.pending_revision.is_some()
        }) || !self.workflow_phase_ready(&node.id)?
        {
            for step in steps.as_array_mut().ok_or_else(Failure::internal)? {
                if matches!(
                    stage.strip_prefix(NS),
                    Some("hold-requested" | "on-hold" | "builder-hold-unconfirmed")
                ) || step["transition"] == format!("{NS}{}-transition", entry.0)
                    || step["transition"] == format!("{NS}{INVALIDATION}-transition")
                    || rejection
                        .is_some_and(|name| step["transition"] == format!("{NS}{name}-transition"))
                {
                    step["unavailable"] = json!("prerequisite_or_revision_blocked");
                }
            }
            return Ok(());
        }
        let binding = EnrollmentBinding {
            task: node.id.clone(),
            digest: digest.to_owned(),
            revision,
        };
        let last = self
            .query(
                "SELECT sequence, event_id FROM workflow_working_role_events WHERE task_id = ?1
             UNION ALL SELECT 2, event_id FROM workflow_transition_receipts
             WHERE task_id = ?1 AND digest = ?2 AND work_revision = ?3 AND transition = ?4
             ORDER BY sequence DESC LIMIT 1",
                &[
                    json!(node.id),
                    json!(binding.digest),
                    json!(revision),
                    json!(format!("{NS}enroll-transition")),
                ],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        let sequence = last["sequence"]
            .as_u64()
            .and_then(|seq| seq.checked_add(1))
            .ok_or_else(Failure::internal)?;
        for step in steps.as_array_mut().ok_or_else(Failure::internal)? {
            let Some(name) = step["transition"]
                .as_str()
                .and_then(|name| name.strip_prefix(NS))
                .and_then(|name| name.strip_suffix("-transition"))
                .map(str::to_owned)
            else {
                continue;
            };
            if self
                .add_explicit_integration_hold_step(node, &binding, stage, sequence, &name, step)?
            {
                continue;
            }
            if self.add_explicit_review_hold_step(node, &binding, stage, sequence, &name, step)? {
                continue;
            }
            if self.add_builder_hold_step(node, &binding, stage, sequence, &name, step)? {
                continue;
            }
            if name == INTEGRATOR_RESUME {
                let Some(witness) =
                    self.working_integrator_resume_hint(node, &binding, sequence)?
                else {
                    step["unavailable"] =
                        json!("current_observation_and_independent_hold_controller_required");
                    continue;
                };
                step.as_object_mut()
                    .ok_or_else(Failure::internal)?
                    .extend(witness);
            } else if let Some(hold) = ReviewHold::from_transition(&name) {
                let Some(witness) =
                    self.working_resume_step_witness(node, hold, &binding, sequence)?
                else {
                    step["unavailable"] = json!("independent_hold_controller_required");
                    continue;
                };
                step.as_object_mut()
                    .ok_or_else(Failure::internal)?
                    .extend(witness);
            } else if name == entry.0 && matches!(name.as_str(), "claim-integration" | "integrate")
            {
                let Some(witness) = self.working_integration_step(
                    node,
                    &binding,
                    stage,
                    name == "claim-integration",
                )?
                else {
                    step["unavailable"] = json!("eligible_integration_grant_or_lease_required");
                    continue;
                };
                step.as_object_mut()
                    .ok_or_else(Failure::internal)?
                    .extend(witness.as_object().ok_or_else(Failure::internal)?.clone());
            } else if name == INVALIDATION {
                let Some(witness) = self.working_invalidation_step(node, &binding)? else {
                    step["unavailable"] = json!("exact_staged_invalidation_scope_required");
                    continue;
                };
                step.as_object_mut()
                    .ok_or_else(Failure::internal)?
                    .extend(witness.as_object().ok_or_else(Failure::internal)?.clone());
            } else if name == "closeout" {
                let Some(witness) = self.working_closeout_step(node, &binding)? else {
                    step["unavailable"] = json!("scoped_workflow_closeout_required");
                    continue;
                };
                step.as_object_mut()
                    .ok_or_else(Failure::internal)?
                    .extend(witness);
            } else if name == "enroll-rework" {
                let Some(scope) = self.working_replacement_step_witness(node, &binding)? else {
                    step["unavailable"] = json!("replacement_enrollment_required");
                    if let Some(cause) = self.query(
                        "SELECT cause.round, cause.event_id, cause.artifact_event_id, cause.role
                         FROM workflow_working_rework_rounds cause
                         JOIN task_workflow_pins pin ON pin.task_id = cause.task_id
                         WHERE cause.task_id = ?1 AND cause.sequence = ?2 AND cause.role = ?3
                           AND pin.enrollment_issuer = ?4",
                        &[json!(node.id), last["sequence"].clone(), json!(STAGED_INVALIDATING_ROLE), json!(self.req.principal)],
                    )?.pop() {
                        step["rework"] = rework_basis_readback(&cause);
                    }
                    continue;
                };
                step["grant_id"] = scope["grant_id"].clone();
                step["expected_binding_generation"] = scope["generation"].clone();
                step.as_object_mut().ok_or_else(Failure::internal)?.extend(
                    rework_basis_readback(&scope)
                        .as_object()
                        .ok_or_else(Failure::internal)?
                        .clone(),
                );
            } else if name == "dispatch-artifact" {
                if super::phased::has_phased_coordinator(&binding.digest)
                    && !self.is_phased_coordinator(&binding.task)?
                {
                    step["unavailable"] = json!("phase_coordinator_required");
                    continue;
                }
                if let Some(witness) = self.dispatch_step_witness(node, &binding)? {
                    step["artifact_event_id"] = witness["event_id"].clone();
                    step["artifact_sha256"] = witness["sha256"].clone();
                    step["grant_id"] = witness["grant_id"].clone();
                } else {
                    step["unavailable"] = json!("independent_dispatch_grant_required");
                    continue;
                }
            } else if matches!(
                name.as_str(),
                "claim-ontology-review" | "claim-technical-review" | "approve-ontology"
            ) || (name == entry.0
                && matches!(name.as_str(), "approve-technical" | GATED_TECHNICAL))
                || rejection == Some(name.as_str())
            {
                if rejection == Some(name.as_str()) && !self.working_rework_available(&node.id)? {
                    step["unavailable"] = json!("rework_round_limit");
                    continue;
                }
                let role = step["role"].as_str().ok_or_else(Failure::internal)?;
                if let Some(witness) = self.working_review_step_witness(
                    node,
                    &binding,
                    role,
                    name.starts_with("claim-"),
                )? {
                    step.as_object_mut()
                        .ok_or_else(Failure::internal)?
                        .extend(witness);
                } else {
                    step["unavailable"] = json!("eligible_review_grant_or_lease_required");
                    continue;
                }
            } else if matches!(
                name.as_str(),
                "claim-build" | "expire-builder-claim" | "start-build" | "submit"
            ) {
                let claim = matches!(name.as_str(), "claim-build" | "expire-builder-claim");
                if name == "expire-builder-claim" {
                    step["automatic"] = json!(true);
                }
                let Some(enrollment) = self.working_builder_grant(node, &binding)? else {
                    step["unavailable"] = json!("builder_enrollment_required");
                    continue;
                };
                if claim && self.task_coverage_blocks_builder(&node.id)? {
                    step["unavailable"] = json!("task_coverage_approved");
                    continue;
                }
                let lease = if claim {
                    self.working_claim_lease(&node.id, BUILDER)?
                } else {
                    self.working_lease(&node.id, BUILDER)?
                };
                let now = u64::try_from(self.now_micros).map_err(|_| Failure::internal())?;
                let active = lease.as_ref().is_some_and(|lease| lease.active_until > now);
                if claim == active {
                    step["unavailable"] = json!(if active {
                        "lease_active"
                    } else {
                        "lease_expired"
                    });
                    continue;
                }
                if claim
                    && super::phased::has_phased_coordinator(&binding.digest)
                    && !self.phased_builder_slot_available(&binding)?
                {
                    step["unavailable"] = json!("phase_builder_capacity_occupied");
                    continue;
                }
                if self.working_rework_schema()?
                    && let Some(rework) = self.query(
                        "SELECT binding.round, binding.rejection_event_id AS event_id,
                                binding.artifact_event_id, binding.origin_role AS role, review.findings
                         FROM workflow_working_rework_bindings binding
                         LEFT JOIN workflow_working_reviews review ON review.task_id = binding.task_id
                             AND review.event_id = binding.rejection_event_id
                         WHERE binding.task_id = ?1 AND binding.grant_id = ?2",
                        &[json!(binding.task), json!(enrollment)],
                    )?.pop()
                {
                    step["rework"] = rework_basis_readback(&rework);
                }
                step["grant_id"] = json!(enrollment);
                if claim {
                    step["expected_generation"] =
                        json!(lease.as_ref().map_or(0, |lease| lease.generation));
                } else if let Some(lease) = lease {
                    step["lease_event_id"] = json!(lease.event_id);
                    step["lease_generation"] = json!(lease.generation);
                    step["lease_expires_at"] = json!(lease.effective_expires_at);
                }
                if name == "claim-build" {
                    self.add_builder_checkpoint_hint(&binding, step)?;
                }
                if name == "submit" {
                    step["start_event_id"] = last["event_id"].clone();
                }
            } else {
                continue;
            }
            let route = match name.as_str() {
                "start-build" => "attempts/1/start",
                INVALIDATION => "attempts/1/integration-invalidations",
                _ => entry.1,
            };
            step["route"] = json!(format!("/tasks/{}/workflow/{route}", node.id));
            step["expected_sequence"] = json!(sequence);
            step["unavailable"] = Value::Null;
        }
        if entry.0 == "integrate"
            && let Some(witness) = self.working_integration_step(node, &binding, stage, true)?
        {
            let mut successor = json!({
                "transition": format!("{NS}claim-integration-transition"),
                "role": INTEGRATOR,
                "event": format!("{NS}claim-integration"),
                "operation": null,
                "required_evidence": [],
                "unavailable": null,
                "route": format!("/tasks/{}/workflow/attempts/1/integration-leases", node.id),
                "expected_sequence": sequence,
            });
            successor
                .as_object_mut()
                .ok_or_else(Failure::internal)?
                .extend(witness.as_object().ok_or_else(Failure::internal)?.clone());
            steps
                .as_array_mut()
                .ok_or_else(Failure::internal)?
                .push(successor);
        }
        Ok(())
    }

    fn working_replacement_step_witness(
        &self,
        node: &StoredNode,
        binding: &EnrollmentBinding,
    ) -> Result<Option<Value>, Failure> {
        let Some(scope) = self.current_working_replacement(binding)? else {
            return Ok(None);
        };
        if scope["builder"] != self.req.principal
            || scope["recorded_at"]
                .as_i64()
                .is_none_or(|at| at > self.now_micros)
        {
            return Ok(None);
        }
        let grant_id = scope["grant_id"].as_str().ok_or_else(Failure::internal)?;
        match self
            .enrollment_grant(binding, node, grant_id)
            .and_then(|grant| self.authorize_working_replacement(node, binding, &scope, &grant))
        {
            Ok(()) => Ok(Some(scope)),
            Err(error) if matches!(error.status, 403 | 409) => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub(super) fn working_builder_grant(
        &self,
        node: &StoredNode,
        binding: &EnrollmentBinding,
    ) -> Result<Option<String>, Failure> {
        let Some(enrollment) = self.current_working_enrollment(binding)? else {
            return Ok(None);
        };
        let id = enrollment["grant_id"]
            .as_str()
            .ok_or_else(Failure::internal)?;
        if enrollment["actor"] != self.req.principal {
            return Ok(None);
        }
        match self
            .enrollment_grant(binding, node, id)
            .and_then(|grant| self.require_current_working_builder(node, binding, grant))
        {
            Ok(()) => Ok(Some(id.to_owned())),
            Err(error) if matches!(error.status, 403 | 409) => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn dispatch_step_witness(
        &self,
        node: &StoredNode,
        binding: &EnrollmentBinding,
    ) -> Result<Option<Value>, Failure> {
        let Some(mut artifact) = self.working_dispatch_artifact(binding)? else {
            return Ok(None);
        };
        let builder = artifact["actor"].as_str().ok_or_else(Failure::internal)?;
        let lineage = stored_lineage(&artifact, "authority_lineage")?;
        for grant in self.workflow_approval_grants(&node.path)? {
            if self.restricted_dispatch_grant(&grant)? {
                continue;
            }
            match independent_of(
                &self.req.principal,
                &self.claim_lineage(&grant.id)?,
                builder,
                Some(lineage.clone()),
            ) {
                Ok(()) => {
                    artifact["grant_id"] = json!(grant.id);
                    return Ok(Some(artifact));
                }
                Err(error) if error.status == 403 => {}
                Err(error) => return Err(error),
            }
        }
        Ok(None)
    }
    fn working_review_step_witness(
        &self,
        node: &StoredNode,
        binding: &EnrollmentBinding,
        role: &str,
        claim: bool,
    ) -> Result<Option<serde_json::Map<String, Value>>, Failure> {
        let stage = Stage::parse(role)?;
        let grants = self.scoped_preview_review_grants(&node.path, stage.technical(), None)?;
        if grants.is_empty() {
            return Ok(None);
        }
        let Some(artifact) = self.working_dispatch_artifact(binding)? else {
            return Ok(None);
        };
        let artifact_id = artifact["event_id"]
            .as_str()
            .ok_or_else(Failure::internal)?;
        let enrollment = artifact["enrollment_event"]
            .as_str()
            .ok_or_else(Failure::internal)?;
        let ontology = if stage.technical() {
            self.query(
                "SELECT event_id FROM workflow_working_role_events WHERE task_id = ?1 AND work_revision = ?2
                    AND artifact_event_id = ?3 AND transition = ?4 ORDER BY sequence DESC LIMIT 1",
                &[json!(node.id), json!(binding.revision), json!(artifact_id), json!(format!("{NS}approve-ontology-transition"))],
            )?.pop().map_or(Value::Null, |row| row["event_id"].clone())
        } else {
            Value::Null
        };
        let lease = if claim {
            self.working_claim_lease(&node.id, role)?
        } else {
            self.working_lease(&node.id, role)?
        };
        let now = u64::try_from(self.now_micros).map_err(|_| Failure::internal())?;
        if claim == lease.as_ref().is_some_and(|lease| lease.active_until > now) {
            return Ok(None);
        }
        let leased_grant = if !claim {
            let Some(lease) = lease.as_ref() else {
                return Ok(None);
            };
            self.query(
                "SELECT grant_id FROM workflow_working_role_leases WHERE task_id = ?1 AND event_id = ?2 AND holder = ?3",
                &[json!(node.id), json!(lease.event_id), json!(self.req.principal)],
            )?.pop().map(|row| row["grant_id"].clone())
        } else {
            None
        };
        for grant in grants {
            if !claim
                && leased_grant
                    .as_ref()
                    .is_none_or(|stored| *stored != grant.id)
            {
                continue;
            }
            match self.working_review_evidence(
                binding,
                node,
                stage,
                ReviewWitness {
                    enrollment,
                    artifact_event: artifact_id,
                    ontology_event: &ontology,
                },
                &grant,
                false,
            ) {
                Ok(_) => {
                    let mut hints = serde_json::Map::new();
                    hints.insert("grant_id".into(), json!(grant.id));
                    hints.insert("artifact_event_id".into(), json!(artifact_id));
                    hints.insert("enrollment_event_id".into(), json!(enrollment));
                    if !ontology.is_null() {
                        hints.insert("ontology_event_id".into(), ontology);
                    }
                    if claim {
                        hints.insert(
                            "expected_generation".into(),
                            json!(lease.map_or(0, |lease| lease.generation)),
                        );
                    } else if let Some(lease) = lease {
                        hints.insert("lease_event_id".into(), json!(lease.event_id));
                        hints.insert("lease_generation".into(), json!(lease.generation));
                        hints.insert("lease_expires_at".into(), json!(lease.effective_expires_at));
                    }
                    return Ok(Some(hints));
                }
                Err(error) if matches!(error.status, 403 | 409) => continue,
                Err(error) => return Err(error),
            }
        }
        Ok(None)
    }
}

fn rework_basis_readback(scope: &Value) -> Value {
    if scope["role"] == STAGED_INVALIDATING_ROLE {
        json!({
            "invalidated_attempt": scope["round"],
            "invalidation_event_id": scope["event_id"],
            "artifact_event_id": scope["artifact_event_id"],
        })
    } else {
        json!({
            "rejected_attempt": scope["round"],
            "rejection_event_id": scope["event_id"],
            "artifact_event_id": scope["artifact_event_id"],
            "rejecting_role": scope["role"],
            "findings": scope["findings"],
        })
    }
}
