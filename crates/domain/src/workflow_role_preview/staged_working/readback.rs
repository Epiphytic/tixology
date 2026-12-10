use serde_json::{Value, json};

use crate::{
    Failure, Operation,
    forest::StoredNode,
    workflow_enrollment::EnrollmentBinding,
    workflow_integration_preview::{independent_of, stored_lineage},
    workflow_registry::LIFECYCLE_WORKING_DIGEST,
};

use super::{
    BUILDER, NS,
    reviews::{ReviewWitness, Stage},
};

impl Operation<'_> {
    pub(crate) fn add_working_step_readback(
        &self,
        node: &StoredNode,
        revision: i64,
        stage: &str,
        steps: &mut Value,
    ) -> Result<(), Failure> {
        let entry = match stage.strip_prefix(NS) {
            Some("ready") => ("claim-build", "leases"),
            Some("claimed") => ("expire-builder-claim", "leases"),
            Some("in-progress") => ("submit", "attempts/1/events"),
            Some("committed") => ("dispatch-artifact", "attempts/1/dispatch"),
            Some("ontology-ready") => ("claim-ontology-review", "review-leases"),
            Some("technical-review-ready") => ("claim-technical-review", "review-leases"),
            Some("ontology-in-review") => ("approve-ontology", "attempts/1/reviews"),
            Some("technical-in-review") => ("approve-technical", "attempts/1/reviews"),
            _ => return Ok(()),
        };
        if self.work_state(&node.id)?.is_none_or(|work| {
            work.effective_revision != revision || work.pending_revision.is_some()
        }) || !self.workflow_phase_ready(&node.id)?
        {
            for step in steps.as_array_mut().ok_or_else(Failure::internal)? {
                if step["transition"] == format!("{NS}{}-transition", entry.0) {
                    step["unavailable"] = json!("prerequisite_or_revision_blocked");
                }
            }
            return Ok(());
        }
        let binding = EnrollmentBinding {
            task: node.id.clone(),
            digest: LIFECYCLE_WORKING_DIGEST.to_owned(),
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
            if name == "dispatch-artifact" {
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
                "claim-ontology-review"
                    | "claim-technical-review"
                    | "approve-ontology"
                    | "approve-technical"
            ) {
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
                let lease = self.working_lease(&node.id, BUILDER)?;
                let now = u64::try_from(self.now_micros).map_err(|_| Failure::internal())?;
                let active = lease
                    .as_ref()
                    .is_some_and(|lease| lease.effective_expires_at > now);
                if claim == active {
                    step["unavailable"] = json!(if active {
                        "lease_active"
                    } else {
                        "lease_expired"
                    });
                    continue;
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
                if name == "submit" {
                    step["start_event_id"] = last["event_id"].clone();
                }
            } else {
                continue;
            }
            let route = if name == "start-build" {
                "attempts/1/start"
            } else {
                entry.1
            };
            step["route"] = json!(format!("/tasks/{}/workflow/{route}", node.id));
            step["expected_sequence"] = json!(sequence);
            step["unavailable"] = Value::Null;
        }
        Ok(())
    }

    fn working_builder_grant(
        &self,
        node: &StoredNode,
        binding: &EnrollmentBinding,
    ) -> Result<Option<String>, Failure> {
        let row = self.query(
            "SELECT authority_grant FROM workflow_transition_receipts
             WHERE task_id = ?1 AND digest = ?2 AND work_revision = ?3 AND actor = ?4 AND transition = ?5",
            &[json!(node.id), json!(binding.digest), json!(binding.revision), json!(self.req.principal), json!(format!("{NS}enroll-transition"))],
        )?.pop();
        let Some(row) = row else { return Ok(None) };
        let id = row["authority_grant"]
            .as_str()
            .ok_or_else(Failure::internal)?;
        match self
            .enrollment_grant(binding, node, id)
            .and_then(|grant| self.enrollment_evidence(binding, node, grant))
        {
            Ok(evidence) => Ok(Some(evidence.grant)),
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
        let lineage = stored_lineage(&artifact, "lineage")?;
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
        let lease = self.working_lease(&node.id, role)?;
        let now = u64::try_from(self.now_micros).map_err(|_| Failure::internal())?;
        if claim
            == lease
                .as_ref()
                .is_some_and(|lease| lease.effective_expires_at > now)
        {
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
                    grant_id: &grant.id,
                },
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
