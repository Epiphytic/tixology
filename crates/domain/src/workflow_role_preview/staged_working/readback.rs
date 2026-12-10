use serde_json::{Value, json};

use crate::{
    Failure, Operation,
    forest::StoredNode,
    workflow_enrollment::EnrollmentBinding,
    workflow_integration_preview::{independent_of, stored_lineage},
    workflow_registry::LIFECYCLE_WORKING_DIGEST,
};

use super::{BUILDER, NS};

impl Operation<'_> {
    pub(crate) fn add_working_step_readback(
        &self,
        node: &StoredNode,
        revision: i64,
        stage: &str,
        steps: &mut Value,
    ) -> Result<(), Failure> {
        let entry = match stage.strip_prefix(NS) {
            Some("ready" | "claimed") => ("claim-build", "leases"),
            Some("in-progress") => ("submit", "attempts/1/events"),
            Some("committed") => ("dispatch-artifact", "attempts/1/dispatch"),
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
            } else if matches!(name.as_str(), "claim-build" | "start-build" | "submit") {
                let Some(enrollment) = self.working_builder_grant(node, &binding)? else {
                    step["unavailable"] = json!("builder_enrollment_required");
                    continue;
                };
                let lease = self.working_lease(&node.id, BUILDER)?;
                let now = u64::try_from(self.now_micros).map_err(|_| Failure::internal())?;
                let active = lease
                    .as_ref()
                    .is_some_and(|lease| lease.effective_expires_at > now);
                if (name == "claim-build") == active {
                    step["unavailable"] = json!(if active {
                        "lease_active"
                    } else {
                        "lease_expired"
                    });
                    continue;
                }
                step["grant_id"] = json!(enrollment);
                if name == "claim-build" {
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
}
