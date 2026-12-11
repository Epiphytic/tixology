use super::*;

impl Operation<'_> {
    pub(crate) fn read_explicit_integration_hold_observation_scope(
        &self,
        id: &str,
        grant: &str,
    ) -> Result<Value, Failure> {
        let (node, digest) = self.explicit_hold_node(id)?;
        let held = self.query(
            "SELECT * FROM workflow_working_integration_hold_resolutions WHERE task_id = ?1 AND digest = ?2
             AND sequence = (SELECT MAX(sequence) FROM workflow_working_role_events WHERE task_id = ?1)",
            &[json!(id), json!(digest)],
        )?.pop().ok_or_else(stale)?;
        let binding = EnrollmentBinding {
            task: id.to_owned(),
            digest,
            revision: held["work_revision"]
                .as_i64()
                .ok_or_else(Failure::internal)?,
        };
        let context = self.explicit_hold_context(
            &node,
            &binding,
            text(&held, "authorization_event_id")?,
            text(&held, "approval_digest")?,
        )?;
        self.explicit_hold_maintainer(&node, &context, grant)?;
        let (_, scope) = self.explicit_held_scope(&node, &binding, &context)?;
        let target = decode(&context.approval, "receipt")?;
        Ok(json!({
            "route": format!("/tasks/{id}/workflow/working-integration-hold/observation"),
            "scope": scope, "resolution_event_id": held["event_id"], "grant_id": grant,
            "integration_target": target["integration_target"], "pull_request": target["pull_request"],
            "recorded_at": held["recorded_at"],
        }))
    }

    pub(in crate::workflow_role_preview::staged_working) fn add_explicit_integration_hold_step(
        &self,
        node: &StoredNode,
        binding: &EnrollmentBinding,
        stage: &str,
        sequence: u64,
        transition: &str,
        step: &mut Value,
    ) -> Result<bool, Failure> {
        let Some(action) = Action::ALL.into_iter().find(|action| {
            action
                .edge(stage)
                .is_some_and(|(name, _)| name == transition)
        }) else {
            return Ok(false);
        };
        if !self.explicit_integration_hold_enabled(&binding.digest)? {
            return Ok(false);
        }
        let witness =
            self.explicit_integration_step_witness(node, binding, stage, sequence, action);
        match witness {
            Ok(witness) => {
                step.as_object_mut()
                    .ok_or_else(Failure::internal)?
                    .extend(witness.as_object().ok_or_else(Failure::internal)?.clone());
                step["unavailable"] = Value::Null;
            }
            Err(error) if matches!(error.status, 403 | 409) => {
                // An automatic expiry on a successor still uses schema 73.
                if stage == UNCONFIRMED && action == Action::Resume
                    && self.query(
                        "SELECT 1 FROM workflow_working_integration_hold_resolutions WHERE task_id = ?1 AND sequence + 1 = ?2",
                        &[json!(node.id), json!(sequence)],
                    )?.is_empty()
                {
                    return Ok(false);
                }
                step["unavailable"] =
                    json!("exact_explicit_integration_hold_authority_and_evidence_required");
            }
            Err(error) => return Err(error),
        }
        Ok(true)
    }

    fn explicit_integration_step_witness(
        &self,
        node: &StoredNode,
        binding: &EnrollmentBinding,
        stage: &str,
        sequence: u64,
        action: Action,
    ) -> Result<Value, Failure> {
        let prior = self.query(
            "SELECT approval.event_id, approval.approval_digest FROM workflow_working_integration_authorizations approval
             JOIN workflow_working_role_events artifact ON artifact.task_id = approval.task_id
                 AND artifact.event_id = approval.artifact_event_id
             WHERE approval.task_id = ?1 AND approval.work_revision = ?2 AND artifact.digest = ?3
             ORDER BY artifact.sequence DESC LIMIT 1",
            &[json!(node.id), json!(binding.revision), json!(binding.digest)],
        )?.pop().ok_or_else(stale)?;
        let context = self.explicit_hold_context(
            node,
            binding,
            text(&prior, "event_id")?,
            text(&prior, "approval_digest")?,
        )?;
        action.check_clock(
            &context.lease,
            u64::try_from(self.now_micros).map_err(|_| Failure::internal())?,
        )?;
        if matches!(action, Action::Request | Action::Resume) {
            self.explicit_hold_live_approval(node, binding, &context.approval)?;
        }
        let mut witness = json!({
            "route": format!("/tasks/{}/workflow/working-integration-hold/{}", node.id, action.segment()),
            "workflow_digest": binding.digest, "expected_revision": binding.revision,
            "expected_state": stage, "expected_sequence": sequence,
            "authorization_event_id": context.approval["event_id"], "approval_digest": context.approval["approval_digest"],
            "artifact_event_id": context.approval["artifact_event_id"], "technical_event_id": context.approval["technical_event_id"],
            "lease_event_id": context.lease.event_id, "lease_generation": context.lease.generation,
            "lease_expires_at": context.lease.effective_expires_at,
        });
        let observed = if action.decision() {
            let (held, _) = self.explicit_held_scope(node, binding, &context)?;
            let observation = self
                .explicit_hold_observation(&node.id, &held["event_id"])?
                .ok_or_else(stale)?;
            witness["hold_event_id"] = held["hold_event_id"].clone();
            witness["resolution_event_id"] = held["event_id"].clone();
            witness["observation_event_id"] = observation["event_id"].clone();
            Some(observation)
        } else {
            if stage == PENDING {
                witness["hold_event_id"] = context.last["event_id"].clone();
            }
            None
        };
        if action == Action::Ack {
            let row = self.query(
                "SELECT grant_id FROM workflow_working_role_leases WHERE event_id = ?1 AND holder = ?2",
                &[json!(context.lease.event_id), json!(self.req.principal)],
            )?.pop().ok_or_else(Failure::forbidden)?;
            self.integration_grant(
                node,
                Kind::Integrator,
                text(&row, "grant_id")?,
                &self.req.principal,
            )?;
            witness["grant_id"] = row["grant_id"].clone();
        } else if action == Action::Invalidate {
            let observation = observed.as_ref().ok_or_else(stale)?;
            if observation["kind"] != "changed"
                || observation["actor"] != self.req.principal
                || !self.working_rework_available(&node.id)?
                || self
                    .pinned_working_recovery_proof(&context.approval)?
                    .is_some()
            {
                return Err(stale());
            }
            self.explicit_hold_maintainer(node, &context, text(observation, "grant_id")?)?;
            witness["grant_id"] = observation["grant_id"].clone();
        } else {
            let mut eligible = None;
            for candidate in self.query(
                "SELECT grant.id FROM workflow_hold_authority assigned JOIN grants grant ON grant.id = assigned.grant_id
                 WHERE assigned.task_id = ?1 AND grant.recipient = ?2 ORDER BY grant.id",
                &[json!(node.id), json!(self.req.principal)],
            )? {
                let grant = text(&candidate, "id")?;
                let lineage = match self.explicit_hold_controller(node, &context, grant) {
                    Ok(lineage) => lineage,
                    Err(error) if error.status == 403 => continue,
                    Err(error) => return Err(error),
                };
                if let Some(observation) = observed.as_ref() {
                    let actor = text(observation, "actor")?;
                    let observer_grant = text(observation, "grant_id")?;
                    if observation["kind"] == "changed" {
                        return Err(stale());
                    }
                    self.integration_grant(node, Kind::Maintainer, observer_grant, actor)?;
                    independent_of(&self.req.principal, &lineage, actor, Some(self.claim_lineage(observer_grant)?))?;
                }
                eligible = Some(grant.to_owned());
                break;
            }
            witness["grant_id"] = json!(eligible.ok_or_else(Failure::forbidden)?);
        }
        Ok(witness)
    }
}
