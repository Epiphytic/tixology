use serde::Deserialize;
use serde_json::{Value, json};
use tixology_workflow::{Evidence, Facts};

use crate::{
    Failure, Operation,
    forest::{StoredNode, not_found},
    workflow_artifacts::Artifact,
    workflow_enrollment::EnrollmentBinding,
    workflow_integration_preview::{independent_of, stored_lineage},
    workflow_registry::PHASE_INTAKE,
};

use super::{BUILDER, NS, WorkingEvent, stale};

pub(super) const CONTROLLER: &str = "https://tixology.dev/workflows/reviewed-build#hold-controller";
const REQUEST: &str = "request-builder-hold";
const ACK: &str = "acknowledge-builder-hold";
const EXPIRE: &str = "builder-hold-expire";
const FORCE: &str = "builder-hold-force";
const RESUME: &str = "resume-builder-hold";
const RESUME_UNCONFIRMED: &str = "builder-hold-resume-unconfirmed";

pub(super) fn selector_event(name: &str) -> &str {
    match name {
        EXPIRE => "expire-role-hold",
        FORCE => "force-role-hold",
        RESUME_UNCONFIRMED => RESUME,
        _ => name,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Command {
    workflow_digest: String,
    expected_revision: i64,
    expected_state: String,
    expected_sequence: u64,
    lease_generation: i64,
    lease_event_id: String,
    idempotency_key: String,
    grant_id: String,
    hold_event_id: Option<String>,
    reason: Option<String>,
    checkpoint: Option<Artifact>,
    #[serde(default)]
    no_progress: bool,
}

fn field<'a>(row: &'a Value, name: &str) -> Result<&'a str, Failure> {
    row[name].as_str().ok_or_else(Failure::internal)
}

struct Edge {
    name: &'static str,
    to: &'static str,
    evidence: Evidence,
    active: bool,
}

impl Edge {
    fn lookup(action: &str, stage: &str) -> Option<Self> {
        let (name, to, evidence, active) = match (action, stage.strip_prefix(NS)?) {
            ("request", "in-progress") => (REQUEST, "hold-requested", Evidence::HoldRequest, true),
            ("ack", "hold-requested") => (ACK, "on-hold", Evidence::HoldCheckpoint, true),
            ("force", "hold-requested") => (
                FORCE,
                "builder-hold-unconfirmed",
                Evidence::HoldRequest,
                true,
            ),
            ("expire", "hold-requested") => (
                EXPIRE,
                "builder-hold-unconfirmed",
                Evidence::ResolvedHold,
                false,
            ),
            ("resume", "on-hold") => (RESUME, "ready", Evidence::ResolvedHold, false),
            ("resume", "builder-hold-unconfirmed") => {
                (RESUME_UNCONFIRMED, "ready", Evidence::ResolvedHold, false)
            }
            _ => return None,
        };
        Some(Self {
            name,
            to,
            evidence,
            active,
        })
    }
}

impl Operation<'_> {
    pub(super) fn working_builder_hold_schema(&self) -> Result<bool, Failure> {
        Ok(!self.query(
            "SELECT 1 FROM sqlite_schema WHERE type = 'trigger' AND name = 'workflow_working_builder_hold_guard'",
            &[],
        )?.is_empty())
    }

    pub(super) fn require_fresh_builder_claim_key(
        &self,
        binding: &EnrollmentBinding,
        key: &str,
    ) -> Result<(), Failure> {
        if self.working_builder_hold_schema()?
            && !self
                .query(
                    "SELECT 1 FROM workflow_working_builder_hold_proofs proof
             JOIN workflow_working_role_events resume USING (task_id, event_id)
             WHERE resume.task_id = ?1 AND resume.work_revision = ?2
               AND resume.request_id = ?3 AND proof.action = 'resume'",
                    &[json!(binding.task), json!(binding.revision), json!(key)],
                )?
                .is_empty()
        {
            return Err(super::key_conflict());
        }
        Ok(())
    }

    fn working_builder_hold_lineage(
        &self,
        node: &StoredNode,
        binding: &EnrollmentBinding,
        lease: &Value,
        grant: &str,
    ) -> Result<Value, Failure> {
        self.hold_controller(node, grant)?;
        let lineage = self.claim_lineage(grant)?;
        let actor = &self.req.principal;
        independent_of(
            actor,
            &lineage,
            field(lease, "holder")?,
            Some(self.claim_lineage(field(lease, "grant_id")?)?),
        )?;
        let pin = self.workflow_pin(&binding.task)?.ok_or_else(stale)?;
        let intake = self
            .query(
                "SELECT actor, authority_lineage, acceptance_actor FROM workflow_transition_receipts
             WHERE task_id = ?1 AND digest = ?2 AND work_revision = ?3 AND transition = ?4",
                &[
                    json!(binding.task),
                    json!(binding.digest),
                    json!(binding.revision),
                    json!(PHASE_INTAKE),
                ],
            )?
            .pop()
            .ok_or_else(stale)?;
        independent_of(actor, &lineage, field(&pin, "enrollment_issuer")?, None)?;
        independent_of(actor, &lineage, field(&intake, "acceptance_actor")?, None)?;
        independent_of(
            actor,
            &lineage,
            field(&intake, "actor")?,
            Some(stored_lineage(&intake, "authority_lineage")?),
        )?;
        Ok(lineage)
    }

    fn builder_hold_lease(
        &self,
        binding: &EnrollmentBinding,
        event: &str,
    ) -> Result<Value, Failure> {
        self.query(
            "SELECT holder, grant_id, generation FROM workflow_working_role_leases
             WHERE task_id = ?1 AND digest = ?2 AND work_revision = ?3 AND role = ?4 AND event_id = ?5",
            &[json!(binding.task), json!(binding.digest), json!(binding.revision), json!(BUILDER), json!(event)],
        )?.pop().ok_or_else(stale)
    }

    fn builder_hold_source(
        &self,
        binding: &EnrollmentBinding,
        stage: &str,
        sequence: u64,
        lease_event: &str,
    ) -> Result<Option<Value>, Failure> {
        Ok(self
            .query(
                "SELECT event.event_id, proof.checkpoint_event_id, event.sequence, event.transition
             FROM workflow_working_role_events event
             LEFT JOIN workflow_working_builder_hold_proofs proof USING (task_id, event_id)
             LEFT JOIN workflow_working_unconfirmed_holds expiry USING (task_id, event_id)
             WHERE event.task_id = ?1 AND event.digest = ?2 AND event.work_revision = ?3
               AND event.to_state = ?4 AND event.sequence = ?5
               AND COALESCE(proof.lease_event_id, expiry.lease_event_id) = ?6",
                &[
                    json!(binding.task),
                    json!(binding.digest),
                    json!(binding.revision),
                    json!(stage),
                    json!(sequence - 1),
                    json!(lease_event),
                ],
            )?
            .pop())
    }

    fn last_working_checkpoint(
        &self,
        binding: &EnrollmentBinding,
        before: u64,
    ) -> Result<Value, Failure> {
        Ok(self
            .query(
                "SELECT proof.event_id FROM workflow_working_builder_hold_proofs proof
             JOIN workflow_working_role_events event USING (task_id, event_id)
             WHERE event.task_id = ?1 AND event.digest = ?2 AND event.work_revision = ?3
               AND event.sequence < ?4 AND proof.action = 'ack' AND proof.checkpoint IS NOT NULL
             ORDER BY event.sequence DESC LIMIT 1",
                &[
                    json!(binding.task),
                    json!(binding.digest),
                    json!(binding.revision),
                    json!(before),
                ],
            )?
            .pop()
            .map_or(Value::Null, |row| row["event_id"].clone()))
    }

    fn builder_hold_receipt(&self, mut receipt: Value) -> Result<Value, Failure> {
        let proof = self.query(
            "SELECT proof.action, proof.hold_event_id, proof.reason, proof.checkpoint_event_id,
                    lease.generation, lease.event_id AS lease_event_id,
                    json_remove(checkpoint.checkpoint, '$.patch') AS checkpoint,
                    proof.checkpoint IS NULL AS no_patch
             FROM workflow_working_builder_hold_proofs proof
             JOIN workflow_working_role_leases lease ON lease.event_id = proof.lease_event_id
             LEFT JOIN workflow_working_builder_hold_proofs checkpoint ON checkpoint.event_id = proof.checkpoint_event_id
             WHERE proof.task_id = ?1 AND proof.event_id = ?2",
            &[receipt["task_id"].clone(), receipt["event_id"].clone()],
        )?.pop().ok_or_else(Failure::internal)?;
        for key in [
            "hold_event_id",
            "reason",
            "checkpoint_event_id",
            "lease_event_id",
        ] {
            receipt[key] = proof[key].clone();
        }
        receipt["resume_role"] = json!(BUILDER);
        receipt["resume_stage"] = json!(format!("{NS}ready"));
        receipt["lease_generation"] = proof["generation"].clone();
        if proof["action"] != "request" {
            receipt["fenced_generation"] = proof["generation"].clone();
        }
        receipt["no_progress"] = json!(proof["action"] == "ack" && proof["no_patch"] == 1);
        if let Some(checkpoint) = proof["checkpoint"].as_str() {
            receipt["checkpoint"] =
                serde_json::from_str(checkpoint).map_err(|_| Failure::internal())?;
        }
        Ok(receipt)
    }

    pub(crate) fn apply_working_builder_hold(
        &self,
        id: &str,
        action: &str,
    ) -> Result<Value, Failure> {
        if !self.working_builder_hold_schema()? {
            return Err(not_found());
        }
        let node = self.preview_read_node(id)?;
        let input: Command = self.parse()?;
        let edge = Edge::lookup(action, &input.expected_state).ok_or_else(stale)?;
        let binding = self.working_binding(
            &node,
            &input.workflow_digest,
            input.expected_revision,
            &input.idempotency_key,
        )?;
        if !(5..=(1 << 53) - 1).contains(&input.expected_sequence) || input.lease_generation < 1 {
            return Err(stale());
        }
        let acknowledge = action == "ack";
        if (action == "request") != input.reason.is_some()
            || (action == "request") == input.hold_event_id.is_some()
            || input
                .reason
                .as_ref()
                .is_some_and(|reason| reason.trim().is_empty() || reason.len() > 4096)
            || (acknowledge && input.checkpoint.is_some() == input.no_progress)
            || (!acknowledge && (input.checkpoint.is_some() || input.no_progress))
        {
            return Err(Failure::bad_request("invalid builder hold evidence"));
        }
        if let Some(checkpoint) = &input.checkpoint {
            checkpoint.validate()?;
        }
        // Check current authority before allowing access to a historical receipt.
        if !acknowledge {
            self.hold_controller(&node, &input.grant_id)?;
        }
        let lease_row = self.builder_hold_lease(&binding, &input.lease_event_id)?;
        if lease_row["generation"] != input.lease_generation {
            return Err(stale());
        }
        let lineage = if acknowledge {
            let grant = self.enrollment_grant(&binding, &node, &input.grant_id)?;
            if lease_row["holder"] != self.req.principal || lease_row["grant_id"] != grant.id {
                return Err(Failure::forbidden());
            }
            None
        } else {
            Some(self.working_builder_hold_lineage(&node, &binding, &lease_row, &input.grant_id)?)
        };
        if let Some(prior) = self.working_receipt(id, &input.idempotency_key, false, edge.name)? {
            return self.builder_hold_receipt(prior);
        }
        if acknowledge {
            let grant = self.enrollment_grant(&binding, &node, &input.grant_id)?;
            self.require_current_working_builder(&node, &binding, grant)?;
        }

        let mut lease = self
            .working_claim_lease(id, BUILDER)?
            .filter(|lease| {
                lease.generation == input.lease_generation && lease.event_id == input.lease_event_id
            })
            .ok_or_else(stale)?;
        let source = if let Some(hold) = &input.hold_event_id {
            Some(
                self.builder_hold_source(
                    &binding,
                    &input.expected_state,
                    input.expected_sequence,
                    &lease.event_id,
                )?
                .filter(|row| row["event_id"] == hold.as_str())
                .ok_or_else(stale)?,
            )
        } else {
            None
        };
        let to = format!("{NS}{}", edge.to);
        let event = WorkingEvent {
            name: edge.name,
            from: &input.expected_state,
            to: &to,
            role: if acknowledge { BUILDER } else { CONTROLLER },
            lease_generation: edge.active.then_some(lease.generation),
            artifact_event_id: None,
            authority_lineage: lineage.as_ref(),
            sequence: input.expected_sequence,
            request_id: &input.idempotency_key,
            grant: &input.grant_id,
        };
        // Selection uses this builder generation's deadline after an accepted fence.
        lease.effective_expires_at = lease.active_until;
        self.select_working(
            &binding,
            &event,
            Some(&lease),
            &[edge.evidence],
            Facts {
                independent_hold_controller: !acknowledge,
                ..Facts::new(true, true, false)
            },
        )?;

        let (checkpoint, checkpoint_id) = if let Some(checkpoint) = input.checkpoint {
            (json!({"base": checkpoint.base, "head": checkpoint.head, "sha256": checkpoint.sha256,
                    "bytes": checkpoint.patch.len(), "patch": checkpoint.patch}).to_string().into(),
             json!(self.req.event_id))
        } else if let Some(source) = source.filter(|row| !row["checkpoint_event_id"].is_null()) {
            (None, source["checkpoint_event_id"].clone())
        } else {
            (
                None,
                self.last_working_checkpoint(&binding, event.sequence)?,
            )
        };
        self.query(
            "INSERT INTO workflow_working_builder_hold_proofs
             (task_id, event_id, action, lease_event_id, hold_event_id, reason, checkpoint, checkpoint_event_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            &[json!(id), json!(self.req.event_id), json!(action), json!(lease.event_id),
              json!(input.hold_event_id), json!(input.reason), json!(checkpoint), checkpoint_id],
        )?;
        self.builder_hold_receipt(self.record_working(&binding, &event, false)?)
    }

    pub(super) fn add_builder_hold_step(
        &self,
        node: &StoredNode,
        binding: &EnrollmentBinding,
        stage: &str,
        sequence: u64,
        name: &str,
        step: &mut Value,
    ) -> Result<bool, Failure> {
        let action = match name {
            REQUEST => "request",
            ACK => "ack",
            FORCE => "force",
            EXPIRE => "expire",
            RESUME | RESUME_UNCONFIRMED => "resume",
            _ => return Ok(false),
        };
        if !self.working_builder_hold_schema()? {
            return Ok(true);
        }
        let Some(lease) = self.working_claim_lease(&node.id, BUILDER)? else {
            return Ok(true);
        };
        let row = match self.builder_hold_lease(binding, &lease.event_id) {
            Ok(row) => row,
            Err(error) if error.status == 409 => return Ok(true),
            Err(error) => return Err(error),
        };
        let grant = if action == "ack" {
            self.working_builder_grant(node, binding)?.filter(|grant| {
                row["holder"] == self.req.principal && row["grant_id"] == grant.as_str()
            })
        } else {
            let mut grant_id = None;
            for grant in self.query(
                "SELECT grant.id FROM workflow_hold_authority designation
                 JOIN grants grant ON grant.id = designation.grant_id
                 WHERE designation.task_id = ?1 AND grant.recipient = ?2 ORDER BY grant.id",
                &[json!(binding.task), json!(self.req.principal)],
            )? {
                let id = field(&grant, "id")?;
                match self.working_builder_hold_lineage(node, binding, &row, id) {
                    Ok(_) => {
                        grant_id = Some(id.to_owned());
                        break;
                    }
                    Err(error) if matches!(error.status, 403 | 409) => {}
                    Err(error) => return Err(error),
                }
            }
            grant_id
        };
        let Some(grant) = grant else {
            step["unavailable"] = json!(if action == "ack" {
                "builder_enrollment_required"
            } else {
                "independent_hold_controller_required"
            });
            return Ok(true);
        };
        let edge = Edge::lookup(action, stage).ok_or_else(Failure::internal)?;
        let now = u64::try_from(self.now_micros).map_err(|_| Failure::internal())?;
        if (now < lease.active_until) != edge.active {
            step["unavailable"] = json!(if edge.active {
                "lease_expired"
            } else {
                "lease_active"
            });
            return Ok(true);
        }
        if action != "request" {
            let Some(source) =
                self.builder_hold_source(binding, stage, sequence, &lease.event_id)?
            else {
                return Ok(true);
            };
            step["hold_event_id"] = source["event_id"].clone();
        }
        step["grant_id"] = json!(grant);
        step["lease_generation"] = json!(lease.generation);
        step["lease_event_id"] = json!(lease.event_id);
        step["lease_expires_at"] = json!(lease.effective_expires_at);
        step["resume_role"] = json!(BUILDER);
        step["resume_stage"] = json!(format!("{NS}ready"));
        step["expected_sequence"] = json!(sequence);
        step["route"] = json!(format!(
            "/tasks/{}/workflow/working-builder-hold/{action}",
            node.id
        ));
        step["unavailable"] = Value::Null;
        Ok(true)
    }

    pub(super) fn add_builder_checkpoint_hint(
        &self,
        binding: &EnrollmentBinding,
        step: &mut Value,
    ) -> Result<(), Failure> {
        if self.working_builder_hold_schema()? {
            if let Some(row) = self.query(
                "SELECT proof.checkpoint_event_id
                 FROM workflow_working_role_events event
                 JOIN workflow_working_builder_hold_proofs proof USING (task_id, event_id)
                 WHERE event.task_id = ?1 AND event.digest = ?2 AND event.work_revision = ?3
                   AND event.sequence = (SELECT MAX(sequence) FROM workflow_working_role_events WHERE task_id = ?1)
                   AND proof.action = 'resume' AND proof.checkpoint_event_id IS NOT NULL",
                &[json!(binding.task), json!(binding.digest), json!(binding.revision)],
            )?.pop() {
                let event = field(&row, "checkpoint_event_id")?;
                step["checkpoint_event_id"] = json!(event);
                step["checkpoint_route"] = json!(format!(
                    "/tasks/{}/workflow/working-builder-hold/checkpoint/{event}", binding.task
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn read_working_builder_checkpoint(
        &self,
        id: &str,
        event: &str,
    ) -> Result<Value, Failure> {
        self.preview_read_node(id)?;
        if !self.working_builder_hold_schema()? {
            return Err(not_found());
        }
        let digest = self.staged_working_pin(id)?.ok_or_else(not_found)?;
        if self.qualified_staged_profile(&digest)?.is_none() {
            return Err(not_found());
        }
        let mut row = self.query(
            "SELECT event.event_id, event.digest AS workflow_digest, event.work_revision, proof.checkpoint
             FROM workflow_working_builder_hold_proofs proof
             JOIN workflow_working_role_events event USING (task_id, event_id)
             JOIN task_workflow_pins pin ON pin.task_id = event.task_id AND pin.digest = event.digest
             WHERE event.task_id = ?1 AND event.event_id = ?2 AND proof.action = 'ack'
               AND proof.checkpoint IS NOT NULL AND pin.digest = ?3",
            &[json!(id), json!(event), json!(digest)],
        )?.pop().ok_or_else(not_found)?;
        row["checkpoint"] =
            serde_json::from_str(field(&row, "checkpoint")?).map_err(|_| Failure::internal())?;
        Ok(row)
    }
}
