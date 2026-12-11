use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_workflow::{Evidence, Facts};

use crate::{Failure, Operation, forest::StoredNode, workflow_enrollment::EnrollmentBinding};

use super::{WorkingEvent, builder_hold::CONTROLLER, key_conflict, stale};

mod readback;
mod stage;

use stage::{STAGES, Stage};

pub(super) fn selector_event(transition: &str) -> Option<&'static str> {
    STAGES
        .iter()
        .find_map(|stage| stage.selector_event(transition))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    notes: String,
    sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Command {
    workflow_digest: String,
    expected_revision: i64,
    expected_state: String,
    expected_sequence: u64,
    lease_event_id: String,
    lease_generation: i64,
    artifact_event_id: String,
    #[serde(default, deserialize_with = "present_event_id")]
    ontology_event_id: Option<String>,
    grant_id: String,
    idempotency_key: String,
    hold_event_id: Option<String>,
    resolution_event_id: Option<String>,
    reason: Option<String>,
    checkpoint: Option<Checkpoint>,
}

// Distinguish an omitted property from an explicit null so the ontology
// transport continues rejecting the technical-only property.
fn present_event_id<'de, D: serde::Deserializer<'de>>(
    value: D,
) -> Result<Option<String>, D::Error> {
    String::deserialize(value).map(Some)
}

#[derive(Clone, Copy)]
struct Edge {
    action: &'static str,
    name: &'static str,
    to: &'static str,
    active: bool,
    evidence: Evidence,
}

impl Edge {
    fn from_action(stage: Stage, action: &str, source: &str) -> Option<Self> {
        let (action, name, to, active, evidence) = match action {
            "request" if source == stage.active => (
                "request",
                stage.request,
                stage.pending,
                true,
                Evidence::HoldRequest,
            ),
            "ack" if source == stage.pending => (
                "ack",
                stage.ack,
                stage.confirmed,
                true,
                Evidence::HoldCheckpoint,
            ),
            "expire" if source == stage.pending => (
                "expire",
                stage.expire,
                stage.unconfirmed,
                false,
                Evidence::ResolvedHold,
            ),
            "force" if source == stage.pending => (
                "force",
                stage.force,
                stage.unconfirmed,
                true,
                Evidence::HoldRequest,
            ),
            "resume" if source == stage.confirmed => (
                "resume",
                stage.resume_confirmed,
                stage.ready,
                false,
                Evidence::ResolvedHold,
            ),
            "resume" if source == stage.unconfirmed => (
                "resume",
                stage.resume_unconfirmed,
                stage.ready,
                false,
                Evidence::ResolvedHold,
            ),
            _ => return None,
        };
        Some(Self {
            action,
            name,
            to,
            active,
            evidence,
        })
    }

    fn matches_source(self, source: &Value) -> bool {
        match self.action {
            "request" => source["action"].is_null(),
            "resume" => matches!(source["action"].as_str(), Some("ack" | "force" | "expire")),
            _ => source["action"] == "request",
        }
    }

    fn validate(self, input: &Command, source: &Value) -> Result<(), Failure> {
        if !self.matches_source(source)
            || source["lease_event_id"] != input.lease_event_id
            || source["lease_generation"] != input.lease_generation
            || source["artifact_event_id"] != input.artifact_event_id
            || source["ontology_event_id"].as_str() != input.ontology_event_id.as_deref()
            || source["hold_event_id"].as_str() != input.hold_event_id.as_deref()
            || source["resolution_event_id"].as_str() != input.resolution_event_id.as_deref()
        {
            return Err(stale());
        }

        let reason = input.reason.as_deref();
        if matches!(self.action, "request" | "force") != reason.is_some()
            || reason.is_some_and(|reason| reason.trim().is_empty() || reason.len() > 1024)
        {
            return Err(Failure::bad_request(
                "working review hold requires bounded reason evidence",
            ));
        }
        let checkpoint = input.checkpoint.as_ref();
        if (self.action == "ack") != checkpoint.is_some()
            || checkpoint.is_some_and(|checkpoint| {
                checkpoint.notes.trim().is_empty()
                    || checkpoint.notes.len() > 1024
                    || checkpoint.sha256
                        != format!("{:x}", Sha256::digest(checkpoint.notes.as_bytes()))
            })
        {
            return Err(Failure::bad_request("working review checkpoint is invalid"));
        }
        Ok(())
    }
}

impl Operation<'_> {
    fn working_review_hold_schema(&self, stage: Stage) -> Result<bool, Failure> {
        Ok(!self
            .query(
                "SELECT 1 FROM sqlite_schema WHERE type = 'trigger' AND name = ?1",
                &[json!(stage.trigger)],
            )?
            .is_empty())
    }

    pub(super) fn require_fresh_review_claim_key(
        &self,
        binding: &EnrollmentBinding,
        key: &str,
    ) -> Result<(), Failure> {
        for stage in STAGES {
            if self.working_review_hold_schema(stage)?
                && !self
                    .query(
                        &format!(
                            "SELECT 1 FROM {} proof
                     JOIN workflow_working_role_events resume USING (task_id, event_id)
                     WHERE resume.task_id = ?1 AND resume.work_revision = ?2
                       AND resume.request_id = ?3 AND proof.action = 'resume'",
                            stage.table
                        ),
                        &[json!(binding.task), json!(binding.revision), json!(key)],
                    )?
                    .is_empty()
            {
                return Err(key_conflict());
            }
        }
        Ok(())
    }

    fn explicit_review_hold_source(
        &self,
        binding: &EnrollmentBinding,
        stage: Stage,
        state: &str,
        sequence: u64,
    ) -> Result<Option<Value>, Failure> {
        Ok(self.query(
            &format!("SELECT proof.action, lease.event_id AS lease_event_id, lease.generation AS lease_generation,
                    lease.holder, lease.grant_id AS review_grant_id, claim.artifact_event_id, lease.active_until,
                    CASE proof.action WHEN 'request' THEN prior.event_id ELSE proof.hold_event_id END AS hold_event_id,
                    CASE WHEN proof.action IN ('ack', 'expire', 'force') THEN prior.event_id END AS resolution_event_id, proof.checkpoint_event_id {approval_fields}
             FROM workflow_working_role_events prior
             LEFT JOIN {table} proof USING (task_id, event_id)
             JOIN workflow_working_lease_fences lease ON lease.task_id = prior.task_id
                AND lease.event_id = COALESCE(proof.lease_event_id, prior.event_id)
                AND lease.role = ?5 AND lease.work_revision = prior.work_revision AND lease.digest = prior.digest
             JOIN workflow_working_role_events claim ON claim.task_id = lease.task_id AND claim.event_id = lease.event_id
                AND claim.transition = ?6
             {approval_join}
             WHERE prior.task_id = ?1 AND prior.digest = ?2 AND prior.work_revision = ?3
               AND prior.sequence = ?4 AND prior.to_state = ?7",
                table = stage.table,
                approval_fields = stage.approval_fields(),
                approval_join = stage.approval_join(),
            ),
            &[json!(binding.task), json!(binding.digest), json!(binding.revision), json!(sequence - 1),
              json!(stage.role), json!(stage.claim), json!(state)],
        )?.pop())
    }

    fn explicit_reviewer(
        &self,
        node: &StoredNode,
        stage: Stage,
        source: &Value,
        grant_id: &str,
    ) -> Result<(), Failure> {
        if source["holder"] != self.req.principal
            || source["review_grant_id"] != grant_id
            || self
                .scoped_preview_review_grants(&node.path, stage.technical(), Some(grant_id))?
                .is_empty()
        {
            return Err(Failure::forbidden());
        }
        Ok(())
    }

    fn explicit_hold_receipt(
        &self,
        mut receipt: Value,
        stage: Stage,
        edge: Edge,
        source: &Value,
    ) -> Result<Value, Failure> {
        let proof = self
            .query(
                &format!(
                    "SELECT checkpoint, checkpoint_event_id FROM {} WHERE event_id = ?1",
                    stage.table
                ),
                &[receipt["event_id"].clone()],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        if edge.action == "request" {
            receipt["hold_event_id"] = receipt["event_id"].clone();
        } else {
            receipt["hold_event_id"] = source["hold_event_id"].clone();
        }
        if let Some(checkpoint) = proof["checkpoint"].as_str() {
            receipt["checkpoint"] =
                serde_json::from_str(checkpoint).map_err(|_| Failure::internal())?;
        }
        if !proof["checkpoint_event_id"].is_null() {
            receipt["checkpoint_event_id"] = proof["checkpoint_event_id"].clone();
        }
        if edge.action == "resume" {
            receipt["resolution_event_id"] = source["resolution_event_id"].clone();
        }
        receipt["target_role"] = json!(stage.role);
        if stage.technical() {
            receipt["ontology_event_id"] = source["ontology_event_id"].clone();
        }
        receipt["held_generation"] = source["lease_generation"].clone();
        Ok(receipt)
    }

    fn last_review_checkpoint(
        &self,
        binding: &EnrollmentBinding,
        stage: Stage,
        input: &Command,
        sequence: u64,
    ) -> Result<Value, Failure> {
        Ok(self
            .query(
                &format!("SELECT proof.event_id FROM {} proof
             JOIN workflow_working_role_events recorded USING (task_id, event_id)
             WHERE proof.task_id = ?1 AND recorded.digest = ?2 AND recorded.work_revision = ?3
               AND proof.artifact_event_id = ?4 AND recorded.sequence < ?5 AND proof.action = 'ack' {}
             ORDER BY recorded.sequence DESC LIMIT 1", stage.table, stage.ontology_filter()),
                &[
                    json!(binding.task),
                    json!(binding.digest),
                    json!(binding.revision),
                    json!(input.artifact_event_id),
                    json!(sequence),
                    json!(input.ontology_event_id),
                ],
            )?
            .pop()
            .map_or(Value::Null, |row| row["event_id"].clone()))
    }

    pub(crate) fn apply_working_review_hold(
        &self,
        id: &str,
        segment: &str,
        action: &str,
    ) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        let stage = STAGES
            .into_iter()
            .find(|stage| stage.segment == segment)
            .ok_or_else(Failure::internal)?;
        if !self.working_review_hold_schema(stage)? {
            return Err(Failure::new(
                409,
                "working review hold requires its schema migration",
            ));
        }
        let node = self.preview_read_node(id)?;
        let input: Command = self.parse()?;
        if stage.technical() != input.ontology_event_id.is_some() {
            return Err(Failure::bad_request(
                "unexpected or missing ontology approval on review hold",
            ));
        }
        let edge = Edge::from_action(stage, action, &input.expected_state).ok_or_else(stale)?;
        if !(1..=(1 << 53) - 1).contains(&input.expected_sequence) {
            return Err(stale());
        }
        let binding = self.working_binding(
            &node,
            &input.workflow_digest,
            input.expected_revision,
            &input.idempotency_key,
        )?;
        if edge.action != "ack" {
            self.hold_controller(&node, &input.grant_id)?;
        }
        let prior = self.working_receipt(id, &input.idempotency_key, false, edge.name)?;
        let source = self
            .explicit_review_hold_source(
                &binding,
                stage,
                &input.expected_state,
                input.expected_sequence,
            )?
            .ok_or_else(stale)?;
        edge.validate(&input, &source)?;
        if edge.action == "ack" {
            self.explicit_reviewer(&node, stage, &source, &input.grant_id)?;
        }
        let checkpoint =
            serde_json::to_value(&input.checkpoint).map_err(|_| Failure::internal())?;
        if let Some(receipt) = prior {
            return self.explicit_hold_receipt(receipt, stage, edge, &source);
        }

        if stage.technical() && source["ontology_is_current"] != 1 {
            return Err(stale());
        }
        let now = u64::try_from(self.now_micros).map_err(|_| Failure::internal())?;
        let mut lease = self
            .working_claim_lease(id, stage.role)?
            .filter(|lease| {
                lease.generation == input.lease_generation
                    && lease.event_id == input.lease_event_id
                    && (lease.active_until > now) == edge.active
            })
            .ok_or_else(stale)?;
        // A confirmed or forced hold ends the original lease before its raw expiry.
        lease.effective_expires_at = lease.active_until;
        let lineage = if edge.action == "ack" {
            None
        } else {
            Some(self.working_resume_lineage(stage.hold, &binding, &source, &input.grant_id)?)
        };
        let event = WorkingEvent {
            name: edge.name,
            from: &input.expected_state,
            to: edge.to,
            role: if edge.action == "ack" {
                stage.role
            } else {
                CONTROLLER
            },
            lease_generation: edge.active.then_some(lease.generation),
            artifact_event_id: Some(&input.artifact_event_id),
            authority_lineage: lineage.as_ref(),
            sequence: input.expected_sequence,
            request_id: &input.idempotency_key,
            grant: &input.grant_id,
        };
        self.select_working(
            &binding,
            &event,
            Some(&lease),
            &[edge.evidence],
            Facts {
                independent_hold_controller: lineage.is_some(),
                ..Facts::new(true, true, false)
            },
        )?;
        let checkpoint_event_id = match edge.action {
            "ack" => json!(self.req.event_id),
            "resume" => source["checkpoint_event_id"].clone(),
            _ => self.last_review_checkpoint(&binding, stage, &input, input.expected_sequence)?,
        };
        let mut args = vec![
            json!(id),
            json!(self.req.event_id),
            json!(stage.role),
            json!(input.lease_event_id),
            json!(input.artifact_event_id),
            json!(edge.action),
            json!(input.hold_event_id),
            json!(input.resolution_event_id),
            json!(input.reason),
            json!(input.checkpoint.as_ref().map(|_| checkpoint.to_string())),
            checkpoint_event_id,
        ];
        let (approval_column, approval_parameter) = if stage.technical() {
            args.push(json!(input.ontology_event_id));
            (", ontology_event_id", ", ?12")
        } else {
            ("", "")
        };
        self.query(&format!(
            "INSERT INTO {} (task_id, event_id, target_role, lease_event_id, artifact_event_id, action,
             hold_event_id, resolution_event_id, reason, checkpoint, checkpoint_event_id{approval_column})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11{approval_parameter})", stage.table
        ), &args)?;
        let receipt = self.record_working(&binding, &event, false)?;
        self.explicit_hold_receipt(receipt, stage, edge, &source)
    }
}
