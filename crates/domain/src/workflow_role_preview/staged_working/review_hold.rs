use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tixology_workflow::{Evidence, Facts};

use crate::{Failure, Operation, forest::StoredNode, workflow_enrollment::EnrollmentBinding};

use super::{NS, WorkingEvent, builder_hold::CONTROLLER, key_conflict, resume::ReviewHold, stale};

const ROLE: &str = "https://tixology.dev/workflows/reviewed-build#ontology-reviewer";
const ACTIVE: &str = "https://tixology.dev/workflows/reviewed-build#ontology-in-review";
const PENDING: &str =
    "https://tixology.dev/workflows/reviewed-build#ontology-in-review-hold-requested";
const CONFIRMED: &str =
    "https://tixology.dev/workflows/reviewed-build#ontology-in-review-hold-confirmed";
const UNCONFIRMED: &str =
    "https://tixology.dev/workflows/reviewed-build#ontology-in-review-hold-unconfirmed";
const READY: &str = "https://tixology.dev/workflows/reviewed-build#ontology-ready";
const REQUEST: &str = "ontology-in-review-hold-request";
const ACK: &str = "ontology-in-review-hold-acknowledge";
const EXPIRE: &str = "ontology-in-review-hold-expire";
const FORCE: &str = "ontology-in-review-hold-force";
const RESUME_CONFIRMED: &str = "ontology-in-review-hold-resume-confirmed";
const RESUME_UNCONFIRMED: &str = "ontology-in-review-hold-resume-unconfirmed";

pub(super) fn selector_event(transition: &str) -> Option<&'static str> {
    Some(match transition {
        REQUEST => "request-role-hold",
        ACK => "acknowledge-role-hold",
        EXPIRE => "expire-role-hold",
        FORCE => "force-role-hold",
        RESUME_CONFIRMED | RESUME_UNCONFIRMED => "resume-role-hold",
        _ => return None,
    })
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
    grant_id: String,
    idempotency_key: String,
    hold_event_id: Option<String>,
    resolution_event_id: Option<String>,
    reason: Option<String>,
    checkpoint: Option<Checkpoint>,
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
    fn from_action(action: &str, source: &str) -> Option<Self> {
        let (action, name, to, active, evidence) = match (action, source) {
            ("request", ACTIVE) => ("request", REQUEST, PENDING, true, Evidence::HoldRequest),
            ("ack", PENDING) => ("ack", ACK, CONFIRMED, true, Evidence::HoldCheckpoint),
            ("expire", PENDING) => ("expire", EXPIRE, UNCONFIRMED, false, Evidence::ResolvedHold),
            ("force", PENDING) => ("force", FORCE, UNCONFIRMED, true, Evidence::HoldRequest),
            ("resume", CONFIRMED) => (
                "resume",
                RESUME_CONFIRMED,
                READY,
                false,
                Evidence::ResolvedHold,
            ),
            ("resume", UNCONFIRMED) => (
                "resume",
                RESUME_UNCONFIRMED,
                READY,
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
    fn working_review_hold_schema(&self) -> Result<bool, Failure> {
        Ok(!self.query(
            "SELECT 1 FROM sqlite_schema WHERE type = 'trigger' AND name = 'workflow_working_review_hold_guard'",
            &[],
        )?.is_empty())
    }

    pub(super) fn require_fresh_review_claim_key(
        &self,
        binding: &EnrollmentBinding,
        key: &str,
    ) -> Result<(), Failure> {
        if self.working_review_hold_schema()?
            && !self
                .query(
                    "SELECT 1 FROM workflow_working_review_hold_proofs proof
             JOIN workflow_working_role_events resume USING (task_id, event_id)
             WHERE resume.task_id = ?1 AND resume.work_revision = ?2
               AND resume.request_id = ?3 AND proof.action = 'resume'",
                    &[json!(binding.task), json!(binding.revision), json!(key)],
                )?
                .is_empty()
        {
            return Err(key_conflict());
        }
        Ok(())
    }

    fn explicit_review_hold_source(
        &self,
        binding: &EnrollmentBinding,
        stage: &str,
        sequence: u64,
    ) -> Result<Option<Value>, Failure> {
        Ok(self.query(
            "SELECT proof.action, lease.event_id AS lease_event_id, lease.generation AS lease_generation,
                    lease.holder, lease.grant_id AS review_grant_id, claim.artifact_event_id, lease.active_until,
                    CASE proof.action WHEN 'request' THEN prior.event_id ELSE proof.hold_event_id END AS hold_event_id,
                    CASE WHEN proof.action IN ('ack', 'expire', 'force') THEN prior.event_id END AS resolution_event_id, proof.checkpoint_event_id
             FROM workflow_working_role_events prior
             LEFT JOIN workflow_working_review_hold_proofs proof USING (task_id, event_id)
             JOIN workflow_working_lease_fences lease ON lease.task_id = prior.task_id
                AND lease.event_id = COALESCE(proof.lease_event_id, prior.event_id)
                AND lease.role = ?5 AND lease.work_revision = prior.work_revision AND lease.digest = prior.digest
             JOIN workflow_working_role_events claim ON claim.task_id = lease.task_id AND claim.event_id = lease.event_id
                AND claim.transition = ?6
             WHERE prior.task_id = ?1 AND prior.digest = ?2 AND prior.work_revision = ?3
               AND prior.sequence = ?4 AND prior.to_state = ?7",
            &[json!(binding.task), json!(binding.digest), json!(binding.revision), json!(sequence - 1),
              json!(ROLE), json!(format!("{NS}claim-ontology-review-transition")), json!(stage)],
        )?.pop())
    }

    fn explicit_reviewer(
        &self,
        node: &StoredNode,
        source: &Value,
        grant_id: &str,
    ) -> Result<(), Failure> {
        if source["holder"] != self.req.principal
            || source["review_grant_id"] != grant_id
            || self
                .scoped_preview_review_grants(&node.path, false, Some(grant_id))?
                .is_empty()
        {
            return Err(Failure::forbidden());
        }
        Ok(())
    }

    fn explicit_hold_receipt(
        &self,
        mut receipt: Value,
        edge: Edge,
        source: &Value,
    ) -> Result<Value, Failure> {
        let proof = self.query(
            "SELECT checkpoint, checkpoint_event_id FROM workflow_working_review_hold_proofs WHERE event_id = ?1",
            &[receipt["event_id"].clone()],
        )?.pop().ok_or_else(Failure::internal)?;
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
        receipt["target_role"] = json!(ROLE);
        receipt["held_generation"] = source["lease_generation"].clone();
        Ok(receipt)
    }

    fn last_review_checkpoint(
        &self,
        binding: &EnrollmentBinding,
        artifact: &str,
        sequence: u64,
    ) -> Result<Value, Failure> {
        Ok(self
            .query(
                "SELECT proof.event_id FROM workflow_working_review_hold_proofs proof
             JOIN workflow_working_role_events recorded USING (task_id, event_id)
             WHERE proof.task_id = ?1 AND recorded.digest = ?2 AND recorded.work_revision = ?3
               AND proof.artifact_event_id = ?4 AND recorded.sequence < ?5 AND proof.action = 'ack'
             ORDER BY recorded.sequence DESC LIMIT 1",
                &[
                    json!(binding.task),
                    json!(binding.digest),
                    json!(binding.revision),
                    json!(artifact),
                    json!(sequence),
                ],
            )?
            .pop()
            .map_or(Value::Null, |row| row["event_id"].clone()))
    }

    pub(crate) fn apply_working_ontology_hold(
        &self,
        id: &str,
        action: &str,
    ) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        if !self.working_review_hold_schema()? {
            return Err(Failure::new(
                409,
                "working review hold requires its schema migration",
            ));
        }
        let node = self.preview_read_node(id)?;
        let input: Command = self.parse()?;
        let edge = Edge::from_action(action, &input.expected_state).ok_or_else(stale)?;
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
            .explicit_review_hold_source(&binding, &input.expected_state, input.expected_sequence)?
            .ok_or_else(stale)?;
        edge.validate(&input, &source)?;
        if edge.action == "ack" {
            self.explicit_reviewer(&node, &source, &input.grant_id)?;
        }
        let checkpoint =
            serde_json::to_value(&input.checkpoint).map_err(|_| Failure::internal())?;
        if let Some(receipt) = prior {
            return self.explicit_hold_receipt(receipt, edge, &source);
        }

        let now = u64::try_from(self.now_micros).map_err(|_| Failure::internal())?;
        let mut lease = self
            .working_claim_lease(id, ROLE)?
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
            Some(self.working_resume_lineage(
                ReviewHold::Ontology,
                &binding,
                &source,
                &input.grant_id,
            )?)
        };
        let event = WorkingEvent {
            name: edge.name,
            from: &input.expected_state,
            to: edge.to,
            role: if edge.action == "ack" {
                ROLE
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
            _ => self.last_review_checkpoint(
                &binding,
                &input.artifact_event_id,
                input.expected_sequence,
            )?,
        };
        self.query(
            "INSERT INTO workflow_working_review_hold_proofs
             (task_id, event_id, target_role, lease_event_id, artifact_event_id, action,
              hold_event_id, resolution_event_id, reason, checkpoint, checkpoint_event_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            &[
                json!(id),
                json!(self.req.event_id),
                json!(ROLE),
                json!(input.lease_event_id),
                json!(input.artifact_event_id),
                json!(edge.action),
                json!(input.hold_event_id),
                json!(input.resolution_event_id),
                json!(input.reason),
                json!(input.checkpoint.as_ref().map(|_| checkpoint.to_string())),
                checkpoint_event_id,
            ],
        )?;
        let receipt = self.record_working(&binding, &event, false)?;
        self.explicit_hold_receipt(receipt, edge, &source)
    }

    pub(super) fn add_explicit_ontology_hold_step(
        &self,
        node: &StoredNode,
        binding: &EnrollmentBinding,
        stage: &str,
        sequence: u64,
        transition: &str,
        step: &mut Value,
    ) -> Result<bool, Failure> {
        let action = match transition {
            REQUEST => "request",
            ACK => "ack",
            EXPIRE => "expire",
            FORCE => "force",
            RESUME_CONFIRMED | RESUME_UNCONFIRMED => "resume",
            _ => return Ok(false),
        };
        let Some(edge) = Edge::from_action(action, stage) else {
            return Ok(false);
        };
        if !self.working_review_hold_schema()? {
            return Ok(false);
        }
        let Some(source) = self.explicit_review_hold_source(binding, stage, sequence)? else {
            return Ok(false);
        };
        if !edge.matches_source(&source) {
            return Ok(false);
        }
        let now = u64::try_from(self.now_micros).map_err(|_| Failure::internal())?;
        let active_until = source["active_until"]
            .as_u64()
            .ok_or_else(Failure::internal)?;
        if (active_until > now) != edge.active {
            step["unavailable"] = json!(if edge.active {
                "lease_expired"
            } else {
                "lease_active"
            });
            return Ok(true);
        }
        let grant = if action == "ack" {
            let grant_id = source["review_grant_id"]
                .as_str()
                .ok_or_else(Failure::internal)?;
            match self.explicit_reviewer(node, &source, grant_id) {
                Ok(()) => Some(grant_id.to_owned()),
                Err(error) if error.status == 403 => None,
                Err(error) => return Err(error),
            }
        } else {
            let mut eligible = None;
            for row in self.query(
                "SELECT grant.id FROM workflow_hold_authority designation
                 JOIN grants grant ON grant.id = designation.grant_id
                 WHERE designation.task_id = ?1 AND grant.recipient = ?2 ORDER BY grant.id",
                &[json!(binding.task), json!(self.req.principal)],
            )? {
                let grant_id = row["id"].as_str().ok_or_else(Failure::internal)?;
                match self.hold_controller(node, grant_id).and_then(|_| {
                    self.working_resume_lineage(ReviewHold::Ontology, binding, &source, grant_id)
                }) {
                    Ok(_) => {
                        eligible = Some(grant_id.to_owned());
                        break;
                    }
                    Err(error) if matches!(error.status, 403 | 409) => {}
                    Err(error) => return Err(error),
                }
            }
            eligible
        };
        let Some(grant) = grant else {
            step["unavailable"] = json!(if action == "ack" {
                "current_reviewer_required"
            } else {
                "independent_hold_controller_required"
            });
            return Ok(true);
        };
        let mut values = Map::new();
        for key in [
            "hold_event_id",
            "resolution_event_id",
            "checkpoint_event_id",
            "lease_event_id",
            "lease_generation",
            "artifact_event_id",
        ] {
            if !source[key].is_null() {
                values.insert(key.to_owned(), source[key].clone());
            }
        }
        values.insert("grant_id".into(), json!(grant));
        values.insert("expected_sequence".into(), json!(sequence));
        values.insert(
            "route".into(),
            json!(format!(
                "/tasks/{}/workflow/working-review-hold/ontology/{action}",
                node.id
            )),
        );
        values.insert("unavailable".into(), Value::Null);
        step.as_object_mut()
            .ok_or_else(Failure::internal)?
            .extend(values);
        Ok(true)
    }
}
