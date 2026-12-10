use serde::Deserialize;
use serde_json::{Value, json};
use tixology_workflow::{Evidence, Facts};

use crate::{
    Failure, Operation,
    forest::StoredNode,
    validate_id,
    workflow_enrollment::EnrollmentBinding,
    workflow_integration_preview::{independent_of, stored_lineage},
};

use super::{NS, WorkingEvent, stale};

pub(super) const RESUME_NAME: &str = "ontology-in-review-hold-resume-unconfirmed";
pub(super) const HELD_STAGE: &str = "ontology-in-review-hold-unconfirmed";
const READY: &str = "https://tixology.dev/workflows/reviewed-build#ontology-ready";
const MAX_SAFE_SEQUENCE: u64 = (1 << 53) - 1;
const CONTROLLER: &str = "https://tixology.dev/workflows/reviewed-build#hold-controller";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Resume {
    workflow_digest: String,
    expected_revision: i64,
    expected_state: String,
    expected_sequence: u64,
    hold_event_id: String,
    lease_generation: i64,
    artifact_event_id: String,
    hold_grant_id: String,
    idempotency_key: String,
}

impl Operation<'_> {
    pub(crate) fn working_ontology_resume_schema(&self) -> Result<bool, Failure> {
        Ok(!self.query(
            "SELECT 1 FROM sqlite_schema WHERE type = 'trigger' AND name = 'workflow_working_ontology_resume_guard'",
            &[],
        )?.is_empty())
    }

    fn ontology_expiry(
        &self,
        binding: &EnrollmentBinding,
        sequence: u64,
    ) -> Result<Option<Value>, Failure> {
        Ok(self
            .query(
                "SELECT * FROM workflow_working_ontology_expiries
             WHERE task_id = ?1 AND digest = ?2 AND work_revision = ?3 AND sequence = ?4",
                &[
                    json!(binding.task),
                    json!(binding.digest),
                    json!(binding.revision),
                    json!(sequence),
                ],
            )?
            .pop())
    }

    fn working_resume_lineage(
        &self,
        binding: &EnrollmentBinding,
        expiry: &Value,
        grant_id: &str,
    ) -> Result<Value, Failure> {
        let field = |key| expiry[key].as_str().ok_or_else(Failure::internal);
        let artifact = self
            .working_artifact(binding, None, true)?
            .ok_or_else(stale)?;
        if artifact["event_id"] != expiry["artifact_event_id"] {
            return Err(stale());
        }
        let pin = self.workflow_pin(&binding.task)?.ok_or_else(stale)?;
        let dispatch = self.query(
            "SELECT actor, authority_lineage FROM workflow_working_role_events
             WHERE task_id = ?1 AND work_revision = ?2 AND artifact_event_id = ?3 AND transition = ?4
             ORDER BY sequence DESC LIMIT 1",
            &[json!(binding.task), json!(binding.revision), expiry["artifact_event_id"].clone(),
              json!(format!("{NS}dispatch-artifact-transition"))],
        )?.pop().ok_or_else(stale)?;

        let intake = self
            .query(
                "SELECT actor, authority_lineage FROM workflow_transition_receipts
             WHERE task_id = ?1 AND digest = ?2 AND work_revision = ?3 AND transition = ?4",
                &[
                    json!(binding.task),
                    json!(binding.digest),
                    json!(binding.revision),
                    json!(crate::workflow_registry::PHASE_INTAKE),
                ],
            )?
            .pop()
            .ok_or_else(stale)?;

        let actor = &self.req.principal;
        let lineage = self.claim_lineage(grant_id)?;
        independent_of(
            actor,
            &lineage,
            field("holder")?,
            Some(self.claim_lineage(field("review_grant_id")?)?),
        )?;
        for (prior, field, snapshot) in [
            (&artifact, "actor", Some("authority_lineage")),
            (&artifact, "acceptance_actor", None),
            (&pin, "enrollment_issuer", None),
            (&dispatch, "actor", Some("authority_lineage")),
            (&intake, "actor", Some("authority_lineage")),
        ] {
            independent_of(
                actor,
                &lineage,
                prior[field].as_str().ok_or_else(Failure::internal)?,
                snapshot.map(|key| stored_lineage(prior, key)).transpose()?,
            )?;
        }
        Ok(lineage)
    }

    fn working_resume_receipt(mut receipt: Value, expiry: &Value) -> Value {
        receipt["hold_event_id"] = expiry["hold_event_id"].clone();
        receipt["resume_role"] = expiry["resume_role"].clone();
        receipt["fenced_generation"] = expiry["lease_generation"].clone();
        receipt
    }

    pub(crate) fn resume_working_ontology(&self, id: &str) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        if !self.working_ontology_resume_schema()? {
            return Err(Failure::new(
                409,
                "working hold resume requires its schema migration",
            ));
        }
        let node = self.preview_read_node(id)?;
        let input: Resume = self.parse()?;
        if input.expected_state != format!("{NS}{HELD_STAGE}")
            || !(1..=MAX_SAFE_SEQUENCE).contains(&input.expected_sequence)
        {
            return Err(stale());
        }
        validate_id(&input.hold_grant_id)?;
        let binding = self.working_binding(
            &node,
            &input.workflow_digest,
            input.expected_revision,
            &input.idempotency_key,
        )?;
        self.hold_controller(&node, &input.hold_grant_id)?;
        let prior = self.working_receipt(id, &input.idempotency_key, false, RESUME_NAME)?;
        let sequence = input.expected_sequence - 1;
        let expiry = self
            .ontology_expiry(&binding, sequence)?
            .filter(|row| {
                row["hold_event_id"] == input.hold_event_id
                    && row["lease_generation"] == input.lease_generation
                    && row["artifact_event_id"] == input.artifact_event_id
            })
            .ok_or_else(stale)?;
        if let Some(prior) = prior {
            return Ok(Self::working_resume_receipt(prior, &expiry));
        }
        let lease = self
            .working_lease(
                id,
                expiry["resume_role"]
                    .as_str()
                    .ok_or_else(Failure::internal)?,
            )?
            .filter(|lease| {
                lease.generation == input.lease_generation
                    && expiry["lease_event_id"] == lease.event_id
            })
            .ok_or_else(stale)?;
        let lineage = self.working_resume_lineage(&binding, &expiry, &input.hold_grant_id)?;
        let event = WorkingEvent {
            name: RESUME_NAME,
            from: &input.expected_state,
            to: READY,
            role: CONTROLLER,
            lease_generation: None,
            artifact_event_id: Some(&input.artifact_event_id),
            authority_lineage: Some(&lineage),
            sequence: input.expected_sequence,
            request_id: &input.idempotency_key,
            grant: &input.hold_grant_id,
        };
        self.select_working(
            &binding,
            &event,
            Some(&lease),
            &[Evidence::ResolvedHold],
            Facts {
                independent_hold_controller: true,
                ..Facts::new(true, true, false)
            },
        )?;
        let receipt = self.record_working(&binding, &event, false)?;
        Ok(Self::working_resume_receipt(receipt, &expiry))
    }

    pub(super) fn working_resume_step_witness(
        &self,
        node: &StoredNode,
        binding: &EnrollmentBinding,
        sequence: u64,
    ) -> Result<Option<serde_json::Map<String, Value>>, Failure> {
        let Some(expiry) = self.ontology_expiry(binding, sequence - 1)? else {
            return Ok(None);
        };
        for grant in self.query(
            "SELECT grant.id FROM workflow_hold_authority designation
             JOIN grants grant ON grant.id = designation.grant_id
             WHERE designation.task_id = ?1 AND grant.recipient = ?2 ORDER BY grant.id",
            &[json!(binding.task), json!(self.req.principal)],
        )? {
            let grant_id = grant["id"].as_str().ok_or_else(Failure::internal)?;
            match self
                .hold_controller(node, grant_id)
                .and_then(|_| self.working_resume_lineage(binding, &expiry, grant_id))
            {
                Ok(_) => {
                    let mut witness = serde_json::Map::new();
                    witness.insert("grant_id".into(), json!(grant_id));
                    for field in [
                        "hold_event_id",
                        "lease_generation",
                        "resume_role",
                        "artifact_event_id",
                    ] {
                        witness.insert(field.into(), expiry[field].clone());
                    }
                    return Ok(Some(witness));
                }
                Err(error) if matches!(error.status, 403 | 409) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(None)
    }
}
