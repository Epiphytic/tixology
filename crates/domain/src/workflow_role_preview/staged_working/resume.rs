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
pub(super) const TECHNICAL_RESUME_NAME: &str = "technical-in-review-hold-resume-unconfirmed";
pub(super) const TECHNICAL_HELD_STAGE: &str = "technical-in-review-hold-unconfirmed";
const MAX_SAFE_SEQUENCE: u64 = (1 << 53) - 1;
const CONTROLLER: &str = "https://tixology.dev/workflows/reviewed-build#hold-controller";

#[derive(Clone, Copy)]
pub(super) enum ReviewHold {
    Ontology,
    Technical,
}

impl ReviewHold {
    fn from_state(state: &str) -> Option<Self> {
        match state.strip_prefix(NS)? {
            HELD_STAGE => Some(Self::Ontology),
            TECHNICAL_HELD_STAGE => Some(Self::Technical),
            _ => None,
        }
    }

    pub(super) fn from_transition(name: &str) -> Option<Self> {
        match name {
            RESUME_NAME => Some(Self::Ontology),
            TECHNICAL_RESUME_NAME => Some(Self::Technical),
            _ => None,
        }
    }

    fn transition(self) -> &'static str {
        match self {
            Self::Ontology => RESUME_NAME,
            Self::Technical => TECHNICAL_RESUME_NAME,
        }
    }

    fn ready(self) -> &'static str {
        match self {
            Self::Ontology => "https://tixology.dev/workflows/reviewed-build#ontology-ready",
            Self::Technical => {
                "https://tixology.dev/workflows/reviewed-build#technical-review-ready"
            }
        }
    }

    fn expiry_view(self) -> &'static str {
        match self {
            Self::Ontology => "workflow_working_ontology_expiries",
            Self::Technical => "workflow_working_technical_expiries",
        }
    }
}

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

    pub(super) fn working_technical_resume_schema(&self) -> Result<bool, Failure> {
        Ok(!self.query(
            "SELECT 1 FROM sqlite_schema WHERE type = 'trigger' AND name = 'workflow_working_technical_resume_guard'",
            &[],
        )?.is_empty())
    }

    fn review_expiry(
        &self,
        stage: ReviewHold,
        binding: &EnrollmentBinding,
        sequence: u64,
    ) -> Result<Option<Value>, Failure> {
        Ok(self
            .query(
                &format!(
                    "SELECT * FROM {}
             WHERE task_id = ?1 AND digest = ?2 AND work_revision = ?3 AND sequence = ?4",
                    stage.expiry_view()
                ),
                &[
                    json!(binding.task),
                    json!(binding.digest),
                    json!(binding.revision),
                    json!(sequence),
                ],
            )?
            .pop())
    }

    pub(super) fn working_resume_lineage(
        &self,
        stage: ReviewHold,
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
                    json!(super::working_intake_transition(binding)?),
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
        if matches!(stage, ReviewHold::Technical) {
            independent_of(
                actor,
                &lineage,
                field("ontology_actor")?,
                Some(stored_lineage(expiry, "ontology_lineage")?),
            )?;
        }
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

    fn working_resume_receipt(stage: ReviewHold, mut receipt: Value, expiry: &Value) -> Value {
        receipt["hold_event_id"] = expiry["hold_event_id"].clone();
        receipt["resume_role"] = expiry["resume_role"].clone();
        receipt["fenced_generation"] = expiry["lease_generation"].clone();
        if matches!(stage, ReviewHold::Technical) {
            receipt["ontology_event_id"] = expiry["ontology_event_id"].clone();
        }
        receipt
    }

    pub(crate) fn resume_working_review(&self, id: &str) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        let node = self.preview_read_node(id)?;
        let input: Resume = self.parse()?;
        let stage = ReviewHold::from_state(&input.expected_state).ok_or_else(stale)?;
        let supported = match stage {
            ReviewHold::Ontology => self.working_ontology_resume_schema()?,
            ReviewHold::Technical => self.working_technical_resume_schema()?,
        };
        if !supported {
            return Err(Failure::new(
                409,
                "working hold resume requires its schema migration",
            ));
        }
        if !(1..=MAX_SAFE_SEQUENCE).contains(&input.expected_sequence) {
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
        let prior = self.working_receipt(id, &input.idempotency_key, false, stage.transition())?;
        let sequence = input.expected_sequence - 1;
        let expiry = self
            .review_expiry(stage, &binding, sequence)?
            .filter(|row| {
                row["hold_event_id"] == input.hold_event_id
                    && row["lease_generation"] == input.lease_generation
                    && row["artifact_event_id"] == input.artifact_event_id
            })
            .ok_or_else(stale)?;
        if let Some(prior) = prior {
            return Ok(Self::working_resume_receipt(stage, prior, &expiry));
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
        let lineage =
            self.working_resume_lineage(stage, &binding, &expiry, &input.hold_grant_id)?;
        let event = WorkingEvent {
            name: stage.transition(),
            from: &input.expected_state,
            to: stage.ready(),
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
        Ok(Self::working_resume_receipt(stage, receipt, &expiry))
    }

    pub(super) fn working_resume_step_witness(
        &self,
        node: &StoredNode,
        stage: ReviewHold,
        binding: &EnrollmentBinding,
        sequence: u64,
    ) -> Result<Option<serde_json::Map<String, Value>>, Failure> {
        let Some(expiry) = self.review_expiry(stage, binding, sequence - 1)? else {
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
                .and_then(|_| self.working_resume_lineage(stage, binding, &expiry, grant_id))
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
                    if matches!(stage, ReviewHold::Technical) {
                        witness.insert(
                            "ontology_event_id".into(),
                            expiry["ontology_event_id"].clone(),
                        );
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
