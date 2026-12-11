use serde_json::{Map, Value, json};

use crate::{Failure, Operation, forest::StoredNode, workflow_enrollment::EnrollmentBinding};

use super::{Edge, STAGES};

impl Operation<'_> {
    pub(in super::super) fn add_explicit_review_hold_step(
        &self,
        node: &StoredNode,
        binding: &EnrollmentBinding,
        state: &str,
        sequence: u64,
        transition: &str,
        step: &mut Value,
    ) -> Result<bool, Failure> {
        let Some((stage, action)) = STAGES
            .iter()
            .find_map(|stage| stage.action(transition).map(|action| (*stage, action)))
        else {
            return Ok(false);
        };
        let Some(edge) = Edge::from_action(stage, action, state) else {
            return Ok(false);
        };
        if !self.working_review_hold_schema(stage)? {
            return Ok(false);
        }
        let Some(source) = self.explicit_review_hold_source(binding, stage, state, sequence)?
        else {
            return Ok(false);
        };
        if !edge.matches_source(&source)
            || (stage.technical() && source["ontology_is_current"] != 1)
        {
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
            match self.explicit_reviewer(node, stage, &source, grant_id) {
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
                    self.working_resume_lineage(stage.hold, binding, &source, grant_id)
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
            "ontology_event_id",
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
                "/tasks/{}/workflow/working-review-hold/{}/{action}",
                node.id, stage.segment
            )),
        );
        values.insert("unavailable".into(), Value::Null);
        step.as_object_mut()
            .ok_or_else(Failure::internal)?
            .extend(values);
        Ok(true)
    }
}
