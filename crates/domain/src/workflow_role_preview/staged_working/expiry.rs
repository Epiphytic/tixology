use serde::Deserialize;
use serde_json::{Value, json};
use tixology_workflow::{Evidence, Facts};

use crate::{Failure, Operation, workflow_events::digest_json};

use super::{EVENT_FIELDS, NS, WorkingEvent, stale};

const EXPIRY_ACTOR: &str = "system:staged-working-role-expiry";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Expiry {
    workflow_digest: String,
    expected_revision: i64,
    expected_state: String,
    expected_sequence: u64,
    lease_generation: i64,
    lease_event_id: String,
}

impl Operation<'_> {
    fn working_expiry_receipt(&self, task: &str, id: &str) -> Result<Option<Value>, Failure> {
        Ok(self
            .query(
                &format!(
                    "SELECT {EVENT_FIELDS}, hold.trigger_actor, hold.trigger_event_id FROM workflow_working_role_events event
             JOIN workflow_working_role_leases lease ON lease.task_id = event.task_id
                AND lease.role = event.lease_role AND lease.generation = event.lease_generation
             JOIN workflow_working_unconfirmed_holds hold ON hold.task_id = event.task_id AND hold.event_id = event.event_id
             WHERE event.task_id = ?1 AND event.event_id = ?2 AND event.actor = ?3"
                ),
                &[json!(task), json!(id), json!(EXPIRY_ACTOR)],
            )?
            .pop())
    }

    pub(crate) fn expire_working_role_lease(&self, id: &str) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        self.require_project_administrator()?;
        let node = self.preview_read_node(id)?;
        let input: Expiry = self.parse()?;
        let stage = input.expected_state.strip_prefix(NS).ok_or_else(stale)?;
        let (role, destination) = match stage {
            "in-progress" => ("builder", "builder-hold-unconfirmed"),
            "ontology-in-review" => ("ontology-reviewer", "ontology-in-review-hold-unconfirmed"),
            "technical-in-review" => ("technical-reviewer", "technical-in-review-hold-unconfirmed"),
            "integrating" => ("integrator", "integrating-hold-unconfirmed"),
            _ => return Err(stale()),
        };
        let event_id = digest_json(
            b"tixology-working-role-expiry-v1\0",
            &json!([
                id,
                input.workflow_digest,
                input.expected_revision,
                input.expected_state,
                input.expected_sequence,
                input.lease_generation,
                input.lease_event_id,
            ]),
        );
        let binding = self.working_binding(
            &node,
            &input.workflow_digest,
            input.expected_revision,
            &event_id,
        )?;
        if let Some(event) = self.working_expiry_receipt(id, &event_id)? {
            return Ok(event);
        }
        let role = format!("{NS}{role}");
        let lease = self
            .working_lease(id, &role)?
            .filter(|lease| {
                lease.generation == input.lease_generation && lease.event_id == input.lease_event_id
            })
            .ok_or_else(stale)?;
        let now = u64::try_from(self.now_micros).map_err(|_| Failure::internal())?;
        if lease.effective_expires_at > now {
            return Err(stale());
        }
        let row = self.query(
            "SELECT lease.grant_id FROM workflow_working_role_leases lease
             JOIN workflow_working_role_events latest ON latest.task_id = lease.task_id
                AND latest.sequence = (SELECT MAX(sequence) FROM workflow_working_role_events WHERE task_id = lease.task_id)
             WHERE lease.task_id = ?1 AND lease.event_id = ?2 AND lease.work_revision = ?3
               AND latest.to_state = ?4 AND latest.lease_role = lease.role AND latest.lease_generation = lease.generation",
            &[json!(id), json!(lease.event_id), json!(binding.revision), json!(input.expected_state)],
        )?.pop().ok_or_else(stale)?;
        let grant = row["grant_id"].as_str().ok_or_else(Failure::internal)?;
        let to = format!("{NS}{destination}");
        let name = format!("{stage}-expire-working-role");
        let event = WorkingEvent {
            name: &name,
            from: &input.expected_state,
            to: &to,
            role: &role,
            lease_generation: Some(lease.generation),
            artifact_event_id: None,
            authority_lineage: None,
            sequence: input.expected_sequence,
            request_id: &event_id,
            grant,
        };
        self.select_working(
            &binding,
            &event,
            Some(&lease),
            &[Evidence::ResolvedHold],
            Facts::new(true, true, false),
        )?;
        self.query(
            "INSERT INTO workflow_working_unconfirmed_holds
             (task_id, event_id, role, generation, lease_event_id, work_revision, from_state, trigger_actor, trigger_event_id, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            &[json!(id), json!(event_id), json!(role), json!(lease.generation), json!(lease.event_id),
              json!(binding.revision), json!(input.expected_state), json!(self.req.principal),
              json!(self.req.event_id), json!(self.now_micros)],
        )?;
        self.persist_working(&binding, &event, EXPIRY_ACTOR, &event_id, &event_id)?;
        self.working_expiry_receipt(id, &event_id)?
            .ok_or_else(Failure::internal)
    }
}
