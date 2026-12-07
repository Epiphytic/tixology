use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    Failure, Operation, validate_id, workflow_artifacts::valid_sha256,
    workflow_registry::qualified_family,
};

const RECEIPT: &str = "task_id, workflow_id, old_digest, new_digest, state, work_revision,
                       activation_generation, generation, actor, event_id, recorded_at";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Migration {
    expected_workflow_digest: String,
    expected_work_revision: i64,
    expected_state: String,
    expected_migration_generation: i64,
    expected_activation_generation: i64,
    target_workflow_digest: String,
    target_state: String,
    idempotency_key: String,
}

impl Operation<'_> {
    pub(super) fn workflow_pin_migrations(&self, id: &str) -> Result<Vec<Value>, Failure> {
        self.query(
            &format!("SELECT {RECEIPT} FROM workflow_pin_migrations WHERE task_id = ?1 ORDER BY generation"),
            &[json!(id)],
        )
    }

    pub(super) fn migrate_workflow_pin(&self, id: &str) -> Result<Value, Failure> {
        self.require_project_administrator()?;
        validate_id(id)?;
        let input: Migration = self.parse()?;
        validate_id(&input.idempotency_key)?;

        // The host authenticated these exact request bytes and the route.
        let request_digest = format!("{:x}", Sha256::digest(&self.req.body));
        if let Some(mut prior) = self
            .query(
                &format!(
                    "SELECT {RECEIPT}, request_digest FROM workflow_pin_migrations
                     WHERE actor = ?1 AND idempotency_key = ?2"
                ),
                &[json!(self.req.principal), json!(input.idempotency_key)],
            )?
            .pop()
        {
            if prior["task_id"] != id || prior["request_digest"] != request_digest {
                return Err(Failure::new(
                    409,
                    "migration operation key was used for different input",
                ));
            }
            prior
                .as_object_mut()
                .ok_or_else(Failure::internal)?
                .remove("request_digest");
            return Ok(prior);
        }

        if !valid_sha256(&input.expected_workflow_digest)
            || !valid_sha256(&input.target_workflow_digest)
            || input.expected_work_revision < 0
            || input.expected_migration_generation < 0
            || input.expected_activation_generation < 0
            || input.expected_state.is_empty()
            || input.target_state.is_empty()
        {
            return Err(Failure::bad_request("invalid workflow pin migration"));
        }

        let Some(pin) = self
            .query(
                "SELECT pin.digest, pin.state, pin.migration_generation,
                    COALESCE(work.effective_revision, node.version) AS work_revision
             FROM task_workflow_pins pin JOIN nodes node ON node.id = pin.task_id
             LEFT JOIN task_work_state work ON work.task_id = pin.task_id
             WHERE pin.task_id = ?1 AND work.pending_revision IS NULL
               AND NOT EXISTS (SELECT 1 FROM workflow_transition_receipts WHERE task_id = ?1)
               AND NOT EXISTS (SELECT 1 FROM workflow_enrollment_grants WHERE task_id = ?1)",
                &[json!(id)],
            )?
            .pop()
        else {
            return Err(Failure::new(
                409,
                "workflow pin is missing or has work in progress",
            ));
        };
        if pin["digest"] != input.expected_workflow_digest
            || pin["state"] != input.expected_state
            || pin["migration_generation"] != input.expected_migration_generation
            || pin["work_revision"] != input.expected_work_revision
        {
            return Err(Failure::new(409, "workflow pin or work revision is stale"));
        }
        self.load_workflow_intake(id)?;

        let old = self.pinned_workflow_package(&input.expected_workflow_digest)?;
        let activation = self.current_workflow_activation(old.id())?;
        if !activation.is_some_and(|row| {
            row["generation"] == input.expected_activation_generation
                && row["digest"] == input.target_workflow_digest
        }) {
            return Err(Failure::new(
                409,
                "target workflow activation is stale or missing",
            ));
        }
        let new = self.pinned_workflow_package(&input.target_workflow_digest)?;
        if qualified_family(&old).is_none()
            || qualified_family(&new).is_none()
            || old.id() != new.id()
            || old.contract_digest() != new.contract_digest()
            || input.expected_state != old.initial()
            || input.target_state != new.initial()
            || input.expected_state != input.target_state
        {
            return Err(Failure::new(
                409,
                "migration requires identical approved initial states and contracts",
            ));
        }
        if input.expected_workflow_digest == input.target_workflow_digest
            || !self.query(
                "SELECT 1 AS prior FROM workflow_pin_migrations WHERE task_id = ?1 AND old_digest = ?2 LIMIT 1",
                &[json!(id), json!(input.target_workflow_digest)],
            )?.is_empty()
        {
            return Err(Failure::new(409, "target workflow digest was already pinned"));
        }

        let generation = input
            .expected_migration_generation
            .checked_add(1)
            .ok_or_else(|| Failure::new(409, "migration generation is exhausted"))?;
        // The insert applies the pin update in the same SQL statement.
        let receipt = self.query(
            &format!(
                "INSERT INTO workflow_pin_migrations
                 (task_id, generation, workflow_id, old_digest, new_digest, state, work_revision,
                  activation_generation, actor, event_id, idempotency_key, request_digest, recorded_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
                 RETURNING {RECEIPT}"
            ),
            &[
                json!(id),
                json!(generation),
                json!(old.id()),
                json!(input.expected_workflow_digest),
                json!(input.target_workflow_digest),
                json!(input.target_state),
                json!(input.expected_work_revision),
                json!(input.expected_activation_generation),
                json!(self.req.principal),
                json!(self.req.event_id),
                json!(input.idempotency_key),
                json!(request_digest),
                json!(self.now_micros),
            ],
        )?.pop().ok_or_else(Failure::internal)?;
        if self
            .query(
                "SELECT 1 AS migrated FROM task_workflow_pins
             WHERE task_id = ?1 AND digest = ?2 AND state = ?3 AND migration_generation = ?4",
                &[
                    json!(id),
                    json!(input.target_workflow_digest),
                    json!(input.target_state),
                    json!(generation),
                ],
            )?
            .is_empty()
        {
            return Err(Failure::internal());
        }
        Ok(receipt)
    }
}
