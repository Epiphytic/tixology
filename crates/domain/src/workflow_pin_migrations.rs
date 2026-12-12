use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_workflow::Package;

use crate::{
    Failure, Operation, validate_id, workflow_artifacts::valid_sha256, workflow_events::ENROLLMENT,
    workflow_registry::qualified_family,
};

const RECEIPTS: &str = "SELECT migration.task_id, migration.workflow_id, migration.old_digest,
    migration.new_digest, migration.state, migration.work_revision, migration.activation_generation,
    migration.generation, migration.actor, migration.event_id, migration.recorded_at,
    migration.source_transition, source.event_id AS source_event_id, source.digest AS source_workflow_digest
    FROM workflow_pin_migrations migration
    LEFT JOIN workflow_transition_receipts source
      ON source.task_id = migration.task_id AND source.transition = migration.source_transition
    WHERE migration.task_id = ?1";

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
        self.pin_migration_receipts(id, None)
    }

    fn pin_migration_receipts(
        &self,
        id: &str,
        generation: Option<i64>,
    ) -> Result<Vec<Value>, Failure> {
        let (filter, args) = match generation {
            Some(generation) => (
                "AND migration.generation = ?2",
                vec![json!(id), json!(generation)],
            ),
            None => ("ORDER BY migration.generation", vec![json!(id)]),
        };
        let mut receipts = self.query(&format!("{RECEIPTS} {filter}"), &args)?;
        for receipt in &mut receipts {
            if receipt["source_transition"].is_null() {
                let fields = receipt.as_object_mut().ok_or_else(Failure::internal)?;
                for field in [
                    "source_transition",
                    "source_event_id",
                    "source_workflow_digest",
                ] {
                    fields.remove(field);
                }
            }
        }
        Ok(receipts)
    }

    fn pin_migration_receipt(&self, id: &str, generation: i64) -> Result<Value, Failure> {
        self.pin_migration_receipts(id, Some(generation))?
            .pop()
            .ok_or_else(Failure::internal)
    }

    pub(super) fn workflow_intake_receipt(
        &self,
        id: &str,
        digest: &str,
        revision: i64,
        package: &Package,
    ) -> Result<Option<Value>, Failure> {
        let transition = if let Some(family) = qualified_family(package) {
            family.intake_transition()
        } else {
            #[cfg(feature = "workflow-role-preview")]
            if let Some(profile) = self.qualified_staged_profile(digest)? {
                profile.intake_transition()
            } else {
                return Ok(None);
            }
            #[cfg(not(feature = "workflow-role-preview"))]
            return Ok(None);
        };
        Ok(self.query(
            "SELECT source.transition, source.actor, source.event_id, source.authority_lineage,
                    source.digest, source.evidence_digest, bridge.generation AS migration_generation,
                    bridge.event_id AS migration_event_id
             FROM task_workflow_pins pin
             JOIN workflow_transition_receipts source ON source.task_id = pin.task_id
             LEFT JOIN workflow_pin_migrations bridge
               ON bridge.task_id = pin.task_id AND bridge.generation = pin.migration_generation
              AND bridge.new_digest = pin.digest AND bridge.source_transition = source.transition
              AND bridge.state = source.to_state AND bridge.work_revision = source.work_revision
             WHERE pin.task_id = ?1 AND pin.digest = ?2 AND source.work_revision = ?3
               AND source.transition = ?4 AND source.from_state = ?5 AND source.to_state = ?6
               AND (source.digest = pin.digest OR bridge.generation IS NOT NULL)",
            &[
                json!(id), json!(digest), json!(revision), json!(transition),
                json!(package.initial()), json!(ENROLLMENT),
            ],
        )?.pop())
    }

    pub(super) fn migrate_workflow_pin(&self, id: &str) -> Result<Value, Failure> {
        self.require_project_administrator()?;
        if self.requires_managed_workflow_qualification()? {
            self.require_signed_workflow_administration()?;
        }
        validate_id(id)?;
        let input: Migration = self.parse()?;
        validate_id(&input.idempotency_key)?;

        // The host authenticated these exact request bytes and the route.
        let request_digest = format!("{:x}", Sha256::digest(&self.req.body));
        if let Some(prior) = self
            .query(
                "SELECT task_id, generation, request_digest FROM workflow_pin_migrations
                 WHERE actor = ?1 AND idempotency_key = ?2",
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
            let generation = prior["generation"].as_i64().ok_or_else(Failure::internal)?;
            return self.pin_migration_receipt(id, generation);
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
                    COALESCE(work.effective_revision, node.version) AS work_revision,
                    (SELECT COUNT(*) FROM workflow_transition_receipts WHERE task_id = pin.task_id)
                        AS receipt_count
             FROM task_workflow_pins pin JOIN nodes node ON node.id = pin.task_id
             LEFT JOIN task_work_state work ON work.task_id = pin.task_id
             WHERE pin.task_id = ?1 AND work.pending_revision IS NULL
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

        #[cfg(feature = "workflow-role-preview")]
        if [
            input.expected_workflow_digest.as_str(),
            input.target_workflow_digest.as_str(),
        ]
        .into_iter()
        .any(|digest| crate::workflow_registry::role_preview_family(digest).is_some())
        {
            return Err(Failure::new(
                409,
                "preview workflow pins do not support migration",
            ));
        }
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
        self.require_qualified_managed_workflow(&input.target_workflow_digest)?;
        let new = self.pinned_workflow_package(&input.target_workflow_digest)?;
        if qualified_family(&old).is_none()
            || qualified_family(&new).is_none()
            || old.id() != new.id()
            || old.contract_digest() != new.contract_digest()
            || old.initial() != new.initial()
            || input.expected_state != input.target_state
        {
            return Err(Failure::new(
                409,
                "migration requires identical approved workflow contracts and state",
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

        let source_transition =
            if input.expected_state == old.initial() && pin["receipt_count"] == 0 {
                Value::Null
            } else if input.expected_state == ENROLLMENT && pin["receipt_count"] == 1 {
                self.workflow_intake_receipt(
                    id,
                    &input.expected_workflow_digest,
                    input.expected_work_revision,
                    &old,
                )?
                .ok_or_else(|| {
                    Failure::new(409, "migration requires an exact completed intake review")
                })?["transition"]
                    .clone()
            } else {
                return Err(Failure::new(
                    409,
                    "workflow state or receipts do not allow migration",
                ));
            };

        let generation = input
            .expected_migration_generation
            .checked_add(1)
            .ok_or_else(|| Failure::new(409, "migration generation is exhausted"))?;
        // The insert applies the pin update in the same SQL statement.
        self.query(
            "INSERT INTO workflow_pin_migrations
             (task_id, generation, workflow_id, old_digest, new_digest, state, work_revision,
              activation_generation, actor, event_id, idempotency_key, request_digest, recorded_at,
              source_transition)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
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
                source_transition,
            ],
        )?;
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
        self.pin_migration_receipt(id, generation)
    }
}
