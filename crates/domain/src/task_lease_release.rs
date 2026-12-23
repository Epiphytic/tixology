use serde::Deserialize;

use crate::{Failure, Operation, Value, forest::not_found, json, tasks::claim_id, validate_id};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Release {
    token: String,
    claim_id: String,
    generation: String,
    revision: i64,
    operation_id: String,
}

fn conflict() -> Failure {
    Failure::new(409, "lease release conflicts with the current claim")
}

fn digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Operation<'_> {
    fn lease_release_receipt(&self, id: &str, operation: &str) -> Result<Option<Value>, Failure> {
        Ok(self.query(
            "SELECT task_id AS task, owner, operation_id, claim_id, generation, revision, released_at
             FROM task_lease_releases WHERE task_id=?1 AND owner=?2 AND operation_id=?3",
            &[json!(id), json!(self.req.principal), json!(operation)],
        )?.pop().map(|mut receipt| {
            receipt["status"] = json!("released");
            receipt["project"] = json!(self.project);
            receipt
        }))
    }

    pub(super) fn read_lease_release(&self, id: &str, operation: &str) -> Result<Value, Failure> {
        validate_id(operation)?;
        self.lease_release_receipt(id, operation)?
            .ok_or_else(not_found)
    }

    pub(super) fn release_task_lease(&self, id: &str) -> Result<Value, Failure> {
        let input: Release = self.parse()?;
        validate_id(&input.operation_id)?;
        if input.revision <= 0 || !digest(&input.claim_id) || !digest(&input.generation) {
            return Err(Failure::bad_request("invalid lease release binding"));
        }
        if claim_id(&input.token) != input.claim_id {
            return Err(conflict());
        }
        if let Some(receipt) = self.lease_release_receipt(id, &input.operation_id)? {
            return if receipt["claim_id"] == input.claim_id
                && receipt["generation"] == input.generation
                && receipt["revision"] == input.revision
            {
                Ok(receipt)
            } else {
                Err(conflict())
            };
        }
        self.check_handoff_lease(id, &input.claim_id, &input.generation, Some(&input.token))?;
        if self.workflow_pin(id)?.is_some() {
            return Err(Failure::new(409, "workflow controls lease release"));
        }
        if self.effective_work_revision(id)? != Some(input.revision) {
            return Err(conflict());
        }
        self.legacy_review_for_detachment(
            &self.load_node(id)?,
            &input.claim_id,
            &input.generation,
            input.revision,
            None,
        )?;
        self.consume_event()?;
        let deleted = self.query(
            "DELETE FROM task_leases WHERE task_id=?1 AND owner=?2 AND token=?3
               AND generation=?4 AND expires_at>?5
               AND EXISTS (SELECT 1 FROM nodes WHERE id=?1 AND task_open=1)
               AND EXISTS (SELECT 1 FROM task_work_state WHERE task_id=?1 AND effective_revision=?6)
             RETURNING task_id",
            &[
                json!(id),
                json!(self.req.principal),
                json!(input.token),
                json!(input.generation),
                json!(self.req.now),
                json!(input.revision),
            ],
        )?;
        if deleted.len() != 1 {
            return Err(conflict());
        }
        self.query(
            "INSERT INTO task_lease_releases(task_id,owner,operation_id,claim_id,generation,revision,released_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7)",
            &[json!(id), json!(self.req.principal), json!(input.operation_id), json!(input.claim_id),
              json!(input.generation), json!(input.revision), json!(self.req.now)],
        )?;
        self.read_lease_release(id, &input.operation_id)
    }
}
