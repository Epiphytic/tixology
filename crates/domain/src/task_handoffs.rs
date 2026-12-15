use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{Failure, Operation, phase_acceptance::validate_revision, tasks::MAX_SAFE_INTEGER};

const MAX_HANDOFF_BYTES: usize = 16_384;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Progress {
    expected_sequence: i64,
    completed: Vec<String>,
    remaining: Vec<String>,
    next_action: String,
    failed_attempts: Vec<String>,
    blockers: Vec<String>,
    verification: Vec<VerificationReport>,
    state: WorkingState,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct VerificationReport {
    result: String,
    evidence: Vec<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WorkingState {
    branch: Option<String>,
    worktree: Option<String>,
    commit: Option<String>,
    pr: Option<String>,
    dirty: Option<bool>,
}

impl Operation<'_> {
    pub(super) fn attach_latest_handoff(
        &self,
        id: &str,
        excluded_generation: Option<&str>,
        reply: &mut Value,
    ) -> Result<(), Failure> {
        if let Some(row) = self
            .query(
                "SELECT record FROM task_progress_handoffs WHERE task_id = ?1
                  AND (?2 IS NULL OR generation <> ?2) ORDER BY sequence DESC LIMIT 1",
                &[json!(id), json!(excluded_generation)],
            )?
            .pop()
        {
            reply["handoff"] = parse_record(&row)?;
        }
        Ok(())
    }

    pub(super) fn checkpoint_replay(
        &self,
        id: &str,
        generation: &str,
        operation: &str,
        digest: &str,
    ) -> Result<Option<Value>, Failure> {
        let Some(row) = self
            .query(
                "SELECT actor, checkpoint_digest, record FROM task_progress_handoffs
             WHERE task_id = ?1 AND generation = ?2 AND operation_id = ?3",
                &[json!(id), json!(generation), json!(operation)],
            )?
            .pop()
        else {
            return Ok(None);
        };
        if row["actor"] != self.req.principal || row["checkpoint_digest"] != digest {
            return Err(Failure::new(409, "handoff operation ID already used"));
        }
        Ok(Some(parse_record(&row)?))
    }

    pub(super) fn append_handoff(
        &self,
        id: &str,
        revision: i64,
        generation: &str,
        operation: &str,
        progress: &Progress,
        checkpoint_digest: Option<&str>,
    ) -> Result<Value, Failure> {
        let sequence = progress
            .expected_sequence
            .checked_add(1)
            .filter(|sequence| (1..=MAX_SAFE_INTEGER).contains(sequence))
            .ok_or_else(|| Failure::bad_request("invalid handoff sequence"))?;
        if progress.next_action.trim().is_empty()
            || progress
                .verification
                .iter()
                .any(|report| report.result.trim().is_empty())
        {
            return Err(Failure::bad_request(
                "handoff requires a next action and a result for each verification report",
            ));
        }
        if let Some(commit) = &progress.state.commit {
            validate_revision(commit)?;
        }
        // All results and evidence in this record are assertions of the signed actor.
        let record = json!({
            "format": "handoff-v1",
            "ticket": id,
            "revision": revision,
            "generation": generation,
            "operation_id": operation,
            "agent": self.req.principal,
            "sequence": sequence,
            "time": self.req.now,
            "completed": progress.completed,
            "remaining": progress.remaining,
            "next_action": progress.next_action,
            "failed_attempts": progress.failed_attempts,
            "blockers": progress.blockers,
            "verification": progress.verification,
            "state": progress.state,
        });
        let encoded = record.to_string();
        if encoded.len() > MAX_HANDOFF_BYTES {
            return Err(Failure::new(413, "handoff exceeds 16384 bytes"));
        }
        let inserted = self.query(
            "INSERT INTO task_progress_handoffs (task_id, sequence, generation, operation_id, actor, checkpoint_digest, record)
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7
             WHERE COALESCE((SELECT max(sequence) FROM task_progress_handoffs WHERE task_id = ?1), 0) = ?2 - 1
             ON CONFLICT DO NOTHING RETURNING sequence",
            &[json!(id), json!(sequence), json!(generation), json!(operation),
              json!(self.req.principal), json!(checkpoint_digest), json!(encoded)],
        )?;
        if inserted.is_empty() {
            return Err(Failure::new(
                409,
                "handoff sequence or operation ID is no longer current",
            ));
        }
        Ok(record)
    }
}

fn parse_record(row: &Value) -> Result<Value, Failure> {
    serde_json::from_str(row["record"].as_str().ok_or_else(Failure::internal)?)
        .map_err(|_| Failure::internal())
}
