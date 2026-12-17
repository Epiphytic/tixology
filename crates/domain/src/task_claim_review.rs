use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    Failure, Operation,
    authority::{APPROVE, READ},
    forest::{StoredNode, not_found, tree},
    phase_acceptance::validate_revision,
    tasks::claim_id,
    validate_id,
    workflow_artifacts::valid_sha256,
};

const READINESS: &str = "SELECT r.rowid AS sequence, r.task_id, r.owner, r.claim_id, r.turn_id,
        r.generation, r.revision, r.artifact_head, d.reviewer, d.decision, d.merge_commit,
        d.evidence, d.recorded_at, d.review_generation, c.consumed_at
    FROM task_turn_updates r
    LEFT JOIN task_claim_review_dispositions d USING (task_id, owner, claim_id, turn_id)
    LEFT JOIN task_claim_review_consumptions c USING (task_id, owner, claim_id, turn_id)
    WHERE r.task_id = ?1 AND r.generation IS NOT NULL";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Acquire {
    claim_id: String,
    owner: String,
    generation: String,
    revision: i64,
    artifact_head: String,
    operation_id: String,
    lease_seconds: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Disposition {
    claim_id: String,
    owner: String,
    generation: String,
    revision: i64,
    artifact_head: String,
    review_generation: String,
    decision: Decision,
    merge_commit: Option<String>,
    evidence: String,
    policy_evidence: Option<crate::knowledge_policy::ReviewEvidence>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Decision {
    Accepted,
    ChangesRequested,
    Deferred,
}

impl Decision {
    fn name(&self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::ChangesRequested => "changes_requested",
            Self::Deferred => "deferred",
        }
    }
}

impl Operation<'_> {
    fn readable_review_task(&self, id: &str, turn_id: &str) -> Result<StoredNode, Failure> {
        validate_id(id)?;
        if turn_id.is_empty()
            || turn_id.len() > 256
            || !turn_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b':'))
        {
            return Err(Failure::bad_request("invalid readiness turn ID"));
        }
        let node = self.load_node(id)?;
        if tree(&node.path) != "task" || !self.permitted("task", &node.path, READ)? {
            return Err(not_found());
        }
        Ok(node)
    }

    fn readiness(&self, id: &str, turn_id: &str) -> Result<Value, Failure> {
        self.query(
            &format!("{READINESS} AND r.turn_id = ?2"),
            &[json!(id), json!(turn_id)],
        )?
        .pop()
        .ok_or_else(not_found)
    }

    fn latest_readiness(&self, id: &str) -> Result<Option<Value>, Failure> {
        Ok(self
            .query(
                &format!("{READINESS} ORDER BY r.rowid DESC LIMIT 1"),
                &[json!(id)],
            )?
            .pop())
    }

    pub(super) fn legacy_review_for_detachment(
        &self,
        node: &StoredNode,
        claim: &str,
        generation: &str,
        revision: i64,
        next_owner: Option<&str>,
    ) -> Result<Option<Value>, Failure> {
        let Some(ready) = self
            .latest_readiness(&node.id)?
            .filter(|row| row["generation"] == generation)
        else {
            return Ok(None);
        };
        let controls_lease = || Failure::new(409, "existing claim review controls this lease");
        let next_owner = next_owner.ok_or_else(controls_lease)?;
        if ready["owner"] != self.req.principal
            || ready["claim_id"] != claim
            || ready["revision"] != revision
            || ready["decision"] != "changes_requested"
            || !ready["consumed_at"].is_null()
            || !self.readiness_claim_is_current(&node.id, &ready)?
            || next_owner == self.req.principal
        {
            return Err(controls_lease());
        }
        let active = self.query(
            "SELECT 1 FROM task_claim_review_acquisitions
             WHERE task_id = ?1 AND owner = ?2 AND claim_id = ?3 AND turn_id = ?4
               AND expires_at > ?5 LIMIT 1",
            &[
                json!(node.id),
                ready["owner"].clone(),
                ready["claim_id"].clone(),
                ready["turn_id"].clone(),
                json!(self.req.now),
            ],
        )?;
        if !active.is_empty() {
            return Err(controls_lease());
        }
        Ok(Some(json!({
            "turn_id": ready["turn_id"],
            "artifact_head": ready["artifact_head"],
            "review_generation": ready["review_generation"],
            "reviewer": ready["reviewer"],
            "recorded_at": ready["recorded_at"],
        })))
    }

    /// An explicit legacy hold preserves a rejected head across reclaims of
    /// this revision, even when a later detached handoff replaces current state.
    pub(super) fn check_detached_legacy_rejected_head(
        &self,
        id: &str,
        revision: i64,
        artifact_head: &str,
    ) -> Result<(), Failure> {
        let blocked = self.query(
            "SELECT 1 FROM task_detached_review_receipts
             WHERE task_id = ?1 AND action = 'hold'
               AND json_extract(response, '$.revision') = ?2
               AND json_extract(response, '$.legacy_review.artifact_head') = ?3
             LIMIT 1",
            &[json!(id), json!(revision), json!(artifact_head)],
        )?;
        if !blocked.is_empty() {
            return Err(Failure::new(
                409,
                "legacy review requires a new artifact head",
            ));
        }
        Ok(())
    }

    fn readiness_claim_is_current(&self, id: &str, ready: &Value) -> Result<bool, Failure> {
        let mut leases = self.query(
            "SELECT token FROM task_leases
             WHERE task_id = ?1 AND generation = ?2 AND owner = ?3 AND expires_at > ?4",
            &[
                json!(id),
                ready["generation"].clone(),
                ready["owner"].clone(),
                json!(self.req.now),
            ],
        )?;
        let Some(lease) = leases.pop() else {
            return Ok(false);
        };
        let token = lease["token"].as_str().ok_or_else(Failure::internal)?;
        Ok(ready["claim_id"] == claim_id(token)
            && self.work_state(id)?.is_some_and(|state| {
                state.pending_revision.is_none() && ready["revision"] == state.effective_revision
            }))
    }

    fn readiness_is_current(&self, id: &str, ready: &Value) -> Result<bool, Failure> {
        Ok(ready["consumed_at"].is_null()
            && self
                .latest_readiness(id)?
                .is_some_and(|latest| latest["sequence"] == ready["sequence"])
            && self.readiness_claim_is_current(id, ready)?)
    }

    fn readiness_response(&self, id: &str, ready: &Value) -> Result<Value, Failure> {
        let mut disposition = if ready["decision"].is_null() {
            Value::Null
        } else {
            json!({
                "decision": ready["decision"],
                "reviewer": ready["reviewer"],
                "review_generation": ready["review_generation"],
                "merge_commit": ready["merge_commit"],
                "evidence": ready["evidence"],
                "recorded_at": ready["recorded_at"],
            })
        };
        if ready["decision"] == "accepted"
            && let Some(evidence) =
                self.read_lifecycle_evidence(id, lifecycle_review_binding(ready))?
        {
            disposition["policy_evidence"] = evidence;
        }
        Ok(json!({
            "task_id": id,
            "owner": ready["owner"],
            "claim_id": ready["claim_id"],
            "turn_id": ready["turn_id"],
            "generation": ready["generation"],
            "revision": ready["revision"],
            "artifact_head": ready["artifact_head"],
            "disposition": disposition,
            "consumed_at": ready["consumed_at"],
            "current": self.readiness_is_current(id, ready)?,
        }))
    }

    pub(super) fn read_claim_review(&self, id: &str, turn_id: &str) -> Result<Value, Failure> {
        self.readable_review_task(id, turn_id)?;
        self.readiness_response(id, &self.readiness(id, turn_id)?)
    }

    pub(super) fn acquire_claim_review(&self, id: &str, turn_id: &str) -> Result<Value, Failure> {
        let node = self.readable_review_task(id, turn_id)?;
        if !self.permitted("task", &node.path, APPROVE)? {
            return Err(Failure::forbidden());
        }
        self.require_unprotected_workflow(id)?;
        let input: Acquire = self.parse()?;
        if !(1..=900).contains(&input.lease_seconds)
            || input.operation_id.is_empty()
            || input.operation_id.len() > 128
            || !input
                .operation_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b':'))
        {
            return Err(Failure::bad_request(
                "invalid review operation ID or lease duration",
            ));
        }
        let ready = self.readiness(id, turn_id)?;
        if ready["owner"] == self.req.principal {
            return Err(Failure::forbidden());
        }
        if ready["claim_id"] != input.claim_id
            || ready["owner"] != input.owner
            || ready["generation"] != input.generation
            || ready["revision"] != input.revision
            || ready["artifact_head"] != input.artifact_head
        {
            return Err(Failure::new(
                409,
                "review names different readiness evidence",
            ));
        }
        let mut params = vec![
            json!(id),
            json!(turn_id),
            json!(self.req.principal),
            json!(input.operation_id),
        ];
        let previous = self.query(
            "SELECT review_generation, expires_at, lease_seconds FROM task_claim_review_acquisitions
             WHERE task_id = ?1 AND turn_id = ?2 AND reviewer = ?3 AND operation_id = ?4",
            &params,
        )?.pop();
        let acquisition = if let Some(previous) = previous {
            if previous["lease_seconds"] != input.lease_seconds {
                return Err(Failure::new(
                    409,
                    "review operation already recorded with a different duration",
                ));
            }
            previous
        } else {
            self.require_task_not_deferred(id)?;
            if !ready["decision"].is_null() || !self.readiness_is_current(id, &ready)? {
                return Err(Failure::new(409, "review readiness is no longer available"));
            }
            let expires_at = self
                .req
                .now
                .checked_add(input.lease_seconds)
                .ok_or_else(Failure::internal)?;
            params.extend([
                json!(input.lease_seconds),
                json!(self.req.now),
                json!(expires_at),
                ready["owner"].clone(),
                ready["claim_id"].clone(),
            ]);
            self.query(
                "INSERT INTO task_claim_review_acquisitions
                 (task_id, turn_id, reviewer, operation_id, lease_seconds, acquired_at, expires_at,
                  owner, claim_id, review_generation)
                 SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, lower(hex(randomblob(32)))
                 WHERE NOT EXISTS (
                     SELECT 1 FROM task_claim_review_acquisitions
                     WHERE task_id = ?1 AND turn_id = ?2 AND expires_at > ?6
                 )
                 RETURNING review_generation, expires_at",
                &params,
            )?
            .pop()
            .ok_or_else(|| Failure::new(409, "review readiness is already acquired"))?
        };
        Ok(json!({
            "task_id": id, "turn_id": turn_id, "owner": ready["owner"],
            "claim_id": ready["claim_id"], "generation": ready["generation"],
            "revision": ready["revision"], "artifact_head": ready["artifact_head"],
            "reviewer": self.req.principal, "review_generation": acquisition["review_generation"],
            "expires_at": acquisition["expires_at"],
        }))
    }

    pub(super) fn record_claim_review(&self, id: &str, turn_id: &str) -> Result<Value, Failure> {
        let node = self.readable_review_task(id, turn_id)?;
        if !self.permitted("task", &node.path, APPROVE)? {
            return Err(Failure::forbidden());
        }
        self.require_unprotected_workflow(id)?;
        let input: Disposition = self.parse()?;
        if !valid_sha256(&input.review_generation) {
            return Err(Failure::bad_request(
                "invalid review acquisition generation",
            ));
        }
        if input.evidence.trim().is_empty() || input.evidence.len() > 4096 {
            return Err(Failure::bad_request(
                "review evidence must contain 1 to 4096 bytes",
            ));
        }
        match (&input.decision, &input.merge_commit) {
            (Decision::Accepted, Some(commit)) => validate_revision(commit)?,
            (Decision::ChangesRequested | Decision::Deferred, None) => {}
            _ => {
                return Err(Failure::bad_request(
                    "only acceptance requires a merge commit",
                ));
            }
        }

        let ready = self.readiness(id, turn_id)?;
        if ready["owner"] == self.req.principal {
            return Err(Failure::forbidden());
        }
        if ready["claim_id"] != input.claim_id
            || ready["owner"] != input.owner
            || ready["generation"] != input.generation
            || ready["revision"] != input.revision
            || ready["artifact_head"] != input.artifact_head
        {
            return Err(Failure::new(
                409,
                "review names different readiness evidence",
            ));
        }
        if !ready["decision"].is_null() {
            if ready["reviewer"] == self.req.principal
                && ready["review_generation"] == input.review_generation
                && ready["decision"] == input.decision.name()
                && ready["merge_commit"] == json!(input.merge_commit)
                && ready["evidence"] == input.evidence
            {
                let response = self.readiness_response(id, &ready)?;
                if response["disposition"]["policy_evidence"] == json!(input.policy_evidence) {
                    return Ok(response);
                }
            }
            return Err(Failure::new(409, "readiness review already recorded"));
        }
        if !self.readiness_is_current(id, &ready)? {
            return Err(Failure::new(409, "review readiness is no longer current"));
        }

        if matches!(input.decision, Decision::Accepted) {
            self.record_lifecycle_review(
                id,
                lifecycle_review_binding(&ready),
                input.policy_evidence.as_ref(),
            )?;
        } else if input.policy_evidence.is_some() {
            return Err(Failure::bad_request(
                "policy evidence requires an accepted review",
            ));
        }

        self.query(
            "INSERT INTO task_claim_review_dispositions
             (task_id, owner, claim_id, turn_id, reviewer, decision, merge_commit, evidence,
              recorded_at, review_generation)
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10
             FROM task_claim_review_acquisitions
             WHERE task_id = ?1 AND owner = ?2 AND claim_id = ?3 AND turn_id = ?4
               AND reviewer = ?5 AND expires_at > ?9 AND review_generation = ?10
             RETURNING review_generation",
            &[
                json!(id),
                ready["owner"].clone(),
                ready["claim_id"].clone(),
                json!(turn_id),
                json!(self.req.principal),
                json!(input.decision.name()),
                json!(input.merge_commit),
                json!(input.evidence),
                json!(self.req.now),
                json!(input.review_generation),
            ],
        )?
        .pop()
        .ok_or_else(|| Failure::new(409, "review acquisition is no longer current"))?;
        self.readiness_response(id, &self.readiness(id, turn_id)?)
    }

    pub(super) fn check_readiness_successor(
        &self,
        id: &str,
        claim: &str,
        generation: &str,
        revision: i64,
        artifact_head: &str,
    ) -> Result<(), Failure> {
        self.check_detached_legacy_rejected_head(id, revision, artifact_head)?;
        let Some(ready) = self.latest_readiness(id)? else {
            return Ok(());
        };
        if ready["claim_id"] != claim
            || ready["generation"] != generation
            || ready["revision"] != revision
        {
            return Ok(());
        }
        if !matches!(
            ready["decision"].as_str(),
            Some("changes_requested" | "deferred")
        ) {
            return Err(Failure::new(
                409,
                "complete the current review before submitting a successor",
            ));
        }
        if ready["decision"] == "deferred" && ready["artifact_head"] == artifact_head {
            return Ok(());
        }
        if !self
            .query(
                "SELECT 1 FROM task_turn_updates
                 WHERE task_id = ?1 AND generation = ?2 AND revision = ?3 AND artifact_head = ?4
                 LIMIT 1",
                &[
                    json!(id),
                    json!(generation),
                    json!(revision),
                    json!(artifact_head),
                ],
            )?
            .is_empty()
        {
            return Err(Failure::new(
                409,
                "a successor must name a new artifact head",
            ));
        }
        Ok(())
    }

    pub(super) fn accepted_claim_review(&self, id: &str) -> Result<Option<Value>, Failure> {
        let Some(ready) = self.latest_readiness(id)? else {
            return Ok(None);
        };
        if ready["decision"] != "accepted"
            || !ready["consumed_at"].is_null()
            || ready["owner"] != self.req.principal
            || !self.readiness_claim_is_current(id, &ready)?
        {
            return Err(Failure::new(
                409,
                "current claim requires accepted review and merge evidence",
            ));
        }
        self.require_lifecycle_review(id, lifecycle_review_binding(&ready))?;
        Ok(Some(ready))
    }

    pub(super) fn consume_claim_review(&self, ready: &Value) -> Result<(), Failure> {
        self.query(
            "INSERT INTO task_claim_review_consumptions (task_id, owner, claim_id, turn_id, consumed_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            &[
                ready["task_id"].clone(), ready["owner"].clone(), ready["claim_id"].clone(),
                ready["turn_id"].clone(), json!(self.req.now),
            ],
        )?;
        Ok(())
    }
}

fn lifecycle_review_binding(ready: &Value) -> Value {
    json!([
        "claim",
        ready["revision"],
        ready["generation"],
        ready["artifact_head"],
        ready["turn_id"]
    ])
}
