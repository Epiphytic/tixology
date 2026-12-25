mod disposition;

use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    Db, Failure, Operation,
    authority::{APPROVE, CLAIM, READ, WRITE, validate_principal},
    forest::{StoredNode, not_found, tree},
    phase_acceptance::validate_revision,
    task_handoffs::Progress,
    tasks::claim_id,
    validate_id,
    workflow_artifacts::valid_sha256,
};

const CURRENT: &str = "SELECT task_id, operation_id AS handoff_operation_id, owner, claim_id,
    generation, revision, artifact_head, evidence, state, requeue_reason, next_owner, reviewer,
    review_generation, review_expires_at, merge_commit FROM task_detached_review";
const BUSY: &str = "state IN ('awaiting_review', 'reviewing', 'held', 'accepted')";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Release {
    token: Option<String>,
    claim_id: String,
    generation: String,
    revision: i64,
    operation_id: String,
    artifact_head: Option<String>,
    evidence: String,
    next_owner: Option<String>,
    recovery_approval: Option<String>,
    progress: Option<Progress>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    token: Option<String>,
    claim_id: String,
    generation: String,
    revision: i64,
    operation_id: String,
    progress: Progress,
}

const RECOVERY_APPROVAL: &str = "recovery-approval";

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct RecoveryApproval {
    operation_id: String,
    owner: String,
    path: String,
    claim_id: String,
    generation: String,
    revision: i64,
    artifact_head: String,
    evidence_sha256: String,
    approval: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Acquire {
    handoff_operation_id: String,
    operation_id: String,
    lease_seconds: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    handoff_operation_id: String,
    operation_id: String,
    review_generation: String,
    decision: String,
    evidence: String,
    builder_feedback: Option<String>,
    progress: Option<Progress>,
    policy_evidence: Option<crate::knowledge_policy::ReviewEvidence>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Resume {
    handoff_operation_id: String,
    operation_id: String,
    evidence: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InvalidateAcceptance {
    handoff_operation_id: String,
    operation_id: String,
    artifact_head: String,
    evidence: String,
    observed_head: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Closeout {
    handoff_operation_id: String,
    operation_id: String,
    artifact_head: String,
    merge_commit: String,
    evidence: String,
}

fn operation_id(id: &str) -> Result<(), Failure> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(Failure::bad_request("invalid detached review operation ID"));
    }
    Ok(())
}

fn evidence(value: &str) -> Result<(), Failure> {
    if value.trim().is_empty() || value.len() > 16_384 {
        return Err(Failure::bad_request("invalid detached review evidence"));
    }
    Ok(())
}

fn conflict(message: &str) -> Failure {
    Failure::new(409, message)
}

impl Operation<'_> {
    fn detached_node(&self, id: &str, action: u8) -> Result<StoredNode, Failure> {
        validate_id(id)?;
        let node = self.load_node(id)?;
        if tree(&node.path) != "task" || !self.permitted("task", &node.path, READ)? {
            return Err(not_found());
        }
        if action != READ && !self.permitted("task", &node.path, action)? {
            return Err(Failure::forbidden());
        }
        Ok(node)
    }

    fn detached_optional(&self, id: &str) -> Result<Option<Value>, Failure> {
        Ok(self
            .query(&format!("{CURRENT} WHERE task_id = ?1"), &[json!(id)])?
            .pop())
    }

    fn detached_current(&self, id: &str) -> Result<Value, Failure> {
        self.detached_optional(id)?.ok_or_else(not_found)
    }

    fn detached_target(&self, id: &str, operation: &str) -> Result<Value, Failure> {
        operation_id(operation)?;
        let row = self.detached_current(id)?;
        if row["handoff_operation_id"] != operation {
            return Err(conflict("detached review handoff is no longer current"));
        }
        Ok(row)
    }

    pub(super) fn detached_review_blocks_claim(&self, id: &str) -> Result<bool, Failure> {
        Ok(!self
            .query(
                &format!("SELECT 1 FROM task_detached_review WHERE task_id = ?1 AND {BUSY}"),
                &[json!(id)],
            )?
            .is_empty())
    }

    pub(super) fn read_detached_review(&self, id: &str) -> Result<Value, Failure> {
        self.detached_node(id, READ)?;
        let mut row = self
            .detached_optional(id)?
            .unwrap_or_else(|| json!({"task_id":id,"state":null}));
        if row["state"] == "requeued" {
            let disposition = self.query(
                "SELECT d.event_id, d.replacement_id, d.replacement_revision, d.replacement_generation,
                        d.replacement_commit, d.replacement_tree
                 FROM task_retained_review_dispositions d
                 JOIN task_resolution_current r ON r.event_id = d.event_id
                 WHERE d.task_id=?1 AND d.handoff_operation_id=?2",
                &[json!(id), row["handoff_operation_id"].clone()],
            )?.pop();
            if let Some(disposition) = disposition {
                let visible = if let Some(replacement) = disposition["replacement_id"].as_str() {
                    let replacement = self.load_node(replacement)?;
                    self.permitted("task", &replacement.path, READ)?
                } else {
                    true
                };
                if visible {
                    row["disposition"] = disposition;
                }
                row["state"] = json!("retired");
            }
        }
        row["protocol"] = json!("detached-review-v1");
        row["supported"] = json!(self.workflow_pin(id)?.is_none());
        row["builder_feedback_supported"] = json!(true);
        row["next_actions"] = match row["state"].as_str() {
            Some("held") if row["supported"] == true => json!(["resume"]),
            Some("accepted") if row["supported"] == true => {
                json!([
                    "closeout",
                    "invalidate-acceptance",
                    "retire-authorize",
                    "retire"
                ])
            }
            _ => json!([]),
        };
        Ok(row)
    }

    pub(super) fn detached_review_feedback(
        &self,
        task: &StoredNode,
        token: &str,
    ) -> Result<Option<Value>, Failure> {
        if !self.permitted("task", &task.path, READ)?
            || !self.permitted("task", &task.path, CLAIM)?
        {
            return Ok(None);
        }
        // The current row retains the submission evidence. Match the decision
        // receipt to that submission and the review acquisition that decided it.
        let mut rows = self.query(
            "SELECT r.operation_id AS handoff_operation_id, r.review_generation,
                    r.artifact_head, r.revision, d.operation_id AS decision_operation_id,
                    r.evidence AS submission_evidence,
                    json_extract(d.response, '$.builder_feedback') AS builder_feedback
             FROM task_detached_review r
             JOIN task_leases l ON l.task_id = r.task_id
             JOIN task_detached_review_receipts d ON d.task_id = r.task_id
             WHERE r.task_id = ?1 AND r.state = 'requeued'
               AND l.owner = ?2 AND l.token = ?3 AND l.expires_at > ?4
               AND l.generation <> r.generation
               AND d.action = 'decision' AND d.actor = r.reviewer
               AND json_extract(d.response, '$.task_id') = r.task_id
               AND json_extract(d.response, '$.handoff_operation_id') = r.operation_id
               AND json_extract(d.response, '$.owner') = r.owner
               AND json_extract(d.response, '$.claim_id') = r.claim_id
               AND json_extract(d.response, '$.generation') = r.generation
               AND json_extract(d.response, '$.review_generation') = r.review_generation
               AND json_extract(d.response, '$.reviewer') = r.reviewer
               AND json_extract(d.response, '$.artifact_head') = r.artifact_head
               AND json_extract(d.response, '$.revision') = r.revision
               AND json_extract(d.response, '$.state') = 'requeued'
               AND json_extract(d.response, '$.decision') = 'changes_requested'
             LIMIT 2",
            &[
                json!(task.id),
                json!(self.req.principal),
                json!(token),
                json!(self.req.now),
            ],
        )?;
        if rows.len() != 1 {
            return Ok(None);
        }
        let mut feedback = rows.pop().ok_or_else(Failure::internal)?;
        if feedback["builder_feedback"].is_string() {
            feedback["status"] = json!("recorded");
        } else {
            let fields = feedback.as_object_mut().ok_or_else(Failure::internal)?;
            fields.remove("builder_feedback");
            fields.insert("status".to_owned(), json!("not_recorded"));
        }
        Ok(self
            .work_state(&task.id)?
            .filter(|state| {
                state.pending_revision.is_none() && feedback["revision"] == state.effective_revision
            })
            .map(|_| feedback))
    }

    pub(super) fn detached_review_queue(&self) -> Result<Value, Failure> {
        const PAGE_SIZE: usize = 50;
        let after = if let Some((_, query)) = self.req.route.split_once('?') {
            let cursor = query.strip_prefix("after=").ok_or_else(|| {
                Failure::bad_request("detached review queue requires an after task path")
            })?;
            tixology::validate_path(cursor)
                .map_err(|error| Failure::bad_request(error.to_string()))?;
            if tree(cursor) != "task" {
                return Err(Failure::bad_request("cursor must be a task path"));
            }
            cursor
        } else {
            ""
        };
        let grants = self.effective_grants()?;
        let mut readers: Vec<_> = grants
            .iter()
            .filter(|grant| grant.tree == "task" && grant.actions & READ != 0)
            .map(|grant| grant.branch.clone())
            .collect();
        readers.extend(
            self.pool_reads(Some("task"), None)?
                .into_iter()
                .map(|grant| grant.branch),
        );
        let paths = |action| {
            grants
                .iter()
                .filter(|grant| grant.tree == "task" && grant.actions & action != 0)
                .map(|grant| grant.branch.as_str())
                .collect::<Vec<_>>()
        };
        let approval = paths(APPROVE);
        let write = paths(WRITE);
        readers.sort_unstable();
        readers.dedup();
        let mut ranges: Vec<String> = Vec::new();
        for scope in readers {
            if ranges
                .last()
                .is_none_or(|parent| !scope.starts_with(parent))
            {
                ranges.push(scope);
            }
        }
        let mut rows = self.query(
            "SELECT r.task_id, r.path, r.operation_id AS handoff_operation_id, r.owner, r.claim_id,
                    r.generation, r.revision, r.artifact_head, r.state, r.requeue_reason, r.next_owner, r.reviewer,
                    r.review_generation, r.review_expires_at, r.merge_commit
             FROM json_each(?3) scope
             CROSS JOIN task_detached_review r INDEXED BY task_detached_review_queue
             WHERE r.state IN ('awaiting_review', 'reviewing', 'held', 'accepted')
               AND r.path>?1 AND r.path>=scope.value
               AND r.path < substr(scope.value,1,length(scope.value)-1) || '0'
               AND (
                   (r.state IN ('awaiting_review','reviewing') AND r.owner<>?2
                     AND EXISTS (SELECT 1 FROM json_each(?4) g WHERE substr(r.path,1,length(g.value))=g.value))
                   OR (r.state='accepted' AND r.owner<>?2 AND r.reviewer<>?2
                     AND EXISTS (SELECT 1 FROM json_each(?5) g WHERE substr(r.path,1,length(g.value))=g.value))
                   OR (r.state='held' AND r.next_owner=?2
                     AND EXISTS (SELECT 1 FROM json_each(?5) g WHERE substr(r.path,1,length(g.value))=g.value))
               )
             ORDER BY r.path LIMIT ?6",
            &[json!(after),json!(self.req.principal),json!(json!(ranges).to_string()),
              json!(json!(approval).to_string()),json!(json!(write).to_string()),json!(PAGE_SIZE+1)],
        )?;
        let next = if rows.len() > PAGE_SIZE {
            rows.truncate(PAGE_SIZE);
            rows.last().map_or(Value::Null, |row| row["path"].clone())
        } else {
            Value::Null
        };
        Ok(json!({"reviews":rows,"next":next}))
    }

    fn detached_receipt(&self, id: &str, op: &str) -> Result<Option<Value>, Failure> {
        operation_id(op)?;
        Ok(self
            .query(
                "SELECT actor, action, request_sha256, response FROM task_detached_review_receipts
             WHERE task_id = ?1 AND operation_id = ?2",
                &[json!(id), json!(op)],
            )?
            .pop())
    }

    pub(super) fn read_detached_review_receipt(
        &self,
        id: &str,
        op: &str,
    ) -> Result<Value, Failure> {
        let node = self.detached_node(id, READ)?;
        let row = self
            .detached_receipt(id, op)?
            .filter(|r| r["actor"] == self.req.principal)
            .ok_or_else(not_found)?;
        let action = match row["action"].as_str() {
            Some("submit" | "hold") => CLAIM,
            Some("acquire" | "decision" | RECOVERY_APPROVAL | disposition::AUTHORIZE) => APPROVE,
            Some("resume" | "invalidate-acceptance" | "closeout" | disposition::RETIRE) => WRITE,
            _ => return Err(Failure::internal()),
        };
        if !self.permitted_for(&self.req.principal, "task", &node.path, action)? {
            return Err(not_found());
        }
        serde_json::from_str(row["response"].as_str().ok_or_else(Failure::internal)?)
            .map_err(|_| Failure::internal())
    }

    pub(super) fn read_detached_release_receipt(&self, id: &str) -> Result<Value, Failure> {
        let node = self.detached_node(id, READ)?;
        if !self.permitted("task", &node.path, CLAIM)? {
            return Err(not_found());
        }

        let (claim, generation) = self
            .req
            .route
            .split_once('?')
            .and_then(|(_, query)| query.split_once('&'))
            .and_then(|(first, second)| {
                first
                    .strip_prefix("claim=")
                    .zip(second.strip_prefix("generation="))
                    .or_else(|| {
                        second
                            .strip_prefix("claim=")
                            .zip(first.strip_prefix("generation="))
                    })
            })
            .filter(|(claim, generation)| valid_sha256(claim) && valid_sha256(generation))
            .ok_or_else(|| Failure::bad_request("invalid detached review claim binding"))?;

        let rows = self.query(
            "SELECT response FROM task_detached_review_receipts
             WHERE task_id = ?1 AND actor = ?2 AND action IN ('submit', 'hold')
               AND json_extract(response, '$.claim_id') = ?3
               AND json_extract(response, '$.generation') = ?4
             LIMIT 2",
            &[
                json!(id),
                json!(self.req.principal),
                json!(claim),
                json!(generation),
            ],
        )?;
        match rows.as_slice() {
            [] => Err(not_found()),
            [row] => serde_json::from_str(row["response"].as_str().ok_or_else(Failure::internal)?)
                .map_err(|_| Failure::internal()),
            _ => Err(conflict("ambiguous detached review claim binding")),
        }
    }

    fn detached_replay(
        &self,
        id: &str,
        op: &str,
        action: &str,
        input: &Value,
    ) -> Result<Option<Value>, Failure> {
        let Some(row) = self.detached_receipt(id, op)? else {
            return Ok(None);
        };
        if row["actor"] != self.req.principal
            || row["action"] != action
            || row["request_sha256"] != request_digest(input)
        {
            return Err(conflict("detached review operation ID already used"));
        }
        let reply = serde_json::from_str(row["response"].as_str().ok_or_else(Failure::internal)?)
            .map_err(|_| Failure::internal())?;
        Ok(Some(reply))
    }

    fn save_detached_receipt(
        &self,
        id: &str,
        op: &str,
        action: &str,
        input: &Value,
        reply: Value,
    ) -> Result<Value, Failure> {
        self.query(
            "INSERT INTO task_detached_review_receipts
             (task_id,operation_id,actor,action,request_sha256,response) VALUES (?1,?2,?3,?4,?5,?6)",
            &[json!(id),json!(op),json!(self.req.principal),json!(action),json!(request_digest(input)),json!(reply.to_string())],
        )?;
        Ok(reply)
    }

    fn enqueue_detached_rebuild(&self, id: &str) -> Result<(), Failure> {
        self.query(
            "INSERT OR IGNORE INTO task_queue_dirty(task_id) VALUES (?1)",
            &[json!(id)],
        )?;
        Ok(())
    }

    fn detached_watch(&self, id: &str) -> Result<(), Failure> {
        self.query(
            "INSERT OR IGNORE INTO task_watch_dirty (task_id, previous_status)
             SELECT id,status FROM task_watch_state WHERE id = ?1",
            &[json!(id)],
        )?;
        Ok(())
    }

    fn check_recovery_target(&self, node: &StoredNode, target: &Value) -> Result<(), Failure> {
        let id = &node.id;
        let status = self.get_task_status(id, false)?;
        if target["path"] != node.path
            || status["status"] != "claimed"
            || status["claimant"] != target["owner"]
            || status["generation"] != target["generation"]
            || self.workflow_pin(id)?.is_some()
            || self.detached_optional(id)?.is_some()
        {
            return Err(conflict(
                "attended recovery requires an unencumbered current claim",
            ));
        }
        self.check_detached_work_revision(id, integer(target, "revision")?)?;
        let lease = self
            .query(
                "SELECT token FROM task_leases WHERE task_id=?1 AND owner=?2 AND generation=?3
               AND expires_at>?4",
                &[
                    json!(id),
                    target["owner"].clone(),
                    target["generation"].clone(),
                    json!(self.req.now),
                ],
            )?
            .pop()
            .ok_or_else(|| conflict("lease is no longer current"))?;
        if target["claim_id"] != claim_id(lease["token"].as_str().ok_or_else(Failure::internal)?) {
            return Err(conflict(
                "attended recovery claim does not match the live lease",
            ));
        }
        self.legacy_review_for_detachment(
            node,
            target["claim_id"].as_str().ok_or_else(Failure::internal)?,
            target["generation"]
                .as_str()
                .ok_or_else(Failure::internal)?,
            integer(target, "revision")?,
            None,
        )?;
        let previous_release = self.query(
            "SELECT 1 FROM task_detached_review_receipts
             WHERE task_id=?1 AND actor=?2 AND action IN ('submit','hold')
               AND json_extract(response, '$.claim_id')=?3
               AND json_extract(response, '$.generation')=?4 LIMIT 1",
            &[
                json!(id),
                target["owner"].clone(),
                target["claim_id"].clone(),
                target["generation"].clone(),
            ],
        )?;
        if !previous_release.is_empty() {
            return Err(conflict(
                "attended recovery claim already has a release receipt",
            ));
        }
        Ok(())
    }

    pub(super) fn approve_detached_recovery(&self, id: &str) -> Result<Value, Failure> {
        let node = self.detached_node(id, APPROVE)?;
        self.require_unprotected_workflow(id)?;
        let input: RecoveryApproval = self.parse()?;
        if input.owner == self.req.principal {
            return Err(Failure::forbidden());
        }
        validate_principal(&input.owner)?;
        validate_revision(&input.artifact_head)?;
        evidence(&input.approval)?;
        if !valid_sha256(&input.claim_id)
            || !valid_sha256(&input.generation)
            || !valid_sha256(&input.evidence_sha256)
            || input.revision <= 0
        {
            return Err(Failure::bad_request("invalid attended recovery approval"));
        }
        let exact = json!(input);
        if let Some(reply) =
            self.detached_replay(id, &input.operation_id, RECOVERY_APPROVAL, &exact)?
        {
            return Ok(reply);
        }
        self.check_recovery_target(&node, &exact)?;
        let mut reply = exact.clone();
        reply["task_id"] = json!(id);
        reply["approver"] = json!(self.req.principal);
        reply["project"] = json!(self.project);
        self.save_detached_receipt(id, &input.operation_id, RECOVERY_APPROVAL, &exact, reply)
    }

    fn recovery_approval(&self, id: &str, operation: &str) -> Result<Option<Value>, Failure> {
        self.detached_receipt(id, operation)?
            .filter(|row| row["action"] == RECOVERY_APPROVAL)
            .map(|row| {
                serde_json::from_str(row["response"].as_str().ok_or_else(Failure::internal)?)
                    .map_err(|_| Failure::internal())
            })
            .transpose()
    }

    pub(super) fn read_detached_recovery_approval(
        &self,
        id: &str,
        operation: &str,
    ) -> Result<Value, Failure> {
        let node = self.detached_node(id, READ)?;
        let row = self
            .recovery_approval(id, operation)?
            .ok_or_else(not_found)?;
        if row["owner"] != self.req.principal && !self.permitted("task", &node.path, APPROVE)? {
            return Err(not_found());
        }
        Ok(row)
    }

    fn check_recovery_approval(
        &self,
        node: &StoredNode,
        input: &Release,
        operation: &str,
    ) -> Result<Value, Failure> {
        let approval = self
            .recovery_approval(&node.id, operation)?
            .ok_or_else(|| conflict("attended recovery approval is missing"))?;
        let approver = approval["approver"]
            .as_str()
            .ok_or_else(Failure::internal)?;
        if approver == self.req.principal
            || !self.permitted_for(approver, "task", &node.path, APPROVE)?
            || !self.permitted_for(approver, "task", &node.path, READ)?
            || approval["owner"] != self.req.principal
            || approval["claim_id"] != input.claim_id
            || approval["generation"] != input.generation
            || approval["revision"] != input.revision
            || approval["artifact_head"] != json!(input.artifact_head)
            || approval["evidence_sha256"]
                != format!("{:x}", Sha256::digest(input.evidence.as_bytes()))
        {
            return Err(conflict(
                "attended recovery approval does not match the exact submission",
            ));
        }
        self.check_recovery_target(node, &approval)?;
        Ok(approval)
    }

    pub(super) fn release_for_detached_review(
        &self,
        id: &str,
        hold: bool,
    ) -> Result<Value, Failure> {
        let node = self.detached_node(id, CLAIM)?;
        self.require_unprotected_workflow(id)?;
        let input: Release = self.parse()?;
        evidence(&input.evidence)?;
        check_handoff_binding(&input.claim_id, &input.generation, input.revision)?;
        let (action, state) = match (
            hold,
            input.artifact_head.as_deref(),
            input.next_owner.as_deref(),
        ) {
            (false, Some(head), None) => {
                validate_revision(head)?;
                ("submit", "awaiting_review")
            }
            (true, None, Some(owner)) => {
                if !valid_sha256(owner) {
                    return Err(Failure::bad_request("hold requires a Nostr public key"));
                }
                validate_principal(owner)?;
                ("hold", "held")
            }
            _ => return Err(Failure::bad_request("invalid detached review handoff role")),
        };
        let mut exact = json!([
            input.claim_id,
            input.generation,
            input.revision,
            input.artifact_head,
            input.evidence,
            input.next_owner
        ]);
        if let Some(approval) = &input.recovery_approval {
            if hold {
                return Err(Failure::bad_request(
                    "attended recovery only supports submission",
                ));
            }
            // Preserve the replay digest for existing non-recovery submissions.
            exact
                .as_array_mut()
                .ok_or_else(Failure::internal)?
                .push(json!(approval));
        }
        if let Some(progress) = &input.progress {
            exact
                .as_array_mut()
                .ok_or_else(Failure::internal)?
                .push(json!(progress));
        }
        if let Some(reply) = self.detached_replay(id, &input.operation_id, action, &exact)? {
            return Ok(reply);
        }
        if let Some(next) = &input.next_owner
            && (!self.permitted_for(next, "task", &node.path, READ)?
                || !self.permitted_for(next, "task", &node.path, WRITE)?)
        {
            return Err(conflict("hold owner lacks scoped read and write authority"));
        }
        let token = self.check_handoff_lease(
            id,
            &input.claim_id,
            &input.generation,
            input.token.as_deref(),
        )?;
        if self.workflow_pin(id)?.is_some() || self.detached_review_blocks_claim(id)? {
            return Err(conflict(
                "task cannot enter detached review from this lease",
            ));
        }
        let recovery_approval = input
            .recovery_approval
            .as_deref()
            .map(|operation| self.check_recovery_approval(&node, &input, operation))
            .transpose()?;
        // Keep the specific historical rejection visible to the same live
        // claim after a coordinator proposes or the holder acknowledges rework.
        if let Some(head) = &input.artifact_head {
            self.check_detached_legacy_rejected_head(id, input.revision, head)?;
        }
        self.check_detached_work_revision(id, input.revision)?;
        let legacy = self.legacy_review_for_detachment(
            &node,
            &input.claim_id,
            &input.generation,
            input.revision,
            input.next_owner.as_deref(),
        )?;
        self.detached_watch(id)?;
        let released = self.query(
            "DELETE FROM task_leases WHERE task_id=?1 AND generation=?2 AND token=?3 AND owner=?4
              AND expires_at>?5 RETURNING task_id",
            &[
                json!(node.id),
                json!(input.generation),
                json!(token),
                json!(self.req.principal),
                json!(self.req.now),
            ],
        )?;
        if released.is_empty() {
            return Err(conflict("lease is no longer current"));
        }
        self.query(
            "INSERT INTO task_detached_review
             (task_id,operation_id,owner,claim_id,generation,revision,artifact_head,evidence,state,requeue_reason,next_owner,path,state_since)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,NULL,?10,?11,?12)
             ON CONFLICT(task_id) DO UPDATE SET operation_id=excluded.operation_id,
             owner=excluded.owner, claim_id=excluded.claim_id, generation=excluded.generation,
             revision=excluded.revision, artifact_head=excluded.artifact_head, evidence=excluded.evidence,
             state=excluded.state, requeue_reason=NULL, next_owner=excluded.next_owner, path=excluded.path, state_since=excluded.state_since,
             reviewer=NULL, review_generation=NULL, review_expires_at=NULL, merge_commit=NULL",
            &[json!(id),json!(input.operation_id),json!(self.req.principal),json!(input.claim_id),
              json!(input.generation),json!(input.revision),json!(input.artifact_head),
              json!(input.evidence),json!(state),json!(input.next_owner),json!(node.path),json!(self.req.now)],
        )?;
        let mut reply = self.detached_current(id)?;
        reply["operation_id"] = json!(input.operation_id);
        reply["released"] = json!(true);
        if let Some(approval) = recovery_approval {
            reply["recovery_approval"] = approval;
        }
        if let Some(legacy) = legacy {
            reply["legacy_review"] = legacy;
        }
        if let Some(progress) = &input.progress {
            reply["handoff"] = self.append_handoff(
                id,
                input.revision,
                &input.generation,
                &input.operation_id,
                progress,
                None,
            )?;
        }
        self.save_detached_receipt(id, &input.operation_id, action, &exact, reply)
    }

    pub(super) fn checkpoint_handoff(&self, id: &str) -> Result<Value, Failure> {
        let node = self.detached_node(id, CLAIM)?;
        let protected = self.own_claim_eligibility(&node)?.is_some();
        let input: Checkpoint = self.parse()?;
        operation_id(&input.operation_id)?;
        check_handoff_binding(&input.claim_id, &input.generation, input.revision)?;
        if protected {
            self.check_handoff_lease(
                id,
                &input.claim_id,
                &input.generation,
                input.token.as_deref(),
            )?;
        }
        let digest = request_digest(&json!([input.claim_id, input.revision, input.progress]));
        let handoff = if let Some(receipt) =
            self.checkpoint_replay(id, &input.generation, &input.operation_id, &digest)?
        {
            receipt
        } else {
            self.check_handoff_lease(
                id,
                &input.claim_id,
                &input.generation,
                input.token.as_deref(),
            )?;
            self.check_detached_work_revision(id, input.revision)?;
            self.append_handoff(
                id,
                input.revision,
                &input.generation,
                &input.operation_id,
                &input.progress,
                Some(&digest),
            )?
        };
        Ok(json!({"handoff": handoff}))
    }

    pub(super) fn check_handoff_lease<'a>(
        &self,
        id: &str,
        claim: &str,
        generation: &str,
        token: Option<&'a str>,
    ) -> Result<&'a str, Failure> {
        let token = token
            .filter(|value| claim_id(value) == claim)
            .ok_or_else(|| conflict("lease is no longer current"))?;
        self.check_lease(id, token)?;
        if !self
            .active_work_lease(id)?
            .is_some_and(|lease| lease["generation"] == generation)
        {
            return Err(conflict("lease is no longer current"));
        }
        Ok(token)
    }

    pub(super) fn acquire_detached_review(&self, id: &str) -> Result<Value, Failure> {
        let node = self.detached_node(id, APPROVE)?;
        self.require_unprotected_workflow(id)?;
        let input: Acquire = self.parse()?;
        if !(1..=3600).contains(&input.lease_seconds) {
            return Err(Failure::bad_request(
                "invalid detached review lease duration",
            ));
        }
        let exact = json!([input.handoff_operation_id, input.lease_seconds]);
        if let Some(reply) = self.detached_replay(id, &input.operation_id, "acquire", &exact)? {
            return Ok(reply);
        }
        self.require_task_not_deferred(id)?;
        let row = self.detached_target(id, &input.handoff_operation_id)?;
        if row["owner"] == self.req.principal {
            return Err(Failure::forbidden());
        }
        if !matches!(row["state"].as_str(), Some("awaiting_review" | "reviewing")) {
            return Err(conflict("detached review is not available"));
        }
        if let Some(reviewer) = row["reviewer"].as_str()
            && row["review_expires_at"]
                .as_i64()
                .is_some_and(|until| until > self.req.now)
            && self.permitted_for(reviewer, "task", &node.path, READ)?
            && self.permitted_for(reviewer, "task", &node.path, APPROVE)?
        {
            return Err(conflict("detached review is already acquired"));
        }
        self.check_detached_work_revision(id, integer(&row, "revision")?)?;
        self.detached_watch(id)?;
        let expiry = self
            .req
            .now
            .checked_add(input.lease_seconds)
            .ok_or_else(Failure::internal)?;
        self.query(
            "UPDATE task_detached_review SET state='reviewing', requeue_reason=NULL, reviewer=?2,
              review_generation=lower(hex(randomblob(32))), review_expires_at=?3, state_since=?4 WHERE task_id=?1",
            &[json!(id), json!(self.req.principal), json!(expiry), json!(self.req.now)],
        )?;
        let mut reply = self.detached_current(id)?;
        self.attach_latest_handoff(id, None, &mut reply)?;
        self.save_detached_receipt(id, &input.operation_id, "acquire", &exact, reply)
    }

    pub(super) fn decide_detached_review(&self, id: &str) -> Result<Value, Failure> {
        self.detached_node(id, APPROVE)?;
        self.require_unprotected_workflow(id)?;
        let input: Decision = self.parse()?;
        evidence(&input.evidence)?;
        let state = match input.decision.as_str() {
            "accepted" => "accepted",
            "changes_requested" => "requeued",
            _ => return Err(Failure::bad_request("invalid detached review decision")),
        };
        let mut exact = vec![
            json!(input.handoff_operation_id),
            json!(input.review_generation),
            json!(input.decision),
            json!(input.evidence),
        ];
        if let Some(feedback) = &input.builder_feedback {
            if state != "requeued" {
                return Err(Failure::bad_request(
                    "builder feedback requires a changes_requested decision",
                ));
            }
            evidence(feedback)?;
            exact.push(json!(feedback));
        }
        if let Some(progress) = &input.progress {
            exact.push(json!(progress));
        }
        if let Some(evidence) = &input.policy_evidence {
            if state != "accepted" {
                return Err(Failure::bad_request(
                    "policy evidence requires an accepted review",
                ));
            }
            exact.push(json!({"policy_evidence": evidence}));
        }
        // Keep the digest input for existing clients unchanged.
        let exact = Value::Array(exact);
        if let Some(reply) = self.detached_replay(id, &input.operation_id, "decision", &exact)? {
            return Ok(reply);
        }
        let row = self.detached_target(id, &input.handoff_operation_id)?;
        if row["state"] != "reviewing"
            || row["reviewer"] != self.req.principal
            || row["review_generation"] != input.review_generation
            || integer(&row, "review_expires_at")? <= self.req.now
        {
            return Err(conflict("detached review acquisition is no longer current"));
        }
        let revision = integer(&row, "revision")?;
        self.check_detached_work_revision(id, revision)?;
        if state == "accepted" {
            self.record_lifecycle_review(
                id,
                detached_policy_binding(&row),
                input.policy_evidence.as_ref(),
            )?;
        }
        let requeue_reason = if state == "requeued" {
            Some("changes_requested")
        } else {
            None
        };
        self.detached_watch(id)?;
        self.query(
            "UPDATE task_detached_review SET state=?2, requeue_reason=?3, state_since=?4 WHERE task_id=?1",
            &[
                json!(id),
                json!(state),
                json!(requeue_reason),
                json!(self.req.now),
            ],
        )?;
        if state == "requeued" {
            self.enqueue_detached_rebuild(id)?;
        }
        let mut reply = self.detached_current(id)?;
        reply["decision"] = json!(input.decision);
        reply["decision_evidence"] = json!(input.evidence);
        if let Some(evidence) = input.policy_evidence {
            reply["policy_evidence"] = json!(evidence);
        }
        if let Some(feedback) = input.builder_feedback {
            reply["builder_feedback"] = json!(feedback);
        }
        if let Some(progress) = &input.progress {
            reply["handoff"] = self.append_handoff(
                id,
                revision,
                &input.review_generation,
                &input.operation_id,
                progress,
                None,
            )?;
        }
        self.save_detached_receipt(id, &input.operation_id, "decision", &exact, reply)
    }

    pub(super) fn resume_detached_review(&self, id: &str) -> Result<Value, Failure> {
        let node = self.detached_node(id, WRITE)?;
        self.require_unprotected_workflow(id)?;
        let input: Resume = self.parse()?;
        evidence(&input.evidence)?;
        let exact = json!([input.handoff_operation_id, input.evidence]);
        if let Some(reply) = self.detached_replay(id, &input.operation_id, "resume", &exact)? {
            return Ok(reply);
        }
        let row = self.detached_target(id, &input.handoff_operation_id)?;
        let next = row["next_owner"]
            .as_str()
            .ok_or_else(|| conflict("detached task is not held"))?;
        let recovery = next != self.req.principal;
        if recovery {
            if self.permitted_for(next, "task", &node.path, WRITE)?
                && self.permitted_for(next, "task", &node.path, READ)?
            {
                return Err(Failure::forbidden());
            }
            self.require_reassignment(&node, &self.task_state(id)?)?;
        }
        if row["state"] != "held" {
            return Err(conflict("detached task is not held"));
        }
        self.detached_watch(id)?;
        self.query(
            "UPDATE task_detached_review SET state='requeued', requeue_reason='resumed', state_since=?2 WHERE task_id=?1",
            &[json!(id), json!(self.req.now)],
        )?;
        self.enqueue_detached_rebuild(id)?;
        let mut reply = self.detached_current(id)?;
        reply["resume_actor"] = json!(self.req.principal);
        reply["resume_evidence"] = json!(input.evidence);
        reply["coordinator_recovery"] = json!(recovery);
        self.attach_latest_handoff(id, None, &mut reply)?;
        self.save_detached_receipt(id, &input.operation_id, "resume", &exact, reply)
    }

    pub(super) fn invalidate_acceptance_and_requeue(&self, id: &str) -> Result<Value, Failure> {
        let node = self.detached_node(id, WRITE)?;
        self.require_unprotected_workflow(id)?;
        let input: InvalidateAcceptance = self.parse()?;
        evidence(&input.evidence)?;
        validate_revision(&input.artifact_head)?;
        if let Some(obs) = &input.observed_head {
            validate_revision(obs)?;
            if obs == &input.artifact_head {
                return Err(Failure::bad_request(
                    "observed head matches accepted artifact head",
                ));
            }
        }
        let exact = match &input.observed_head {
            Some(obs) => json!([
                input.handoff_operation_id,
                input.artifact_head,
                input.evidence,
                obs
            ]),
            None => json!([
                input.handoff_operation_id,
                input.artifact_head,
                input.evidence
            ]),
        };
        if let Some(reply) =
            self.detached_replay(id, &input.operation_id, "invalidate-acceptance", &exact)?
        {
            return Ok(reply);
        }
        let row = self.detached_target(id, &input.handoff_operation_id)?;
        if row["owner"] == self.req.principal || row["reviewer"] == self.req.principal {
            return Err(Failure::forbidden());
        }
        let open = !self
            .query(
                "SELECT 1 FROM nodes WHERE id=?1 AND task_open=1",
                &[json!(id)],
            )?
            .is_empty();
        if !open
            || row["state"] != "accepted"
            || row["artifact_head"] != input.artifact_head
            || self.active_work_lease(id)?.is_some()
            || self.workflow_pin(id)?.is_some()
            || self.task_state(id)?.completed_at.is_some()
        {
            return Err(conflict(
                "no matching open accepted detached artifact to invalidate",
            ));
        }
        let revision = integer(&row, "revision")?;
        self.check_detached_work_revision(id, revision)?;
        if !self.permitted("task", &node.path, READ)? {
            return Err(not_found());
        }
        self.detached_watch(id)?;
        // Keep task_open = 1 and keep reviewer/review_generation populated per AAF-01 Section 3.3/3.4.
        self.query(
            "UPDATE task_detached_review SET state='requeued', requeue_reason='acceptance_invalidated', state_since=?2 WHERE task_id=?1",
            &[json!(id), json!(self.req.now)],
        )?;
        self.enqueue_detached_rebuild(id)?;
        let mut reply = self.detached_current(id)?;
        reply["operation_id"] = json!(input.operation_id);
        reply["invalidation_actor"] = json!(self.req.principal);
        reply["invalidation_evidence"] = json!(input.evidence);
        if let Some(obs) = &input.observed_head {
            reply["observed_head"] = json!(obs);
        }
        self.save_detached_receipt(
            id,
            &input.operation_id,
            "invalidate-acceptance",
            &exact,
            reply,
        )
    }

    pub(super) fn close_detached_review(&self, id: &str) -> Result<Value, Failure> {
        let node = self.detached_node(id, WRITE)?;
        self.require_unprotected_workflow(id)?;
        let input: Closeout = self.parse()?;
        evidence(&input.evidence)?;
        validate_revision(&input.artifact_head)?;
        validate_revision(&input.merge_commit)?;
        let exact = json!([
            input.handoff_operation_id,
            input.artifact_head,
            input.merge_commit,
            input.evidence
        ]);
        if let Some(reply) = self.detached_replay(id, &input.operation_id, "closeout", &exact)? {
            return Ok(reply);
        }
        let row = self.detached_target(id, &input.handoff_operation_id)?;
        if row["owner"] == self.req.principal || row["reviewer"] == self.req.principal {
            return Err(Failure::forbidden());
        }
        if row["state"] != "accepted"
            || row["artifact_head"] != input.artifact_head
            || self.active_work_lease(id)?.is_some()
            || self.workflow_pin(id)?.is_some()
        {
            return Err(conflict(
                "no matching independently accepted detached artifact",
            ));
        }
        self.require_human_condition_released(id)?;
        let revision = integer(&row, "revision")?;
        self.check_detached_work_revision(id, revision)?;
        self.require_lifecycle_review(id, detached_policy_binding(&row))?;
        self.detached_watch(id)?;
        self.query(
            "INSERT INTO task_revision_completions (task_id,revision,generation,owner,completed_at)
             VALUES (?1,?2,?3,?4,?5)",
            &[
                json!(id),
                json!(revision),
                row["generation"].clone(),
                row["owner"].clone(),
                json!(self.req.now),
            ],
        )?;
        self.mark_task_completed(id, &node)?;
        self.query(
            "UPDATE task_detached_review SET state='completed', merge_commit=?2, requeue_reason=NULL, state_since=?3 WHERE task_id=?1",
            &[json!(id), json!(input.merge_commit), json!(self.req.now)],
        )?;
        let mut reply = self.detached_current(id)?;
        reply["closeout_evidence"] = json!(input.evidence);
        self.save_detached_receipt(id, &input.operation_id, "closeout", &exact, reply)
    }

    fn check_detached_work_revision(&self, id: &str, revision: i64) -> Result<(), Failure> {
        let state = self.work_state(id)?.ok_or_else(Failure::internal)?;
        if state.pending_revision.is_some() || state.effective_revision != revision {
            return Err(conflict(
                "detached review ticket revision is no longer current",
            ));
        }
        Ok(())
    }
}

fn check_handoff_binding(claim: &str, generation: &str, revision: i64) -> Result<(), Failure> {
    if !valid_sha256(claim) || !valid_sha256(generation) || revision <= 0 {
        return Err(Failure::bad_request(
            "invalid detached review claim binding",
        ));
    }
    Ok(())
}

fn integer(row: &Value, key: &str) -> Result<i64, Failure> {
    row[key].as_i64().ok_or_else(Failure::internal)
}

fn request_digest(value: &Value) -> String {
    format!("{:x}", Sha256::digest(value.to_string().as_bytes()))
}

fn detached_schema(db: &dyn Db) -> Result<bool, Failure> {
    db.query(
        "SELECT 1 FROM sqlite_schema WHERE name='task_detached_review'",
        &[],
    )
    .map(|rows| !rows.is_empty())
    .map_err(|_| Failure::internal())
}

pub(super) fn detached_review_deadline(db: &dyn Db) -> Result<Option<i64>, Failure> {
    if !detached_schema(db)? {
        return Ok(None);
    }
    Ok(db.query("SELECT min(review_expires_at) AS expires FROM task_detached_review WHERE state='reviewing'", &[])
        .map_err(|_| Failure::internal())?.pop().and_then(|row| row["expires"].as_i64()))
}

pub(super) fn reap_detached_reviews(db: &dyn Db, now: i64) -> Result<(), Failure> {
    if !detached_schema(db)? {
        return Ok(());
    }
    let has_since = !db
        .query(
            "SELECT 1 FROM pragma_table_info('task_detached_review') WHERE name='state_since'",
            &[],
        )
        .map_err(|_| Failure::internal())?
        .is_empty();
    db.query(
        "INSERT OR IGNORE INTO task_watch_dirty(task_id,previous_status)
              SELECT task_id,state FROM task_detached_review
              WHERE state='reviewing' AND review_expires_at <= ?1",
        &[json!(now)],
    )
    .map_err(|_| Failure::internal())?;
    let update = if has_since {
        "UPDATE task_detached_review SET state='awaiting_review', reviewer=NULL,
              review_generation=NULL, review_expires_at=NULL, state_since=?1
              WHERE state='reviewing' AND review_expires_at <= ?1"
    } else {
        "UPDATE task_detached_review SET state='awaiting_review', reviewer=NULL,
              review_generation=NULL, review_expires_at=NULL
              WHERE state='reviewing' AND review_expires_at <= ?1"
    };
    db.query(update, &[json!(now)])
        .map_err(|_| Failure::internal())?;
    Ok(())
}

fn detached_policy_binding(row: &Value) -> Value {
    json!([
        "detached",
        row["revision"],
        row["generation"],
        row["artifact_head"],
        row["review_generation"]
    ])
}
