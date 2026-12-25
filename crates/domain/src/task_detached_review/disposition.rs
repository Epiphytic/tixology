use super::*;
use serde::Serialize;

pub(super) const AUTHORIZE: &str = "retire-authorization";
pub(super) const RETIRE: &str = "retire";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    handoff_operation_id: String,
    revision: i64,
    generation: String,
    review_generation: String,
    artifact_head: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    replacement_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    replacement_revision: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    replacement_generation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    replacement_commit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    replacement_tree: Option<String>,
    reason: String,
    evidence: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Authorize {
    operation_id: String,
    coordinator: String,
    #[serde(flatten)]
    binding: Binding,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Retire {
    operation_id: String,
    authorization_operation_id: String,
    #[serde(flatten)]
    binding: Binding,
}

enum Replacement<'a> {
    Ticket {
        id: &'a str,
        revision: i64,
        generation: &'a str,
    },
    Git {
        commit: &'a str,
        tree: &'a str,
    },
}

impl Binding {
    fn replacement(&self) -> Result<Replacement<'_>, Failure> {
        match (
            self.replacement_id.as_deref(),
            self.replacement_revision,
            self.replacement_generation.as_deref(),
            self.replacement_commit.as_deref(),
            self.replacement_tree.as_deref(),
        ) {
            (Some(id), Some(revision), Some(generation), None, None)
                if revision > 0 && valid_sha256(generation) =>
            {
                validate_id(id)?;
                Ok(Replacement::Ticket {
                    id,
                    revision,
                    generation,
                })
            }
            (None, None, None, Some(commit), Some(tree)) if commit.len() == tree.len() => {
                validate_revision(commit)?;
                validate_revision(tree)?;
                Ok(Replacement::Git { commit, tree })
            }
            _ => Err(Failure::bad_request(
                "supply one complete ticket or Git replacement binding",
            )),
        }
    }

    fn validate(&self, id: &str) -> Result<(), Failure> {
        operation_id(&self.handoff_operation_id)?;
        validate_revision(&self.artifact_head)?;
        let replacement = self.replacement()?;
        if !valid_sha256(&self.generation)
            || !valid_sha256(&self.review_generation)
            || self.revision <= 0
            || matches!(replacement, Replacement::Ticket { id: replacement, .. } if id == replacement)
            || self.reason.trim().is_empty()
            || self.reason.len() > 4096
            || self.evidence.is_empty()
            || self.evidence.len() > 16
            || self
                .evidence
                .iter()
                .any(|entry| entry.trim().is_empty() || entry.len() > 2048)
        {
            return Err(Failure::bad_request(
                "invalid retained review disposition binding",
            ));
        }
        Ok(())
    }
}

impl Operation<'_> {
    fn retained_disposition_target(
        &self,
        node: &StoredNode,
        binding: &Binding,
    ) -> Result<(Value, Value, Option<i64>), Failure> {
        let id = &node.id;
        self.require_unprotected_workflow(id)?;
        self.require_human_condition_released(id)?;
        let row = self.detached_target(id, &binding.handoff_operation_id)?;
        let open = !self
            .query(
                "SELECT 1 FROM nodes WHERE id=?1 AND task_open=1",
                &[json!(id)],
            )?
            .is_empty();
        if !open
            || row["state"] != "accepted"
            || row["revision"] != binding.revision
            || row["generation"] != binding.generation
            || row["review_generation"] != binding.review_generation
            || row["artifact_head"] != binding.artifact_head
            || self.active_work_lease(id)?.is_some()
            || self.task_state(id)?.completed_at.is_some()
            || self.has_unsuccessful_resolution(id)?
        {
            return Err(conflict(
                "no matching independently accepted retained artifact",
            ));
        }
        self.check_detached_work_revision(id, binding.revision)?;
        let replacement = match binding.replacement()? {
            Replacement::Ticket {
                id: replacement_id,
                revision,
                generation,
            } => {
                self.detached_node(replacement_id, READ)?;
                self.check_replacement(id, replacement_id)?;
                self.query(
                    "SELECT c.completed_at,c.owner,n.path FROM task_revision_completions c
                     JOIN task_work_state w ON w.task_id=c.task_id AND w.effective_revision=c.revision
                     JOIN task_state s ON s.task_id=c.task_id AND s.completed_at=c.completed_at
                     JOIN nodes n ON n.id=c.task_id AND n.task_open=0
                     WHERE c.task_id=?1 AND c.revision=?2 AND c.generation=?3 AND w.pending_revision IS NULL
                     AND NOT EXISTS (SELECT 1 FROM task_resolution_current r
                                     WHERE r.task_id=c.task_id AND r.outcome<>'fixed')",
                    &[json!(replacement_id),json!(revision),json!(generation)],
                )?.pop().ok_or_else(|| conflict("replacement completion is not authoritative at the reviewed revision"))?
            }
            Replacement::Git { commit, tree } => json!({"commit":commit,"tree":tree}),
        };
        let decision = self.query(
            "SELECT response FROM task_detached_review_receipts
             WHERE task_id=?1 AND actor=?2 AND action='decision'
               AND json_extract(response,'$.handoff_operation_id')=?3
               AND json_extract(response,'$.review_generation')=?4
               AND json_extract(response,'$.decision')='accepted' LIMIT 2",
            &[
                json!(id),
                row["reviewer"].clone(),
                json!(binding.handoff_operation_id),
                json!(binding.review_generation),
            ],
        )?;
        let [decision] = decision.as_slice() else {
            return Err(conflict(
                "independent acceptance evidence is missing or ambiguous",
            ));
        };
        let snapshot = json!({
            "retained": row,
            "retained_path": node.path,
            "retained_version": node.version,
            "accepted_decision_sha256": request_digest(&decision["response"]),
            "replacement": replacement,
        });
        let replacement_path = replacement["path"].as_str();
        let completion = replacement["completed_at"].as_i64();
        Ok((
            row,
            json!({
                "snapshot_sha256": request_digest(&snapshot),
                "replacement_path": replacement_path,
            }),
            completion,
        ))
    }

    fn retained_replacement_visible(&self, actor: &str, snapshot: &Value) -> Result<bool, Failure> {
        match snapshot["replacement_path"].as_str() {
            Some(path) => self.permitted_for(actor, "task", path, READ),
            None => Ok(true),
        }
    }

    pub(crate) fn authorize_retained_disposition(&self, id: &str) -> Result<Value, Failure> {
        let node = self.detached_node(id, APPROVE)?;
        let input: Authorize = self.parse()?;
        input.binding.validate(id)?;
        validate_principal(&input.coordinator)?;
        if input.coordinator == self.req.principal {
            return Err(Failure::forbidden());
        }
        let exact = json!([input.coordinator, input.binding]);
        if let Some(reply) = self.detached_replay(id, &input.operation_id, AUTHORIZE, &exact)? {
            return Ok(reply);
        }
        let (row, snapshot, completed_at) =
            self.retained_disposition_target(&node, &input.binding)?;
        if row["owner"] == self.req.principal
            || row["owner"] == input.coordinator
            || !self.permitted_for(&input.coordinator, "task", &node.path, READ)?
            || !self.permitted_for(&input.coordinator, "task", &node.path, WRITE)?
            || !self.retained_replacement_visible(&input.coordinator, &snapshot)?
        {
            return Err(Failure::forbidden());
        }
        let reply = json!({
            "task_id": id, "operation_id": input.operation_id, "approver": self.req.principal,
            "coordinator": input.coordinator, "binding": input.binding, "retained_snapshot": snapshot,
            "replacement_completed_at": completed_at, "event_id": self.req.event_id,
        });
        self.consume_event()?;
        self.save_detached_receipt(id, &input.operation_id, AUTHORIZE, &exact, reply)
    }

    pub(crate) fn retire_retained_review(&self, id: &str) -> Result<Value, Failure> {
        let node = self.detached_node(id, WRITE)?;
        let input: Retire = self.parse()?;
        input.binding.validate(id)?;
        let exact = json!([input.authorization_operation_id, input.binding]);
        if let Some(reply) = self.detached_replay(id, &input.operation_id, RETIRE, &exact)? {
            return Ok(reply);
        }
        crate::graph_check::guard::guard_planned_graph(
            self,
            || self.commit_retained_disposition(&node, &input, &exact),
            |receipt, _| Ok(receipt),
        )
    }

    fn commit_retained_disposition(
        &self,
        node: &StoredNode,
        input: &Retire,
        exact: &Value,
    ) -> Result<Value, Failure> {
        let id = &node.id;
        let receipt = self
            .detached_receipt(id, &input.authorization_operation_id)?
            .filter(|row| row["action"] == AUTHORIZE)
            .ok_or_else(|| conflict("retained disposition authorization is missing"))?;
        let authorization: Value =
            serde_json::from_str(receipt["response"].as_str().ok_or_else(Failure::internal)?)
                .map_err(|_| Failure::internal())?;
        let approver = receipt["actor"].as_str().ok_or_else(Failure::internal)?;
        if approver == self.req.principal
            || authorization["coordinator"] != self.req.principal
            || !self.permitted_for(approver, "task", &node.path, READ)?
            || !self.permitted_for(approver, "task", &node.path, APPROVE)?
        {
            return Err(Failure::forbidden());
        }
        let (row, snapshot, completed_at) =
            self.retained_disposition_target(node, &input.binding)?;
        if row["owner"] == self.req.principal || row["owner"] == approver {
            return Err(Failure::forbidden());
        }
        if authorization["binding"] != json!(input.binding)
            || authorization["retained_snapshot"] != snapshot
            || authorization["replacement_completed_at"] != json!(completed_at)
            || !self.retained_replacement_visible(approver, &snapshot)?
        {
            return Err(conflict(
                "authorization does not match the exact retained review and replacement",
            ));
        }
        self.consume_event()?;
        self.save_retained_supersession(
            node,
            input.binding.replacement_id.as_deref(),
            &input.binding.reason,
            &input.binding.evidence,
            &request_digest(exact),
        )?;
        self.query(
            "INSERT INTO task_retained_review_dispositions
             (event_id,task_id,handoff_operation_id,replacement_id,replacement_revision,
              replacement_generation,replacement_completed_at,replacement_commit,replacement_tree)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            &[
                json!(self.req.event_id),
                json!(id),
                json!(input.binding.handoff_operation_id),
                json!(input.binding.replacement_id),
                json!(input.binding.replacement_revision),
                json!(input.binding.replacement_generation),
                json!(completed_at),
                json!(input.binding.replacement_commit),
                json!(input.binding.replacement_tree),
            ],
        )?;
        self.query(
            "UPDATE task_detached_review SET state='requeued', requeue_reason=NULL, state_since=?2 WHERE task_id=?1",
            &[json!(id), json!(self.req.now)],
        )?;
        self.query(
            "INSERT OR IGNORE INTO task_queue_dirty(task_id)
             SELECT from_id FROM edges WHERE to_id=?1 AND kind='depends_on'",
            &[json!(id)],
        )?;
        let mut reply = self.detached_current(id)?;
        reply["state"] = json!("retired");
        reply["operation_id"] = json!(input.operation_id);
        reply["resolution_event_id"] = json!(self.req.event_id);
        reply["retirement_binding"] = json!(input.binding);
        reply["authorization"] = authorization;
        reply["coordinator"] = json!(self.req.principal);
        self.save_detached_receipt(id, &input.operation_id, RETIRE, exact, reply)
    }
}
