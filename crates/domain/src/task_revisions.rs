use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    Failure, Operation, Request,
    authority::{CLAIM, Grant, READ, WRITE},
    forest::{StoredNode, not_found, tree},
};

#[derive(Deserialize)]
pub(super) struct WorkState {
    pub(super) effective_revision: i64,
    pub(super) pending_revision: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ack {
    token: String,
    revision: i64,
}

struct ProposalAuthority {
    generation: String,
    write_grant: String,
    ancestor_grant: Option<String>,
}

impl Operation<'_> {
    pub(super) fn work_state(&self, id: &str) -> Result<Option<WorkState>, Failure> {
        let row = self.query(
            "SELECT effective_revision, pending_revision FROM task_work_state WHERE task_id = ?1",
            &[json!(id)],
        )?.pop();
        let Some(row) = row else {
            return Ok(None);
        };
        let mut state: WorkState = serde_json::from_value(row).map_err(|_| Failure::internal())?;
        if let Some(pending) = state.pending_revision
            && !self.proposal_authority_live(id, pending)?
        {
            state.pending_revision = None;
        }
        Ok(Some(state))
    }

    pub(super) fn effective_work_revision(&self, id: &str) -> Result<Option<i64>, Failure> {
        Ok(self
            .query(
                "SELECT effective_revision FROM task_work_state WHERE task_id = ?1",
                &[json!(id)],
            )?
            .pop()
            .and_then(|row| row["effective_revision"].as_i64()))
    }

    pub(super) fn active_work_lease(&self, id: &str) -> Result<Option<Value>, Failure> {
        let row = self.query(
            "SELECT lease.owner, lease.generation, lease.claim_grant_id, lease.claim_lineage, lease.expires_at,
                    node.path,node.document
             FROM task_leases lease JOIN nodes node ON node.id = lease.task_id
             WHERE lease.task_id = ?1 AND lease.expires_at > ?2",
            &[json!(id), json!(self.req.now)],
        )?.pop();
        let Some(Value::Object(mut lease)) = row else {
            return Ok(None);
        };
        let path = lease.remove("path").ok_or_else(Failure::internal)?;
        let document = lease.remove("document").ok_or_else(Failure::internal)?;
        let owner = lease["owner"].as_str().ok_or_else(Failure::internal)?;
        if self
            .retained_claim_eligibility(
                path.as_str().ok_or_else(Failure::internal)?,
                document.as_str().ok_or_else(Failure::internal)?,
                owner,
                &lease["generation"],
            )
            .is_err()
        {
            return Ok(None);
        }
        Ok(Some(Value::Object(lease)))
    }

    pub(super) fn claim_authority(&self, path: &str) -> Result<(String, String), Failure> {
        let grant = self.narrowest_grant(path, CLAIM)?;
        let lineage = self.claim_lineage(&grant.id)?;
        Ok((grant.id, lineage.to_string()))
    }

    fn narrowest_grant(&self, path: &str, action: u8) -> Result<Grant, Failure> {
        self.effective_grants()?
            .into_iter()
            .filter(|grant| grant.actions & action != 0 && path.starts_with(&grant.branch))
            .min_by(|a, b| {
                b.branch
                    .len()
                    .cmp(&a.branch.len())
                    .then_with(|| a.id.cmp(&b.id))
            })
            .ok_or_else(Failure::forbidden)
    }

    pub(super) fn claim_lineage(&self, grant_id: &str) -> Result<Value, Failure> {
        Ok(json!(self.query(
            "WITH RECURSIVE lineage(id, parent_id, issuer, recipient, depth) AS (
                 SELECT g.id, coalesce(g.parent_id,p.parent_id), g.issuer, g.recipient, 1
                 FROM grants g LEFT JOIN projected_grant_parents p ON p.grant_id=g.id WHERE g.id = ?1
                 UNION ALL
                 SELECT g.id, coalesce(g.parent_id,p.parent_id), g.issuer, g.recipient, l.depth + 1
                 FROM lineage l JOIN grants g ON g.id=l.parent_id
                 LEFT JOIN projected_grant_parents p ON p.grant_id=g.id WHERE l.depth < 32
             )
             SELECT id, parent_id, issuer, recipient FROM lineage ORDER BY depth",
            &[json!(grant_id)],
        )?))
    }

    fn proposal_authority(&self, lease: &Value, path: &str) -> Result<ProposalAuthority, Failure> {
        let other_holder = || Failure::new(409, "task is held by another claimant");
        let grant = lease["claim_grant_id"].as_str().ok_or_else(other_holder)?;
        let lineage = lease["claim_lineage"].as_str().ok_or_else(other_holder)?;
        let saved: Vec<Value> = serde_json::from_str(lineage).map_err(|_| Failure::internal())?;
        if self.live_grant(grant)?.is_none() || self.claim_lineage(grant)? != json!(saved) {
            return Err(other_holder());
        }
        let ancestor = saved
            .iter()
            .find(|entry| entry["issuer"] == self.req.principal)
            .ok_or_else(other_holder)?;
        Ok(ProposalAuthority {
            generation: lease["generation"]
                .as_str()
                .ok_or_else(Failure::internal)?
                .to_owned(),
            write_grant: self.narrowest_grant(path, WRITE)?.id,
            ancestor_grant: ancestor["parent_id"].as_str().map(str::to_owned),
        })
    }

    fn proposal_authority_live(&self, id: &str, revision: i64) -> Result<bool, Failure> {
        let row = self
            .query(
                "SELECT r.author, r.proposal_write_grant_id, r.proposal_ancestor_grant_id,
                    a.claim_lineage, n.path
             FROM task_work_revisions r
             JOIN task_claim_acquisitions a ON a.generation = r.proposal_generation
             JOIN nodes n ON n.id = r.task_id
             WHERE r.task_id = ?1 AND r.revision = ?2",
                &[json!(id), json!(revision)],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        let write_id = row["proposal_write_grant_id"]
            .as_str()
            .ok_or_else(Failure::internal)?;
        let path = row["path"].as_str().ok_or_else(Failure::internal)?;
        if !self.live_grant(write_id)?.is_some_and(|grant| {
            grant.recipient == row["author"]
                && grant.actions & WRITE != 0
                && path.starts_with(&grant.branch)
        }) {
            return Ok(false);
        }

        // Check the proposing ancestor's portion of the original chain. A
        // takeover can revoke the displaced holder's leaf grant without
        // changing the authority under which the parent made the proposal.
        let Some(ancestor) = row["proposal_ancestor_grant_id"].as_str() else {
            return Ok(true);
        };
        if self.live_grant(ancestor)?.is_none() {
            return Ok(false);
        }
        let lineage = row["claim_lineage"]
            .as_str()
            .ok_or_else(Failure::internal)?;
        let saved: Vec<Value> = serde_json::from_str(lineage).map_err(|_| Failure::internal())?;
        let index = saved
            .iter()
            .position(|entry| entry["id"] == ancestor)
            .ok_or_else(Failure::internal)?;
        Ok(self.claim_lineage(ancestor)? == json!(saved[index..]))
    }

    pub(super) fn secret_authoring_revision_document(
        &self,
        node: &StoredNode,
    ) -> Result<Value, Failure> {
        let document = match self.work_state(&node.id)? {
            Some(state) => {
                let head = state.pending_revision.unwrap_or(state.effective_revision);
                self.revision_content(&self.revision_row(&node.id, head)?)?
            }
            None => {
                self.require_original_document(&node.id)?;
                node.response()?
            }
        };
        Ok(document["document"].clone())
    }

    fn current_work_content(&self, node: &StoredNode) -> Result<Value, Failure> {
        self.require_original_document(&node.id)?;
        let assignee = self
            .query(
                "SELECT assignee FROM task_state WHERE task_id = ?1",
                &[json!(node.id)],
            )?
            .pop()
            .map_or(Value::Null, |row| row["assignee"].clone());
        let edges = self.query(
            "SELECT e.kind, e.to_id, n.path FROM edges e JOIN nodes n ON n.id = e.to_id
             WHERE e.from_id = ?1 ORDER BY e.kind, e.to_id",
            &[json!(node.id)],
        )?;
        let mut content = node.response()?;
        content
            .as_object_mut()
            .ok_or_else(Failure::internal)?
            .remove("priority");
        content["assignee"] = assignee;
        content["edges"] = json!(edges);
        Ok(content)
    }

    fn store_work_revision(
        &self,
        id: &str,
        revision: i64,
        content: &Value,
        authority: Option<&ProposalAuthority>,
    ) -> Result<(), Failure> {
        self.query(
            "INSERT INTO task_work_revisions
             (task_id, revision, author, recorded_at, content, proposal_generation,
              proposal_write_grant_id, proposal_ancestor_grant_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            &[
                json!(id),
                json!(revision),
                json!(self.req.principal),
                json!(self.req.now),
                json!(content.to_string()),
                json!(authority.map(|authority| &authority.generation)),
                json!(authority.map(|authority| &authority.write_grant)),
                json!(authority.and_then(|authority| authority.ancestor_grant.as_deref())),
            ],
        )?;
        Ok(())
    }

    pub(super) fn ensure_work_revision(&self, node: &StoredNode) -> Result<(), Failure> {
        self.ensure_claim_work_revision(node, false)
    }

    pub(super) fn ensure_claim_work_revision(
        &self,
        node: &StoredNode,
        linked: bool,
    ) -> Result<(), Failure> {
        if self.work_state(&node.id)?.is_some() {
            return Ok(());
        }
        self.store_work_revision(
            &node.id,
            node.version,
            &self.current_work_content(node)?,
            None,
        )?;
        if linked {
            self.query(
                "INSERT INTO rdf_linked_claim_context(task_id) VALUES (?1)",
                &[json!(node.id)],
            )?;
        }
        self.pin_revision_context(&node.id, node.version)?;
        self.query(
            "INSERT INTO task_work_state (task_id, effective_revision) VALUES (?1, ?2)",
            &[json!(node.id), json!(node.version)],
        )?;
        Ok(())
    }

    fn revision_row(&self, id: &str, revision: i64) -> Result<Value, Failure> {
        self.query(
            "SELECT revision, author, recorded_at, content, proposal_generation FROM task_work_revisions
             WHERE task_id = ?1 AND revision = ?2",
            &[json!(id), json!(revision)],
        )?
        .pop()
        .ok_or_else(not_found)
    }

    pub(super) fn work_revision_content(&self, id: &str, revision: i64) -> Result<Value, Failure> {
        self.revision_content(&self.revision_row(id, revision)?)
    }

    pub(super) fn visible_work_task(&self, id: &str, revision: i64) -> Result<Value, Failure> {
        let mut revision = self.visible_revision(&self.revision_row(id, revision)?)?;
        Ok(revision["task"].take())
    }

    fn revision_content(&self, row: &Value) -> Result<Value, Failure> {
        serde_json::from_str(row["content"].as_str().ok_or_else(Failure::internal)?)
            .map_err(|_| Failure::internal())
    }

    fn visible_revision(&self, row: &Value) -> Result<Value, Failure> {
        let mut task = self.revision_content(row)?;
        task.as_object_mut()
            .ok_or_else(Failure::internal)?
            .remove("assignment_change");
        let branches = self.read_branches()?;
        let edges = task["edges"].as_array_mut().ok_or_else(Failure::internal)?;
        edges.retain(|edge| {
            edge["path"]
                .as_str()
                .is_some_and(|path| branches.iter().any(|branch| path.starts_with(branch)))
        });
        for edge in edges {
            edge.as_object_mut()
                .ok_or_else(Failure::internal)?
                .remove("path");
        }
        Ok(
            json!({"revision":row["revision"], "author":row["author"], "recorded_at":row["recorded_at"], "task":task}),
        )
    }

    pub(super) fn describe_work_state(&self, id: &str, reply: &mut Value) -> Result<(), Failure> {
        let Some(state) = self.work_state(id)? else {
            return Ok(());
        };
        reply["revision"] = json!(state.effective_revision);
        reply["pending_revision"] = match state.pending_revision {
            Some(revision) => {
                let effective =
                    self.visible_revision(&self.revision_row(id, state.effective_revision)?)?;
                let mut pending = self.visible_revision(&self.revision_row(id, revision)?)?;
                let changed: Vec<_> = ["title", "document", "assignee", "edges"]
                    .into_iter()
                    .filter(|field| effective["task"][field] != pending["task"][field])
                    .collect();
                pending["changed_fields"] = json!(changed);
                pending
            }
            None => Value::Null,
        };
        Ok(())
    }

    pub(super) fn get_work_revision(&self, id: &str, revision: &str) -> Result<Value, Failure> {
        let node = self.load_node(id)?;
        if tree(&node.path) != "task" || !self.permitted("task", &node.path, READ)? {
            return Err(not_found());
        }
        let revision = if revision == "effective" {
            self.effective_work_revision(id)?.ok_or_else(not_found)?
        } else {
            revision.parse::<i64>().map_err(|_| not_found())?
        };
        let row = self.revision_row(id, revision)?;
        let mut result = self.visible_revision(&row)?;
        // An effective proposal retains the generation to which it was made.
        // This lets the holder distinguish acknowledgment from a direct edit.
        result["proposal_generation"] = row["proposal_generation"].clone();
        result["completion"] = self
            .query(
                "SELECT generation, owner, completed_at FROM task_revision_completions
             WHERE task_id = ?1 AND revision = ?2",
                &[json!(id), json!(revision)],
            )?
            .pop()
            .unwrap_or(Value::Null);
        #[cfg(feature = "workflow-role-preview")]
        if result["completion"].is_null()
            && let Some(completion) = self.workflow_closeout_completion(id, revision)?
        {
            result["completion"] = completion;
        }
        result["context"] = self.archived_revision_context(id, revision)?;
        Ok(result)
    }

    pub(super) fn revise_claimed_content(
        &self,
        node: &StoredNode,
        expected: Option<i64>,
        token: Option<&str>,
        edit: impl FnOnce(&mut Value) -> Result<(), Failure>,
    ) -> Result<Value, Failure> {
        let lease = self
            .active_work_lease(&node.id)?
            .ok_or_else(|| Failure::new(409, "acquire the ticket before revising it"))?;
        let owner = lease["owner"].as_str().ok_or_else(Failure::internal)?;
        let holder = owner == self.req.principal;
        let authority = if holder {
            self.check_lease(
                &node.id,
                token.ok_or_else(|| {
                    Failure::new(409, "revision requires the current lease token")
                })?,
            )?;
            None
        } else {
            if token.is_some() {
                return Err(Failure::new(409, "lease is no longer current"));
            }
            Some(self.proposal_authority(&lease, &node.path)?)
        };
        self.ensure_work_revision(node)?;
        let state = self.work_state(&node.id)?.ok_or_else(Failure::internal)?;
        self.query(
            "UPDATE task_claim_acquisitions SET acquired_revision = ?2
             WHERE generation = ?1 AND acquired_revision IS NULL",
            &[lease["generation"].clone(), json!(state.effective_revision)],
        )?;
        let head = state.pending_revision.unwrap_or(state.effective_revision);
        if expected != Some(head) {
            return Err(work_conflict(head, "ticket revision conflict"));
        }
        if holder && state.pending_revision.is_some() {
            return Err(work_conflict(
                head,
                "acknowledge the pending revision before editing",
            ));
        }

        let mut content = self.revision_content(&self.revision_row(&node.id, head)?)?;
        if state.pending_revision.is_none() {
            content["assignee"] = self.current_work_content(node)?["assignee"].clone();
            content
                .as_object_mut()
                .ok_or_else(Failure::internal)?
                .remove("assignment_change");
        }
        let previous_document = content["document"].clone();
        edit(&mut content)?;
        self.preserve_claim_requirements(&node.id, &previous_document, &content["document"])?;
        let last = self
            .query(
                "SELECT max(revision) AS revision FROM task_work_revisions WHERE task_id = ?1",
                &[json!(node.id)],
            )?
            .pop()
            .and_then(|row| row["revision"].as_i64())
            .ok_or_else(Failure::internal)?;
        let revision = last
            .checked_add(1)
            .filter(|revision| *revision <= 9_007_199_254_740_991)
            .ok_or_else(|| work_conflict(head, "ticket revision exhausted"))?;
        content["version"] = json!(node.version + 1);
        self.store_work_revision(&node.id, revision, &content, authority.as_ref())?;
        if holder {
            self.pin_revision_context(&node.id, revision)?;
            self.apply_work_content(node, &content, &self.req.principal)?;
        } else {
            let req = Request {
                method: self.req.method.clone(),
                route: self.req.route.clone(),
                body: Vec::new(),
                principal: owner.to_owned(),
                event_id: String::new(),
                valid_until: self.req.valid_until,
                now: self.req.now,
                operator: self.req.operator.clone(),
            };
            Operation::new(self.db, &req, self.project, self.now_micros)
                .pin_revision_context(&node.id, revision)?;
        }
        self.query(
            if holder {
                "UPDATE task_work_state SET effective_revision = ?2, pending_revision = NULL WHERE task_id = ?1"
            } else {
                "UPDATE task_work_state SET pending_revision = ?2 WHERE task_id = ?1"
            },
            &[json!(node.id), json!(revision)],
        )?;
        if self.permitted("task", &node.path, READ)? {
            let mut reply = self.visible_task_node(&self.load_node(&node.id)?)?;
            self.describe_work_state(&node.id, &mut reply)?;
            Ok(reply)
        } else {
            Ok(json!({"id":node.id, "revision":revision}))
        }
    }

    fn apply_work_content(
        &self,
        node: &StoredNode,
        content: &Value,
        author: &str,
    ) -> Result<(), Failure> {
        if content["assignment_change"] == true {
            let assignee = content["assignee"].as_str().ok_or_else(Failure::internal)?;
            if self.key_revoked(assignee)? {
                return Err(Failure::forbidden());
            }
            let state = self.task_state(&node.id)?;
            if state.assignee.as_deref() != Some(assignee) {
                self.assign_as(&node.id, assignee, author)?;
                if self
                    .active_work_lease(&node.id)?
                    .is_some_and(|lease| lease["owner"] != assignee)
                {
                    self.query(
                        "DELETE FROM task_leases WHERE task_id = ?1",
                        &[json!(node.id)],
                    )?;
                }
                self.revoke_handoff_grants(&node.id)?;
            }
        }
        let mut dependencies_changed = false;
        for edge in content["edges"].as_array().ok_or_else(Failure::internal)? {
            let kind = edge["kind"].as_str().ok_or_else(Failure::internal)?;
            let target = edge["to_id"].as_str().ok_or_else(Failure::internal)?;
            if kind == "depends_on" {
                self.check_dependency_cycle(&node.id, target)?;
            }
            let inserted = self.query(
                "INSERT INTO edges (from_id, to_id, kind) VALUES (?1, ?2, ?3)
                 ON CONFLICT(from_id, to_id, kind) DO NOTHING RETURNING kind",
                &[json!(node.id), json!(target), json!(kind)],
            )?;
            dependencies_changed |= kind == "depends_on" && !inserted.is_empty();
        }
        if dependencies_changed {
            self.query(
                "DELETE FROM task_leases WHERE task_id = ?1 AND EXISTS (
                     SELECT 1 FROM edges e LEFT JOIN task_state d ON d.task_id = e.to_id
                     WHERE e.from_id = ?1 AND e.kind = 'depends_on' AND d.completed_at IS NULL
                     AND NOT EXISTS (SELECT 1 FROM task_retained_review_satisfied s WHERE s.task_id=e.to_id)
                 )",
                &[json!(node.id)],
            )?;
        }
        let title = content["title"].as_str().ok_or_else(Failure::internal)?;
        let previous = serde_json::from_str(&node.document).map_err(|_| Failure::internal())?;
        self.preserve_claim_requirements(&node.id, &previous, &content["document"])?;
        let document = content["document"].to_string();
        let updated = self.query(
            "UPDATE nodes SET title = ?2, document = ?3, version = version + 1
             WHERE id = ?1 AND version < 9007199254740991 RETURNING version",
            &[json!(node.id), json!(title), json!(document)],
        )?;
        if updated.is_empty() {
            return Err(Failure::new(409, "node version exhausted"));
        }
        self.record_local_document_revision(
            &node.id,
            node.title != title,
            &node.document,
            &document,
        )
    }

    pub(super) fn ack_work_revision(&self, id: &str) -> Result<Value, Failure> {
        let Ack { token, revision } = self.parse()?;
        let node = self.check_lease(id, &token)?;
        if !self.permitted("task", &node.path, READ)? {
            return Err(not_found());
        }
        let state = self
            .work_state(id)?
            .ok_or_else(|| Failure::new(409, "no pending revision"))?;
        if state.pending_revision != Some(revision) {
            return Err(work_conflict(
                state.pending_revision.unwrap_or(state.effective_revision),
                "no matching pending revision",
            ));
        }
        let row = self.revision_row(id, revision)?;
        let content = self.revision_content(&row)?;
        self.apply_work_content(
            &node,
            &content,
            row["author"].as_str().ok_or_else(Failure::internal)?,
        )?;
        self.query(
            "UPDATE task_work_state SET effective_revision = ?2, pending_revision = NULL WHERE task_id = ?1",
            &[json!(id), json!(revision)],
        )?;
        let mut reply = self.visible_task_node(&self.load_node(id)?)?;
        self.describe_work_state(id, &mut reply)?;
        Ok(reply)
    }

    pub(super) fn withdraw_work_revision(&self, id: &str) -> Result<Value, Failure> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Withdrawal {
            revision: i64,
        }

        let Withdrawal { revision } = self.parse()?;
        let node = self.load_node(id)?;
        if tree(&node.path) != "task" {
            return Err(not_found());
        }
        if !self.permitted("task", &node.path, WRITE)? {
            return Err(self.denied_node_mutation(&node.path)?);
        }
        if self.active_work_lease(id)?.is_none() {
            return Err(Failure::new(409, "no active claim"));
        }
        let state = self
            .work_state(id)?
            .ok_or_else(|| Failure::new(409, "no pending revision"))?;
        if state.pending_revision != Some(revision) {
            return Err(work_conflict(
                state.pending_revision.unwrap_or(state.effective_revision),
                "no matching pending revision",
            ));
        }
        let row = self.revision_row(id, revision)?;
        if row["author"] != self.req.principal {
            return Err(Failure::forbidden());
        }
        self.query(
            "UPDATE task_work_state SET pending_revision = NULL WHERE task_id = ?1",
            &[json!(id)],
        )?;
        Ok(json!({"id":id,"revision":state.effective_revision,"pending_revision":null}))
    }

    pub(super) fn reject_claimed_mutation(&self, node: &StoredNode) -> Result<(), Failure> {
        if self.detached_review_blocks_claim(&node.id)? {
            return Err(Failure::new(
                409,
                "task revision is held for detached review",
            ));
        }
        if tree(&node.path) == "task"
            && (self.active_work_lease(&node.id)?.is_some()
                || (self.work_state(&node.id)?.is_some()
                    && self.task_state(&node.id)?.completed_at.is_none()))
        {
            let state = self.work_state(&node.id)?;
            let revision = state.map_or(node.version, |state| {
                state.pending_revision.unwrap_or(state.effective_revision)
            });
            return Err(work_conflict(
                revision,
                "task has retained work; use an explicit ticket revision",
            ));
        }
        Ok(())
    }

    pub(super) fn record_work_completion(
        &self,
        node: &StoredNode,
        expected: Option<i64>,
    ) -> Result<(), Failure> {
        self.ensure_work_revision(node)?;
        let state = self.work_state(&node.id)?.ok_or_else(Failure::internal)?;
        if let Some(pending) = state.pending_revision {
            return Err(work_conflict(
                pending,
                "acknowledge the pending revision before completing",
            ));
        }
        let acquired = self
            .query(
                "SELECT a.acquired_revision FROM task_leases l
             JOIN task_claim_acquisitions a ON a.generation = l.generation WHERE l.task_id = ?1",
                &[json!(node.id)],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        let expected = expected
            .or_else(|| acquired["acquired_revision"].as_i64())
            .unwrap_or(state.effective_revision);
        if expected != state.effective_revision {
            return Err(work_conflict(
                state.effective_revision,
                "ticket revision conflict",
            ));
        }
        self.query(
            "INSERT INTO task_revision_completions (task_id, revision, generation, owner, completed_at)
             SELECT ?1, ?2, generation, owner, ?3 FROM task_leases WHERE task_id = ?1",
            &[json!(node.id), json!(state.effective_revision), json!(self.req.now)],
        )?;
        Ok(())
    }
}

fn work_conflict(revision: i64, error: &str) -> Failure {
    let mut failure = Failure::new(409, error);
    failure.body["revision"] = json!(revision);
    failure
}
