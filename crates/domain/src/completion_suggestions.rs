use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    Failure, Operation,
    authority::READ,
    forest::{not_found, tree},
    graph_check::guard::guard_request,
    tasks::{accessible_queue_branches, claim_id, task_dependency_gate},
    workflow_packages::{legacy_workflow_gate, unbudgeted_workflow_gate},
    workflow_schedule::AdaptiveBuildScan,
};

const MAX_SCAN: usize = 128;
const MAX_SUGGESTIONS: usize = 5;

fn scope_digest(scope: &str) -> String {
    format!("{:x}", Sha256::digest(scope.as_bytes()))
}

impl Operation<'_> {
    fn completion_suggestion_scope(&self) -> Result<String, Failure> {
        let pool_reads = crate::pools::pool_reads(
            self.db,
            self.req.now,
            &self.req.principal,
            Some("task"),
            None,
            self.evidence,
        )?
        .into_iter()
        .map(|(grant, _)| grant)
        .collect();
        let branches =
            accessible_queue_branches(self.db, self.req.now, &self.req.principal, pool_reads)?;
        serde_json::to_string(&branches).map_err(|_| Failure::internal())
    }

    fn completion_receipt_node(&self, id: &str) -> Result<(), Failure> {
        let node = self.load_node(id)?;
        if tree(&node.path) != "task" || !self.check_permission("task", &node.path, READ, false)? {
            return Err(not_found());
        }
        Ok(())
    }

    pub(super) fn complete_with_suggestions(
        &self,
        id: &str,
        token: &str,
        revision: Option<i64>,
    ) -> Result<Value, Failure> {
        self.completion_receipt_node(id)?;
        let key = claim_id(token);
        if let Some(saved) = self
            .query(
                "SELECT requested_revision, scope_digest, response FROM task_completion_suggestions
             WHERE task_id = ?1 AND principal = ?2 AND claim_id = ?3",
                &[json!(id), json!(self.req.principal), json!(key)],
            )?
            .pop()
        {
            return self.read_completion_suggestions(saved, revision);
        }

        guard_request(self, &["tasks", id, "complete"], || {
            let node = self.check_lease(id, token)?;
            self.consume_event()?;
            let scope = self.completion_suggestion_scope()?;
            let already_completed = self.task_state(id)?.completed_at.is_some();
            self.finish_task(id, &node, revision)?;
            // Every candidate depends directly on this task. If this dependency
            // was incomplete, a ready candidate has transitioned in this transaction.
            let response = if already_completed {
                json!({"id":id,"status":"completed","suggestions":[],"suggestions_truncated":false})
            } else {
                self.find_completion_suggestions(id, &scope)?
            };
            self.query(
                "INSERT INTO task_completion_suggestions
             (task_id, principal, claim_id, requested_revision, scope_digest, response)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                &[
                    json!(id),
                    json!(self.req.principal),
                    json!(key),
                    json!(revision),
                    json!(scope_digest(&scope)),
                    json!(response.to_string()),
                ],
            )?;
            Ok(response)
        })
    }

    fn read_completion_suggestions(
        &self,
        saved: Value,
        revision: Option<i64>,
    ) -> Result<Value, Failure> {
        if saved["requested_revision"] != json!(revision) {
            return Err(Failure::new(
                409,
                "completion receipt requires the original revision",
            ));
        }
        let mut response: Value =
            serde_json::from_str(saved["response"].as_str().ok_or_else(Failure::internal)?)
                .map_err(|_| Failure::internal())?;
        let mut visible = Vec::new();
        let original = response["suggestions"]
            .as_array()
            .ok_or_else(Failure::internal)?;
        for suggestion in original {
            let id = suggestion["id"].as_str().ok_or_else(Failure::internal)?;
            match self.completion_receipt_node(id) {
                Ok(()) => visible.push(suggestion.clone()),
                Err(error) if error.status == 404 => {}
                Err(error) => return Err(error),
            }
        }
        if visible.len() != original.len()
            || saved["scope_digest"].as_str()
                != Some(scope_digest(&self.completion_suggestion_scope()?).as_str())
        {
            response["suggestions_truncated"] = json!(false);
        }
        response["suggestions"] = json!(visible);
        Ok(response)
    }

    fn find_completion_suggestions(&self, id: &str, scope: &str) -> Result<Value, Failure> {
        let rows = self.query(
            concat!(
                "SELECT n.id, n.path, n.priority FROM edges e JOIN nodes n ON n.id = e.from_id
                 WHERE e.to_id = ?1 AND e.kind = 'depends_on' AND n.task_open = 1
                 AND substr(n.path, 1, 6) = '/task/'
                 AND EXISTS (SELECT 1 FROM json_each(?2) branch
                             WHERE substr(n.path, 1, length(branch.value)) = branch.value)
                 AND ",
                task_dependency_gate!(),
                " AND ",
                legacy_workflow_gate!(),
                " AND ",
                unbudgeted_workflow_gate!(),
                " ORDER BY n.priority DESC, n.path LIMIT ?3",
            ),
            &[json!(id), json!(scope), json!(MAX_SCAN + 1)],
        )?;
        let mut truncated = rows.len() > MAX_SCAN;
        let mut suggestions = Vec::new();
        let mut scan = AdaptiveBuildScan::new(self.lifecycle_configured()?);
        for row in rows.into_iter().take(MAX_SCAN) {
            let path = row["path"].as_str().ok_or_else(Failure::internal)?;
            let priority = row["priority"].as_i64().ok_or_else(Failure::internal)?;
            if !self.check_permission("task", path, READ, false)?
                || !self.exact_ready_task_with_scan(path, priority, &mut scan)?
            {
                continue;
            }
            if suggestions.len() == MAX_SUGGESTIONS {
                truncated = true;
                break;
            }
            suggestions.push(row);
        }
        Ok(
            json!({"id":id,"status":"completed","suggestions":suggestions,"suggestions_truncated":truncated}),
        )
    }
}
