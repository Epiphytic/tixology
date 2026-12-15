use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    Failure, Operation,
    authority::READ,
    forest::{StoredNode, not_found, tree},
    task_progress::ProgressInputs,
    tasks::MAX_SAFE_INTEGER,
    validate_id,
};

pub(super) const FORMAT: &str = "execution-brief-v1";
const MAX_BRIEF_BYTES: usize = 512 * 1024;
const MAX_REFERENCES: usize = 256;

#[derive(Deserialize)]
pub(super) enum BriefFormat {
    #[serde(rename = "execution-brief-v1")]
    V1,
}

impl BriefFormat {
    pub(super) fn requested(format: Option<Self>, linked: bool) -> Result<bool, Failure> {
        if format.is_some() && linked {
            return Err(Failure::bad_request(
                "execution_brief and linked_intake cannot be combined",
            ));
        }
        Ok(format.is_some())
    }
}

#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum RequiredReference {
    Node { id: String },
    Memory { id: String },
}

impl Operation<'_> {
    pub(super) fn read_execution_brief(&self, id: &str) -> Result<Value, Failure> {
        let lease = self.owned_context_lease(id)?;
        self.execution_brief(id, &lease, false)
    }

    pub(super) fn attach_execution_brief(
        &self,
        id: &str,
        reply: &mut Value,
        exact: bool,
    ) -> Result<(), Failure> {
        let brief = self.execution_brief(id, reply, exact)?;
        let fields = reply.as_object_mut().ok_or_else(Failure::internal)?;
        fields.remove("handoff");
        fields.insert(
            "task".into(),
            json!({"id":id, "path":brief["payload"]["task"]["path"]}),
        );
        fields.insert("revision".into(), brief["payload"]["revision"].clone());
        fields.insert("execution_brief".into(), brief);
        Ok(())
    }

    fn execution_brief(&self, id: &str, lease: &Value, exact: bool) -> Result<Value, Failure> {
        let status = self.get_task_status(id, false)?;
        if status["status"] != "claimed"
            || status["claimant"] != self.req.principal
            || status["generation"] != lease["generation"]
        {
            return Err(not_found());
        }
        let node = self.load_node(id)?;
        let revision = self
            .work_state(id)?
            .ok_or_else(|| Failure::new(409, "resume the lease before reading an execution brief"))?
            .effective_revision;
        let mut task = self.visible_work_task(id, revision)?;
        task["status"] = status["status"].clone();
        task["priority"] = json!(node.priority);

        let mut assignment = json!({});
        self.describe_work_state(id, &mut assignment)?;
        let pending = assignment["pending_revision"]["revision"].as_i64();
        let pending_changes = if pending.is_some() {
            vec![assignment["pending_revision"].take()]
        } else {
            Vec::new()
        };

        let token = lease["token"].as_str().ok_or_else(Failure::internal)?;
        let generation = lease["generation"].as_str().ok_or_else(Failure::internal)?;
        let feedback = self.detached_review_feedback(&node, token)?;
        let handoff = self.latest_handoff(id, exact.then_some(generation))?;
        let pinned = StoredNode {
            document: task["document"].to_string(),
            ..node
        };
        let mut progress = self.reconcile_task_progress(ProgressInputs {
            task: &pinned,
            revision,
            pending_revision: pending,
            handoff: handoff.as_ref(),
            review_feedback: feedback.as_ref(),
            observed_head: None,
        })?;
        let state = progress["state"].take();
        let blockers = progress["blockers"].take();
        let verification = progress["verification"].take();
        let mut review = progress["review"].take();
        if review.is_null() {
            review = json!("pending");
        } else if progress["remaining"]
            .as_array()
            .is_some_and(|remaining| remaining.contains(&review["correction"]))
        {
            review
                .as_object_mut()
                .ok_or_else(Failure::internal)?
                .remove("correction");
        }
        compact_progress(&mut progress)?;

        let mut policy = self.resolve_task_policy(id)?;
        let live_rules = policy["rules"].take();
        let live_policy_revisions = live_rules
            .as_array()
            .ok_or_else(Failure::internal)?
            .iter()
            .map(|rule| json!({"id":rule["id"], "revision":rule["revision"]}))
            .collect::<Vec<_>>();
        if policy["ready"] == false && pending.is_none() {
            progress["next_action"] = json!("Resolve the signed policy before planning.");
            progress["next_action_source"] = json!("policy");
        }
        let branches = json!(self.read_branches()?).to_string();
        let mut budget = BriefBudget::default();
        let pinned_rules = self.pinned_brief_rules(id, revision, &branches, &mut budget)?;
        let mut rules = pinned_rules;
        rules.extend(
            live_rules
                .as_array()
                .ok_or_else(Failure::internal)?
                .iter()
                .cloned(),
        );
        let workflow = brief_workflow(&task["document"], revision);

        let references = self.brief_references(id, revision, &task, &branches, &mut budget)?;
        let dependencies = self.brief_dependencies(&task, &mut budget)?;

        envelope(json!({
            "format":FORMAT, "project":self.project, "generation":generation,
            "revision":revision, "task":task, "progress":progress,
            "rules":rules, "policy":{
                "ready":policy["ready"], "requirements":policy["requirements"],
                "conflicts":policy["conflicts"], "missing_permissions":policy["missing_permissions"],
            },
            "workflow":workflow, "references":references, "dependencies":dependencies,
            "pending_changes":pending_changes, "blockers":blockers, "state":state,
            "verification":verification, "review":review,
            "input_revisions":{"pinned":revision, "live":pinned.version,
                               "pending":pending, "policy":live_policy_revisions},
        }))
    }

    fn pinned_brief_rules(
        &self,
        id: &str,
        revision: i64,
        branches: &str,
        budget: &mut BriefBudget,
    ) -> Result<Vec<Value>, Failure> {
        let rows = self.query(
            "SELECT pinned.content, live.version AS live_version FROM task_revision_context pinned
             LEFT JOIN nodes live ON live.id=pinned.item_id
               AND EXISTS (SELECT 1 FROM json_each(?3) WHERE substr(live.path,1,length(value))=value)
             WHERE pinned.task_id=?1 AND pinned.revision=?2 AND pinned.kind='rules'
               AND EXISTS (SELECT 1 FROM json_each(?3) WHERE substr(pinned.path,1,length(value))=value)
             ORDER BY item_id LIMIT ?4",
            &[
                json!(id),
                json!(revision),
                json!(branches),
                json!(MAX_REFERENCES + 1),
            ],
        )?;
        check_count(rows.len())?;
        rows.into_iter()
            .map(|row| {
                let mut rule = stored_content(&row)?;
                rule["authority"] = json!("pinned-context");
                rule["live_version"] = row["live_version"].clone();
                budget.add(&rule)?;
                Ok(rule)
            })
            .collect()
    }

    fn brief_references(
        &self,
        ticket: &str,
        revision: i64,
        task: &Value,
        branches: &str,
        budget: &mut BriefBudget,
    ) -> Result<Vec<Value>, Failure> {
        let mut refs = BTreeMap::new();
        for edge in task_edges(task, "references")? {
            refs.insert(
                RequiredReference::Node {
                    id: target(edge)?.to_owned(),
                },
                false,
            );
        }
        if let Some(required) = task["document"].get("required_references") {
            let explicit: BTreeSet<RequiredReference> = serde_json::from_value(required.clone())
                .map_err(|_| Failure::new(409, "invalid required execution brief references"))?;
            for reference in explicit {
                refs.insert(reference, true);
            }
        }
        check_count(refs.len())?;
        let mut results = Vec::new();
        for (reference, required) in refs {
            let record = match reference {
                RequiredReference::Memory { id } => {
                    validate_reference_id(&id)?;
                    self.authorized_memory(&id)?
                }
                RequiredReference::Node { id } => {
                    validate_reference_id(&id)?;
                    self.brief_reference_node(ticket, revision, &id, branches)?
                }
            };
            if let Some(record) = record {
                budget.add(&record)?;
                results.push(record);
            } else if required {
                return Err(Failure::new(
                    409,
                    "required execution brief reference is unavailable",
                ));
            }
        }
        Ok(results)
    }

    fn brief_reference_node(
        &self,
        ticket: &str,
        revision: i64,
        id: &str,
        branches: &str,
    ) -> Result<Option<Value>, Failure> {
        let node = match self.load_node(id) {
            Ok(node) if self.permitted(tree(&node.path), &node.path, READ)? => node,
            Ok(_) | Err(Failure { status: 404, .. }) => return Ok(None),
            Err(failure) => return Err(failure),
        };
        let pinned = self
            .query(
                "SELECT snapshot.content FROM task_revision_context snapshot
             WHERE snapshot.task_id=?1 AND snapshot.revision=?2 AND snapshot.item_id=?3
               AND snapshot.kind IN ('specifications','rules','decisions')
               AND EXISTS (SELECT 1 FROM json_each(?4)
                           WHERE substr(snapshot.path,1,length(value))=value)
             ORDER BY kind LIMIT 1",
                &[json!(ticket), json!(revision), json!(id), json!(branches)],
            )?
            .pop();
        if let Some(pinned) = pinned {
            let mut record = stored_content(&pinned)?;
            record["source"] = json!("pinned");
            record["live_version"] = json!(node.version);
            Ok(Some(record))
        } else {
            let mut record = self.visible_task_node(&node)?;
            record["source"] = json!("live");
            record["live_version"] = json!(node.version);
            Ok(Some(record))
        }
    }

    fn brief_dependencies(
        &self,
        task: &Value,
        budget: &mut BriefBudget,
    ) -> Result<Vec<Value>, Failure> {
        let edges = task_edges(task, "depends_on")?;
        check_count(edges.len())?;
        let mut dependencies = Vec::new();
        for edge in edges {
            let id = target(edge)?;
            let status = match self.get_task_status(id, false) {
                Ok(status) => status,
                Err(Failure { status: 404, .. }) => continue,
                Err(failure) => return Err(failure),
            };
            let node = self.load_node(id)?;
            let response = self.visible_task_node(&node)?;
            let completed_at = self
                .query(
                    "SELECT completed_at FROM task_state WHERE task_id = ?1",
                    &[json!(id)],
                )?
                .pop()
                .map(|row| row["completed_at"].clone());
            let dependency = json!({
                "id":id, "path":node.path, "title":node.title, "version":node.version,
                "status":status["status"], "outcome":response["document"]["outcome"],
                "completed_at":completed_at, "source":"live",
            });
            budget.add(&dependency)?;
            dependencies.push(dependency);
        }
        Ok(dependencies)
    }
}

fn brief_workflow(document: &Value, revision: i64) -> Value {
    if let Some(steps) = document["workflow"]["steps"].as_array() {
        return json!({"role":document["workflow"]["role"], "steps":steps,
                      "source":format!("task:{revision}"), "authority":"ticket"});
    }
    json!({"role":"builder", "steps":[], "authority":"legacy-claim"})
}

fn compact_progress(progress: &mut Value) -> Result<(), Failure> {
    let fields = progress.as_object_mut().ok_or_else(Failure::internal)?;
    for field in [
        "comments",
        "state",
        "blockers",
        "verification",
        "review",
        "revision",
        "pending_revision",
    ] {
        fields.remove(field);
    }
    if let Some(handoff) = fields.get_mut("handoff").and_then(Value::as_object_mut) {
        for field in [
            "completed",
            "remaining",
            "next_action",
            "failed_attempts",
            "blockers",
            "verification",
            "state",
        ] {
            handoff.remove(field);
        }
    }
    for field in ["completed", "remaining"] {
        let duplicate = fields
            .get(field)
            .and_then(Value::as_array)
            .zip(fields.get("latest_comment"))
            .is_some_and(|(reports, comment)| reports.contains(&comment["comment"]));
        if duplicate
            && let Some(comment) = fields
                .get_mut("latest_comment")
                .and_then(Value::as_object_mut)
        {
            comment.remove("comment");
        }
    }
    Ok(())
}

fn task_edges<'a>(task: &'a Value, kind: &str) -> Result<Vec<&'a Value>, Failure> {
    Ok(task["edges"]
        .as_array()
        .ok_or_else(Failure::internal)?
        .iter()
        .filter(|edge| edge["kind"] == kind)
        .collect())
}

fn target(edge: &Value) -> Result<&str, Failure> {
    edge["to_id"].as_str().ok_or_else(Failure::internal)
}

fn stored_content(row: &Value) -> Result<Value, Failure> {
    serde_json::from_str(row["content"].as_str().ok_or_else(Failure::internal)?)
        .map_err(|_| Failure::internal())
}

fn validate_reference_id(id: &str) -> Result<(), Failure> {
    validate_id(id).map_err(|_| Failure::new(409, "invalid required execution brief reference ID"))
}

fn check_count(count: usize) -> Result<(), Failure> {
    if count > MAX_REFERENCES {
        return Err(Failure::new(
            413,
            "execution brief exceeds the reference limit",
        ));
    }
    Ok(())
}

#[derive(Default)]
struct BriefBudget(usize);

impl BriefBudget {
    fn add(&mut self, value: &Value) -> Result<(), Failure> {
        self.0 += value.to_string().len();
        check_size(self.0)
    }
}

fn check_size(bytes: usize) -> Result<(), Failure> {
    if bytes > MAX_BRIEF_BYTES {
        return Err(Failure::new(413, "execution brief exceeds the byte limit"));
    }
    Ok(())
}

fn envelope(mut payload: Value) -> Result<Value, Failure> {
    if !safe_integers(&payload) {
        return Err(Failure::new(
            409,
            "execution brief requires safe JSON integers",
        ));
    }
    payload.sort_all_objects();
    let canonical = serde_json::to_vec(&payload).map_err(|_| Failure::internal())?;
    check_size(canonical.len())?;
    Ok(json!({"payload":payload, "sha256":format!("{:x}", Sha256::digest(&canonical))}))
}

fn safe_integers(value: &Value) -> bool {
    match value {
        Value::Number(number) => number
            .as_i64()
            .is_some_and(|number| (-MAX_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&number)),
        Value::Array(values) => values.iter().all(safe_integers),
        Value::Object(values) => values.values().all(safe_integers),
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_bytes_match_reviewed_vectors() {
        let vectors: Value =
            serde_json::from_str(include_str!("../../../qa/fixtures/execution-brief-v1.json"))
                .unwrap();
        for name in ["fresh", "resume"] {
            assert_eq!(
                envelope(vectors[name]["payload"].clone()).unwrap(),
                vectors[name]
            );
        }
    }

    #[test]
    fn canonical_bytes_reject_unsupported_numbers() {
        for number in [json!(MAX_SAFE_INTEGER + 1), json!(0.5)] {
            let failure = envelope(json!({"outer":[{"number":number}]})).unwrap_err();
            assert_eq!(failure.status, 409);
        }
        assert!(envelope(json!({"outer":[-MAX_SAFE_INTEGER, MAX_SAFE_INTEGER]})).is_ok());
    }
}
