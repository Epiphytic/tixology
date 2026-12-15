use serde::Deserialize;
use serde_json::{Value, json};

use super::{Failure, Operation, conflict, digest_field, digest_json, integer};

const MAX_FINDINGS: u64 = 256;
const MAX_EVIDENCE: u64 = 2_048;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Finding {
    operation_key: String,
    capability: String,
    phase: String,
    class: String,
    identity: String,
    revision: u64,
    evidence: String,
    title: String,
}

impl Operation<'_> {
    pub(crate) fn record_budget_finding(&self, task: &str) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        let node = self.preview_read_node(task)?;
        self.budget_steward(&node.path)?;
        let root = self
            .root_budget(&node.path)?
            .ok_or_else(|| conflict("workflow task has no root budget"))?;
        let input: Finding = self.parse()?;
        crate::validate_id(&input.operation_key)?;
        let request_digest = self.budget_fingerprint();
        let operation = [json!(self.req.principal), json!(input.operation_key)];
        if let Some(entry) = self.query(
            "SELECT task_id, fingerprint, receipt FROM workflow_budget_finding_receipts WHERE actor=?1 AND operation_key=?2",
            &operation,
        )?.pop() {
            if entry["task_id"] != task || entry["fingerprint"] != request_digest {
                return Err(conflict("workflow finding operation was already used"));
            }
            let mut receipt: Value = serde_json::from_str(&super::label(&entry, "receipt")?)
                .map_err(|_| Failure::internal())?;
            receipt["child_id"] = self.visible_budget_child(receipt["child_id"].clone())?;
            return Ok(receipt);
        }
        let operations = self
            .query(
                "SELECT count(*) AS total FROM workflow_budget_finding_receipts WHERE root_id=?1",
                &[json!(root.id)],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        if integer(&operations, "total")? >= 4_096 {
            return Err(Failure::new(413, "workflow finding receipt limit reached"));
        }
        digest_field(&input.evidence)?;
        crate::validate_id(&input.phase)?;
        crate::validate_id(&input.class)?;
        if input.capability.trim().is_empty()
            || input.capability.len() > 256
            || input.capability.chars().any(char::is_control)
            || input.identity.len() > 512
            || input
                .identity
                .chars()
                .any(|character| character.is_control() && !character.is_whitespace())
        {
            return Err(Failure::bad_request(
                "invalid workflow budget finding identity",
            ));
        }
        let normalized = input
            .identity
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase();
        if normalized.is_empty() {
            return Err(Failure::bad_request(
                "invalid workflow budget finding identity",
            ));
        }
        let revision = self.query(
            "SELECT effective_revision FROM task_work_state WHERE task_id = ?1 AND pending_revision IS NULL",
            &[json!(task)],
        )?.pop().ok_or_else(|| conflict("workflow finding source revision is not current"))?;
        if integer(&revision, "effective_revision")? != input.revision {
            return Err(conflict("workflow finding source revision is not current"));
        }
        let fingerprint = digest_json(
            b"tixology-root-finding-v1\0",
            &json!([
                root.id,
                input.capability,
                input.phase,
                input.class,
                normalized
            ]),
        );
        let previous = self.query("SELECT child_id FROM workflow_budget_findings WHERE root_id = ?1 AND fingerprint = ?2",
            &[json!(root.id),json!(fingerprint)])?.pop();
        let created = previous.is_none();
        let child = if let Some(prior) = previous {
            prior["child_id"].clone()
        } else {
            let counts = self
                .query(
                    "SELECT count(*) AS findings, count(child_id) AS children
                 FROM workflow_budget_findings WHERE root_id = ?1",
                    &[json!(root.id)],
                )?
                .pop()
                .ok_or_else(Failure::internal)?;
            if integer(&counts, "findings")? >= MAX_FINDINGS {
                return Err(Failure::new(413, "workflow finding record limit reached"));
            }
            let suffix = node
                .path
                .strip_prefix(&root.path)
                .ok_or_else(Failure::internal)?;
            let depth = suffix.split('/').filter(|part| !part.is_empty()).count() as u64 + 1;
            let child = if integer(&counts, "children")? < root.policy.children
                && depth <= root.policy.depth
            {
                let child = format!("finding-{fingerprint}");
                let record = tixology::Node {
                    id: child.clone(),
                    path: format!("{}{child}/", node.path),
                    title: input.title,
                };
                record
                    .validate()
                    .map_err(|_| Failure::bad_request("invalid workflow budget child"))?;
                self.require_mutation(&record.path)?;
                self.insert_unaccepted_follow_up(
                    json!({"root":root.id,"finding":fingerprint,"capability":input.capability,"phase":input.phase,"class":input.class}),
                    record,
                    crate::forest::DEFAULT_TASK_PRIORITY,
                )?;
                json!(child)
            } else {
                Value::Null
            };
            self.query(
                "INSERT INTO workflow_budget_findings VALUES (?1,?2,?3,?4)",
                &[
                    json!(root.id),
                    json!(fingerprint),
                    json!(task),
                    child.clone(),
                ],
            )?;
            child
        };
        let duplicates = self.query(
            "SELECT 1 FROM workflow_budget_finding_evidence
             WHERE root_id=?1 AND fingerprint=?2 AND task_id=?3 AND revision=?4 AND evidence=?5",
            &[
                json!(root.id),
                json!(fingerprint),
                json!(task),
                json!(input.revision),
                json!(input.evidence),
            ],
        )?;
        let recorded = duplicates.is_empty();
        if recorded {
            let count = self.query("SELECT count(*) AS total FROM workflow_budget_finding_evidence WHERE root_id=?1",
                &[json!(root.id)])?.pop().ok_or_else(Failure::internal)?;
            if integer(&count, "total")? >= MAX_EVIDENCE {
                return Err(Failure::new(413, "workflow finding evidence limit reached"));
            }
            self.query(
                "INSERT INTO workflow_budget_finding_evidence VALUES (?1,?2,?3,?4,?5,?6,?7)",
                &[
                    json!(root.id),
                    json!(fingerprint),
                    json!(task),
                    json!(input.revision),
                    json!(input.evidence),
                    json!(self.req.principal),
                    json!(self.req.event_id),
                ],
            )?;
        }
        let mut receipt = json!({"root":root.id,"fingerprint":fingerprint,"child_id":child,
            "new_incident":created,"evidence_recorded":recorded});
        self.query(
            "INSERT INTO workflow_budget_finding_receipts (actor,operation_key,task_id,fingerprint,receipt,root_id) VALUES (?1,?2,?3,?4,?5,?6)",
            &[
                operation[0].clone(),
                operation[1].clone(),
                json!(task),
                json!(request_digest),
                json!(receipt.to_string()),
                json!(root.id),
            ],
        )?;
        receipt["child_id"] = self.visible_budget_child(child)?;
        Ok(receipt)
    }

    pub(crate) fn read_budget_findings(&self, task: &str) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        let node = self.preview_read_node(task)?;
        let root = self
            .root_budget(&node.path)?
            .ok_or_else(|| conflict("workflow task has no root budget"))?;
        self.preview_read_node(&root.id)?;
        let findings = self.query("SELECT fingerprint, task_id, child_id FROM workflow_budget_findings WHERE root_id=?1 ORDER BY fingerprint",
            &[json!(root.id)])?;
        let evidence_rows = self.query("SELECT fingerprint,task_id,revision,evidence,actor,event_id
             FROM workflow_budget_finding_evidence WHERE root_id=?1 ORDER BY fingerprint,task_id,revision,evidence",
            &[json!(root.id)])?;
        let mut visible = Vec::new();
        let mut visible_fingerprints = std::collections::BTreeSet::new();
        for mut item in findings {
            if self.budget_node_visible(item["task_id"].as_str().ok_or_else(Failure::internal)?)? {
                item["child_id"] = self.visible_budget_child(item["child_id"].clone())?;
                visible_fingerprints.insert(super::label(&item, "fingerprint")?);
                visible.push(item);
            }
        }
        let mut evidence = Vec::new();
        for item in evidence_rows {
            if visible_fingerprints.contains(&super::label(&item, "fingerprint")?)
                && self
                    .budget_node_visible(item["task_id"].as_str().ok_or_else(Failure::internal)?)?
            {
                evidence.push(item);
            }
        }
        Ok(json!({"findings":visible,"evidence":evidence}))
    }

    fn budget_node_visible(&self, task: &str) -> Result<bool, Failure> {
        match self.preview_read_node(task) {
            Ok(_) => Ok(true),
            Err(error) if error.status == 404 => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn visible_budget_child(&self, child: Value) -> Result<Value, Failure> {
        if let Some(task) = child.as_str()
            && !self.budget_node_visible(task)?
        {
            return Ok(Value::Null);
        }
        Ok(child)
    }
}
