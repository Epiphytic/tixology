use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology::Node;

use crate::{
    Failure, Operation,
    authority::{CLAIM, READ, WRITE},
    forest::{StoredNode, not_found, tree, validated},
    tasks::claim_id,
    ticket_fields::{Field, read},
    validate_id,
};

const MAX_DESCRIPTION: usize = 16 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Input {
    title: String,
    description: Option<String>,
    kind: Option<String>,
    parent: Option<String>,
    expected_version: Option<i64>,
    priority: Option<u8>,
    binding: Option<Binding>,
    idempotency_key: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    ticket: String,
    claim: String,
    generation: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Metadata {
    pub(super) priority: u8,
    pub(super) discovered_from: Option<String>,
    pub(super) suggested_owner: Option<String>,
}

impl Metadata {
    pub(super) fn document(&self, document: &mut Value) {
        if let Some(source) = &self.discovered_from {
            document["discovered_from"] = json!(source);
        }
        if let Some(owner) = &self.suggested_owner {
            document["suggested_owner"] = json!(owner);
        }
    }
}

fn digest(value: &impl Serialize) -> Result<String, Failure> {
    let bytes = serde_json::to_vec(value).map_err(|_| Failure::internal())?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

impl Operation<'_> {
    fn capture_task(&self, id: &str) -> Result<StoredNode, Failure> {
        let node = self.load_node(id)?;
        if tree(&node.path) != "task" || !self.permitted("task", &node.path, READ)? {
            return Err(not_found());
        }
        Ok(node)
    }

    fn capture_receipt(&self, key: &str, fingerprint: &str) -> Result<Option<Value>, Failure> {
        let Some(row) = self.query(
            "SELECT request_digest, parent_id, source_id, response FROM finding_capture_receipts
             WHERE principal = ?1 AND request_key = ?2",
            &[json!(self.req.principal), json!(key)],
        )?.pop() else {
            return Ok(None);
        };
        self.capture_task(row["parent_id"].as_str().ok_or_else(Failure::internal)?)?;
        if let Some(source) = row["source_id"].as_str() {
            self.capture_task(source)?;
        }
        if row["request_digest"] != fingerprint {
            return Err(Failure::new(
                409,
                "capture key was used with different inputs",
            ));
        }
        let mut receipt: Value =
            serde_json::from_str(row["response"].as_str().ok_or_else(Failure::internal)?)
                .map_err(|_| Failure::internal())?;
        if let Some(phase) = receipt["phase"].as_str() {
            let visible = self
                .query(
                    "SELECT path FROM workflow_phases WHERE id = ?1",
                    &[json!(phase)],
                )?
                .pop()
                .and_then(|row| row["path"].as_str().map(str::to_owned));
            if !match visible {
                Some(path) => self.permitted("task", &path, READ)?,
                None => false,
            } {
                receipt["phase"] = Value::Null;
            }
        }
        Ok(Some(receipt))
    }

    pub(super) fn capture_finding(&self, preview: bool) -> Result<Value, Failure> {
        let mut input: Input = self.parse()?;
        let key = input.idempotency_key.take();
        let fingerprint = digest(&input)?;
        let key = key.as_deref().unwrap_or(&fingerprint);
        validate_id(key)?;
        if let Some(mut receipt) = self.capture_receipt(key, &fingerprint)? {
            if preview {
                receipt["preview"] = json!(true);
            }
            return Ok(receipt);
        }
        let kind = input.kind.as_deref().unwrap_or("task");
        let mut ticket = json!({"issue_type":kind});
        if !matches!(read(&ticket, "issue_type"), Some(Field::Kind(_))) {
            return Err(Failure::bad_request("unsupported finding kind"));
        }
        if let Some(description) = input.description.as_deref() {
            if description.len() > MAX_DESCRIPTION {
                return Err(Failure::new(413, "finding description exceeds 16 KiB"));
            }
            ticket["description"] = json!(description);
        }
        let source = input
            .binding
            .as_ref()
            .map(|binding| {
                let node = self.capture_task(&binding.ticket)?;
                let lease = self.owned_context_lease(&binding.ticket)?;
                let token = lease["token"].as_str().ok_or_else(Failure::internal)?;
                let status = self.get_task_status(&binding.ticket, false)?;
                if lease["generation"] != binding.generation
                    || claim_id(token) != binding.claim
                    || status["generation"] != binding.generation
                    || status["claimant"] != self.req.principal
                {
                    return Err(Failure::new(409, "the finding binding is stale"));
                }
                Ok(node)
            })
            .transpose()?;
        let parent_id = input
            .parent
            .as_deref()
            .or_else(|| source.as_ref().map(|node| node.id.as_str()))
            .ok_or_else(|| {
                Failure::bad_request("add requires an active binding or explicit parent")
            })?;
        let parent = self.capture_task(parent_id)?;
        if input
            .expected_version
            .is_some_and(|version| version != parent.version)
        {
            return Err(Failure::new(409, "finding parent version changed"));
        }
        let id = format!(
            "finding-{}",
            digest(&("finding-v1", &self.req.principal, key))?
        );
        let child = Node {
            path: format!("{}{id}/", parent.path),
            title: input.title,
            id,
        };
        validated(&child)?;
        let direct = self.check_permission("task", &parent.path, WRITE, false)?
            && self.check_permission("task", &child.path, WRITE, false)?;
        if !direct {
            self.require_suggestion(&crate::proposals::Scopes::task(&parent))?;
        }
        if !self
            .query(
                "SELECT 1 AS occupied FROM nodes WHERE id = ?1 OR path = ?2 LIMIT 1",
                &[json!(child.id), json!(child.path)],
            )?
            .is_empty()
        {
            return Err(Failure::new(409, "finding identity is unavailable"));
        }

        let owner = if source.is_some() && self.permitted("task", &child.path, CLAIM)? {
            Some(self.req.principal.clone())
        } else {
            None
        };
        let priority = input.priority.unwrap_or(parent.priority);
        let metadata = Metadata {
            priority,
            discovered_from: source.as_ref().map(|source| source.id.clone()),
            suggested_owner: owner.clone(),
        };
        let phase = self
            .query(
                "SELECT id, path FROM workflow_phases WHERE substr(?1, 1, length(path)) = path
             ORDER BY length(path) DESC LIMIT 1",
                &[json!(child.path)],
            )?
            .pop();
        let phase = match phase {
            Some(row)
                if self.permitted(
                    "task",
                    row["path"].as_str().ok_or_else(Failure::internal)?,
                    READ,
                )? =>
            {
                row["id"].clone()
            }
            _ => Value::Null,
        };

        let mut receipt = json!({
            "version":1,"mode":if direct {"create"} else {"suggest"},
            "id":child.id,"parent":parent.id,"parent_version":parent.version,
            "priority":priority,"phase":phase,"owner":owner,
            "discovered_from":metadata.discovered_from
        });
        if preview {
            receipt["preview"] = json!(true);
        }
        if direct {
            if preview {
                return Ok(receipt);
            }
            self.consume_event()?;
            self.require_mutation(&child.path)?;
            metadata.document(&mut ticket);
            self.insert_validated_node(ticket, child.clone(), priority, None, None)?;
            if let Some(owner) = &owner {
                self.assign(&child.id, owner)?;
            }
        } else {
            let proposed = self.captured_follow_up(
                json!({
                    "kind":"follow_up","parent_id":parent.id,"expected_version":parent.version,
                    "id":child.id,"title":child.title,"description":input.description,
                    "ticket_fields":{"issue_type":kind},"capture":metadata
                }),
                preview,
            )?;
            if preview {
                return Ok(receipt);
            }
            receipt["proposal_id"] = proposed["id"].clone();
        }
        self.query(
            "INSERT INTO finding_capture_receipts
                 (principal, request_key, request_digest, parent_id, source_id, response)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            &[
                json!(self.req.principal),
                json!(key),
                json!(fingerprint),
                json!(parent.id),
                json!(source.as_ref().map(|node| node.id.as_str())),
                json!(receipt.to_string()),
            ],
        )?;
        Ok(receipt)
    }
}
