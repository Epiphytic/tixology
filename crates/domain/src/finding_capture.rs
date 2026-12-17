use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology::{
    Node,
    execution_capabilities::{
        ExecutionRequirements, REQUIREMENTS_FIELD, deserialize_optional_requirements,
    },
};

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
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_requirements"
    )]
    execution_requirements: Option<ExecutionRequirements>,
    kind: Option<String>,
    parent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    attach_to: Option<String>,
    expected_version: Option<i64>,
    priority: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    secret_references: Option<Vec<String>>,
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
        let parent = self.capture_task(row["parent_id"].as_str().ok_or_else(Failure::internal)?)?;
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
        if receipt["mode"] == "attach" && !self.permitted("task", &parent.path, WRITE)? {
            return Err(Failure::forbidden());
        }
        let field = crate::secret_authoring::FIELD;
        if receipt.get(field).is_some() {
            let id = receipt["id"].as_str().ok_or_else(Failure::internal)?;
            let path = format!("{}{id}/", parent.path);
            if !self.permitted("task", &path, READ)? && !self.permitted("task", &path, WRITE)? {
                receipt
                    .as_object_mut()
                    .ok_or_else(Failure::internal)?
                    .remove(field);
            }
        }
        if receipt.get("duplicates").is_some() {
            let fields = receipt.as_object_mut().ok_or_else(Failure::internal)?;
            let prior = fields.remove("duplicate_scope");
            if prior.as_ref().and_then(Value::as_str)
                != Some(self.capture_duplicate_scope()?.as_str())
            {
                fields.remove("duplicates");
            }
        }
        Ok(Some(receipt))
    }

    fn attach_finding(
        &self,
        target: &str,
        input: &Input,
        source: Option<&StoredNode>,
        preview: bool,
    ) -> Result<Value, Failure> {
        validate_id(target)?;
        if input.parent.is_some()
            || input.priority.is_some()
            || input.kind.is_some()
            || input.secret_references.is_some()
            || input.execution_requirements.is_some()
        {
            return Err(Failure::bad_request(
                "attach_to does not take a parent, priority, kind, secret references or execution requirements",
            ));
        }
        let node = self.capture_task(target)?;
        if input
            .expected_version
            .is_some_and(|version| version != node.version)
        {
            return Err(Failure::new(409, "attachment target version changed"));
        }
        if input.title.trim().is_empty()
            || input.title.len() > 512
            || input.title.chars().any(char::is_control)
        {
            return Err(Failure::bad_request(
                "finding title requires 1 to 512 bytes without control characters",
            ));
        }
        let comment = match &input.description {
            Some(description) => format!("{}\n\n{description}", input.title),
            None => input.title.clone(),
        };
        if comment.len() > MAX_DESCRIPTION {
            return Err(Failure::new(
                413,
                "attachment title, separator and description exceed 16 KiB",
            ));
        }
        if !preview {
            self.consume_event()?;
        }
        let recorded = self.record_task_comment(&node, &comment, preview)?;
        let mut receipt = json!({
            "version":1,"mode":"attach","id":node.id,"target_version":node.version,
            "discovered_from":source.map(|source| source.id.as_str()),
        });
        if preview {
            receipt["preview"] = json!(true);
        } else {
            receipt["comment"] = recorded;
        }
        Ok(receipt)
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
        let mut ticket_fields = json!({"issue_type":kind});
        if !matches!(read(&ticket_fields, "issue_type"), Some(Field::Kind(_))) {
            return Err(Failure::bad_request("unsupported finding kind"));
        }
        if let Some(requirements) = &input.execution_requirements {
            ticket_fields[REQUIREMENTS_FIELD] = json!(requirements);
        }
        let mut ticket = ticket_fields.clone();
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
        if let Some(target) = &input.attach_to {
            let receipt = self.attach_finding(target, &input, source.as_ref(), preview)?;
            if !preview {
                self.save_capture(key, &fingerprint, target, source.as_ref(), &receipt)?;
            }
            return Ok(receipt);
        }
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
        metadata.document(&mut ticket);
        let field = crate::secret_authoring::FIELD;
        if let Some(references) = input.secret_references {
            ticket_fields[field] = json!({"explicit":references});
            ticket[field] = ticket_fields[field].clone();
        }
        if preview || !direct {
            self.validate_task_eligibility(&ticket)?;
            self.author_secret_references(&child.path, &mut ticket, None)?;
            if let Some(references) = ticket.get(field) {
                receipt[field] = references.clone();
            }
        }
        if (preview || !direct)
            && let Some(report) = self.check_proposed_duplicates(&child, &ticket, preview)?
        {
            receipt["duplicates"] = report;
        }
        if direct {
            if preview {
                return Ok(receipt);
            }
            self.consume_event()?;
            self.require_mutation(&child.path)?;
            let created =
                self.insert_validated_node(ticket, child.clone(), priority, None, None)?;
            if let Some(report) = created.get("duplicates") {
                receipt["duplicates"] = report.clone();
            }
            if let Some(references) = created["document"].get(field) {
                receipt[field] = references.clone();
            }
            if let Some(owner) = &owner {
                self.assign(&child.id, owner)?;
            }
        } else {
            let proposed = self.captured_follow_up(
                json!({
                    "kind":"follow_up","parent_id":parent.id,"expected_version":parent.version,
                    "id":child.id,"title":child.title,"description":input.description,
                    "ticket_fields":ticket_fields,"capture":metadata
                }),
                preview,
            )?;
            if preview {
                return Ok(receipt);
            }
            receipt["proposal_id"] = proposed["id"].clone();
        }
        self.save_capture(key, &fingerprint, &parent.id, source.as_ref(), &receipt)?;
        Ok(receipt)
    }

    fn capture_duplicate_scope(&self) -> Result<String, Failure> {
        let mut task_branches = self.read_branches()?;
        task_branches.retain(|branch| branch.starts_with("/task/"));
        task_branches.sort_unstable();
        task_branches.dedup();
        digest(&task_branches)
    }

    fn save_capture(
        &self,
        key: &str,
        fingerprint: &str,
        parent: &str,
        source: Option<&StoredNode>,
        receipt: &Value,
    ) -> Result<(), Failure> {
        let mut receipt = receipt.clone();
        if receipt.get("duplicates").is_some() {
            receipt["duplicate_scope"] = json!(self.capture_duplicate_scope()?);
        }
        self.query(
            "INSERT INTO finding_capture_receipts
                 (principal, request_key, request_digest, parent_id, source_id, response)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            &[
                json!(self.req.principal),
                json!(key),
                json!(fingerprint),
                json!(parent),
                json!(source.map(|node| node.id.as_str())),
                json!(receipt.to_string()),
            ],
        )?;
        Ok(())
    }
}
