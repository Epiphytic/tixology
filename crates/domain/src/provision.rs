use std::collections::BTreeSet;

use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    Failure, Operation,
    authority::{GrantRequest, WRITE, action_mask, validate_principal},
    forest::{CreateNode, tree},
    tasks::parent_path,
    validate_id,
    workflow_enrollment::EnrollmentBinding,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopedGrant {
    action: String,
    branch: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Provision {
    idempotency_key: String,
    assignee: String,
    parent_id: Option<String>,
    task: Option<CreateNode>,
    #[serde(default)]
    grants: Vec<ScopedGrant>,
    #[serde(default)]
    nogrants: bool,
    workflow_enrollment: Option<EnrollmentBinding>,
}

impl Operation<'_> {
    pub(super) fn provision(&self) -> Result<Value, Failure> {
        let input: Provision = self.parse()?;
        validate_id(&input.idempotency_key)?;
        validate_principal(&input.assignee)?;
        if self.key_revoked(&input.assignee)? || input.assignee == self.req.principal {
            return Err(Failure::forbidden());
        }
        let enrollment_node = input
            .workflow_enrollment
            .as_ref()
            .map(|binding| self.enrollment_issuer_node(binding))
            .transpose()?;
        // Keep provisioning keys distinct from the legacy handoff route.
        let operation_key = format!("provision:{}", input.idempotency_key);
        let digest = format!("{:x}", Sha256::digest(&self.req.body));
        if let Some(prior) = self.query(
            "SELECT request_digest, response FROM task_handoffs WHERE principal = ?1 AND idempotency_key = ?2",
            &[json!(self.req.principal), json!(operation_key)],
        )?.pop() {
            if prior["request_digest"] != digest {
                return Err(Failure::new(409, "idempotency key already used for another request"));
            }
            let response: Value = serde_json::from_str(prior["response"].as_str().ok_or_else(Failure::internal)?)
                .map_err(|_| Failure::internal())?;
            if input.workflow_enrollment.is_some() {
                for grant in response["grants"].as_array().ok_or_else(Failure::internal)? {
                    let id = grant["id"].as_str().ok_or_else(Failure::internal)?;
                    if self.live_grant(id)?.is_none() {
                        return Err(Failure::forbidden());
                    }
                }
            }
            return Ok(response);
        }
        let enrollment_reviewer = if let Some((binding, node)) = input
            .workflow_enrollment
            .as_ref()
            .zip(enrollment_node.as_ref())
        {
            let reviewer = self.authorize_enrollment_issuance(binding, node, &input.assignee)?;
            let mut actions = BTreeSet::new();
            if !input.nogrants
                || input.task.is_some()
                || input.parent_id.is_some()
                || input.grants.iter().any(|grant| {
                    grant.branch != node.path
                        || !matches!(grant.action.as_str(), "read" | "claim" | "write")
                        || !actions.insert(grant.action.as_str())
                })
                || !actions.contains("claim")
                || !actions.contains("read")
            {
                return Err(Failure::bad_request(
                    "workflow enrollment requires nondelegable read and claim grants on the exact task with optional scoped write",
                ));
            }
            Some(reviewer)
        } else {
            None
        };
        if input.grants.len() > 64 {
            return Err(Failure::bad_request(
                "a provision request accepts at most 64 explicit grants",
            ));
        }
        let mut scopes: BTreeSet<_> = input
            .grants
            .into_iter()
            .map(|grant| (grant.action, grant.branch))
            .collect();
        let task = match (input.parent_id, input.task) {
            (Some(parent_id), Some(task)) => {
                let parent = self.load_node(&parent_id)?;
                if tree(&parent.path) != "task" || !self.permitted("task", &parent.path, WRITE)? {
                    return Err(self.denied_node_mutation(&parent.path)?);
                }
                if parent_path(&task.path) != Some(parent.path.as_str()) {
                    return Err(Failure::bad_request(
                        "subagent task must be a direct child of its parent",
                    ));
                }
                for branch in ["/task/", "/spec/", "/history/"] {
                    scopes.insert(("read".into(), branch.into()));
                }
                for action in ["write", "claim"] {
                    scopes.insert((action.into(), task.path.clone()));
                }
                let mut node = self.insert_node(task)?;
                let id = node["id"].as_str().ok_or_else(Failure::internal)?;
                self.assign(id, &input.assignee)?;
                node["assignee"] = json!(input.assignee);
                node["status"] = json!("ready");
                node
            }
            (None, None) if !scopes.is_empty() => Value::Null,
            _ => {
                return Err(Failure::bad_request(
                    "provide a parent and child task, or explicit queue grants",
                ));
            }
        };

        let mut grants = Vec::with_capacity(scopes.len());
        for (index, (action, branch)) in scopes.into_iter().enumerate() {
            tixology::validate_path(&branch)
                .map_err(|error| Failure::bad_request(error.to_string()))?;
            let actions = vec![action];
            let mask = action_mask(&actions)?;
            let parent_id = self
                .delegable_parent(&branch, mask)?
                .ok_or_else(Failure::forbidden)?;
            if let Some(reviewer) = enrollment_reviewer.as_deref() {
                self.require_independent_enrollment_parent(&parent_id, reviewer, &input.assignee)?;
            }
            let identity = json!([self.req.principal, input.idempotency_key, index]);
            let id = format!("subagent-{:x}", Sha256::digest(identity.to_string()));
            let grant = self.delegate_grant(
                GrantRequest {
                    id,
                    parent_id,
                    branch,
                    actions,
                    tree: None,
                    expires_at: None,
                    delegable: Some(!input.nogrants),
                },
                &input.assignee,
            )?;
            if let Some(task_id) = task["id"].as_str() {
                self.query(
                    "INSERT INTO task_handoff_grants (task_id, grant_id) VALUES (?1, ?2)",
                    &[json!(task_id), grant["id"].clone()],
                )?;
            }
            self.query(
                "INSERT INTO provisioned_grants (issuer, assignee, grant_id) VALUES (?1, ?2, ?3)",
                &[
                    json!(self.req.principal),
                    json!(input.assignee),
                    grant["id"].clone(),
                ],
            )?;
            grants.push(grant);
        }

        if let Some(binding) = &input.workflow_enrollment {
            let claim = grants
                .iter()
                .find(|grant| grant["actions"] == json!(["claim"]))
                .ok_or_else(Failure::internal)?;
            let scope: Vec<_> = grants.iter().map(|grant| &grant["id"]).collect();
            self.query(
                "INSERT INTO workflow_enrollment_grants (grant_id, task_id, digest, work_revision, scoped_grants)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                &[claim["id"].clone(), json!(binding.task), json!(binding.digest), json!(binding.revision), json!(json!(scope).to_string())],
            )?;
        }
        let response = json!({"task":task,"grants":grants});
        self.query(
            "INSERT INTO task_handoffs (principal, idempotency_key, request_digest, response) VALUES (?1, ?2, ?3, ?4)",
            &[json!(self.req.principal), json!(operation_key), json!(digest), json!(response.to_string())],
        )?;
        Ok(response)
    }

    pub(super) fn revoke_provision(&self, assignee: &str) -> Result<Value, Failure> {
        self.parse_empty()?;
        validate_principal(assignee)?;
        let params = [json!(self.req.principal), json!(assignee)];
        if self
            .query(
                "SELECT 1 FROM provisioned_grants WHERE issuer = ?1 AND assignee = ?2 LIMIT 1",
                &params,
            )?
            .is_empty()
        {
            return Err(Failure::forbidden());
        }
        let scope = json!([self.req.principal, assignee]).to_string();
        let affected = "SELECT grant_id FROM provisioned_grants
                        WHERE issuer = json_extract(?2, '$[0]') AND assignee = json_extract(?2, '$[1]')";
        let revoked = self.query(
            &format!(
                "UPDATE grants SET revoked_at = ?1
                      WHERE revoked_at IS NULL AND id IN ({affected}) RETURNING id"
            ),
            &[json!(self.req.now), json!(scope)],
        )?;
        crate::authority::release_unclaimable_leases(
            self.db,
            self.req.now,
            affected,
            json!(scope),
        )?;
        Ok(json!({"assignee":assignee, "revoked":revoked.len()}))
    }
}
