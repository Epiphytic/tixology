use std::collections::BTreeSet;

#[cfg(feature = "workflow-role-preview")]
use serde::Serialize;
use serde::{Deserialize, Deserializer, de};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    Failure, Operation,
    authority::{GrantRequest, WRITE, action_mask, validate_principal},
    forest::{CreateNode, tree},
    tasks::parent_path,
    validate_id,
    workflow_enrollment::EnrollmentBinding,
    workflow_registry::StagedProfile,
};

#[cfg(feature = "workflow-role-preview")]
use crate::{
    workflow_events::digest_json,
    workflow_registry::rework_preview_digest,
    workflow_rework_preview::{BUILDER_ROLE, ReworkBinding},
};

#[cfg(feature = "workflow-role-preview")]
mod working_rework;

#[derive(Deserialize)]
#[cfg_attr(feature = "workflow-role-preview", derive(Serialize))]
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
    #[cfg(feature = "workflow-role-preview")]
    #[serde(default, deserialize_with = "present_binding")]
    workflow_rework: Option<ReworkBinding>,
    #[cfg(not(feature = "workflow-role-preview"))]
    #[serde(default, deserialize_with = "present_binding")]
    workflow_rework: Option<Value>,
}

fn present_binding<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)?
        .map(Some)
        .ok_or_else(|| de::Error::custom("workflow_rework must be an object"))
}

struct ScopedReceipt {
    task: String,
    key: String,
    digest: String,
}

fn provision_grant_id(issuer: &str, key: &str, index: usize) -> String {
    let identity = json!([issuer, key, index]);
    format!("subagent-{:x}", Sha256::digest(identity.to_string()))
}

#[cfg(feature = "workflow-role-preview")]
impl Provision {
    fn scoped_receipt(&self, op: &Operation<'_>, binding: &EnrollmentBinding) -> ScopedReceipt {
        let (namespace, domain): (&str, &[u8]) = if self.workflow_rework.is_some() {
            if StagedProfile::working(&binding.digest).is_some() {
                (
                    "workflow-working-rework",
                    b"workflow-working-rework-provision/v1\0",
                )
            } else {
                ("workflow-rework", b"workflow-preview-rework-provision/v1\0")
            }
        } else {
            (
                "workflow-enrollment",
                b"workflow-preview-initial-provision/v1\0",
            )
        };
        let key = format!(
            "{namespace}:{}",
            json!([binding.task, self.idempotency_key])
        );
        // The exact claim action sorts first among the checked scoped actions.
        let claim = provision_grant_id(&op.req.principal, &key, 0);
        let digest = digest_json(
            domain,
            &json!({
                "project": op.project, "issuer": op.req.principal, "role": BUILDER_ROLE,
                "task": binding.task, "digest": binding.digest, "revision": binding.revision,
                "assignee": self.assignee, "claim_grant": claim, "grants": self.grants,
                "nogrants": self.nogrants, "key": self.idempotency_key, "rework": self.workflow_rework,
            }),
        );
        ScopedReceipt {
            task: binding.task.clone(),
            key,
            digest,
        }
    }
}

impl Provision {
    fn validate_enrollment_scope(&self, path: &str, rework: bool) -> Result<(), Failure> {
        let mut actions = BTreeSet::new();
        if !self.nogrants
            || self.task.is_some()
            || self.parent_id.is_some()
            || self.grants.iter().any(|grant| {
                grant.branch != path
                    || !(matches!(grant.action.as_str(), "read" | "claim")
                        || (!rework && grant.action == "write"))
                    || !actions.insert(grant.action.as_str())
            })
            || !actions.contains("claim")
            || !actions.contains("read")
        {
            return Err(Failure::bad_request(if rework {
                "workflow rework requires nondelegable read and claim grants on the exact task"
            } else {
                "workflow enrollment requires nondelegable read and claim grants on the exact task with optional scoped write"
            }));
        }
        Ok(())
    }
}

impl Operation<'_> {
    pub(super) fn provision(&self) -> Result<Value, Failure> {
        let input: Provision = self.parse()?;
        validate_id(&input.idempotency_key)?;
        if input.workflow_enrollment.is_some() && input.workflow_rework.is_some() {
            return Err(Failure::bad_request("choose initial enrollment or rework"));
        }
        let is_rework = input.workflow_rework.is_some();
        if let Some(_binding) = input
            .workflow_enrollment
            .as_ref()
            .filter(|binding| StagedProfile::recognize(&binding.digest).is_some())
        {
            #[cfg(not(feature = "workflow-role-preview"))]
            return Err(crate::workflow_packages::preview_host_required());
            #[cfg(feature = "workflow-role-preview")]
            {
                self.require_preview_signed_body()?;
                if self.qualified_staged_profile(&_binding.digest)?.is_none() {
                    return Err(crate::workflow_packages::preview_host_required());
                }
            }
        }
        #[cfg(feature = "workflow-role-preview")]
        let is_initial_preview = input
            .workflow_enrollment
            .as_ref()
            .is_some_and(|binding| rework_preview_digest(&binding.digest));
        #[cfg(not(feature = "workflow-role-preview"))]
        if is_rework {
            return Err(Failure::new(409, "workflow rework preview is unavailable"));
        }
        #[cfg(feature = "workflow-role-preview")]
        if is_rework || is_initial_preview {
            self.require_preview_signed_body()?;
        }

        validate_principal(&input.assignee)?;
        if self.key_revoked(&input.assignee)? || input.assignee == self.req.principal {
            return Err(Failure::forbidden());
        }
        let enrollment_binding = input.workflow_enrollment.as_ref();
        #[cfg(feature = "workflow-role-preview")]
        let rework_binding = input
            .workflow_rework
            .as_ref()
            .map(|input| {
                input.validate()?;
                Ok::<_, Failure>(input.enrollment_binding())
            })
            .transpose()?;
        #[cfg(feature = "workflow-role-preview")]
        let enrollment_binding = enrollment_binding.or(rework_binding.as_ref());
        #[cfg(feature = "workflow-role-preview")]
        let is_working_rework = rework_binding
            .as_ref()
            .is_some_and(|binding| StagedProfile::working(&binding.digest).is_some());
        #[cfg(not(feature = "workflow-role-preview"))]
        let is_working_rework = false;

        let enrollment_node = enrollment_binding
            .map(|binding| self.enrollment_issuer_node(binding))
            .transpose()?;
        #[cfg(not(feature = "workflow-role-preview"))]
        if let Some(binding) = enrollment_binding
            && !self
                .query(
                    "SELECT 1 FROM task_workflow_pins pin JOIN workflow_role_preview_packages package USING(digest)
                     WHERE pin.task_id = ?1 AND pin.digest = ?2
                       AND package.supports_rework",
                    &[json!(binding.task), json!(binding.digest)],
                )?
                .is_empty()
        {
            return Err(Failure::new(409, "workflow rework preview is unavailable"));
        }
        #[cfg(not(feature = "workflow-role-preview"))]
        let scoped_receipt: Option<ScopedReceipt> = None;
        #[cfg(feature = "workflow-role-preview")]
        let scoped_receipt = if let Some((binding, node)) = enrollment_binding
            .zip(enrollment_node.as_ref())
            .filter(|_| is_rework || is_initial_preview)
        {
            if is_working_rework {
                self.require_working_rework_package(binding)?;
            } else {
                self.rework_preview_package(&binding.task, &binding.digest)?;
            }
            input.validate_enrollment_scope(&node.path, is_rework)?;
            Some(input.scoped_receipt(self, binding))
        } else {
            None
        };

        // Keep old provisioning keys distinct from both task-scoped receipts and
        // the legacy handoff route, without changing their stored fingerprints.
        let (operation_key, digest) = scoped_receipt.as_ref().map_or_else(
            || {
                (
                    format!("provision:{}", input.idempotency_key),
                    format!("{:x}", Sha256::digest(&self.req.body)),
                )
            },
            |receipt| (receipt.key.clone(), receipt.digest.clone()),
        );
        let legacy_receipt = scoped_receipt.as_ref().filter(|_| !is_working_rework);
        let prior = if let Some(receipt) = legacy_receipt {
            self.query(
                "SELECT request_digest, response, workflow_event_id FROM task_handoffs
                  WHERE principal = ?1 AND idempotency_key = ?2
                    AND workflow_task_id = ?3 AND workflow_operation_key = ?4",
                &[
                    json!(self.req.principal),
                    json!(operation_key),
                    json!(receipt.task),
                    json!(input.idempotency_key),
                ],
            )?
        } else {
            self.query(
                "SELECT request_digest, response FROM task_handoffs
                  WHERE principal = ?1 AND idempotency_key = ?2",
                &[json!(self.req.principal), json!(operation_key)],
            )?
        };
        if let Some(prior) = prior.into_iter().next() {
            if prior["request_digest"] != digest {
                return Err(Failure::new(
                    409,
                    "idempotency key already used for another request",
                ));
            }
            let response: Value =
                serde_json::from_str(prior["response"].as_str().ok_or_else(Failure::internal)?)
                    .map_err(|_| Failure::internal())?;
            #[cfg(feature = "workflow-role-preview")]
            if let Some(binding) = &input.workflow_rework {
                if is_working_rework {
                    self.require_bound_working_rework_provision(
                        binding,
                        &operation_key,
                        &input.assignee,
                        &response,
                    )?;
                } else {
                    self.require_bound_rework_provision(
                        binding,
                        &operation_key,
                        &prior,
                        &response,
                    )?;
                }
            }
            if enrollment_binding.is_some() {
                for grant in response["grants"]
                    .as_array()
                    .ok_or_else(Failure::internal)?
                {
                    let id = grant["id"].as_str().ok_or_else(Failure::internal)?;
                    if self.live_grant(id)?.is_none() {
                        return Err(Failure::forbidden());
                    }
                }
            }
            return Ok(response);
        }
        #[cfg(feature = "workflow-role-preview")]
        if let Some(receipt) = legacy_receipt {
            self.require_unused_preview_key(&[
                json!(receipt.task),
                json!(self.req.principal),
                json!(input.idempotency_key),
            ])?;
        }
        #[cfg(feature = "workflow-role-preview")]
        let working_issuance = input
            .workflow_rework
            .as_ref()
            .filter(|_| is_working_rework)
            .zip(rework_binding.as_ref())
            .zip(enrollment_node.as_ref())
            .map(|((rework, binding), node)| {
                self.authorize_working_rework_issuance(rework, binding, node, &input.assignee)
            })
            .transpose()?;
        #[cfg(feature = "workflow-role-preview")]
        let mut rework_generation = None;
        let enrollment_reviewer = if let Some((binding, node)) = enrollment_binding
            .zip(enrollment_node.as_ref())
            .filter(|_| !is_working_rework)
        {
            #[cfg(feature = "workflow-role-preview")]
            let reviewer = if let Some(rework) = input.workflow_rework.as_ref() {
                let (reviewer, generation) =
                    self.authorize_rework_issuance(rework, binding, node, &input.assignee)?;
                rework_generation = Some(generation);
                reviewer
            } else {
                self.authorize_enrollment_issuance(binding, node, &input.assignee)?
            };
            #[cfg(not(feature = "workflow-role-preview"))]
            let reviewer = self.authorize_enrollment_issuance(binding, node, &input.assignee)?;
            if scoped_receipt.is_none() {
                input.validate_enrollment_scope(&node.path, false)?;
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
            #[cfg(feature = "workflow-role-preview")]
            if let Some(issuance) = &working_issuance {
                for reviewer in &issuance.reviewers {
                    self.require_independent_enrollment_parent(
                        &parent_id,
                        reviewer,
                        &input.assignee,
                    )?;
                }
            }
            let key = scoped_receipt
                .as_ref()
                .map_or(input.idempotency_key.as_str(), |scope| &scope.key);
            let id = provision_grant_id(&self.req.principal, key, index);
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

        if let Some(binding) =
            enrollment_binding.filter(|_| input.workflow_enrollment.is_some() || is_working_rework)
        {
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
        if let Some(receipt) = legacy_receipt {
            self.query(
                "INSERT INTO task_handoffs
                 (principal, idempotency_key, request_digest, response,
                  workflow_task_id, workflow_operation_key, workflow_event_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                &[
                    json!(self.req.principal),
                    json!(operation_key),
                    json!(digest),
                    json!(response.to_string()),
                    json!(receipt.task),
                    json!(input.idempotency_key),
                    json!(self.req.event_id),
                ],
            )?;
        } else {
            self.query(
                "INSERT INTO task_handoffs (principal, idempotency_key, request_digest, response)
                 VALUES (?1, ?2, ?3, ?4)",
                &[
                    json!(self.req.principal),
                    json!(operation_key),
                    json!(digest),
                    json!(response.to_string()),
                ],
            )?;
        }
        #[cfg(feature = "workflow-role-preview")]
        if let Some(issuance) = &working_issuance {
            self.record_working_rework_provision(
                issuance,
                &operation_key,
                &input.assignee,
                &response,
            )?;
        }
        #[cfg(feature = "workflow-role-preview")]
        if let Some((binding, generation)) = input.workflow_rework.as_ref().zip(rework_generation) {
            let grants = response["grants"]
                .as_array()
                .ok_or_else(Failure::internal)?;
            let claim = grants
                .iter()
                .find(|grant| grant["actions"] == json!(["claim"]))
                .ok_or_else(Failure::internal)?;
            let scope: Vec<_> = grants.iter().map(|grant| &grant["id"]).collect();
            let basis = binding.basis()?;
            let table = basis.kind.binding_table();
            let (attempt_column, event_column) = basis.kind.source_columns();
            self.query(
                &format!("INSERT INTO {table}
                 (task_id, attempt, generation, {attempt_column}, {event_column}, digest, work_revision,
                  issuer, builder, grant_id, scoped_grants, provision_key, provision_event, recorded_at)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)"),
                &[
                    json!(binding.task), json!(binding.next_attempt), json!(generation),
                    json!(basis.prior_attempt), json!(basis.event),
                    json!(binding.digest), json!(binding.revision), json!(self.req.principal),
                    json!(input.assignee), claim["id"].clone(), json!(json!(scope).to_string()),
                    json!(operation_key), json!(self.req.event_id), json!(self.now_micros),
                ],
            )?;
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Db, Request};

    struct NoDb;

    impl Db for NoDb {
        fn query(&self, _: &str, _: &[Value]) -> Result<Vec<Value>, String> {
            panic!("unsigned or disabled rework must fail before any storage lookup");
        }
    }

    #[test]
    fn null_rework_binding_does_not_enter_generic_provision() {
        let request = Request {
            method: "POST".into(),
            route: "/tasks/provision".into(),
            body: json!({
                "idempotency_key": "scope",
                "assignee": "a".repeat(64),
                "grants": [{"action": "read", "branch": "/task/"}],
                "workflow_rework": null,
            })
            .to_string()
            .into_bytes(),
            principal: "b".repeat(64),
            event_id: "c".repeat(64),
            valid_until: 10,
            now: 1,
            operator: "operator".into(),
        };
        let operation = Operation::new(&NoDb, &request, "project", 1_000_000);
        assert_eq!(operation.provision().unwrap_err().status, 400);
    }

    #[test]
    fn rework_provision_requires_opt_in_and_a_body_bound_event() {
        let request = Request {
            method: "POST".into(),
            route: "/tasks/provision".into(),
            body: json!({
                "idempotency_key": "replacement-scope",
                "assignee": "a".repeat(64),
                "workflow_rework": {
                    "task": "managed",
                    "digest": "cb0749320724c855fcf16228d7fddb0b2c5f66f663d8c92536cb1b58ee12aee8",
                    "revision": 1,
                    "rejected_attempt": 1,
                    "rejection_event_id": "a".repeat(64),
                    "next_attempt": 2,
                    "expected_binding_generation": 0,
                },
            })
            .to_string()
            .into_bytes(),
            principal: "issuer".into(),
            event_id: "b".repeat(64),
            valid_until: 10,
            now: 1,
            operator: "operator".into(),
        };
        let operation = Operation::new(&NoDb, &request, "project", 1_000_000);
        let expected = if cfg!(feature = "workflow-role-preview") {
            403
        } else {
            409
        };
        assert_eq!(operation.provision().unwrap_err().status, expected);
    }
}
