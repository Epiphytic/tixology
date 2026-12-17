use std::cell::OnceCell;

use serde::Deserialize;
use serde_json::{Value, json};
use tixology::execution_capabilities::{
    ExecutionRequirements, REQUIREMENTS_FIELD, SELECTION_VERSION, WorkerSelection,
    eligibility::Policy,
};

use crate::{Failure, Operation, dispatch_explanation::blocker};

const MAX_QUERY_BYTES: usize = 48 * 1024;

pub(super) fn query_selection(value: &str) -> Result<WorkerSelection, Failure> {
    if value.len() > MAX_QUERY_BYTES {
        return Err(Failure::bad_request(
            "worker selection query exceeds its limit",
        ));
    }
    let selection = tixology_identity::client::decode_query_component(value)
        .and_then(|json| serde_json::from_str(&json).ok())
        .ok_or_else(|| Failure::bad_request("invalid worker selection query"))?;
    Ok(selection)
}

pub(super) struct Filter {
    selection: WorkerSelection,
    policy: OnceCell<Option<Policy>>,
}

impl Filter {
    pub(super) fn new(op: &Operation<'_>, input: Option<WorkerSelection>) -> Result<Self, Failure> {
        let selection = input.unwrap_or_default();
        if selection.version != SELECTION_VERSION {
            return Err(Failure::bad_request("unsupported worker selection version"));
        }
        let filter = Self {
            selection,
            policy: OnceCell::new(),
        };
        if let Some(revision) = filter.selection.policy_revision {
            op.require_eligibility_discovery()?;
            let policy = filter
                .policy(op)
                .ok_or_else(|| Failure::new(503, "project eligibility policy unavailable"))?;
            if revision != policy.revision {
                let mut failure = Failure::new(409, "project eligibility revision changed");
                failure.body["current_revision"] = json!(policy.revision);
                return Err(failure);
            }
        }
        Ok(filter)
    }

    fn policy(&self, op: &Operation<'_>) -> Option<&Policy> {
        self.policy
            .get_or_init(|| op.eligibility_policy().ok())
            .as_ref()
    }

    #[cfg(feature = "workflow-role-preview")]
    pub(super) fn policy_revision(&self, op: &Operation<'_>) -> Option<u64> {
        self.policy(op).map(|policy| policy.revision)
    }

    pub(super) fn reason(&self, op: &Operation<'_>, document: &str) -> Option<Value> {
        // Node documents are stored as serialized JSON with canonical object keys.
        if !document.contains("\"execution_requirements\"") {
            return None;
        }
        let invalid = || blocker("invalid_worker_requirements", "edit_task_requirements");
        let Ok(document) = serde_json::from_str::<Value>(document) else {
            return Some(invalid());
        };
        let requirements = document.get(REQUIREMENTS_FIELD)?;
        let Ok(requirements) = ExecutionRequirements::deserialize(requirements) else {
            return Some(invalid());
        };
        if requirements.is_empty() {
            return None;
        }
        let Some(policy) = self.policy(op) else {
            return Some(blocker(
                "worker_eligibility_policy_unavailable",
                "check_eligibility_policy",
            ));
        };
        if policy.validate_requirements(&requirements).is_err() {
            return Some(blocker(
                "worker_requirements_outside_policy",
                "edit_task_requirements",
            ));
        }
        if self.selection.ignore_preferences {
            return None;
        }
        let mismatches = policy.preference_mismatches(&requirements, &self.selection.capabilities);
        if mismatches.is_empty() {
            return None;
        }
        let mut reason = blocker(
            "worker_requirements",
            "configure_matching_worker_capabilities",
        );
        reason["mismatches"] = json!(mismatches);
        Some(reason)
    }
}

impl Operation<'_> {
    pub(super) fn require_worker_selection(
        &self,
        node: &crate::forest::StoredNode,
        input: Option<WorkerSelection>,
    ) -> Result<(), Failure> {
        #[cfg(feature = "workflow-role-preview")]
        if let Some(filter) = self.dispatch_selection {
            return self.require_matching_worker(node, filter);
        }
        self.require_matching_worker(node, &Filter::new(self, input)?)
    }

    fn require_matching_worker(
        &self,
        node: &crate::forest::StoredNode,
        filter: &Filter,
    ) -> Result<(), Failure> {
        if let Some(reason) = filter.reason(self, &node.document) {
            let mut failure = Failure::new(409, "task is not available to claim");
            if self.permitted("task", &node.path, crate::authority::READ)? {
                failure.body["worker_selection"] = reason;
            }
            return Err(failure);
        }
        Ok(())
    }

    pub(super) fn worker_selection_protocol(&self) -> Result<Value, Failure> {
        Ok(json!({"version": SELECTION_VERSION}))
    }
}
