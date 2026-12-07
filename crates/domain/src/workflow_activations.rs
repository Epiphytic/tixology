use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    Failure, Operation, validate_id,
    workflow_artifacts::valid_sha256,
    workflow_packages::{StoredWorkflowPackage, builtin, known_workflow},
    workflow_registry::qualified_family,
};

const RECEIPT: &str = "workflow_id AS workflow, generation, digest, actor, event_id, recorded_at";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Activation {
    workflow: String,
    #[serde(deserialize_with = "required_digest")]
    digest: Option<String>,
    expected_generation: u64,
    idempotency_key: String,
}

// A null digest is an explicit deactivation. A missing field is an error.
fn required_digest<'de, D: Deserializer<'de>>(input: D) -> Result<Option<String>, D::Error> {
    Option::deserialize(input)
}

impl Operation<'_> {
    pub(super) fn current_workflow_activation(
        &self,
        workflow: &str,
    ) -> Result<Option<Value>, Failure> {
        Ok(self
            .query(
                "SELECT generation, digest FROM workflow_activations
             WHERE workflow_id = ?1 ORDER BY generation DESC LIMIT 1",
                &[json!(workflow)],
            )?
            .pop())
    }

    pub(super) fn read_workflow_activations(&self) -> Result<Value, Failure> {
        self.require_project_administrator()?;
        let mut rows = self.query(
            &format!(
                "SELECT {RECEIPT} FROM workflow_activations
                 JOIN (SELECT workflow_id, MAX(generation) AS latest FROM workflow_activations
                       GROUP BY workflow_id) current USING (workflow_id)
                 WHERE generation = latest ORDER BY workflow_id"
            ),
            &[],
        )?;
        for row in &mut rows {
            let (version, unsupported) = if let Some(digest) = row["digest"].as_str() {
                let package = match self.stored_workflow_package(digest)? {
                    StoredWorkflowPackage::Executable(package) => package,
                    StoredWorkflowPackage::Archived(archive) => {
                        let mut transitions: Vec<_> =
                            archive.steps.iter().map(|step| step.id.as_str()).collect();
                        transitions.sort_unstable();
                        row["version"] = json!(archive.version);
                        row["unadapted_transitions"] = json!(transitions);
                        continue;
                    }
                };
                let family = qualified_family(&package);
                let mut unsupported: Vec<_> = package
                    .transitions()
                    .map(|transition| transition.id())
                    .filter(|id| {
                        #[cfg(feature = "workflow-role-preview")]
                        if crate::workflow_registry::preview_attempt_adapter(family, id) {
                            return false;
                        }
                        #[cfg(feature = "workflow-role-preview")]
                        if family.is_some_and(crate::workflow_registry::AdapterFamily::is_review_role_preview)
                            && crate::workflow_review_role_preview::PreviewReviewStage::for_transition(id)
                                .is_some()
                        {
                            return false;
                        }
                        #[cfg(feature = "workflow-role-preview")]
                        if family.is_some_and(crate::workflow_registry::AdapterFamily::supports_rework)
                            && *id == crate::workflow_rework_preview::ENROLL_TRANSITION
                        {
                            return false;
                        }
                        #[cfg(feature = "workflow-role-preview")]
                        if family.is_some_and(crate::workflow_registry::AdapterFamily::supports_hosted_integration)
                            && *id == crate::workflow_integration_preview::INTEGRATE
                        {
                            return false;
                        }
                        #[cfg(feature = "workflow-role-preview")]
                        if family == Some(crate::workflow_registry::AdapterFamily::HoldRolePreview)
                            && crate::workflow_hold_preview::hold_control_transition(id)
                        {
                            return false;
                        }
                        #[cfg(feature = "workflow-role-preview")]
                        if family == Some(crate::workflow_registry::AdapterFamily::AuthorizationRolePreview)
                            && crate::workflow_task_authorization_preview::authorization_control_transition(id)
                        {
                            return false;
                        }
                        #[cfg(feature = "workflow-role-preview")]
                        if family.is_some_and(crate::workflow_registry::AdapterFamily::supports_build_dispatch)
                            && crate::workflow_role_preview::build_dispatch_transition(id)
                        {
                            return false;
                        }
                        #[cfg(feature = "workflow-role-preview")]
                        if family.is_some_and(crate::workflow_registry::AdapterFamily::supports_closeout)
                            && *id == crate::workflow_integration_preview::CLOSEOUT
                        {
                            return false;
                        }
                        #[cfg(feature = "workflow-role-preview")]
                        if family.is_some_and(crate::workflow_registry::AdapterFamily::supports_changed_head)
                            && *id == crate::workflow_integration_preview::INVALIDATE_HEAD
                        {
                            return false;
                        }
                        family.and_then(|family| family.adapter(id)).is_none()
                    })
                    .collect();
                unsupported.sort_unstable();
                (json!(package.version()), json!(unsupported))
            } else {
                (Value::Null, json!([]))
            };
            row["version"] = version;
            row["unadapted_transitions"] = unsupported;
        }
        Ok(Value::Array(rows))
    }

    pub(super) fn record_workflow_activation(&self) -> Result<Value, Failure> {
        self.require_project_administrator()?;
        let input: Activation = self.parse()?;
        validate_id(&input.idempotency_key)?;
        #[cfg(feature = "workflow-role-preview")]
        if input
            .digest
            .as_deref()
            .is_some_and(crate::workflow_registry::rework_preview_digest)
        {
            self.require_preview_signed_body()?;
        }

        // The host authenticated these exact request bytes.
        let request_digest = format!("{:x}", Sha256::digest(&self.req.body));
        if let Some(mut prior) = self
            .query(
                &format!(
                    "SELECT {RECEIPT}, request_digest FROM workflow_activations
                 WHERE actor = ?1 AND idempotency_key = ?2"
                ),
                &[json!(self.req.principal), json!(input.idempotency_key)],
            )?
            .pop()
        {
            if prior["request_digest"] != request_digest {
                return Err(Failure::new(
                    409,
                    "activation operation key was used for different input",
                ));
            }
            prior
                .as_object_mut()
                .ok_or_else(Failure::internal)?
                .remove("request_digest");
            return Ok(prior);
        }

        let expected = i64::try_from(input.expected_generation)
            .map_err(|_| Failure::bad_request("activation generation is out of range"))?;
        let entry = if let Some(digest) = &input.digest {
            if !valid_sha256(digest) {
                return Err(Failure::bad_request("invalid workflow package digest"));
            }
            let entry = builtin(digest)?;
            let admitted;
            let package = if let Some(entry) = entry {
                &entry.package
            } else {
                admitted = self.admitted_workflow_package(digest)?;
                &admitted
            };
            if package.id() != input.workflow {
                return Err(Failure::bad_request(
                    "workflow digest belongs to another workflow",
                ));
            }
            entry
        } else {
            if !known_workflow(&input.workflow)? {
                return Err(Failure::bad_request("unknown workflow IRI"));
            }
            None
        };

        // The host serializes this comparison and append with other project writes.
        let current = match self.current_workflow_activation(&input.workflow)? {
            Some(row) => row["generation"].as_i64().ok_or_else(Failure::internal)?,
            None => 0,
        };
        if expected != current {
            return Err(Failure::new(409, "activation generation is stale"));
        }
        let generation = current
            .checked_add(1)
            .ok_or_else(|| Failure::new(409, "activation generation is exhausted"))?;
        if let Some(entry) = entry {
            self.store_builtin_workflow(entry)?;
        }
        self.query(
            &format!(
                "INSERT INTO workflow_activations
                 (workflow_id, generation, digest, actor, idempotency_key, request_digest, event_id, recorded_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) RETURNING {RECEIPT}"
            ),
            &[
                json!(input.workflow),
                json!(generation),
                json!(input.digest),
                json!(self.req.principal),
                json!(input.idempotency_key),
                json!(request_digest),
                json!(self.req.event_id),
                json!(self.now_micros),
            ],
        )?.pop().ok_or_else(Failure::internal)
    }
}
