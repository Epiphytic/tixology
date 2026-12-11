use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{Failure, Operation, authority::READ};

#[cfg(feature = "workflow-role-preview")]
use crate::{
    validate_id,
    workflow_packages::builtin,
    workflow_registry::{PHASE_CHILD_PREVIEW_DIGEST, single_parent_integration_preview_digest},
};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct IntegrationTarget {
    provider: String,
    host: String,
    owner: String,
    repository: String,
    pub(crate) repository_id: String,
    #[serde(rename = "ref")]
    pub(crate) target_ref: String,
}

#[cfg(feature = "workflow-role-preview")]
pub(super) fn decimal_id(value: &str) -> bool {
    value
        .parse::<u64>()
        .is_ok_and(|id| id != 0 && id.to_string() == value)
}

pub(super) fn deserialize_target<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<Option<IntegrationTarget>, D::Error> {
    IntegrationTarget::deserialize(input).map(Some)
}

pub(super) fn deserialize_owning_phase<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<Option<String>, D::Error> {
    String::deserialize(input).map(Some)
}

#[cfg(feature = "workflow-role-preview")]
fn owner_slug(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 39
        && !value.starts_with('-')
        && !value.ends_with('-')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

#[cfg(feature = "workflow-role-preview")]
fn repository_slug(value: &str) -> bool {
    !matches!(value, "" | "." | "..")
        && value.len() <= 100
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"-_.".contains(&byte)
        })
}

#[cfg(feature = "workflow-role-preview")]
fn target_branch(value: &str) -> bool {
    let Some(branch) = value.strip_prefix("refs/heads/") else {
        return false;
    };
    value.len() <= 255
        && !branch.contains("..")
        && !branch.ends_with('.')
        && branch.split('/').all(|segment| {
            !segment.is_empty()
                && !segment.starts_with('.')
                && !segment.ends_with(".lock")
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
        })
}

#[cfg(feature = "workflow-role-preview")]
impl IntegrationTarget {
    pub(crate) fn validate(&self) -> Result<(), Failure> {
        if self.provider == "github"
            && self.host == "github.com"
            && owner_slug(&self.owner)
            && repository_slug(&self.repository)
            && decimal_id(&self.repository_id)
            && target_branch(&self.target_ref)
        {
            Ok(())
        } else {
            Err(Failure::bad_request("invalid GitHub integration target"))
        }
    }
}

fn conflict(message: &str) -> Failure {
    Failure::new(409, message)
}

impl Operation<'_> {
    pub(super) fn integration_target(&self, id: &str) -> Result<Option<Value>, Failure> {
        Ok(self
            .query(
                "SELECT provider, host, repository_owner AS owner, repository_name AS repository,
                        repository_id, target_ref AS ref
                 FROM workflow_task_integration_targets WHERE task_id = ?1",
                &[json!(id)],
            )?
            .pop())
    }

    fn integration_owning_phase(&self, id: &str) -> Result<Option<Value>, Failure> {
        Ok(self
            .query(
                "SELECT owning_phase_id AS id, owning_phase_path AS path,
                    owning_phase_accepted_at AS accepted_at, owning_phase_accepted_by AS accepted_by
             FROM workflow_task_integration_targets
             WHERE task_id = ?1 AND owning_phase_id IS NOT NULL",
                &[json!(id)],
            )?
            .pop())
    }

    pub(super) fn add_integration_owning_phase(
        &self,
        id: &str,
        workflow: &mut Value,
    ) -> Result<(), Failure> {
        if let Some(mut phase) = self.integration_owning_phase(id)? {
            let path = phase["path"].as_str().ok_or_else(Failure::internal)?;
            if !self.permitted("task", path, READ)? {
                phase = json!({"id": phase["id"], "path": path});
            }
            workflow["owning_phase"] = phase;
        }
        Ok(())
    }

    #[cfg(not(feature = "workflow-role-preview"))]
    pub(super) fn replay_archived_integration_acceptance(
        &self,
        id: &str,
        digest: &str,
    ) -> Result<Value, Failure> {
        self.require_project_administrator()?;
        if !matches!(self.mechanism, Some("nostr" | "jwt_dpop" | "oidc_dpop")) {
            return Err(Failure::forbidden());
        }
        let proof = self
            .query(
                "SELECT target.actor, target.request_digest
                 FROM workflow_task_integration_targets target
                 JOIN task_workflow_pins pin ON pin.task_id = target.task_id
                    AND pin.digest = target.digest
                 WHERE target.task_id = ?1 AND target.digest = ?2",
                &[json!(id), json!(digest)],
            )?
            .pop()
            .ok_or_else(|| Failure::bad_request("no archived integration acceptance"))?;
        if proof["actor"] != self.req.principal {
            return Err(Failure::forbidden());
        }
        let request_digest = format!("{:x}", Sha256::digest(&self.req.body));
        if proof["request_digest"] != request_digest {
            return Err(conflict(
                "archived integration acceptance requires the original request",
            ));
        }
        if let Some(phase) = self.integration_owning_phase(id)? {
            let path = phase["path"].as_str().ok_or_else(Failure::internal)?;
            self.require_workflow_approval(path)?;
        }
        self.integration_acceptance_readback(id)
    }

    fn integration_acceptance_readback(&self, id: &str) -> Result<Value, Failure> {
        let mut accepted = self
            .query(
                "SELECT id, accepted_at, accepted_by FROM nodes WHERE id = ?1 AND accepted_at IS NOT NULL",
                &[json!(id)],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        let mut pin = self.workflow_pin(id)?.ok_or_else(Failure::internal)?;
        pin["integration_target"] = self.integration_target(id)?.ok_or_else(Failure::internal)?;
        self.add_integration_owning_phase(id, &mut pin)?;
        accepted["workflow"] = pin;
        Ok(accepted)
    }

    #[cfg(feature = "workflow-role-preview")]
    fn bindable_phase_owner(
        &self,
        id: &str,
        digest: &str,
        phase_id: Option<&str>,
    ) -> Result<Option<Value>, Failure> {
        let nearest = self
            .query(
                "SELECT phase_id AS id, phase_path AS path, phase_accepted_at AS accepted_at,
                    phase_accepted_by AS accepted_by
             FROM workflow_nearest_task_phase WHERE task_id = ?1",
                &[json!(id)],
            )?
            .pop();
        match (nearest, phase_id) {
            (None, None) => Ok(None),
            (Some(phase), Some(expected))
                if digest == PHASE_CHILD_PREVIEW_DIGEST && phase["id"] == expected =>
            {
                self.require_workflow_approval(
                    phase["path"].as_str().ok_or_else(Failure::internal)?,
                )?;
                if phase["accepted_at"].is_null() || phase["accepted_by"].is_null() {
                    return Err(conflict("owning phase must already be accepted"));
                }
                Ok(Some(phase))
            }
            (Some(_), _) if digest != PHASE_CHILD_PREVIEW_DIGEST => {
                Err(conflict("integration preview requires a standalone task"))
            }
            _ => Err(conflict(
                "owning phase must match the nearest containing phase",
            )),
        }
    }

    #[cfg(feature = "workflow-role-preview")]
    pub(super) fn accept_preview_integration(
        &self,
        id: &str,
        digest: &str,
        issuer: Option<&str>,
        target: IntegrationTarget,
        owning_phase_id: Option<&str>,
    ) -> Result<Value, Failure> {
        self.require_project_administrator()?;
        self.require_preview_signed_body()?;
        target.validate()?;
        if let Some(phase) = owning_phase_id {
            validate_id(phase)?;
            if digest != PHASE_CHILD_PREVIEW_DIGEST {
                return Err(Failure::bad_request(
                    "an owning phase requires the exact phase-child preview",
                ));
            }
        }
        if single_parent_integration_preview_digest(digest) && issuer.is_none() {
            return Err(Failure::bad_request(
                "integration preview requires an enrollment issuer",
            ));
        }
        let entry = builtin(digest)?.ok_or_else(Failure::internal)?;
        if let Some(pin) = self.workflow_pin(id)? {
            let phase = self.integration_owning_phase(id)?;
            if pin["digest"] != digest
                || self.integration_target(id)?.as_ref() != Some(&json!(target))
            {
                return Err(conflict(
                    "task already has a different integration target or workflow",
                ));
            }
            if phase.as_ref().and_then(|owner| owner["id"].as_str()) != owning_phase_id {
                return Err(conflict("task already has a different owning phase"));
            }
            if let Some(phase) = phase {
                self.require_workflow_approval(
                    phase["path"].as_str().ok_or_else(Failure::internal)?,
                )?;
            }
            self.pin_new_workflow(id, digest, issuer)?;
        } else {
            self.require_qualified_managed_workflow(digest)?;
            let eligibility = self
                .query(
                    "SELECT accepted_at, accepted_implicitly,
                         EXISTS (SELECT 1 FROM task_claim_acquisitions WHERE task_id = ?1)
                             OR EXISTS (SELECT 1 FROM task_leases WHERE task_id = ?1) AS claimed
                     FROM nodes WHERE id = ?1 AND task_open = 1",
                    &[json!(id)],
                )?
                .pop()
                .ok_or_else(|| conflict("task cannot be accepted"))?;
            let phase = self
                .bindable_phase_owner(id, digest, owning_phase_id)?
                .unwrap_or(Value::Null);
            if eligibility["claimed"] != 0
                || (!eligibility["accepted_at"].is_null()
                    && eligibility["accepted_implicitly"] != 1)
            {
                return Err(conflict(
                    "previously accepted or claimed task cannot bind an integration target",
                ));
            }
            let activation = self.current_workflow_activation(entry.package.id())?;
            if !activation.is_some_and(|active| active["digest"] == digest) {
                return Err(conflict(
                    "integration workflow digest is not active for this project",
                ));
            }
            self.store_builtin_workflow(entry)?;
            let request_digest = format!("{:x}", Sha256::digest(&self.req.body));
            self.query(
                "INSERT INTO workflow_task_integration_targets
                 (task_id, digest, provider, host, repository_id, repository_owner,
                  repository_name, target_ref, initial_enrollment_issuer, actor, event_id,
                  request_digest, recorded_at, owning_phase_id, owning_phase_path,
                  owning_phase_accepted_at, owning_phase_accepted_by)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
                &[
                    json!(id),
                    json!(digest),
                    json!(target.provider),
                    json!(target.host),
                    json!(target.repository_id),
                    json!(target.owner),
                    json!(target.repository),
                    json!(target.target_ref),
                    json!(issuer),
                    json!(self.req.principal),
                    json!(self.req.event_id),
                    json!(request_digest),
                    json!(self.now_micros),
                    phase["id"].clone(),
                    phase["path"].clone(),
                    phase["accepted_at"].clone(),
                    phase["accepted_by"].clone(),
                ],
            )?;
        }
        self.integration_acceptance_readback(id)
    }
}
