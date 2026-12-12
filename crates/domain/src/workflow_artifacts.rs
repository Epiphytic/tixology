use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    Failure, Operation,
    authority::{Grant, READ},
    forest::{StoredNode, not_found, tree},
    phase_acceptance::validate_revision,
    workflow_enrollment::EnrollmentBinding,
    workflow_events::{ARTIFACT_READY, ENROLL_TRANSITION, SUBMIT_TRANSITION},
};

// The patch has its own byte ceiling in addition to the standard signed JSON
// request limit. A patch is stored separately from the compact audit evidence.
const MAX_PATCH_BYTES: usize = 32 * 1024;

const ARTIFACT_COLUMNS: &str =
    "a.task_id, a.sha256, a.base, a.head, a.bytes, r.digest AS workflow_digest,
    r.work_revision, r.event_id";

pub(super) fn valid_sha256(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Artifact {
    pub(super) base: String,
    pub(super) head: String,
    pub(super) sha256: String,
    pub(super) patch: String,
}

impl Artifact {
    pub(super) fn validate_coordinates(&self) -> Result<(), Failure> {
        validate_revision(&self.base)?;
        validate_revision(&self.head)?;
        if self.base.len() != self.head.len() || self.base == self.head {
            return Err(Failure::bad_request(
                "artifact base and head must be distinct commit hashes of the same length",
            ));
        }
        if !valid_sha256(&self.sha256) {
            return Err(Failure::bad_request(
                "artifact SHA-256 must be lowercase hexadecimal",
            ));
        }
        Ok(())
    }

    pub(super) fn validate(&self) -> Result<(), Failure> {
        self.validate_coordinates()?;
        if self.patch.len() > MAX_PATCH_BYTES {
            return Err(Failure::new(
                413,
                "workflow artifact patch exceeds 32768 bytes",
            ));
        }
        if self.patch.trim().is_empty() {
            return Err(Failure::bad_request("workflow artifact patch is empty"));
        }
        if format!("{:x}", Sha256::digest(self.patch.as_bytes())) != self.sha256 {
            return Err(Failure::bad_request(
                "workflow artifact patch does not match its SHA-256",
            ));
        }
        Ok(())
    }

    pub(super) fn evidence(&self) -> Value {
        json!({
            "kind": "artifact",
            "format": "gitPatch",
            "base": self.base,
            "head": self.head,
            "sha256": self.sha256,
            "bytes": self.patch.len(),
        })
    }
}

impl Operation<'_> {
    fn artifact_enrollment(&self, binding: &EnrollmentBinding) -> Result<Value, Failure> {
        self.query(
            "SELECT actor, authority_grant, event_id FROM workflow_transition_receipts
             WHERE task_id = ?1 AND digest = ?2 AND work_revision = ?3
               AND transition = ?4 AND to_state = ?5",
            &[
                json!(binding.task),
                json!(binding.digest),
                json!(binding.revision),
                json!(ENROLL_TRANSITION),
                json!(ARTIFACT_READY),
            ],
        )?
        .pop()
        .ok_or_else(|| Failure::new(409, "workflow artifact requires a current enrollment"))
    }

    pub(super) fn artifact_authority(
        &self,
        binding: &EnrollmentBinding,
        node: &StoredNode,
        grant_id: &str,
    ) -> Result<Value, Failure> {
        self.scoped_artifact_enrollment(binding, node, grant_id)
            .map(|(_, enrollment)| enrollment)
    }

    pub(super) fn scoped_artifact_enrollment(
        &self,
        binding: &EnrollmentBinding,
        node: &StoredNode,
        grant_id: &str,
    ) -> Result<(Grant, Value), Failure> {
        let grant = self.enrollment_grant(binding, node, grant_id)?;
        let enrollment = self.artifact_enrollment(binding)?;
        if enrollment["actor"] != self.req.principal || enrollment["authority_grant"] != grant_id {
            return Err(Failure::forbidden());
        }
        Ok((grant, enrollment))
    }

    pub(super) fn artifact_blocker(
        &self,
        node: &StoredNode,
        digest: &str,
        revision: i64,
    ) -> Result<Option<&'static str>, Failure> {
        let binding = EnrollmentBinding {
            task: node.id.clone(),
            digest: digest.to_owned(),
            revision,
        };
        let enrollment = match self.artifact_enrollment(&binding) {
            Ok(enrollment) => enrollment,
            Err(error) if error.status == 409 => return Ok(Some("revision_stale")),
            Err(error) => return Err(error),
        };
        if enrollment["actor"] != self.req.principal {
            return Ok(Some("permission_denied"));
        }
        let grant = enrollment["authority_grant"]
            .as_str()
            .ok_or_else(Failure::internal)?;
        match self.enrollment_grant(&binding, node, grant) {
            Ok(_) => {}
            Err(error) if error.status == 403 => return Ok(Some("permission_denied")),
            Err(error) if error.status == 409 => return Ok(Some("revision_stale")),
            Err(error) => return Err(error),
        }
        if self
            .work_state(&node.id)?
            .is_some_and(|work| work.pending_revision.is_some())
        {
            return Ok(Some("revision_pending"));
        }
        if !self.workflow_phase_ready(&node.id)? {
            return Ok(Some("prerequisite_blocked"));
        }
        Ok(Some("artifact_evidence_required"))
    }

    pub(super) fn record_workflow_artifact(
        &self,
        id: &str,
        artifact: &Artifact,
    ) -> Result<(), Failure> {
        self.query(
            "INSERT INTO workflow_artifacts (task_id, transition, sha256, base, head, bytes, patch)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            &[
                json!(id),
                json!(SUBMIT_TRANSITION),
                json!(artifact.sha256),
                json!(artifact.base),
                json!(artifact.head),
                json!(artifact.patch.len()),
                json!(artifact.patch),
            ],
        )?;
        Ok(())
    }

    pub(super) fn workflow_artifact_metadata(&self, id: &str) -> Result<Option<Value>, Failure> {
        Ok(self
            .query(
                &format!(
                    "SELECT {ARTIFACT_COLUMNS} FROM workflow_artifacts a
                 JOIN workflow_transition_receipts r USING (task_id, transition)
                 WHERE a.task_id = ?1 AND a.transition = ?2"
                ),
                &[json!(id), json!(SUBMIT_TRANSITION)],
            )?
            .pop())
    }

    pub(super) fn read_workflow_artifact(&self, id: &str, digest: &str) -> Result<Value, Failure> {
        let node = self.load_node(id)?;
        if tree(&node.path) != "task"
            || !self.permitted("task", &node.path, READ)?
            || !valid_sha256(digest)
        {
            return Err(not_found());
        }
        self.query(
            &format!(
                "SELECT {ARTIFACT_COLUMNS}, a.patch FROM workflow_artifacts a
                 JOIN workflow_transition_receipts r USING (task_id, transition)
                 WHERE a.task_id = ?1 AND a.transition = ?2 AND a.sha256 = ?3"
            ),
            &[json!(id), json!(SUBMIT_TRANSITION), json!(digest)],
        )?
        .pop()
        .ok_or_else(not_found)
    }
}
