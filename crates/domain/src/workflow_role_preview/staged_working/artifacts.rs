use serde::{Deserialize, Serialize};

use super::*;
use crate::{forest::not_found, workflow_artifacts::valid_sha256};

const PART_BYTES: usize = 16 * 1024;
const MAX_BYTES: usize = 32 * PART_BYTES;
const MAX_TASK_BYTES: usize = 2 * MAX_BYTES;
const FORMAT: &str = "tixologyWorkflowArtifactV1";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Manifest {
    bytes: usize,
    chunks: Vec<String>,
    format: String,
    sha256: String,
}

impl Manifest {
    fn validate(&self, sha: &str) -> Result<(), Failure> {
        if self.format != FORMAT
            || !(32769..=MAX_BYTES).contains(&self.bytes)
            || self.sha256 != sha
            || !valid_sha256(sha)
            || self.chunks.len() != self.bytes.div_ceil(PART_BYTES)
            || !self.chunks.iter().all(|hash| valid_sha256(hash))
        {
            return Err(Failure::bad_request(
                "invalid workflow artifact attachment manifest",
            ));
        }
        Ok(())
    }

    fn part(&self, index: usize, data: &str) -> Result<Vec<u8>, Failure> {
        let invalid = || Failure::bad_request("workflow artifact part does not match its manifest");
        let hash = self.chunks.get(index).ok_or_else(invalid)?;
        let bytes = PART_BYTES.min(self.bytes - index * PART_BYTES);
        if data.len() != bytes * 2
            || !data
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(invalid());
        }
        let raw: Vec<u8> = (0..data.len())
            .step_by(2)
            .map(|offset| u8::from_str_radix(&data[offset..offset + 2], 16))
            .collect::<Result<_, _>>()
            .map_err(|_| invalid())?;
        if format!("{:x}", Sha256::digest(&raw)) != *hash {
            return Err(invalid());
        }
        Ok(raw)
    }

    fn canonical(&self) -> Result<String, Failure> {
        serde_json::to_string(self).map_err(|_| Failure::internal())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ArtifactPart {
    workflow_digest: String,
    expected_revision: i64,
    lease_generation: i64,
    lease_event_id: String,
    start_event_id: String,
    enrollment_grant_id: String,
    base: String,
    head: String,
    sha256: String,
    manifest: Manifest,
    index: usize,
    data: String,
}

fn scope(artifact: &Artifact, manifest: &Manifest) -> Result<String, Failure> {
    Ok(digest_json(
        b"working-artifact-attachment/v1\0",
        &json!([artifact.base, artifact.head, manifest.canonical()?]),
    ))
}

fn supports_attachment(digest: &str) -> bool {
    StagedProfile::working(digest) == Some(StagedProfile::MergeRecovery)
}

impl Operation<'_> {
    pub(crate) fn stage_working_artifact_part(
        &self,
        id: &str,
        segment: &str,
    ) -> Result<Value, Failure> {
        let node = self.preview_read_node(id)?;
        let input: ArtifactPart = self.parse()?;
        if segment != "1" || !supports_attachment(&input.workflow_digest) {
            return Err(not_found());
        }
        let binding = self.working_binding(
            &node,
            &input.workflow_digest,
            input.expected_revision,
            "artifact-part",
        )?;
        let grant = self.enrollment_grant(&binding, &node, &input.enrollment_grant_id)?;
        self.require_current_working_builder(&node, &binding, grant)?;
        let artifact = Artifact {
            base: input.base,
            head: input.head,
            sha256: input.sha256,
            patch: String::new(),
        };
        artifact.validate_coordinates()?;
        input.manifest.validate(&artifact.sha256)?;
        input.manifest.part(input.index, &input.data)?;
        let scope = scope(&artifact, &input.manifest)?;

        // The start event determines the enrolled actor, lease, revision and pin of every part.
        if self.query(
            "SELECT 1 FROM task_workflow_pins pin
             JOIN task_work_state work ON work.task_id = pin.task_id AND work.pending_revision IS NULL
             JOIN workflow_working_role_events start ON start.task_id = pin.task_id
               AND start.event_id = ?4 AND start.actor = ?5 AND start.grant_id = ?6
               AND start.digest = pin.digest AND start.work_revision = work.effective_revision
               AND start.transition = 'https://tixology.dev/workflows/reviewed-build#start-build-transition'
               AND start.to_state = pin.state AND start.sequence = (
                   SELECT MAX(sequence) FROM workflow_working_role_events WHERE task_id = pin.task_id)
             JOIN workflow_working_lease_fences lease ON lease.task_id = pin.task_id
               AND lease.role = start.lease_role AND lease.generation = start.lease_generation
               AND lease.event_id = ?7 AND lease.generation = ?8 AND lease.holder = start.actor
             WHERE pin.task_id = ?1 AND pin.digest = ?2 AND work.effective_revision = ?3
               AND start.recorded_at <= ?9 AND ?9 < lease.active_until",
            &[json!(id), json!(binding.digest), json!(binding.revision), json!(input.start_event_id),
              json!(self.req.principal), json!(input.enrollment_grant_id), json!(input.lease_event_id),
              json!(input.lease_generation), json!(self.now_micros)],
        )?.is_empty() || !self.workflow_phase_ready(id)? {
            return Err(stale());
        }

        self.query(
            "DELETE FROM workflow_working_artifact_parts
             WHERE task_id = ?1 AND start_event_id <> ?2
               AND NOT EXISTS (SELECT 1 FROM workflow_working_artifact_attachments attachment
                   WHERE attachment.task_id = workflow_working_artifact_parts.task_id
                     AND attachment.start_event_id = workflow_working_artifact_parts.start_event_id)",
            &[json!(id), json!(input.start_event_id)],
        )?;
        let parts = self.query(
            "SELECT part, scope_digest, data FROM workflow_working_artifact_parts
             WHERE task_id = ?1 AND start_event_id = ?2 AND (part = ?3 OR scope_digest <> ?4)
             ORDER BY scope_digest = ?4 LIMIT 1",
            &[
                json!(id),
                json!(input.start_event_id),
                json!(input.index),
                json!(scope),
            ],
        )?;
        if let Some(prior) = parts.first() {
            if prior["part"] != input.index
                || prior["scope_digest"] != scope
                || prior["data"] != input.data
            {
                return Err(conflict(
                    "workflow artifact part conflicts with the existing upload",
                ));
            }
        } else {
            let total = self.query(
                "SELECT COALESCE(SUM(length(data)), 0) AS bytes FROM workflow_working_artifact_parts
                 WHERE task_id = ?1",
                &[json!(id)],
            )?.pop().and_then(|row| row["bytes"].as_u64()).ok_or_else(Failure::internal)?;
            if total + input.data.len() as u64 > (2 * MAX_TASK_BYTES) as u64 {
                return Err(Failure::new(
                    413,
                    "workflow artifact task storage limit exceeded",
                ));
            }
            self.query(
                "INSERT INTO workflow_working_artifact_parts
                 (task_id, start_event_id, part, scope_digest, data) VALUES (?1, ?2, ?3, ?4, ?5)",
                &[
                    json!(id),
                    json!(input.start_event_id),
                    json!(input.index),
                    json!(scope),
                    json!(input.data),
                ],
            )?;
        }
        Ok(json!({"part": input.index, "sha256": input.manifest.chunks[input.index]}))
    }

    pub(super) fn attachment_manifest(
        &self,
        binding: &EnrollmentBinding,
        artifact: &Artifact,
    ) -> Result<Manifest, Failure> {
        if !supports_attachment(&binding.digest) {
            return Err(stale());
        }
        artifact.validate_coordinates()?;
        if artifact.patch.len() > 4096 {
            return Err(Failure::bad_request(
                "workflow artifact attachment manifest is too large",
            ));
        }
        let manifest: Manifest = serde_json::from_str(&artifact.patch)
            .map_err(|_| Failure::bad_request("invalid workflow artifact attachment manifest"))?;
        manifest.validate(&artifact.sha256)?;
        if manifest.canonical()? != artifact.patch {
            return Err(Failure::bad_request(
                "workflow artifact attachment manifest must be canonical",
            ));
        }
        Ok(manifest)
    }

    pub(super) fn verify_attachment(
        &self,
        binding: &EnrollmentBinding,
        start: &str,
        artifact: &Artifact,
        manifest: &Manifest,
    ) -> Result<(), Failure> {
        let scope = scope(artifact, manifest)?;
        let rows = self.query(
            "SELECT part, data FROM workflow_working_artifact_parts
             WHERE task_id = ?1 AND start_event_id = ?2 AND scope_digest = ?3 ORDER BY part",
            &[json!(binding.task), json!(start), json!(scope)],
        )?;
        if rows.len() != manifest.chunks.len() {
            return Err(conflict("workflow artifact upload is incomplete"));
        }
        let mut raw = Vec::with_capacity(manifest.bytes);
        for (index, row) in rows.iter().enumerate() {
            if row["part"] != index {
                return Err(Failure::internal());
            }
            raw.extend(manifest.part(index, row["data"].as_str().ok_or_else(Failure::internal)?)?);
        }
        if format!("{:x}", Sha256::digest(&raw)) != manifest.sha256
            || std::str::from_utf8(&raw).is_err()
            || raw.contains(&0)
        {
            return Err(Failure::bad_request(
                "workflow artifact does not match its manifest",
            ));
        }
        Ok(())
    }

    pub(in crate::workflow_role_preview) fn project_working_artifact_attachment(
        &self,
        artifact: &mut Value,
    ) -> Result<(), Failure> {
        if !artifact["workflow_digest"]
            .as_str()
            .is_some_and(supports_attachment)
        {
            return Ok(());
        }
        if !self.query(
            "SELECT 1 FROM workflow_working_artifact_attachments WHERE task_id = ?1 AND event_id = ?2",
            &[artifact["task_id"].clone(), artifact["event_id"].clone()],
        )?.is_empty() {
            let manifest: Manifest = serde_json::from_value::<String>(artifact["patch"].take())
                .and_then(|patch| serde_json::from_str(&patch))
                .map_err(|_| Failure::internal())?;
            artifact.as_object_mut().ok_or_else(Failure::internal)?.remove("patch");
            artifact["bytes"] = json!(manifest.bytes);
            artifact["attachment"] = json!(manifest);
        }
        Ok(())
    }

    pub(crate) fn read_preview_artifact_part(
        &self,
        id: &str,
        attempt: &str,
        digest: &str,
        part: &str,
    ) -> Result<Value, Failure> {
        let index = part
            .parse::<usize>()
            .ok()
            .filter(|index| *index < 32 && index.to_string() == part)
            .ok_or_else(not_found)?;
        let artifact = self.read_preview_artifact(id, attempt, digest)?;
        if artifact["attachment"]["chunks"].get(index).is_none() {
            return Err(not_found());
        }
        self.query(
            "SELECT part.part, part.data FROM workflow_working_artifact_attachments attachment
             JOIN workflow_working_artifact_parts part ON part.task_id = attachment.task_id
               AND part.start_event_id = attachment.start_event_id
             WHERE attachment.task_id = ?1 AND attachment.event_id = ?2 AND part.part = ?3",
            &[json!(id), artifact["event_id"].clone(), json!(index)],
        )?
        .pop()
        .ok_or_else(not_found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_enforces_attachment_size_and_fixed_partition() {
        let hash = "a".repeat(64);
        let mut manifest = Manifest {
            bytes: 32769,
            chunks: vec![hash.clone(); 3],
            format: FORMAT.to_owned(),
            sha256: hash.clone(),
        };
        assert!(manifest.validate(&hash).is_ok());
        manifest.bytes -= 1;
        assert!(manifest.validate(&hash).is_err());
        manifest.bytes = MAX_BYTES;
        manifest.chunks.resize(32, hash.clone());
        assert!(manifest.validate(&hash).is_ok());
        manifest.bytes += 1;
        assert!(manifest.validate(&hash).is_err());
        manifest.bytes = MAX_BYTES;
        manifest.chunks.pop();
        assert!(manifest.validate(&hash).is_err());
    }
}
