use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_workflow::{EventKind, Evidence, Facts, LeaseWindow, SelectionEvent, SelectionState};

use crate::{
    Failure, Operation, forest::StoredNode, validate_id, workflow_artifacts::Artifact,
    workflow_enrollment::EnrollmentBinding, workflow_events::digest_json,
    workflow_registry::LIFECYCLE_WORKING_DIGEST,
};

use super::build_dispatch::BuildStart;

mod expiry;
mod readback;
mod renewals;
mod reviews;
use super::{BUILDER, LeaseClaim, MICROS_PER_SECOND, conflict, key_conflict, stale};

const NS: &str = "https://tixology.dev/workflows/reviewed-build#";
const CLAIM_FIELDS: &str = "lease.generation, lease.recorded_at, lease.expires_at, lease.event_id,
    event.sequence, event.to_state AS state";
const EVENT_FIELDS: &str = "event.task_id, event.digest AS workflow_digest, event.work_revision,
    event.transition, event.from_state, event.to_state, event.to_state AS state, event.actor,
    event.event_id, event.recorded_at, event.sequence, event.lease_generation AS generation,
    event.artifact_event_id, lease.event_id AS lease_event";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WorkingSubmit {
    workflow_digest: String,
    expected_revision: i64,
    expected_state: String,
    expected_sequence: u64,
    transition: String,
    role: String,
    lease_generation: i64,
    lease_event_id: String,
    start_event_id: String,
    enrollment_grant_id: String,
    artifact: Artifact,
    idempotency_key: String,
}

struct WorkingEvent<'a> {
    name: &'a str,
    from: &'a str,
    to: &'a str,
    role: &'a str,
    lease_generation: Option<i64>,
    artifact_event_id: Option<&'a str>,
    authority_lineage: Option<&'a Value>,
    sequence: u64,
    request_id: &'a str,
    grant: &'a str,
}

#[derive(Deserialize)]
struct WorkingLease {
    generation: i64,
    recorded_at: u64,
    effective_expires_at: u64,
    event_id: String,
}

fn required_sequence(input: Option<i64>) -> Result<u64, Failure> {
    input
        .and_then(|value| u64::try_from(value).ok())
        .filter(|value| *value >= 3)
        .ok_or_else(|| Failure::bad_request("working workflow requires expected_sequence"))
}

impl Operation<'_> {
    fn working_binding(
        &self,
        node: &StoredNode,
        digest: &str,
        revision: i64,
        key: &str,
    ) -> Result<EnrollmentBinding, Failure> {
        self.require_preview_signed_body()?;
        validate_id(key)?;
        if digest != LIFECYCLE_WORKING_DIGEST
            || revision < 1
            || !self.lifecycle_pin_digest(digest)?
            || self
                .workflow_pin(&node.id)?
                .is_none_or(|pin| pin["digest"] != digest)
        {
            return Err(stale());
        }
        Ok(EnrollmentBinding {
            task: node.id.clone(),
            digest: digest.to_owned(),
            revision,
        })
    }

    fn body_fingerprint(&self) -> String {
        format!("{:x}", Sha256::digest(&self.req.body))
    }

    fn working_receipt(
        &self,
        task: &str,
        request: &str,
        claim: bool,
        name: &str,
    ) -> Result<Option<Value>, Failure> {
        let fields = if claim { CLAIM_FIELDS } else { EVENT_FIELDS };
        let mut row = self
            .query(
                &format!(
                    "SELECT {fields}, event.request_digest, event.transition AS saved_transition
             FROM workflow_working_role_events event
             LEFT JOIN workflow_working_role_leases lease ON lease.task_id = event.task_id
                AND lease.role = event.lease_role AND lease.generation = event.lease_generation
             WHERE event.task_id = ?1 AND event.actor = ?2 AND event.request_id = ?3"
                ),
                &[json!(task), json!(self.req.principal), json!(request)],
            )?
            .pop();
        if let Some(row) = row.as_mut() {
            if row["request_digest"] != self.body_fingerprint()
                || row["saved_transition"] != format!("{NS}{name}-transition")
            {
                return Err(key_conflict());
            }
            let fields = row.as_object_mut().ok_or_else(Failure::internal)?;
            fields.remove("request_digest");
            fields.remove("saved_transition");
        } else {
            self.require_unused_working_request(task, request)?;
        }
        Ok(row)
    }

    fn require_unused_working_request(&self, task: &str, request: &str) -> Result<(), Failure> {
        if !self.query(
            "SELECT request_id FROM workflow_working_request_keys WHERE task_id = ?1 AND actor = ?2 AND request_id = ?3
             UNION ALL SELECT idempotency_key FROM workflow_transition_receipts
               WHERE task_id = ?1 AND actor = ?2 AND idempotency_key = ?3",
            &[json!(task), json!(self.req.principal), json!(request)],
        )?.is_empty() {
            return Err(key_conflict());
        }
        Ok(())
    }

    fn working_lease(&self, task: &str, role: &str) -> Result<Option<WorkingLease>, Failure> {
        self.query(
            "SELECT generation, recorded_at, effective_expires_at, event_id
             FROM workflow_working_effective_leases WHERE task_id = ?1 AND role = ?2
             ORDER BY generation DESC LIMIT 1",
            &[json!(task), json!(role)],
        )?
        .pop()
        .map(serde_json::from_value)
        .transpose()
        .map_err(|_| Failure::internal())
    }

    fn select_working(
        &self,
        binding: &EnrollmentBinding,
        event: &WorkingEvent<'_>,
        lease: Option<&WorkingLease>,
        proof: &[Evidence],
        facts: Facts,
    ) -> Result<(), Failure> {
        let last = self
            .query(
                "SELECT sequence, recorded_at FROM workflow_working_role_events WHERE task_id = ?1
             UNION ALL SELECT 2, recorded_at FROM workflow_transition_receipts
              WHERE task_id = ?1 AND digest = ?2 AND work_revision = ?3 AND transition = ?4
             ORDER BY sequence DESC LIMIT 1",
                &[
                    json!(binding.task),
                    json!(binding.digest),
                    json!(binding.revision),
                    json!(format!("{NS}enroll-transition")),
                ],
            )?
            .pop()
            .ok_or_else(stale)?;
        let pin = self.workflow_pin(&binding.task)?.ok_or_else(stale)?;
        if pin["state"] != event.from
            || self.work_state(&binding.task)?.is_none_or(|work| {
                work.effective_revision != binding.revision || work.pending_revision.is_some()
            })
            || !self.workflow_phase_ready(&binding.task)?
        {
            return Err(stale());
        }
        let now = u64::try_from(self.now_micros).map_err(|_| Failure::internal())?;
        let revision = u64::try_from(binding.revision).map_err(|_| Failure::internal())?;
        let generation = event
            .lease_generation
            .map(|generation| generation.to_string());
        let lease_generation = lease.map(|lease| lease.generation.to_string());
        let window = lease
            .zip(lease_generation.as_deref())
            .map(|(lease, generation)| LeaseWindow {
                generation,
                issued_at: lease.recorded_at,
                expires_at: lease.effective_expires_at,
            });
        let package = self.pinned_workflow_package(&binding.digest)?;
        let working_expiry = event.name.ends_with("-expire-working-role");
        let automatic = working_expiry || event.name == "expire-builder-claim";
        let event_name = if working_expiry {
            "expire-working-role"
        } else {
            event.name
        };
        let controller = format!("{NS}hold-controller");
        let next = package
            .evaluate_event(
                SelectionState {
                    stage: event.from,
                    revision,
                    now,
                    last_event_at: last["recorded_at"].as_u64().ok_or_else(Failure::internal)?,
                    last_sequence: last["sequence"].as_u64().ok_or_else(Failure::internal)?,
                    accepted_requests: &Default::default(),
                    lease: window,
                },
                SelectionEvent {
                    role: if automatic { &controller } else { event.role },
                    event: &format!("{NS}{event_name}"),
                    kind: if automatic {
                        EventKind::Automatic
                    } else {
                        EventKind::Signed
                    },
                    revision,
                    sequence: event.sequence,
                    request_id: event.request_id,
                    lease_generation: if automatic {
                        None
                    } else {
                        generation.as_deref()
                    },
                },
                facts,
                &proof.iter().copied().collect(),
            )
            .map_err(|_| stale())?;
        if next.id() != format!("{NS}{}-transition", event.name) || next.next_state() != event.to {
            return Err(Failure::internal());
        }
        Ok(())
    }

    fn record_working(
        &self,
        binding: &EnrollmentBinding,
        event: &WorkingEvent<'_>,
        claim: bool,
    ) -> Result<Value, Failure> {
        self.persist_working(
            binding,
            event,
            &self.req.principal,
            &self.req.event_id,
            &self.body_fingerprint(),
        )?;
        self.working_receipt(&binding.task, event.request_id, claim, event.name)?
            .ok_or_else(Failure::internal)
    }

    fn persist_working(
        &self,
        binding: &EnrollmentBinding,
        event: &WorkingEvent<'_>,
        actor: &str,
        event_id: &str,
        request_digest: &str,
    ) -> Result<(), Failure> {
        let lease_role = event.lease_generation.map(|_| event.role);
        self.query(
            "INSERT INTO workflow_working_role_events
             (task_id, sequence, digest, work_revision, transition, from_state, to_state, actor, grant_id,
              event_id, request_id, request_digest, lease_role, lease_generation, artifact_event_id, authority_lineage, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
            &[json!(binding.task), json!(event.sequence), json!(binding.digest), json!(binding.revision),
              json!(format!("{NS}{}-transition", event.name)), json!(event.from), json!(event.to),
              json!(actor), json!(event.grant), json!(event_id), json!(event.request_id),
              json!(request_digest), json!(lease_role), json!(event.lease_generation),
              json!(event.artifact_event_id), json!(event.authority_lineage.map(Value::to_string)), json!(self.now_micros)],
        )?;
        self.query(
            "INSERT INTO workflow_handoff_notifications
             (task_id, workflow_digest, attempt, work_revision, transition, from_state, to_state,
              actor, request_id, event_id, recorded_at, lease_role, lease_generation)
             SELECT task_id, digest, 1, work_revision, transition, from_state, to_state, actor,
                    request_id, event_id, recorded_at, lease_role, lease_generation
             FROM workflow_working_role_events WHERE event_id = ?1 RETURNING sequence",
            &[json!(event_id)],
        )?
        .pop()
        .ok_or_else(Failure::internal)?;
        Ok(())
    }
}

impl Operation<'_> {
    pub(super) fn claim_working_builder(
        &self,
        node: &StoredNode,
        input: &LeaseClaim,
    ) -> Result<Value, Failure> {
        let state = format!("{NS}ready");
        let claimed = format!("{NS}claimed");
        if input.attempt != 1 || (input.expected_state != state && input.expected_state != claimed)
        {
            return Err(stale());
        }
        let binding = self.working_binding(
            node,
            &input.workflow_digest,
            input.expected_revision,
            &input.idempotency_key,
        )?;
        let grant = self.enrollment_grant(&binding, node, &input.enrollment_grant_id)?;
        if let Some(prior) =
            self.working_receipt(&binding.task, &input.idempotency_key, true, "claim-build")?
        {
            return Ok(prior);
        }
        let grant_deadline = grant.expires_at;
        let evidence = self.enrollment_evidence(&binding, node, grant)?;
        let previous = self.working_lease(&binding.task, BUILDER)?;
        if previous.as_ref().map_or(0, |lease| lease.generation) != input.expected_generation {
            return Err(stale());
        }
        let now = u64::try_from(self.now_micros).map_err(|_| Failure::internal())?;
        if previous
            .as_ref()
            .is_some_and(|lease| lease.effective_expires_at > now)
        {
            return Err(conflict("working workflow builder lease is still active"));
        }
        let expires_at = self
            .now_micros
            .checked_add(input.lease_seconds * MICROS_PER_SECOND)
            .ok_or_else(Failure::internal)?;
        if grant_deadline.is_some_and(|deadline| (expires_at - 1) / MICROS_PER_SECOND >= deadline) {
            return Err(conflict(
                "working workflow lease exceeds its enrollment grant",
            ));
        }
        let mut sequence = input
            .expected_sequence
            .ok_or_else(|| Failure::bad_request("working workflow requires expected_sequence"))?;
        if input.expected_state == claimed {
            let previous = previous.as_ref().ok_or_else(stale)?;
            let expiry_id = digest_json(
                b"tixology-working-builder-expiry-v1\0",
                &json!([
                    binding.task,
                    binding.digest,
                    binding.revision,
                    previous.generation
                ]),
            );
            let expiry = WorkingEvent {
                name: "expire-builder-claim",
                from: &claimed,
                to: &state,
                role: BUILDER,
                lease_generation: Some(previous.generation),
                artifact_event_id: None,
                authority_lineage: None,
                sequence,
                request_id: &expiry_id,
                grant: &evidence.grant,
            };
            self.select_working(
                &binding,
                &expiry,
                Some(previous),
                &[],
                Facts::new(true, true, false),
            )?;
            self.persist_working(
                &binding,
                &expiry,
                "system:staged-builder-expiry",
                &expiry_id,
                &expiry_id,
            )?;
            sequence = sequence.checked_add(1).ok_or_else(stale)?;
        }
        let generation = input.expected_generation.checked_add(1).ok_or_else(stale)?;
        let lease = WorkingLease {
            generation,
            recorded_at: now,
            effective_expires_at: expires_at as u64,
            event_id: self.req.event_id.clone(),
        };
        let event = WorkingEvent {
            name: "claim-build",
            from: &state,
            to: &claimed,
            role: BUILDER,
            lease_generation: Some(generation),
            artifact_event_id: None,
            authority_lineage: None,
            sequence,
            request_id: &input.idempotency_key,
            grant: &evidence.grant,
        };
        self.select_working(
            &binding,
            &event,
            Some(&lease),
            &[],
            Facts::new(true, true, false),
        )?;
        self.query(
            "INSERT INTO workflow_working_role_leases
             (task_id, role, generation, digest, work_revision, holder, grant_id, event_id, recorded_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            &[json!(binding.task), json!(BUILDER), json!(generation), json!(binding.digest), json!(binding.revision),
              json!(self.req.principal), json!(evidence.grant), json!(self.req.event_id), json!(self.now_micros), json!(expires_at)],
        )?;
        self.record_working(&binding, &event, true)
    }

    pub(super) fn start_working_builder(
        &self,
        node: &StoredNode,
        attempt: i64,
        input: &BuildStart,
    ) -> Result<Value, Failure> {
        let state = format!("{NS}claimed");
        if attempt != 1 || input.expected_state != state {
            return Err(stale());
        }
        let binding = self.working_binding(
            node,
            &input.workflow_digest,
            input.expected_revision,
            &input.idempotency_key,
        )?;
        let grant = self.enrollment_grant(&binding, node, &input.enrollment_grant_id)?;
        if let Some(prior) =
            self.working_receipt(&binding.task, &input.idempotency_key, false, "start-build")?
        {
            return Ok(prior);
        }
        let evidence = self.enrollment_evidence(&binding, node, grant)?;
        let lease = self
            .working_lease(&binding.task, BUILDER)?
            .filter(|lease| {
                lease.generation == input.lease_generation && lease.event_id == input.lease_event_id
            })
            .ok_or_else(stale)?;
        let to = format!("{NS}in-progress");
        let event = WorkingEvent {
            name: "start-build",
            from: &state,
            to: &to,
            role: BUILDER,
            lease_generation: Some(lease.generation),
            artifact_event_id: None,
            authority_lineage: None,
            sequence: required_sequence(input.expected_sequence)?,
            request_id: &input.idempotency_key,
            grant: &evidence.grant,
        };
        self.select_working(
            &binding,
            &event,
            Some(&lease),
            &[Evidence::BuilderStart],
            Facts::new(true, true, false),
        )?;
        self.record_working(&binding, &event, false)
    }

    pub(super) fn submit_working_artifact(
        &self,
        node: &StoredNode,
        attempt: i64,
        input: &WorkingSubmit,
    ) -> Result<Value, Failure> {
        let state = format!("{NS}in-progress");
        if attempt != 1
            || input.expected_state != state
            || input.role != BUILDER
            || input.transition != format!("{NS}submit-transition")
        {
            return Err(stale());
        }
        let binding = self.working_binding(
            node,
            &input.workflow_digest,
            input.expected_revision,
            &input.idempotency_key,
        )?;
        let grant = self.enrollment_grant(&binding, node, &input.enrollment_grant_id)?;
        input.artifact.validate()?;
        if let Some(prior) =
            self.working_receipt(&binding.task, &input.idempotency_key, false, "submit")?
        {
            return Ok(prior);
        }
        let evidence = self.enrollment_evidence(&binding, node, grant)?;
        let lease = self
            .working_lease(&binding.task, BUILDER)?
            .filter(|lease| {
                lease.generation == input.lease_generation && lease.event_id == input.lease_event_id
            })
            .ok_or_else(stale)?;
        let start = self
            .query(
                "SELECT event_id FROM workflow_working_role_events
             WHERE task_id = ?1 AND work_revision = ?2 AND transition = ?3 AND lease_role = ?4
               AND lease_generation = ?5 AND actor = ?6 AND grant_id = ?7
             ORDER BY sequence DESC LIMIT 1",
                &[
                    json!(binding.task),
                    json!(binding.revision),
                    json!(format!("{NS}start-build-transition")),
                    json!(BUILDER),
                    json!(lease.generation),
                    json!(self.req.principal),
                    json!(evidence.grant),
                ],
            )?
            .pop()
            .ok_or_else(stale)?;
        if start["event_id"] != input.start_event_id {
            return Err(stale());
        }
        let to = format!("{NS}committed");
        let event = WorkingEvent {
            name: "submit",
            from: &state,
            to: &to,
            role: BUILDER,
            lease_generation: Some(lease.generation),
            artifact_event_id: Some(&self.req.event_id),
            authority_lineage: None,
            sequence: input.expected_sequence,
            request_id: &input.idempotency_key,
            grant: &evidence.grant,
        };
        self.select_working(
            &binding,
            &event,
            Some(&lease),
            &[Evidence::Artifact, Evidence::BuilderStart],
            Facts::new(true, true, false),
        )?;
        self.query(
            "INSERT INTO workflow_working_artifacts
             (task_id, event_id, start_event_id, work_revision, actor, base, head, sha256, bytes, patch, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            &[json!(binding.task), json!(self.req.event_id), json!(input.start_event_id), json!(binding.revision),
              json!(self.req.principal), json!(input.artifact.base), json!(input.artifact.head), json!(input.artifact.sha256),
              json!(input.artifact.patch.len()), json!(input.artifact.patch), json!(self.now_micros)],
        )?;
        self.record_working(&binding, &event, false)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WorkingDispatch {
    workflow_digest: String,
    expected_revision: i64,
    expected_state: String,
    expected_sequence: u64,
    dispatch_grant_id: String,
    artifact_event_id: String,
    artifact_sha256: String,
    idempotency_key: String,
}

impl Operation<'_> {
    pub(super) fn dispatch_working_artifact(
        &self,
        node: &StoredNode,
        attempt: i64,
        input: &WorkingDispatch,
    ) -> Result<Value, Failure> {
        use crate::workflow_integration_preview::{independent_of, stored_lineage};
        let state = format!("{NS}committed");
        if attempt != 1
            || input.expected_state != state
            || !crate::workflow_artifacts::valid_sha256(&input.artifact_sha256)
        {
            return Err(stale());
        }
        let binding = self.working_binding(
            node,
            &input.workflow_digest,
            input.expected_revision,
            &input.idempotency_key,
        )?;
        let grant = self.scoped_workflow_approval_grant(&input.dispatch_grant_id, &node.path)?;
        if let Some(prior) = self.working_receipt(
            &binding.task,
            &input.idempotency_key,
            false,
            "dispatch-artifact",
        )? {
            return Ok(prior);
        }
        if self.restricted_dispatch_grant(&grant)? {
            return Err(Failure::forbidden());
        }
        let artifact = self
            .working_dispatch_artifact(&binding)?
            .ok_or_else(stale)?;
        if artifact["event_id"] != input.artifact_event_id
            || artifact["sha256"] != input.artifact_sha256
        {
            return Err(stale());
        }
        let lineage = self.claim_lineage(&grant.id)?;
        independent_of(
            &self.req.principal,
            &lineage,
            artifact["actor"].as_str().ok_or_else(Failure::internal)?,
            Some(stored_lineage(&artifact, "lineage")?),
        )?;
        let role = format!("{NS}phase-reviewer");
        let to = format!("{NS}ontology-ready");
        let event = WorkingEvent {
            name: "dispatch-artifact",
            from: &state,
            to: &to,
            role: &role,
            lease_generation: None,
            artifact_event_id: Some(&input.artifact_event_id),
            authority_lineage: Some(&lineage),
            sequence: input.expected_sequence,
            request_id: &input.idempotency_key,
            grant: &grant.id,
        };
        self.select_working(
            &binding,
            &event,
            None,
            &[Evidence::CommittedArtifact],
            Facts::new(true, true, true),
        )?;
        self.record_working(&binding, &event, false)
    }
    fn working_dispatch_artifact(
        &self,
        binding: &EnrollmentBinding,
    ) -> Result<Option<Value>, Failure> {
        Ok(self.query(
            "SELECT artifact.actor, artifact.sha256, artifact.event_id, enrollment.event_id AS enrollment_event, enrollment.authority_lineage AS lineage
             FROM workflow_working_artifacts artifact
             JOIN workflow_working_role_events event ON event.task_id = artifact.task_id AND event.event_id = artifact.event_id
             JOIN workflow_transition_receipts enrollment ON enrollment.task_id = artifact.task_id
                  AND enrollment.work_revision = artifact.work_revision AND enrollment.digest = event.digest
                  AND enrollment.transition = ?3 AND enrollment.actor = artifact.actor
                  AND enrollment.authority_grant = event.grant_id
             WHERE artifact.task_id = ?1 AND artifact.work_revision = ?2
             ORDER BY event.sequence DESC LIMIT 1",
            &[json!(binding.task), json!(binding.revision), json!(format!("{NS}enroll-transition"))],
        )?.pop())
    }
}
