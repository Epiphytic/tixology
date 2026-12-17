use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_workflow::{EventKind, Evidence, Facts, LeaseWindow, SelectionEvent, SelectionState};

use crate::{
    Failure, Operation, forest::StoredNode, validate_id, workflow_artifacts::Artifact,
    workflow_enrollment::EnrollmentBinding, workflow_events::digest_json,
    workflow_registry::StagedProfile,
};

use super::build_dispatch::BuildStart;

mod artifacts;
mod builder_hold;
mod closeout;
mod expiry;
mod integration;
mod integration_hold;
mod invalidation;
mod phased;
pub(crate) use invalidation::MAINTAINER as STAGED_INVALIDATING_ROLE;
mod integrator_recovery;
mod readback;
mod renewals;
mod resume;
mod review_hold;
mod reviews;
mod rework;
mod task_approval;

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
    #[serde(default)]
    artifact_attachment: bool,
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
    active_until: u64,
}

fn required_sequence(input: Option<i64>) -> Result<u64, Failure> {
    input
        .and_then(|value| u64::try_from(value).ok())
        .filter(|value| *value >= 3)
        .ok_or_else(|| Failure::bad_request("working workflow requires expected_sequence"))
}

fn working_intake_transition(binding: &EnrollmentBinding) -> Result<&'static str, Failure> {
    StagedProfile::working(&binding.digest)
        .map(StagedProfile::intake_transition)
        .ok_or_else(stale)
}

impl Operation<'_> {
    pub(crate) fn staged_working_pin(&self, task: &str) -> Result<Option<String>, Failure> {
        let Some(pin) = self.workflow_pin(task)? else {
            return Ok(None);
        };
        let digest = pin["digest"].as_str().ok_or_else(Failure::internal)?;
        Ok(StagedProfile::working(digest).map(|_| digest.to_owned()))
    }

    fn working_binding(
        &self,
        node: &StoredNode,
        digest: &str,
        revision: i64,
        key: &str,
    ) -> Result<EnrollmentBinding, Failure> {
        self.require_preview_signed_body()?;
        validate_id(key)?;
        if StagedProfile::working(digest).is_none()
            || revision < 1
            || self.qualified_staged_profile(digest)?.is_none()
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
        let args = &[json!(task), json!(self.req.principal), json!(request)];
        if !self.query(
            "SELECT request_id FROM workflow_working_request_keys WHERE task_id = ?1 AND actor = ?2 AND request_id = ?3
             UNION ALL SELECT idempotency_key FROM workflow_transition_receipts
               WHERE task_id = ?1 AND actor = ?2 AND idempotency_key = ?3",
            args,
        )?.is_empty() || (
            self.integration_investigation_schema()?
            && !self.query(
                "SELECT request_id FROM workflow_working_integration_investigations
                 WHERE task_id = ?1 AND actor = ?2 AND request_id = ?3",
                args,
            )?.is_empty()
        ) {
            return Err(key_conflict());
        }
        Ok(())
    }

    fn working_lease(&self, task: &str, role: &str) -> Result<Option<WorkingLease>, Failure> {
        self.working_lease_row(task, role, false)
    }

    fn working_claim_lease(&self, task: &str, role: &str) -> Result<Option<WorkingLease>, Failure> {
        self.working_lease_row(task, role, self.working_rework_schema()?)
    }

    fn working_lease_row(
        &self,
        task: &str,
        role: &str,
        fenced: bool,
    ) -> Result<Option<WorkingLease>, Failure> {
        let (view, active) = if fenced {
            ("workflow_working_lease_fences", "active_until")
        } else {
            ("workflow_working_effective_leases", "effective_expires_at")
        };
        self.query(
            &format!("SELECT generation, recorded_at, effective_expires_at, event_id, {active} AS active_until
                     FROM {view} WHERE task_id = ?1 AND role = ?2 ORDER BY generation DESC LIMIT 1"),
            &[json!(task), json!(role)],
        )?
        .pop()
        .map(serde_json::from_value)
        .transpose()
        .map_err(|_| Failure::internal())
    }

    fn current_working_enrollment(
        &self,
        binding: &EnrollmentBinding,
    ) -> Result<Option<Value>, Failure> {
        let sql = if self.working_rework_schema()? {
            "SELECT actor, grant_id, event_id, recorded_at FROM workflow_working_current_enrollments
             WHERE task_id = ?1 AND digest = ?2 AND work_revision = ?3"
        } else {
            "SELECT actor, authority_grant AS grant_id, event_id, recorded_at FROM workflow_transition_receipts
             WHERE task_id = ?1 AND digest = ?2 AND work_revision = ?3
               AND transition = 'https://tixology.dev/workflows/reviewed-build#enroll-transition'"
        };
        Ok(self
            .query(
                sql,
                &[
                    json!(binding.task),
                    json!(binding.digest),
                    json!(binding.revision),
                ],
            )?
            .pop())
    }

    fn require_current_working_builder(
        &self,
        node: &StoredNode,
        binding: &EnrollmentBinding,
        grant: crate::authority::Grant,
    ) -> Result<(), Failure> {
        let enrollment = self
            .current_working_enrollment(binding)?
            .ok_or_else(stale)?;
        if enrollment["actor"] != self.req.principal
            || enrollment["grant_id"] != grant.id
            || enrollment["recorded_at"]
                .as_i64()
                .is_none_or(|at| at > self.now_micros)
        {
            return Err(stale());
        }
        self.enrollment_evidence(binding, node, grant)?;
        Ok(())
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
        } else if event.name == task_approval::GATED_TECHNICAL {
            "approve-technical"
        } else if event.name == invalidation::NAME {
            "integration-head-changed"
        } else if let Some(hold) = integration_hold::selector_event(event.name)
            .or_else(|| review_hold::selector_event(event.name))
        {
            hold
        } else if matches!(
            event.name,
            resume::RESUME_NAME | resume::TECHNICAL_RESUME_NAME | integrator_recovery::RESUME
        ) {
            "resume-role-hold"
        } else {
            builder_hold::selector_event(event.name)
        };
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
                    role: if automatic {
                        builder_hold::CONTROLLER
                    } else {
                        event.role
                    },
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
        let generation = event
            .lease_generation
            .filter(|_| event.role != builder_hold::CONTROLLER);
        let lease_role = generation.map(|_| event.role);
        self.query(
            "INSERT INTO workflow_working_role_events
             (task_id, sequence, digest, work_revision, transition, from_state, to_state, actor, grant_id,
              event_id, request_id, request_digest, lease_role, lease_generation, artifact_event_id, authority_lineage, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
            &[json!(binding.task), json!(event.sequence), json!(binding.digest), json!(binding.revision),
              json!(format!("{NS}{}-transition", event.name)), json!(event.from), json!(event.to),
              json!(actor), json!(event.grant), json!(event_id), json!(event.request_id),
              json!(request_digest), json!(lease_role), json!(generation),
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
        self.require_worker_selection(node, input.worker_selection.clone())?;
        self.enforce_lifecycle_claim(&node.id)?;
        if self.task_coverage_blocks_builder(&node.id)? {
            return Err(conflict("approved task coverage blocks the builder claim"));
        }
        self.require_fresh_builder_claim_key(&binding, &input.idempotency_key)?;
        let grant_deadline = grant.expires_at;
        self.require_current_working_builder(node, &binding, grant)?;
        let previous = self.working_claim_lease(&binding.task, BUILDER)?;
        if previous.as_ref().map_or(0, |lease| lease.generation) != input.expected_generation {
            return Err(stale());
        }
        let now = u64::try_from(self.now_micros).map_err(|_| Failure::internal())?;
        if previous
            .as_ref()
            .is_some_and(|lease| lease.active_until > now)
        {
            return Err(conflict("working workflow builder lease is still active"));
        }
        if phased::has_phased_coordinator(&binding.digest)
            && !self.phased_builder_slot_available(&binding)?
        {
            return Err(conflict("phased coordinator builder capacity is occupied"));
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
                grant: &input.enrollment_grant_id,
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
            active_until: expires_at as u64,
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
            grant: &input.enrollment_grant_id,
        };
        self.select_working(
            &binding,
            &event,
            Some(&lease),
            &[],
            Facts::new(true, true, false),
        )?;
        self.require_schedule_role_capacity(
            &binding.task,
            BUILDER,
            crate::workflow_schedule::ScheduleStage::Build,
        )?;
        self.query(
            "INSERT INTO workflow_working_role_leases
             (task_id, role, generation, digest, work_revision, holder, grant_id, event_id, recorded_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            &[json!(binding.task), json!(BUILDER), json!(generation), json!(binding.digest), json!(binding.revision),
              json!(self.req.principal), json!(input.enrollment_grant_id), json!(self.req.event_id), json!(self.now_micros), json!(expires_at)],
        )?;
        self.reserve_working_budget(
            &binding.task,
            &node.path,
            BUILDER,
            binding.revision,
            input.lease_seconds,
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
        self.enforce_lifecycle_claim(&node.id)?;
        self.require_current_working_builder(node, &binding, grant)?;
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
            grant: &input.enrollment_grant_id,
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
        let attachment = if input.artifact_attachment {
            Some(self.attachment_manifest(&binding, &input.artifact)?)
        } else {
            input.artifact.validate()?;
            None
        };
        if let Some(prior) =
            self.working_receipt(&binding.task, &input.idempotency_key, false, "submit")?
        {
            return Ok(prior);
        }
        self.enforce_lifecycle_claim(&node.id)?;
        self.require_current_working_builder(node, &binding, grant)?;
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
                    json!(input.enrollment_grant_id),
                ],
            )?
            .pop()
            .ok_or_else(stale)?;
        if start["event_id"] != input.start_event_id {
            return Err(stale());
        }
        if self.working_rework_schema()?
            && !self
                .query(
                    "SELECT 1 FROM workflow_working_artifacts
                 WHERE task_id = ?1 AND (head = ?2 OR sha256 = ?3) LIMIT 1",
                    &[
                        json!(binding.task),
                        json!(input.artifact.head),
                        json!(input.artifact.sha256),
                    ],
                )?
                .is_empty()
        {
            return Err(conflict(
                "workflow rework requires a fresh head and patch SHA-256",
            ));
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
            grant: &input.enrollment_grant_id,
        };
        self.select_working(
            &binding,
            &event,
            Some(&lease),
            &[Evidence::Artifact, Evidence::BuilderStart],
            Facts::new(true, true, false),
        )?;
        if let Some(manifest) = &attachment {
            self.verify_attachment(&binding, &input.start_event_id, &input.artifact, manifest)?;
        }
        self.query(
            "INSERT INTO workflow_working_artifacts
             (task_id, event_id, start_event_id, work_revision, actor, base, head, sha256, bytes, patch, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            &[json!(binding.task), json!(self.req.event_id), json!(input.start_event_id), json!(binding.revision),
              json!(self.req.principal), json!(input.artifact.base), json!(input.artifact.head), json!(input.artifact.sha256),
              json!(input.artifact.patch.len()), json!(input.artifact.patch), json!(self.now_micros)],
        )?;
        if attachment.is_some() {
            self.query(
                "INSERT INTO workflow_working_artifact_attachments (task_id, event_id, start_event_id)
                 VALUES (?1, ?2, ?3)",
                &[json!(binding.task), json!(self.req.event_id), json!(input.start_event_id)],
            )?;
        }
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
            Some(stored_lineage(&artifact, "authority_lineage")?),
        )?;
        let role = if phased::has_phased_coordinator(&binding.digest) {
            if !self.is_phased_coordinator(&binding.task)? {
                return Err(Failure::forbidden());
            }
            phased::COORDINATOR.to_owned()
        } else {
            format!("{NS}phase-reviewer")
        };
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
        self.working_artifact(binding, None, false)
    }

    fn working_artifact(
        &self,
        binding: &EnrollmentBinding,
        historical: Option<(&str, &str)>,
        dispatched: bool,
    ) -> Result<Option<Value>, Failure> {
        let (artifact_event, enrollment_event) = historical.unzip();
        let Some(mut artifact) = self.query(
            "SELECT artifact.actor, artifact.event_id, artifact.base, artifact.head, artifact.sha256, submitted.grant_id
             FROM workflow_working_artifacts artifact
             JOIN workflow_working_role_events submitted ON submitted.task_id = artifact.task_id
                AND submitted.event_id = artifact.event_id AND submitted.digest = ?3
             WHERE artifact.task_id = ?1 AND artifact.work_revision = ?2
               AND (?4 IS NULL OR artifact.event_id = ?4)
               AND (NOT ?5 OR EXISTS (
                   SELECT 1 FROM workflow_working_role_events dispatch
                   WHERE dispatch.task_id = submitted.task_id AND dispatch.artifact_event_id = submitted.event_id
                     AND dispatch.transition = 'https://tixology.dev/workflows/reviewed-build#dispatch-artifact-transition'))
             ORDER BY submitted.sequence DESC LIMIT 1",
            &[json!(binding.task), json!(binding.revision), json!(binding.digest),
              json!(artifact_event), json!(dispatched)],
        )?.pop() else {
            return Ok(None);
        };
        let original = self.query(
            "SELECT actor, authority_grant AS grant_id, event_id, authority_lineage, acceptance_actor
             FROM workflow_transition_receipts WHERE task_id = ?1 AND digest = ?2 AND work_revision = ?3
               AND transition = 'https://tixology.dev/workflows/reviewed-build#enroll-transition'",
            &[json!(binding.task), json!(binding.digest), json!(binding.revision)],
        )?.pop().ok_or_else(stale)?;
        let enrollment = if let Some(event_id) = enrollment_event {
            if original["event_id"] == event_id {
                Some(original.clone())
            } else if self.working_rework_schema()? {
                self.query(
                    "SELECT proof.builder AS actor, proof.grant_id, proof.event_id
                     FROM workflow_working_rework_enrollments proof
                     JOIN workflow_working_role_events signed ON signed.task_id = proof.task_id
                       AND signed.event_id = proof.event_id AND signed.transition = ?5
                     WHERE proof.task_id = ?1 AND proof.digest = ?2 AND proof.work_revision = ?3 AND proof.event_id = ?4",
                    &[json!(binding.task), json!(binding.digest), json!(binding.revision),
                      json!(event_id), json!(format!("{NS}enroll-rework-transition"))],
                )?.pop()
            } else {
                None
            }
        } else {
            self.current_working_enrollment(binding)?
        };
        let Some(enrollment) = enrollment.filter(|enrollment| {
            enrollment["actor"] == artifact["actor"]
                && enrollment["grant_id"] == artifact["grant_id"]
        }) else {
            return Ok(None);
        };
        let lineage = if enrollment["event_id"] == original["event_id"] {
            original["authority_lineage"].clone()
        } else {
            let grant = enrollment["grant_id"]
                .as_str()
                .ok_or_else(Failure::internal)?;
            json!(self.claim_lineage(grant)?.to_string())
        };
        artifact["enrollment_event"] = enrollment["event_id"].clone();
        artifact["acceptance_actor"] = original["acceptance_actor"].clone();
        artifact["authority_lineage"] = lineage;
        Ok(Some(artifact))
    }
}
