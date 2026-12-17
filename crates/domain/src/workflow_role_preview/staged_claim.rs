use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_workflow::{EventKind, Evidence, Facts, LeaseWindow, SelectionEvent, SelectionState};

use crate::{
    Failure, Operation, forest::StoredNode, validate_id, workflow_enrollment::EnrollmentBinding,
    workflow_events::digest_json, workflow_registry::StagedProfile,
};

use super::build_dispatch::{BuildStart, START_BUILD};
use super::{BUILDER, LeaseClaim, MICROS_PER_SECOND, conflict, key_conflict, stale};

const READY: &str = "https://tixology.dev/workflows/reviewed-build#ready";
const CLAIMED: &str = "https://tixology.dev/workflows/reviewed-build#claimed";
const CLAIM: &str = "https://tixology.dev/workflows/reviewed-build#claim-build";
pub(crate) const CLAIM_TRANSITION: &str =
    "https://tixology.dev/workflows/reviewed-build#claim-build-transition";
const EXPIRY: &str = "https://tixology.dev/workflows/reviewed-build#expire-builder-claim";
pub(crate) const EXPIRY_TRANSITION: &str =
    "https://tixology.dev/workflows/reviewed-build#expire-builder-claim-transition";
const HOLD_CONTROLLER: &str = "https://tixology.dev/workflows/reviewed-build#hold-controller";
const EXPIRY_ACTOR: &str = "system:staged-builder-expiry";
const IN_PROGRESS: &str = "https://tixology.dev/workflows/reviewed-build#in-progress";
const START_EVENT: &str = "https://tixology.dev/workflows/reviewed-build#start-build";
const START_RESULT: &str = "event.task_id, event.digest AS workflow_digest, event.work_revision,
    event.transition, event.to_state AS state, event.actor, event.event_id, event.recorded_at,
    event.sequence, event.lease_generation AS generation, lease.event_id AS lease_event";
const LEASE_RESULT: &str = "lease.generation, lease.recorded_at, lease.expires_at, lease.event_id,
    event.sequence, event.to_state AS state";

pub(super) fn read_optional_sequence<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<Option<u64>, D::Error> {
    u64::deserialize(input).map(Some)
}

#[derive(Deserialize)]
struct LastEvent {
    sequence: u64,
    recorded_at: u64,
}

#[derive(Deserialize)]
struct PreviousLease {
    generation: i64,
    issued_at: u64,
    expires_at: u64,
}

struct StagedEvent<'a> {
    sequence: u64,
    transition: &'a str,
    from: &'a str,
    to: &'a str,
    actor: &'a str,
    event_id: &'a str,
    request_id: &'a str,
    request_digest: &'a str,
    generation: i64,
}

impl Operation<'_> {
    pub(crate) fn staged_builder_claim_readback(
        &self,
        node: &StoredNode,
        digest: &str,
        revision: i64,
        state: &str,
    ) -> Result<Option<Value>, Failure> {
        if StagedProfile::recognize(digest) != Some(StagedProfile::BuilderClaim)
            || !matches!(state, READY | CLAIMED)
        {
            return Ok(None);
        }
        let task = &node.id;
        let enrollment = self
            .query(
                "SELECT authority_grant FROM workflow_transition_receipts
             WHERE task_id = ?1 AND digest = ?2 AND transition = ?3
               AND actor = ?4 AND work_revision = ?5",
                &[
                    json!(task),
                    json!(digest),
                    json!(crate::workflow_registry::ENROLL_TRANSITION),
                    json!(self.req.principal),
                    json!(revision),
                ],
            )?
            .pop();
        let Some(enrollment) = enrollment else {
            return Ok(None);
        };
        let grant = enrollment["authority_grant"]
            .as_str()
            .ok_or_else(Failure::internal)?;
        let binding = EnrollmentBinding {
            task: task.clone(),
            digest: digest.to_owned(),
            revision,
        };
        match self
            .enrollment_grant(&binding, node, grant)
            .and_then(|grant| self.enrollment_evidence(&binding, node, grant))
        {
            Ok(_) => {}
            Err(error) if matches!(error.status, 403 | 409) => return Ok(None),
            Err(error) => return Err(error),
        }
        let cursor = self
            .query(
                "SELECT COALESCE(MAX(sequence), 2) + 1 AS expected_sequence
             FROM workflow_staged_role_events WHERE task_id = ?1",
                &[json!(task)],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        let lease = self
            .query(
                "SELECT generation, expires_at, event_id FROM workflow_staged_builder_leases
             WHERE task_id = ?1 ORDER BY generation DESC LIMIT 1",
                &[json!(task)],
            )?
            .pop();
        let expected_generation = lease
            .as_ref()
            .map_or(0, |lease| lease["generation"].as_i64().unwrap_or(0));
        let expires_at = lease
            .as_ref()
            .and_then(|lease| lease["expires_at"].as_i64());
        let lease_event_id = lease.as_ref().and_then(|lease| lease["event_id"].as_str());
        Ok(Some(json!({
            "route": format!("/tasks/{task}/workflow/leases"),
            "role": BUILDER,
            "expected_state": state,
            "expected_sequence": cursor["expected_sequence"],
            "expected_generation": expected_generation,
            "available_after": expires_at,
            "lease_event_id": lease_event_id,
        })))
    }

    pub(super) fn claim_staged_builder(
        &self,
        node: &StoredNode,
        input: &LeaseClaim,
    ) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        validate_id(&input.idempotency_key)?;
        validate_id(&input.enrollment_grant_id)?;
        if input.attempt != 1 || input.expected_revision < 1 {
            return Err(Failure::bad_request(
                "invalid staged workflow builder claim",
            ));
        }
        let expected_sequence = input.expected_sequence.ok_or_else(|| {
            Failure::bad_request("staged workflow claim requires expected_sequence")
        })?;
        let binding = EnrollmentBinding {
            task: node.id.clone(),
            digest: input.workflow_digest.clone(),
            revision: input.expected_revision,
        };
        let pin = self.workflow_pin(&node.id)?.ok_or_else(stale)?;
        if pin["digest"] != binding.digest
            || self.qualified_staged_profile(&binding.digest)? != Some(StagedProfile::BuilderClaim)
        {
            return Err(stale());
        }
        let grant = self.enrollment_grant(&binding, node, &input.enrollment_grant_id)?;
        let request_digest = format!("{:x}", Sha256::digest(&self.req.body));
        if let Some(mut prior) = self
            .query(
                &format!(
                    "SELECT {LEASE_RESULT}, event.request_digest
                 FROM workflow_staged_role_events event
                 JOIN workflow_staged_builder_leases lease ON lease.event_id = event.event_id
                 WHERE event.task_id = ?1 AND event.actor = ?2 AND event.request_id = ?3"
                ),
                &[
                    json!(node.id),
                    json!(self.req.principal),
                    json!(input.idempotency_key),
                ],
            )?
            .pop()
        {
            if prior["request_digest"] != request_digest {
                return Err(key_conflict());
            }
            prior
                .as_object_mut()
                .ok_or_else(Failure::internal)?
                .remove("request_digest");
            return Ok(prior);
        }
        self.require_task_not_deferred(&node.id)?;
        self.require_worker_selection(node, input.worker_selection.clone())?;
        self.enforce_lifecycle_claim(&node.id)?;
        let grant_deadline = grant.expires_at;
        let enrollment = self.enrollment_evidence(&binding, node, grant)?;
        if pin["state"] != input.expected_state
            || !matches!(input.expected_state.as_str(), READY | CLAIMED)
        {
            return Err(stale());
        }
        let now = u64::try_from(self.now_micros).map_err(|_| Failure::internal())?;
        let previous = self.query(
            "SELECT generation, recorded_at AS issued_at, expires_at
             FROM workflow_staged_builder_leases WHERE task_id = ?1 ORDER BY generation DESC LIMIT 1",
            &[json!(node.id)],
        )?.pop().map(serde_json::from_value::<PreviousLease>)
            .transpose().map_err(|_| Failure::internal())?;
        let original_generation = previous.as_ref().map_or(0, |lease| lease.generation);
        if input.expected_generation != original_generation {
            return Err(conflict(
                "staged workflow builder lease generation is stale",
            ));
        }
        if previous
            .as_ref()
            .is_some_and(|lease| lease.expires_at > now)
        {
            return Err(conflict("staged workflow builder lease is still active"));
        }
        let last = self
            .query(
                "SELECT sequence, recorded_at FROM workflow_staged_role_events
             WHERE task_id = ?1 ORDER BY sequence DESC LIMIT 1",
                &[json!(node.id)],
            )?
            .pop()
            .map(serde_json::from_value::<LastEvent>)
            .transpose()
            .map_err(|_| Failure::internal())?;
        let mut last = match last {
            Some(last) => last,
            None => {
                let row = self
                    .query(
                        "SELECT 2 AS sequence, recorded_at FROM workflow_transition_receipts
                     WHERE task_id = ?1 AND digest = ?2 AND transition = ?3 AND actor = ?4
                       AND authority_grant = ?5 AND work_revision = ?6",
                        &[
                            json!(node.id),
                            json!(binding.digest),
                            json!(crate::workflow_registry::ENROLL_TRANSITION),
                            json!(self.req.principal),
                            json!(enrollment.grant),
                            json!(binding.revision),
                        ],
                    )?
                    .pop()
                    .ok_or_else(stale)?;
                serde_json::from_value(row).map_err(|_| Failure::internal())?
            }
        };
        if last.sequence.checked_add(1) != Some(expected_sequence) || last.recorded_at > now {
            return Err(conflict("staged workflow event sequence or clock is stale"));
        }
        if !self
            .query(
                "SELECT 1 AS used FROM workflow_transition_receipts
             WHERE task_id = ?1 AND actor = ?2 AND idempotency_key = ?3",
                &[
                    json!(node.id),
                    json!(self.req.principal),
                    json!(input.idempotency_key),
                ],
            )?
            .is_empty()
        {
            return Err(key_conflict());
        }
        let package = self.pinned_workflow_package(&binding.digest)?;
        let revision = u64::try_from(binding.revision).map_err(|_| Failure::internal())?;
        let accepted = Default::default();
        if input.expected_state == CLAIMED {
            let previous = previous.as_ref().ok_or_else(stale)?;
            let generation = previous.generation.to_string();
            let expiry_id = digest_json(
                b"tixology-staged-builder-expiry-v1\0",
                &json!([
                    node.id,
                    binding.digest,
                    binding.revision,
                    previous.generation
                ]),
            );
            let resolution = package
                .evaluate_event(
                    SelectionState {
                        stage: CLAIMED,
                        revision,
                        now,
                        last_event_at: last.recorded_at,
                        last_sequence: last.sequence,
                        accepted_requests: &accepted,
                        lease: Some(LeaseWindow {
                            generation: &generation,
                            issued_at: previous.issued_at,
                            expires_at: previous.expires_at,
                        }),
                    },
                    SelectionEvent {
                        role: HOLD_CONTROLLER,
                        event: EXPIRY,
                        kind: EventKind::Automatic,
                        revision,
                        sequence: expected_sequence,
                        request_id: &expiry_id,
                        lease_generation: None,
                    },
                    Facts::new(true, false, false),
                    &Default::default(),
                )
                .map_err(|_| stale())?;
            if resolution.id() != EXPIRY_TRANSITION || resolution.next_state() != READY {
                return Err(Failure::internal());
            }
            self.persist_staged_event(
                &binding,
                StagedEvent {
                    sequence: expected_sequence,
                    transition: EXPIRY_TRANSITION,
                    from: CLAIMED,
                    to: READY,
                    actor: EXPIRY_ACTOR,
                    event_id: &expiry_id,
                    request_id: &expiry_id,
                    request_digest: &expiry_id,
                    generation: previous.generation,
                },
            )?;
            last = LastEvent {
                sequence: expected_sequence,
                recorded_at: now,
            };
        }
        let sequence = last.sequence.checked_add(1).ok_or_else(Failure::internal)?;
        let generation = original_generation
            .checked_add(1)
            .ok_or_else(Failure::internal)?;
        let generation_text = generation.to_string();
        let requested = self
            .now_micros
            .checked_add(input.lease_seconds * MICROS_PER_SECOND)
            .ok_or_else(Failure::internal)?;
        let expires_at = grant_deadline.map_or(requested, |seconds| {
            requested.min(seconds.saturating_mul(MICROS_PER_SECOND))
        });
        if expires_at <= self.now_micros {
            return Err(Failure::forbidden());
        }
        let next = package
            .evaluate_event(
                SelectionState {
                    stage: READY,
                    revision,
                    now,
                    last_event_at: last.recorded_at,
                    last_sequence: last.sequence,
                    accepted_requests: &accepted,
                    lease: Some(LeaseWindow {
                        generation: &generation_text,
                        issued_at: now,
                        expires_at: expires_at as u64,
                    }),
                },
                SelectionEvent {
                    role: BUILDER,
                    event: CLAIM,
                    kind: EventKind::Signed,
                    revision,
                    sequence,
                    request_id: &input.idempotency_key,
                    lease_generation: Some(&generation_text),
                },
                Facts::new(true, false, false),
                &Default::default(),
            )
            .map_err(|_| stale())?;
        if next.id() != CLAIM_TRANSITION || next.next_state() != CLAIMED {
            return Err(Failure::internal());
        }
        self.query(
            "INSERT INTO workflow_staged_builder_leases
             (task_id, generation, digest, work_revision, holder, grant_id, event_id, recorded_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            &[json!(node.id), json!(generation), json!(binding.digest), json!(binding.revision),
              json!(self.req.principal), json!(enrollment.grant), json!(self.req.event_id),
              json!(self.now_micros), json!(expires_at)],
        )?;
        self.persist_staged_event(
            &binding,
            StagedEvent {
                sequence,
                transition: CLAIM_TRANSITION,
                from: READY,
                to: CLAIMED,
                actor: &self.req.principal,
                event_id: &self.req.event_id,
                request_id: &input.idempotency_key,
                request_digest: &request_digest,
                generation,
            },
        )?;
        self.query(
            &format!(
                "SELECT {LEASE_RESULT} FROM workflow_staged_role_events event
                      JOIN workflow_staged_builder_leases lease ON lease.event_id = event.event_id
                      WHERE event.event_id = ?1"
            ),
            &[json!(self.req.event_id)],
        )?
        .pop()
        .ok_or_else(Failure::internal)
    }

    pub(super) fn start_staged_builder(
        &self,
        node: &StoredNode,
        attempt: i64,
        input: &BuildStart,
    ) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        validate_id(&input.idempotency_key)?;
        validate_id(&input.enrollment_grant_id)?;
        if attempt != 1 || input.expected_revision < 1 {
            return Err(Failure::bad_request("invalid staged workflow build start"));
        }
        let sequence = input
            .expected_sequence
            .and_then(|value| u64::try_from(value).ok())
            .ok_or_else(|| {
                Failure::bad_request("staged workflow start requires expected_sequence")
            })?;
        let binding = EnrollmentBinding {
            task: node.id.clone(),
            digest: input.workflow_digest.clone(),
            revision: input.expected_revision,
        };
        let pin = self.workflow_pin(&node.id)?.ok_or_else(stale)?;
        if pin["digest"] != binding.digest
            || self.qualified_staged_profile(&binding.digest)? != Some(StagedProfile::BuilderClaim)
        {
            return Err(stale());
        }
        let grant = self.enrollment_grant(&binding, node, &input.enrollment_grant_id)?;
        let fingerprint = format!("{:x}", Sha256::digest(&self.req.body));
        let key = [
            json!(node.id),
            json!(self.req.principal),
            json!(input.idempotency_key),
        ];
        if let Some(mut prior) = self
            .query(
                &format!(
                    "SELECT {START_RESULT}, event.request_digest, lease.grant_id
                 FROM workflow_staged_role_events event
                 JOIN workflow_staged_builder_leases lease
                   ON lease.task_id = event.task_id AND lease.generation = event.lease_generation
                 WHERE event.task_id = ?1 AND event.actor = ?2 AND event.request_id = ?3"
                ),
                &key,
            )?
            .pop()
        {
            if prior["transition"] != START_BUILD
                || prior["grant_id"] != grant.id
                || prior["request_digest"] != fingerprint
            {
                return Err(key_conflict());
            }
            let row = prior.as_object_mut().ok_or_else(Failure::internal)?;
            row.remove("request_digest");
            row.remove("grant_id");
            return Ok(prior);
        }
        if pin["state"] != CLAIMED || input.expected_state != CLAIMED {
            return Err(stale());
        }
        let enrollment = self.enrollment_evidence(&binding, node, grant)?;
        if !self
            .query(
                "SELECT 1 AS used FROM workflow_transition_receipts
             WHERE task_id = ?1 AND actor = ?2 AND idempotency_key = ?3",
                &key,
            )?
            .is_empty()
        {
            return Err(key_conflict());
        }
        let now = u64::try_from(self.now_micros).map_err(|_| Failure::internal())?;
        let lease: PreviousLease = self.query(
            "SELECT generation, recorded_at AS issued_at, expires_at
             FROM workflow_staged_builder_leases
             WHERE task_id = ?1 AND digest = ?2 AND work_revision = ?3
               AND holder = ?4 AND grant_id = ?5 AND event_id = ?6 AND generation = ?7
               AND generation = (SELECT MAX(generation) FROM workflow_staged_builder_leases WHERE task_id = ?1)
               AND recorded_at <= ?8 AND expires_at > ?8",
            &[json!(node.id), json!(binding.digest), json!(binding.revision), json!(self.req.principal),
              json!(enrollment.grant), json!(input.lease_event_id), json!(input.lease_generation), json!(now)],
        )?.pop().map(serde_json::from_value)
            .transpose().map_err(|_| Failure::internal())?.ok_or_else(stale)?;
        let last: LastEvent = self
            .query(
                "SELECT sequence, recorded_at FROM workflow_staged_role_events
             WHERE task_id = ?1 ORDER BY sequence DESC LIMIT 1",
                &[json!(node.id)],
            )?
            .pop()
            .map(serde_json::from_value)
            .transpose()
            .map_err(|_| Failure::internal())?
            .ok_or_else(stale)?;
        let revision = u64::try_from(binding.revision).map_err(|_| Failure::internal())?;
        let generation = lease.generation.to_string();
        let package = self.pinned_workflow_package(&binding.digest)?;
        let transition = package
            .evaluate_event(
                SelectionState {
                    stage: CLAIMED,
                    revision,
                    now,
                    last_event_at: last.recorded_at,
                    last_sequence: last.sequence,
                    accepted_requests: &Default::default(),
                    lease: Some(LeaseWindow {
                        generation: &generation,
                        issued_at: lease.issued_at,
                        expires_at: lease.expires_at,
                    }),
                },
                SelectionEvent {
                    role: BUILDER,
                    event: START_EVENT,
                    kind: EventKind::Signed,
                    revision,
                    sequence,
                    request_id: &input.idempotency_key,
                    lease_generation: Some(&generation),
                },
                Facts::new(true, false, false),
                &[Evidence::BuilderStart].into(),
            )
            .map_err(|_| stale())?;
        if transition.id() != START_BUILD || transition.next_state() != IN_PROGRESS {
            return Err(Failure::internal());
        }
        self.persist_staged_event(
            &binding,
            StagedEvent {
                sequence,
                transition: START_BUILD,
                from: CLAIMED,
                to: IN_PROGRESS,
                actor: &self.req.principal,
                event_id: &self.req.event_id,
                request_id: &input.idempotency_key,
                request_digest: &fingerprint,
                generation: lease.generation,
            },
        )?;
        self.query(
            &format!("SELECT {START_RESULT} FROM workflow_staged_role_events event
                      JOIN workflow_staged_builder_leases lease
                        ON lease.task_id = event.task_id AND lease.generation = event.lease_generation
                      WHERE event.event_id = ?1"),
            &[json!(self.req.event_id)],
        )?.pop().ok_or_else(Failure::internal)
    }

    fn persist_staged_event(
        &self,
        binding: &EnrollmentBinding,
        event: StagedEvent<'_>,
    ) -> Result<(), Failure> {
        self.query(
            "INSERT INTO workflow_staged_role_events
             (task_id, sequence, digest, work_revision, transition, from_state, to_state, actor,
              event_id, request_id, request_digest, lease_generation, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            &[
                json!(binding.task),
                json!(event.sequence),
                json!(binding.digest),
                json!(binding.revision),
                json!(event.transition),
                json!(event.from),
                json!(event.to),
                json!(event.actor),
                json!(event.event_id),
                json!(event.request_id),
                json!(event.request_digest),
                json!(event.generation),
                json!(self.now_micros),
            ],
        )?;
        self.query(
            "INSERT INTO workflow_handoff_notifications
             (task_id, workflow_digest, attempt, work_revision, transition, from_state, to_state,
              actor, request_id, event_id, recorded_at, lease_role, lease_generation)
             SELECT task_id, digest, 1, work_revision, transition, from_state, to_state, actor,
                    request_id, event_id, recorded_at, ?2, lease_generation
             FROM workflow_staged_role_events WHERE event_id = ?1 RETURNING sequence",
            &[json!(event.event_id), json!(BUILDER)],
        )?
        .pop()
        .ok_or_else(Failure::internal)?;
        Ok(())
    }
}
