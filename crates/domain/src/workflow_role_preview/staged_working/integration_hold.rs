use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tixology_workflow::{
    AdapterOperation, EventKind, Evidence, Facts, Package, SelectionEvent, SelectionState,
};

use crate::{
    Failure, Operation,
    forest::StoredNode,
    workflow_enrollment::EnrollmentBinding,
    workflow_integration_preview::{Kind, github_commit_id, independent_of},
    workflow_registry::StagedProfile,
};

use super::{
    MICROS_PER_SECOND, NS, WorkingEvent, WorkingLease,
    integration::{ACTIVE, READY, ROLE, decode, text, validate_proof},
    integrator_recovery::{ProviderObservation, Scope},
    invalidation::MAINTAINER,
    key_conflict, stale,
};

mod readback;
#[cfg(test)]
mod tests;

const CONTROLLER: &str = "https://tixology.dev/workflows/reviewed-build#hold-controller";
const PENDING: &str = "https://tixology.dev/workflows/reviewed-build#integrating-hold-requested";
const CONFIRMED: &str = "https://tixology.dev/workflows/reviewed-build#integrating-hold-confirmed";
const UNCONFIRMED: &str =
    "https://tixology.dev/workflows/reviewed-build#integrating-hold-unconfirmed";
const REWORK: &str = "https://tixology.dev/workflows/reviewed-build#rework-enrollment";
const FRESH_FOR: i64 = 300 * MICROS_PER_SECOND;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Action {
    Request,
    Ack,
    Force,
    Expire,
    Resume,
    Invalidate,
}

impl Action {
    const ALL: [Self; 6] = [
        Self::Request,
        Self::Ack,
        Self::Force,
        Self::Expire,
        Self::Resume,
        Self::Invalidate,
    ];

    fn segment(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Ack => "ack",
            Self::Force => "force",
            Self::Expire => "expire",
            Self::Resume => "resume",
            Self::Invalidate => "invalidate",
        }
    }

    fn selector(self) -> &'static str {
        match self {
            Self::Request => "request-role-hold",
            Self::Ack => "acknowledge-role-hold",
            Self::Force => "force-role-hold",
            Self::Expire => "expire-role-hold",
            Self::Resume => "resume-role-hold",
            Self::Invalidate => "integration-head-changed",
        }
    }

    fn role(self) -> &'static str {
        match self {
            Self::Ack => ROLE,
            Self::Invalidate => MAINTAINER,
            _ => CONTROLLER,
        }
    }

    fn edge(self, state: &str) -> Option<(&'static str, &'static str)> {
        Some(match (self, state) {
            (Self::Request, ACTIVE) => ("integrating-hold-request", PENDING),
            (Self::Ack, PENDING) => ("integrating-hold-acknowledge", CONFIRMED),
            (Self::Force, PENDING) => ("integrating-hold-force", UNCONFIRMED),
            (Self::Expire, PENDING) => ("integrating-hold-expire", UNCONFIRMED),
            (Self::Resume, CONFIRMED) => ("integrating-hold-resume-confirmed", READY),
            (Self::Resume, UNCONFIRMED) => ("integrating-hold-resume-unconfirmed", READY),
            (Self::Invalidate, CONFIRMED) => ("invalidate-confirmed-integration-hold-head", REWORK),
            (Self::Invalidate, UNCONFIRMED) => {
                ("invalidate-unconfirmed-integration-hold-head", REWORK)
            }
            _ => return None,
        })
    }

    fn evidence(self) -> Evidence {
        match self {
            Self::Request | Self::Force => Evidence::HoldRequest,
            Self::Ack => Evidence::HoldCheckpoint,
            Self::Expire | Self::Resume => Evidence::ResolvedHold,
            Self::Invalidate => Evidence::ObservedIntegrationHeadChange,
        }
    }

    fn decision(self) -> bool {
        matches!(self, Self::Resume | Self::Invalidate)
    }

    fn check_clock(self, lease: &WorkingLease, now: u64) -> Result<(), Failure> {
        let allowed = match self {
            Self::Request | Self::Ack | Self::Force => now < lease.active_until,
            Self::Expire => now >= lease.effective_expires_at,
            Self::Resume | Self::Invalidate => now >= lease.active_until,
        };
        if now < lease.recorded_at || !allowed {
            return Err(stale());
        }
        Ok(())
    }
}

pub(super) fn selector_event(transition: &str) -> Option<&'static str> {
    Action::ALL.into_iter().find_map(|action| {
        [ACTIVE, PENDING, CONFIRMED, UNCONFIRMED]
            .into_iter()
            .any(|state| {
                action
                    .edge(state)
                    .is_some_and(|(name, _)| name == transition)
            })
            .then(|| action.selector())
    })
}

// A request is reachable only when the validated pinned workflow has both
// independent signed exits. The working binding separately enforces profile
// admission and build qualification.
fn supports_held_rework(package: &Package) -> bool {
    [CONFIRMED, UNCONFIRMED].into_iter().all(|state| {
        let (name, destination) = Action::Invalidate.edge(state).expect("held state");
        package
            .evaluate_event(
                SelectionState {
                    stage: state,
                    revision: 1,
                    now: 2,
                    last_event_at: 1,
                    last_sequence: 3,
                    accepted_requests: &Default::default(),
                    lease: None,
                },
                SelectionEvent {
                    role: MAINTAINER,
                    event: &format!("{NS}integration-head-changed"),
                    kind: EventKind::Signed,
                    revision: 1,
                    sequence: 4,
                    request_id: "verify-inactive-held-rework",
                    lease_generation: None,
                },
                Facts {
                    independent_maintainer: true,
                    rework_available: true,
                    ..Facts::new(true, true, false)
                },
                &[Evidence::ObservedIntegrationHeadChange]
                    .into_iter()
                    .collect(),
            )
            .is_ok_and(|edge| {
                edge.id() == format!("{NS}{name}-transition")
                    && edge.next_state() == destination
                    && edge.operation() == Some(AdapterOperation::InvalidateIntegrationHead)
            })
    })
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    notes: String,
    sha256: String,
}

fn validate_checkpoint(checkpoint: &Checkpoint) -> Result<(), Failure> {
    use sha2::{Digest, Sha256};
    if !valid_notes(&checkpoint.notes)
        || checkpoint.sha256 != format!("{:x}", Sha256::digest(checkpoint.notes.as_bytes()))
    {
        return Err(Failure::bad_request("invalid integration hold checkpoint"));
    }
    Ok(())
}

fn valid_notes(notes: &str) -> bool {
    !notes.trim().is_empty() && notes.len() <= 1024
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Command {
    workflow_digest: String,
    expected_revision: i64,
    expected_state: String,
    expected_sequence: u64,
    authorization_event_id: String,
    approval_digest: String,
    artifact_event_id: String,
    technical_event_id: String,
    lease_event_id: String,
    lease_generation: i64,
    grant_id: String,
    idempotency_key: String,
    hold_event_id: Option<String>,
    resolution_event_id: Option<String>,
    observation_event_id: Option<String>,
    reason: Option<String>,
    checkpoint: Option<Checkpoint>,
}

impl Command {
    fn validate(&self, action: Action) -> Result<(), Failure> {
        if self.hold_event_id.is_some() != (action != Action::Request)
            || self.resolution_event_id.is_some() != action.decision()
            || self.observation_event_id.is_some() != action.decision()
            || self.reason.is_some() != matches!(action, Action::Request | Action::Force)
            || self
                .reason
                .as_deref()
                .is_some_and(|reason| !valid_notes(reason))
            || self.checkpoint.is_some() != (action == Action::Ack)
        {
            return Err(Failure::bad_request(
                "invalid explicit integration hold evidence",
            ));
        }
        if let Some(checkpoint) = self.checkpoint.as_ref() {
            validate_checkpoint(checkpoint)?;
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    scope: Scope,
    resolution_event_id: String,
    grant_id: String,
    idempotency_key: String,
    observed_at: i64,
    observation: ProviderObservation,
}

pub(super) fn open_kind(
    observed: &crate::workflow_integration_preview::OpenPullObservation,
    approved: &Value,
) -> Result<&'static str, Failure> {
    if !github_commit_id(&observed.head) || observed.head.bytes().all(|byte| byte == b'0') {
        return Err(Failure::bad_request("invalid integration head observation"));
    }
    let pull = json!(observed);
    if observed.state != "open"
        || observed.draft
        || observed.merged
        || [
            "id",
            "number",
            "base_repository_id",
            "head_repository_id",
            "target_ref",
            "base",
        ]
        .iter()
        .any(|key| pull[key] != approved[key])
    {
        return Err(stale());
    }
    Ok(if pull["head"] == approved["head"] {
        "open"
    } else {
        "changed"
    })
}

pub(super) fn fresh_observation(held_at: i64, observed_at: i64, now: i64) -> bool {
    (held_at..=now).contains(&observed_at) && observed_at > now.saturating_sub(FRESH_FOR)
}

struct Context {
    approval: Value,
    reviewed: Value,
    lease: WorkingLease,
    last: Value,
}

impl Operation<'_> {
    pub(super) fn explicit_integration_hold_schema(&self) -> Result<bool, Failure> {
        Ok(!self.query(
            "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'workflow_working_integration_hold_proofs'",
            &[],
        )?.is_empty())
    }

    fn explicit_integration_hold_enabled(&self, digest: &str) -> Result<bool, Failure> {
        if !StagedProfile::working(digest)
            .is_some_and(StagedProfile::supports_explicit_integration_hold)
            || !self.explicit_integration_hold_schema()?
            || !self.working_integration_enabled(digest)?
        {
            return Ok(false);
        }
        // The working binding above verifies the exact source and build. The
        // sealed capability row is a separate prerequisite from graph shape.
        let capability = self.query(
            "SELECT 1 FROM workflow_working_profile_capabilities
             WHERE digest = ?1 AND capability = 'explicit-integration-hold'",
            &[json!(digest)],
        )?;
        Ok(!capability.is_empty() && supports_held_rework(&self.pinned_workflow_package(digest)?))
    }

    fn explicit_hold_node(&self, id: &str) -> Result<(StoredNode, String), Failure> {
        let missing = || Failure::new(404, "route not found");
        self.require_preview_signed_body()?;
        let pin = self.workflow_pin(id)?.ok_or_else(missing)?;
        let digest = text(&pin, "digest")?;
        if !self.explicit_integration_hold_enabled(digest)? {
            return Err(missing());
        }
        Ok((self.preview_read_node(id)?, digest.to_owned()))
    }

    fn explicit_hold_context(
        &self,
        node: &StoredNode,
        binding: &EnrollmentBinding,
        authorization: &str,
        digest: &str,
    ) -> Result<Context, Failure> {
        let approval = self.exact_working_integration_approval(node, authorization, digest)?;
        let reviewed = self.working_authorized_context(node, binding, &approval)?;
        let lease = self
            .working_claim_lease(&node.id, ROLE)?
            .ok_or_else(stale)?;
        let claim = self
            .query(
                "SELECT artifact_event_id, digest, work_revision, transition
             FROM workflow_working_role_events WHERE task_id = ?1 AND event_id = ?2",
                &[json!(node.id), json!(lease.event_id)],
            )?
            .pop()
            .ok_or_else(stale)?;
        if claim["artifact_event_id"] != approval["artifact_event_id"]
            || claim["digest"] != binding.digest
            || claim["work_revision"] != binding.revision
            || claim["transition"] != format!("{NS}claim-integration-transition")
        {
            return Err(stale());
        }
        let last = self
            .query(
                "SELECT sequence, event_id FROM workflow_working_role_events WHERE task_id = ?1
             ORDER BY sequence DESC LIMIT 1",
                &[json!(node.id)],
            )?
            .pop()
            .ok_or_else(stale)?;
        Ok(Context {
            approval,
            reviewed,
            lease,
            last,
        })
    }

    fn explicit_hold_live_approval(
        &self,
        node: &StoredNode,
        binding: &EnrollmentBinding,
        approval: &Value,
    ) -> Result<(), Failure> {
        self.check_live_authorization(node, approval)?;
        self.require_task_approval_for_provider(node, binding, approval, None)?;
        if self
            .live_working_integration_approval(binding)?
            .is_none_or(|live| live["event_id"] != approval["event_id"])
        {
            return Err(stale());
        }
        Ok(())
    }

    fn explicit_hold_controller(
        &self,
        node: &StoredNode,
        context: &Context,
        grant: &str,
    ) -> Result<Value, Failure> {
        self.hold_controller(node, grant)?;
        let lineage = self.claim_lineage(grant)?;
        self.require_independent_working_integrator(
            node,
            &lineage,
            &context.reviewed,
            Some(&context.approval),
        )?;
        self.explicit_hold_integrator_independence(node, &lineage)?;
        Ok(lineage)
    }

    fn explicit_hold_integrator_independence(
        &self,
        node: &StoredNode,
        lineage: &Value,
    ) -> Result<(), Failure> {
        for prior in self.query(
            "SELECT DISTINCT holder, grant_id FROM workflow_working_role_leases WHERE task_id = ?1 AND role = ?2",
            &[json!(node.id), json!(ROLE)],
        )? {
            independent_of(
                &self.req.principal, lineage, text(&prior, "holder")?,
                Some(self.claim_lineage(text(&prior, "grant_id")?)?),
            )?;
        }
        Ok(())
    }

    fn explicit_hold_maintainer(
        &self,
        node: &StoredNode,
        context: &Context,
        grant: &str,
    ) -> Result<Value, Failure> {
        self.integration_grant(node, Kind::Maintainer, grant, &self.req.principal)?;
        let lineage = self.claim_lineage(grant)?;
        self.require_independent_working_maintainer(node, &lineage, &context.reviewed)?;
        Ok(lineage)
    }

    fn explicit_hold_proof(&self, task: &str, event: &Value) -> Result<Value, Failure> {
        self.query(
            "SELECT * FROM workflow_working_integration_hold_proofs WHERE task_id = ?1 AND event_id = ?2",
            &[json!(task), event.clone()],
        )?.pop().ok_or_else(stale)
    }

    fn explicit_hold_action_receipt(&self, mut receipt: Value) -> Result<Value, Failure> {
        let proof = self.explicit_hold_proof(text(&receipt, "task_id")?, &receipt["event_id"])?;
        for field in [
            "authorization_event_id",
            "approval_digest",
            "lease_event_id",
            "hold_event_id",
            "resolution_event_id",
            "observation_event_id",
            "reason",
            "checkpoint_event_id",
        ] {
            receipt[field] = proof[field].clone();
        }
        if !proof["checkpoint"].is_null() {
            receipt["checkpoint"] = decode(&proof, "checkpoint")?;
        }
        Ok(receipt)
    }

    pub(crate) fn apply_working_integration_hold(
        &self,
        id: &str,
        action: &str,
    ) -> Result<Value, Failure> {
        let (node, digest) = self.explicit_hold_node(id)?;
        let action = Action::ALL
            .into_iter()
            .find(|candidate| candidate.segment() == action)
            .ok_or_else(stale)?;
        let command: Command = self.parse()?;
        if command.workflow_digest != digest {
            return Err(stale());
        }
        let binding = self.working_binding(
            &node,
            &digest,
            command.expected_revision,
            &command.idempotency_key,
        )?;
        let (name, to) = action.edge(&command.expected_state).ok_or_else(stale)?;
        match action {
            Action::Ack => {
                self.integration_grant(
                    &node,
                    Kind::Integrator,
                    &command.grant_id,
                    &self.req.principal,
                )?;
            }
            Action::Invalidate => {
                self.integration_grant(
                    &node,
                    Kind::Maintainer,
                    &command.grant_id,
                    &self.req.principal,
                )?;
            }
            _ => {
                self.hold_controller(&node, &command.grant_id)?;
            }
        }
        if let Some(receipt) = self.working_receipt(id, &command.idempotency_key, false, name)? {
            return self.explicit_hold_action_receipt(receipt);
        }
        command.validate(action)?;
        let context = self.explicit_hold_context(
            &node,
            &binding,
            &command.authorization_event_id,
            &command.approval_digest,
        )?;
        if context.reviewed["state"] != command.expected_state
            || context.approval["artifact_event_id"] != command.artifact_event_id
            || context.approval["technical_event_id"] != command.technical_event_id
            || context.lease.event_id != command.lease_event_id
            || context.lease.generation != command.lease_generation
            || context.last["sequence"]
                .as_u64()
                .and_then(|seq| seq.checked_add(1))
                != Some(command.expected_sequence)
        {
            return Err(stale());
        }
        let now = u64::try_from(self.now_micros).map_err(|_| Failure::internal())?;
        action.check_clock(&context.lease, now)?;
        if matches!(action, Action::Request | Action::Resume) {
            self.explicit_hold_live_approval(&node, &binding, &context.approval)?;
        }
        let lineage = match action {
            Action::Ack => {
                self.working_live_integrator_lease(id, &command.grant_id)?
                    .ok_or_else(stale)?;
                None
            }
            Action::Invalidate => {
                Some(self.explicit_hold_maintainer(&node, &context, &command.grant_id)?)
            }
            _ => Some(self.explicit_hold_controller(&node, &context, &command.grant_id)?),
        };
        let checkpoint_event = self.explicit_hold_command_evidence(
            &node,
            &context,
            &command,
            action,
            lineage.as_ref(),
        )?;
        let event = WorkingEvent {
            name,
            from: &command.expected_state,
            to,
            role: action.role(),
            lease_generation: (now < context.lease.active_until)
                .then_some(context.lease.generation),
            artifact_event_id: Some(&command.artifact_event_id),
            authority_lineage: lineage.as_ref(),
            sequence: command.expected_sequence,
            request_id: &command.idempotency_key,
            grant: &command.grant_id,
        };
        let lease = (now < context.lease.active_until).then_some(&context.lease);
        self.select_working(
            &binding,
            &event,
            lease,
            &[action.evidence()],
            Facts {
                active_role_lease: now < context.lease.active_until,
                independent_hold_controller: action.role() == CONTROLLER,
                independent_maintainer: action == Action::Invalidate,
                rework_available: action == Action::Invalidate
                    && self.working_rework_available(id)?,
                ..Facts::new(true, true, false)
            },
        )?;
        self.query(
            "INSERT INTO workflow_working_integration_hold_proofs
            (task_id, event_id, digest, work_revision, authorization_event_id, approval_digest, lease_event_id,
             action, hold_event_id, resolution_event_id, observation_event_id, reason, checkpoint, checkpoint_event_id)
            VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
            &[json!(id), json!(self.req.event_id), json!(binding.digest), json!(binding.revision),
              json!(command.authorization_event_id), json!(command.approval_digest), json!(command.lease_event_id),
              json!(action.segment()), json!(command.hold_event_id), json!(command.resolution_event_id),
              json!(command.observation_event_id), json!(command.reason),
              json!(command.checkpoint.as_ref().map(|checkpoint| json!(checkpoint).to_string())), checkpoint_event],
        )?;
        let receipt = self.record_working(&binding, &event, false)?;
        self.explicit_hold_action_receipt(receipt)
    }

    fn explicit_hold_command_evidence(
        &self,
        node: &StoredNode,
        context: &Context,
        command: &Command,
        action: Action,
        lineage: Option<&Value>,
    ) -> Result<Value, Failure> {
        if action == Action::Request {
            if context.last["event_id"] != context.lease.event_id {
                return Err(stale());
            }
        } else {
            let latest = self.explicit_hold_proof(&node.id, &context.last["event_id"])?;
            let expected_hold = json!(command.hold_event_id);
            if latest["lease_event_id"] != command.lease_event_id
                || latest["authorization_event_id"] != command.authorization_event_id
                || if action.decision() {
                    latest["event_id"] != json!(command.resolution_event_id)
                        || latest["hold_event_id"] != expected_hold
                } else {
                    latest["action"] != "request" || latest["event_id"] != expected_hold
                }
            {
                return Err(stale());
            }
            if action.decision() {
                let observation = self
                    .query(
                        "SELECT * FROM workflow_working_integration_hold_observations
                     WHERE task_id = ?1 AND resolution_event_id = ?2 AND event_id = ?3
                       AND observed_at > ?4 AND recorded_at <= ?5",
                        &[
                            json!(node.id),
                            json!(command.resolution_event_id),
                            json!(command.observation_event_id),
                            json!(self.now_micros.saturating_sub(FRESH_FOR)),
                            json!(self.now_micros),
                        ],
                    )?
                    .pop()
                    .ok_or_else(stale)?;
                let observer = text(&observation, "actor")?;
                let observer_grant = text(&observation, "grant_id")?;
                self.integration_grant(node, Kind::Maintainer, observer_grant, observer)?;
                let observer_lineage = self.claim_lineage(observer_grant)?;
                if observer_lineage != decode(&observation, "authority_lineage")? {
                    return Err(Failure::forbidden());
                }
                if action == Action::Invalidate {
                    if observation["kind"] != "changed"
                        || observer != self.req.principal
                        || observer_grant != command.grant_id
                        || self
                            .pinned_working_recovery_proof(&context.approval)?
                            .is_some()
                    {
                        return Err(stale());
                    }
                } else {
                    if observation["kind"] == "changed" {
                        return Err(stale());
                    }
                    independent_of(
                        &self.req.principal,
                        lineage.ok_or_else(Failure::internal)?,
                        observer,
                        Some(observer_lineage),
                    )?;
                }
                return Ok(latest["checkpoint_event_id"].clone());
            }
        }
        if action == Action::Ack {
            return Ok(json!(self.req.event_id));
        }
        Ok(self
            .query(
                "SELECT proof.event_id FROM workflow_working_integration_hold_proofs proof
             JOIN workflow_working_role_events receipt USING (task_id, event_id)
             WHERE proof.task_id = ?1 AND proof.authorization_event_id = ?2 AND proof.action = 'ack'
             ORDER BY receipt.sequence DESC LIMIT 1",
                &[json!(node.id), json!(command.authorization_event_id)],
            )?
            .pop()
            .map_or(Value::Null, |row| row["event_id"].clone()))
    }

    fn explicit_held_scope(
        &self,
        node: &StoredNode,
        binding: &EnrollmentBinding,
        context: &Context,
    ) -> Result<(Value, Value), Failure> {
        let held = self.query(
            "SELECT * FROM workflow_working_integration_hold_resolutions WHERE task_id = ?1 AND event_id = ?2",
            &[json!(node.id), context.last["event_id"].clone()],
        )?.pop().ok_or_else(stale)?;
        if held["to_state"] != context.reviewed["state"]
            || held["authorization_event_id"] != context.approval["event_id"]
            || held["lease_event_id"] != context.lease.event_id
            || held["digest"] != binding.digest
            || held["work_revision"] != binding.revision
        {
            return Err(stale());
        }
        let sequence = held["sequence"]
            .as_u64()
            .and_then(|seq| seq.checked_add(1))
            .ok_or_else(stale)?;
        let scope = json!({
            "workflow_digest": binding.digest, "expected_revision": binding.revision,
            "expected_sequence": sequence, "hold_event_id": held["hold_event_id"],
            "lease_event_id": held["lease_event_id"], "lease_generation": held["generation"],
            "authorization_event_id": held["authorization_event_id"], "approval_digest": held["approval_digest"],
        });
        Ok((held, scope))
    }

    pub(crate) fn observe_explicit_working_integration_hold(
        &self,
        id: &str,
    ) -> Result<Value, Failure> {
        let (node, digest) = self.explicit_hold_node(id)?;
        let input: Observation = self.parse()?;
        let scope = &input.scope;
        if scope.workflow_digest != digest {
            return Err(stale());
        }
        let binding = self.working_binding(
            &node,
            &digest,
            scope.expected_revision,
            &input.idempotency_key,
        )?;
        self.integration_grant(
            &node,
            Kind::Maintainer,
            &input.grant_id,
            &self.req.principal,
        )?;
        let approval = self.exact_working_integration_approval(
            &node,
            &scope.authorization_event_id,
            &scope.approval_digest,
        )?;
        let authorized = decode(&approval, "receipt")?;
        let pull = &authorized["pull_request"];
        let kind = match &input.observation {
            ProviderObservation::Open { pull_request } => open_kind(pull_request, pull)?,
            ProviderObservation::Merged { draft, proof } => {
                if *draft
                    || proof
                        .reported_merged_at
                        .checked_mul(MICROS_PER_SECOND)
                        .is_none_or(|at| at > input.observed_at)
                {
                    return Err(stale());
                }
                validate_proof(proof, pull, &approval, self.now_micros)?;
                "merged"
            }
        };
        if kind != "changed" {
            self.explicit_hold_live_approval(&node, &binding, &approval)?;
            let head = match &input.observation {
                ProviderObservation::Open { pull_request } => &pull_request.head,
                ProviderObservation::Merged { proof, .. } => &proof.head,
            };
            self.require_task_approval_for_provider(&node, &binding, &approval, Some(head))?;
        }
        if let Some(prior) = self
            .query(
                "SELECT request_digest, receipt FROM workflow_working_integration_hold_observations
             WHERE task_id = ?1 AND actor = ?2 AND request_id = ?3",
                &[
                    json!(id),
                    json!(self.req.principal),
                    json!(input.idempotency_key),
                ],
            )?
            .pop()
        {
            if prior["request_digest"] != self.body_fingerprint() {
                return Err(key_conflict());
            }
            return decode(&prior, "receipt");
        }
        self.require_unused_working_request(id, &input.idempotency_key)?;
        let context = self.explicit_hold_context(
            &node,
            &binding,
            &scope.authorization_event_id,
            &scope.approval_digest,
        )?;
        let lineage = self.explicit_hold_maintainer(&node, &context, &input.grant_id)?;
        let (held, exact_scope) = self.explicit_held_scope(&node, &binding, &context)?;
        if exact_scope != json!(scope)
            || held["event_id"] != input.resolution_event_id
            || !fresh_observation(
                held["recorded_at"].as_i64().ok_or_else(Failure::internal)?,
                input.observed_at,
                self.now_micros,
            )
            || self
                .explicit_hold_observation(id, &held["event_id"])?
                .is_some()
        {
            return Err(stale());
        }
        let evidence = json!(input.observation);
        if self
            .pinned_working_recovery_proof(&approval)?
            .is_some_and(|proof| kind != "merged" || proof != evidence["proof"])
        {
            return Err(stale());
        }
        let receipt = json!({
            "task": id, "scope": scope, "resolution_event_id": held["event_id"], "observation": evidence,
            "actor": self.req.principal, "grant_id": input.grant_id, "event_id": self.req.event_id,
            "idempotency_key": input.idempotency_key, "observed_at": input.observed_at, "recorded_at": self.now_micros,
            "artifact_event_id": approval["artifact_event_id"], "technical_event_id": approval["technical_event_id"],
            "integration_target": authorized["integration_target"],
        });
        self.query(
            "INSERT INTO workflow_working_integration_hold_observations
             (task_id, event_id, resolution_event_id, actor, grant_id, authority_lineage, request_id, request_digest,
              observed_at, recorded_at, kind, evidence, receipt)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
            &[json!(id), json!(self.req.event_id), json!(input.resolution_event_id),
              json!(self.req.principal), json!(input.grant_id), json!(lineage.to_string()),
              json!(input.idempotency_key), json!(self.body_fingerprint()),
              json!(input.observed_at), json!(self.now_micros), json!(kind), json!(evidence.to_string()), json!(receipt.to_string())],
        )?;
        Ok(receipt)
    }

    fn explicit_hold_observation(
        &self,
        task: &str,
        resolution: &Value,
    ) -> Result<Option<Value>, Failure> {
        Ok(self.query(
            "SELECT * FROM workflow_working_integration_hold_observations
             WHERE task_id = ?1 AND resolution_event_id = ?2 AND recorded_at <= ?3 AND observed_at > ?4
             ORDER BY recorded_at DESC, event_id DESC LIMIT 1",
            &[json!(task), resolution.clone(), json!(self.now_micros), json!(self.now_micros.saturating_sub(FRESH_FOR))],
        )?.pop())
    }
}
