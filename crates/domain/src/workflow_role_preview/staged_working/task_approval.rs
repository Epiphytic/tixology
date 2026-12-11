use serde::Deserialize;
use serde_json::Value;

use crate::{
    Failure,
    authority::{APPROVE, Grant, READ},
    workflow_integration_preview::independent_of,
};

use super::stale;

mod provider;
mod runtime;

pub(super) const GATED_TECHNICAL: &str = "approve-technical-with-gate";

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct ApprovalEpoch<'a> {
    pub(super) task: &'a str,
    pub(super) digest: &'a str,
    pub(super) revision: i64,
    pub(super) round: i64,
    pub(super) enrollment_event: &'a str,
    pub(super) artifact_event: &'a str,
    pub(super) technical_review_event: &'a str,
    pub(super) technical_review_sequence: u64,
    pub(super) verified_head: &'a str,
}

impl ApprovalEpoch<'_> {
    pub(super) fn follows_rejection(self, rejected: ApprovalEpoch<'_>) -> bool {
        self.task == rejected.task
            && self.digest == rejected.digest
            && self.revision >= rejected.revision
            && self.round > rejected.round
            && self.enrollment_event != rejected.enrollment_event
            && self.artifact_event != rejected.artifact_event
            && self.technical_review_event != rejected.technical_review_event
            && self.technical_review_sequence > rejected.technical_review_sequence
    }
}

#[derive(Clone, Copy)]
pub(super) enum ApprovalGate {
    Disabled,
    Required,
}

#[derive(Clone, Copy)]
pub(super) struct ApprovalRequest<'a> {
    pub(super) epoch: ApprovalEpoch<'a>,
    pub(super) event: &'a str,
    pub(super) body_digest: &'a str,
    pub(super) sequence: u64,
    pub(super) actor: &'a str,
    pub(super) grant_id: &'a str,
    pub(super) lineage: &'a str,
    pub(super) recorded_at: u64,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub(super) enum Outcome {
    Approve,
    Reject,
}

#[derive(Clone, Copy)]
pub(super) struct ApprovalDecision<'a> {
    pub(super) epoch: ApprovalEpoch<'a>,
    pub(super) request_event: &'a str,
    pub(super) request_digest: &'a str,
    pub(super) event: &'a str,
    pub(super) digest: &'a str,
    pub(super) sequence: u64,
    pub(super) actor: &'a str,
    pub(super) grant_id: &'a str,
    pub(super) lineage: &'a str,
    pub(super) recorded_at: u64,
    pub(super) outcome: Outcome,
}

#[derive(Clone, Copy)]
pub(super) struct MaintainerApproval<'a> {
    pub(super) epoch: ApprovalEpoch<'a>,
    pub(super) event: &'a str,
    pub(super) decision_event: &'a str,
    pub(super) decision_digest: &'a str,
    pub(super) expected_head: &'a str,
    pub(super) actor: &'a str,
    pub(super) grant_id: &'a str,
    pub(super) lineage: &'a str,
    pub(super) recorded_at: u64,
}

/// Issued by the provider authorization loader after resolving the recorded
/// maintainer grant and its current designation and recursive grant lineage.
#[derive(Clone, Copy)]
pub(super) struct LiveProviderAuthority<'a> {
    pub(super) grant: &'a Grant,
    pub(super) lineage: &'a Value,
    pub(super) task_path: &'a str,
    pub(super) designated: bool,
    pub(super) now_micros: u64,
}

#[derive(Clone, Copy)]
pub(super) struct ApprovalUse<'a> {
    pub(super) request: ApprovalRequest<'a>,
    pub(super) decision: ApprovalDecision<'a>,
    pub(super) maintainer: MaintainerApproval<'a>,
    pub(super) observed_head: &'a str,
    pub(super) provider_authority: Option<LiveProviderAuthority<'a>>,
}

impl ApprovalRequest<'_> {
    pub(super) fn matches_epoch(self, current: ApprovalEpoch<'_>) -> bool {
        self.epoch == current
            && current.technical_review_sequence.checked_add(1) == Some(self.sequence)
    }
}

impl ApprovalDecision<'_> {
    pub(super) fn matches_request(
        self,
        current: ApprovalEpoch<'_>,
        active: ApprovalRequest<'_>,
    ) -> bool {
        active.matches_epoch(current)
            && self.epoch == current
            && self.request_event == active.event
            && self.request_digest == active.body_digest
            && self.event != active.event
            && self.actor != active.actor
            && active.sequence.checked_add(1) == Some(self.sequence)
    }
}

/// All gated integration callers must obtain the active request and signed
/// decision from current persisted scope, and the observed head from the provider.
pub(super) fn approval_for_use(
    gate: ApprovalGate,
    current: ApprovalEpoch<'_>,
    proof: Option<ApprovalUse<'_>>,
) -> Result<(), Failure> {
    if matches!(gate, ApprovalGate::Disabled) {
        return Ok(());
    }
    let ApprovalUse {
        request,
        decision,
        maintainer,
        observed_head,
        provider_authority,
    } = proof.ok_or_else(stale)?;
    if !decision.matches_request(current, request)
        || decision.outcome != Outcome::Approve
        || maintainer.epoch != current
        || maintainer.decision_event != decision.event
        || maintainer.decision_digest != decision.digest
        || maintainer.event == decision.event
        || maintainer.event == request.event
        || maintainer.actor == decision.actor
        || maintainer.expected_head != current.verified_head
        || observed_head != current.verified_head
    {
        return Err(stale());
    }
    let live = provider_authority.ok_or_else(stale)?;
    if live.grant.id != maintainer.grant_id
        || request.recorded_at > decision.recorded_at
        || decision.recorded_at > maintainer.recorded_at
        || maintainer.recorded_at > live.now_micros
    {
        return Err(stale());
    }
    require_designated_authority(
        AuthorityRole::Approver,
        live.grant,
        live.designated,
        maintainer.actor,
        live.task_path,
        i64::try_from(live.now_micros / 1_000_000).map_err(|_| Failure::internal())?,
    )?;
    let requester = approval_lineage(request.lineage, request.actor, request.grant_id)?;
    let approver = approval_lineage(decision.lineage, decision.actor, decision.grant_id)?;
    let saved = approval_lineage(maintainer.lineage, maintainer.actor, maintainer.grant_id)?;
    if live.lineage != &saved {
        return Err(stale());
    }
    independent_authority(
        maintainer.actor,
        live.lineage,
        request.actor,
        Some(&requester),
    )?;
    independent_authority(
        maintainer.actor,
        live.lineage,
        decision.actor,
        Some(&approver),
    )?;
    Ok(())
}

fn independent_integrator(
    actor: &str,
    lineage: &Value,
    request: ApprovalRequest<'_>,
    decision: ApprovalDecision<'_>,
) -> Result<(), Failure> {
    for (previous, grant, raw) in [
        (request.actor, request.grant_id, request.lineage),
        (decision.actor, decision.grant_id, decision.lineage),
    ] {
        let prior = approval_lineage(raw, previous, grant)?;
        independent_authority(actor, lineage, previous, Some(&prior))?;
    }
    Ok(())
}

fn approval_lineage(raw: &str, actor: &str, grant: &str) -> Result<Value, Failure> {
    let lineage: Value = serde_json::from_str(raw).map_err(|_| Failure::internal())?;
    if lineage[0]["id"] != grant || lineage[0]["recipient"] != actor {
        return Err(Failure::internal());
    }
    Ok(lineage)
}

pub(super) fn independent_authority(
    actor: &str,
    lineage: &Value,
    previous: &str,
    previous_lineage: Option<&Value>,
) -> Result<(), Failure> {
    independent_of(actor, lineage, previous, previous_lineage.cloned())?;
    let Some(previous_lineage) = previous_lineage else {
        return Ok(());
    };
    let entries = lineage.as_array().ok_or_else(Failure::internal)?;
    let other = previous_lineage.as_array().ok_or_else(Failure::internal)?;
    // An independent grant may share the common root, but an intermediary
    // delegated authority shared by both signers makes their grants related.
    for entry in entries.iter().filter(|entry| !entry["parent_id"].is_null()) {
        if other.iter().any(|previous| {
            !previous["parent_id"].is_null()
                && (previous["id"] == entry["id"] || previous["recipient"] == entry["recipient"])
        }) {
            return Err(Failure::forbidden());
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(super) enum AuthorityRole {
    Requester,
    Approver,
}

/// The caller must load the leaf through recursive live-grant resolution and
/// query the designation for this role in the current task transaction.
pub(super) fn require_designated_authority(
    role: AuthorityRole,
    grant: &Grant,
    designated: bool,
    actor: &str,
    task_path: &str,
    now: i64,
) -> Result<(), Failure> {
    let scope_matches = match role {
        AuthorityRole::Requester => task_path.starts_with(&grant.branch),
        AuthorityRole::Approver => task_path == grant.branch,
    };
    if !designated
        || grant.parent_id.is_none()
        || grant.recipient != actor
        || grant.tree != "task"
        || grant.actions & APPROVE == 0
        || grant.actions & !(APPROVE | READ) != 0
        || grant.delegable != 0
        || grant.revoked_at.is_some()
        || grant.expires_at.is_some_and(|expires| expires <= now)
        || !scope_matches
    {
        return Err(Failure::forbidden());
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(super) struct PriorActor<'a> {
    pub(super) principal: &'a str,
    pub(super) lineage: Option<&'a Value>,
}

#[derive(Clone, Copy)]
pub(super) struct ApprovalParticipants<'a> {
    pub(super) enrollment_issuer: PriorActor<'a>,
    pub(super) acceptance_actor: PriorActor<'a>,
    pub(super) builder: PriorActor<'a>,
    pub(super) ontology_reviewer: PriorActor<'a>,
    pub(super) technical_reviewer: PriorActor<'a>,
    pub(super) dispatcher: PriorActor<'a>,
}

impl ApprovalParticipants<'_> {
    pub(super) fn require_requester(&self, actor: &str, lineage: &Value) -> Result<(), Failure> {
        for prior in [
            self.builder,
            self.ontology_reviewer,
            self.technical_reviewer,
            self.dispatcher,
        ] {
            independent_authority(actor, lineage, prior.principal, prior.lineage)?;
        }
        Ok(())
    }

    pub(super) fn require_approver(
        &self,
        actor: &str,
        lineage: &Value,
        requester: PriorActor<'_>,
    ) -> Result<(), Failure> {
        self.require_requester(actor, lineage)?;
        for prior in [self.enrollment_issuer, self.acceptance_actor, requester] {
            independent_authority(actor, lineage, prior.principal, prior.lineage)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
