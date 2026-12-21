use super::WarmCompletion;
use std::time::Instant;
use tixology_agent_adapters::{Engine, SignedBrief};
use tixology_agent_localvm::{Lima, Lookup};
use tixology_agent_pool::{
    Binding, Broker, DurableAuthority, Error, Pickup, Placement, Pool, ReadyView, Ticket,
};
use tixology_agent_provider::{
    EnvironmentReservation, Ledger, PlacementChoice, PlacementOffer, PlacementPlan,
    PlacementRequest, SignedRequest,
};
use tixology_agent_session::TixAuthority;

use super::{ReservedAssignment, usage};
use crate::Isolation;

/// Pool claim and reviewed placement. A choice alone cannot launch work.
pub struct WarmPickup {
    pub pickup: Pickup,
    placement: WarmPlacement,
}

/// Persist this record before reserving capacity. It contains no claim token.
/// On reopen, allocation still requires exact anchored pool custody.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WarmPlacement {
    binding: Binding,
    plan: PlacementPlan,
    request: PlacementRequest,
    isolation: Isolation,
}

/// Consider only the current eligible ticket. A provisioning choice means
/// the supervisor must arrange capacity before it takes the task claim.
#[allow(clippy::too_many_arguments)]
pub fn pickup_warm<A: DurableAuthority>(
    pool: &mut Pool<A>,
    ticket: &Ticket,
    placement: &Placement<'_>,
    view: &ReadyView<'_>,
    broker: &mut impl Broker,
    ledger: &Ledger,
    mut request: PlacementRequest,
    isolation: Isolation,
    offers: &[PlacementOffer],
) -> tixology_agent_pool::Result<WarmPickup> {
    if !matches!(isolation, Isolation::Process | Isolation::Worktree)
        || usage(isolation) != request.mode
        || request.compatibility.project != view.project
        || request.resources.cpu_millis < placement.requirement.budget.cpu_millis
        || request.resources.memory_mib < placement.requirement.budget.memory_mib
    {
        return Err(Error::Invalid);
    }
    request.assignment.clear();
    request.assignment_generation = [0; 32];
    let mut plan = None;
    let pickup = pool.pickup_with_preflight(ticket, placement, view, broker, |host, now| {
        let candidate = ledger.plan_placement_on_host(&request, offers, now, host)
            .map_err(|_| Error::Placement)?;
        if !matches!(&candidate.choice, Some(PlacementChoice::Warm { host: selected, .. }) if selected == host) {
            return Err(Error::Placement);
        }
        plan = Some(candidate);
        Ok(())
    })?;
    let placement = WarmPlacement {
        binding: pickup.binding.clone(),
        plan: plan.ok_or(Error::Integrity)?,
        request,
        isolation,
    };
    Ok(WarmPickup { pickup, placement })
}

impl WarmPickup {
    pub fn plan(&self) -> &PlacementPlan {
        self.placement.plan()
    }

    pub fn placement(&self) -> &WarmPlacement {
        &self.placement
    }
}

impl WarmPlacement {
    pub fn plan(&self) -> &PlacementPlan {
        &self.plan
    }

    pub fn binding(&self) -> &Binding {
        &self.binding
    }

    /// Launch only the reserved placement through the signed warm path.
    #[allow(clippy::too_many_arguments)]
    pub fn execute<A: DurableAuthority>(
        &self,
        reserved: &ReservedAssignment,
        pool: &Pool<A>,
        approval: &SignedRequest,
        ledger: &mut Ledger,
        lima: &mut Lima,
        lookup: &Lookup,
        authority: &mut TixAuthority,
        brief: &SignedBrief,
        deadline: Instant,
        now: u64,
        settle: impl FnOnce(&WarmCompletion) -> bool,
    ) -> Option<WarmCompletion> {
        pool.require_launchable(&self.binding, now).ok()?;
        let Some(PlacementChoice::Warm {
            environment,
            generation,
            slot,
            ..
        }) = self.plan.choice.as_ref()
        else {
            return None;
        };
        let lease = reserved.lease();
        if &lease.environment != environment
            || &lease.environment_generation != generation
            || &lease.slot != slot
            || lease.assignment != self.binding.work_id
        {
            return None;
        }
        reserved.execute_pooled_warm(
            pool,
            &self.binding,
            approval,
            ledger,
            lima,
            lookup,
            authority,
            brief,
            deadline,
            settle,
        )
    }

    /// Turn the preview into an exact, atomic provider reservation after the
    /// broker claim has been independently accepted and the brief signed.
    /// A conflict keeps pool custody held for reconciliation.
    pub fn reserve<A: DurableAuthority>(
        &self,
        pool: &mut Pool<A>,
        ledger: &mut Ledger,
        authority: &TixAuthority,
        brief: &SignedBrief,
        now: u64,
    ) -> tixology_agent_pool::Result<ReservedAssignment> {
        let binding = &self.binding;
        pool.require_launchable(binding, now)?;
        if !matches!(self.isolation, Isolation::Process | Isolation::Worktree)
            || usage(self.isolation) != self.request.mode
        {
            return Err(Error::Held);
        }
        let claim = binding.claim.as_ref().ok_or(Error::Held)?;
        let pin = &brief.brief.assignment;
        let tix = authority.binding();
        let engine = match pin.launch.engine {
            Engine::Codex => "codex",
            Engine::OpenCode => "opencode",
            _ => return Err(Error::Invalid),
        };
        let signed = brief.brief.request().map_err(|_| Error::Signature)?;
        if pool.custody(&binding.work_id) != Some(binding)
            || pin.id != binding.work_id
            || pin.project != binding.project
            || tix.task != binding.task
            || tix.task_path != binding.exact.path
            || tix.project != binding.project
            || tix.signer != binding.exact.signer
            || tix.grant != binding.exact.grant
            || tix.claim_id != claim.id
            || tix.lease_generation != claim.generation
            || tix.digest().map_err(|_| Error::Signature)? != pin.authority_digest
            || self.request.compatibility.engine != engine
            || claim.expires_ms <= now
            || brief.brief.expires_at_ms <= now
            || brief.authorization.request != signed
            || brief.authorization.verify().is_err()
        {
            return Err(Error::Held);
        }
        let Some(
            choice @ PlacementChoice::Warm {
                host,
                environment,
                generation,
                ..
            },
        ) = self.plan.choice.as_ref()
        else {
            return Err(Error::Held);
        };
        if host != &binding.host {
            return Err(Error::Held);
        }
        let mut request = self.request.clone();
        request.assignment.clone_from(&binding.work_id);
        request.assignment_generation = signed.envelope_digest;
        let Ok(Some(env)) = ledger.environment(environment) else {
            pool.hold_custody(binding, now)?;
            return Err(Error::Held);
        };
        if env.generation != *generation {
            pool.hold_custody(binding, now)?;
            return Err(Error::Held);
        }
        let lease = match ledger.reserve_placement(&request, choice, now) {
            Ok(lease) => lease,
            Err(_) => {
                pool.hold_custody(binding, now)?;
                return Err(Error::Held);
            }
        };
        let exact = EnvironmentReservation {
            environment: lease.environment.clone(),
            environment_generation: lease.environment_generation,
            compatibility: request.compatibility,
            assignment: lease.assignment.clone(),
            assignment_generation: lease.assignment_generation,
        };
        Ok(ReservedAssignment {
            lease,
            request: exact,
            isolation: self.isolation,
            slots: u32::from(env.slots),
        })
    }
}
