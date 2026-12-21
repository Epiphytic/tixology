use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{
    EnvironmentCompatibility, EnvironmentLease, EnvironmentReservation, EnvironmentUse, Registry,
    reserve_record,
};
use crate::{Error, Ledger, Result, model::id};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementLimits {
    pub min_warm: u16,
    pub max_warm: u16,
    pub max_tasks: u32,
    pub max_age_ms: u64,
    pub max_idle_ms: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementResources {
    pub cpu_millis: u32,
    pub memory_mib: u32,
    pub disk_mib: u32,
}

impl PlacementResources {
    fn valid(self) -> bool {
        self.cpu_millis > 0 && self.memory_mib > 0 && self.disk_mib > 0
    }

    fn satisfies(self, need: Self) -> bool {
        self.cpu_millis >= need.cpu_millis
            && self.memory_mib >= need.memory_mib
            && self.disk_mib >= need.disk_mib
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementRequest {
    pub compatibility: EnvironmentCompatibility,
    pub mode: EnvironmentUse,
    pub resources: PlacementResources,
    pub assignment: String,
    pub assignment_generation: [u8; 32],
    pub queued_at_ms: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementProfile {
    pub host: String,
    pub mode: EnvironmentUse,
    /// Capacity of one slot. The reviewed runtime enforces this allocation.
    pub resources: PlacementResources,
    pub cost: u64,
    pub ready_ms: u64,
    pub cache_hit: bool,
    pub expires_at_ms: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvisionKind {
    NewContainer,
    PreparedVm,
    ColdVm,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementOffer {
    pub host: String,
    pub kind: ProvisionKind,
    pub compatibility: EnvironmentCompatibility,
    pub mode: EnvironmentUse,
    pub resources: PlacementResources,
    pub cost: u64,
    pub ready_ms: u64,
    pub cache_hit: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlacementReason {
    WarmIdle,
    ParallelSlot,
    NewContainer,
    PreparedVm,
    ColdVm,
    NoCompatibleCapacity,
    WarmLimit,
    Disabled,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PlacementChoice {
    Warm {
        host: String,
        environment: String,
        generation: [u8; 32],
        slot: u16,
        reason: PlacementReason,
    },
    Provision {
        offer: PlacementOffer,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementPlan {
    pub choice: Option<PlacementChoice>,
    pub reason: PlacementReason,
    pub queue_delay_ms: u64,
    pub cache_hit: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementObservation {
    pub reason: PlacementReason,
    pub queue_delay_ms: u64,
    pub cache_hit: bool,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementStatus {
    pub warm: u16,
    pub idle: u16,
    pub busy_slots: u32,
    pub free_slots: u32,
    pub cleanup_pending: u32,
    pub draining: u16,
    pub below_min: u16,
    pub last: Option<PlacementObservation>,
    pub cache_hits: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecycleReason {
    Expired,
    AgeLimit,
    TaskLimit,
    IdleLimit,
    Scale,
    Incompatible,
    ConsumedVm,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementDrain {
    pub environment: String,
    pub generation: [u8; 32],
    pub reason: RecycleReason,
    pub drained: bool,
}

#[derive(Default, Deserialize, Serialize)]
pub(super) struct State {
    limits: Option<PlacementLimits>,
    clock: u64,
    records: BTreeMap<String, Record>,
    last: Option<PlacementObservation>,
    cache_hits: u64,
}

#[derive(Deserialize, Serialize)]
struct Record {
    profile: PlacementProfile,
    created: u64,
    idle_since: Option<u64>,
    tasks: u32,
    drain: Option<RecycleReason>,
}

impl State {
    pub(super) fn is_unconfigured(&self) -> bool {
        self.limits.is_none()
    }

    pub(super) fn retain(&mut self, mut retain: impl FnMut(&str) -> bool) {
        self.records.retain(|id, _| retain(id));
    }

    pub(super) fn is_managed(&self, id: &str) -> bool {
        self.records.contains_key(id)
    }

    fn policy(&self, now: u64) -> Result<PlacementLimits> {
        if now == 0 || now < self.clock {
            return Err(Error::Invalid);
        }
        self.limits.ok_or(Error::State)
    }

    fn observe(&mut self, reason: PlacementReason, delay: u64, hit: bool) -> Result<()> {
        if hit {
            self.cache_hits = self.cache_hits.checked_add(1).ok_or(Error::Storage)?;
        }
        self.last = Some(PlacementObservation {
            reason,
            queue_delay_ms: delay,
            cache_hit: hit,
        });
        Ok(())
    }
}

fn busy_mask(data: &Registry, id: &str) -> Result<u64> {
    let mut occupied = 0;
    for receipt in &data.environment_receipts {
        if !receipt.released && receipt.lease.environment == id {
            occupied |= 1_u64
                .checked_shl(u32::from(receipt.lease.slot))
                .ok_or(Error::Storage)?;
        }
    }
    Ok(occupied)
}

fn quarantined(data: &Registry, id: &str) -> bool {
    data.environment_receipts.iter().any(|receipt| {
        !receipt.released
            && receipt.lease.environment == id
            && receipt
                .cleanup
                .as_ref()
                .is_some_and(|custody| custody.abandoning.is_some())
    })
}

impl Record {
    fn hard_limit(&self, limits: PlacementLimits, now: u64) -> Option<RecycleReason> {
        if now >= self.profile.expires_at_ms {
            Some(RecycleReason::Expired)
        } else if now - self.created >= limits.max_age_ms {
            Some(RecycleReason::AgeLimit)
        } else if self.tasks >= limits.max_tasks {
            Some(RecycleReason::TaskLimit)
        } else {
            None
        }
    }
}

impl Registry {
    fn drain_reasons(
        &self,
        limits: PlacementLimits,
        now: u64,
    ) -> Result<BTreeMap<String, RecycleReason>> {
        let mut reasons = BTreeMap::new();
        let mut healthy = Vec::new();
        for (id, record) in &self.placement.records {
            let terminal = self
                .consumed_vms
                .contains(id)
                .then_some(RecycleReason::ConsumedVm);
            if let Some(reason) = record
                .drain
                .or(terminal)
                .or_else(|| record.hard_limit(limits, now))
            {
                reasons.insert(id.clone(), reason);
            } else if !quarantined(self, id) {
                healthy.push((
                    busy_mask(self, id)? != 0,
                    record.idle_since,
                    record.created,
                    id,
                ));
            }
        }
        healthy.sort_unstable();
        let mut staying = healthy.len();
        for (busy, idle_since, _, id) in healthy {
            let reason = if staying > usize::from(limits.max_warm) {
                Some(RecycleReason::Scale)
            } else if staying > usize::from(limits.min_warm)
                && !busy
                && idle_since.is_some_and(|idle| now - idle >= limits.max_idle_ms)
            {
                Some(RecycleReason::IdleLimit)
            } else {
                None
            };
            if let Some(reason) = reason {
                staying -= 1;
                reasons.insert(id.clone(), reason);
            }
        }
        Ok(reasons)
    }

    fn warm_choice(
        &self,
        request: &PlacementRequest,
        limits: PlacementLimits,
        now: u64,
        host: Option<&str>,
    ) -> Result<Option<(PlacementChoice, bool)>> {
        if limits.max_warm == 0 {
            return Ok(None);
        }
        let excluded = self.drain_reasons(limits, now)?;
        let mut best = None;
        for (id, record) in &self.placement.records {
            let env = self.environments.get(id).ok_or(Error::Storage)?;
            if env.compatibility != request.compatibility
                || env.retired
                || record.profile.mode != request.mode
                || !record.profile.resources.satisfies(request.resources)
                || host.is_some_and(|host| host != record.profile.host)
                || excluded.contains_key(id)
                || quarantined(self, id)
                || self.consumed_vms.contains(id)
            {
                continue;
            }
            let occupied = busy_mask(self, id)?;
            let slot = (!occupied).trailing_zeros() as u16;
            if slot >= env.slots || (request.mode == EnvironmentUse::Process && occupied != 0) {
                continue;
            }
            let reason = if occupied == 0 {
                PlacementReason::WarmIdle
            } else {
                PlacementReason::ParallelSlot
            };
            let rank = (reason, record.profile.cost, record.profile.ready_ms, id);
            if best
                .as_ref()
                .is_none_or(|(previous, _, _)| rank < *previous)
            {
                best = Some((
                    rank,
                    PlacementChoice::Warm {
                        host: record.profile.host.clone(),
                        environment: id.clone(),
                        generation: env.generation,
                        slot,
                        reason,
                    },
                    record.profile.cache_hit,
                ));
            }
        }
        Ok(best.map(|(_, choice, hit)| (choice, hit)))
    }
}

impl Ledger {
    /// Warm limits are durable. Setting the maximum to zero closes admission
    /// immediately. Reconciliation marks existing capacity for clean drain.
    pub fn configure_placement(&mut self, limits: PlacementLimits, now: u64) -> Result<()> {
        if limits.min_warm > limits.max_warm
            || usize::from(limits.max_warm) > super::MAX_ENVIRONMENTS
            || limits.max_tasks == 0
            || limits.max_age_ms == 0
            || limits.max_idle_ms == 0
            || now == 0
        {
            return Err(Error::Invalid);
        }
        self.mutate_environments(|_, data, _| {
            if now < data.placement.clock {
                return Err(Error::Invalid);
            }
            data.placement.limits = Some(limits);
            data.placement.clock = now;
            Ok(())
        })
    }

    /// Enroll verified, unused physical capacity under the placement policy.
    pub fn enroll_placement_environment(
        &mut self,
        id: &str,
        generation: [u8; 32],
        profile: PlacementProfile,
        now: u64,
    ) -> Result<()> {
        if !super::id(&profile.host)
            || !profile.resources.valid()
            || profile.mode == EnvironmentUse::Legacy
            || profile.expires_at_ms <= now
        {
            return Err(Error::Invalid);
        }
        self.mutate_environments(|_, data, _| {
            let limits = data.placement.policy(now)?;
            let environment = data
                .environments
                .get(id)
                .filter(|env| env.generation == generation)
                .ok_or(Error::State)?;
            if let Some(existing) = data.placement.records.get(id) {
                return if existing.profile == profile {
                    Ok(())
                } else {
                    Err(Error::State)
                };
            }
            if limits.max_warm as usize <= data.placement.records.len() {
                return Err(Error::Capacity);
            }
            if !data.unused.contains(id)
                || (matches!(profile.mode, EnvironmentUse::Process | EnvironmentUse::Vm)
                    && environment.slots != 1)
            {
                return Err(Error::State);
            }
            data.placement.records.insert(
                id.into(),
                Record {
                    profile,
                    created: now,
                    idle_since: Some(now),
                    tasks: 0,
                    drain: None,
                },
            );
            data.placement.clock = now;
            Ok(())
        })
    }

    /// Read a placement preview. Only the exact final provider reservation
    /// authorizes use of a warm slot. Provision offers grant no allocation.
    pub fn plan_placement(
        &self,
        request: &PlacementRequest,
        offers: &[PlacementOffer],
        now: u64,
    ) -> Result<PlacementPlan> {
        self.plan_placement_filtered(request, offers, now, None)
    }

    /// Constrain preview to the pool's enrolled host before comparing ranks.
    pub fn plan_placement_on_host(
        &self,
        request: &PlacementRequest,
        offers: &[PlacementOffer],
        now: u64,
        host: &str,
    ) -> Result<PlacementPlan> {
        if !id(host) {
            return Err(Error::Invalid);
        }
        self.plan_placement_filtered(request, offers, now, Some(host))
    }

    fn plan_placement_filtered(
        &self,
        request: &PlacementRequest,
        offers: &[PlacementOffer],
        now: u64,
        host: Option<&str>,
    ) -> Result<PlacementPlan> {
        if request.compatibility.project != self.policy.project
            || request.mode == EnvironmentUse::Legacy
            || !request.resources.valid()
            || request.queued_at_ms > now
            || offers.len() > 1024
        {
            return Err(Error::Invalid);
        }
        let data = self.read_environments()?;
        let limits = data.placement.policy(now)?;
        let result = |choice, reason, cache_hit| PlacementPlan {
            choice,
            reason,
            cache_hit,
            queue_delay_ms: now - request.queued_at_ms,
        };
        if limits.max_warm == 0 {
            return Ok(result(None, PlacementReason::Disabled, false));
        }
        if let Some((choice @ PlacementChoice::Warm { reason, .. }, hit)) =
            data.warm_choice(request, limits, now, host)?
        {
            return Ok(result(Some(choice), reason, hit));
        }
        if usize::from(limits.max_warm) <= data.placement.records.len() {
            return Ok(result(None, PlacementReason::WarmLimit, false));
        }
        let best = offers
            .iter()
            .filter(|offer| {
                id(&offer.host)
                    && host.is_none_or(|host| host == offer.host)
                    && offer.compatibility == request.compatibility
                    && offer.mode == request.mode
                    && offer.resources.satisfies(request.resources)
                    && !(request.mode == EnvironmentUse::Vm
                        && offer.kind == ProvisionKind::NewContainer)
            })
            .min_by_key(|offer| (offer.kind, offer.cost, offer.ready_ms, &offer.host));
        Ok(match best {
            Some(offer) => {
                let reason = match offer.kind {
                    ProvisionKind::NewContainer => PlacementReason::NewContainer,
                    ProvisionKind::PreparedVm => PlacementReason::PreparedVm,
                    ProvisionKind::ColdVm => PlacementReason::ColdVm,
                };
                result(
                    Some(PlacementChoice::Provision {
                        offer: offer.clone(),
                    }),
                    reason,
                    offer.cache_hit,
                )
            }
            None => result(None, PlacementReason::NoCompatibleCapacity, false),
        })
    }

    pub fn reserve_placement(
        &mut self,
        request: &PlacementRequest,
        choice: &PlacementChoice,
        now: u64,
    ) -> Result<EnvironmentLease> {
        let PlacementChoice::Warm {
            environment,
            generation,
            slot,
            reason,
            host,
        } = choice
        else {
            return Err(Error::Invalid);
        };
        self.mutate_environments(|policy, data, tx| {
            if request.compatibility.project != policy.project
                || !request.resources.valid()
                || request.queued_at_ms > now
            {
                return Err(Error::Invalid);
            }
            let limits = data.placement.policy(now)?;
            if let Some(existing) = data.environment_receipts.iter().find(|receipt| {
                receipt.lease.assignment == request.assignment
                    && receipt.lease.assignment_generation == request.assignment_generation
            }) {
                let lease = &existing.lease;
                let actual = data.environments.get(environment).ok_or(Error::State)?;
                let enrolled = data
                    .placement
                    .records
                    .get(environment)
                    .ok_or(Error::State)?;
                if lease.environment != *environment
                    || lease.environment_generation != *generation
                    || lease.slot != *slot
                    || existing.mode != request.mode
                    || actual.compatibility != request.compatibility
                    || enrolled.profile.host != *host
                    || !enrolled.profile.resources.satisfies(request.resources)
                {
                    return Err(Error::State);
                }
                return Ok(lease.clone());
            }
            let (live, cache_hit) = data
                .warm_choice(request, limits, now, Some(host))?
                .ok_or(Error::Capacity)?;
            if live != *choice {
                return Err(Error::State);
            }
            let lease = reserve_record(
                data,
                tx,
                &EnvironmentReservation {
                    environment: environment.clone(),
                    environment_generation: *generation,
                    compatibility: request.compatibility.clone(),
                    assignment: request.assignment.clone(),
                    assignment_generation: request.assignment_generation,
                },
                request.mode,
            )?;
            if lease.slot != *slot {
                return Err(Error::State);
            }
            let record = data
                .placement
                .records
                .get_mut(environment)
                .ok_or(Error::Storage)?;
            record.tasks = record.tasks.checked_add(1).ok_or(Error::Storage)?;
            record.idle_since = None;
            data.placement
                .observe(*reason, now - request.queued_at_ms, cache_hit)?;
            data.placement.clock = now;
            Ok(lease)
        })
    }

    /// Mark an exact incompatible generation for clean drain. A caller
    /// supplies the current reviewed fingerprint for this scope.
    pub fn drain_incompatible_placement(
        &mut self,
        id: &str,
        generation: [u8; 32],
        expected: &EnvironmentCompatibility,
        now: u64,
    ) -> Result<bool> {
        self.mutate_environments(|_, data, _| {
            data.placement.policy(now)?;
            let env = data
                .environments
                .get(id)
                .filter(|env| env.generation == generation)
                .ok_or(Error::State)?;
            if env.compatibility.project != expected.project
                || env.compatibility.trust_domain != expected.trust_domain
            {
                return Err(Error::Authority);
            }
            if env.compatibility == *expected {
                return Ok(false);
            }
            data.placement
                .records
                .get_mut(id)
                .ok_or(Error::State)?
                .drain
                .get_or_insert(RecycleReason::Incompatible);
            data.placement.clock = now;
            Ok(true)
        })
    }

    /// Observe idle capacity and return durable drain work. A verified
    /// terminal host observation is still required before retirement.
    pub fn reconcile_placement(&mut self, now: u64) -> Result<Vec<PlacementDrain>> {
        self.mutate_environments(|_, data, _| {
            let limits = data.placement.policy(now)?;
            let observed = data
                .placement
                .records
                .keys()
                .map(|id| Ok((id.clone(), busy_mask(data, id)? == 0)))
                .collect::<Result<BTreeMap<_, _>>>()?;
            for (id, drained) in &observed {
                let record = data.placement.records.get_mut(id).ok_or(Error::Storage)?;
                if *drained {
                    record.idle_since.get_or_insert(now);
                } else {
                    record.idle_since = None;
                }
            }
            let mut result = Vec::new();
            for (id, reason) in data.drain_reasons(limits, now)? {
                let generation = data.environments.get(&id).ok_or(Error::Storage)?.generation;
                data.placement
                    .records
                    .get_mut(&id)
                    .ok_or(Error::Storage)?
                    .drain = Some(reason);
                result.push(PlacementDrain {
                    drained: observed[&id],
                    environment: id,
                    generation,
                    reason,
                });
            }
            data.placement.clock = now;
            Ok(result)
        })
    }

    /// The verifier checks disposal or authoritative absence of the exact
    /// drained runtime. A failed check leaves the generation fenced.
    pub fn finish_placement_retirement(
        &mut self,
        id: &str,
        generation: [u8; 32],
        now: u64,
        verify_disposed: impl FnOnce() -> bool,
    ) -> Result<()> {
        let data = self.read_environments()?;
        data.placement.policy(now)?;
        if !data.environments.contains_key(id) {
            return self.mutate_environments(|_, _, tx| {
                if super::retired_generation(tx, id)?.as_deref() == Some(generation.as_slice()) {
                    Ok(())
                } else {
                    Err(Error::State)
                }
            });
        }
        if data
            .environments
            .get(id)
            .is_none_or(|env| env.generation != generation)
            || data
                .placement
                .records
                .get(id)
                .is_none_or(|record| record.drain.is_none())
            || busy_mask(&data, id)? != 0
        {
            return Err(Error::State);
        }
        if !verify_disposed() {
            return Err(Error::Unknown);
        }
        self.mutate_environments(|_, data, _| {
            data.placement.policy(now)?;
            if data
                .placement
                .records
                .get(id)
                .is_none_or(|record| record.drain.is_none())
                || busy_mask(data, id)? != 0
            {
                return Err(Error::State);
            }
            let env = data
                .environments
                .get_mut(id)
                .filter(|env| env.generation == generation)
                .ok_or(Error::State)?;
            env.retired = true;
            data.placement.clock = now;
            Ok(())
        })
    }

    /// Read status without registering or mutating managed capacity.
    pub fn placement_status(&self, now: u64) -> Result<PlacementStatus> {
        let data = self.read_environments()?;
        let limits = data.placement.policy(now)?;
        let mut status = PlacementStatus {
            last: data.placement.last,
            cache_hits: data.placement.cache_hits,
            ..PlacementStatus::default()
        };
        let drains = data.drain_reasons(limits, now)?;
        for id in data.placement.records.keys() {
            let env = data.environments.get(id).ok_or(Error::Storage)?;
            let busy = busy_mask(&data, id)?.count_ones();
            status.busy_slots += busy;
            status.cleanup_pending += data
                .environment_receipts
                .iter()
                .filter(|receipt| {
                    !receipt.released
                        && receipt.lease.environment == *id
                        && receipt
                            .cleanup
                            .as_ref()
                            .is_some_and(|custody| custody.started)
                })
                .count() as u32;
            if drains.contains_key(id) || quarantined(&data, id) {
                status.draining += 1;
            } else if !data.consumed_vms.contains(id) {
                status.warm += 1;
                status.idle += u16::from(busy == 0);
                status.free_slots += u32::from(env.slots)
                    .checked_sub(busy)
                    .ok_or(Error::Storage)?;
            }
        }
        status.below_min = limits.min_warm.saturating_sub(status.warm);
        Ok(status)
    }
}
