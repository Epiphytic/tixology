use crate::{
    inspection::target,
    model::digest,
    store::{Data, authorize, row_room, validate_demand},
    *,
};

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
enum Idle {
    Static(String),
    Managed(String),
}

fn active(row: &Allocation) -> bool {
    row.phase != Phase::Absent
}

fn idle(policy: &Policy, data: &Data, demand: &Demand, now: u64) -> Vec<(Idle, String)> {
    let mut hosts = Vec::new();
    let occupied = |host: &str| {
        data.rows
            .values()
            .any(|row| active(row) && row.reused_host.as_deref() == Some(host))
    };
    for host in &policy.statics {
        if host.units >= demand.units
            && demand.capabilities.is_subset(&host.capabilities)
            && !occupied(&format!("static:{}", host.host))
        {
            hosts.push((Idle::Static(host.host.clone()), host.provider.clone()));
        }
    }
    for (shortage, row) in &data.rows {
        if row.phase == Phase::Ready
            && !row.cancelled
            && row.units >= demand.units
            && row.enrollment_expires.is_some_and(|expires| expires > now)
            && demand.capabilities.is_subset(&row.demand.capabilities)
            && !occupied(&format!("managed:{shortage}"))
        {
            hosts.push((Idle::Managed(shortage.clone()), row.fence.provider.clone()));
        }
    }
    hosts.sort();
    hosts
}

fn room(
    data: &Data,
    provider: &str,
    spec: &Provider,
    excluding: Option<&str>,
    units: u32,
) -> Result<()> {
    let mut count = 1;
    let mut budget = spec
        .unit_cost
        .checked_mul(units.into())
        .ok_or(Error::Capacity)?;
    for (shortage, row) in &data.rows {
        if row.fence.provider != provider
            || row.reused_host.is_some()
            || !active(row)
            || excluding == Some(shortage)
        {
            continue;
        }
        count += 1;
        budget = budget
            .checked_add(
                spec.unit_cost
                    .checked_mul(row.units.into())
                    .ok_or(Error::Capacity)?,
            )
            .ok_or(Error::Capacity)?;
    }
    if count > spec.max_concurrency || budget > spec.max_cost {
        return Err(Error::Capacity);
    }
    Ok(())
}

pub(crate) fn eligible(policy: &Policy, data: &Data, demand: &Demand, now: u64) -> Vec<String> {
    if let Some(row) = data.rows.get(&demand.shortage) {
        return if row.demand == *demand && active(row) && !row.cancelled {
            vec![row.fence.provider.clone()]
        } else {
            vec![]
        };
    }
    if let Some((_, provider)) = idle(policy, data, demand, now).into_iter().next() {
        return vec![provider];
    }
    let mut result = Vec::new();
    for (name, spec) in &policy.providers {
        if spec.kind == Kind::Managed
            && spec.features.contains(&Feature::Create)
            && demand.capabilities.is_subset(&spec.capabilities)
            && room(data, name, spec, None, demand.units).is_ok()
            && !result.contains(name)
        {
            result.push(name.clone());
        }
    }
    result
}

enum Reservation<'a> {
    Automatic,
    Cold,
    Warm(&'a Fence),
}

impl Ledger {
    /// Read the current capacity available to a fresh allocation.
    pub fn cold_ready(&self, provider: &str, units: u32, now: u64) -> Result<bool> {
        let data = self.read_at(now)?;
        Ok(self.policy.providers.get(provider).is_some_and(|spec| {
            spec.kind == Kind::Managed
                && spec.features.contains(&Feature::Create)
                && room(&data, provider, spec, None, units).is_ok()
        }))
    }

    /// Read the same ready-owner eligibility used by an exact warm reservation.
    pub fn warm_ready(&self, host: &Fence, resource: &str, now: u64) -> Result<bool> {
        let data = self.read_at(now)?;
        let Some(row) = data.rows.get(&host.shortage) else {
            return Ok(false);
        };
        Ok(row.fence == *host
            && row
                .resource
                .as_ref()
                .is_some_and(|item| item.id == resource)
            && idle(&self.policy, &data, &row.demand, now)
                .iter()
                .any(|(slot, provider)| {
                    *slot == Idle::Managed(host.shortage.clone()) && provider == &host.provider
                }))
    }

    /// Reserve exactly one project shortage. The transaction chooses eligible
    /// idle capacity and also fences competing controllers before any effect.
    pub fn reserve(&mut self, auth: &Authorization, now: u64) -> Result<Allocation> {
        self.reserve_with_mode(auth, now, Reservation::Automatic)
    }

    /// Reserve fresh capacity regardless of compatible idle allocations.
    pub fn reserve_cold(&mut self, auth: &Authorization, now: u64) -> Result<Allocation> {
        self.reserve_with_mode(auth, now, Reservation::Cold)
    }

    /// Reuse only the exact, currently idle managed owner. Never provisions.
    pub fn reserve_warm(
        &mut self,
        auth: &Authorization,
        now: u64,
        host: &Fence,
    ) -> Result<Allocation> {
        self.reserve_with_mode(auth, now, Reservation::Warm(host))
    }

    fn reserve_with_mode(
        &mut self,
        auth: &Authorization,
        now: u64,
        mode: Reservation<'_>,
    ) -> Result<Allocation> {
        let Action::Reserve(demand) = &auth.intent.action else {
            return Err(Error::Invalid);
        };
        validate_demand(demand)?;
        if auth.intent.shortage != demand.shortage {
            return Err(Error::Invalid);
        }
        self.mutate(|policy, data| {
            authorize(policy, data, auth, now)?;
            let warm_host = match mode {
                Reservation::Warm(host) => {
                    let owner = data.rows.get(&host.shortage).ok_or(Error::Capacity)?;
                    if owner.fence != *host
                        || host.provider != auth.intent.provider
                        || host.host_key != demand.host_key
                    {
                        return Err(Error::Authority);
                    }
                    Some(format!("managed:{}", host.shortage))
                }
                _ => None,
            };
            if let Some(existing) = data.rows.get(&demand.shortage) {
                if existing.demand != *demand
                    || existing.fence.provider != auth.intent.provider
                    || !active(existing)
                    || existing.cancelled
                    || match mode {
                        Reservation::Automatic => false,
                        Reservation::Cold => existing.reused_host.is_some(),
                        Reservation::Warm(_) => existing.reused_host != warm_host,
                    }
                {
                    return Err(Error::State);
                }
                return Ok(existing.clone());
            }
            row_room(data)?;
            let provider = &auth.intent.provider;
            let existing = match mode {
                Reservation::Automatic => idle(policy, data, demand, now).into_iter().next(),
                Reservation::Cold => None,
                Reservation::Warm(host) => Some(
                    idle(policy, data, demand, now)
                        .into_iter()
                        .find(|(candidate, _)| *candidate == Idle::Managed(host.shortage.clone()))
                        .ok_or(Error::Capacity)?,
                ),
            };
            let (phase, reused_host) = match existing {
                Some((host, selected)) if selected == *provider => {
                    let host = match host {
                        Idle::Static(host) => format!("static:{host}"),
                        Idle::Managed(shortage) => format!("managed:{shortage}"),
                    };
                    (Phase::InUse, Some(host))
                }
                Some(_) => return Err(Error::State),
                None => {
                    let spec = &policy.providers[provider];
                    if spec.kind != Kind::Managed
                        || !spec.features.contains(&Feature::Create)
                        || !demand.capabilities.is_subset(&spec.capabilities)
                    {
                        return Err(Error::Capacity);
                    }
                    room(data, provider, spec, None, demand.units)?;
                    (Phase::Reserved, None)
                }
            };
            let row = Allocation {
                fence: Fence {
                    project: policy.project.clone(),
                    provider: provider.clone(),
                    generation: policy.generation,
                    shortage: demand.shortage.clone(),
                    host_key: demand.host_key.clone(),
                    definition: policy.providers[provider].definition,
                    token: digest(
                        b"tixology/agent-provider/ownership/v1\0",
                        &(
                            &data.incarnation,
                            &policy.project,
                            provider,
                            policy.generation,
                            demand,
                        ),
                    )?,
                },
                demand: demand.clone(),
                units: demand.units,
                phase,
                resource: None,
                reused_host,
                cancelled: false,
                pending: None,
                probe: None,
                enrollment_expires: None,
                provider_expires: None,
            };
            data.rows.insert(demand.shortage.clone(), row.clone());
            Ok(row)
        })
    }

    /// Dispatch once after committing the intent. Errors and process death
    /// leave the operation pending and fully charged for reconciliation.
    pub fn provision(
        &mut self,
        auth: &Authorization,
        now: u64,
        adapter: &mut impl Adapter,
    ) -> Result<Allocation> {
        if adapter.provider() != auth.intent.provider
            || self
                .discover()
                .get(adapter.provider())
                .is_none_or(|spec| spec.definition != adapter.definition())
        {
            return Err(Error::Authority);
        }
        let request = self.mutate(|policy, data| {
            authorize(policy, data, auth, now)?;
            let row = scoped_row(data, &auth.intent)?;
            if row.reused_host.is_some()
                || row.pending.is_some()
                || (row.cancelled && auth.intent.action != Action::Destroy)
            {
                return Err(Error::State);
            }
            let spec = &policy.providers[&row.fence.provider];
            let (feature, phase, effect, charge) = match (&auth.intent.action, row.phase) {
                (Action::Create, Phase::Reserved) => (
                    Feature::Create,
                    Phase::Creating,
                    Effect::Create { units: row.units },
                    row.units,
                ),
                (Action::Resize { units }, Phase::Drained) if *units > 0 => {
                    let charge = row.units.max(*units);
                    room(
                        data,
                        &row.fence.provider,
                        spec,
                        Some(&auth.intent.shortage),
                        charge,
                    )?;
                    (
                        Feature::Resize,
                        Phase::Resizing,
                        Effect::Resize { units: *units },
                        charge,
                    )
                }
                (Action::Destroy, Phase::Drained) => (
                    Feature::Destroy,
                    Phase::Destroying,
                    Effect::Destroy,
                    row.units,
                ),
                _ => return Err(Error::State),
            };
            if spec.kind != Kind::Managed
                || !spec.features.contains(&feature)
                || (feature != Feature::Create && row.resource.is_none())
                || leased(data, row)
            {
                return Err(Error::State);
            }
            let operation = operation_key(auth)?;
            let request = EffectRequest {
                fence: row.fence.clone(),
                resource: row.resource.clone(),
                operation: operation.clone(),
                now_ms: now,
                timeout: call_budget(auth, now),
                effect: effect.clone(),
                inspection: None,
            };
            if !adapter.accepts(&request) {
                return Err(Error::Invalid);
            }
            let row = scoped_row_mut(data, &auth.intent)?;
            row.phase = phase;
            if matches!(effect, Effect::Create { .. }) {
                row.provider_expires = adapter.resource_expiry();
            }
            row.pending = Some((operation, effect));
            row.units = charge;
            Ok(request)
        })?;
        let started = std::time::Instant::now();
        let observation = adapter
            .apply(&request)
            .filter(|_| started.elapsed() < request.timeout)
            .ok_or(Error::Unknown)?;
        self.observe_result(&request, observation)
    }

    /// Reconcile from the connector's authoritative observation. Never calls
    /// apply, even when the original create response was lost.
    pub fn reconcile(
        &mut self,
        auth: &Authorization,
        now: u64,
        adapter: &mut impl Adapter,
    ) -> Result<Allocation> {
        if adapter.provider() != auth.intent.provider
            || self
                .discover()
                .get(adapter.provider())
                .is_none_or(|spec| spec.definition != adapter.definition())
        {
            return Err(Error::Authority);
        }
        if auth.intent.action != Action::Reconcile {
            return Err(Error::Invalid);
        }
        let request = self.mutate(|policy, data| {
            authorize(policy, data, auth, now)?;
            let row = scoped_row(data, &auth.intent)?;
            if let Some((operation, effect)) = &row.pending {
                return Ok(EffectRequest {
                    fence: row.fence.clone(),
                    resource: row.resource.clone(),
                    operation: operation.clone(),
                    now_ms: now,
                    timeout: call_budget(auth, now),
                    effect: effect.clone(),
                    inspection: None,
                });
            }
            if row.phase != Phase::Draining {
                return Err(Error::State);
            }
            let target = target(policy, data, row)?;
            let resource = target.native_resource();
            let inspection = Inspection {
                target,
                actor: auth.signed.request.actor.clone(),
                grant_digest: auth.signed.request.grant_digest,
            };
            let row = scoped_row_mut(data, &auth.intent)?;
            let operation = operation_key(auth)?;
            row.probe = Some(operation.clone());
            Ok(EffectRequest {
                fence: row.fence.clone(),
                resource: Some(resource),
                operation,
                now_ms: now,
                timeout: call_budget(auth, now),
                effect: Effect::Inspect,
                inspection: Some(inspection),
            })
        })?;
        let started = std::time::Instant::now();
        let observation = adapter
            .observe(&request)
            .filter(|_| started.elapsed() < request.timeout)
            .ok_or(Error::Unknown)?;
        self.observe_result(&request, observation)
    }

    pub fn enroll(
        &mut self,
        auth: &Authorization,
        now: u64,
        enrollment: &Enrollment,
        signed: &SignedRequest,
    ) -> Result<Allocation> {
        self.enroll_with_mode(auth, now, enrollment, signed, false)
    }

    /// Consume only the first enrollment of a newly created allocation.
    /// Existing renewals use `enroll` and retain their separate contract.
    pub fn enroll_initial(
        &mut self,
        auth: &Authorization,
        now: u64,
        enrollment: &Enrollment,
        signed: &SignedRequest,
    ) -> Result<Allocation> {
        self.enroll_with_mode(auth, now, enrollment, signed, true)
    }

    fn enroll_with_mode(
        &mut self,
        auth: &Authorization,
        now: u64,
        enrollment: &Enrollment,
        signed: &SignedRequest,
        initial_only: bool,
    ) -> Result<Allocation> {
        if auth.intent.action != Action::Enroll {
            return Err(Error::Invalid);
        }
        self.mutate(|policy, data| {
            authorize(policy, data, auth, now)?;
            let row = scoped_row_mut(data, &auth.intent)?;
            if (initial_only && (row.phase != Phase::Created || row.enrollment_expires.is_some()))
                || !matches!(
                    row.phase,
                    Phase::Created
                        | Phase::Enrolled
                        | Phase::InUse
                        | Phase::Ready
                        | Phase::Draining
                        | Phase::Drained
                )
                || row.reused_host.is_some()
                || row.pending.is_some()
                || row
                    .provider_expires
                    .is_some_and(|expires| enrollment.expires_at > expires)
                || row.cancelled
                || row
                    .enrollment_expires
                    .is_some_and(|prior| enrollment.expires_at <= prior)
                || row.fence != enrollment.fence
                || row.resource.as_ref().map(|r| &r.id) != Some(&enrollment.resource_id)
                || enrollment.capabilities != row.demand.capabilities
                || now >= enrollment.expires_at
                || enrollment.expires_at - now > 300_000
                || signed.request != enrollment.request()?
            {
                return Err(Error::Authority);
            }
            signed.verify().map_err(|_| Error::Authority)?;
            if row.phase == Phase::Created {
                row.phase = Phase::Enrolled;
            }
            row.enrollment_expires = Some(enrollment.expires_at);
            Ok(row.clone())
        })
    }

    /// Local lifecycle intents. Verified new resources remain acquired by their
    /// original shortage until explicit drain and release.
    pub fn lifecycle(&mut self, auth: &Authorization, now: u64) -> Result<Allocation> {
        self.mutate(|policy, data| {
            authorize(policy, data, auth, now)?;
            let row = scoped_row(data, &auth.intent)?;
            if leased(data, row) {
                return Err(Error::State);
            }
            let row = scoped_row_mut(data, &auth.intent)?;
            match (&auth.intent.action, row.phase) {
                (Action::Verify, Phase::Enrolled)
                    if !row.cancelled
                        && row.enrollment_expires.is_some_and(|expires| expires > now) =>
                {
                    row.phase = Phase::InUse;
                }
                (Action::Drain, Phase::Created | Phase::Enrolled | Phase::Ready | Phase::InUse) => {
                    row.phase = Phase::Draining;
                }
                (Action::Release, Phase::Drained) if row.reused_host.is_some() => {
                    row.phase = Phase::Absent
                }
                (Action::Release, Phase::Drained)
                    if !row.cancelled
                        && row.enrollment_expires.is_some_and(|expires| expires > now) =>
                {
                    row.phase = Phase::Ready;
                }
                (Action::Cancel, _) if active(row) && !row.cancelled => {
                    row.cancelled = true;
                    if row.phase == Phase::Reserved {
                        row.phase = Phase::Absent;
                        row.units = 0;
                    }
                }
                _ => return Err(Error::State),
            }
            Ok(row.clone())
        })
    }
}

fn leased(data: &Data, row: &Allocation) -> bool {
    let token = format!("managed:{}", row.fence.shortage);
    data.rows
        .values()
        .any(|other| active(other) && other.reused_host.as_deref() == Some(&token))
}

fn scoped_row<'a>(data: &'a Data, intent: &Intent) -> Result<&'a Allocation> {
    data.rows
        .get(&intent.shortage)
        .filter(|row| row.fence.provider == intent.provider)
        .ok_or(Error::State)
}

fn scoped_row_mut<'a>(data: &'a mut Data, intent: &Intent) -> Result<&'a mut Allocation> {
    data.rows
        .get_mut(&intent.shortage)
        .filter(|row| row.fence.provider == intent.provider)
        .ok_or(Error::State)
}

impl Authorization {
    /// Stable token for the signed operation, suitable for a correlated spend hold.
    pub fn operation_key(&self) -> Result<String> {
        operation_key(self)
    }
}

fn operation_key(auth: &Authorization) -> Result<String> {
    Ok(hex::encode(digest(
        b"tixology/agent-provider/operation/v1\0",
        &auth.signed.request,
    )?))
}

fn call_budget(auth: &Authorization, now: u64) -> std::time::Duration {
    std::time::Duration::from_millis((auth.intent.expires_at - now).min(5_000))
}
