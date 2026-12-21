use tixology::execution_capabilities::WorkerSelection;
use tixology_agent_host::{
    Budget,
    placement::{
        Affinity, ClaimOutcome, ClaimReceipt, ClaimRequest, LiveView, Placement, ReadyView,
    },
};

use crate::{
    Binding, Broker, Candidate, ClaimPin, DurableAuthority, Error, Identity, IdentityMode, Pickup,
    Pool, Result, Status, Ticket, hex_id, operation_id,
    store::{Lease, MAX_NAMED, MAX_QUEUE, Phase, Start, State, valid_candidate},
    token_hash,
};

impl<A: DurableAuthority> Pool<A> {
    pub fn status(&self, now: u64) -> Result<Status> {
        self.clock(now)?;
        let state = &self.snapshot.state;
        let mut status = Status {
            waiting: state
                .queue
                .iter()
                .filter(|ticket| ticket.candidate.expires_ms > now)
                .count(),
            ..Status::default()
        };
        for slot in state.slots.iter().filter(|slot| slot.installed) {
            status.installed += 1;
            match slot.custody.as_ref().map(|lease| lease.phase) {
                Some(Phase::Busy) => status.busy += 1,
                Some(Phase::Pending | Phase::Held) => status.held += 1,
                None if slot.ready_ms > now => status.cooling += 1,
                None => status.idle += 1,
            }
        }
        Ok(status)
    }

    /// Set logical installed capacity. A reserved slot cannot be removed.
    /// Reinstalling a slot retains its cooldown and pickup history.
    pub fn scale(&mut self, target: u16, now: u64) -> Result<()> {
        self.clock(now)?;
        let state = &mut self.snapshot.state;
        if !(state.policy.min_slots..=state.policy.max_slots).contains(&target) {
            return Err(Error::Invalid);
        }
        let installed = state.slots.iter().filter(|slot| slot.installed).count() as u16;
        if installed == target {
            return Ok(());
        }
        if target > installed {
            for slot in state
                .slots
                .iter_mut()
                .filter(|slot| !slot.installed)
                .take(usize::from(target - installed))
            {
                slot.installed = true;
            }
        } else {
            let held = state
                .slots
                .iter()
                .filter(|slot| slot.custody.is_some())
                .count();
            if usize::from(target) < held {
                return Err(Error::Capacity);
            }
            for slot in state
                .slots
                .iter_mut()
                .rev()
                .filter(|slot| slot.installed && slot.custody.is_none())
                .take(usize::from(installed - target))
            {
                slot.installed = false;
            }
        }
        self.persist(now)
    }

    /// Enroll a durable logical individual independently of any slot or process.
    pub fn register_named(&mut self, name: &str, now: u64) -> Result<()> {
        self.clock(now)?;
        let names = &mut self.snapshot.state.names;
        if !crate::token(name) {
            return Err(Error::Invalid);
        }
        if names.contains(name) {
            return Ok(());
        }
        if names.len() == MAX_NAMED {
            return Err(Error::Capacity);
        }
        names.insert(name.into());
        self.persist(now)
    }

    /// Enqueue operator-approved assignment intent and allocate its exact
    /// operation ID before a session signer is attested by the broker.
    pub fn enqueue(&mut self, candidate: Candidate, now: u64) -> Result<Ticket> {
        self.clock(now)?;
        let state = &mut self.snapshot.state;
        if !valid_candidate(&candidate, state) || candidate.expires_ms <= now {
            return Err(Error::Invalid);
        }
        if state.queue.iter().any(|ticket| {
            ticket.candidate.task == candidate.task && ticket.candidate.expires_ms > now
        }) || state
            .slots
            .iter()
            .filter_map(|slot| slot.custody.as_ref())
            .any(|lease| lease.binding.task == candidate.task)
        {
            return Err(Error::Invalid);
        }
        state
            .queue
            .retain(|ticket| ticket.candidate.expires_ms > now);
        if state.queue.len() >= MAX_QUEUE {
            return Err(Error::Capacity);
        }
        let serial = state.serial.checked_add(1).ok_or(Error::Capacity)?;
        let operation_id = operation_id(state, serial, &candidate.task)?;
        state.serial = serial;
        let ticket = Ticket {
            serial,
            operation_id,
            candidate,
        };
        state.queue.push_back(ticket.clone());
        self.persist(now)?;
        Ok(ticket)
    }

    /// Cancel an undispatched ticket. Pending, busy and held leases remain
    /// in custody until independently reconciled and positively released.
    pub fn cancel(&mut self, ticket: &Ticket, now: u64) -> Result<()> {
        self.clock(now)?;
        let queue = &mut self.snapshot.state.queue;
        let index = queue
            .iter()
            .position(|queued| queued == ticket)
            .ok_or(Error::Invalid)?;
        queue.remove(index);
        self.persist(now)
    }

    /// Admit and persist custody before dispatching the exact claim. The
    /// broker verifies its own transport identity and claim-session attestation.
    pub fn pickup(
        &mut self,
        ticket: &Ticket,
        placement: &Placement<'_>,
        view: &ReadyView<'_>,
        broker: &mut impl Broker,
    ) -> Result<Pickup> {
        if self.snapshot.state.migration.is_some() {
            return Err(Error::Held);
        }
        self.pickup_with_preflight(ticket, placement, view, broker, |_, _| Ok(()))
    }

    /// Check local environment capacity after queue and host eligibility, and
    /// before a registry admission or broker claim. The check is advisory.
    pub fn pickup_with_preflight(
        &mut self,
        ticket: &Ticket,
        placement: &Placement<'_>,
        view: &ReadyView<'_>,
        broker: &mut impl Broker,
        preflight: impl FnOnce(&str, u64) -> Result<()>,
    ) -> Result<Pickup> {
        if self.snapshot.state.migration.is_some() {
            return Err(Error::Held);
        }
        self.pickup_inner(ticket, placement, view, broker, preflight)
    }

    pub(crate) fn pickup_reserved(
        &mut self,
        ticket: &Ticket,
        placement: &Placement<'_>,
        view: &ReadyView<'_>,
        broker: &mut impl Broker,
    ) -> Result<Pickup> {
        self.pickup_inner(ticket, placement, view, broker, |_, _| Ok(()))
    }

    fn pickup_inner(
        &mut self,
        ticket: &Ticket,
        placement: &Placement<'_>,
        view: &ReadyView<'_>,
        broker: &mut impl Broker,
        preflight: impl FnOnce(&str, u64) -> Result<()>,
    ) -> Result<Pickup> {
        let state = &self.snapshot.state;
        let policy = &state.policy;
        let host = policy.host.clone();
        let initial = broker.live(&host);
        self.clock(initial.now_ms)?;
        let model = policy
            .models
            .get(&ticket.candidate.model)
            .ok_or(Error::Invalid)?;
        if view.host != host
            || view.project != policy.project
            || view.task != ticket.candidate.task
            || view.exact.operation_id != ticket.operation_id
            || model.runtime != placement.requirement.runtime
            || !state.queue.iter().any(|queued| queued == ticket)
            || ticket.candidate.expires_ms <= initial.now_ms
        {
            return Err(Error::Invalid);
        }
        if !runnable(state, ticket, initial.now_ms) {
            return Err(Error::Capacity);
        }
        if state
            .queue
            .iter()
            .find(|candidate| runnable(state, candidate, initial.now_ms))
            != Some(ticket)
        {
            return Err(Error::Fairness);
        }
        let index = state
            .slots
            .iter()
            .enumerate()
            .filter(|(_, slot)| {
                slot.installed && slot.custody.is_none() && slot.ready_ms <= initial.now_ms
            })
            .min_by_key(|(index, slot)| (slot.last_serial, *index))
            .map(|(index, _)| index)
            .ok_or(Error::Capacity)?;
        if state
            .slots
            .iter()
            .filter_map(|slot| slot.custody.as_ref())
            .any(|lease| {
                lease.binding.exact.signer == view.exact.signer
                    || lease.binding.exact.grant == view.exact.grant
            })
        {
            return Err(Error::Invalid);
        }
        placement
            .assess(&self.registry, view, initial)
            .map_err(|_| Error::Placement)?;
        preflight(&host, initial.now_ms)?;
        let mut requirement = placement.requirement.clone();
        if matches!(placement.affinity, Affinity::Dedicated(_)) {
            requirement.budget = self
                .registry
                .host(&host)
                .ok_or(Error::Registry)?
                .spec()
                .maximum;
        }
        let request = ClaimRequest {
            task: ticket.candidate.task.clone(),
            lease_seconds: placement.lease_seconds,
            exact: view.exact.clone(),
            worker_selection: WorkerSelection {
                policy_revision: Some(view.policy_revision),
                capabilities: view.capabilities.clone(),
                ..WorkerSelection::default()
            },
        };
        let admission = self
            .registry
            .admit(&host, &ticket.operation_id, &requirement, initial.now_ms)
            .map_err(|_| Error::Registry)?;
        let slot = index as u16 + 1;
        let identity = match &ticket.candidate.identity {
            IdentityMode::Named(name) => Identity::Named(name.clone()),
            IdentityMode::Pooled => Identity::Pooled(slot),
            IdentityMode::Ephemeral => Identity::Ephemeral(ticket.operation_id.clone()),
        };
        let binding = Binding {
            project: policy.project.clone(),
            host: host.clone(),
            host_generation: view.host_generation,
            slot,
            work_id: ticket.operation_id.clone(),
            admission,
            task: request.task.clone(),
            model: ticket.candidate.model.clone(),
            identity,
            exact: request.exact.clone(),
            claim: None,
        };
        self.prepare_dispatch(
            index,
            ticket,
            binding,
            requirement.budget,
            &request,
            initial.now_ms,
        )?;

        let before = broker.live(&host);
        if !dispatch_current(&self.snapshot.state, ticket, view, before)
            || self.registry.available(&host, before.now_ms).is_err()
        {
            return self.hold(index, before.now_ms);
        }
        let ClaimOutcome::Accepted(receipt) = broker.claim(&request) else {
            let after = broker.live(&host);
            return self.hold(index, after.now_ms);
        };
        let after = broker.live(&host);
        let Some(pin) = claim_pin(&request, &receipt, before.now_ms, after.now_ms, true) else {
            return self.hold(index, after.now_ms);
        };
        let lease = self.snapshot.state.slots[index]
            .custody
            .as_mut()
            .ok_or(Error::Integrity)?;
        lease.binding.claim = Some(pin);
        lease.claim_token = Some(receipt.token.clone());
        lease.observed_at = after.now_ms;
        lease.phase = Phase::Held;
        if !dispatch_current(&self.snapshot.state, ticket, view, after)
            || self.registry.available(&host, after.now_ms).is_err()
        {
            return self.hold(index, after.now_ms);
        }
        self.persist(after.now_ms)?;
        let wake = broker.live(&host);
        let lease = self.snapshot.state.slots[index]
            .custody
            .as_ref()
            .ok_or(Error::Integrity)?;
        if !dispatch_current(&self.snapshot.state, ticket, view, wake)
            || self.registry.available(&host, wake.now_ms).is_err()
            || lease
                .binding
                .claim
                .as_ref()
                .is_none_or(|pin| pin.expires_ms <= wake.now_ms)
        {
            return self.hold(index, wake.now_ms);
        }
        let lease = self.snapshot.state.slots[index]
            .custody
            .as_mut()
            .ok_or(Error::Integrity)?;
        lease.phase = Phase::Busy;
        let binding = lease.binding.clone();
        self.persist(wake.now_ms)?;
        let ready = broker.live(&host);
        if !dispatch_current(&self.snapshot.state, ticket, view, ready)
            || self.registry.available(&host, ready.now_ms).is_err()
            || binding
                .claim
                .as_ref()
                .is_none_or(|pin| pin.expires_ms <= ready.now_ms)
        {
            return self.hold(index, ready.now_ms);
        }
        Ok(Pickup { binding, receipt })
    }

    fn prepare_dispatch(
        &mut self,
        index: usize,
        ticket: &Ticket,
        binding: Binding,
        budget: Budget,
        request: &ClaimRequest,
        now: u64,
    ) -> Result<()> {
        let state = &mut self.snapshot.state;
        state
            .queue
            .retain(|item| item != ticket && item.candidate.expires_ms > now);
        state
            .starts
            .retain(|start| now.saturating_sub(start.at) < state.policy.rate_window_ms);
        state.starts.push_back(Start {
            model: binding.model.clone(),
            at: now,
        });
        let slot = &mut state.slots[index];
        slot.last_serial = ticket.serial;
        slot.custody = Some(Lease {
            binding,
            budget,
            phase: Phase::Pending,
            reserved_at: now,
            observed_at: now,
            lease_seconds: request.lease_seconds,
            selection: request.worker_selection.clone(),
            claim_token: None,
        });
        self.persist(now)
    }

    fn hold<T>(&mut self, index: usize, now: u64) -> Result<T> {
        let state = &mut self.snapshot.state;
        let now = now.max(state.observed);
        let lease = state.slots[index]
            .custody
            .as_mut()
            .ok_or(Error::Integrity)?;
        lease.phase = Phase::Held;
        lease.observed_at = now;
        self.persist(now)?;
        Err(Error::Held)
    }
}

fn runnable(state: &State, ticket: &Ticket, now: u64) -> bool {
    if ticket.candidate.expires_ms <= now {
        return false;
    }
    let Some(model) = state.policy.models.get(&ticket.candidate.model) else {
        return false;
    };
    let mut starts = 0usize;
    let mut model_starts = 0usize;
    for start in state
        .starts
        .iter()
        .filter(|start| now.saturating_sub(start.at) < state.policy.rate_window_ms)
    {
        starts += 1;
        model_starts += usize::from(start.model == ticket.candidate.model);
    }
    if starts >= usize::from(state.policy.max_starts)
        || model_starts >= usize::from(model.max_starts)
    {
        return false;
    }
    let mut active = 0usize;
    for lease in state.slots.iter().filter_map(|slot| slot.custody.as_ref()) {
        active += usize::from(lease.binding.model == ticket.candidate.model);
        if matches!((&ticket.candidate.identity, &lease.binding.identity),
            (IdentityMode::Named(expected), Identity::Named(busy)) if expected == busy)
        {
            return false;
        }
    }
    active < usize::from(model.max_active)
}

fn dispatch_current(state: &State, ticket: &Ticket, view: &ReadyView<'_>, live: LiveView) -> bool {
    live.connected
        && !live.quarantined
        && live.now_ms >= state.observed
        && live.now_ms < ticket.candidate.expires_ms
        && live.now_ms < view.expires_ms
}

pub(crate) fn claim_pin(
    request: &ClaimRequest,
    receipt: &ClaimReceipt,
    lower: u64,
    now: u64,
    needs_live: bool,
) -> Option<ClaimPin> {
    let expires_ms = receipt.expires_at.checked_mul(1000)?;
    if now < lower
        || receipt.task.id != request.task
        || receipt.task.path != request.exact.path
        || receipt.claim_grant_id != request.exact.grant
        || !hex_id(&receipt.generation, 64)
        || request.exact.previous_generation.as_ref() == Some(&receipt.generation)
        || !hex_id(&receipt.token, 64)
        || receipt.claim_id != token_hash(&receipt.token)
        || expires_ms <= lower
        || (needs_live && expires_ms <= now)
        || expires_ms > now.saturating_add(u64::from(request.lease_seconds) * 1000)
    {
        return None;
    }
    Some(ClaimPin {
        generation: receipt.generation.clone(),
        id: receipt.claim_id.clone(),
        expires_ms,
    })
}
