use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};
use tixology::execution_capabilities::WorkerSelection;
use tixology_agent_host::{Budget, Checkpoint, Registry, Signed};

use crate::{
    Anchor, Binding, Candidate, DurableAuthority, Error, Identity, Policy, Result, Ticket, digest,
    files::Store, token,
};

pub(crate) const MAX_QUEUE: usize = 128;
pub(crate) const MAX_NAMED: usize = 256;
pub(crate) const MAX_RATE: u16 = 1024;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct State {
    pub(crate) policy: Policy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) migration: Option<crate::migration::SlotPin>,
    pub(crate) sequence: u64,
    pub(crate) observed: u64,
    pub(crate) nonce: String,
    pub(crate) serial: u64,
    pub(crate) slots: Vec<Slot>,
    pub(crate) names: BTreeSet<String>,
    pub(crate) queue: VecDeque<Ticket>,
    pub(crate) starts: VecDeque<Start>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Slot {
    pub(crate) installed: bool,
    pub(crate) ready_ms: u64,
    pub(crate) last_serial: u64,
    pub(crate) custody: Option<Lease>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Start {
    pub(crate) at: u64,
    pub(crate) model: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Lease {
    pub(crate) binding: Binding,
    pub(crate) budget: Budget,
    pub(crate) phase: Phase,
    pub(crate) reserved_at: u64,
    pub(crate) observed_at: u64,
    pub(crate) lease_seconds: u16,
    pub(crate) selection: WorkerSelection,
    pub(crate) claim_token: Option<String>,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Phase {
    Pending,
    Busy,
    Held,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Snapshot {
    pub(crate) schema: u8,
    pub(crate) state: State,
    pub(crate) checkpoint: Signed<Checkpoint>,
}

pub(crate) fn reopen(
    store: &mut Store,
    policy: &Policy,
    authority: &mut impl DurableAuthority,
    now: u64,
) -> Result<(Anchor, Snapshot, Registry)> {
    let current = authority.anchor()?.ok_or(Error::Integrity)?;
    let (mut snapshot, registry) = restore(store, policy, &current, now)?;
    if !store.at_candidate_pressure()? {
        return Ok((current, snapshot, registry));
    }

    // Retries must regenerate the same candidate from verified bytes. Keep
    // the timestamp, checkpoint, and custody intact until this CAS settles.
    snapshot.state.sequence = current.sequence.checked_add(1).ok_or(Error::Capacity)?;
    let (bytes, next) = encode(&snapshot)?;
    let staged = store.stage_recovery(&bytes, &next)?;
    if let Err(error) = authority.advance_anchor(Some(&current), &next) {
        let winner = authority.anchor()?.ok_or(Error::Integrity)?;
        if winner == current {
            return Err(error);
        }
        // With the local lock held, only outstanding contenders for this
        // successor can advance the anchor. Restore exactly the winner.
        if winner.sequence != next.sequence {
            return Err(Error::Integrity);
        }
        let (snapshot, registry) = restore(store, policy, &winner, now)?;
        return Ok((winner, snapshot, registry));
    }
    store.promote(&next, staged)?;
    store.prune(next.sequence)?;
    Ok((next, snapshot, registry))
}

fn restore(
    store: &mut Store,
    policy: &Policy,
    expected: &Anchor,
    now: u64,
) -> Result<(Snapshot, Registry)> {
    let (bytes, candidate) = match store.read()? {
        Some(bytes) if snapshot_digest(&bytes) == expected.snapshot_digest => (bytes, None),
        _ => {
            let (bytes, id) = store.read_candidate(expected)?.ok_or(Error::Integrity)?;
            if snapshot_digest(&bytes) != expected.snapshot_digest {
                return Err(Error::Integrity);
            }
            (bytes, Some(id))
        }
    };
    let snapshot: Snapshot = serde_json::from_slice(&bytes).map_err(|_| Error::Integrity)?;
    if snapshot.schema != 1
        || &snapshot.state.policy != policy
        || &anchor(&snapshot, &bytes)? != expected
    {
        return Err(Error::Integrity);
    }
    if now < snapshot.state.observed {
        return Err(Error::Clock);
    }
    let registry = verified_registry(policy, &snapshot.checkpoint, expected, now)?;
    check_state(&snapshot.state, &registry)?;
    if let Some(id) = candidate {
        store.promote(expected, id)?;
    }
    store.prune(expected.sequence)?;
    Ok((snapshot, registry))
}

pub(crate) fn encode(snapshot: &Snapshot) -> Result<(Vec<u8>, Anchor)> {
    let bytes = serde_json::to_vec(snapshot).map_err(|_| Error::Storage)?;
    let anchor = anchor(snapshot, &bytes)?;
    Ok((bytes, anchor))
}

pub(crate) fn snapshot_digest(bytes: &[u8]) -> [u8; 32] {
    digest(b"tixology/agent-pool/snapshot/v1\0", bytes)
}

pub(crate) fn anchor(snapshot: &Snapshot, bytes: &[u8]) -> Result<Anchor> {
    Ok(Anchor {
        sequence: snapshot.state.sequence,
        snapshot_digest: snapshot_digest(bytes),
        registry: snapshot
            .checkpoint
            .value
            .anchor()
            .map_err(|_| Error::Registry)?,
    })
}

pub(crate) fn verified_registry(
    policy: &Policy,
    checkpoint: &Signed<Checkpoint>,
    anchor: &Anchor,
    now: u64,
) -> Result<Registry> {
    let bytes = serde_json::to_vec(checkpoint).map_err(|_| Error::Integrity)?;
    Registry::restore(
        &policy.project,
        &policy.operator,
        &anchor.registry,
        Some(&bytes),
        now,
    )
    .map_err(|_| Error::Integrity)
}

pub(crate) fn sign(
    authority: &mut impl DurableAuthority,
    registry: &Registry,
    policy: &Policy,
    now: u64,
) -> Result<Signed<Checkpoint>> {
    let checkpoint = registry.checkpoint();
    let expected = checkpoint.anchor().map_err(|_| Error::Registry)?;
    let signed = authority.sign_checkpoint(checkpoint)?;
    let bytes = serde_json::to_vec(&signed).map_err(|_| Error::Integrity)?;
    Registry::restore(
        &policy.project,
        &policy.operator,
        &expected,
        Some(&bytes),
        now,
    )
    .map_err(|_| Error::Integrity)?;
    Ok(signed)
}

pub(crate) fn check_state(state: &State, registry: &Registry) -> Result<()> {
    let host = registry.host(&state.policy.host).ok_or(Error::Integrity)?;
    if state
        .migration
        .as_ref()
        .is_some_and(|pin| pin.check_policy(&state.policy).is_err())
        || state.sequence == 0
        || state.slots.len() != usize::from(state.policy.max_slots)
        || state.policy.max_slots > host.spec().maximum.slots
        || state.queue.len() > MAX_QUEUE
        || state.names.len() > MAX_NAMED
        || state.starts.len() > usize::from(state.policy.max_starts)
        || state.names.iter().any(|name| !token(name))
        || !crate::hex_id(&state.nonce, 32)
    {
        return Err(Error::Integrity);
    }
    let installed = state.slots.iter().filter(|slot| slot.installed).count();
    if installed < usize::from(state.policy.min_slots) {
        return Err(Error::Integrity);
    }

    let mut pool_work = BTreeMap::new();
    let mut tasks = BTreeSet::new();
    let mut named = BTreeSet::new();
    let mut count_by_model = BTreeMap::<&str, usize>::new();
    for (index, slot) in state.slots.iter().enumerate() {
        if slot.last_serial > state.serial || (slot.custody.is_some() && !slot.installed) {
            return Err(Error::Integrity);
        }
        let Some(lease) = &slot.custody else { continue };
        let binding = &lease.binding;
        let model = state
            .policy
            .models
            .get(&binding.model)
            .ok_or(Error::Integrity)?;
        let count = count_by_model.entry(&binding.model).or_default();
        *count += 1;
        let slot_id = index as u16 + 1;
        let identity_ok = match &binding.identity {
            Identity::Named(name) => state.names.contains(name) && named.insert(name),
            Identity::Pooled(id) => *id == slot_id,
            Identity::Ephemeral(id) => id == &binding.work_id,
        };
        if binding.project != state.policy.project
            || binding.host != state.policy.host
            || binding.host_generation != host.generation()
            || binding.slot != slot_id
            || binding.work_id != crate::operation_id(state, slot.last_serial, &binding.task)?
            || binding.work_id != binding.exact.operation_id
            || !identity_ok
            || *count > usize::from(model.max_active)
            || !tasks.insert(&binding.task)
            || lease.reserved_at > lease.observed_at
            || lease.observed_at > state.observed
            || (lease.phase == Phase::Busy && binding.claim.is_none())
            || (lease.phase == Phase::Pending && binding.claim.is_some())
            || lease.claim_token.is_some() != binding.claim.is_some()
            || lease
                .claim_token
                .as_ref()
                .zip(binding.claim.as_ref())
                .is_some_and(|(token, pin)| {
                    !crate::hex_id(token, 64)
                        || pin.id != crate::token_hash(token)
                        || !crate::hex_id(&pin.generation, 64)
                        || pin.expires_ms <= lease.reserved_at
                })
            || pool_work
                .insert(
                    binding.work_id.clone(),
                    Reservation {
                        revision: binding.admission,
                        budget: lease.budget,
                    },
                )
                .is_some()
        {
            return Err(Error::Integrity);
        }
    }
    let mut serial = 0;
    for ticket in &state.queue {
        if ticket.serial <= serial
            || ticket.serial > state.serial
            || ticket.operation_id
                != crate::operation_id(state, ticket.serial, &ticket.candidate.task)?
            || !tasks.insert(&ticket.candidate.task)
            || !valid_candidate(&ticket.candidate, state)
        {
            return Err(Error::Integrity);
        }
        serial = ticket.serial;
    }
    let mut previous = 0;
    for start in &state.starts {
        if start.at < previous
            || start.at > state.observed
            || !state.policy.models.contains_key(&start.model)
        {
            return Err(Error::Integrity);
        }
        previous = start.at;
    }
    // Read the host registry's documented checkpoint representation rather
    // than trusting an independent, potentially stale copy of its work map.
    let view: HostWork =
        serde_json::from_value(serde_json::to_value(host).map_err(|_| Error::Integrity)?)
            .map_err(|_| Error::Integrity)?;
    if view.work != pool_work {
        return Err(Error::Integrity);
    }
    Ok(())
}

pub(crate) fn valid_candidate(candidate: &Candidate, state: &State) -> bool {
    token(&candidate.task)
        && state.policy.models.contains_key(&candidate.model)
        && match &candidate.identity {
            crate::IdentityMode::Named(name) => state.names.contains(name),
            crate::IdentityMode::Pooled | crate::IdentityMode::Ephemeral => true,
        }
}

#[derive(Deserialize)]
struct HostWork {
    work: BTreeMap<String, Reservation>,
}

#[derive(Deserialize, Eq, PartialEq)]
struct Reservation {
    revision: u64,
    budget: Budget,
}
