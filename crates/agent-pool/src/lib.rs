//! Persistent custody and scheduling for one enrolled host. A reservation
//! does not launch a process or settle a broker claim.

mod files;
pub mod migration;
mod release;
mod schedule;
mod store;

use files::Store;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::Path,
};
use store::{Phase, Slot, Snapshot, State};
use tixology_agent_host::{
    Budget, Capacity, Checkpoint, CheckpointAnchor, Registry, Runtime, Signed,
    placement::{ClaimOutcome, ClaimReceipt, ClaimRequest, ExactClaim, LiveView},
};
use tixology_identity::managed_authority::{SignedRequest, valid_principal};

pub use tixology_agent_host::placement::{Placement, ReadyView};

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid pool input")]
    Invalid,
    #[error("another pool writer is active")]
    Busy,
    #[error("pool storage is unavailable")]
    Storage,
    #[error("pool state or trusted anchor mismatch")]
    Integrity,
    #[error("pool capacity or rate unavailable")]
    Capacity,
    #[error("another eligible assignment is ahead in the queue")]
    Fairness,
    #[error("assignment custody remains held")]
    Held,
    #[error("trusted pool clock moved backwards")]
    Clock,
    #[error("invalid custody signature")]
    Signature,
    #[error("host registry rejected the operation")]
    Registry,
    #[error("host placement rejected the assignment")]
    Placement,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub project: String,
    pub operator: String,
    pub host: String,
    pub min_slots: u16,
    pub max_slots: u16,
    pub cooldown_ms: u64,
    pub rate_window_ms: u64,
    pub max_starts: u16,
    pub models: BTreeMap<String, ModelBudget>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelBudget {
    pub runtime: Runtime,
    pub max_active: u16,
    pub max_starts: u16,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityMode {
    Named(String),
    Pooled,
    Ephemeral,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Identity {
    Named(String),
    Pooled(u16),
    Ephemeral(String),
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Candidate {
    pub task: String,
    pub model: String,
    pub identity: IdentityMode,
    pub expires_ms: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Ticket {
    serial: u64,
    operation_id: String,
    candidate: Candidate,
}

impl Ticket {
    pub fn operation_id(&self) -> &str {
        &self.operation_id
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Anchor {
    pub sequence: u64,
    pub snapshot_digest: [u8; 32],
    pub registry: CheckpointAnchor,
}

/// The supervisor owns an independent, durable monotonic anchor and its
/// checkpoint signer. Never reconstruct an anchor from pool state on disk.
pub trait DurableAuthority {
    fn anchor(&mut self) -> Result<Option<Anchor>>;
    fn sign_checkpoint(&mut self, checkpoint: Checkpoint) -> Result<Signed<Checkpoint>>;
    /// Compare against the exact previous anchor and durably publish the
    /// successor. A failed or ambiguous result stops scheduling.
    fn advance_anchor(&mut self, previous: Option<&Anchor>, next: &Anchor) -> Result<()>;
}

/// The supervisor authenticates broker replies and supplies its trusted
/// clock, current connectivity and quarantine decision.
pub trait Broker {
    fn live(&mut self, host: &str) -> LiveView;
    fn claim(&mut self, request: &ClaimRequest) -> ClaimOutcome;
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub project: String,
    pub host: String,
    pub host_generation: u64,
    pub slot: u16,
    pub work_id: String,
    pub admission: u64,
    pub task: String,
    pub model: String,
    pub identity: Identity,
    pub exact: ExactClaim,
    pub claim: Option<ClaimPin>,
}

impl Binding {
    /// Derive a durable environment assignment generation from accepted custody.
    /// Renewal changes the deadline without changing the assignment's identity.
    pub fn environment_generation(&self) -> Result<[u8; 32]> {
        let claim = self.claim.as_ref().ok_or(Error::Held)?;
        let fence = serde_json::to_vec(&(
            &self.project,
            &self.host,
            self.host_generation,
            self.slot,
            &self.work_id,
            self.admission,
            &self.task,
            &claim.id,
            &claim.generation,
        ))
        .map_err(|_| Error::Invalid)?;
        Ok(digest(
            b"tixology/agent-pool/environment-assignment/v1\0",
            &fence,
        ))
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimPin {
    pub generation: String,
    pub id: String,
    pub expires_ms: u64,
}

pub struct Pickup {
    pub binding: Binding,
    pub receipt: ClaimReceipt,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub struct Status {
    pub installed: u16,
    pub idle: u16,
    pub busy: u16,
    pub held: u16,
    pub cooling: u16,
    pub waiting: usize,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProofKind {
    Completed,
    ClaimAbsent,
    NeverStartedAndSettled,
    Revoked,
    Cleaned,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    pub binding: Binding,
    pub kind: ProofKind,
    pub at_ms: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignedProof {
    pub value: Proof,
    pub authorization: SignedRequest,
}

pub struct Pool<A> {
    authority: A,
    store: Store,
    anchor: Anchor,
    snapshot: Snapshot,
    registry: Registry,
    poisoned: bool,
}

impl<A: DurableAuthority> Pool<A> {
    pub fn create_for_slot(
        root: &Path,
        policy: Policy,
        registry: Registry,
        authority: A,
        now: u64,
        pin: &migration::SlotPin,
    ) -> Result<Self> {
        pin.check_policy(&policy)?;
        Self::create_inner(root, policy, registry, authority, now, Some(pin.clone()))
    }

    pub fn create(
        root: &Path,
        policy: Policy,
        registry: Registry,
        authority: A,
        now: u64,
    ) -> Result<Self> {
        Self::create_inner(root, policy, registry, authority, now, None)
    }

    fn create_inner(
        root: &Path,
        policy: Policy,
        registry: Registry,
        mut authority: A,
        now: u64,
        migration: Option<migration::SlotPin>,
    ) -> Result<Self> {
        validate_policy(&policy)?;
        let mut store = Store::lock(root)?;
        if authority.anchor()?.is_some() || store.read()?.is_some() || store.has_candidate()? {
            return Err(Error::Integrity);
        }
        let mut entropy = [0; 16];
        getrandom::fill(&mut entropy).map_err(|_| Error::Storage)?;
        let slots = (0..policy.max_slots)
            .map(|index| Slot {
                installed: index < policy.min_slots,
                ready_ms: now,
                last_serial: 0,
                custody: None,
            })
            .collect();
        let checkpoint = store::sign(&mut authority, &registry, &policy, now)?;
        let state = State {
            policy,
            migration,
            sequence: 1,
            observed: now,
            nonce: hex::encode(entropy),
            serial: 0,
            slots,
            names: BTreeSet::new(),
            queue: VecDeque::new(),
            starts: VecDeque::new(),
        };
        store::check_state(&state, &registry)?;
        let snapshot = Snapshot {
            schema: 1,
            state,
            checkpoint,
        };
        let (bytes, anchor) = store::encode(&snapshot)?;
        let candidate = store.stage(&bytes, &anchor)?;
        authority.advance_anchor(None, &anchor)?;
        store.promote(&anchor, candidate)?;
        store.prune(anchor.sequence)?;
        Ok(Self {
            authority,
            store,
            anchor,
            snapshot,
            registry,
            poisoned: false,
        })
    }

    pub fn open(root: &Path, policy: Policy, mut authority: A, now: u64) -> Result<Self> {
        validate_policy(&policy)?;
        let mut store = Store::lock(root)?;
        let (anchor, snapshot, registry) = store::reopen(&mut store, &policy, &mut authority, now)?;
        let mut pool = Self {
            authority,
            store,
            anchor,
            snapshot,
            registry,
            poisoned: false,
        };
        let mut changed = false;
        for lease in pool
            .snapshot
            .state
            .slots
            .iter_mut()
            .filter_map(|slot| slot.custody.as_mut())
        {
            if lease.phase != Phase::Held {
                lease.phase = Phase::Held;
                changed = true;
            }
        }
        if changed {
            pool.persist(now)?;
        }
        Ok(pool)
    }

    /// Update the enrolled host's capacity using its signed fresh report.
    pub fn update_capacity(&mut self, capacity: &Signed<Capacity>, now: u64) -> Result<()> {
        self.clock(now)?;
        if capacity.value.host != self.snapshot.state.policy.host {
            return Err(Error::Invalid);
        }
        self.registry
            .update_capacity(capacity, now)
            .map_err(|_| Error::Registry)?;
        self.persist(now)
    }

    pub fn available(&self, now: u64) -> Result<Budget> {
        self.clock(now)?;
        self.registry
            .available(&self.snapshot.state.policy.host, now)
            .map_err(|_| Error::Registry)
    }

    /// Read custody for reconciliation. This exposes no native session or wake permit.
    pub fn custody(&self, work_id: &str) -> Option<&Binding> {
        if self.poisoned {
            return None;
        }
        self.snapshot
            .state
            .slots
            .iter()
            .filter_map(|slot| slot.custody.as_ref())
            .find(|lease| lease.binding.work_id == work_id)
            .map(|lease| &lease.binding)
    }

    fn clock(&self, now: u64) -> Result<()> {
        if self.poisoned {
            return Err(Error::Held);
        }
        if now < self.snapshot.state.observed {
            return Err(Error::Clock);
        }
        Ok(())
    }

    fn persist(&mut self, now: u64) -> Result<()> {
        let result = (|| {
            let state = &mut self.snapshot.state;
            state.sequence = state.sequence.checked_add(1).ok_or(Error::Capacity)?;
            state.observed = now;
            if self.registry.revision() != self.anchor.registry.revision {
                self.snapshot.checkpoint =
                    store::sign(&mut self.authority, &self.registry, &state.policy, now)?;
            }
            store::check_state(state, &self.registry)?;
            let (bytes, anchor) = store::encode(&self.snapshot)?;
            let candidate = self.store.stage(&bytes, &anchor)?;
            self.authority.advance_anchor(Some(&self.anchor), &anchor)?;
            self.store.promote(&anchor, candidate)?;
            self.store.prune(anchor.sequence)?;
            self.anchor = anchor;
            Ok(())
        })();
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }
}

fn validate_policy(policy: &Policy) -> Result<()> {
    if !token(&policy.project)
        || !token(&policy.host)
        || !valid_principal(&policy.operator)
        || policy.max_slots == 0
        || policy.max_slots > Budget::MAX.slots
        || policy.min_slots > policy.max_slots
        || !(1..=store::MAX_RATE).contains(&policy.max_starts)
        || !(1..=86_400_000).contains(&policy.rate_window_ms)
        || policy.cooldown_ms > 86_400_000
        || policy.models.is_empty()
        || policy.models.len() > 32
        || policy.models.iter().any(|(name, model)| {
            !token(name)
                || !(1..=policy.max_slots).contains(&model.max_active)
                || !(1..=policy.max_starts).contains(&model.max_starts)
        })
    {
        return Err(Error::Invalid);
    }
    Ok(())
}

pub(crate) fn token(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
}

pub(crate) fn hex_id(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| matches!(byte,b'a'..=b'f'|b'0'..=b'9'))
}

pub(crate) fn digest(domain: &[u8], bytes: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(domain)
        .chain_update(bytes)
        .finalize()
        .into()
}

pub(crate) fn token_hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

pub(crate) fn operation_id(state: &State, serial: u64, task: &str) -> Result<String> {
    let fields = serde_json::to_vec(&(
        &state.policy.project,
        &state.policy.host,
        &state.nonce,
        serial,
        task,
    ))
    .map_err(|_| Error::Integrity)?;
    Ok(hex::encode(digest(
        b"tixology/agent-pool/lease/v1\0",
        &fields,
    )))
}
