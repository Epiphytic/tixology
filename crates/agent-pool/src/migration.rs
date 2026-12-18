//! Shared legacy guardian and managed scheduler ownership of one native slot.

mod files;

use std::path::Path;

use serde::{Deserialize, Serialize};
use tixology_agent_host::placement::{Placement, ReadyView};
use tixology_identity::managed_authority::{Permission, Request, SignedRequest, valid_principal};

use crate::{
    Anchor, Broker, DurableAuthority, Error, Pickup, Policy, Pool, Result, Ticket, digest, hex_id,
    token,
};

use files::Files;

const MAX_TRANSFER_MS: u64 = 60_000;
const GENESIS_DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SlotPin {
    pub project: String,
    pub host: String,
    pub slot: u16,
    pub generation: u64,
    pub operator: String,
}

impl SlotPin {
    fn valid(&self) -> bool {
        token(&self.project)
            && token(&self.host)
            && self.slot != 0
            && self.generation != 0
            && valid_principal(&self.operator)
    }

    pub(crate) fn check_policy(&self, policy: &Policy) -> Result<()> {
        if !self.valid()
            || self.project != policy.project
            || self.host != policy.host
            || self.operator != policy.operator
            || policy.min_slots != 0
            || policy.max_slots != 1
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Owner {
    Guardian,
    Rust,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OwnershipAnchor {
    pub epoch: u64,
    pub digest: String,
    pub owner: Owner,
}

impl OwnershipAnchor {
    pub fn genesis() -> Self {
        Self {
            epoch: 0,
            digest: GENESIS_DIGEST.into(),
            owner: Owner::Guardian,
        }
    }

    fn valid(&self) -> bool {
        if self.epoch == 0 {
            return self.owner == Owner::Guardian && self.digest == GENESIS_DIGEST;
        }
        hex_id(&self.digest, 64) && self.digest != GENESIS_DIGEST
    }
}

/// An independent, durable, monotonic CAS per exact slot pin. A missing
/// record is an error, including before the first transfer. Never derive the
/// external anchor from slot files. Ambiguous CAS errors keep both blocked.
pub trait OwnershipAuthority {
    fn anchor(&mut self, pin: &SlotPin) -> Result<OwnershipAnchor>;
    fn advance(
        &mut self,
        pin: &SlotPin,
        previous: &OwnershipAnchor,
        next: &OwnershipAnchor,
    ) -> Result<()>;
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PoolTarget {
    pub instance: String,
    pub anchor: Anchor,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Transfer {
    pub pin: SlotPin,
    pub previous: OwnershipAnchor,
    pub epoch: u64,
    pub target: Owner,
    pub inventory_digest: String,
    pub pool: PoolTarget,
    pub issued_at: u64,
    pub expires_at: u64,
}

impl Transfer {
    pub fn request(&self) -> Result<Request> {
        if !self.pin.valid()
            || !self.previous.valid()
            || self.previous.epoch.checked_add(1) != Some(self.epoch)
            || self.previous.owner == self.target
            || !hex_id(&self.inventory_digest, 64)
            || self.inventory_digest == GENESIS_DIGEST
            || !hex_id(&self.pool.instance, 32)
            || self.pool.anchor.sequence == 0
            || self.issued_at == 0
            || !self
                .expires_at
                .checked_sub(self.issued_at)
                .is_some_and(|ttl| (1..=MAX_TRANSFER_MS).contains(&ttl))
        {
            return Err(Error::Invalid);
        }
        let pin = serde_json::to_vec(&self.pin).map_err(|_| Error::Invalid)?;
        let value = serde_json::to_vec(self).map_err(|_| Error::Invalid)?;
        Ok(Request {
            actor: self.pin.operator.clone(),
            permission: Permission::Lifecycle,
            grant_digest: digest(b"tixology/agent-pool/scheduler-scope/v1\0", &pin),
            envelope_digest: digest(b"tixology/agent-pool/scheduler-transfer/v1\0", &value),
        })
    }
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignedTransfer {
    pub value: Transfer,
    pub authorization: SignedRequest,
}

impl SignedTransfer {
    /// Verify the transfer and derive its exact external CAS value.
    pub fn anchor(&self) -> Result<OwnershipAnchor> {
        if self.authorization.request != self.value.request()?
            || self.authorization.verify().is_err()
        {
            return Err(Error::Signature);
        }
        let bytes = serde_json::to_vec(self).map_err(|_| Error::Invalid)?;
        Ok(OwnershipAnchor {
            epoch: self.value.epoch,
            digest: hex::encode(digest(b"tixology/agent-pool/scheduler-anchor/v1\0", &bytes)),
            owner: self.value.target,
        })
    }
}

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct State {
    current: Option<SignedTransfer>,
    staged: Option<SignedTransfer>,
}

impl State {
    fn empty(&self) -> bool {
        self.current.is_none() && self.staged.is_none()
    }
}

pub struct Slot {
    files: Files,
    pin: SlotPin,
}

impl Slot {
    pub fn open(root: &Path, pin: SlotPin) -> Result<Self> {
        if !pin.valid() {
            return Err(Error::Invalid);
        }
        Ok(Self {
            files: Files::open(root, pin.slot)?,
            pin,
        })
    }

    /// Observe ownership without publishing a marker or touching the broker.
    pub fn owner(&self, authority: &mut impl OwnershipAuthority) -> Result<Owner> {
        let _launch = self.files.launch_lock()?;
        Ok(self.active(authority)?.0.owner)
    }

    /// Observe a clean inventory under guardian.lock and launch.lock. The
    /// trusted observer must refuse ambiguous or unsettled native custody.
    pub fn transfer(
        &self,
        authority: &mut impl OwnershipAuthority,
        pool: &Pool<impl DurableAuthority>,
        signed: &SignedTransfer,
        clean_inventory: impl FnOnce() -> Result<String>,
        now: u64,
    ) -> Result<OwnershipAnchor> {
        let _locks = self.files.transition_locks()?;
        let (anchor, mut state, committed_staged) = self.load(authority)?;
        let value = &signed.value;
        let next = self.checked(signed)?;
        if committed_staged
            || value.previous != anchor
            || state
                .staged
                .as_ref()
                .is_some_and(|pending| pending != signed)
        {
            return Err(Error::Integrity);
        }
        if !(value.issued_at..value.expires_at).contains(&now) {
            return Err(Error::Clock);
        }
        self.check_projection(&anchor, state.staged.is_some())?;
        self.drained(pool, &value.pool, now)?;
        if let Some(prior) = &state.current
            && anchor.owner == Owner::Rust
        {
            self.pool_at_or_after(pool, &prior.value.pool)?;
        }
        if clean_inventory()? != value.inventory_digest {
            return Err(Error::Integrity);
        }
        state.staged = Some(signed.clone());
        self.files.write_state(&state)?;
        self.files.block_guardian()?;
        authority.advance(&self.pin, &anchor, &next)?;
        self.promote(state, &next)?;
        Ok(next)
    }

    /// Finish publication for an independently committed CAS after restart.
    /// An uncommitted staged transfer stays fenced and may only retry exactly.
    pub fn reconcile(
        &self,
        authority: &mut impl OwnershipAuthority,
        pool: &Pool<impl DurableAuthority>,
        now: u64,
    ) -> Result<OwnershipAnchor> {
        let _locks = self.files.transition_locks()?;
        let (anchor, state, committed_staged) = self.load(authority)?;
        if committed_staged {
            let record = state.staged.as_ref().ok_or(Error::Integrity)?;
            self.drained(pool, &record.value.pool, now)?;
            self.promote(state, &anchor)?;
        } else if state.staged.is_some() {
            return Err(Error::Held);
        } else if anchor.owner == Owner::Guardian && anchor.epoch != 0 && self.files.barrier()? {
            let record = state.current.as_ref().ok_or(Error::Integrity)?;
            self.drained(pool, &record.value.pool, now)?;
            self.files.hand_back(&anchor)?;
        } else {
            self.check_projection(&anchor, false)?;
        }
        Ok(anchor)
    }

    /// Hold the same launch.lock used by the legacy guardian throughout the
    /// pool's durable reservation and exact broker call.
    pub fn pickup(
        &self,
        authority: &mut impl OwnershipAuthority,
        pool: &mut Pool<impl DurableAuthority>,
        ticket: &Ticket,
        placement: &Placement<'_>,
        view: &ReadyView<'_>,
        broker: &mut impl Broker,
    ) -> Result<Pickup> {
        let _launch = self.files.launch_lock()?;
        let (anchor, state) = self.active(authority)?;
        if anchor.owner != Owner::Rust {
            return Err(Error::Held);
        }
        let record = state.current.ok_or(Error::Integrity)?;
        self.pool_at_or_after(pool, &record.value.pool)?;
        pool.pickup_reserved(ticket, placement, view, broker)
    }

    fn checked(&self, signed: &SignedTransfer) -> Result<OwnershipAnchor> {
        if signed.value.pin != self.pin {
            return Err(Error::Integrity);
        }
        signed.anchor()
    }

    fn active(&self, authority: &mut impl OwnershipAuthority) -> Result<(OwnershipAnchor, State)> {
        let (anchor, state, _) = self.load(authority)?;
        if state.staged.is_some() {
            return Err(Error::Held);
        }
        self.check_projection(&anchor, false)?;
        Ok((anchor, state))
    }

    fn load(
        &self,
        authority: &mut impl OwnershipAuthority,
    ) -> Result<(OwnershipAnchor, State, bool)> {
        let anchor = authority.anchor(&self.pin)?;
        if !anchor.valid() {
            return Err(Error::Integrity);
        }
        let state = self.files.state()?;
        let current = state
            .current
            .as_ref()
            .map(|record| self.checked(record))
            .transpose()?
            .unwrap_or_else(OwnershipAnchor::genesis);
        let staged = state
            .staged
            .as_ref()
            .map(|record| {
                if record.value.previous != current {
                    return Err(Error::Integrity);
                }
                self.checked(record)
            })
            .transpose()?;
        if anchor == current {
            return Ok((anchor, state, false));
        }
        if staged.as_ref() == Some(&anchor) {
            return Ok((anchor, state, true));
        }
        Err(Error::Integrity)
    }

    fn check_projection(&self, anchor: &OwnershipAnchor, staged: bool) -> Result<()> {
        let barrier = self.files.barrier()?;
        if anchor.owner == Owner::Rust {
            return if barrier {
                Ok(())
            } else {
                Err(Error::Integrity)
            };
        }
        let receipt = self.files.guardian_projection()?;
        let expected = (anchor.epoch != 0).then_some(anchor);
        if (barrier && !staged) || receipt.as_ref() != expected {
            return Err(Error::Integrity);
        }
        Ok(())
    }

    fn promote(&self, mut state: State, anchor: &OwnershipAnchor) -> Result<()> {
        if !self.files.barrier()? {
            return Err(Error::Integrity);
        }
        state.current = state.staged.take();
        self.files.write_state(&state)?;
        if anchor.owner == Owner::Guardian {
            self.files.hand_back(anchor)?;
        }
        Ok(())
    }

    fn target(&self, pool: &Pool<impl DurableAuthority>) -> Result<PoolTarget> {
        if pool.snapshot.state.migration.as_ref() != Some(&self.pin) {
            return Err(Error::Integrity);
        }
        pool.migration_target()
    }

    fn pool_at_or_after(
        &self,
        pool: &Pool<impl DurableAuthority>,
        earlier: &PoolTarget,
    ) -> Result<()> {
        let current = self.target(pool)?;
        if current.instance != earlier.instance
            || current.anchor.sequence < earlier.anchor.sequence
            || (current.anchor.sequence == earlier.anchor.sequence
                && current.anchor != earlier.anchor)
        {
            return Err(Error::Integrity);
        }
        Ok(())
    }

    fn drained(
        &self,
        pool: &Pool<impl DurableAuthority>,
        exact: &PoolTarget,
        now: u64,
    ) -> Result<()> {
        pool.clock(now)?;
        if &self.target(pool)? != exact {
            return Err(Error::Integrity);
        }
        let state = &pool.snapshot.state;
        if !state.queue.is_empty()
            || state
                .slots
                .iter()
                .any(|slot| slot.installed || slot.custody.is_some())
        {
            return Err(Error::Held);
        }
        Ok(())
    }
}

impl<A: DurableAuthority> Pool<A> {
    pub fn migration_target(&self) -> Result<PoolTarget> {
        if self.poisoned || self.snapshot.state.migration.is_none() {
            return Err(Error::Held);
        }
        Ok(PoolTarget {
            instance: self.snapshot.state.nonce.clone(),
            anchor: self.anchor.clone(),
        })
    }
}
