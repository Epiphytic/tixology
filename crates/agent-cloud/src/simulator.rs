//! Authenticated, private SQLite instance transport for offline development.

mod store;

use std::{path::Path, time::Instant};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use tixology_agent_provider::{Effect, Fence, Ledger, Phase, Policy};

use crate::{
    Change, CloudApi, Create, Evidence, Identity, Instance, Lookup, LookupKey, LookupMode,
    Placement, Snapshot,
    budget::{BudgetLedger, BudgetPolicy, SimulatorApi},
    identifier,
};
use store::{Entry, State};

pub struct Config<'a> {
    pub budget_path: &'a Path,
    pub budget: &'a BudgetPolicy,
    pub provider_path: &'a Path,
    pub provider: &'a Policy,
    /// Dedicated local simulator access key. Never a provider credential.
    pub access_key: &'a [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fault {
    DelayCreate,
    LoseReply,
    LoseDeleteReply,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("simulator authority rejected")]
    Authority,
    #[error("simulator state unavailable")]
    Storage,
}

pub struct Simulator {
    connection: Connection,
    provider: Ledger,
    budget: BudgetLedger,
    policy: BudgetPolicy,
    digest: [u8; 32],
}

impl Simulator {
    pub fn create_store(path: &Path, config: Config<'_>) -> Result<Self, Error> {
        Self::connect(path, config, true)
    }

    pub fn open(path: &Path, config: Config<'_>) -> Result<Self, Error> {
        Self::connect(path, config, false)
    }

    /// Persist a single offline fault before dispatch. Existing replies remain
    /// discoverable by exact token after process restart.
    pub fn arm_fault(&mut self, fault: Fault) -> Result<(), Error> {
        self.connection
            .execute(
                "UPDATE metadata SET fault=?1 WHERE fault IS NULL",
                [fault as i64],
            )
            .ok()
            .filter(|changed| *changed == 1)
            .map(|_| ())
            .ok_or(Error::Storage)
    }

    /// Advance the simulator's durable, monotonic test clock.
    pub fn advance_to(&mut self, now: u64) -> Result<(), Error> {
        let now = i64::try_from(now).map_err(|_| Error::Authority)?;
        if now == 0 {
            return Err(Error::Authority);
        }
        self.connection
            .execute("UPDATE metadata SET clock=?1 WHERE clock<=?1", [now])
            .ok()
            .filter(|changed| *changed == 1)
            .map(|_| ())
            .ok_or(Error::Authority)
    }

    fn clock(&self) -> Option<u64> {
        store::clock(&self.connection)
    }

    fn owner(&self, fence: &Fence) -> Option<tixology_agent_provider::Allocation> {
        self.provider
            .allocation(&fence.shortage)
            .ok()
            .flatten()
            .filter(|row| row.fence == *fence && row.reused_host.is_none())
    }

    fn signed_effect(&self, fence: &Fence, token: &str, effect: Effect) -> bool {
        self.provider.pending_effect(fence).ok().flatten() == Some((token.into(), effect))
    }

    fn valid_create(&self, request: &Create) -> bool {
        let definition = &self.policy.definition;
        let p = &request.placement;
        identifier(&request.token)
            && definition.digest().ok() == Some(request.owner.definition)
            && request.owner.project == self.policy.project
            && request.owner.provider == definition.provider
            && p.account == definition.account
            && p.region == definition.region
            && p.image == definition.image
            && p.expires_at_ms <= definition.instance_expiry_ms
            && definition.machines.get(&p.units) == Some(&p.machine)
    }

    fn token_lookup(request: &Create, mode: LookupMode) -> Lookup {
        Lookup {
            account: request.placement.account.clone(),
            region: request.placement.region.clone(),
            owner: request.owner.clone(),
            key: LookupKey::CreateToken(request.token.clone()),
            mode,
            operation: request.token.clone(),
        }
    }

    fn snapshot(lookup: &Lookup, evidence: Evidence, deadline: Instant) -> Option<Snapshot> {
        (Instant::now() < deadline).then(|| Snapshot {
            lookup: lookup.clone(),
            evidence,
        })
    }

    /// Cancel the exact pending signed create. A provider-confirmed cancellation
    /// durably prevents any queued delivery. An already applied create stays
    /// visible so the signed ledger can drain it.
    pub fn cancel_create(&mut self, request: &Create, deadline: Instant) -> Option<Snapshot> {
        if Instant::now() >= deadline
            || !self.valid_create(request)
            || !self.owner(&request.owner)?.cancelled
            || !self.signed_effect(
                &request.owner,
                &request.token,
                Effect::Create {
                    units: request.placement.units,
                },
            )
        {
            return None;
        }

        let entry = self.transact(|tx| {
            if Instant::now() >= deadline {
                return None;
            }
            match Entry::by_token(tx, &request.token)? {
                Some(mut entry) if entry.request == *request => {
                    if entry.state == State::Pending {
                        entry.state = State::Cancelled;
                        entry.store(tx)?;
                    }
                    Some(entry)
                }
                Some(_) => None,
                None => {
                    let mut entry = Entry::new(request);
                    entry.state = State::Cancelled;
                    entry.insert(tx)?;
                    Some(entry)
                }
            }
        })?;
        Self::snapshot(
            &Self::token_lookup(request, LookupMode::Settle),
            entry.create_evidence()?,
            deadline,
        )
    }

    /// Deliver one already accepted delayed create. This does not dispatch a
    /// second request and cannot cross a durable cancellation tombstone.
    pub fn deliver_delayed(&mut self, request: &Create, deadline: Instant) -> Option<Snapshot> {
        if Instant::now() >= deadline
            || !self.valid_create(request)
            || !self.signed_effect(
                &request.owner,
                &request.token,
                Effect::Create {
                    units: request.placement.units,
                },
            )
        {
            return None;
        }
        let entry = self.transact(|tx| {
            let now = store::clock(tx)?;
            let mut entry = Entry::by_token(tx, &request.token)??;
            if entry.request != *request
                || entry.state != State::Pending
                || now >= request.placement.expires_at_ms
                || Instant::now() >= deadline
            {
                return None;
            }
            entry.state = State::Running;
            entry.store(tx)?;
            Some(entry)
        })?;
        Self::snapshot(
            &Self::token_lookup(request, LookupMode::Settle),
            entry.create_evidence()?,
            deadline,
        )
    }

    /// Check use of a real simulator instance only after signed enrollment
    /// and verification, and only while both enrollment and instance are live.
    pub fn enrolled_instance(&self, identity: &Identity, deadline: Instant) -> Option<Instance> {
        if Instant::now() >= deadline {
            return None;
        }
        let now = self.clock()?;
        let entry = Entry::by_token(&self.connection, &identity.create_token)??;
        let instance = entry.instance();
        (entry.state == State::Running
            && !instance.drained
            && instance.identity == *identity
            && now < instance.placement.expires_at_ms
            && self
                .provider
                .authorizes_enrolled_use(&identity.fence, &identity.id, now)
                .ok()?
            && Instant::now() < deadline)
            .then_some(instance)
    }

    /// Read whether the exact simulator instance is drained and has no outstanding loan.
    pub fn idle_instance(&self, identity: &Identity, now: u64) -> Option<Instance> {
        let entry = Entry::by_token(&self.connection, &identity.create_token)??;
        let instance = entry.instance();
        let loans = self
            .connection
            .query_row(
                "SELECT count(*) FROM warm_loans WHERE token=?1",
                [&identity.create_token],
                |row| row.get::<_, i64>(0),
            )
            .ok()?;
        (entry.state == State::Running
            && instance.identity == *identity
            && instance.drained
            && loans == 0
            && now < instance.placement.expires_at_ms)
            .then_some(instance)
    }

    fn warm_authority(&self, identity: &Identity, borrower: &Fence, drain: bool) -> Option<u64> {
        let now = self.clock()?;
        self.provider
            .authorizes_warm(&identity.fence, &identity.id, borrower, now, drain)
            .ok()?
            .then_some(now)
    }

    /// Bind the running simulator slot to an exact signed provider lease.
    /// A previous uncertain use keeps the instance unavailable.
    pub fn resume_warm(
        &mut self,
        identity: &Identity,
        borrower: &Fence,
        deadline: Instant,
    ) -> Option<Instance> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .ok()?;
        let now = store::clock(&tx)?;
        let mut entry = Entry::by_token(&tx, &identity.create_token)??;
        if Instant::now() >= deadline
            || !self
                .provider
                .authorizes_warm(&identity.fence, &identity.id, borrower, now, false)
                .ok()?
            || self.budget.status(now).ok()?.killed
            || entry.instance().identity != *identity
            || entry.state != State::Running
            || !entry.drained
            || now >= entry.request.placement.expires_at_ms
        {
            return None;
        }
        tx.execute(
            "INSERT INTO warm_loans VALUES (?1,?2)",
            params![identity.create_token, serde_json::to_vec(borrower).ok()?],
        )
        .ok()?;
        entry.drained = false;
        entry.store(&tx)?;
        tx.commit().ok()?;
        Some(entry.instance())
    }

    pub fn warm_instance(
        &self,
        identity: &Identity,
        borrower: &Fence,
        deadline: Instant,
    ) -> Option<Instance> {
        let now = self.warm_authority(identity, borrower, false)?;
        let entry = Entry::by_token(&self.connection, &identity.create_token)??;
        let current: Vec<u8> = self
            .connection
            .query_row(
                "SELECT borrower FROM warm_loans WHERE token=?1",
                [&identity.create_token],
                |row| row.get(0),
            )
            .ok()?;
        let instance = entry.instance();
        (Instant::now() < deadline
            && instance.identity == *identity
            && entry.state == State::Running
            && !entry.drained
            && now < instance.placement.expires_at_ms
            && serde_json::to_vec(borrower).ok()? == current)
            .then_some(instance)
    }

    /// Confirm an exact warm lease drained after the isolated session stopped.
    /// Borrower confirmation never deletes or replaces its host.
    pub fn drain_warm(
        &mut self,
        identity: &Identity,
        borrower: &Fence,
        deadline: Instant,
    ) -> Option<Instance> {
        self.warm_authority(identity, borrower, true)?;
        let borrower = serde_json::to_vec(borrower).ok()?;
        self.transact(|tx| {
            let mut entry = Entry::by_token(tx, &identity.create_token)??;
            if entry.instance().identity != *identity
                || entry.state != State::Running
                || Instant::now() >= deadline
            {
                return None;
            }
            let current: Option<Vec<u8>> = tx
                .query_row(
                    "SELECT borrower FROM warm_loans WHERE token=?1",
                    [&identity.create_token],
                    |row| row.get(0),
                )
                .optional()
                .ok()?;
            match current {
                None if entry.drained => return Some(entry.instance()),
                Some(expected) if expected == borrower && !entry.drained => {}
                _ => return None,
            }
            tx.execute(
                "DELETE FROM warm_loans WHERE token=?1",
                [&identity.create_token],
            )
            .ok()?;
            entry.drained = true;
            entry.store(tx)?;
            Some(entry.instance())
        })
    }

    pub fn drain(&mut self, identity: &Identity, deadline: Instant) -> Option<Instance> {
        let owner = self.owner(&identity.fence)?;
        if Instant::now() >= deadline
            || owner.phase != Phase::Draining
            || owner.resource.as_ref().map(|resource| &resource.id) != Some(&identity.id)
        {
            return None;
        }
        let entry = self.transact(|tx| {
            let mut entry = Entry::by_token(tx, &identity.create_token)??;
            if entry.state != State::Running
                || entry.instance().identity != *identity
                || Instant::now() >= deadline
            {
                return None;
            }
            entry.drained = true;
            entry.store(tx)?;
            Some(entry)
        })?;
        (Instant::now() < deadline).then(|| entry.instance())
    }
}

impl SimulatorApi for Simulator {
    fn simulator_policy_digest(&self) -> [u8; 32] {
        self.digest
    }
}

impl CloudApi for Simulator {
    fn create(&mut self, request: &Create, deadline: Instant) -> Option<Snapshot> {
        if Instant::now() >= deadline || !self.valid_create(request) {
            return None;
        }
        let lookup = Self::token_lookup(request, LookupMode::Settle);
        if let Some(entry) = Entry::by_token(&self.connection, &request.token)? {
            return (entry.request == *request && self.owner(&request.owner).is_some())
                .then(|| Self::snapshot(&lookup, entry.create_evidence()?, deadline))
                .flatten();
        }
        if !self.signed_effect(
            &request.owner,
            &request.token,
            Effect::Create {
                units: request.placement.units,
            },
        ) {
            return None;
        }
        let now = self.clock()?;
        if self.owner(&request.owner)?.cancelled || now >= request.placement.expires_at_ms {
            return None;
        }
        // The budget transaction is the dispatch fence shared with the kill
        // switch. Requests authorized before a kill may still settle, including
        // a queued delivery. A committed provider cancellation takes precedence.
        self.budget.authorize_simulator_create(request, now).ok()?;
        let (entry, lost) = self.transact(|tx| {
            if Instant::now() >= deadline {
                return None;
            }
            if let Some(entry) = Entry::by_token(tx, &request.token)? {
                return (entry.request == *request).then_some((entry, false));
            }
            let delayed = store::consume_fault(tx, Fault::DelayCreate)?;
            let lost = store::consume_fault(tx, Fault::LoseReply)?;
            let mut entry = Entry::new(request);
            if !delayed {
                entry.state = State::Running;
            }
            entry.insert(tx)?;
            Some((entry, lost))
        })?;
        (!lost)
            .then(|| Self::snapshot(&lookup, entry.create_evidence()?, deadline))
            .flatten()
    }

    fn lookup(&mut self, request: &Lookup, deadline: Instant) -> Option<Snapshot> {
        if Instant::now() >= deadline
            || !identifier(&request.operation)
            || request.account != self.policy.definition.account
            || request.region != self.policy.definition.region
        {
            return None;
        }
        let entry = match &request.key {
            LookupKey::CreateToken(token) if token == &request.operation => {
                Entry::by_token(&self.connection, token)??
            }
            LookupKey::Instance(id) if identifier(id) => Entry::by_id(&self.connection, id)??,
            _ => return None,
        };
        if entry.request.owner != request.owner {
            return None;
        }
        let evidence = match (&request.key, request.mode, entry.state) {
            (LookupKey::CreateToken(_), LookupMode::Settle, _) => entry.create_evidence()?,
            (_, LookupMode::Current, State::Running) => {
                Evidence::Instance(Box::new(entry.instance()))
            }
            (LookupKey::CreateToken(_), LookupMode::Current, State::Cancelled) => Evidence::Absent,
            (_, LookupMode::Current, State::Deleted) => Evidence::Absent,
            (LookupKey::Instance(id), LookupMode::Settle, State::Deleted)
                if entry.deletion.as_deref() == Some(&request.operation)
                    || BudgetLedger::simulator_cleanup_operation(&entry.request, id)
                        == request.operation
                    || (self.owner(&request.owner).is_some_and(|row| {
                        row.resource.as_ref().map(|resource| &resource.id) == Some(id)
                    }) && self.signed_effect(
                        &request.owner,
                        &request.operation,
                        Effect::Destroy,
                    )) =>
            {
                Evidence::Absent
            }
            _ => return None,
        };
        Self::snapshot(request, evidence, deadline)
    }

    fn resize(&mut self, _: &Change, _: &Placement, _: Instant) -> Option<Snapshot> {
        None
    }

    fn delete(&mut self, request: &Change, deadline: Instant) -> Option<Snapshot> {
        let identity = &request.expected.identity;
        if Instant::now() >= deadline || !identifier(&request.token) || !request.expected.drained {
            return None;
        }
        let signed = self.signed_effect(&identity.fence, &request.token, Effect::Destroy);
        let cached = Entry::by_token(&self.connection, &identity.create_token)??;
        let authorized = signed
            || self
                .budget
                .authorizes_simulator_cleanup(&cached.request, &identity.id, &request.token)
                .unwrap_or(false);
        if !authorized && cached.deletion.as_deref() != Some(&request.token) {
            return None;
        }
        let (entry, lost) = self.transact(|tx| {
            let mut entry = Entry::by_token(tx, &identity.create_token)??;
            if entry.instance() != request.expected || !entry.drained {
                return None;
            }
            if entry.state == State::Deleted {
                return (entry.deletion.as_deref() == Some(&request.token))
                    .then_some((entry, false));
            }
            if entry.state != State::Running || !authorized || Instant::now() >= deadline {
                return None;
            }
            entry.deletion = Some(request.token.clone());
            entry.state = State::Deleted;
            entry.store(tx)?;
            Some((entry, store::consume_fault(tx, Fault::LoseDeleteReply)?))
        })?;
        if lost {
            return None;
        }
        Self::snapshot(
            &Lookup {
                account: entry.request.placement.account,
                region: entry.request.placement.region,
                owner: identity.fence.clone(),
                key: LookupKey::Instance(identity.id.clone()),
                mode: LookupMode::Settle,
                operation: request.token.clone(),
            },
            Evidence::Absent,
            deadline,
        )
    }
}
