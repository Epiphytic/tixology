use std::{collections::BTreeSet, path::Path};

use serde::{Deserialize, Serialize};
use tixology_agent_host::LedgerStatus;
use tixology_workflow::managed_authority::RevocationSnapshot;

use crate::{
    ActionStatus, Approval, Authorization, Broker, Dispatch, Error, Event, HoldReason, Item, Live,
    Phase, Policy, Proof, Receipt, Result, Tick, broker::ReceiptStamp, policy::MAX_SAFE_INTEGER,
    store::Store,
};

pub const MAX_EVENTS: usize = 256;
pub const MAX_RESULT_READS: u8 = 8;

pub struct Supervisor {
    store: Store,
    policy: Policy,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct State {
    observed: u64,
    broker_due: u64,
    entries: Vec<Entry>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    event: Event,
    publisher: String,
    expires_at: u64,
    acknowledged: bool,
    action: Option<Action>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Action {
    approval: Approval,
    authorization: Authorization,
    exact: Dispatch,
    phase: Phase,
    due: u64,
    reads: u8,
    receipt: Option<ReceiptStamp>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Contact {
    Submit,
    Poll,
    Recover,
}

impl Supervisor {
    pub fn create(path: &Path, policy: Policy, now: u64) -> Result<Self> {
        if !(1..=MAX_SAFE_INTEGER).contains(&now) {
            return Err(Error::Clock);
        }
        Self::connect(path, policy, Some(now))
    }

    pub fn open(path: &Path, policy: Policy) -> Result<Self> {
        Self::connect(path, policy, None)
    }

    fn connect(path: &Path, policy: Policy, create: Option<u64>) -> Result<Self> {
        policy.validate()?;
        let store = Store::open(path, &policy.digest()?, create)?;
        Ok(Self { store, policy })
    }

    /// Accept an exact signed reference into the inbox. Duplicate deliveries
    /// of the same signed event do not create new decisions.
    pub fn route(
        &mut self,
        event: Event,
        proof: &Proof,
        revocations: &RevocationSnapshot,
        now: u64,
    ) -> Result<bool> {
        let mut state = self.at(now)?;
        self.policy
            .authorize_event(&event, proof, revocations, now)?;
        let envelope = &proof.envelope;
        if let Some(prior) = state
            .entries
            .iter()
            .find(|entry| entry.event.id == event.id)
        {
            if prior.event == event
                && prior.publisher == envelope.actor
                && prior.expires_at == envelope.expires_at
            {
                return Ok(false);
            }
            return Err(Error::Conflict);
        }
        if state.entries.len() >= MAX_EVENTS {
            return Err(Error::Capacity);
        }
        state.entries.push(Entry {
            event,
            publisher: envelope.actor.clone(),
            expires_at: envelope.expires_at,
            acknowledged: false,
            action: None,
        });
        self.store.save(&state)?;
        Ok(true)
    }

    /// Prepare one operation per event from the exact operator-pinned definition.
    pub fn approve(
        &mut self,
        approval: Approval,
        authorization: Authorization,
        live: Live<'_>,
    ) -> Result<String> {
        let mut state = self.at(live.now)?;
        let ledger = self.policy.live_ledger(live)?.ok_or(Error::Denied)?;
        let entry = state.entry_mut(&approval.event)?;
        let pin = self.policy.authorize_approval(
            &entry.event,
            &entry.publisher,
            entry.expires_at,
            &approval,
            &authorization,
            live,
        )?;
        if let Some(action) = &entry.action {
            if action.approval == approval
                && action.authorization.approval.envelope.actor
                    == authorization.approval.envelope.actor
            {
                return Ok(action.exact.operation.clone());
            }
            return Err(Error::Conflict);
        }
        if entry.acknowledged || !pin.matches(&ledger, &approval) {
            return Err(Error::Denied);
        }
        let exact = self.policy.dispatch(pin, &approval)?;
        let operation = exact.operation.clone();
        entry.action = Some(Action {
            approval,
            authorization,
            exact,
            phase: Phase::Ready,
            due: live.now,
            reads: 0,
            receipt: None,
        });
        self.store.save(&state)?;
        Ok(operation)
    }

    pub fn pending(&self) -> Result<Vec<Item>> {
        Ok(self
            .store
            .load()?
            .entries
            .iter()
            .filter(|entry| !entry.acknowledged)
            .map(Entry::status)
            .collect())
    }

    pub fn item(&self, id: &str) -> Result<Option<Item>> {
        Ok(self
            .store
            .load()?
            .entries
            .iter()
            .find(|entry| entry.event.id == id)
            .map(Entry::status))
    }

    /// Acknowledge a routed item, finished action or pre-dispatch hold without
    /// clearing its fence.
    pub fn acknowledge(&mut self, id: &str, live: Live<'_>) -> Result<()> {
        let mut state = self.at(live.now)?;
        self.policy.live_ledger(live)?.ok_or(Error::Denied)?;
        let entry = state.entry_mut(id)?;
        if entry.action.as_ref().is_some_and(|action| {
            !matches!(
                action.phase,
                Phase::Finished | Phase::Held(HoldReason::Authority | HoldReason::Target)
            )
        }) {
            return Err(Error::Conflict);
        }
        entry.acknowledged = true;
        self.store.save(&state)
    }

    /// Reconcile at most one action. `Sleep` gives the next periodic check time.
    /// A caller may wake sooner to ingest signals but still cannot bypass `due`.
    pub fn tick(&mut self, live: Live<'_>, broker: &mut impl Broker) -> Result<Tick> {
        let mut state = self.at(live.now)?;
        let next = live.now.saturating_add(self.policy.reconcile_ms);
        let Some(ledger) = self.policy.live_ledger(live)? else {
            return Ok(Tick::Sleep { until: next });
        };
        if state.broker_due > live.now {
            return Ok(Tick::Sleep {
                until: state.broker_due,
            });
        }
        let Some(index) = state.next(live.now) else {
            return Ok(Tick::Sleep { until: next });
        };
        let entry = &mut state.entries[index];
        let prepared = entry.action.as_ref().ok_or(Error::Storage)?;
        let submission = prepared.phase == Phase::Ready;
        let hold = if submission {
            self.dispatch_hold(entry, prepared, live, &ledger)?
        } else {
            (prepared.reads >= MAX_RESULT_READS).then_some(HoldReason::RetryLimit)
        };
        if let Some(reason) = hold {
            entry.action.as_mut().ok_or(Error::Storage)?.phase = Phase::Held(reason);
            let update = entry.update()?;
            self.store.save(&state)?;
            return Ok(update);
        }
        let mode = if submission {
            Contact::Submit
        } else {
            Contact::Poll
        };
        self.contact(state, index, next, mode, broker)
    }

    /// Read the held operation for this event using its retained operation ID.
    /// The trusted adapter must expose this through an operator-only entry
    /// point. Broker pacing and the supervisor liveness fence still apply.
    pub fn recover_result(
        &mut self,
        id: &str,
        live: Live<'_>,
        broker: &mut impl Broker,
    ) -> Result<Tick> {
        let state = self.at(live.now)?;
        self.policy.live_ledger(live)?.ok_or(Error::Denied)?;
        let index = state
            .entries
            .iter()
            .position(|entry| entry.event.id == id)
            .ok_or(Error::Invalid)?;
        if !state.entries[index].action.as_ref().is_some_and(|action| {
            matches!(
                action.phase,
                Phase::Held(HoldReason::RetryLimit | HoldReason::Deadline)
            )
        }) {
            return Err(Error::Conflict);
        }
        if state.broker_due > live.now {
            return Ok(Tick::Sleep {
                until: state.broker_due,
            });
        }
        let next = live.now.saturating_add(self.policy.reconcile_ms);
        self.contact(state, index, next, Contact::Recover, broker)
    }

    fn contact(
        &mut self,
        mut state: State,
        index: usize,
        next: u64,
        mode: Contact,
        broker: &mut impl Broker,
    ) -> Result<Tick> {
        let action = state.entries[index].action.as_mut().ok_or(Error::Storage)?;
        action.due = next;
        match mode {
            Contact::Submit => action.phase = Phase::AwaitingReceipt,
            Contact::Poll => action.reads += 1,
            Contact::Recover => {}
        }
        let exact = action.exact.clone();
        // This commit is the irreversible write fence. Any broker error or
        // process crash from here onward can lead only to exact result reads.
        state.broker_due = next;
        self.store.save(&state)?;
        let receipt = if mode == Contact::Submit {
            broker.submit(&exact)
        } else {
            broker.result(&exact)
        };
        let entry = &mut state.entries[index];
        entry.action.as_mut().ok_or(Error::Storage)?.observe(
            receipt.ok(),
            mode == Contact::Submit,
            state.observed,
        );
        let update = entry.update()?;
        self.store.save(&state)?;
        Ok(update)
    }

    fn dispatch_hold(
        &self,
        entry: &Entry,
        action: &Action,
        live: Live<'_>,
        ledger: &LedgerStatus,
    ) -> Result<Option<HoldReason>> {
        let pin = match self.policy.authorize_approval(
            &entry.event,
            &entry.publisher,
            entry.expires_at,
            &action.approval,
            &action.authorization,
            live,
        ) {
            Ok(pin) => pin,
            Err(Error::Denied) => return Ok(Some(HoldReason::Authority)),
            Err(error) => return Err(error),
        };
        if !pin.matches(ledger, &action.approval) {
            return Ok(Some(HoldReason::Target));
        }
        if self.policy.dispatch(pin, &action.approval)? != action.exact {
            return Ok(Some(HoldReason::Authority));
        }
        Ok(None)
    }

    fn at(&self, now: u64) -> Result<State> {
        let mut state = self.store.load()?;
        if !(state.observed..=MAX_SAFE_INTEGER).contains(&now) {
            return Err(Error::Clock);
        }
        state.observed = now;
        Ok(state)
    }
}

impl State {
    pub(crate) fn new(now: u64) -> Self {
        Self {
            observed: now,
            broker_due: now,
            entries: Vec::new(),
        }
    }

    pub(crate) fn validate(&self) -> Result<()> {
        let mut seen = BTreeSet::new();
        if !(1..=MAX_SAFE_INTEGER).contains(&self.observed)
            || self.entries.len() > MAX_EVENTS
            || self.entries.iter().any(|entry| {
                !entry.event.valid()
                    || !seen.insert(&entry.event.id)
                    || entry
                        .action
                        .as_ref()
                        .is_some_and(|action| action.reads > MAX_RESULT_READS)
            })
        {
            return Err(Error::Storage);
        }
        Ok(())
    }

    fn entry_mut(&mut self, id: &str) -> Result<&mut Entry> {
        self.entries
            .iter_mut()
            .find(|entry| entry.event.id == id)
            .ok_or(Error::Invalid)
    }

    fn next(&self, now: u64) -> Option<usize> {
        self.entries
            .iter()
            .enumerate()
            .filter_map(|(index, entry)| {
                let action = entry.action.as_ref()?;
                (matches!(action.phase, Phase::Ready | Phase::AwaitingReceipt) && action.due <= now)
                    .then_some((action.due, index))
            })
            .min()
            .map(|(_, index)| index)
    }
}

impl Entry {
    fn status(&self) -> Item {
        Item {
            event: self.event.clone(),
            publisher: self.publisher.clone(),
            acknowledged: self.acknowledged,
            action: self.action.as_ref().map(Action::status),
        }
    }

    fn update(&self) -> Result<Tick> {
        Ok(Tick::Advanced {
            event: self.event.id.clone(),
            action: self.action.as_ref().ok_or(Error::Storage)?.status(),
        })
    }
}

impl Action {
    fn status(&self) -> ActionStatus {
        ActionStatus {
            operation: self.exact.operation.clone(),
            phase: self.phase,
            state: self.receipt.as_ref().map(|r| r.state),
            version: self.receipt.as_ref().map(|r| r.version),
            reads: self.reads,
        }
    }

    fn observe(&mut self, receipt: Option<Receipt>, submission: bool, now: u64) {
        if let Some(receipt) = receipt {
            if let Some(stamp) = receipt.check(&self.exact, submission)
                && self
                    .receipt
                    .as_ref()
                    .is_none_or(|prior| stamp.follows(prior))
            {
                self.phase = stamp.state.phase();
                self.receipt = Some(stamp);
                self.reads = 0;
            } else if !submission {
                self.phase = Phase::Held(HoldReason::InconsistentReceipt);
            }
        }
        if matches!(
            self.phase,
            Phase::AwaitingReceipt | Phase::Held(HoldReason::RetryLimit)
        ) && now >= self.exact.expires_at
        {
            self.phase = Phase::Held(HoldReason::Deadline);
        } else if self.phase == Phase::AwaitingReceipt && self.reads >= MAX_RESULT_READS {
            self.phase = Phase::Held(HoldReason::RetryLimit);
        }
    }
}
