use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::{
    Digest32, Environment, Error, Gate, LaunchPlan, MAX_ATTEMPTS, Policy, Reservation, Resolver,
    Result, Scope, Selection, SelectionRequest, Settlement, StartupReceipt,
    model::{cohort, token},
    store::Store,
};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Reserving,
    ReservationUncertain,
    Rejected,
    Staged,
    Starting,
    Verified,
    Held,
    Cancelled,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Attempt {
    pub id: u64,
    pub scope: Scope,
    pub requested: SelectionRequest,
    pub policy: Policy,
    pub phase: Phase,
    pub selection: Option<Selection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused_reservation: Option<Reservation>,
    pub cohort: Option<u16>,
    pub environment: Option<Environment>,
    pub begun_at_ms: Option<u64>,
    pub startup: Option<StartupReceipt>,
    pub exited: bool,
    pub handoffs_settled: bool,
}

impl Attempt {
    pub fn release_eligible(&self) -> bool {
        self.retained_reservation().is_some() && self.exited && self.handoffs_settled
    }

    /// Exact lease to reconcile or release with the registry. Verify its
    /// ownership against this attempt before issuing the external release.
    pub fn retained_reservation(&self) -> Option<&Reservation> {
        self.selection
            .as_ref()
            .map(|result| &result.reservation)
            .or(self.refused_reservation.as_ref())
    }

    fn may_be_live(&self) -> bool {
        matches!(self.phase, Phase::Starting | Phase::Verified | Phase::Held) && !self.exited
    }

    fn launch_plan(&self) -> Result<LaunchPlan> {
        Ok(LaunchPlan {
            attempt: self.id,
            scope: self.scope.clone(),
            selection: self.selection.clone().ok_or(Error::State)?,
            environment: self.environment.clone().ok_or(Error::State)?,
        })
    }
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Status {
    /// Last verified target. This is selection preference evidence only. It
    /// cannot authorize reuse of a previously released registry reference.
    pub preferred: Option<Digest32>,
    pub attempts: Vec<Attempt>,
    pub(crate) counter: u64,
}

pub struct Rollout {
    store: Store,
    scope: Scope,
}

impl Rollout {
    pub fn create(path: &Path, scope: &Scope) -> Result<Self> {
        Ok(Self {
            store: Store::open(path, scope, true)?,
            scope: scope.clone(),
        })
    }

    pub fn open(path: &Path, scope: &Scope) -> Result<Self> {
        Ok(Self {
            store: Store::open(path, scope, false)?,
            scope: scope.clone(),
        })
    }

    pub fn status(&self) -> Result<Status> {
        self.store.load()
    }

    /// Persist the reservation operation before consulting the registry. On
    /// uncertain errors recover this same scoped attempt via resume_reservation.
    pub fn stage(
        &mut self,
        request: SelectionRequest,
        policy: Policy,
        resolver: &mut impl Resolver,
    ) -> Result<u64> {
        request.validate()?;
        if matches!(policy, Policy::Canary { basis_points } if !(1..=10_000).contains(&basis_points))
        {
            return Err(Error::Invalid);
        }
        let mut status = self.store.load()?;
        if status.attempts.len() >= MAX_ATTEMPTS {
            return Err(Error::Limit);
        }
        if status.attempts.iter().any(|attempt| {
            matches!(
                attempt.phase,
                Phase::Reserving | Phase::ReservationUncertain | Phase::Staged
            )
        }) {
            return Err(Error::State);
        }
        let id = status.counter.checked_add(1).ok_or(Error::Limit)?;
        status.counter = id;
        status.attempts.push(Attempt {
            id,
            scope: self.scope.clone(),
            requested: request,
            policy,
            phase: Phase::Reserving,
            selection: None,
            refused_reservation: None,
            cohort: None,
            environment: None,
            begun_at_ms: None,
            startup: None,
            exited: false,
            handoffs_settled: false,
        });
        self.store.save(&status)?;
        self.resume_reservation(id, resolver)?;
        Ok(id)
    }

    /// Reconcile a reserving attempt with its existing registry reference.
    /// A connector must use the same idempotency key and fail closed on an
    /// ambiguous result. This call never launches a native session.
    pub fn resume_reservation(&mut self, id: u64, resolver: &mut impl Resolver) -> Result<()> {
        let mut status = self.store.load()?;
        let index = index(&status, id)?;
        let attempt = &status.attempts[index];
        if attempt.phase == Phase::Staged {
            return Ok(());
        }
        if attempt.phase != Phase::Reserving {
            return Err(Error::State);
        }
        let selection = resolver.reserve(&self.scope, id, &attempt.requested)?;
        if status
            .attempts
            .iter()
            .filter_map(Attempt::retained_reservation)
            .any(|other| other.reference() == selection.reservation.reference())
        {
            // The returned lease belongs to an existing attempt. This
            // rejected operation must never publish it as a release candidate.
            status.attempts.remove(index);
            self.store.save(&status)?;
            return Err(Error::Trust);
        }
        if !selection.reservation.addressable() {
            status.attempts[index].phase = Phase::ReservationUncertain;
            self.store.save(&status)?;
            return Err(Error::Trust);
        }
        // Record the exact bounded reservation first. If this process exits
        // during validation, recovery can settle it without reserving again.
        let attempt = &mut status.attempts[index];
        attempt.refused_reservation = Some(selection.reservation.clone());
        attempt.phase = Phase::Rejected;
        attempt.exited = true;
        attempt.handoffs_settled = true;
        self.store.save(&status)?;

        selection.validate(&status.attempts[index].requested)?;
        resolver.verify(&self.scope, &selection)?;
        let bucket = cohort(&self.scope, selection.target_digest()?)?;
        let attempt = &mut status.attempts[index];
        attempt.selection = Some(selection);
        attempt.refused_reservation = None;
        attempt.exited = false;
        attempt.handoffs_settled = false;
        attempt.cohort = Some(bucket);
        attempt.phase = Phase::Staged;
        self.store.save(&status)
    }

    /// Unblock a failed or malformed reservation only after authoritative
    /// proof that this operation retains no registry reference.
    pub fn settle_unresolved_reservation(
        &mut self,
        id: u64,
        settlement: &mut impl Settlement,
    ) -> Result<()> {
        let mut status = self.store.load()?;
        let index = index(&status, id)?;
        let attempt = &status.attempts[index];
        if !matches!(
            attempt.phase,
            Phase::Reserving | Phase::ReservationUncertain
        ) {
            return Err(Error::State);
        }
        settlement.verify_reservation_absent(attempt)?;
        status.attempts.remove(index);
        self.store.save(&status)
    }

    /// Cancel a staged launch that never crossed the start fence. Its retained
    /// reference still requires a release acknowledgment.
    pub fn cancel_staged(&mut self, id: u64) -> Result<()> {
        self.update(id, |attempt| {
            if attempt.phase != Phase::Staged {
                return Err(Error::State);
            }
            attempt.phase = Phase::Cancelled;
            attempt.exited = true;
            attempt.handoffs_settled = true;
            Ok(())
        })
    }

    /// Revalidate pinned dependencies and resolve fresh environment handles.
    /// The returned plan is issued only once, after a durable start fence.
    pub fn begin(
        &mut self,
        id: u64,
        gate: Gate,
        resolver: &mut impl Resolver,
        now_ms: u64,
    ) -> Result<LaunchPlan> {
        let mut status = self.store.load()?;
        if status.attempts.iter().any(Attempt::may_be_live) {
            return Err(Error::State);
        }
        let index = index(&status, id)?;
        let attempt = &mut status.attempts[index];
        if attempt.phase != Phase::Staged {
            return Err(Error::State);
        }
        if !attempt
            .policy
            .permits(gate, attempt.cohort.ok_or(Error::Storage)?)
        {
            return Err(Error::Gate);
        }
        let selection = attempt.selection.as_ref().ok_or(Error::Storage)?;
        resolver.verify(&self.scope, selection)?;
        let environment = resolver.environment(&self.scope, selection, now_ms)?;
        environment.validate(now_ms)?;
        attempt.environment = Some(environment);
        attempt.begun_at_ms = Some(now_ms);
        attempt.phase = Phase::Starting;
        let plan = attempt.launch_plan()?;
        self.store.save(&status)?;
        Ok(plan)
    }

    /// Reconcile a recorded startup intent using observed native evidence.
    /// Reject mismatches, hold the attempt, and leave the preferred target
    /// unchanged. The caller must verify process exit before another launch.
    pub fn accept(
        &mut self,
        receipt: StartupReceipt,
        resolver: &mut impl Resolver,
        now_ms: u64,
    ) -> Result<()> {
        let mut status = self.store.load()?;
        let index = index(&status, receipt.attempt)?;
        let attempt = &mut status.attempts[index];
        if attempt.phase == Phase::Verified && attempt.startup.as_ref() == Some(&receipt) {
            return Ok(());
        }
        if attempt.phase != Phase::Starting || attempt.exited {
            return Err(Error::State);
        }
        let plan = attempt.launch_plan()?;
        let valid = receipt.scope == self.scope
            && token(&receipt.native_session)
            && receipt.observed == plan.selection.native
            && receipt.environment_digest == plan.environment.digest()?
            && (attempt.begun_at_ms.ok_or(Error::Storage)?..plan.environment.expires_at_ms)
                .contains(&receipt.started_at_ms)
            && receipt.started_at_ms <= now_ms
            && resolver.verify_startup(&plan, &receipt).is_ok();
        if !valid {
            attempt.phase = Phase::Held;
            self.store.save(&status)?;
            return Err(Error::Receipt);
        }
        attempt.phase = Phase::Verified;
        attempt.startup = Some(receipt);
        status.preferred = Some(plan.selection.target_digest()?);
        self.store.save(&status)
    }

    /// Record a known startup failure or an unresolved result. Neither permits
    /// another dispatch of this attempt or releases retained dependencies.
    pub fn hold(&mut self, id: u64) -> Result<()> {
        self.update(id, |attempt| {
            if !matches!(attempt.phase, Phase::Starting | Phase::Held) {
                return Err(Error::State);
            }
            attempt.phase = Phase::Held;
            Ok(())
        })
    }

    pub fn mark_exited(&mut self, id: u64, settlement: &mut impl Settlement) -> Result<()> {
        self.update(id, |attempt| {
            if attempt.exited {
                return Ok(());
            }
            if !attempt.may_be_live() {
                return Err(Error::State);
            }
            settlement.verify_exit(attempt)?;
            attempt.exited = true;
            if attempt.phase == Phase::Starting {
                attempt.phase = Phase::Held;
            }
            Ok(())
        })
    }

    pub fn mark_handoffs_settled(
        &mut self,
        id: u64,
        settlement: &mut impl Settlement,
    ) -> Result<()> {
        self.update(id, |attempt| {
            if attempt.handoffs_settled {
                return Ok(());
            }
            if !attempt.exited {
                return Err(Error::State);
            }
            settlement.verify_handoffs_settled(attempt)?;
            attempt.handoffs_settled = true;
            Ok(())
        })
    }

    /// Return exact release candidates without consuming them. A crash after
    /// external release can be reconciled idempotently by its owning registry.
    pub fn release_candidates(&self) -> Result<Vec<Attempt>> {
        Ok(self
            .store
            .load()?
            .attempts
            .into_iter()
            .filter(Attempt::release_eligible)
            .collect())
    }

    pub fn ack_released(&mut self, id: u64, settlement: &mut impl Settlement) -> Result<()> {
        let mut status = self.store.load()?;
        let index = match index(&status, id) {
            Ok(index) => index,
            Err(Error::State) if (1..=status.counter).contains(&id) => return Ok(()),
            Err(error) => return Err(error),
        };
        let attempt = &status.attempts[index];
        if !attempt.release_eligible() {
            return Err(Error::State);
        }
        settlement.verify_released(attempt)?;
        status.attempts.remove(index);
        self.store.save(&status)
    }

    fn update(&mut self, id: u64, apply: impl FnOnce(&mut Attempt) -> Result<()>) -> Result<()> {
        let mut status = self.store.load()?;
        let index = index(&status, id)?;
        apply(&mut status.attempts[index])?;
        self.store.save(&status)
    }
}

fn index(status: &Status, id: u64) -> Result<usize> {
    status
        .attempts
        .iter()
        .position(|attempt| attempt.id == id)
        .ok_or(Error::State)
}
