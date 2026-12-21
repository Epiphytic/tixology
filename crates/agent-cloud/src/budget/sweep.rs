use std::time::Instant;

use sha2::{Digest, Sha256};

use super::{BudgetError, BudgetLedger, Result, read};
/// Explicitly opts an offline simulation adapter into budget-controlled I/O.
/// The identity must come from the adapter's own pinned configuration.
pub trait SimulatorApi: CloudApi {
    fn simulator_policy_digest(&self) -> [u8; 32];
}

use crate::{
    Change, CloudApi, Create, Evidence, Instance, Lookup, LookupKey, LookupMode, identifier,
};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Serialize)]
pub struct SweepReport {
    pub checked: u32,
    pub closed: u32,
    pub held: u32,
}

fn inspect(api: &mut impl CloudApi, lookup: &Lookup, deadline: Instant) -> Option<Evidence> {
    if Instant::now() >= deadline {
        return None;
    }
    let snapshot = api.lookup(lookup, deadline)?;
    (snapshot.lookup == *lookup && Instant::now() < deadline).then_some(snapshot.evidence)
}

fn owned(instance: &Instance, create: &Create) -> bool {
    instance.identity.fence == create.owner
        && instance.identity.create_token == create.token
        && identifier(&instance.identity.id)
        && instance.placement == create.placement
}

pub(super) fn deletion(create: &Create, id: &str) -> Lookup {
    let digest = Sha256::new()
        .chain_update(b"tixology/elastic/simulator-delete/v1\0")
        .chain_update(create.token.as_bytes())
        .finalize();
    Lookup {
        account: create.placement.account.clone(),
        region: create.placement.region.clone(),
        owner: create.owner.clone(),
        key: LookupKey::Instance(id.into()),
        mode: LookupMode::Settle,
        operation: format!("expiry-{digest:x}"),
    }
}

impl BudgetLedger {
    /// Dispatch one durable simulator create attempt. A lost reply is read
    /// back by the exact request token, without issuing another create.
    pub fn launch_simulated(
        &mut self,
        api: &mut impl SimulatorApi,
        request: &super::BudgetRequest,
        now: u64,
        deadline: Instant,
    ) -> Result<Option<Instance>> {
        if api.simulator_policy_digest() != self.policy.digest()? {
            return Err(BudgetError::Invalid);
        }
        let _guard = self.sweep_guard()?;
        let create = self.reserve(request, now)?;
        let until = deadline.min(Instant::now() + crate::MAX_API_TIMEOUT);
        if Instant::now() >= until {
            return Ok(None);
        }
        let dispatched = self.mutate_at(now, |state, policy, observed| {
            if state.killed {
                return Err(BudgetError::Killed);
            }
            let current = state.status(observed)?;
            let entry = state
                .entries
                .get_mut(&create.token)
                .ok_or(BudgetError::Storage)?;
            if entry.terminal
                || entry.sweeping
                || entry.expired(policy, observed)
                || observed >= policy.definition.provision_until_ms
            {
                return Err(BudgetError::Conflict);
            }
            let prior = entry.dispatched;
            if !prior && current.infra_micros > policy.daily_infra_micros {
                return Err(BudgetError::Infra);
            }
            if !prior && current.model_micros > policy.daily_model_micros {
                return Err(BudgetError::Model);
            }
            entry.dispatched = true;
            Ok(prior)
        })?;
        let lookup = Lookup {
            account: create.placement.account.clone(),
            region: create.placement.region.clone(),
            owner: create.owner.clone(),
            key: LookupKey::CreateToken(create.token.clone()),
            mode: LookupMode::Settle,
            operation: create.token.clone(),
        };
        let outcome = if dispatched {
            inspect(api, &lookup, until)
        } else {
            api.create(&create, until).and_then(|snapshot| {
                (snapshot.lookup == lookup && Instant::now() < until).then_some(snapshot.evidence)
            })
        };
        let Some(Evidence::Applied(instance)) = outcome else {
            return Ok(None);
        };
        if !owned(&instance, &create) {
            return Ok(None);
        }
        let accepted = self.mutate_at(now, |state, _, _| {
            let entry = state
                .entries
                .get_mut(&create.token)
                .ok_or(BudgetError::Storage)?;
            if entry
                .instance_id
                .as_ref()
                .is_some_and(|id| *id != instance.identity.id)
            {
                return Ok(false);
            }
            entry.instance_id = Some(instance.identity.id.clone());
            Ok(true)
        })?;
        Ok(accepted.then_some(*instance))
    }

    /// Independently reconcile elapsed or killed simulator reservations.
    /// A missing response or an undrained guest holds capacity and spend.
    /// This checks only exact creation tokens and immutable instance identities.
    pub fn sweep(
        &mut self,
        api: &mut impl SimulatorApi,
        now: u64,
        deadline: Instant,
    ) -> Result<SweepReport> {
        if api.simulator_policy_digest() != self.policy.digest()? {
            return Err(BudgetError::Invalid);
        }
        let _guard = self.sweep_guard()?;
        let tokens = self.mutate(now, |state, policy| {
            Ok(state
                .entries
                .iter()
                .filter(|(_, entry)| {
                    !entry.terminal
                        && (state.killed || entry.sweeping || entry.expired(policy, now))
                })
                .map(|(token, _)| token.clone())
                .collect::<Vec<_>>())
        })?;
        let mut report = SweepReport::default();
        for token in tokens {
            if Instant::now() >= deadline {
                break;
            }
            let Some((create, known)) = self.mutate_at(now, |state, policy, observed| {
                let entry = state.entries.get_mut(&token).ok_or(BudgetError::Storage)?;
                if entry.terminal
                    || !(state.killed || entry.sweeping || entry.expired(policy, observed))
                {
                    return Ok(None);
                }
                entry.sweeping = true;
                Ok(Some((entry.create(policy)?, entry.instance_id.clone())))
            })?
            else {
                continue;
            };
            report.checked += 1;
            let until = deadline.min(Instant::now() + crate::MAX_API_TIMEOUT);
            let terminal = self.sweep_one(api, &create, known, now, until)?;
            if terminal {
                self.mutate_at(now, |state, _, _| {
                    let entry = state.entries.get_mut(&token).ok_or(BudgetError::Storage)?;
                    if !entry.sweeping {
                        return Err(BudgetError::Conflict);
                    }
                    entry.terminal = true;
                    Ok(())
                })?;
                report.closed += 1;
            } else {
                report.held += 1;
            }
        }
        Ok(report)
    }

    fn sweep_one(
        &mut self,
        api: &mut impl CloudApi,
        create: &Create,
        known: Option<String>,
        now: u64,
        deadline: Instant,
    ) -> Result<bool> {
        let id = if let Some(id) = known {
            id
        } else {
            let lookup = Lookup {
                account: create.placement.account.clone(),
                region: create.placement.region.clone(),
                owner: create.owner.clone(),
                key: LookupKey::CreateToken(create.token.clone()),
                mode: LookupMode::Settle,
                operation: create.token.clone(),
            };
            let Some(discovered) = inspect(api, &lookup, deadline) else {
                return Ok(false);
            };
            match discovered {
                Evidence::NotExecuted => {
                    let current = Lookup {
                        mode: LookupMode::Current,
                        ..lookup
                    };
                    return Ok(inspect(api, &current, deadline) == Some(Evidence::Absent));
                }
                Evidence::Applied(instance) if owned(&instance, create) => {
                    let id = instance.identity.id;
                    self.mutate_at(now, |state, _, _| {
                        let entry = state
                            .entries
                            .get_mut(&create.token)
                            .ok_or(BudgetError::Storage)?;
                        if !entry.sweeping || entry.instance_id.is_some() {
                            return Err(BudgetError::Conflict);
                        }
                        entry.instance_id = Some(id.clone());
                        Ok(())
                    })?;
                    id
                }
                _ => return Ok(false),
            }
        };
        let settle = deletion(create, &id);
        if inspect(api, &settle, deadline) == Some(Evidence::Absent) {
            return Ok(true);
        }
        let current = Lookup {
            mode: LookupMode::Current,
            ..settle.clone()
        };
        let Some(Evidence::Instance(instance)) = inspect(api, &current, deadline) else {
            return Ok(false);
        };
        if !instance.drained
            || !owned(&instance, create)
            || instance.identity.id != id
            || Instant::now() >= deadline
        {
            return Ok(false);
        }
        let result = api.delete(
            &Change {
                expected: *instance,
                token: settle.operation.clone(),
            },
            deadline,
        );
        Ok(result.is_some_and(|snapshot| {
            snapshot.lookup == settle
                && snapshot.evidence == Evidence::Absent
                && Instant::now() < deadline
        }))
    }

    pub fn inspect_costs(&self, token: &str) -> Result<super::CostUpdate> {
        read(&self.connection, &self.policy)?
            .entries
            .get(token)
            .map(|entry| entry.actual)
            .ok_or(BudgetError::Conflict)
    }
}
