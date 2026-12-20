//! Durable reusable environment reservations. Call from the trusted supervisor.

use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};

use crate::{Error, Ledger, Result, model::id, store::sql};

const MAX_ENVIRONMENTS: usize = 256;
const MAX_SLOTS: u16 = 64;
const MAX_RECEIPTS: usize = 8_192;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentCompatibility {
    pub project: String,
    pub trust_domain: String,
    pub image: [u8; 32],
    pub engine: String,
    pub platform: String,
    pub toolchain: [u8; 32],
    pub policy: [u8; 32],
    pub dependencies: [u8; 32],
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct EnvironmentSpec {
    pub id: String,
    pub compatibility: EnvironmentCompatibility,
    pub slots: u16,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Environment {
    pub id: String,
    pub generation: [u8; 32],
    pub compatibility: EnvironmentCompatibility,
    pub slots: u16,
    pub retired: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct EnvironmentReservation {
    pub environment: String,
    pub environment_generation: [u8; 32],
    pub compatibility: EnvironmentCompatibility,
    pub assignment: String,
    pub assignment_generation: [u8; 32],
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct EnvironmentLease {
    pub environment: String,
    pub environment_generation: [u8; 32],
    pub assignment: String,
    pub assignment_generation: [u8; 32],
    pub slot: u16,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvironmentUse {
    #[default]
    Legacy,
    Process,
    Worktree,
    Container,
    Vm,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct Receipt {
    lease: EnvironmentLease,
    released: bool,
    #[serde(default)]
    mode: EnvironmentUse,
}

#[derive(Default, Deserialize, Serialize)]
pub(crate) struct Registry {
    environments: std::collections::BTreeMap<String, Environment>,
    environment_receipts: Vec<Receipt>,
    // Legacy environments have no proof of zero prior use.
    #[serde(default)]
    unused: std::collections::BTreeSet<String>,
    #[serde(default)]
    consumed_vms: std::collections::BTreeSet<String>,
}

impl Registry {
    pub(crate) fn archive(&mut self, tx: &Transaction<'_>) -> Result<()> {
        for env in self.environments.values().filter(|env| env.retired) {
            tx.execute(
                "INSERT INTO retired_environments VALUES (?1, ?2)",
                params![env.id, env.generation.as_slice()],
            )
            .map_err(sql)?;
        }
        self.environments.retain(|_, env| !env.retired);
        self.unused.retain(|id| self.environments.contains_key(id));
        self.consumed_vms
            .retain(|id| self.environments.contains_key(id));
        for receipt in self
            .environment_receipts
            .iter()
            .filter(|receipt| receipt.released)
        {
            tx.execute(
                "INSERT INTO released_environment_assignments VALUES (?1, ?2)",
                params![
                    receipt.lease.assignment,
                    receipt.lease.assignment_generation.as_slice()
                ],
            )
            .map_err(sql)?;
        }
        self.environment_receipts.retain(|entry| !entry.released);
        Ok(())
    }
}

fn retired_generation(tx: &Transaction<'_>, id: &str) -> Result<Option<Vec<u8>>> {
    tx.query_row(
        "SELECT generation FROM retired_environments WHERE id=?1",
        [id],
        |row| row.get(0),
    )
    .optional()
    .map_err(sql)
}

impl Ledger {
    /// Register a verified physical environment. IDs are never recycled.
    pub fn register_environment(&mut self, spec: EnvironmentSpec) -> Result<Environment> {
        self.mutate_environments(|policy, data, tx| {
            let key = &spec.compatibility;
            if !id(&spec.id)
                || key.project != policy.project
                || ![&key.trust_domain, &key.engine, &key.platform]
                    .into_iter()
                    .all(|v| id(v))
                || [key.image, key.toolchain, key.policy, key.dependencies].contains(&[0; 32])
                || !(1..=MAX_SLOTS).contains(&spec.slots)
            {
                return Err(Error::Invalid);
            }
            if let Some(existing) = data.environments.get(&spec.id) {
                return if !existing.retired
                    && existing.compatibility == spec.compatibility
                    && existing.slots == spec.slots
                {
                    Ok(existing.clone())
                } else {
                    Err(Error::State)
                };
            }
            if retired_generation(tx, &spec.id)?.is_some() {
                return Err(Error::State);
            }
            if data.environments.len() >= MAX_ENVIRONMENTS {
                return Err(Error::Capacity);
            }
            let mut generation = [0; 32];
            getrandom::fill(&mut generation).map_err(|_| Error::Storage)?;
            let result = Environment {
                id: spec.id,
                generation,
                compatibility: spec.compatibility,
                slots: spec.slots,
                retired: false,
            };
            data.unused.insert(result.id.clone());
            data.environments.insert(result.id.clone(), result.clone());
            Ok(result)
        })
    }

    /// Read a registered environment while it is active.
    pub fn environment(&self, id: &str) -> Result<Option<Environment>> {
        Ok(self
            .read_environments()?
            .environments
            .remove(id)
            .filter(|env| !env.retired))
    }

    pub fn reserve_environment(
        &mut self,
        request: &EnvironmentReservation,
    ) -> Result<EnvironmentLease> {
        self.reserve_environment_for(request, EnvironmentUse::Legacy)
    }

    pub fn reserve_environment_for(
        &mut self,
        request: &EnvironmentReservation,
        mode: EnvironmentUse,
    ) -> Result<EnvironmentLease> {
        if !id(&request.assignment) || request.assignment_generation == [0; 32] {
            return Err(Error::Invalid);
        }
        self.mutate_environments(|_, data, tx| {
            let env = data
                .environments
                .get(&request.environment)
                .ok_or(Error::State)?;
            if env.retired
                || env.generation != request.environment_generation
                || env.compatibility != request.compatibility
            {
                return Err(Error::State);
            }
            let released: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM released_environment_assignments
                 WHERE assignment=?1 AND generation=?2)",
                    params![request.assignment, request.assignment_generation.as_slice()],
                    |row| row.get(0),
                )
                .map_err(sql)?;
            if released {
                return Err(Error::Replay);
            }
            let mut occupied = 0_u64;
            for receipt in &data.environment_receipts {
                let lease = &receipt.lease;
                if lease.assignment == request.assignment {
                    if lease.assignment_generation == request.assignment_generation {
                        return if lease.environment == request.environment && receipt.mode == mode {
                            Ok(lease.clone())
                        } else {
                            Err(Error::State)
                        };
                    }
                    return Err(Error::Capacity);
                }
                if lease.environment == env.id {
                    occupied |= 1_u64
                        .checked_shl(u32::from(lease.slot))
                        .ok_or(Error::Storage)?;
                }
            }
            if data.consumed_vms.contains(&env.id)
                || (mode == EnvironmentUse::Vm && !data.unused.contains(&env.id))
            {
                return Err(Error::State);
            }
            if matches!(mode, EnvironmentUse::Vm | EnvironmentUse::Process) && env.slots != 1 {
                return Err(Error::Invalid);
            }
            let slot = (!occupied).trailing_zeros() as u16;
            if slot >= env.slots || data.environment_receipts.len() >= MAX_RECEIPTS {
                return Err(Error::Capacity);
            }
            let lease = EnvironmentLease {
                environment: env.id.clone(),
                environment_generation: env.generation,
                assignment: request.assignment.clone(),
                assignment_generation: request.assignment_generation,
                slot,
            };
            data.unused.remove(&env.id);
            if mode == EnvironmentUse::Vm {
                data.consumed_vms.insert(env.id.clone());
            }
            data.environment_receipts.push(Receipt {
                lease: lease.clone(),
                released: false,
                mode,
            });
            Ok(lease)
        })
    }

    /// Serialize an effect against release of the exact lease.
    /// The bounded effect must not call the ledger recursively.
    pub fn with_active_environment<T>(
        &mut self,
        lease: &EnvironmentLease,
        mode: EnvironmentUse,
        effect: impl FnOnce() -> T,
    ) -> Result<T> {
        self.inspect_environments(|registry| {
            if !registry
                .environment_receipts
                .iter()
                .any(|receipt| !receipt.released && receipt.lease == *lease && receipt.mode == mode)
            {
                return Err(Error::State);
            }
            Ok(effect())
        })
    }

    /// The supervisor must first verify process exit and assignment cleanup.
    pub fn release_environment(&mut self, lease: &EnvironmentLease) -> Result<bool> {
        self.mutate_environments(|_, data, _| {
            if let Some(receipt) = data
                .environment_receipts
                .iter_mut()
                .find(|entry| !entry.released && entry.lease == *lease)
            {
                receipt.released = true;
                return Ok(true);
            }
            Ok(false)
        })
    }

    /// Fence further reservations before physical removal. Retain the tombstone.
    pub fn retire_environment(&mut self, id: &str, generation: [u8; 32]) -> Result<()> {
        self.mutate_environments(|_, data, tx| {
            let Some(env) = data.environments.get_mut(id) else {
                return if retired_generation(tx, id)?.as_deref() == Some(generation.as_slice()) {
                    Ok(())
                } else {
                    Err(Error::State)
                };
            };
            if env.generation != generation {
                return Err(Error::State);
            }
            if data
                .environment_receipts
                .iter()
                .any(|entry| !entry.released && entry.lease.environment == id)
            {
                return Err(Error::Capacity);
            }
            env.retired = true;
            Ok(())
        })
    }
}
