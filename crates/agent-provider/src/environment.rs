//! Durable reusable environment reservations. Call from the trusted supervisor.

use serde::{Deserialize, Serialize};

use crate::{Error, Ledger, Result, model::id};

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

#[derive(Deserialize, Serialize)]
pub(crate) struct Receipt {
    lease: EnvironmentLease,
    released: bool,
}

#[derive(Default, Deserialize, Serialize)]
pub(crate) struct Registry {
    environments: std::collections::BTreeMap<String, Environment>,
    environment_receipts: Vec<Receipt>,
}

impl Ledger {
    /// Register a verified physical environment. IDs are never recycled.
    pub fn register_environment(&mut self, spec: EnvironmentSpec) -> Result<Environment> {
        self.mutate_environments(|policy, data| {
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
            data.environments.insert(result.id.clone(), result.clone());
            Ok(result)
        })
    }

    pub fn environment(&self, id: &str) -> Result<Option<Environment>> {
        Ok(self.read_environments()?.environments.remove(id))
    }

    pub fn reserve_environment(
        &mut self,
        request: &EnvironmentReservation,
    ) -> Result<EnvironmentLease> {
        if !id(&request.assignment) || request.assignment_generation == [0; 32] {
            return Err(Error::Invalid);
        }
        self.mutate_environments(|_, data| {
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
            let mut occupied = 0_u64;
            for receipt in &data.environment_receipts {
                let lease = &receipt.lease;
                if lease.assignment == request.assignment {
                    if lease.assignment_generation == request.assignment_generation {
                        if receipt.released {
                            return Err(Error::Replay);
                        }
                        return if lease.environment == request.environment {
                            Ok(lease.clone())
                        } else {
                            Err(Error::State)
                        };
                    }
                    if !receipt.released {
                        return Err(Error::Capacity);
                    }
                }
                if !receipt.released && lease.environment == env.id {
                    occupied |= 1_u64
                        .checked_shl(u32::from(lease.slot))
                        .ok_or(Error::Storage)?;
                }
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
            data.environment_receipts.push(Receipt {
                lease: lease.clone(),
                released: false,
            });
            Ok(lease)
        })
    }

    /// The supervisor must first verify process exit and assignment cleanup.
    pub fn release_environment(&mut self, lease: &EnvironmentLease) -> Result<bool> {
        self.mutate_environments(|_, data| {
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
        self.mutate_environments(|_, data| {
            let env = data.environments.get_mut(id).ok_or(Error::State)?;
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
