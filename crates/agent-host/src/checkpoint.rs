use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use tixology_identity::managed_authority::{Permission, valid_principal};

use crate::{
    registry::{token, validate_spec},
    signing::{Claim, digest, verify},
    *,
};

/// Operator-authenticated persisted state. Keep its anchor independently.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub(crate) project: String,
    pub(crate) operator: String,
    pub(crate) revision: u64,
    pub(crate) observed_at: u64,
    pub(crate) hosts: BTreeMap<String, Host>,
}

impl Claim for Checkpoint {
    const DOMAIN: &'static [u8] = b"tixology/agent-host/checkpoint/v1\0";
    const PERMISSION: Permission = Permission::DefineCommand;
    fn project(&self) -> &str {
        &self.project
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointAnchor {
    pub revision: u64,
    pub digest: [u8; 32],
}

impl Checkpoint {
    pub(crate) fn empty(project: &str, operator: &str) -> Self {
        Self {
            project: project.into(),
            operator: operator.into(),
            revision: 0,
            observed_at: 0,
            hosts: BTreeMap::new(),
        }
    }

    /// Derive the anchor from trusted live state before external persistence.
    pub fn anchor(&self) -> Result<CheckpointAnchor> {
        Ok(CheckpointAnchor {
            revision: self.revision,
            digest: digest(self)?,
        })
    }

    fn valid(&self) -> bool {
        if self.hosts.len() > MAX_HOSTS
            || self.revision < self.hosts.len() as u64
            || (self.hosts.is_empty() && (self.revision != 0 || self.observed_at != 0))
        {
            return false;
        }
        let mut accounts = BTreeSet::new();
        let mut keys = BTreeSet::new();
        let mut reservation_revisions = BTreeSet::new();
        let mut work_ids = BTreeSet::new();
        self.hosts.iter().all(|(id, host)| {
            validate_spec(&host.spec, &self.operator).is_ok()
                && &host.spec.id == id
                && accounts.insert(&host.spec.dedicated_account)
                && keys.insert(&host.spec.public_key)
                && host.generation != 0
                && host.generation_started_at <= self.observed_at
                && host.generation - 1 <= host.lifecycle_sequence
                && host.lifecycle_sequence < self.revision
                && (host.lifecycle_sequence != 0 || host.state == HostState::Ready)
                && (!matches!(host.state, HostState::Maintenance | HostState::Retired)
                    || host.work.is_empty())
                && host.work.iter().all(|(id, work)| {
                    token(id)
                        && work.budget.valid_request()
                        && (1..=self.revision).contains(&work.revision)
                        && reservation_revisions.insert(work.revision)
                        && work_ids.insert(id)
                })
                && self.valid_capacity(host)
        })
    }

    fn valid_capacity(&self, host: &Host) -> bool {
        let Some(capacity) = &host.capacity else {
            return host.work.is_empty();
        };
        capacity.project == self.project
            && capacity.host == host.spec.id
            && capacity.generation == host.generation
            && capacity.sequence != 0
            && (host.generation_started_at..=self.observed_at).contains(&capacity.issued_at)
            && capacity
                .expires_at
                .checked_sub(capacity.issued_at)
                .is_some_and(|ttl| (1..=MAX_TTL_MS).contains(&ttl))
            && host.spec.maximum.contains(capacity.total)
            && host
                .allocated()
                .is_some_and(|allocated| capacity.total.contains(allocated))
    }
}

impl Registry {
    /// Restore the exact operator-authenticated state identified by the
    /// independently supplied anchor. A missing checkpoint cannot enroll or
    /// admit a host. The caller supplies a trusted clock in milliseconds.
    pub fn restore(
        project: &str,
        operator: &str,
        anchor: &CheckpointAnchor,
        encoded: Option<&[u8]>,
        now: u64,
    ) -> Result<Self> {
        if !token(project) || !valid_principal(operator) {
            return Err(Error::Identity);
        }
        let encoded = encoded.ok_or(Error::MissingCheckpoint)?;
        if encoded.len() > MAX_CHECKPOINT_BYTES {
            return Err(Error::Limit);
        }
        let record: Signed<Checkpoint> =
            serde_json::from_slice(encoded).map_err(|_| Error::InvalidCheckpoint)?;
        let state = &record.value;
        if state.project != project || state.operator != operator {
            return Err(Error::Scope);
        }
        verify(&record, operator)?;
        if &state.anchor()? != anchor {
            return Err(Error::Rollback);
        }
        if !state.valid() {
            return Err(Error::InvalidCheckpoint);
        }
        if now < state.observed_at {
            return Err(Error::Clock);
        }
        Ok(Self {
            state: record.value,
            clock_floor: now,
        })
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub fn sign_checkpoint(secret: &str, value: Checkpoint) -> Result<Signed<Checkpoint>> {
    crate::signing::sign(secret, value)
}
