use std::{
    collections::{BTreeMap, BTreeSet},
    time::Instant,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tixology_agent_provider::{Feature, Fence, Kind, Permission, Provider, Request, SignedRequest};

use crate::{Error, Result};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Workspace {
    /// Credential-free backend identity, not a command or arbitrary URL.
    pub backend: String,
    pub name: String,
    pub lineage: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Definition {
    pub provider: String,
    pub workspace: Workspace,
    pub address: String,
    pub reviewer: String,
    pub capabilities: BTreeSet<String>,
    pub cost: u64,
    pub max_cost: u64,
    pub provision_until_ms: u64,
}

impl Definition {
    pub fn digest(&self) -> Result<[u8; 32]> {
        if ![
            &self.provider,
            &self.workspace.backend,
            &self.workspace.name,
            &self.workspace.lineage,
            &self.address,
        ]
        .iter()
        .all(|value| identifier(value))
            || self.reviewer.len() != 64
            || !self
                .reviewer
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            || self.capabilities.len() > 32
            || !self.capabilities.iter().all(|value| identifier(value))
            || self.cost == 0
            || self.cost > self.max_cost
            || self.provision_until_ms == 0
        {
            return Err(Error::Definition);
        }
        digest(b"tixology/agent-terraform/definition/v1\0", self)
    }

    pub fn provider(&self) -> Result<Provider> {
        Ok(Provider {
            kind: Kind::Managed,
            definition: self.digest()?,
            features: [Feature::Create, Feature::Destroy].into(),
            capabilities: self.capabilities.clone(),
            max_concurrency: 1,
            max_cost: self.max_cost,
            unit_cost: self.cost,
        })
    }
}

pub(crate) fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && !value.starts_with('.')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// Immutable backend resource identity, normalized if necessary.
    pub id: String,
    pub owner: Option<Fence>,
    pub units: u32,
    /// Fingerprint of the canonical provider state. No raw output or secret.
    pub fingerprint: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub workspace: Workspace,
    pub serial: u64,
    pub entries: BTreeMap<String, Entry>,
}

impl State {
    pub fn digest(&self) -> Result<[u8; 32]> {
        self.validate()?;
        digest(b"tixology/agent-terraform/state/v1\0", self)
    }

    pub fn untouched_digest(&self, changed_address: &str) -> Result<[u8; 32]> {
        self.validate()?;
        let untouched: BTreeMap<_, _> = self
            .entries
            .iter()
            .filter(|(address, _)| *address != changed_address)
            .collect();
        digest(b"tixology/agent-terraform/untouched/v1\0", &untouched)
    }

    fn validate(&self) -> Result<()> {
        if self.entries.len() > 1024
            || !self.entries.iter().all(|(address, entry)| {
                identifier(address) && identifier(&entry.id) && entry.fingerprint != [0; 32]
            })
        {
            return Err(Error::Review);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verb {
    Create,
    Delete,
    Update,
    Replace,
    Read,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub address: String,
    pub verb: Verb,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Projection {
    pub workspace: Workspace,
    pub prior_serial: u64,
    pub prior_digest: [u8; 32],
    /// Complete projected change list, including non-capacity actions.
    pub changes: Vec<Change>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    pub projection: Projection,
    pub untouched_digest: [u8; 32],
    pub plan_sha256: [u8; 32],
    pub owner: Fence,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}

impl Review {
    pub fn request(&self, reviewer: &str) -> Result<Request> {
        Ok(Request {
            actor: reviewer.to_owned(),
            permission: Permission::Provision,
            grant_digest: self.owner.token,
            envelope_digest: self.digest()?,
        })
    }

    pub fn digest(&self) -> Result<[u8; 32]> {
        if self.projection.changes.len() != 1
            || self.projection.prior_serial == u64::MAX
            || self.projection.prior_digest == [0; 32]
            || self.untouched_digest == [0; 32]
            || self.plan_sha256 == [0; 32]
            || self.issued_at_ms == 0
            || self.expires_at_ms <= self.issued_at_ms
            || self.expires_at_ms - self.issued_at_ms > 300_000
        {
            return Err(Error::Review);
        }
        digest(b"tixology/agent-terraform/review/v1\0", self)
    }
}

pub struct ApprovedPlan {
    pub review: Review,
    pub approval: SignedRequest,
    /// Opaque saved plan bytes. Never logged or returned in receipts.
    pub saved_plan: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Applied,
    /// Definitively fenced against later execution for the operation token.
    NoEffect,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Completion {
    pub operation: String,
    pub review_digest: [u8; 32],
    pub state_digest: [u8; 32],
    pub outcome: Outcome,
}

pub struct Apply<'a> {
    pub operation: &'a str,
    pub review: &'a Review,
    pub review_digest: [u8; 32],
    pub saved_plan: &'a [u8],
}

/// Owns an exclusive lock over this exact Terraform backend/workspace. Dropping
/// it releases the lock. Never expose raw state, logs or Terraform credentials.
pub trait LockedWorkspace {
    fn workspace(&self) -> &Workspace;
    fn state(&mut self, deadline: Instant) -> Option<State>;
    /// Decode the complete plan projection from these exact immutable bytes.
    fn inspect_plan(&mut self, saved_plan: &[u8], deadline: Instant) -> Option<Projection>;
    /// Persist the operation token and reviewed digest before dispatch. Refuse
    /// reused tokens and changed state, including remote drift between review
    /// and apply. Apply only the supplied saved plan.
    fn apply(&mut self, request: &Apply<'_>, deadline: Instant) -> bool;
    /// Return a terminal disposition for the exact operation, or uncertainty.
    fn completion(&mut self, operation: &str, deadline: Instant) -> Option<Completion>;
    /// Verify that the owned native resource has drained under the same lock.
    fn drained(&mut self, entry: &Entry, deadline: Instant) -> bool;
}

/// Trusted transport. Distributed contenders for one workspace must contend
/// on the same backend lease. Honor the deadline on lock acquisition and I/O.
pub trait Backend {
    type Lock<'a>: LockedWorkspace
    where
        Self: 'a;
    fn lock(&mut self, workspace: &Workspace, deadline: Instant) -> Option<Self::Lock<'_>>;
}

fn digest(domain: &[u8], value: &impl Serialize) -> Result<[u8; 32]> {
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(serde_json::to_vec(value).map_err(|_| Error::Review)?);
    Ok(hash.finalize().into())
}
