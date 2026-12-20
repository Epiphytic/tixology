use std::{collections::BTreeSet, fs::File, path::PathBuf, time::Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tixology_agent_provider::{Feature, Fence, Kind, Provider};

use crate::{Error, Result};

pub(crate) const MAX_LIFETIME_MS: u64 = 24 * 60 * 60 * 1_000;

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Network {
    #[default]
    Disconnected,
    /// An isolated guest-only segment. No host route or external uplink.
    Isolated { segment: String },
    /// A trusted guest with outbound NAT. The host loopback remains blocked.
    TrustedNat,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mount {
    /// The exact, single-component file name under the private export root.
    pub source: String,
    /// Guest destination is fixed below /mnt/tix/ and mounted read-only.
    pub target: String,
    pub sha256: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Definition {
    pub provider: String,
    /// Permanent hypervisor identity. It is stable across host reboot.
    pub host: String,
    pub image: PathBuf,
    pub image_sha256: [u8; 32],
    pub export_root: Option<PathBuf>,
    #[serde(default)]
    pub mounts: Vec<Mount>,
    #[serde(default)]
    pub network: Network,
    pub disk_mib: u32,
    pub memory_mib: u32,
    pub vcpus: u32,
    pub capabilities: BTreeSet<String>,
    pub cost: u64,
    pub max_cost: u64,
    pub max_concurrency: u32,
    pub provision_until_ms: u64,
    pub guest_expiry_ms: u64,
}

impl Definition {
    pub fn digest(&self) -> Result<[u8; 32]> {
        let mut targets = BTreeSet::new();
        if !identifier(&self.provider)
            || !identifier(&self.host)
            || !self.image.is_absolute()
            || self.image_sha256 == [0; 32]
            || self
                .export_root
                .as_ref()
                .is_some_and(|path| !path.is_absolute())
            || (!self.mounts.is_empty() && self.export_root.is_none())
            || self.mounts.len() > 8
            || !self.mounts.iter().all(|mount| {
                identifier(&mount.source)
                    && identifier(&mount.target)
                    && targets.insert(&mount.target)
                    && mount.sha256 != [0; 32]
            })
            || !matches!(&self.network, Network::Disconnected | Network::TrustedNat)
                && !matches!(&self.network, Network::Isolated { segment } if identifier(segment))
            || !(128..=1_048_576).contains(&self.disk_mib)
            || !(128..=1_048_576).contains(&self.memory_mib)
            || !(1..=128).contains(&self.vcpus)
            || self.capabilities.len() > 32
            || !self.capabilities.iter().all(|cap| identifier(cap))
            || self.cost == 0
            || self.cost > self.max_cost
            || !(1..=1024).contains(&self.max_concurrency)
            || self.provision_until_ms == 0
            || self.provision_until_ms >= self.guest_expiry_ms
            || self.guest_expiry_ms - self.provision_until_ms > MAX_LIFETIME_MS
        {
            return Err(Error::Definition);
        }
        let mut hash = Sha256::new();
        hash.update(b"tixology/agent-localvm/definition/v1\0");
        hash.update(serde_json::to_vec(self).map_err(|_| Error::Definition)?);
        Ok(hash.finalize().into())
    }

    pub fn provider(&self) -> Result<Provider> {
        Ok(Provider {
            kind: Kind::Managed,
            definition: self.digest()?,
            features: [Feature::Create, Feature::Destroy].into(),
            capabilities: self.capabilities.clone(),
            max_concurrency: self.max_concurrency,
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

/// Immutable identity read from the hypervisor's authoritative guest record.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Identity {
    pub host: String,
    pub owner: Fence,
    pub id: String,
    pub create_token: String,
    pub overlay: String,
}

/// VM settings the hypervisor must both enforce and attest.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Isolation {
    pub image_sha256: [u8; 32],
    pub mounts: Vec<MountPin>,
    pub network: Network,
    pub disk_mib: u32,
    pub memory_mib: u32,
    pub vcpus: u32,
    pub expires_at_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MountPin {
    pub guest_path: String,
    pub sha256: [u8; 32],
}

pub struct MountFile<'a> {
    pub guest_path: String,
    pub contents: &'a File,
}

pub struct Boot<'a> {
    pub host: &'a str,
    pub owner: &'a Fence,
    pub token: &'a str,
    pub overlay: String,
    pub isolation: Isolation,
    /// Read-only anonymous snapshots. Use positional reads.
    pub image: &'a File,
    pub mounts: Vec<MountFile<'a>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Guest {
    pub identity: Identity,
    pub isolation: Isolation,
    pub boot_ready: bool,
    pub drained: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Key {
    CreateToken(String),
    Guest(String),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Query {
    Current,
    Settle,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Lookup {
    pub host: String,
    pub owner: Fence,
    pub key: Key,
    pub operation: String,
    pub query: Query,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Evidence {
    Guest(Box<Guest>),
    /// Definitive absence of both guest and writable overlay for this lookup.
    Disposed,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Observation {
    pub lookup: Lookup,
    pub evidence: Evidence,
}

/// Trusted hypervisor transport. It receives no host credentials, environment,
/// home directory, or arbitrary host filesystem paths. It must enforce a
/// fresh isolated overlay and guest-only networking, persist ownership tags
/// across reboot, honor deadlines, and compare identity and quiescence
/// atomically before deleting a guest or overlay.
pub trait Hypervisor {
    fn create(&mut self, request: &Boot<'_>, deadline: Instant) -> Option<Observation>;
    fn lookup(&mut self, request: &Lookup, deadline: Instant) -> Option<Observation>;
    /// Compare the full immutable expected identity and recheck quiescence
    /// atomically with disposal. The guest may have drifted from its reviewed
    /// isolation. An observation that it was drained earlier is insufficient.
    fn dispose(
        &mut self,
        expected: &Guest,
        operation: &str,
        deadline: Instant,
    ) -> Option<Observation>;
}
