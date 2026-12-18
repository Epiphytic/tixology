use std::{collections::BTreeSet, time::Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tixology_agent_provider::{Fence, Permission, Request, SignedRequest};

use crate::definition::{hash, identifier};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Definition {
    pub provider: String,
    pub project: String,
    pub operator: String,
    pub cluster: String,
    pub namespace: String,
    pub worker_account: String,
    pub controller_account: String,
    pub image: String,
    pub cpu_millis_per_unit: u32,
    pub memory_mib_per_unit: u32,
    pub storage_mib_per_unit: u32,
    pub max_units: u32,
    pub max_concurrency: u32,
    pub unit_cost: u64,
    pub max_cost: u64,
    pub max_active_seconds: u32,
    pub provision_until_ms: u64,
    pub capabilities: BTreeSet<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidDefinition;

impl std::fmt::Display for InvalidDefinition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("invalid or unreviewed Kubernetes workload definition")
    }
}

impl std::error::Error for InvalidDefinition {}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Address {
    pub cluster: String,
    pub namespace: String,
    pub name: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Worker {
    pub address: Address,
    pub owner: Fence,
    pub uid: String,
    pub units: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LookupMode {
    Current,
    Create,
    Delete,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Lookup {
    pub address: Address,
    pub owner: Fence,
    pub operation: String,
    pub uid: Option<String>,
    pub units: u32,
    pub mode: LookupMode,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreatePod {
    pub lookup: Lookup,
    pub manifest: Value,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeletePod {
    pub lookup: Lookup,
    pub uid: String,
    pub resource_version: String,
}

impl DeletePod {
    pub fn options(&self) -> Value {
        serde_json::json!({ "apiVersion": "v1", "kind": "DeleteOptions", "propagationPolicy": "Foreground",
            "preconditions": { "uid": self.uid, "resourceVersion": self.resource_version }
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PodStatus {
    Pending,
    Ready,
    Evicted,
    Terminating,
    Terminated,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Pod {
    pub worker: Worker,
    pub create_operation: String,
    pub resource_version: String,
    pub status: PodStatus,
    pub execution_stopped: bool,
    pub manifest: Value,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Evidence {
    Pod(Box<Pod>),
    /// An ordinary not-found observation, without an execution fence.
    Missing,
    /// The exact create definitively failed and cannot take effect later.
    NeverCreated,
    /// The exact UID is absent and its execution is positively fenced.
    Gone {
        uid: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Snapshot {
    pub lookup: Lookup,
    pub evidence: Evidence,
}

/// Transport pinned to one authenticated API server. Honor the absolute
/// deadline for complete I/O, including limits on response bytes. The caller
/// retains bootstrap and API credentials in the transport. Return observed
/// Pod state, never request-echoed facts. Creation uses the fixed name and
/// operation. Deletion must atomically enforce the supplied preconditions.
pub trait KubernetesApi {
    fn cluster(&self) -> &str;
    fn create(&mut self, request: &CreatePod, deadline: Instant) -> Option<Snapshot>;
    fn lookup(&mut self, request: &Lookup, deadline: Instant) -> Option<Snapshot>;
    fn delete(&mut self, request: &DeletePod, deadline: Instant) -> Option<Snapshot>;
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claim {
    pub task: String,
    pub operation: String,
    pub grant: String,
    pub generation: String,
    pub expires_at: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ScopeState {
    Enabled {
        grant: String,
        expires_at: u64,
        claim: Option<Claim>,
    },
    Revoked,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScopeEvidence {
    pub worker: Worker,
    pub state: ScopeState,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Retirement {
    pub worker: Worker,
    pub issued_at: u64,
    pub expires_at: u64,
}

impl Retirement {
    pub fn request(&self, operator: &str) -> tixology_agent_provider::Result<Request> {
        use tixology_agent_provider::Error;
        if !identifier(&self.worker.uid)
            || self.issued_at == 0
            || !self
                .expires_at
                .checked_sub(self.issued_at)
                .is_some_and(|ttl| (1..=300_000).contains(&ttl))
        {
            return Err(Error::Authority);
        }
        Ok(Request {
            actor: operator.into(),
            permission: Permission::Provision,
            grant_digest: hash(b"tixology/kubernetes/worker-scope/v1\0", &self.worker)
                .map_err(|_| Error::Invalid)?,
            envelope_digest: hash(b"tixology/kubernetes/retirement/v1\0", self)
                .map_err(|_| Error::Invalid)?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Revoke {
    pub retirement: Retirement,
    pub signed: SignedRequest,
    pub operation: String,
}

/// Independent authenticated broker authority. Enrollment grants and claims
/// bind the entire worker, including UID and a dedicated fresh principal.
/// `Revoked` proves every grant for that worker is unusable and fenced against
/// delayed enrollment. Revocation uses an immutable operation key and must
/// be idempotent. Never infer revocation from absence or an expired response.
pub trait ScopeApi {
    fn inspect(&mut self, worker: &Worker, deadline: Instant) -> Option<ScopeEvidence>;
    fn revoke(&mut self, request: &Revoke, deadline: Instant) -> Option<ScopeEvidence>;
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WorkloadStatus {
    Present(PodStatus),
    Replaced { uid: String },
    Gone,
}
