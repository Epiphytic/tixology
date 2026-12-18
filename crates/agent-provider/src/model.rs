use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

use crate::{Error, Permission, Request, Result, Scope, SignedGrant, SignedRequest};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Static,
    Managed,
}

#[derive(Clone, Copy, Debug, Ord, PartialOrd, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Feature {
    Create,
    Resize,
    Destroy,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provider {
    pub kind: Kind,
    /// Digest of the immutable config/template reviewed for this connector.
    pub definition: [u8; 32],
    pub features: BTreeSet<Feature>,
    pub capabilities: BTreeSet<String>,
    pub max_concurrency: u32,
    pub max_cost: u64,
    pub unit_cost: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticHost {
    pub provider: String,
    pub host: String,
    pub units: u32,
    pub capabilities: BTreeSet<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub project: String,
    pub operator: String,
    pub generation: u64,
    pub providers: BTreeMap<String, Provider>,
    pub statics: Vec<StaticHost>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Demand {
    pub shortage: String,
    pub capabilities: BTreeSet<String>,
    pub units: u32,
    /// Expected enrolled host signing identity for fresh managed capacity.
    pub host_key: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Reserve(Demand),
    Create,
    Enroll,
    Verify,
    Drain,
    Reconcile,
    Resize { units: u32 },
    Destroy,
    Cancel,
    Release,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    pub provider: String,
    pub shortage: String,
    pub nonce: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub action: Action,
}

pub struct Authorization {
    pub intent: Intent,
    pub grant: SignedGrant,
    pub signed: SignedRequest,
}

impl Intent {
    pub fn scope(&self, project: &str, generation: u64) -> Scope {
        let mut scope = provider_scope(project, &self.provider, generation);
        let action = match self.action {
            Action::Reserve(_) => "reserve",
            Action::Create => "create",
            Action::Enroll => "enroll",
            Action::Verify => "verify",
            Action::Drain => "drain",
            Action::Reconcile => "reconcile",
            Action::Resize { .. } => "resize",
            Action::Destroy => "destroy",
            Action::Cancel => "cancel",
            Action::Release => "release",
        };
        scope.resource.push('/');
        scope.resource.push_str(action);
        scope
    }

    pub fn request(&self, grant: &SignedGrant) -> Result<Request> {
        Ok(Request {
            actor: grant.grant.recipient.clone(),
            permission: Permission::Provision,
            grant_digest: grant.grant.digest().map_err(|_| Error::Authority)?,
            envelope_digest: digest(b"tixology/agent-provider/intent/v1\0", self)?,
        })
    }
}

pub fn provider_scope(project: &str, provider: &str, generation: u64) -> Scope {
    Scope {
        project: project.to_owned(),
        resource: format!("urn:tixology:managed:resource/provider/{provider}"),
        generation,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Reserved,
    Creating,
    Created,
    Enrolled,
    Ready,
    InUse,
    Draining,
    Drained,
    Resizing,
    Destroying,
    Absent,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fence {
    pub project: String,
    pub provider: String,
    pub generation: u64,
    pub shortage: String,
    pub token: [u8; 32],
    pub definition: [u8; 32],
    pub host_key: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Resource {
    /// Immutable connector-native identity, such as a Kubernetes UID.
    pub id: String,
    pub units: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Allocation {
    pub fence: Fence,
    pub demand: Demand,
    pub units: u32,
    pub phase: Phase,
    pub resource: Option<Resource>,
    pub reused_host: Option<String>,
    pub cancelled: bool,
    pub(crate) pending: Option<(String, Effect)>,
    pub(crate) probe: Option<String>,
    pub(crate) enrollment_expires: Option<u64>,
    #[serde(default)]
    pub(crate) provider_expires: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Effect {
    Create { units: u32 },
    Resize { units: u32 },
    Destroy,
    Inspect,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InspectionTarget {
    Managed { owner: Fence, resource: Resource },
    Static { host: String, units: u32 },
}

impl InspectionTarget {
    pub fn native_resource(&self) -> Resource {
        match self {
            Self::Managed { resource, .. } => resource.clone(),
            Self::Static { host, units } => Resource {
                id: host.clone(),
                units: *units,
            },
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Inspection {
    pub target: InspectionTarget,
    pub actor: String,
    pub grant_digest: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EffectRequest {
    pub fence: Fence,
    pub resource: Option<Resource>,
    /// Stable idempotency/polling key for this one external operation.
    pub operation: String,
    /// Time supplied by the trusted ledger for this call.
    pub now_ms: u64,
    /// Trusted adapters must bound the complete apply/observe call by this budget.
    pub timeout: std::time::Duration,
    pub effect: Effect,
    pub inspection: Option<Inspection>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Presence {
    Present(Resource),
    Drained(Resource),
    Absent,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Observation {
    pub fence: Fence,
    pub operation: String,
    pub presence: Presence,
    pub inspection: Option<Inspection>,
}

/// Trusted connector tied to one provider. An observation of absence must be
/// authoritative for the exact operation and rule out late resource creation.
/// A timed-out call returns no observation. The ledger never interrupts or
/// retries an effect on behalf of the connector.
pub trait Adapter {
    fn provider(&self) -> &str;
    fn definition(&self) -> [u8; 32];
    /// Pure local admission check. Never perform I/O or dispatch here.
    fn accepts(&self, _request: &EffectRequest) -> bool {
        true
    }
    /// Pure declaration of a provider-enforced expiry for a newly created resource.
    fn resource_expiry(&self) -> Option<u64> {
        None
    }
    fn apply(&mut self, request: &EffectRequest) -> Option<Observation>;
    fn observe(&mut self, request: &EffectRequest) -> Option<Observation>;
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Enrollment {
    pub fence: Fence,
    pub resource_id: String,
    pub capabilities: BTreeSet<String>,
    pub expires_at: u64,
}

impl Enrollment {
    pub fn request(&self) -> Result<Request> {
        Ok(Request {
            actor: self.fence.host_key.clone(),
            permission: Permission::Provision,
            grant_digest: self.fence.token,
            envelope_digest: digest(b"tixology/agent-provider/enrollment/v1\0", self)?,
        })
    }
}

pub(crate) fn digest(domain: &[u8], value: &impl Serialize) -> Result<[u8; 32]> {
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(serde_json::to_vec(value).map_err(|_| Error::Invalid)?);
    Ok(hash.finalize().into())
}

pub(crate) fn id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}
