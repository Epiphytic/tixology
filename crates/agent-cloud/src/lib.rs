//! Direct instance API operations for the managed capacity ledger.

pub mod budget;
mod evidence;
pub mod gcp;
pub mod simulator;

use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tixology_agent_provider::{
    Action, Adapter, Allocation, Authorization, Effect, EffectRequest, Feature, Fence,
    InspectionTarget, Kind, Ledger, Observation, Provider,
};

const MAX_LIFETIME_MS: u64 = 24 * 60 * 60 * 1_000;
const MAX_API_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Definition {
    pub provider: String,
    pub account: String,
    pub image: String,
    pub region: String,
    pub machines: BTreeMap<u32, String>,
    pub capabilities: BTreeSet<String>,
    /// Cost unit per machine unit for the approved lifetime.
    pub unit_cost: u64,
    pub max_instance_cost: u64,
    /// Concurrent reserved cost limit. This is not cumulative spend.
    pub max_total_cost: u64,
    pub max_concurrency: u32,
    pub provision_until_ms: u64,
    pub instance_expiry_ms: u64,
    pub resize: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidDefinition;

impl std::fmt::Display for InvalidDefinition {
    fn fmt(&self, format: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        format.write_str("invalid reviewed cloud definition")
    }
}

impl std::error::Error for InvalidDefinition {}

impl Definition {
    pub fn digest(&self) -> Result<[u8; 32], InvalidDefinition> {
        if ![&self.provider, &self.account, &self.image, &self.region]
            .iter()
            .all(|value| identifier(value))
            || self.machines.is_empty()
            || self.machines.len() > 32
            || self.capabilities.len() > 32
            || !self.capabilities.iter().all(|cap| identifier(cap))
            || self.unit_cost == 0
            || self.max_instance_cost > self.max_total_cost
            || !(1..=1024).contains(&self.max_concurrency)
            || self.provision_until_ms == 0
            || self.provision_until_ms >= self.instance_expiry_ms
            || self.instance_expiry_ms - self.provision_until_ms > MAX_LIFETIME_MS
            || !self.machines.iter().all(|(units, machine)| {
                *units > 0
                    && identifier(machine)
                    && self
                        .unit_cost
                        .checked_mul((*units).into())
                        .is_some_and(|cost| cost <= self.max_instance_cost)
            })
        {
            return Err(InvalidDefinition);
        }
        let mut hash = Sha256::new();
        hash.update(b"tixology/agent-cloud/definition/v1\0");
        hash.update(serde_json::to_vec(self).map_err(|_| InvalidDefinition)?);
        Ok(hash.finalize().into())
    }

    pub fn provider(&self) -> Result<Provider, InvalidDefinition> {
        let mut features = BTreeSet::from([Feature::Create, Feature::Destroy]);
        if self.resize {
            features.insert(Feature::Resize);
        }
        Ok(Provider {
            kind: Kind::Managed,
            definition: self.digest()?,
            features,
            capabilities: self.capabilities.clone(),
            max_concurrency: self.max_concurrency,
            max_cost: self.max_total_cost,
            unit_cost: self.unit_cost,
        })
    }
}

const MAX_IDENTIFIER_BYTES: usize = 128;

fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_IDENTIFIER_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Placement {
    pub account: String,
    pub image: String,
    pub region: String,
    pub machine: String,
    pub units: u32,
    pub expires_at_ms: u64,
}

/// Ownership metadata attached to the instance and immutable for its lifetime.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Identity {
    pub fence: Fence,
    pub create_token: String,
    /// Cloud-native immutable instance identity, normalized if necessary.
    pub id: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Instance {
    pub identity: Identity,
    pub placement: Placement,
    pub drained: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LookupKey {
    /// Provider request-token lookup, never a best-effort inventory page.
    CreateToken(String),
    Instance(String),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LookupMode {
    /// Exact inventory reads for preconditions and drain verification.
    Current,
    /// Definitive state of an operation. A pending or unknown operation
    /// is never represented as an instance or terminal absence.
    Settle,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Lookup {
    pub account: String,
    pub region: String,
    pub owner: Fence,
    pub key: LookupKey,
    pub mode: LookupMode,
    /// Request token for an unresolved create/resize/delete, or read fence.
    pub operation: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Create {
    pub owner: Fence,
    pub placement: Placement,
    pub token: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Change {
    pub expected: Instance,
    pub token: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Evidence {
    /// Exact inventory evidence. Valid only for Current lookups.
    Instance(Box<Instance>),
    /// Definitive completion of the exact create or resize operation.
    Applied(Box<Instance>),
    /// Authority guarantees this exact token never took effect and is
    /// permanently fenced against execution, including delayed requests.
    NotExecuted,
    /// A provider-confirmed terminal absence of this exact identity or token.
    /// It is invalid to construct this from an empty inventory page, a timeout,
    /// or an eventually consistent not-found result.
    Absent,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Snapshot {
    pub lookup: Lookup,
    pub evidence: Evidence,
}

/// Provider-specific transport. Honor the absolute deadline on every call,
/// including connection and response I/O. Credentials remain in this object.
/// Destructive operations must atomically compare immutable instance ownership
/// as part of dispatch. Resize/delete tokens must be idempotent. A Settle
/// lookup is read-only. Unknown tokens and ordinary inventory do not prove
/// non-execution. Return NotExecuted only with permanent provider fencing.
pub trait CloudApi {
    fn create(&mut self, request: &Create, deadline: Instant) -> Option<Snapshot>;
    fn lookup(&mut self, request: &Lookup, deadline: Instant) -> Option<Snapshot>;
    fn resize(
        &mut self,
        request: &Change,
        target: &Placement,
        deadline: Instant,
    ) -> Option<Snapshot>;
    fn delete(&mut self, request: &Change, deadline: Instant) -> Option<Snapshot>;
}

pub struct Cloud<A> {
    definition: Definition,
    digest: [u8; 32],
    api: A,
}

impl<A: CloudApi> Cloud<A> {
    pub fn new(definition: Definition, api: A) -> Result<Self, InvalidDefinition> {
        let digest = definition.digest()?;
        Ok(Self {
            definition,
            digest,
            api,
        })
    }

    /// Validate approved cloud machine sizes before creating a signed ledger
    /// reservation. Use this entry point for cloud-backed shortages.
    pub fn reserve(
        &self,
        ledger: &mut Ledger,
        auth: &Authorization,
        now_ms: u64,
    ) -> Result<Allocation, tixology_agent_provider::Error> {
        use tixology_agent_provider::Error;
        let Action::Reserve(demand) = &auth.intent.action else {
            return Err(Error::Invalid);
        };
        if auth.intent.provider != self.definition.provider
            || ledger
                .discover()
                .get(&self.definition.provider)
                .is_none_or(|spec| spec.definition != self.digest)
        {
            return Err(Error::Authority);
        }
        if self.placement(demand.units).is_none() {
            return Err(Error::Invalid);
        }
        ledger.reserve(auth, now_ms)
    }

    pub fn api_mut(&mut self) -> &mut A {
        &mut self.api
    }

    pub fn into_api(self) -> A {
        self.api
    }

    fn placement(&self, units: u32) -> Option<Placement> {
        Some(Placement {
            account: self.definition.account.clone(),
            image: self.definition.image.clone(),
            region: self.definition.region.clone(),
            machine: self.definition.machines.get(&units)?.clone(),
            units,
            expires_at_ms: self.definition.instance_expiry_ms,
        })
    }

    fn lookup_request(&self, request: &EffectRequest) -> Option<Lookup> {
        if request.fence.provider != self.definition.provider
            || request.fence.definition != self.digest
            || request.now_ms == 0
            || request.timeout.is_zero()
            || !identifier(&request.operation)
        {
            return None;
        }
        let (owner, key) = match (&request.effect, &request.inspection, &request.resource) {
            (Effect::Create { .. }, None, None) => (
                request.fence.clone(),
                LookupKey::CreateToken(request.operation.clone()),
            ),
            (Effect::Resize { .. } | Effect::Destroy, None, Some(resource)) => (
                request.fence.clone(),
                LookupKey::Instance(resource.id.clone()),
            ),
            (Effect::Inspect, Some(inspection), Some(resource)) => match &inspection.target {
                InspectionTarget::Managed {
                    owner,
                    resource: owned,
                } if owned == resource
                    && owner.provider == request.fence.provider
                    && owner.project == request.fence.project
                    && owner.generation == request.fence.generation
                    && owner.definition == request.fence.definition =>
                {
                    (owner.clone(), LookupKey::Instance(resource.id.clone()))
                }
                _ => return None,
            },
            _ => return None,
        };
        Some(Lookup {
            account: self.definition.account.clone(),
            region: self.definition.region.clone(),
            owner,
            key,
            mode: if request.effect == Effect::Inspect {
                LookupMode::Current
            } else {
                LookupMode::Settle
            },
            operation: request.operation.clone(),
        })
    }

    fn instance_matches(&self, instance: &Instance, lookup: &Lookup) -> bool {
        instance.identity.fence == lookup.owner
            && identifier(&instance.identity.id)
            && identifier(&instance.identity.create_token)
            && self.placement(instance.placement.units).as_ref() == Some(&instance.placement)
            && match &lookup.key {
                LookupKey::CreateToken(token) => instance.identity.create_token == *token,
                LookupKey::Instance(id) => instance.identity.id == *id,
            }
    }

    fn live(&self, request: &EffectRequest) -> bool {
        request.now_ms < self.definition.provision_until_ms
            && self
                .definition
                .instance_expiry_ms
                .saturating_sub(request.now_ms)
                <= MAX_LIFETIME_MS
    }

    fn dispatch(
        &mut self,
        request: &EffectRequest,
        lookup: &Lookup,
        deadline: Instant,
    ) -> Option<Snapshot> {
        match request.effect {
            Effect::Create { units } if self.live(request) => self.api.create(
                &Create {
                    owner: request.fence.clone(),
                    placement: self.placement(units)?,
                    token: request.operation.clone(),
                },
                deadline,
            ),
            Effect::Resize { .. } | Effect::Destroy => {
                let current = Lookup {
                    mode: LookupMode::Current,
                    ..lookup.clone()
                };
                let result = self.api.lookup(&current, deadline)?;
                if Instant::now() >= deadline || result.lookup != current {
                    return None;
                }
                let Evidence::Instance(expected) = result.evidence else {
                    return None;
                };
                if !self.drained_precondition(request, &current, &expected) {
                    return None;
                }
                let expected = *expected;
                let change = Change {
                    expected,
                    token: request.operation.clone(),
                };
                match request.effect {
                    Effect::Resize { units } if self.definition.resize && self.live(request) => {
                        self.api.resize(&change, &self.placement(units)?, deadline)
                    }
                    Effect::Destroy => self.api.delete(&change, deadline),
                    _ => None,
                }
            }
            _ => None,
        }
    }
}

impl<A: CloudApi> Adapter for Cloud<A> {
    fn provider(&self) -> &str {
        &self.definition.provider
    }
    fn definition(&self) -> [u8; 32] {
        self.digest
    }

    fn accepts(&self, request: &EffectRequest) -> bool {
        self.lookup_request(request).is_some()
            && match request.effect {
                Effect::Create { units } => self.live(request) && self.placement(units).is_some(),
                Effect::Resize { units } => {
                    self.definition.resize && self.live(request) && self.placement(units).is_some()
                }
                Effect::Destroy => true,
                Effect::Inspect => false,
            }
    }

    fn resource_expiry(&self) -> Option<u64> {
        Some(self.definition.instance_expiry_ms)
    }

    fn apply(&mut self, request: &EffectRequest) -> Option<Observation> {
        if !self.accepts(request) {
            return None;
        }
        let lookup = self.lookup_request(request)?;
        let deadline = Instant::now() + request.timeout.min(MAX_API_TIMEOUT);
        let result = self.dispatch(request, &lookup, deadline)?;
        (Instant::now() < deadline)
            .then(|| self.observe_snapshot(request, &lookup, result))
            .flatten()
    }

    fn observe(&mut self, request: &EffectRequest) -> Option<Observation> {
        let lookup = self.lookup_request(request)?;
        let deadline = Instant::now() + request.timeout.min(MAX_API_TIMEOUT);
        let result = self.api.lookup(&lookup, deadline)?;
        if Instant::now() >= deadline || result.lookup != lookup {
            return None;
        }
        if result.evidence == Evidence::NotExecuted {
            return self.observe_non_execution(request, &lookup, deadline);
        }
        self.observe_snapshot(request, &lookup, result)
    }
}
