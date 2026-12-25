use std::time::{Duration, Instant};

use tixology_agent_provider::{
    Adapter, Effect, EffectRequest, InspectionTarget, Observation as Receipt, Presence, Resource,
};

use crate::{
    files::Materials,
    model::{MAX_LIFETIME_MS, identifier},
    *,
};

pub(crate) const MAX_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const MAX_CREATE_TIMEOUT: Duration = Duration::from_secs(120);

pub struct LocalVm<H> {
    definition: Definition,
    digest: [u8; 32],
    isolation: Isolation,
    materials: Option<Materials>,
    hypervisor: H,
}

impl<H: Hypervisor> LocalVm<H> {
    /// Open exact-identity reconciliation and teardown without reading images.
    pub fn open(definition: Definition, hypervisor: H) -> Result<Self> {
        let digest = definition.digest()?;
        let isolation = Isolation {
            image_sha256: definition.image_sha256,
            mounts: definition
                .mounts
                .iter()
                .map(|mount| MountPin {
                    guest_path: format!("/mnt/tix/{}", mount.target),
                    sha256: mount.sha256,
                })
                .collect(),
            network: definition.network.clone(),
            disk_mib: definition.disk_mib,
            memory_mib: definition.memory_mib,
            vcpus: definition.vcpus,
            expires_at_ms: definition.guest_expiry_ms,
        };
        Ok(Self {
            definition,
            digest,
            isolation,
            materials: None,
            hypervisor,
        })
    }

    /// Snapshot reviewed image and explicit exports for guest creation.
    pub fn prepare(&mut self) -> Result<()> {
        self.materials = None;
        self.materials = Some(Materials::prepare(&self.definition)?);
        Ok(())
    }

    pub fn into_hypervisor(self) -> H {
        self.hypervisor
    }

    fn query(&self, request: &EffectRequest) -> Option<Lookup> {
        let fence = &request.fence;
        if fence.provider != self.definition.provider
            || fence.definition != self.digest
            || !identifier(&request.operation)
            || request.timeout.is_zero()
            || request.now_ms == 0
        {
            return None;
        }
        let (owner, key, query) = match (&request.effect, &request.resource, &request.inspection) {
            (Effect::Create { units: 1 }, None, None) => (
                fence.clone(),
                Key::CreateToken(request.operation.clone()),
                Query::Settle,
            ),
            (Effect::Destroy, Some(resource), None) if resource.units == 1 => (
                fence.clone(),
                Key::Guest(resource.id.clone()),
                Query::Settle,
            ),
            (Effect::Inspect, Some(resource), Some(proof)) => match &proof.target {
                InspectionTarget::Managed {
                    owner,
                    resource: owned,
                } if resource.units == 1
                    && resource == owned
                    && owner.project == fence.project
                    && owner.provider == fence.provider
                    && owner.generation == fence.generation
                    && owner.definition == fence.definition =>
                {
                    (
                        owner.clone(),
                        Key::Guest(resource.id.clone()),
                        Query::Current,
                    )
                }
                _ => return None,
            },
            _ => return None,
        };
        Some(Lookup {
            host: self.definition.host.clone(),
            owner,
            key,
            operation: request.operation.clone(),
            query,
        })
    }

    fn matches_identity(identity: &Identity, lookup: &Lookup) -> bool {
        identity.host == lookup.host
            && identity.owner == lookup.owner
            && identifier(&identity.id)
            && identifier(&identity.create_token)
            && identity.overlay == overlay(&identity.create_token)
            && match &lookup.key {
                Key::CreateToken(token) => identity.create_token == *token,
                Key::Guest(id) => identity.id == *id,
            }
    }

    fn receipt(
        &self,
        request: &EffectRequest,
        lookup: &Lookup,
        observation: Observation,
    ) -> Option<Receipt> {
        if observation.lookup != *lookup {
            return None;
        }
        let presence = match observation.evidence {
            Evidence::Guest(guest)
                if Self::matches_identity(&guest.identity, lookup)
                    && guest.isolation == self.isolation =>
            {
                let resource = Resource {
                    id: guest.identity.id,
                    units: 1,
                };
                match request.effect {
                    Effect::Create { .. } if guest.boot_ready => Presence::Present(resource),
                    Effect::Destroy | Effect::Inspect if guest.drained => {
                        Presence::Drained(resource)
                    }
                    _ => return None,
                }
            }
            Evidence::Disposed => Presence::Absent,
            _ => return None,
        };
        Some(Receipt {
            fence: request.fence.clone(),
            operation: request.operation.clone(),
            presence,
            inspection: request.inspection.clone(),
        })
    }

    fn create(&mut self, request: &EffectRequest, deadline: Instant) -> Option<Observation> {
        let files = self.materials.as_ref()?;
        let mounts = self
            .isolation
            .mounts
            .iter()
            .zip(&files.mounts)
            .map(|(pin, contents)| MountFile {
                guest_path: pin.guest_path.clone(),
                contents,
            })
            .collect();
        self.hypervisor.create(
            &Boot {
                host: &self.definition.host,
                owner: &request.fence,
                token: &request.operation,
                overlay: overlay(&request.operation),
                isolation: self.isolation.clone(),
                image: &files.image,
                mounts,
            },
            deadline,
        )
    }

    fn destroy(&mut self, lookup: &Lookup, deadline: Instant) -> Option<Observation> {
        let current = Lookup {
            query: Query::Current,
            ..lookup.clone()
        };
        let observation = self.hypervisor.lookup(&current, deadline)?;
        if Instant::now() >= deadline || observation.lookup != current {
            return None;
        }
        match observation.evidence {
            Evidence::Guest(guest)
                if guest.drained && Self::matches_identity(&guest.identity, &current) =>
            {
                self.hypervisor.dispose(&guest, &lookup.operation, deadline)
            }
            Evidence::Disposed => Some(Observation {
                lookup: lookup.clone(),
                evidence: Evidence::Disposed,
            }),
            _ => None,
        }
    }
}

fn overlay(token: &str) -> String {
    format!("tix-overlay-{token}")
}

impl<H: Hypervisor> Adapter for LocalVm<H> {
    fn provider(&self) -> &str {
        &self.definition.provider
    }
    fn definition(&self) -> [u8; 32] {
        self.digest
    }

    fn resource_expiry(&self) -> Option<u64> {
        Some(self.definition.guest_expiry_ms)
    }

    fn accepts(&self, request: &EffectRequest) -> bool {
        self.query(request).is_some()
            && match request.effect {
                Effect::Create { .. } => {
                    self.materials.is_some()
                        && request.now_ms < self.definition.provision_until_ms
                        && self.definition.guest_expiry_ms - request.now_ms <= MAX_LIFETIME_MS
                }
                Effect::Destroy => true,
                _ => false,
            }
    }

    fn apply(&mut self, request: &EffectRequest) -> Option<Receipt> {
        if !self.accepts(request) {
            return None;
        }
        let lookup = self.query(request)?;
        let cap = match request.effect {
            Effect::Create { .. } => MAX_CREATE_TIMEOUT,
            _ => MAX_TIMEOUT,
        };
        let deadline = Instant::now() + request.timeout.min(cap);
        let observed = match request.effect {
            Effect::Create { .. } => self.create(request, deadline),
            Effect::Destroy => self.destroy(&lookup, deadline),
            _ => None,
        }?;
        (Instant::now() < deadline)
            .then(|| self.receipt(request, &lookup, observed))
            .flatten()
    }

    fn observe(&mut self, request: &EffectRequest) -> Option<Receipt> {
        let lookup = self.query(request)?;
        let deadline = Instant::now() + request.timeout.min(MAX_TIMEOUT);
        let observed = self.hypervisor.lookup(&lookup, deadline)?;
        (Instant::now() < deadline)
            .then(|| self.receipt(request, &lookup, observed))
            .flatten()
    }
}
