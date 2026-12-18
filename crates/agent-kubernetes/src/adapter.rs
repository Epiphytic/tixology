use std::time::{Duration, Instant};

use tixology_agent_provider::{
    Adapter, Effect, EffectRequest, Fence, InspectionTarget, Observation, Presence, Resource,
};
use tixology_identity::managed_authority::valid_principal;

use crate::{
    CreatePod, DeletePod, Evidence, Kubernetes, KubernetesApi, Lookup, LookupMode, Pod, PodStatus,
    ScopeApi, ScopeState, Snapshot, Worker,
    definition::{hex_digest, identifier},
};

pub(crate) const MAX_IO: Duration = Duration::from_secs(5);

impl<A: KubernetesApi, S: ScopeApi> Adapter for Kubernetes<A, S> {
    fn provider(&self) -> &str {
        &self.definition.provider
    }
    fn definition(&self) -> [u8; 32] {
        self.pin
    }

    fn accepts(&self, request: &EffectRequest) -> bool {
        self.lookup_for(request).is_some()
            && match request.effect {
                Effect::Create { .. } => request.now_ms < self.definition.provision_until_ms,
                Effect::Destroy => true,
                _ => false,
            }
    }

    fn apply(&mut self, request: &EffectRequest) -> Option<Observation> {
        if !self.accepts(request) {
            return None;
        }
        let lookup = self.lookup_for(request)?;
        let deadline = Instant::now() + request.timeout.min(MAX_IO);
        let evidence = match lookup.mode {
            LookupMode::Create => {
                let manifest = self.definition.manifest(&lookup, &lookup.operation)?;
                let created = self.api.create(
                    &CreatePod {
                        lookup: lookup.clone(),
                        manifest,
                    },
                    deadline,
                )?;
                checked(&lookup, created, deadline)?
            }
            LookupMode::Delete => self.delete(&lookup, deadline)?,
            LookupMode::Current => return None,
        };
        self.observation(request, &lookup, evidence, deadline)
    }

    fn observe(&mut self, request: &EffectRequest) -> Option<Observation> {
        let lookup = self.lookup_for(request)?;
        let deadline = Instant::now() + request.timeout.min(MAX_IO);
        let evidence = self.lookup(&lookup, deadline)?;
        self.observation(request, &lookup, evidence, deadline)
    }
}

impl<A: KubernetesApi, S: ScopeApi> Kubernetes<A, S> {
    pub(crate) fn valid_fence(&self, fence: &Fence) -> bool {
        fence.provider == self.definition.provider
            && fence.project == self.definition.project
            && fence.definition == self.pin
            && fence.generation > 0
            && fence.token != [0; 32]
            && identifier(&fence.shortage)
            && valid_principal(&fence.host_key)
            && fence.host_key != self.definition.operator
    }

    fn lookup_for(&self, request: &EffectRequest) -> Option<Lookup> {
        if !self.valid_fence(&request.fence)
            || !hex_digest(&request.operation)
            || request.now_ms == 0
            || request.timeout.is_zero()
        {
            return None;
        }
        let (owner, mode, uid, units) =
            match (&request.effect, &request.inspection, &request.resource) {
                (Effect::Create { units }, None, None) => {
                    (&request.fence, LookupMode::Create, None, *units)
                }
                (Effect::Destroy, None, Some(resource)) => (
                    &request.fence,
                    LookupMode::Delete,
                    Some(&resource.id),
                    resource.units,
                ),
                (Effect::Inspect, Some(inspection), Some(resource)) => match &inspection.target {
                    InspectionTarget::Managed {
                        owner,
                        resource: declared,
                    } if declared == resource
                        && self.valid_fence(owner)
                        && owner.generation == request.fence.generation =>
                    {
                        (
                            owner,
                            LookupMode::Current,
                            Some(&resource.id),
                            resource.units,
                        )
                    }
                    _ => return None,
                },
                _ => return None,
            };
        self.definition.resources(units)?;
        if uid.is_some_and(|uid| !identifier(uid)) {
            return None;
        }
        Some(Lookup {
            address: self.definition.address(owner)?,
            owner: owner.clone(),
            operation: request.operation.clone(),
            uid: uid.cloned(),
            units,
            mode,
        })
    }

    pub(crate) fn lookup(&mut self, lookup: &Lookup, deadline: Instant) -> Option<Evidence> {
        if Instant::now() >= deadline {
            return None;
        }
        let snapshot = self.api.lookup(lookup, deadline)?;
        checked(lookup, snapshot, deadline)
    }

    pub(crate) fn matches(&self, pod: &Pod, lookup: &Lookup) -> bool {
        pod.worker.address == lookup.address
            && pod.worker.owner == lookup.owner
            && pod.worker.units == lookup.units
            && identifier(&pod.worker.uid)
            && identifier(&pod.resource_version)
            && lookup.uid.as_ref().is_none_or(|uid| *uid == pod.worker.uid)
            && hex_digest(&pod.create_operation)
            && (lookup.mode != LookupMode::Create || lookup.operation == pod.create_operation)
            && (!pod.execution_stopped || pod.status != PodStatus::Ready)
            && self
                .definition
                .manifest(lookup, &pod.create_operation)
                .as_ref()
                == Some(&pod.manifest)
    }

    pub(crate) fn scope(&mut self, worker: &Worker, deadline: Instant) -> Option<ScopeState> {
        if Instant::now() >= deadline {
            return None;
        }
        let evidence = self.scopes.inspect(worker, deadline)?;
        (Instant::now() < deadline && evidence.worker == *worker).then_some(evidence.state)
    }

    fn delete(&mut self, lookup: &Lookup, deadline: Instant) -> Option<Evidence> {
        let current = Lookup {
            mode: LookupMode::Current,
            ..lookup.clone()
        };
        let pod = match self.lookup(&current, deadline)? {
            Evidence::Gone { uid } if lookup.uid.as_ref() == Some(&uid) => {
                return Some(Evidence::Gone { uid });
            }
            Evidence::Pod(pod) if self.matches(&pod, &current) && stopped(&pod) => pod,
            _ => return None,
        };
        if self.scope(&pod.worker, deadline)? != ScopeState::Revoked || Instant::now() >= deadline {
            return None;
        }
        let delete = DeletePod {
            lookup: lookup.clone(),
            uid: pod.worker.uid,
            resource_version: pod.resource_version,
        };
        let snapshot = self.api.delete(&delete, deadline)?;
        checked(lookup, snapshot, deadline)
    }

    fn observation(
        &mut self,
        request: &EffectRequest,
        lookup: &Lookup,
        evidence: Evidence,
        deadline: Instant,
    ) -> Option<Observation> {
        let presence = match evidence {
            Evidence::Pod(pod) if self.matches(&pod, lookup) => {
                let resource = Resource {
                    id: pod.worker.uid.clone(),
                    units: pod.worker.units,
                };
                match lookup.mode {
                    LookupMode::Create => Presence::Present(resource),
                    LookupMode::Current
                        if stopped(&pod)
                            && self.scope(&pod.worker, deadline)? == ScopeState::Revoked =>
                    {
                        Presence::Drained(resource)
                    }
                    _ => return None,
                }
            }
            Evidence::NeverCreated if lookup.mode == LookupMode::Create => Presence::Absent,
            Evidence::Gone { uid } if lookup.uid.as_ref() == Some(&uid) => {
                let worker = Worker {
                    address: lookup.address.clone(),
                    owner: lookup.owner.clone(),
                    uid,
                    units: lookup.units,
                };
                if self.scope(&worker, deadline)? != ScopeState::Revoked {
                    return None;
                }
                Presence::Absent
            }
            _ => return None,
        };
        (Instant::now() < deadline).then(|| Observation {
            fence: request.fence.clone(),
            operation: request.operation.clone(),
            presence,
            inspection: request.inspection.clone(),
        })
    }
}

fn stopped(pod: &Pod) -> bool {
    pod.execution_stopped && matches!(pod.status, PodStatus::Evicted | PodStatus::Terminated)
}

fn checked(lookup: &Lookup, snapshot: Snapshot, deadline: Instant) -> Option<Evidence> {
    (Instant::now() < deadline && snapshot.lookup == *lookup).then_some(snapshot.evidence)
}
