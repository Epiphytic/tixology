use std::time::Instant;

use tixology_agent_provider::{Effect, EffectRequest, Observation, Presence, Resource};

use super::{Cloud, CloudApi, Evidence, Instance, Lookup, LookupMode, Snapshot};

fn resource(instance: Instance) -> Resource {
    Resource {
        id: instance.identity.id,
        units: instance.placement.units,
    }
}

impl<A: CloudApi> Cloud<A> {
    pub(super) fn observe_snapshot(
        &self,
        request: &EffectRequest,
        lookup: &Lookup,
        snapshot: Snapshot,
    ) -> Option<Observation> {
        if snapshot.lookup != *lookup {
            return None;
        }
        let presence = match (lookup.mode, &request.effect, snapshot.evidence) {
            (LookupMode::Current, Effect::Inspect, Evidence::Instance(instance))
                if self.drained_precondition(request, lookup, &instance) =>
            {
                Presence::Drained(resource(*instance))
            }
            (LookupMode::Settle, Effect::Create { units }, Evidence::Applied(instance))
                if self.instance_matches(&instance, lookup)
                    && instance.placement.units == *units =>
            {
                Presence::Present(resource(*instance))
            }
            (LookupMode::Settle, Effect::Resize { units }, Evidence::Applied(instance))
                if self.instance_matches(&instance, lookup)
                    && instance.drained
                    && instance.placement.units == *units =>
            {
                Presence::Drained(resource(*instance))
            }
            (_, _, Evidence::Absent) => Presence::Absent,
            _ => return None,
        };
        Some(Observation {
            fence: request.fence.clone(),
            operation: request.operation.clone(),
            presence,
            inspection: request.inspection.clone(),
        })
    }

    pub(super) fn drained_precondition(
        &self,
        request: &EffectRequest,
        lookup: &Lookup,
        instance: &Instance,
    ) -> bool {
        instance.drained
            && self.instance_matches(instance, lookup)
            && request
                .resource
                .as_ref()
                .is_some_and(|prior| prior.units == instance.placement.units)
    }

    pub(super) fn observe_non_execution(
        &mut self,
        request: &EffectRequest,
        lookup: &Lookup,
        deadline: Instant,
    ) -> Option<Observation> {
        if lookup.mode != LookupMode::Settle || Instant::now() >= deadline {
            return None;
        }
        let current = Lookup {
            mode: LookupMode::Current,
            ..lookup.clone()
        };
        let snapshot = self.api.lookup(&current, deadline)?;
        if Instant::now() >= deadline || snapshot.lookup != current {
            return None;
        }
        let presence = match (&request.effect, snapshot.evidence) {
            (Effect::Create { .. } | Effect::Resize { .. } | Effect::Destroy, Evidence::Absent) => {
                Presence::Absent
            }
            (Effect::Destroy | Effect::Resize { .. }, Evidence::Instance(instance))
                if self.drained_precondition(request, &current, &instance) =>
            {
                Presence::Drained(resource(*instance))
            }
            _ => return None,
        };
        Some(Observation {
            fence: request.fence.clone(),
            operation: request.operation.clone(),
            presence,
            inspection: None,
        })
    }
}
