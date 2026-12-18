use crate::{model::id, store::Data, *};

pub(super) fn target(policy: &Policy, data: &Data, row: &Allocation) -> Result<InspectionTarget> {
    let Some(reuse) = &row.reused_host else {
        return Ok(InspectionTarget::Managed {
            owner: row.fence.clone(),
            resource: row.resource.clone().ok_or(Error::State)?,
        });
    };
    if let Some(host) = reuse.strip_prefix("static:") {
        let host = policy
            .statics
            .iter()
            .find(|entry| entry.host == host && entry.provider == row.fence.provider)
            .ok_or(Error::State)?;
        return Ok(InspectionTarget::Static {
            host: host.host.clone(),
            units: host.units,
        });
    }
    let shortage = reuse.strip_prefix("managed:").ok_or(Error::State)?;
    // Existing leases must still be drainable if their owner was cancelled
    // before the idle-selection fence excluded cancelled capacity.
    let owner = data
        .rows
        .get(shortage)
        .filter(|owner| {
            owner.fence.provider == row.fence.provider
                && owner.reused_host.is_none()
                && owner.phase == Phase::Ready
        })
        .ok_or(Error::State)?;
    Ok(InspectionTarget::Managed {
        owner: owner.fence.clone(),
        resource: owner.resource.clone().ok_or(Error::State)?,
    })
}

impl Ledger {
    pub(super) fn observe_result(
        &mut self,
        request: &EffectRequest,
        observation: Observation,
    ) -> Result<Allocation> {
        if observation.fence != request.fence
            || observation.operation != request.operation
            || observation.inspection != request.inspection
        {
            return Err(Error::Unknown);
        }
        self.mutate(|policy, data| {
            let row = data.rows.get(&request.fence.shortage).ok_or(Error::State)?;
            let pending = row.pending.as_ref().is_some_and(|(operation, effect)| {
                *operation == request.operation && *effect == request.effect
            });
            let inspection = request.effect == Effect::Inspect
                && row.phase == Phase::Draining
                && row.probe.as_deref() == Some(&request.operation);
            let bound = if inspection {
                let target = target(policy, data, row)?;
                request
                    .inspection
                    .as_ref()
                    .is_some_and(|inspection| inspection.target == target)
                    && request.resource.as_ref() == Some(&target.native_resource())
            } else {
                pending && row.resource == request.resource && request.inspection.is_none()
            };
            if row.fence != request.fence || !bound {
                return Err(Error::State);
            }
            if request.effect == Effect::Inspect && observation.presence == Presence::Absent {
                let Some(Inspection {
                    target: InspectionTarget::Managed { owner, .. },
                    ..
                }) = &request.inspection
                else {
                    return Err(Error::Unknown);
                };
                let original = data.rows.get_mut(&owner.shortage).ok_or(Error::State)?;
                tombstone(original);
                let borrower = data
                    .rows
                    .get_mut(&request.fence.shortage)
                    .ok_or(Error::State)?;
                tombstone(borrower);
                return Ok(borrower.clone());
            }
            let (phase, resource) = match (&request.effect, observation.presence) {
                (Effect::Create { units }, Presence::Present(resource))
                    if id(&resource.id) && resource.units == *units =>
                {
                    if data.rows.values().any(|other| {
                        other.fence.provider == row.fence.provider
                            && other
                                .resource
                                .as_ref()
                                .is_some_and(|previous| previous.id == resource.id)
                    }) {
                        return Err(Error::Unknown);
                    }
                    (Phase::Created, Some(resource))
                }
                (Effect::Resize { units }, Presence::Drained(resource))
                    if request.resource.as_ref().is_some_and(|prior| {
                        prior.id == resource.id
                            && (resource.units == *units || resource.units == prior.units)
                    }) =>
                {
                    (Phase::Drained, Some(resource))
                }
                (Effect::Inspect, Presence::Drained(resource))
                    if request.resource.as_ref() == Some(&resource) =>
                {
                    (Phase::Drained, Some(resource))
                }
                (Effect::Destroy, Presence::Drained(resource))
                    if request.resource.as_ref() == Some(&resource) =>
                {
                    (Phase::Drained, Some(resource))
                }
                (
                    Effect::Destroy | Effect::Create { .. } | Effect::Resize { .. },
                    Presence::Absent,
                ) => (Phase::Absent, None),
                _ => return Err(Error::Unknown),
            };
            let row = data
                .rows
                .get_mut(&request.fence.shortage)
                .ok_or(Error::State)?;
            row.pending = None;
            row.probe = None;
            row.phase = phase;
            if row.reused_host.is_none() {
                row.units = resource.as_ref().map_or(0, |resource| resource.units);
                // Preserve a tombstone of the last native identity to prevent ABA reuse.
                if resource.is_some() {
                    row.resource = resource;
                }
            }
            Ok(row.clone())
        })
    }
}

fn tombstone(row: &mut Allocation) {
    row.phase = Phase::Absent;
    row.pending = None;
    row.probe = None;
    row.units = 0;
}
