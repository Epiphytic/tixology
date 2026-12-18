use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

use tixology_agent_provider::{
    Adapter, Effect, EffectRequest, Fence, InspectionTarget, Observation, Presence, Resource,
};

use crate::{model::identifier, *};

const MAX_TIMEOUT: Duration = Duration::from_secs(5);

pub struct Terraform<B> {
    definition: Definition,
    digest: [u8; 32],
    plans: BTreeMap<Verb, ApprovedPlan>,
    backend: B,
}

impl<B: Backend> Terraform<B> {
    pub fn open(definition: Definition, backend: B) -> Result<Self> {
        let digest = definition.digest()?;
        Ok(Self {
            definition,
            digest,
            plans: BTreeMap::new(),
            backend,
        })
    }

    /// Register the separately reviewed plan for one exact owned operation.
    /// On restart register that same review before reconciling a pending apply.
    pub fn approve(&mut self, approved: ApprovedPlan) -> Result<()> {
        let review = &approved.review;
        let projection = &review.projection;
        let [change] = projection.changes.as_slice() else {
            return Err(Error::Review);
        };
        if !matches!(change.verb, Verb::Create | Verb::Delete)
            || change.address != self.definition.address
            || projection.workspace != self.definition.workspace
            || review.owner.provider != self.definition.provider
            || review.owner.definition != self.digest
            || !matches_reviewed_plan(&approved.saved_plan, review.plan_sha256)
            || approved.approval.request != review.request(&self.definition.reviewer)?
            || approved.approval.verify().is_err()
            || self.plans.contains_key(&change.verb)
        {
            return Err(Error::Review);
        }
        self.plans.insert(change.verb, approved);
        Ok(())
    }

    pub fn into_backend(self) -> B {
        self.backend
    }

    fn scope(&self, request: &EffectRequest) -> bool {
        request.fence.provider == self.definition.provider
            && request.fence.definition == self.digest
            && identifier(&request.operation)
            && request.now_ms != 0
            && !request.timeout.is_zero()
    }

    fn plan(&self, request: &EffectRequest, live: bool) -> Option<&ApprovedPlan> {
        if !self.scope(request) || request.inspection.is_some() {
            return None;
        }
        let verb = match (&request.effect, &request.resource) {
            (Effect::Create { units: 1 }, None) => Verb::Create,
            (Effect::Destroy, Some(resource))
                if resource.units == 1 && identifier(&resource.id) =>
            {
                Verb::Delete
            }
            _ => return None,
        };
        let approved = self.plans.get(&verb)?;
        let review = &approved.review;
        if review.owner != request.fence
            || (live
                && (request.now_ms < review.issued_at_ms
                    || request.now_ms >= review.expires_at_ms
                    || (verb == Verb::Create
                        && request.now_ms >= self.definition.provision_until_ms)))
        {
            return None;
        }
        Some(approved)
    }

    fn apply_reviewed(&mut self, request: &EffectRequest) -> Option<Observation> {
        let review = &self.plan(request, true)?.review;
        let verb = review.projection.changes[0].verb;
        let approved = self.plans.get(&verb)?;
        let mut expires_at = review.expires_at_ms;
        if verb == Verb::Create {
            expires_at = expires_at.min(self.definition.provision_until_ms);
        }
        let deadline = deadline(request)
            .min(Instant::now() + Duration::from_millis(expires_at - request.now_ms));
        let mut locked = self.backend.lock(&self.definition.workspace, deadline)?;
        let state = state(&mut locked, &self.definition, deadline)?;
        if !before(&state, &approved.review, &self.definition.address)
            || locked.inspect_plan(&approved.saved_plan, deadline)? != approved.review.projection
            || Instant::now() >= deadline
        {
            return None;
        }
        let current = state.entries.get(&self.definition.address);
        match (&request.effect, current) {
            (Effect::Create { .. }, None) => {}
            (Effect::Destroy, Some(entry))
                if owned(entry, &request.fence, request.resource.as_ref())
                    && locked.drained(entry, deadline) => {}
            _ => return None,
        }
        let operation = Apply {
            operation: &request.operation,
            review: &approved.review,
            review_digest: approved.review.digest().ok()?,
            saved_plan: &approved.saved_plan,
        };
        if Instant::now() >= deadline || !locked.apply(&operation, deadline) {
            return None;
        }
        settle(
            &mut locked,
            &self.definition,
            request,
            &approved.review,
            deadline,
        )
    }

    fn recover(&mut self, request: &EffectRequest) -> Option<Observation> {
        let verb = self.plan(request, false)?.review.projection.changes[0].verb;
        let approved = self.plans.get(&verb)?;
        let deadline = deadline(request);
        let mut locked = self.backend.lock(&self.definition.workspace, deadline)?;
        settle(
            &mut locked,
            &self.definition,
            request,
            &approved.review,
            deadline,
        )
    }

    fn inspect(&mut self, request: &EffectRequest) -> Option<Observation> {
        if !self.scope(request) {
            return None;
        }
        let proof = request.inspection.as_ref()?;
        let InspectionTarget::Managed { owner, resource } = &proof.target else {
            return None;
        };
        if owner.project != request.fence.project
            || owner.provider != request.fence.provider
            || owner.definition != request.fence.definition
            || owner.generation != request.fence.generation
            || request.resource.as_ref() != Some(resource)
        {
            return None;
        }
        let deadline = deadline(request);
        let mut locked = self.backend.lock(&self.definition.workspace, deadline)?;
        let state = state(&mut locked, &self.definition, deadline)?;
        let entry = state.entries.get(&self.definition.address)?;
        if !owned(entry, owner, Some(resource))
            || !locked.drained(entry, deadline)
            || Instant::now() >= deadline
        {
            return None;
        }
        Some(receipt(request, Presence::Drained(resource.clone())))
    }
}

impl<B: Backend> Adapter for Terraform<B> {
    fn provider(&self) -> &str {
        &self.definition.provider
    }
    fn definition(&self) -> [u8; 32] {
        self.digest
    }
    fn accepts(&self, request: &EffectRequest) -> bool {
        self.plan(request, true).is_some()
    }
    fn apply(&mut self, request: &EffectRequest) -> Option<Observation> {
        self.apply_reviewed(request)
    }
    fn observe(&mut self, request: &EffectRequest) -> Option<Observation> {
        if request.effect == Effect::Inspect {
            self.inspect(request)
        } else {
            self.recover(request)
        }
    }
}

fn deadline(request: &EffectRequest) -> Instant {
    Instant::now() + request.timeout.min(MAX_TIMEOUT)
}

fn state(
    locked: &mut impl LockedWorkspace,
    definition: &Definition,
    deadline: Instant,
) -> Option<State> {
    if locked.workspace() != &definition.workspace || Instant::now() >= deadline {
        return None;
    }
    let current = locked.state(deadline)?;
    if current.workspace != definition.workspace || Instant::now() >= deadline {
        return None;
    }
    Some(current)
}

fn before(state: &State, review: &Review, address: &str) -> bool {
    state.serial == review.projection.prior_serial
        && state.digest().ok() == Some(review.projection.prior_digest)
        && state.untouched_digest(address).ok() == Some(review.untouched_digest)
}

fn owned(entry: &Entry, fence: &Fence, expected: Option<&Resource>) -> bool {
    entry.owner.as_ref() == Some(fence)
        && identifier(&entry.id)
        && entry.units == 1
        && expected.is_none_or(|resource| entry.id == resource.id && entry.units == resource.units)
}

fn settle(
    locked: &mut impl LockedWorkspace,
    definition: &Definition,
    request: &EffectRequest,
    review: &Review,
    deadline: Instant,
) -> Option<Observation> {
    if locked.workspace() != &definition.workspace || Instant::now() >= deadline {
        return None;
    }
    let completion = locked.completion(&request.operation, deadline)?;
    if completion.operation != request.operation
        || completion.review_digest != review.digest().ok()?
    {
        return None;
    }
    let state = state(locked, definition, deadline)?;
    let current_digest = state.digest().ok()?;
    if completion.state_digest == [0; 32] {
        return None;
    }
    let current = state.entries.get(&definition.address);
    let presence = match completion.outcome {
        Outcome::Applied
            if current_digest == completion.state_digest
                && state.serial == review.projection.prior_serial + 1
                && state.untouched_digest(&definition.address).ok()
                    == Some(review.untouched_digest) =>
        {
            match (&request.effect, current) {
                (Effect::Create { .. }, Some(entry)) if owned(entry, &request.fence, None) => {
                    Presence::Present(Resource {
                        id: entry.id.clone(),
                        units: entry.units,
                    })
                }
                (Effect::Destroy, None) => Presence::Absent,
                _ => return None,
            }
        }
        Outcome::NoEffect if state.serial >= review.projection.prior_serial => {
            // The backend has fenced this token permanently. Unrelated state may
            // advance, but the exact owned resource must still agree with no effect.
            if state.entries.iter().any(|(address, entry)| {
                address != &definition.address && entry.owner.as_ref() == Some(&request.fence)
            }) {
                return None;
            }
            match (&request.effect, current) {
                (Effect::Create { .. }, None) => Presence::Absent,
                (Effect::Destroy, Some(entry))
                    if owned(entry, &request.fence, request.resource.as_ref())
                        && locked.drained(entry, deadline) =>
                {
                    Presence::Drained(request.resource.clone()?)
                }
                _ => return None,
            }
        }
        _ => return None,
    };
    (Instant::now() < deadline).then(|| receipt(request, presence))
}

fn receipt(request: &EffectRequest, presence: Presence) -> Observation {
    Observation {
        fence: request.fence.clone(),
        operation: request.operation.clone(),
        presence,
        inspection: request.inspection.clone(),
    }
}
