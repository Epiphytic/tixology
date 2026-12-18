use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use tixology_identity::managed_authority::valid_principal;

use crate::{checkpoint::Checkpoint, signing::verify, *};

/// An enrolled permanent host. State changes require a signed operation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Host {
    pub(crate) spec: HostSpec,
    pub(crate) state: HostState,
    pub(crate) generation: u64,
    pub(crate) generation_started_at: u64,
    pub(crate) lifecycle_sequence: u64,
    pub(crate) capacity: Option<Capacity>,
    pub(crate) work: BTreeMap<String, Reservation>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Reservation {
    pub(crate) revision: u64,
    pub(crate) budget: Budget,
}

impl Host {
    pub fn spec(&self) -> &HostSpec {
        &self.spec
    }

    pub fn state(&self) -> HostState {
        self.state
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn lifecycle_sequence(&self) -> u64 {
        self.lifecycle_sequence
    }

    pub(crate) fn allocated(&self) -> Option<Budget> {
        self.work
            .values()
            .try_fold(Budget::ZERO, |sum, reservation| {
                sum.plus(reservation.budget)
            })
    }

    fn available(&self, now: u64) -> Result<Budget> {
        if self.state != HostState::Ready || !self.spec.operations.contains(&Operation::Admit) {
            return Err(Error::Lifecycle);
        }
        let capacity = self.capacity.as_ref().ok_or(Error::Stale)?;
        if !(capacity.issued_at..capacity.expires_at).contains(&now) {
            return Err(Error::Stale);
        }
        capacity
            .total
            .remaining(self.allocated().ok_or(Error::Capacity)?)
            .ok_or(Error::Capacity)
    }

    fn matches(&self, requirement: &Requirement) -> bool {
        self.spec.os == requirement.os
            && self.spec.arch == requirement.arch
            && self.spec.sandboxes.contains(&requirement.sandbox)
            && self.spec.runtimes.contains_key(&requirement.runtime)
            && requirement.capabilities.is_subset(&self.spec.capabilities)
    }
}

pub struct Registry {
    pub(crate) state: Checkpoint,
    pub(crate) clock_floor: u64,
}

impl Registry {
    /// Explicitly start a new registry. An existing project must restore
    /// against its independently retained checkpoint anchor.
    pub fn new(project: &str, operator: &str) -> Result<Self> {
        if !token(project) || !valid_principal(operator) {
            return Err(Error::Identity);
        }
        Ok(Self {
            state: Checkpoint::empty(project, operator),
            clock_floor: 0,
        })
    }

    pub fn host(&self, host_id: &str) -> Option<&Host> {
        self.state.hosts.get(host_id)
    }

    pub fn revision(&self) -> u64 {
        self.state.revision
    }

    pub fn enroll(&mut self, record: &Signed<Enrollment>) -> Result<()> {
        let revision = self.next_revision()?;
        let Enrollment { project, host } = &record.value;
        self.project(project)?;
        validate_spec(host, &self.state.operator)?;
        verify(record, &self.state.operator)?;
        if self.state.hosts.values().any(|entry| {
            entry.spec.id == host.id
                || entry.spec.dedicated_account == host.dedicated_account
                || entry.spec.public_key == host.public_key
        }) {
            return Err(Error::Conflict);
        }
        if self.state.hosts.len() >= MAX_HOSTS {
            return Err(Error::Limit);
        }
        self.state.hosts.insert(
            host.id.clone(),
            Host {
                spec: host.clone(),
                state: HostState::Ready,
                generation: 1,
                generation_started_at: 0,
                lifecycle_sequence: 0,
                capacity: None,
                work: BTreeMap::new(),
            },
        );
        self.state.revision = revision;
        Ok(())
    }

    pub fn update_capacity(&mut self, record: &Signed<Capacity>, now: u64) -> Result<()> {
        let revision = self.next_revision()?;
        self.clock(now)?;
        let capacity = &record.value;
        self.project(&capacity.project)?;
        let host = self
            .state
            .hosts
            .get_mut(&capacity.host)
            .ok_or(Error::MissingHost)?;
        verify(record, &host.spec.public_key)?;
        if capacity.generation != host.generation {
            return Err(Error::Generation);
        }
        if host.state != HostState::Ready {
            return Err(Error::Lifecycle);
        }
        if capacity.sequence == 0
            || host.capacity.as_ref().is_some_and(|last| {
                capacity.sequence <= last.sequence || capacity.issued_at < last.issued_at
            })
        {
            return Err(Error::Sequence);
        }
        validate_window(capacity.issued_at, capacity.expires_at, now)?;
        if capacity.issued_at < host.generation_started_at {
            return Err(Error::Clock);
        }
        if !host.spec.maximum.contains(capacity.total)
            || !capacity
                .total
                .contains(host.allocated().ok_or(Error::Capacity)?)
        {
            return Err(Error::Capacity);
        }
        host.capacity = Some(capacity.clone());
        self.commit(revision, now);
        Ok(())
    }

    pub fn transition(&mut self, record: &Signed<Lifecycle>, now: u64) -> Result<()> {
        let revision = self.next_revision()?;
        self.clock(now)?;
        let event = &record.value;
        self.project(&event.project)?;
        verify(record, &self.state.operator)?;
        let host = self
            .state
            .hosts
            .get_mut(&event.host)
            .ok_or(Error::MissingHost)?;
        if event.generation != host.generation {
            return Err(Error::Generation);
        }
        if host.lifecycle_sequence.checked_add(1) != Some(event.sequence) {
            return Err(Error::Sequence);
        }
        validate_window(event.issued_at, event.expires_at, now)?;
        if !host.spec.operations.contains(&event.operation) || event.operation == Operation::Admit {
            return Err(Error::Unsupported);
        }
        let idle = host.work.is_empty();
        let target = match (host.state, event.operation) {
            (HostState::Ready, Operation::Drain) => HostState::Draining,
            (HostState::Draining, Operation::Maintain) if idle => HostState::Maintenance,
            (HostState::Draining | HostState::Maintenance, Operation::Retire) if idle => {
                HostState::Retired
            }
            (HostState::Draining | HostState::Maintenance, Operation::Return) if idle => {
                host.generation = host.generation.checked_add(1).ok_or(Error::Limit)?;
                host.generation_started_at = now;
                host.capacity = None;
                HostState::Ready
            }
            _ => return Err(Error::Lifecycle),
        };
        host.state = target;
        host.lifecycle_sequence = event.sequence;
        self.commit(revision, now);
        Ok(())
    }

    /// Return the remaining budget of a host currently eligible for admission.
    pub fn available(&self, host_id: &str, now: u64) -> Result<Budget> {
        self.clock(now)?;
        self.host(host_id).ok_or(Error::MissingHost)?.available(now)
    }

    /// Record a local reservation. This does not launch work on the host.
    /// Keep the returned revision as the token for releasing this allocation.
    pub fn admit(
        &mut self,
        host_id: &str,
        work_id: &str,
        requirement: &Requirement,
        now: u64,
    ) -> Result<u64> {
        let revision = self.next_revision()?;
        self.clock(now)?;
        if !token(work_id) || !requirement.budget.valid_request() {
            return Err(Error::Limit);
        }
        let host = self.host(host_id).ok_or(Error::MissingHost)?;
        if !host.matches(requirement) {
            return Err(Error::Unsupported);
        }
        if self
            .state
            .hosts
            .values()
            .any(|host| host.work.contains_key(work_id))
        {
            return Err(Error::Conflict);
        }
        if !host.available(now)?.contains(requirement.budget) {
            return Err(Error::Capacity);
        }
        let host = self
            .state
            .hosts
            .get_mut(host_id)
            .ok_or(Error::MissingHost)?;
        host.work.insert(
            work_id.into(),
            Reservation {
                revision,
                budget: requirement.budget,
            },
        );
        self.commit(revision, now);
        Ok(revision)
    }

    pub fn release(
        &mut self,
        host_id: &str,
        work_id: &str,
        admission: u64,
        now: u64,
    ) -> Result<()> {
        let revision = self.next_revision()?;
        self.clock(now)?;
        let host = self
            .state
            .hosts
            .get_mut(host_id)
            .ok_or(Error::MissingHost)?;
        if host.work.get(work_id).map(|work| work.revision) != Some(admission) {
            return Err(Error::Conflict);
        }
        host.work.remove(work_id);
        self.commit(revision, now);
        Ok(())
    }

    pub fn checkpoint(&self) -> Checkpoint {
        self.state.clone()
    }

    fn clock(&self, now: u64) -> Result<()> {
        if now < self.clock_floor {
            return Err(Error::Clock);
        }
        Ok(())
    }

    fn next_revision(&self) -> Result<u64> {
        self.state.revision.checked_add(1).ok_or(Error::Limit)
    }

    fn commit(&mut self, revision: u64, now: u64) {
        self.state.revision = revision;
        self.state.observed_at = now;
        self.clock_floor = now;
    }

    fn project(&self, project: &str) -> Result<()> {
        if project != self.state.project {
            return Err(Error::Scope);
        }
        Ok(())
    }
}

pub(crate) fn token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
}

pub(crate) fn validate_spec(spec: &HostSpec, operator: &str) -> Result<()> {
    if !token(&spec.id)
        || !token(&spec.dedicated_account)
        || !valid_principal(&spec.public_key)
        || spec.public_key == operator
    {
        return Err(Error::Identity);
    }
    if !spec.maximum.valid_request() || spec.runtimes.values().any(|version| !token(version)) {
        return Err(Error::Limit);
    }
    if (spec.os == Os::Macos && spec.sandboxes.contains(&Sandbox::Namespaces))
        || (spec.os == Os::Linux && spec.sandboxes.contains(&Sandbox::Seatbelt))
    {
        return Err(Error::Unsupported);
    }
    Ok(())
}

pub(crate) fn validate_window(issued_at: u64, expires_at: u64, now: u64) -> Result<()> {
    if issued_at > now
        || !expires_at
            .checked_sub(issued_at)
            .is_some_and(|ttl| (1..=MAX_TTL_MS).contains(&ttl))
    {
        return Err(Error::Clock);
    }
    if now >= expires_at {
        return Err(Error::Expired);
    }
    Ok(())
}
