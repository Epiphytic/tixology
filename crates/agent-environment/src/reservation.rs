use std::{
    io::{self, Write},
    time::Instant,
};

use sha2::{Digest, Sha256};
use tixology_agent_cache::{Cache, Key as CacheKey, Material, Prepared};
use tixology_agent_localvm::{Container, Evidence, Guest, Hypervisor, Key, Lima, Lookup};
use tixology_agent_provider::{EnvironmentLease, EnvironmentReservation, EnvironmentUse, Ledger};

use crate::{AssignmentWorkspace, Isolation, WorkspacePool};

/// Durable reservation and immutable inputs for one assignment.
/// The trusted supervisor preserves custody until processes and resources settle.
pub struct ReservedAssignment {
    lease: EnvironmentLease,
    request: EnvironmentReservation,
    isolation: Isolation,
    slots: u32,
}

impl ReservedAssignment {
    pub fn reserve(
        ledger: &mut Ledger,
        request: &EnvironmentReservation,
        isolation: Isolation,
    ) -> tixology_agent_provider::Result<Self> {
        // An environment ID is immutable. The reserve operation rechecks the
        // same generation and compatibility under the ledger write fence.
        let env = ledger
            .environment(&request.environment)?
            .filter(|env| env.generation == request.environment_generation)
            .ok_or(tixology_agent_provider::Error::State)?;
        let lease = ledger.reserve_environment_for(request, usage(isolation))?;
        Ok(Self {
            lease,
            request: request.clone(),
            isolation,
            slots: u32::from(env.slots),
        })
    }

    pub fn lease(&self) -> &EnvironmentLease {
        &self.lease
    }

    /// Recheck the original reservation after a supervisor restart.
    pub fn revalidate(&self, ledger: &mut Ledger) -> tixology_agent_provider::Result<()> {
        ledger.check_environment_reservation(&self.lease, usage(self.isolation))
    }

    fn operation(&self) -> String {
        let mut hash = Sha256::new();
        hash.update(b"tixology/environment/assignment/v1\0");
        hash.update(self.lease.environment_generation);
        hash.update(self.lease.assignment_generation);
        hash.update(self.lease.assignment.as_bytes());
        format!("assignment-{:x}", hash.finalize())
    }

    pub fn local(
        &self,
        ledger: &mut Ledger,
        pool: &WorkspacePool,
        revision: &str,
    ) -> io::Result<AssignmentWorkspace> {
        self.active(ledger, || pool.acquire_resolved(self.isolation, revision))
            .map_err(io::Error::other)?
    }

    pub fn prepare(
        &self,
        ledger: &mut Ledger,
        cache: &Cache,
        key: &CacheKey<'_>,
        material: &Material,
        deadline: Instant,
        fill: impl FnOnce(&mut dyn Write) -> io::Result<()>,
    ) -> io::Result<Prepared> {
        let scope = &self.request.compatibility;
        if key.project != scope.project
            || key.trust_domain != scope.trust_domain
            || key.toolchain != scope.toolchain
            || key.lockfile != scope.dependencies
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        self.active(ledger, || {
            cache.prepare_until(key, material, deadline, fill)
        })
        .map_err(io::Error::other)?
    }

    /// Inspect the exact already-provisioned guest. The allocation lookup must
    /// come from the trusted provider ledger.
    pub fn vm(
        &self,
        ledger: &mut Ledger,
        lima: &mut Lima,
        lookup: &Lookup,
        deadline: Instant,
    ) -> Option<Box<Guest>> {
        if self.isolation != Isolation::Vm {
            return None;
        }
        self.active(ledger, || self.guest(lima, lookup, deadline))
            .ok()
            .flatten()
    }

    fn active<T>(
        &self,
        ledger: &mut Ledger,
        operation: impl FnOnce() -> T,
    ) -> tixology_agent_provider::Result<T> {
        ledger.with_active_environment(&self.lease, usage(self.isolation), operation)
    }

    fn guest(&self, lima: &mut Lima, lookup: &Lookup, deadline: Instant) -> Option<Box<Guest>> {
        let Key::Guest(id) = &lookup.key else {
            return None;
        };
        if *id != self.lease.environment
            || lookup.owner.project != self.request.compatibility.project
        {
            return None;
        }
        let observation = lima.lookup(lookup, deadline)?;
        let Evidence::Guest(guest) = observation.evidence else {
            return None;
        };
        (guest.identity.id == *id
            && guest.is_unexpired()
            && guest.boot_ready
            && !guest.drained
            && (self.isolation == Isolation::Container
                || guest.isolation.image_sha256 == self.request.compatibility.image))
            .then_some(guest)
    }

    pub fn container(
        &self,
        ledger: &mut Ledger,
        lima: &mut Lima,
        lookup: &Lookup,
        deadline: Instant,
    ) -> Option<Container> {
        if self.isolation != Isolation::Container {
            return None;
        }
        let mut image = String::from("sha256:");
        use std::fmt::Write as _;
        for byte in self.request.compatibility.image {
            write!(image, "{byte:02x}").ok()?;
        }
        self.active(ledger, || {
            self.guest(lima, lookup, deadline)?;
            lima.start_workspace_container(lookup, &self.operation(), &image, self.slots, deadline)
        })
        .ok()
        .flatten()
    }

    pub fn exec_container(
        &self,
        ledger: &mut Ledger,
        lima: &Lima,
        lookup: &Lookup,
        expected: &Container,
        command: &[&str],
        deadline: Instant,
    ) -> Option<Vec<u8>> {
        if !self.container_lookup(lookup) {
            return None;
        }
        self.active(ledger, || {
            lima.exec_workspace(lookup, &self.operation(), expected, command, deadline)
        })
        .ok()
        .flatten()
    }

    fn container_lookup(&self, lookup: &Lookup) -> bool {
        self.isolation == Isolation::Container
            && matches!(&lookup.key, Key::Guest(id) if *id == self.lease.environment)
            && lookup.owner.project == self.request.compatibility.project
    }

    pub fn remove_container(
        &self,
        ledger: &mut Ledger,
        lima: &Lima,
        lookup: &Lookup,
        expected: &Container,
        deadline: Instant,
    ) -> Option<()> {
        if !self.container_lookup(lookup) {
            return None;
        }
        self.active(ledger, || {
            lima.remove_container(lookup, &self.operation(), expected, deadline)
        })
        .ok()
        .flatten()
    }
}

fn usage(isolation: Isolation) -> EnvironmentUse {
    match isolation {
        Isolation::Process => EnvironmentUse::Process,
        Isolation::Worktree => EnvironmentUse::Worktree,
        Isolation::Container => EnvironmentUse::Container,
        Isolation::Vm => EnvironmentUse::Vm,
    }
}

mod placement;
mod warm;
pub use placement::{WarmPickup, WarmPlacement, pickup_warm};
pub use warm::{WarmCompletion, WarmHandoff, WarmStartup, WarmTurn};
