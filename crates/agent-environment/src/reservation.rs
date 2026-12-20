use std::{
    io::{self, Write},
    time::Instant,
};

use sha2::{Digest, Sha256};
use tixology_agent_cache::{Cache, Key as CacheKey, Material, Prepared};
use tixology_agent_localvm::{Container, Evidence, Guest, Hypervisor, Key, Lima, Lookup};
use tixology_agent_provider::{EnvironmentLease, EnvironmentReservation, Ledger};

use crate::{AssignmentWorkspace, Isolation, WorkspacePool};

/// Durable reservation and immutable inputs for one assignment.
/// The trusted supervisor preserves custody until processes and resources settle.
pub struct ReservedAssignment {
    lease: EnvironmentLease,
    request: EnvironmentReservation,
    isolation: Isolation,
}

impl ReservedAssignment {
    pub fn reserve(
        ledger: &mut Ledger,
        request: &EnvironmentReservation,
        isolation: Isolation,
    ) -> tixology_agent_provider::Result<Self> {
        if matches!(isolation, Isolation::Process | Isolation::Vm)
            && ledger
                .environment(&request.environment)?
                .is_none_or(|env| env.slots != 1)
        {
            return Err(tixology_agent_provider::Error::Invalid);
        }
        let lease = ledger.reserve_environment(request)?;
        Ok(Self {
            lease,
            request: request.clone(),
            isolation,
        })
    }

    pub fn lease(&self) -> &EnvironmentLease {
        &self.lease
    }

    /// Recheck the original reservation after a supervisor restart.
    pub fn revalidate(&self, ledger: &mut Ledger) -> tixology_agent_provider::Result<()> {
        if ledger.reserve_environment(&self.request)? != self.lease {
            return Err(tixology_agent_provider::Error::State);
        }
        Ok(())
    }

    fn operation(&self) -> String {
        let mut hash = Sha256::new();
        hash.update(b"tixology/environment/assignment/v1\0");
        hash.update(self.lease.environment_generation);
        hash.update(self.lease.assignment_generation);
        hash.update(self.lease.assignment.as_bytes());
        format!("assignment-{:x}", hash.finalize())
    }

    pub fn local(&self, pool: &WorkspacePool, revision: &str) -> io::Result<AssignmentWorkspace> {
        pool.acquire_resolved(self.isolation, revision)
    }

    pub fn prepare(
        &self,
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
        cache.prepare_until(key, material, deadline, fill)
    }

    /// Inspect the exact already-provisioned guest. The allocation lookup must
    /// come from the trusted provider ledger.
    pub fn vm(&self, lima: &mut Lima, lookup: &Lookup, deadline: Instant) -> Option<Box<Guest>> {
        if self.isolation != Isolation::Vm {
            return None;
        }
        self.guest(lima, lookup, deadline)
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
            && guest.boot_ready
            && !guest.drained
            && (self.isolation == Isolation::Container
                || guest.isolation.image_sha256 == self.request.compatibility.image))
            .then_some(guest)
    }

    pub fn container(
        &self,
        lima: &mut Lima,
        lookup: &Lookup,
        deadline: Instant,
    ) -> Option<Container> {
        if self.isolation != Isolation::Container {
            return None;
        }
        self.guest(lima, lookup, deadline)?;
        let mut image = String::from("sha256:");
        use std::fmt::Write as _;
        for byte in self.request.compatibility.image {
            write!(image, "{byte:02x}").ok()?;
        }
        lima.start_workspace_container(lookup, &self.operation(), &image, deadline)
    }

    pub fn exec_container(
        &self,
        lima: &Lima,
        lookup: &Lookup,
        expected: &Container,
        command: &[&str],
        deadline: Instant,
    ) -> Option<Vec<u8>> {
        if !self.container_lookup(lookup) {
            return None;
        }
        lima.exec_workspace(lookup, &self.operation(), expected, command, deadline)
    }

    fn container_lookup(&self, lookup: &Lookup) -> bool {
        self.isolation == Isolation::Container
            && matches!(&lookup.key, Key::Guest(id) if *id == self.lease.environment)
            && lookup.owner.project == self.request.compatibility.project
    }

    pub fn remove_container(
        &self,
        lima: &Lima,
        lookup: &Lookup,
        expected: &Container,
        deadline: Instant,
    ) -> Option<()> {
        if !self.container_lookup(lookup) {
            return None;
        }
        lima.remove_container(lookup, &self.operation(), expected, deadline)
    }
}
