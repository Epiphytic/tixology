use std::time::{Duration, Instant};

use tixology_agent_provider::{
    Action, Allocation, Authorization, Enrollment, Error, Ledger, Phase, Result, SignedRequest,
};

use crate::{
    Claim, Evidence, Kubernetes, KubernetesApi, Lookup, LookupMode, PodStatus, Retirement, Revoke,
    ScopeApi, ScopeState, Worker, WorkloadStatus,
    adapter::MAX_IO,
    definition::{hash, hex_digest, identifier},
};

impl<A: KubernetesApi, S: ScopeApi> Kubernetes<A, S> {
    /// Derive the immutable Kubernetes identity retained by the provider ledger.
    pub fn worker(&self, allocation: &Allocation) -> Result<Worker> {
        if allocation.reused_host.is_some() || !self.valid_fence(&allocation.fence) {
            return Err(Error::Authority);
        }
        let resource = allocation.resource.as_ref().ok_or(Error::State)?;
        if !identifier(&resource.id) || self.definition.resources(resource.units).is_none() {
            return Err(Error::State);
        }
        Ok(Worker {
            address: self
                .definition
                .address(&allocation.fence)
                .ok_or(Error::Invalid)?,
            owner: allocation.fence.clone(),
            uid: resource.id.clone(),
            units: resource.units,
        })
    }

    pub fn status(&mut self, ledger: &Ledger, shortage: &str) -> Result<WorkloadStatus> {
        let allocation = ledger.allocation(shortage)?.ok_or(Error::State)?;
        let worker = self.worker(&allocation)?;
        self.workload_status(&worker, Instant::now() + MAX_IO)
    }

    /// Verify the workload and its independent broker grant immediately
    /// before the provider ledger records the signed host enrollment.
    pub fn enroll(
        &mut self,
        ledger: &mut Ledger,
        auth: &Authorization,
        enrollment: &Enrollment,
        signed: &SignedRequest,
        now: u64,
    ) -> Result<Allocation> {
        if auth.intent.action != Action::Enroll
            || auth.intent.provider != self.definition.provider
            || signed.request != enrollment.request()?
            || signed.verify().is_err()
        {
            return Err(Error::Authority);
        }
        let allocation = ledger
            .allocation(&auth.intent.shortage)?
            .ok_or(Error::State)?;
        let worker = self.worker(&allocation)?;
        if worker.owner != enrollment.fence
            || worker.uid != enrollment.resource_id
            || enrollment.capabilities != allocation.demand.capabilities
            || now == 0
            || enrollment.expires_at <= now
        {
            return Err(Error::Authority);
        }
        let deadline = authorized_deadline(auth.intent.expires_at, now)?;
        self.ready(&worker, deadline)?;
        match self.scope(&worker, deadline) {
            Some(ScopeState::Enabled {
                grant, expires_at, ..
            }) if identifier(&grant) && enrollment.expires_at <= expires_at => {
                ledger.enroll(auth, now, enrollment, signed)
            }
            _ => Err(Error::Authority),
        }
    }

    /// Check current Kubernetes identity and exact active broker scope before
    /// using a retained claim. The broker still fences the actual write.
    pub fn verify_claim(
        &mut self,
        ledger: &Ledger,
        worker: &Worker,
        claim: &Claim,
        now: u64,
    ) -> Result<()> {
        let allocation = self.bound(ledger, worker)?;
        if allocation.phase != Phase::InUse
            || allocation.cancelled
            || now == 0
            || claim.expires_at <= now
            || !identifier(&claim.task)
            || !identifier(&claim.operation)
            || !identifier(&claim.grant)
            || !hex_digest(&claim.generation)
        {
            return Err(Error::Authority);
        }
        let deadline = authorized_deadline(claim.expires_at, now)?;
        self.ready(worker, deadline)?;
        match self.scope(worker, deadline) {
            Some(ScopeState::Enabled {
                grant,
                expires_at,
                claim: Some(active),
            }) if grant == claim.grant && claim.expires_at <= expires_at && &active == claim => {
                Ok(())
            }
            _ => Err(Error::Authority),
        }
    }

    /// Fence one exact worker through the trusted broker. The ledger must
    /// already contain an authorized drain, and the operator signs this
    /// independent revocation with the retained UID and scope.
    pub fn revoke(
        &mut self,
        ledger: &Ledger,
        retirement: &Retirement,
        signed: &SignedRequest,
        now: u64,
    ) -> Result<()> {
        let worker = &retirement.worker;
        let allocation = self.bound(ledger, worker)?;
        if !matches!(
            allocation.phase,
            Phase::Draining | Phase::Drained | Phase::Destroying
        ) || !(retirement.issued_at..retirement.expires_at).contains(&now)
            || signed.request != retirement.request(&self.definition.operator)?
            || signed.verify().is_err()
        {
            return Err(Error::Authority);
        }
        let deadline = authorized_deadline(retirement.expires_at, now)?;
        let operation = hex::encode(
            hash(b"tixology/kubernetes/scope-revocation/v1\0", worker)
                .map_err(|_| Error::Invalid)?,
        );
        let evidence = self
            .scopes
            .revoke(
                &Revoke {
                    retirement: retirement.clone(),
                    signed: signed.clone(),
                    operation,
                },
                deadline,
            )
            .ok_or(Error::Unknown)?;
        if Instant::now() >= deadline
            || evidence.worker != *worker
            || evidence.state != ScopeState::Revoked
        {
            return Err(Error::Unknown);
        }
        Ok(())
    }

    fn bound(&self, ledger: &Ledger, worker: &Worker) -> Result<Allocation> {
        let allocation = ledger
            .allocation(&worker.owner.shortage)?
            .ok_or(Error::State)?;
        if self.worker(&allocation)? != *worker {
            return Err(Error::Authority);
        }
        Ok(allocation)
    }

    fn ready(&mut self, worker: &Worker, deadline: Instant) -> Result<()> {
        if self.workload_status(worker, deadline)? != WorkloadStatus::Present(PodStatus::Ready) {
            return Err(Error::Authority);
        }
        Ok(())
    }

    fn workload_status(&mut self, worker: &Worker, deadline: Instant) -> Result<WorkloadStatus> {
        let operation = hex::encode(
            hash(b"tixology/kubernetes/status/v1\0", worker).map_err(|_| Error::Invalid)?,
        );
        let lookup = Lookup {
            address: worker.address.clone(),
            owner: worker.owner.clone(),
            operation,
            uid: Some(worker.uid.clone()),
            units: worker.units,
            mode: LookupMode::Current,
        };
        match self.lookup(&lookup, deadline).ok_or(Error::Unknown)? {
            Evidence::Pod(pod) if self.matches(&pod, &lookup) => {
                Ok(WorkloadStatus::Present(pod.status))
            }
            Evidence::Pod(pod)
                if pod.worker.address == worker.address
                    && pod.worker.uid != worker.uid
                    && identifier(&pod.worker.uid) =>
            {
                Ok(WorkloadStatus::Replaced {
                    uid: pod.worker.uid,
                })
            }
            Evidence::Gone { uid } if uid == worker.uid => Ok(WorkloadStatus::Gone),
            _ => Err(Error::Unknown),
        }
    }
}

fn authorized_deadline(expires_at: u64, now: u64) -> Result<Instant> {
    let millis = expires_at
        .checked_sub(now)
        .filter(|value| *value > 0)
        .ok_or(Error::Authority)?;
    Ok(Instant::now() + Duration::from_millis(millis).min(MAX_IO))
}
