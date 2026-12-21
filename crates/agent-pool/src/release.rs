use tixology_agent_host::placement::{ClaimReceipt, ClaimRequest};
use tixology_identity::managed_authority::{Permission, Request, SignedRequest};

use crate::{
    Binding, DurableAuthority, Error, Pool, Proof, ProofKind, Result, SignedProof, digest,
    schedule::claim_pin, store::Phase,
};

impl Proof {
    /// Build the domain-separated request an independently trusted actor signs.
    pub fn request(&self, actor: &str) -> Result<Request> {
        let encoded = serde_json::to_vec(self).map_err(|_| Error::Invalid)?;
        let scope = serde_json::to_vec(&(&self.binding.project, &self.binding.host))
            .map_err(|_| Error::Invalid)?;
        Ok(Request {
            actor: actor.into(),
            permission: Permission::Lifecycle,
            grant_digest: digest(b"tixology/agent-pool/custody-scope/v1\0", &scope),
            envelope_digest: digest(b"tixology/agent-pool/custody-proof/v1\0", &encoded),
        })
    }
}

impl<A: DurableAuthority> Pool<A> {
    /// Record a verified late success for a held claim. The caller must
    /// authenticate the broker's response to exactly this saved request.
    /// Reconciliation never grants a wake permit or repeats a claim.
    pub fn reconcile_claim(
        &mut self,
        binding: &Binding,
        receipt: ClaimReceipt,
        now: u64,
    ) -> Result<Binding> {
        self.clock(now)?;
        let index = self.index(binding)?;
        let lease = self.snapshot.state.slots[index]
            .custody
            .as_mut()
            .ok_or(Error::Held)?;
        if lease.phase != Phase::Held || lease.binding.claim.is_some() {
            return Err(Error::Held);
        }
        let request = ClaimRequest {
            task: binding.task.clone(),
            lease_seconds: lease.lease_seconds,
            exact: binding.exact.clone(),
            worker_selection: lease.selection.clone(),
        };
        let pin =
            claim_pin(&request, &receipt, lease.reserved_at, now, false).ok_or(Error::Held)?;
        lease.binding.claim = Some(pin);
        lease.claim_token = Some(receipt.token);
        lease.observed_at = now;
        let updated = lease.binding.clone();
        self.persist(now)?;
        Ok(updated)
    }

    /// Recover the immutable exact broker request for held custody. This
    /// operation grants no authority to launch or retry it.
    pub fn held_request(&self, binding: &Binding) -> Result<ClaimRequest> {
        if self.poisoned {
            return Err(Error::Held);
        }
        let index = self.index(binding)?;
        let lease = self.snapshot.state.slots[index]
            .custody
            .as_ref()
            .ok_or(Error::Held)?;
        if lease.phase != Phase::Held {
            return Err(Error::Held);
        }
        Ok(ClaimRequest {
            task: binding.task.clone(),
            lease_seconds: lease.lease_seconds,
            exact: binding.exact.clone(),
            worker_selection: lease.selection.clone(),
        })
    }

    /// Keep an accepted assignment in custody when the supervisor declines
    /// or cannot verify launch. Holding does not prove it never started.
    pub fn hold_custody(&mut self, binding: &Binding, now: u64) -> Result<()> {
        self.clock(now)?;
        let index = self.index(binding)?;
        let lease = self.snapshot.state.slots[index]
            .custody
            .as_mut()
            .ok_or(Error::Held)?;
        if lease.phase != Phase::Held {
            lease.phase = Phase::Held;
            lease.observed_at = now;
            self.persist(now)?;
        }
        Ok(())
    }

    /// Check exact active custody before launching deferred environment work.
    pub fn require_launchable(&self, binding: &Binding, now: u64) -> Result<()> {
        self.clock(now)?;
        if self.poisoned || self.snapshot.state.migration.is_some() {
            return Err(Error::Held);
        }
        let index = self.index(binding)?;
        let lease = self.snapshot.state.slots[index]
            .custody
            .as_ref()
            .ok_or(Error::Held)?;
        if lease.phase != Phase::Busy
            || binding
                .claim
                .as_ref()
                .is_none_or(|claim| claim.expires_ms <= now)
        {
            return Err(Error::Held);
        }
        Ok(())
    }

    /// Join the live accepted pool claim to an exact provider reservation.
    /// The operator signs the returned binding before the provider pins it.
    pub fn environment_cleanup_binding(
        &self,
        binding: &Binding,
        lease: &tixology_agent_provider::EnvironmentLease,
        mode: tixology_agent_provider::EnvironmentUse,
    ) -> Result<tixology_agent_provider::CleanupBinding> {
        if self.poisoned
            || binding.work_id != lease.assignment
            || mode == tixology_agent_provider::EnvironmentUse::Legacy
        {
            return Err(Error::Held);
        }
        self.index(binding)?;
        let claim = binding.claim.as_ref().ok_or(Error::Held)?;
        let host = self.registry.host(&binding.host).ok_or(Error::Registry)?;
        if host.generation() != binding.host_generation {
            return Err(Error::Held);
        }
        Ok(tixology_agent_provider::CleanupBinding {
            project: binding.project.clone(),
            lease: lease.clone(),
            mode,
            host: binding.host.clone(),
            host_generation: binding.host_generation,
            host_signer: host.spec().public_key.clone(),
            task: binding.task.clone(),
            claim_id: claim.id.clone(),
            claim_generation: claim.generation.clone(),
        })
    }

    /// Pin provider custody using an operator approval over the live pool
    /// binding. No pool release or second ledger write is part of this join.
    pub fn bind_provider_cleanup(
        &self,
        ledger: &mut tixology_agent_provider::Ledger,
        binding: &Binding,
        lease: &tixology_agent_provider::EnvironmentLease,
        mode: tixology_agent_provider::EnvironmentUse,
        approval: &SignedRequest,
    ) -> Result<tixology_agent_provider::CleanupBinding> {
        let cleanup = self.environment_cleanup_binding(binding, lease, mode)?;
        ledger
            .bind_environment_cleanup(&cleanup, approval)
            .map_err(|_| Error::Held)?;
        Ok(cleanup)
    }

    /// Verify completion and revocation for an accepted lease, or revocation
    /// followed by positive claim absence for an unresolved attempt. A held
    /// accepted lease may instead prove revocation and never-started settlement.
    /// Host-signed cleanup is last. Each proof binds the exact reservation.
    pub fn finish(&mut self, binding: &Binding, proofs: &[SignedProof; 3], now: u64) -> Result<()> {
        self.clock(now)?;
        let state = &self.snapshot.state;
        let index = self.index(binding)?;
        let lease = state.slots[index].custody.as_ref().ok_or(Error::Held)?;
        let host = self.registry.host(&binding.host).ok_or(Error::Registry)?;
        let kinds = if binding.claim.is_some() {
            if proofs[1].value.kind == ProofKind::NeverStartedAndSettled {
                if lease.phase != Phase::Held {
                    return Err(Error::Held);
                }
                [
                    ProofKind::Revoked,
                    ProofKind::NeverStartedAndSettled,
                    ProofKind::Cleaned,
                ]
            } else {
                [ProofKind::Completed, ProofKind::Revoked, ProofKind::Cleaned]
            }
        } else {
            // Revocation fences a late arrival before the broker checks
            // that the original exact request left no lease.
            [
                ProofKind::Revoked,
                ProofKind::ClaimAbsent,
                ProofKind::Cleaned,
            ]
        };
        let actors = [
            &state.policy.operator,
            &state.policy.operator,
            &host.spec().public_key,
        ];
        let mut at = lease.observed_at;
        for ((proof, actor), kind) in proofs.iter().zip(actors).zip(kinds) {
            if proof.value.binding != *binding
                || proof.value.kind != kind
                || !(at..=now).contains(&proof.value.at_ms)
                || proof.authorization.request != proof.value.request(actor)?
                || proof.authorization.verify().is_err()
            {
                return Err(Error::Signature);
            }
            at = proof.value.at_ms;
        }
        let cooldown = now
            .checked_add(state.policy.cooldown_ms)
            .ok_or(Error::Clock)?;
        self.registry
            .release(&binding.host, &binding.work_id, binding.admission, now)
            .map_err(|_| Error::Registry)?;
        let slot = &mut self.snapshot.state.slots[index];
        slot.custody = None;
        slot.ready_ms = cooldown;
        self.persist(now)
    }

    fn index(&self, binding: &Binding) -> Result<usize> {
        let index = usize::from(binding.slot.checked_sub(1).ok_or(Error::Held)?);
        let actual = self
            .snapshot
            .state
            .slots
            .get(index)
            .and_then(|slot| slot.custody.as_ref())
            .map(|lease| &lease.binding);
        if actual != Some(binding) {
            return Err(Error::Held);
        }
        Ok(index)
    }
}
