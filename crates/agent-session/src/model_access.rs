//! Admission policy for provider credentials owned by an agent session.

use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT_GRANT_ID: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Mode {
    NativeSubscription,
    DelegatedOAuth,
    Api,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Binding {
    pub user: String,
    pub tenant: String,
    pub provider: String,
    pub model: String,
    pub host: String,
    pub task: String,
    pub claim_generation: String,
    pub mode: Mode,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Placement {
    Local,
    Remote,
}

/// Trusted provider and placement approval for one exact binding.
/// Times are Unix milliseconds supplied by the caller's trusted clock.
pub struct Approval {
    pub binding: Binding,
    pub placement: Placement,
    pub valid_until_ms: u64,
    pub claim_until_ms: u64,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct GrantId(u64);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Binding,
    Placement,
    Expired,
    AtCapacity,
    UnknownGrant,
    InvalidRenewal,
    Exhausted,
}

struct Grant {
    binding: Binding,
    placement: Placement,
    expires_at_ms: u64,
}

/// Keep one ledger per admission authority and synchronize access across
/// sessions. All transitions require a trusted binding and clock.
pub struct Ledger {
    max_concurrent: usize,
    grants: BTreeMap<GrantId, Grant>,
}

impl Ledger {
    pub fn new(max_concurrent: usize) -> Self {
        Self {
            max_concurrent,
            grants: BTreeMap::new(),
        }
    }

    pub fn readiness(
        &self,
        binding: &Binding,
        approval: &Approval,
        now_ms: u64,
        expires_at_ms: u64,
    ) -> Result<(), Denial> {
        verify_approval(binding, approval, now_ms, expires_at_ms)?;
        let active = self
            .grants
            .values()
            .filter(|grant| grant.expires_at_ms > now_ms)
            .take(self.max_concurrent)
            .count();
        if active == self.max_concurrent {
            return Err(Denial::AtCapacity);
        }
        Ok(())
    }

    pub fn start(
        &mut self,
        binding: &Binding,
        approval: &Approval,
        now_ms: u64,
        expires_at_ms: u64,
    ) -> Result<GrantId, Denial> {
        self.readiness(binding, approval, now_ms, expires_at_ms)?;
        let id = NEXT_GRANT_ID
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map(GrantId)
            .map_err(|_| Denial::Exhausted)?;
        self.grants.retain(|_, grant| grant.expires_at_ms > now_ms);
        self.grants.insert(
            id,
            Grant {
                binding: binding.clone(),
                placement: approval.placement,
                expires_at_ms,
            },
        );
        Ok(id)
    }

    pub fn check(&self, id: GrantId, binding: &Binding, now_ms: u64) -> Result<(), Denial> {
        let grant = self.bound_grant(id, binding)?;
        if grant.expires_at_ms <= now_ms {
            return Err(Denial::Expired);
        }
        Ok(())
    }

    pub fn renew(
        &mut self,
        id: GrantId,
        binding: &Binding,
        approval: &Approval,
        now_ms: u64,
        expires_at_ms: u64,
    ) -> Result<(), Denial> {
        self.check(id, binding, now_ms)?;
        verify_approval(binding, approval, now_ms, expires_at_ms)?;
        let grant = self.grants.get_mut(&id).ok_or(Denial::UnknownGrant)?;
        if approval.placement != grant.placement {
            return Err(Denial::Placement);
        }
        if expires_at_ms <= grant.expires_at_ms {
            return Err(Denial::InvalidRenewal);
        }
        grant.expires_at_ms = expires_at_ms;
        Ok(())
    }

    pub fn revoke(&mut self, id: GrantId, binding: &Binding) -> Result<(), Denial> {
        self.bound_grant(id, binding)?;
        self.grants.remove(&id);
        Ok(())
    }

    fn bound_grant(&self, id: GrantId, binding: &Binding) -> Result<&Grant, Denial> {
        let grant = self.grants.get(&id).ok_or(Denial::UnknownGrant)?;
        if grant.binding != *binding {
            return Err(Denial::Binding);
        }
        Ok(grant)
    }
}

fn verify_approval(
    binding: &Binding,
    approval: &Approval,
    now_ms: u64,
    expires_at_ms: u64,
) -> Result<(), Denial> {
    if approval.binding != *binding
        || [
            &binding.user,
            &binding.tenant,
            &binding.provider,
            &binding.model,
            &binding.host,
            &binding.task,
            &binding.claim_generation,
        ]
        .iter()
        .any(|field| field.trim().is_empty())
    {
        return Err(Denial::Binding);
    }
    if binding.mode == Mode::NativeSubscription && approval.placement != Placement::Local {
        return Err(Denial::Placement);
    }
    if expires_at_ms <= now_ms
        || expires_at_ms > approval.valid_until_ms.min(approval.claim_until_ms)
    {
        return Err(Denial::Expired);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn approval(mode: Mode) -> Approval {
        Approval {
            binding: Binding {
                user: "user".into(),
                tenant: "tenant".into(),
                provider: "provider".into(),
                model: "model".into(),
                host: "host".into(),
                task: "task".into(),
                claim_generation: "generation".into(),
                mode,
            },
            placement: Placement::Local,
            valid_until_ms: 100,
            claim_until_ms: 80,
        }
    }

    #[test]
    fn exact_binding_is_required_for_every_mode() {
        for mode in [Mode::NativeSubscription, Mode::DelegatedOAuth, Mode::Api] {
            let approval = approval(mode);
            let mut ledger = Ledger::new(2);
            let id = ledger.start(&approval.binding, &approval, 1, 50).unwrap();
            let mutations: [fn(&mut Binding); 7] = [
                |binding| binding.user.push('x'),
                |binding| binding.tenant.push('x'),
                |binding| binding.provider.push('x'),
                |binding| binding.model.push('x'),
                |binding| binding.host.push('x'),
                |binding| binding.task.push('x'),
                |binding| binding.claim_generation.push('x'),
            ];
            for mutate in mutations {
                let mut other = approval.binding.clone();
                mutate(&mut other);
                assert_eq!(
                    ledger.readiness(&other, &approval, 1, 50),
                    Err(Denial::Binding)
                );
                assert_eq!(ledger.check(id, &other, 1), Err(Denial::Binding));
                assert_eq!(
                    ledger.renew(id, &other, &approval, 1, 70),
                    Err(Denial::Binding)
                );
                assert_eq!(ledger.revoke(id, &other), Err(Denial::Binding));
            }
            let mut other = approval.binding.clone();
            other.mode = if mode == Mode::Api {
                Mode::DelegatedOAuth
            } else {
                Mode::Api
            };
            assert_eq!(ledger.start(&other, &approval, 1, 50), Err(Denial::Binding));
        }
    }

    #[test]
    fn placement_and_authority_expiry_gate_admission() {
        let mut native = approval(Mode::NativeSubscription);
        native.placement = Placement::Remote;
        let mut ledger = Ledger::new(1);
        assert_eq!(
            ledger.start(&native.binding, &native, 1, 50),
            Err(Denial::Placement)
        );

        for mode in [Mode::DelegatedOAuth, Mode::Api] {
            let mut approved = approval(mode);
            approved.placement = Placement::Remote;
            let mut unapproved = approved.binding.clone();
            unapproved.host = "unapproved".into();
            assert_eq!(
                ledger.start(&unapproved, &approved, 1, 50),
                Err(Denial::Binding)
            );
            assert_eq!(
                ledger.start(&approved.binding, &approved, 1, 81),
                Err(Denial::Expired)
            );
            assert_eq!(
                ledger.start(&approved.binding, &approved, 80, 80),
                Err(Denial::Expired)
            );
            assert!(
                ledger
                    .readiness(&approved.binding, &approved, 1, 80)
                    .is_ok()
            );
            approved.valid_until_ms = 40;
            assert_eq!(
                ledger.start(&approved.binding, &approved, 1, 50),
                Err(Denial::Expired)
            );
        }
    }

    #[test]
    fn renewal_cannot_change_placement() {
        for mode in [Mode::DelegatedOAuth, Mode::Api] {
            let mut approval = approval(mode);
            let mut ledger = Ledger::new(1);
            let id = ledger.start(&approval.binding, &approval, 1, 20).unwrap();
            approval.placement = Placement::Remote;
            assert_eq!(
                ledger.renew(id, &approval.binding, &approval, 2, 40),
                Err(Denial::Placement)
            );
            assert_eq!(
                ledger.check(id, &approval.binding, 20),
                Err(Denial::Expired)
            );
        }
    }

    #[test]
    fn renewal_and_revocation_preserve_capacity_and_prevent_reuse() {
        let approval = approval(Mode::DelegatedOAuth);
        let binding = &approval.binding;
        let mut ledger = Ledger::new(1);
        let id = ledger.start(binding, &approval, 1, 20).unwrap();
        assert_eq!(
            ledger.start(binding, &approval, 2, 20),
            Err(Denial::AtCapacity)
        );
        assert_eq!(
            ledger.renew(id, binding, &approval, 2, 20),
            Err(Denial::InvalidRenewal)
        );
        assert_eq!(
            ledger.renew(id, binding, &approval, 2, 81),
            Err(Denial::Expired)
        );
        ledger.renew(id, binding, &approval, 19, 50).unwrap();
        assert!(ledger.check(id, binding, 20).is_ok());
        assert_eq!(ledger.check(id, binding, 50), Err(Denial::Expired));
        assert_eq!(
            ledger.renew(id, binding, &approval, 50, 70),
            Err(Denial::Expired)
        );
        let next = ledger.start(binding, &approval, 50, 70).unwrap();
        ledger.revoke(next, binding).unwrap();
        assert_eq!(ledger.check(next, binding, 51), Err(Denial::UnknownGrant));
        assert_eq!(
            ledger.renew(next, binding, &approval, 51, 75),
            Err(Denial::UnknownGrant)
        );
        assert_ne!(ledger.start(binding, &approval, 51, 75).unwrap(), next);
    }
}
