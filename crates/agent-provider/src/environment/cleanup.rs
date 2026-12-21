//! Signed release of an exact environment reservation.

use super::{EnvironmentLease, EnvironmentUse};
use crate::{
    Error, Ledger, Permission, Request, Result, SignedRequest,
    model::{digest, id},
    store::sql,
};
use rusqlite::{Transaction, params};
use serde::{Deserialize, Serialize};
use tixology_identity::managed_authority::valid_principal;

pub struct EnvironmentClaim<'a> {
    pub host: &'a str,
    pub task: &'a str,
    pub claim_id: &'a str,
    pub generation: &'a str,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CleanupBinding {
    pub project: String,
    pub lease: EnvironmentLease,
    pub mode: EnvironmentUse,
    pub host: String,
    pub host_generation: u64,
    pub host_signer: String,
    pub task: String,
    pub claim_id: String,
    pub claim_generation: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CleanupEvidence {
    pub binding: CleanupBinding,
    pub output_sha256: [u8; 32],
    pub output_settled: bool,
    pub grant_revoked: bool,
    pub activity_settled: bool,
    pub processes_stopped: bool,
    pub workspace_clean: bool,
    pub credentials_removed: bool,
    pub sockets_removed: bool,
    pub home_removed: bool,
}

/// Operator confirmation of already-settled output. This permits recovery
/// of the pending runtime but grants no authority to release the slot.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CleanupSettlement {
    pub binding: CleanupBinding,
    pub output_sha256: [u8; 32],
    pub activity_settled: bool,
    pub grant_revoked: bool,
}

impl CleanupSettlement {
    pub fn request(&self, operator: &str) -> Result<Request> {
        Ok(Request {
            actor: operator.into(),
            permission: Permission::Lifecycle,
            grant_digest: self.binding.scope()?,
            envelope_digest: digest(b"tixology/environment/settled-output/v1\0", self)?,
        })
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignedCleanup {
    pub evidence: CleanupEvidence,
    pub operator: SignedRequest,
    pub host: SignedRequest,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NeverStartedCleanup {
    pub binding: CleanupBinding,
    pub grant_revoked: bool,
    pub activity_settled: bool,
    pub resources_absent: bool,
}

impl NeverStartedCleanup {
    pub fn request(&self, signer: &str) -> Result<Request> {
        Ok(Request {
            actor: signer.into(),
            permission: Permission::Lifecycle,
            grant_digest: self.binding.scope()?,
            envelope_digest: digest(b"tixology/environment/never-started-cleanup/v1\0", self)?,
        })
    }
}

/// Terminal retirement of an exact guest after an uncertain execution.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AbandonedEnvironment {
    pub binding: CleanupBinding,
    pub grant_revoked: bool,
    pub activity_settled: bool,
    pub residual_authority_removed: bool,
    pub guest_owner: crate::Fence,
}

impl AbandonedEnvironment {
    pub fn request(&self, signer: &str) -> Result<Request> {
        Ok(Request {
            actor: signer.into(),
            permission: Permission::Lifecycle,
            grant_digest: self.binding.scope()?,
            envelope_digest: digest(b"tixology/environment/abandon-cleanup/v1\0", self)?,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CleanupOutcome {
    Released,
    AlreadyReleased,
}

#[derive(Deserialize, Serialize)]
pub(super) struct Custody {
    binding: CleanupBinding,
    /// Marks the one authorized execution attempt before the runtime call.
    #[serde(default)]
    pub(super) started: bool,
    #[serde(default)]
    pub(super) abandoning: Option<crate::Fence>,
    #[serde(default)]
    pub(super) settled_output: Option<[u8; 32]>,
}

impl CleanupBinding {
    pub fn request(&self, operator: &str) -> Result<Request> {
        Ok(Request {
            actor: operator.into(),
            permission: Permission::Lifecycle,
            grant_digest: self.scope()?,
            envelope_digest: digest(b"tixology/environment/cleanup-binding/v1\0", self)?,
        })
    }

    fn scope(&self) -> Result<[u8; 32]> {
        digest(
            b"tixology/environment/cleanup-scope/v1\0",
            &(&self.project, &self.lease),
        )
    }

    fn check(&self, project: &str, operator: &str) -> Result<()> {
        let exact_id = |text: &str| {
            text.len() == 64
                && text
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        };
        if self.project != project
            || self.host_signer == operator
            || !valid_principal(&self.host_signer)
            || !id(&self.host)
            || !id(&self.task)
            || self.host_generation == 0
            || !exact_id(&self.claim_id)
            || !exact_id(&self.claim_generation)
            || self.mode == EnvironmentUse::Legacy
        {
            return Err(Error::Authority);
        }
        Ok(())
    }
}

impl CleanupEvidence {
    pub fn request(&self, signer: &str) -> Result<Request> {
        Ok(Request {
            actor: signer.into(),
            permission: Permission::Lifecycle,
            grant_digest: self.binding.scope()?,
            envelope_digest: digest(b"tixology/environment/cleanup-evidence/v1\0", self)?,
        })
    }
}

fn verify(proof: &SignedRequest, expected: Request) -> Result<()> {
    if proof.request != expected || proof.verify().is_err() {
        return Err(Error::Authority);
    }
    Ok(())
}

fn already_settled(tx: &Transaction<'_>, digest: [u8; 32]) -> Result<bool> {
    tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM settled_environment_cleanup WHERE evidence=?1)",
        [digest.as_slice()],
        |row| row.get(0),
    )
    .map_err(sql)
}

impl Ledger {
    /// Pin the operator-approved accepted claim and host signer before using
    /// this reservation. A pinned reservation cannot use ordinary release.
    pub fn bind_environment_cleanup(
        &mut self,
        binding: &CleanupBinding,
        proof: &SignedRequest,
    ) -> Result<()> {
        binding.check(&self.policy.project, &self.policy.operator)?;
        verify(proof, binding.request(&self.policy.operator)?)?;
        let _guard = self
            .lock_active_environment(&binding.lease)?
            .ok_or(Error::State)?;
        self.mutate_environments(|_, data, _| {
            let receipt = data
                .environment_receipts
                .iter_mut()
                .find(|receipt| {
                    !receipt.released
                        && receipt.lease == binding.lease
                        && receipt.mode == binding.mode
                })
                .ok_or(Error::State)?;
            match &receipt.cleanup {
                Some(custody)
                    if custody.binding == *binding
                        && custody.abandoning.is_none()
                        && custody.settled_output.is_none() =>
                {
                    Ok(())
                }
                Some(_) => Err(Error::State),
                None => {
                    receipt.cleanup = Some(Custody {
                        binding: binding.clone(),
                        started: false,
                        abandoning: None,
                        settled_output: None,
                    });
                    Ok(())
                }
            }
        })
    }

    /// Serialize warm execution against release and verify the pin belongs
    /// to the exact live claim presented by the signed assignment.
    pub fn with_bound_environment_claim<T>(
        &mut self,
        lease: &EnvironmentLease,
        mode: EnvironmentUse,
        claim: EnvironmentClaim<'_>,
        effect: impl FnOnce() -> T,
    ) -> Result<T> {
        let _guard = self.lock_active_environment(lease)?.ok_or(Error::State)?;
        self.mutate_environments(|_, data, _| {
            let custody = data
                .environment_receipts
                .iter_mut()
                .find(|receipt| {
                    !receipt.released && receipt.lease == *lease && receipt.mode == mode
                })
                .and_then(|receipt| receipt.cleanup.as_mut())
                .filter(|custody| {
                    !custody.started
                        && custody.abandoning.is_none()
                        && custody.settled_output.is_none()
                        && custody.binding.host == claim.host
                        && custody.binding.task == claim.task
                        && custody.binding.claim_id == claim.claim_id
                        && custody.binding.claim_generation == claim.generation
                })
                .ok_or(Error::State)?;
            custody.started = true;
            Ok(())
        })?;
        Ok(effect())
    }

    /// Record recovery-only custody under the exact slot lock. A successful
    /// callback has no release effect. The host can sign the final cleanup
    /// evidence after it has observed the resulting clean state.
    pub fn recover_environment_cleanup(
        &mut self,
        settlement: &CleanupSettlement,
        operator: &SignedRequest,
        reconcile: impl FnOnce([u8; 32]) -> bool,
    ) -> Result<()> {
        let binding = &settlement.binding;
        binding.check(&self.policy.project, &self.policy.operator)?;
        verify(operator, settlement.request(&self.policy.operator)?)?;
        if settlement.output_sha256 == [0; 32]
            || !settlement.grant_revoked
            || !settlement.activity_settled
        {
            return Err(Error::Authority);
        }
        let _guard = self
            .lock_active_environment(&binding.lease)?
            .ok_or(Error::State)?;
        if !self
            .read_environments()?
            .active_receipt(&binding.lease)
            .and_then(|receipt| receipt.cleanup.as_ref())
            .is_some_and(|custody| {
                custody.binding == *binding
                    && custody.abandoning.is_none()
                    && custody.started
                    && custody
                        .settled_output
                        .is_none_or(|output| output == settlement.output_sha256)
            })
        {
            return Err(Error::State);
        }
        // The runtime compares its durable raw output before acting. Failed
        // verification must leave room for a corrected settlement digest.
        if !reconcile(settlement.output_sha256) {
            return Err(Error::Unknown);
        }
        self.mutate_environments(|_, data, _| {
            let custody = data
                .environment_receipts
                .iter_mut()
                .find(|receipt| !receipt.released && receipt.lease == binding.lease)
                .and_then(|receipt| receipt.cleanup.as_mut())
                .ok_or(Error::State)?;
            custody.settled_output = Some(settlement.output_sha256);
            Ok(())
        })?;
        Ok(())
    }

    /// Release an independently verified never-started assignment. A
    /// reservation that entered the runtime path stays held without output.
    pub fn release_never_started_environment(
        &mut self,
        evidence: &NeverStartedCleanup,
        operator: &SignedRequest,
        host: &SignedRequest,
    ) -> Result<CleanupOutcome> {
        let binding = &evidence.binding;
        binding.check(&self.policy.project, &self.policy.operator)?;
        if !evidence.grant_revoked || !evidence.activity_settled || !evidence.resources_absent {
            return Err(Error::Authority);
        }
        let request = evidence.request(&self.policy.operator)?;
        let digest = request.envelope_digest;
        verify(operator, request)?;
        verify(host, evidence.request(&binding.host_signer)?)?;
        let guard = self.lock_active_environment(&binding.lease)?;
        self.mutate_environments(|_, data, tx| {
            if already_settled(tx, digest)? {
                return Ok(CleanupOutcome::AlreadyReleased);
            }
            if guard.is_none() {
                return Err(Error::State);
            }
            let receipt = data
                .environment_receipts
                .iter_mut()
                .find(|receipt| {
                    !receipt.released
                        && receipt.lease == binding.lease
                        && receipt.cleanup.as_ref().is_some_and(|custody| {
                            custody.binding == *binding
                                && custody.abandoning.is_none()
                                && !custody.started
                                && custody.settled_output.is_none()
                        })
                })
                .ok_or(Error::State)?;
            receipt.released = true;
            tx.execute(
                "INSERT INTO settled_environment_cleanup VALUES (?1)",
                [digest.as_slice()],
            )
            .map_err(sql)?;
            Ok(CleanupOutcome::Released)
        })
    }

    /// Release only after recovery verified the exact settled output. The
    /// callback rechecks clean state under the same slot lock.
    pub fn settle_environment_cleanup(
        &mut self,
        signed: &SignedCleanup,
        reconcile: impl FnOnce([u8; 32]) -> bool,
    ) -> Result<CleanupOutcome> {
        let evidence = &signed.evidence;
        let binding = &evidence.binding;
        binding.check(&self.policy.project, &self.policy.operator)?;
        let operator = evidence.request(&self.policy.operator)?;
        let digest = operator.envelope_digest;
        verify(&signed.operator, operator)?;
        verify(&signed.host, evidence.request(&binding.host_signer)?)?;
        if evidence.output_sha256 == [0; 32]
            || !evidence.output_settled
            || !evidence.grant_revoked
            || !evidence.activity_settled
            || !evidence.processes_stopped
            || !evidence.workspace_clean
            || !evidence.credentials_removed
            || !evidence.sockets_removed
            || !evidence.home_removed
        {
            return Err(Error::Authority);
        }
        let guard = self.lock_active_environment(&binding.lease)?;
        let done = self.mutate_environments(|_, data, tx| {
            if already_settled(tx, digest)? {
                return Ok(true);
            }
            if guard.is_none() {
                return Err(Error::State);
            }
            let custody = data
                .environment_receipts
                .iter_mut()
                .find(|receipt| !receipt.released && receipt.lease == binding.lease)
                .and_then(|receipt| receipt.cleanup.as_mut())
                .filter(|custody| {
                    custody.binding == *binding && custody.abandoning.is_none() && custody.started
                })
                .ok_or(Error::State)?;
            if custody.settled_output != Some(evidence.output_sha256) {
                return Err(Error::State);
            }
            Ok(false)
        })?;
        if done {
            return Ok(CleanupOutcome::AlreadyReleased);
        }
        if !reconcile(evidence.output_sha256) {
            return Err(Error::Unknown);
        }
        self.mutate_environments(|_, data, tx| {
            let receipt = data
                .environment_receipts
                .iter_mut()
                .find(|receipt| !receipt.released && receipt.lease == binding.lease)
                .ok_or(Error::State)?;
            receipt.released = true;
            tx.execute(
                "INSERT INTO settled_environment_cleanup VALUES (?1)",
                params![digest.as_slice()],
            )
            .map_err(sql)?;
            Ok(CleanupOutcome::Released)
        })
    }
    /// Quarantine all capacity for this generation, even when the disposal
    /// check is inconclusive. Release and retirement share one transaction.
    /// The check must verify disposal of the exact owned runtime and overlay.
    pub fn abandon_environment(
        &mut self,
        evidence: &AbandonedEnvironment,
        operator: &SignedRequest,
        host: &SignedRequest,
        verify_disposed: impl FnOnce() -> bool,
    ) -> Result<CleanupOutcome> {
        let binding = &evidence.binding;
        binding.check(&self.policy.project, &self.policy.operator)?;
        if !evidence.grant_revoked
            || !evidence.activity_settled
            || !evidence.residual_authority_removed
            || evidence.guest_owner.project != binding.project
            || evidence.guest_owner.generation == 0
        {
            return Err(Error::Authority);
        }
        let request = evidence.request(&self.policy.operator)?;
        let digest = request.envelope_digest;
        verify(operator, request)?;
        verify(host, evidence.request(&binding.host_signer)?)?;
        let guard = self.lock_active_environment(&binding.lease)?;
        let (done, sibling) = self.mutate_environments(|_, registry, tx| {
            if already_settled(tx, digest)? {
                return Ok((true, false));
            }
            if guard.is_none() {
                return Err(Error::State);
            }
            let sibling = registry.environment_receipts.iter().any(|receipt| {
                !receipt.released
                    && receipt.lease.environment == binding.lease.environment
                    && receipt.lease != binding.lease
            });
            let custody = registry
                .environment_receipts
                .iter_mut()
                .find(|receipt| !receipt.released && receipt.lease == binding.lease)
                .and_then(|receipt| receipt.cleanup.as_mut())
                .filter(|custody| custody.binding == *binding && custody.started)
                .ok_or(Error::State)?;
            if custody
                .abandoning
                .as_ref()
                .is_some_and(|owner| *owner != evidence.guest_owner)
            {
                return Err(Error::State);
            }
            custody.abandoning = Some(evidence.guest_owner.clone());
            Ok((false, sibling))
        })?;
        if done {
            return Ok(CleanupOutcome::AlreadyReleased);
        }
        if sibling {
            return Err(Error::Busy);
        }
        if !verify_disposed() {
            return Err(Error::Unknown);
        }
        self.mutate_environments(|_, registry, tx| {
            let receipt = registry
                .environment_receipts
                .iter_mut()
                .find(|receipt| {
                    !receipt.released
                        && receipt.lease == binding.lease
                        && receipt.cleanup.as_ref().is_some_and(|custody| {
                            custody.abandoning.as_ref() == Some(&evidence.guest_owner)
                        })
                })
                .ok_or(Error::State)?;
            let guest = registry
                .environments
                .get_mut(&binding.lease.environment)
                .filter(|guest| guest.generation == binding.lease.environment_generation)
                .ok_or(Error::State)?;
            guest.retired = true;
            receipt.released = true;
            tx.execute(
                "INSERT INTO settled_environment_cleanup VALUES (?1)",
                [digest.as_slice()],
            )
            .map_err(sql)?;
            Ok(CleanupOutcome::Released)
        })
    }
}
