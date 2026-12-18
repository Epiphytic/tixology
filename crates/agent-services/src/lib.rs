//! Typed execution contracts for operator-configured adapters.
//!
//! Journal claims authorize one dispatch attempt. A recovered held fence is
//! evidence context only. Adapters own the actual effect and must reconcile
//! uncertainty before dispatching again. No adapter launches work here.

mod callback;
mod contract;
pub mod workflow;

pub use callback::{Callback, CallbackClaim};
pub use contract::{Action, ActionKind, Intent, Registration, Registry};

use tixology_agent_journal::{
    Journal,
    ops::{EffectFence, MessageId, OpsError},
};
use tixology_workflow::{
    managed_authority::{Admission, AuthorityPolicy},
    managed_events::{CommandResult, Envelope, RecordOutcome, digest},
};

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid service contract")]
    Invalid,
    #[error("service action is unregistered or targets the wrong adapter")]
    Registration,
    #[error("service action authority or payload does not match")]
    Binding,
    #[error("service action is not due")]
    TooEarly,
    #[error("invalid service callback")]
    Callback,
    #[error(transparent)]
    Journal(#[from] OpsError),
    #[error(transparent)]
    Workflow(#[from] workflow::WorkflowError),
}

/// The caller supplies current authority policy independently of signed input.
pub struct Executor<'a> {
    journal: &'a mut Journal,
    registry: &'a Registry,
}

impl<'a> Executor<'a> {
    pub fn new(journal: &'a mut Journal, registry: &'a Registry) -> Self {
        Self { journal, registry }
    }

    pub fn admit(
        &mut self,
        intent: &Intent,
        authority: AuthorityPolicy,
        admission: Admission<'_>,
        now: u64,
    ) -> Result<RecordOutcome> {
        self.check_admission(intent, &admission)?;
        Ok(self.journal.admit(authority, admission, now)?)
    }

    /// Commit before the caller dispatches the registered adapter.
    pub fn claim(
        &mut self,
        intent: &Intent,
        authority: AuthorityPolicy,
        admission: Admission<'_>,
        now: u64,
    ) -> Result<EffectFence> {
        self.check_admission(intent, &admission)?;
        if now < intent.not_before {
            return Err(Error::TooEarly);
        }
        Ok(self.journal.claim_effect(authority, admission, now)?)
    }

    /// Load a fence after restart for evidence gathering only.
    pub fn held(&mut self, sequence: u64, intent: &Intent) -> Result<EffectFence> {
        let fence = self.journal.held_effect(sequence)?;
        self.check_fence(intent, &fence)?;
        Ok(fence)
    }

    /// Accept terminal proof from a trusted local adapter with no callback key.
    /// Run any probe before calling and pass an I/O-free proof verifier.
    pub fn confirm_local(
        &mut self,
        intent: &Intent,
        fence: &EffectFence,
        reply: Receipt<'_>,
        proof: &[u8],
        verify: impl FnOnce(&EffectFence, &Envelope, CommandResult, &[u8]) -> bool,
    ) -> Result<MessageId> {
        if self.check_fence(intent, fence)?.callback_key.is_some() {
            return Err(Error::Callback);
        }
        Ok(self.journal.confirm_effect(
            fence,
            reply.envelope,
            reply.result,
            proof,
            reply.now,
            verify,
        )?)
    }

    /// Retry is available only after trusted evidence proves the old attempt
    /// cannot take effect in the future. A missing result alone is insufficient.
    pub fn reconcile_absent(
        &mut self,
        intent: &Intent,
        fence: &EffectFence,
        proof: &[u8],
        verify: impl FnOnce(&EffectFence, &[u8]) -> bool,
    ) -> Result<()> {
        self.check_fence(intent, fence)?;
        Ok(self.journal.reconcile_effect(fence, proof, verify)?)
    }

    fn check_admission(&self, intent: &Intent, admission: &Admission<'_>) -> Result<()> {
        if admission.permission != intent.action.kind().permission()
            || intent.not_before >= admission.envelope.expires_at
            || admission.payload != self.registry.payload(intent)?
        {
            return Err(Error::Binding);
        }
        Ok(())
    }

    fn check_fence(&self, intent: &Intent, fence: &EffectFence) -> Result<&Registration> {
        if fence.command().payload_digest != digest(&self.registry.payload(intent)?) {
            return Err(Error::Binding);
        }
        self.registry.lookup(&intent.action)
    }
}

#[derive(Clone, Copy)]
pub struct Receipt<'a> {
    pub envelope: &'a Envelope,
    pub result: CommandResult,
    pub now: u64,
}
