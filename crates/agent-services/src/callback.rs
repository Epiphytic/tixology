use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tixology_agent_journal::ops::{EffectFence, MessageId};
use tixology_identity::managed_authority::{Permission, Request, SignedRequest};
use tixology_workflow::managed_events::{CommandResult, Envelope};

use crate::{Error, Executor, Intent, Receipt, Result};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CallbackClaim {
    pub command: Envelope,
    pub receipt: Envelope,
    pub attempt: u32,
    pub result: CommandResult,
}

impl CallbackClaim {
    /// Sign this typed request using the registered service key. Domain
    /// separation prevents interpreting callback evidence as command authority.
    pub fn request(&self, actor: &str) -> Result<Request> {
        let encoded = serde_json::to_vec(self).map_err(|_| Error::Callback)?;
        Ok(Request {
            actor: actor.into(),
            permission: Permission::Observe,
            grant_digest: Sha256::digest(b"tixology-agent-services-callback-v2").into(),
            envelope_digest: Sha256::new()
                .chain_update(b"tixology-agent-services-callback-v2\0")
                .chain_update(encoded)
                .finalize()
                .into(),
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Callback {
    pub claim: CallbackClaim,
    pub authorization: SignedRequest,
}

impl Executor<'_> {
    pub fn confirm_callback(
        &mut self,
        intent: &Intent,
        fence: &EffectFence,
        reply: Receipt<'_>,
        callback: &Callback,
    ) -> Result<MessageId> {
        let key = self
            .check_fence(intent, fence)?
            .callback_key
            .as_deref()
            .ok_or(Error::Callback)?;
        if callback.claim.command != *fence.command()
            || callback.claim.receipt != *reply.envelope
            || reply.envelope.actor != key
            || callback.claim.attempt != fence.attempt()
            || callback.claim.result != reply.result
            || callback.authorization.request != callback.claim.request(key)?
            || callback.authorization.verify().is_err()
        {
            return Err(Error::Callback);
        }
        let proof = serde_json::to_vec(callback).map_err(|_| Error::Callback)?;
        Ok(self.journal.confirm_effect(
            fence,
            reply.envelope,
            reply.result,
            &proof,
            reply.now,
            |_, _, _, _| true,
        )?)
    }
}
