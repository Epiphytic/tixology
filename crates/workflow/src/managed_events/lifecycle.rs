use serde::{Deserialize, Serialize};

use super::{Envelope, EnvelopeKind, ReplayError};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryState {
    Pending,
    Sent,
    Uncertain,
    Acknowledged,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandResult {
    Succeeded,
    Failed,
    Rejected,
}

impl CommandResult {
    /// Canonical receipt payload bytes.
    pub fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::Succeeded => b"succeeded",
            Self::Failed => b"failed",
            Self::Rejected => b"rejected",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reconciliation {
    /// The caller obtained authoritative evidence that no effect occurred.
    EffectAbsent { attempt: u32 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LifecycleError {
    Envelope(ReplayError),
    Receipt,
    Expired,
    NeedsReconciliation,
    StaleAttempt,
    AttemptExhausted,
    State,
}

/// A command's delivery status and its separately recorded terminal receipt.
/// The caller persists a transition to Sent before dispatch and restores an
/// interrupted Sent command as Uncertain before taking any further action.
pub struct CommandLifecycle {
    command: Envelope,
    delivery: DeliveryState,
    attempt: u32,
    receipt: Option<(Envelope, CommandResult)>,
}

impl CommandLifecycle {
    pub fn new(command: Envelope, payload: &[u8], now: u64) -> Result<Self, LifecycleError> {
        let lifecycle = Self::validated(command, payload, DeliveryState::Pending, 0)?;
        if now >= lifecycle.command.expires_at {
            return Err(LifecycleError::Expired);
        }
        Ok(lifecycle)
    }

    pub fn restore_sent(
        command: Envelope,
        payload: &[u8],
        attempt: u32,
    ) -> Result<Self, LifecycleError> {
        if attempt == 0 {
            return Err(LifecycleError::StaleAttempt);
        }
        Self::validated(command, payload, DeliveryState::Uncertain, attempt)
    }

    fn validated(
        command: Envelope,
        payload: &[u8],
        delivery: DeliveryState,
        attempt: u32,
    ) -> Result<Self, LifecycleError> {
        command
            .validate(payload)
            .map_err(LifecycleError::Envelope)?;
        if command.kind != EnvelopeKind::Command {
            return Err(LifecycleError::State);
        }
        Ok(Self {
            command,
            delivery,
            attempt,
            receipt: None,
        })
    }

    pub fn delivery(&self) -> DeliveryState {
        self.delivery
    }

    pub fn result(&self) -> Option<CommandResult> {
        self.receipt.as_ref().map(|(_, result)| *result)
    }

    pub fn send(&mut self, now: u64) -> Result<u32, LifecycleError> {
        match self.delivery {
            DeliveryState::Uncertain => return Err(LifecycleError::NeedsReconciliation),
            DeliveryState::Pending if now >= self.command.expires_at => {
                return Err(LifecycleError::Expired);
            }
            DeliveryState::Pending => {}
            _ => return Err(LifecycleError::State),
        }
        self.attempt = self
            .attempt
            .checked_add(1)
            .ok_or(LifecycleError::AttemptExhausted)?;
        self.delivery = DeliveryState::Sent;
        Ok(self.attempt)
    }

    pub fn acknowledge_delivery(&mut self, attempt: u32) -> Result<(), LifecycleError> {
        if attempt != self.attempt {
            return Err(LifecycleError::StaleAttempt);
        }
        if self.delivery != DeliveryState::Sent {
            return Err(LifecycleError::State);
        }
        self.delivery = DeliveryState::Acknowledged;
        Ok(())
    }

    pub fn mark_uncertain(&mut self, attempt: u32) -> Result<(), LifecycleError> {
        if attempt != self.attempt {
            return Err(LifecycleError::StaleAttempt);
        }
        if !matches!(
            self.delivery,
            DeliveryState::Sent | DeliveryState::Acknowledged
        ) || self.receipt.is_some()
        {
            return Err(LifecycleError::State);
        }
        self.delivery = DeliveryState::Uncertain;
        Ok(())
    }

    /// Resolve a missing effect without granting another dispatch. A later
    /// send must still pass expiry. Use confirm to reconcile a completed effect.
    pub fn reconcile(&mut self, evidence: Reconciliation) -> Result<(), LifecycleError> {
        if self.delivery != DeliveryState::Uncertain {
            return Err(LifecycleError::State);
        }
        match evidence {
            Reconciliation::EffectAbsent { attempt } if attempt == self.attempt => {
                self.delivery = DeliveryState::Pending;
            }
            Reconciliation::EffectAbsent { .. } => return Err(LifecycleError::StaleAttempt),
        }
        Ok(())
    }

    /// Apply an authenticated terminal receipt for this exact command.
    pub fn confirm(
        &mut self,
        receipt: &Envelope,
        result: CommandResult,
        now: u64,
    ) -> Result<(), LifecycleError> {
        let command = &self.command;
        if receipt.kind != EnvelopeKind::Receipt
            || receipt.stream != command.stream
            || receipt.correlation != command.correlation
            || receipt.operation_key != command.operation_key
            || receipt.sequence <= command.sequence
            || receipt.validate(result.as_bytes()).is_err()
        {
            return Err(LifecycleError::Receipt);
        }
        if let Some((previous, previous_result)) = &self.receipt {
            return if previous == receipt && *previous_result == result {
                Ok(())
            } else {
                Err(LifecycleError::Receipt)
            };
        }
        if !matches!(
            self.delivery,
            DeliveryState::Sent | DeliveryState::Uncertain | DeliveryState::Acknowledged
        ) {
            return Err(LifecycleError::State);
        }
        if now >= receipt.expires_at {
            return Err(LifecycleError::Expired);
        }
        self.receipt = Some((receipt.clone(), result));
        self.delivery = DeliveryState::Acknowledged;
        Ok(())
    }
}
