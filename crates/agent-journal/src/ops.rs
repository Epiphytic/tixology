//! Durable boundaries for caller-authorized managed effects.
//!
//! Only verified current Tix authority can admit or claim an effect. Holds
//! survive restart; proof verification is supplied by the trusted adapter.
//! Callbacks must verify the exact fence and be deterministic and I/O-free.
//! A claim commits before the caller may dispatch an external effect.

mod consistency;
mod delivery;
mod effects;
mod persistence;

use rusqlite::{Transaction, TransactionBehavior, params};
use tixology_workflow::{
    managed_authority::{Admission, AuthorityError, AuthorityPolicy},
    managed_events::{Envelope, LifecycleError, RecordOutcome, ReplayError, digest},
};

use crate::{Journal, JournalError, bump_watermark};

pub(crate) use consistency::validate_consistency;
pub use delivery::{DeliveryClaim, DeliveryVerdict, MessageId, OutboxMessage};
pub use effects::{EffectFence, EffectStatus, UnfinishedEffect};
pub(crate) use persistence::OPS_SCHEMA;
use persistence::{command, insert_record, live_authority, load_authority, save_authority};

pub const MAX_RECORDS: usize = 256;
pub const MAX_RECOVERY_PAGE: usize = 32;
pub const MAX_ATTEMPTS: u32 = 32;
pub const MAX_PROOF_BYTES: usize = 4096;

pub type OpsResult<T> = Result<T, OpsError>;

#[derive(Debug)]
pub enum OpsError {
    Store(JournalError),
    Authority(AuthorityError),
    Replay(ReplayError),
    Lifecycle(LifecycleError),
    Corrupt,
    Generation,
    Missing,
    Expired,
    Held,
    Terminal,
    StaleAttempt,
    Conflict,
    Evidence,
    Limit,
}

impl std::fmt::Display for OpsError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for OpsError {}

impl From<JournalError> for OpsError {
    fn from(error: JournalError) -> Self {
        Self::Store(error)
    }
}

impl From<rusqlite::Error> for OpsError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Store(error.into())
    }
}

impl From<AuthorityError> for OpsError {
    fn from(error: AuthorityError) -> Self {
        Self::Authority(error)
    }
}

impl From<ReplayError> for OpsError {
    fn from(error: ReplayError) -> Self {
        Self::Replay(error)
    }
}

impl From<LifecycleError> for OpsError {
    fn from(error: LifecycleError) -> Self {
        Self::Lifecycle(error)
    }
}

impl Journal {
    /// Record an intent before dispatch. A duplicate has no side effects and
    /// requires the same permission, current grant and unexpired envelope.
    pub fn admit(
        &mut self,
        policy: AuthorityPolicy,
        input: Admission<'_>,
        now: u64,
    ) -> OpsResult<RecordOutcome> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (envelope, payload, permission) = (input.envelope, input.payload, input.permission);
        let (authority, outcome) = live_authority(&tx, policy, input, now)?;
        if outcome == RecordOutcome::Recorded {
            // Reserve journal capacity for a definitive receipt for every
            // accepted command, including the one admitted here.
            let outstanding: u32 = tx.query_row(
                "SELECT count(*) FROM ops_commands WHERE state != 'terminal'",
                [],
                |row| row.get(0),
            )?;
            if envelope.sequence as usize + outstanding as usize + 1 > MAX_RECORDS {
                return Err(OpsError::Limit);
            }
            save_authority(&tx, &authority)?;
            insert_record(&tx, "command", envelope, payload, now)?;
            tx.execute(
                "INSERT INTO ops_commands(sequence, permission, attempt, state) VALUES (?1, ?2, 0, 'pending')",
                params![sqlite(envelope.sequence)?, serde_json::to_string(&permission).map_err(|_| OpsError::Corrupt)?],
            )?;
            commit(tx)?;
        } else if command(&tx, envelope.sequence)?.permission != permission {
            return Err(OpsError::Conflict);
        }
        Ok(outcome)
    }

    /// Only the trusted host may apply an authoritative grant revocation.
    /// Capacity failure is persisted as a blocked authority snapshot.
    pub fn revoke_grant(
        &mut self,
        policy: AuthorityPolicy,
        grant_digest: [u8; 32],
    ) -> OpsResult<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut authority = load_authority(&tx, policy)?;
        let before = authority.revocations().clone();
        let result = authority.revoke(grant_digest);
        if authority.revocations() != &before {
            save_authority(&tx, &authority)?;
            commit(tx)?;
        }
        result.map_err(Into::into)
    }
}

fn commit(tx: Transaction<'_>) -> OpsResult<()> {
    bump_watermark(&tx)?;
    tx.commit()?;
    Ok(())
}

fn proof_digest(proof: &[u8]) -> OpsResult<[u8; 32]> {
    if proof.is_empty() || proof.len() > MAX_PROOF_BYTES {
        return Err(OpsError::Evidence);
    }
    Ok(digest(proof))
}

fn current(envelope: &Envelope, now: u64) -> OpsResult<()> {
    if now >= envelope.expires_at {
        return Err(OpsError::Expired);
    }
    if now > i64::MAX as u64 {
        return Err(OpsError::Limit);
    }
    Ok(())
}

fn sqlite(value: u64) -> OpsResult<i64> {
    i64::try_from(value).map_err(|_| OpsError::Limit)
}
