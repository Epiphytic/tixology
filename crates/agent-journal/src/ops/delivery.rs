use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
use sha2::{Digest, Sha256};
use tixology_workflow::managed_events::{CommandResult, Envelope};

use crate::{Journal, generation};

use super::{
    MAX_ATTEMPTS, OpsError, OpsResult, commit, effects::decode_result, persistence::decode,
    proof_digest,
};

pub type MessageId = [u8; 32];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OutboxMessage {
    pub id: MessageId,
    pub receipt: Envelope,
    pub result: CommandResult,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeliveryClaim {
    message: OutboxMessage,
    attempt: u32,
}

impl DeliveryClaim {
    pub fn message_id(&self) -> MessageId {
        self.message.id
    }

    pub fn message(&self) -> &OutboxMessage {
        &self.message
    }

    pub fn attempt(&self) -> u32 {
        self.attempt
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeliveryVerdict {
    Acknowledged,
    Absent,
}

impl Journal {
    /// Return the next pending message identity without claiming delivery.
    /// A competing caller still needs to win the atomic claim before sending.
    pub fn next_pending_delivery(&self) -> OpsResult<Option<MessageId>> {
        self.next_delivery("pending", MAX_ATTEMPTS - 1)
    }

    /// Locate a message that requires reconciliation after restart.
    pub fn next_held_delivery(&self) -> OpsResult<Option<MessageId>> {
        self.next_delivery("held", MAX_ATTEMPTS)
    }

    /// Page exhausted, known-absent deliveries for operator reconciliation.
    /// Deliberately excludes them from the automatic claim queue.
    pub fn exhausted_deliveries(
        &mut self,
        after_receipt_sequence: u64,
        limit: usize,
    ) -> OpsResult<Vec<OutboxMessage>> {
        if !(1..=super::MAX_RECOVERY_PAGE).contains(&limit) {
            return Err(OpsError::Limit);
        }
        let tx = self.conn.transaction()?;
        let mut query = tx.prepare(
            "SELECT o.id FROM ops_outbox o JOIN ops_receipts r USING(command_sequence)
             WHERE o.state='pending' AND o.attempt=?1 AND r.receipt_sequence>?2
             ORDER BY r.receipt_sequence LIMIT ?3",
        )?;
        let ids = query.query_map(
            params![
                MAX_ATTEMPTS,
                super::sqlite(after_receipt_sequence)?,
                limit as u32
            ],
            |row| row.get::<_, [u8; 32]>(0),
        )?;
        ids.map(|id| read_outbox(&tx, id?).map(|(message, _, _)| message))
            .collect()
    }

    fn next_delivery(&self, state: &str, maximum: u32) -> OpsResult<Option<MessageId>> {
        let next: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT o.id FROM ops_outbox o
             JOIN ops_receipts r USING(command_sequence)
             WHERE o.state=?1 AND o.attempt<=?2 ORDER BY r.receipt_sequence LIMIT 1",
                params![state, maximum],
                |row| row.get(0),
            )
            .optional()?;
        next.map(|id| id.try_into().map_err(|_| OpsError::Corrupt))
            .transpose()
    }

    /// Reload a held delivery fence for reconciliation, without sending.
    pub fn held_delivery(&mut self, id: MessageId) -> OpsResult<DeliveryClaim> {
        let tx = self.conn.transaction()?;
        let (message, attempt, state) = read_outbox(&tx, id)?;
        match state.as_str() {
            "held" if attempt != 0 => Ok(DeliveryClaim { message, attempt }),
            "pending" => Err(OpsError::Missing),
            "acknowledged" => Err(OpsError::Terminal),
            _ => Err(OpsError::Corrupt),
        }
    }

    /// Claim before sending. Restart never returns a held message as pending.
    pub fn claim_delivery(&mut self, id: MessageId) -> OpsResult<DeliveryClaim> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (message, attempt, state) = read_outbox(&tx, id)?;
        match state.as_str() {
            "held" => return Err(OpsError::Held),
            "acknowledged" => return Err(OpsError::Terminal),
            "pending" => {}
            _ => return Err(OpsError::Corrupt),
        }
        if attempt >= MAX_ATTEMPTS {
            return Err(OpsError::Limit);
        }
        let attempt = attempt + 1;
        tx.execute(
            "UPDATE ops_outbox SET state='held', attempt=?2 WHERE id=?1",
            params![&id[..], attempt],
        )?;
        commit(tx)?;
        Ok(DeliveryClaim { message, attempt })
    }

    /// Resolve delivery only from evidence for this exact delivery attempt.
    /// An absence verdict must also fence the previous sender.
    pub fn reconcile_delivery(
        &mut self,
        claim: &DeliveryClaim,
        verdict: DeliveryVerdict,
        proof: &[u8],
        verify: impl FnOnce(&DeliveryClaim, DeliveryVerdict, &[u8]) -> bool,
    ) -> OpsResult<()> {
        let digest = proof_digest(proof)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let id = claim.message.id;
        let (message, attempt, state) = read_outbox(&tx, id)?;
        if claim.attempt != attempt || claim.message != message || attempt == 0 {
            return Err(OpsError::StaleAttempt);
        }
        if !verify(claim, verdict, proof) {
            return Err(OpsError::Evidence);
        }
        let (verdict, next) = match verdict {
            DeliveryVerdict::Acknowledged => ("acknowledged", "acknowledged"),
            DeliveryVerdict::Absent => ("absent", "pending"),
        };
        if state != "held" {
            let stored: Option<Vec<u8>> = tx.query_row(
                "SELECT digest FROM ops_delivery_evidence WHERE id=?1 AND attempt=?2 AND verdict=?3",
                params![&id[..], attempt, verdict],
                |row| row.get(0),
            ).optional()?;
            return if stored.as_deref() == Some(digest.as_slice()) {
                Ok(())
            } else {
                Err(OpsError::Conflict)
            };
        }
        tx.execute(
            "INSERT INTO ops_delivery_evidence(id, attempt, verdict, digest) VALUES(?1, ?2, ?3, ?4)",
            params![&id[..], attempt, verdict, &digest[..]],
        )?;
        tx.execute(
            "UPDATE ops_outbox SET state=?2 WHERE id=?1",
            params![&id[..], next],
        )?;
        commit(tx)
    }
}

pub(super) fn message_id(command: &[u8; 32], receipt: &[u8; 32]) -> MessageId {
    let mut hash = Sha256::new();
    hash.update(b"tixology:journal:receipt:v1\0");
    hash.update(command);
    hash.update(receipt);
    hash.finalize().into()
}

fn read_outbox(tx: &Transaction<'_>, id: MessageId) -> OpsResult<(OutboxMessage, u32, String)> {
    let (raw, result, attempt, state): (Vec<u8>, String, u32, String) = tx
        .query_row(
            "SELECT r.envelope, receipts.result, o.attempt, o.state
         FROM ops_outbox o JOIN ops_receipts receipts USING(command_sequence)
         JOIN ops_records r ON r.sequence=receipts.receipt_sequence WHERE o.id=?1",
            [&id[..]],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()?
        .ok_or(OpsError::Missing)?;
    let receipt: Envelope = decode(&raw)?;
    if receipt.stream.generation != generation(tx)? {
        return Err(OpsError::Generation);
    }
    Ok((
        OutboxMessage {
            id,
            receipt,
            result: decode_result(&result)?,
        },
        attempt,
        state,
    ))
}
