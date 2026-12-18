use super::sqlite;
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
use tixology_workflow::{
    managed_authority::{Admission, AuthorityPolicy},
    managed_events::{CommandLifecycle, CommandResult, Envelope, Reconciliation, RecordOutcome},
};

use crate::{Journal, generation};

use super::delivery::message_id;
use super::persistence::{CommandRow, decode, fingerprint, insert_record, load_replay};
use super::{
    MAX_ATTEMPTS, MessageId, OpsError, OpsResult, command, commit, current, live_authority,
    proof_digest,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EffectFence {
    command: Envelope,
    attempt: u32,
}

impl EffectFence {
    pub fn command(&self) -> &Envelope {
        &self.command
    }

    pub fn attempt(&self) -> u32 {
        self.attempt
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EffectStatus {
    Pending,
    Held,
    Terminal,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnfinishedEffect {
    pub envelope: Envelope,
    pub status: EffectStatus,
    pub attempt: u32,
}

impl Journal {
    /// A committed claim enters Held immediately, including if the process
    /// dies before it issues the external dispatch.
    pub fn claim_effect(
        &mut self,
        policy: AuthorityPolicy,
        input: Admission<'_>,
        now: u64,
    ) -> OpsResult<EffectFence> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (sequence, permission) = (input.envelope.sequence, input.permission);
        let (_, outcome) = live_authority(&tx, policy, input, now)?;
        if outcome != RecordOutcome::Duplicate {
            return Err(OpsError::Missing);
        }
        let row = command(&tx, sequence)?;
        if row.permission != permission {
            return Err(OpsError::Conflict);
        }
        match row.state.as_str() {
            "held" => return Err(OpsError::Held),
            "terminal" => return Err(OpsError::Terminal),
            "pending" => {}
            _ => return Err(OpsError::Corrupt),
        }
        if row.attempt >= MAX_ATTEMPTS {
            return Err(OpsError::Limit);
        }
        let mut lifecycle = if row.attempt == 0 {
            CommandLifecycle::new(row.envelope.clone(), &row.payload, now)?
        } else {
            let proven: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM ops_effect_evidence WHERE command_sequence=?1 AND attempt=?2 AND verdict='absent')",
                params![sqlite(sequence)?, row.attempt],
                |row| row.get(0),
            )?;
            if !proven {
                return Err(OpsError::Corrupt);
            }
            let mut lifecycle = restore(&row)?;
            lifecycle.reconcile(Reconciliation::EffectAbsent {
                attempt: row.attempt,
            })?;
            lifecycle
        };
        let attempt = lifecycle.send(now)?;
        tx.execute(
            "UPDATE ops_commands SET state='held', attempt=?2 WHERE sequence=?1",
            params![sqlite(sequence)?, attempt],
        )?;
        commit(tx)?;
        Ok(EffectFence {
            command: row.envelope,
            attempt,
        })
    }

    /// Page unfinished intents by ascending sequence, starting after zero.
    /// For pending intents obtain fresh signed input from Tix and check intent
    /// and expiry via claim_effect. Held intents require reconciliation.
    pub fn unfinished_effects(
        &mut self,
        after: u64,
        limit: usize,
    ) -> OpsResult<Vec<UnfinishedEffect>> {
        if !(1..=super::MAX_RECOVERY_PAGE).contains(&limit) {
            return Err(OpsError::Limit);
        }
        let tx = self.conn.transaction()?;
        let generation = generation(&tx)?;
        let mut query = tx.prepare(
            "SELECT r.sequence, r.envelope, c.state, c.attempt FROM ops_commands c
             JOIN ops_records r USING(sequence) WHERE c.sequence>?1 AND c.state!='terminal'
             ORDER BY c.sequence LIMIT ?2",
        )?;
        let mut rows = query.query(params![sqlite(after)?, limit as u32])?;
        let mut page = Vec::new();
        while let Some(row) = rows.next()? {
            let sequence: i64 = row.get(0)?;
            let envelope: Envelope =
                decode(row.get_ref(1)?.as_blob().map_err(|_| OpsError::Corrupt)?)?;
            if envelope.sequence != u64::try_from(sequence).map_err(|_| OpsError::Corrupt)? {
                return Err(OpsError::Corrupt);
            }
            if envelope.stream.generation != generation {
                return Err(OpsError::Generation);
            }
            let attempt = row.get(3)?;
            let status = match row.get::<_, String>(2)?.as_str() {
                "pending" => EffectStatus::Pending,
                "held" if attempt != 0 => EffectStatus::Held,
                _ => return Err(OpsError::Corrupt),
            };
            page.push(UnfinishedEffect {
                envelope,
                status,
                attempt,
            });
        }
        Ok(page)
    }

    /// Reload a held fence for reconciliation. This does not permit dispatch.
    pub fn held_effect(&mut self, sequence: u64) -> OpsResult<EffectFence> {
        let tx = self.conn.transaction()?;
        let row = command(&tx, sequence)?;
        if row.envelope.stream.generation != generation(&tx)? {
            return Err(OpsError::Generation);
        }
        match row.state.as_str() {
            "held" if row.attempt != 0 => Ok(EffectFence {
                command: row.envelope,
                attempt: row.attempt,
            }),
            "pending" => Err(OpsError::Missing),
            "terminal" => Err(OpsError::Terminal),
            _ => Err(OpsError::Corrupt),
        }
    }

    pub fn effect_status(&self, sequence: u64) -> OpsResult<EffectStatus> {
        let state: String = self
            .conn
            .query_row(
                "SELECT state FROM ops_commands WHERE sequence=?1",
                [sqlite(sequence)?],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(OpsError::Missing)?;
        match state.as_str() {
            "pending" => Ok(EffectStatus::Pending),
            "held" => Ok(EffectStatus::Held),
            "terminal" => Ok(EffectStatus::Terminal),
            _ => Err(OpsError::Corrupt),
        }
    }

    /// The verifier must prove this attempt is absent and can no longer
    /// take effect, not simply that no current result is visible.
    pub fn reconcile_effect(
        &mut self,
        fence: &EffectFence,
        proof: &[u8],
        verify: impl FnOnce(&EffectFence, &[u8]) -> bool,
    ) -> OpsResult<()> {
        let digest = proof_digest(proof)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row = verify_fence(&tx, fence)?;
        if !verify(fence, proof) {
            return Err(OpsError::Evidence);
        }
        match row.state.as_str() {
            "held" => {}
            "terminal" => return Err(OpsError::Terminal),
            "pending" => return exact_evidence(&tx, fence, "absent", digest),
            _ => return Err(OpsError::Corrupt),
        }
        restore(&row)?.reconcile(Reconciliation::EffectAbsent {
            attempt: fence.attempt,
        })?;
        record_evidence(&tx, fence, "absent", digest)?;
        tx.execute(
            "UPDATE ops_commands SET state='pending' WHERE sequence=?1",
            [sqlite(row.envelope.sequence)?],
        )?;
        commit(tx)
    }

    /// Verify authoritative attempt evidence and persist the definitive result,
    /// receipt envelope and outbox message in one transaction.
    pub fn confirm_effect(
        &mut self,
        fence: &EffectFence,
        receipt: &Envelope,
        result: CommandResult,
        proof: &[u8],
        now: u64,
        verify: impl FnOnce(&EffectFence, &Envelope, CommandResult, &[u8]) -> bool,
    ) -> OpsResult<MessageId> {
        current(receipt, now)?;
        let digest = proof_digest(proof)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row = verify_fence(&tx, fence)?;
        restore(&row)?.confirm(receipt, result, now)?;
        if !verify(fence, receipt, result, proof) {
            return Err(OpsError::Evidence);
        }
        let id = message_id(&fingerprint(&row.envelope)?, &fingerprint(receipt)?);
        match row.state.as_str() {
            "held" => {}
            "terminal" => {
                let stored: Vec<u8> = tx
                    .query_row(
                        "SELECT o.id FROM ops_outbox o
                     JOIN ops_receipts s USING(command_sequence)
                     JOIN ops_records r ON r.sequence=s.receipt_sequence AND r.kind='receipt'
                     WHERE o.command_sequence=?1",
                        [sqlite(row.envelope.sequence)?],
                        |row| row.get(0),
                    )
                    .optional()?
                    .ok_or(OpsError::Corrupt)?;
                return if stored == id {
                    Ok(id)
                } else {
                    Err(OpsError::Conflict)
                };
            }
            "pending" => return Err(OpsError::Conflict),
            _ => return Err(OpsError::Corrupt),
        }
        let mut replay = load_replay(&tx, row.envelope.stream.clone())?;
        if replay.record(receipt, result.as_bytes(), now)? != RecordOutcome::Recorded {
            return Err(OpsError::Conflict);
        }
        insert_record(&tx, "receipt", receipt, result.as_bytes(), now)?;
        tx.execute(
            "INSERT INTO ops_receipts(command_sequence, receipt_sequence, result) VALUES(?1, ?2, ?3)",
            params![sqlite(row.envelope.sequence)?, sqlite(receipt.sequence)?, result_name(result)],
        )?;
        tx.execute(
            "INSERT INTO ops_outbox(id, command_sequence, attempt, state) VALUES(?1, ?2, 0, 'pending')",
            params![&id[..], sqlite(row.envelope.sequence)?],
        )?;
        record_evidence(&tx, fence, "terminal", digest)?;
        tx.execute(
            "UPDATE ops_commands SET state='terminal' WHERE sequence=?1",
            [sqlite(row.envelope.sequence)?],
        )?;
        commit(tx)?;
        Ok(id)
    }
}

pub(super) fn result_name(result: CommandResult) -> &'static str {
    match result {
        CommandResult::Succeeded => "succeeded",
        CommandResult::Failed => "failed",
        CommandResult::Rejected => "rejected",
    }
}

pub(super) fn decode_result(result: &str) -> OpsResult<CommandResult> {
    match result {
        "succeeded" => Ok(CommandResult::Succeeded),
        "failed" => Ok(CommandResult::Failed),
        "rejected" => Ok(CommandResult::Rejected),
        _ => Err(OpsError::Corrupt),
    }
}

fn restore(row: &CommandRow) -> OpsResult<CommandLifecycle> {
    Ok(CommandLifecycle::restore_sent(
        row.envelope.clone(),
        &row.payload,
        row.attempt,
    )?)
}

fn verify_fence(tx: &Transaction<'_>, fence: &EffectFence) -> OpsResult<CommandRow> {
    if fence.command.stream.generation != generation(tx)? {
        return Err(OpsError::Generation);
    }
    let row = command(tx, fence.command.sequence)?;
    if row.envelope != fence.command || row.attempt != fence.attempt || fence.attempt == 0 {
        return Err(OpsError::StaleAttempt);
    }
    Ok(row)
}

fn record_evidence(
    tx: &Transaction<'_>,
    fence: &EffectFence,
    verdict: &str,
    digest: [u8; 32],
) -> OpsResult<()> {
    tx.execute(
        "INSERT INTO ops_effect_evidence(command_sequence, attempt, verdict, digest) VALUES(?1, ?2, ?3, ?4)",
        params![sqlite(fence.command.sequence)?, fence.attempt, verdict, &digest[..]],
    )?;
    Ok(())
}

fn exact_evidence(
    tx: &Transaction<'_>,
    fence: &EffectFence,
    verdict: &str,
    digest: [u8; 32],
) -> OpsResult<()> {
    let stored: Option<Vec<u8>> = tx.query_row(
        "SELECT digest FROM ops_effect_evidence WHERE command_sequence=?1 AND attempt=?2 AND verdict=?3",
        params![sqlite(fence.command.sequence)?, fence.attempt, verdict],
        |row| row.get(0),
    ).optional()?;
    if stored.as_deref() == Some(digest.as_slice()) {
        Ok(())
    } else {
        Err(OpsError::Conflict)
    }
}
