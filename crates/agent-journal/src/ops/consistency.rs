use rusqlite::{OptionalExtension, Transaction};
use tixology_workflow::{
    managed_authority::{Permission, RevocationSnapshot},
    managed_events::{CommandLifecycle, Envelope, Stream},
};

use super::{
    MAX_RECORDS, OpsError, OpsResult,
    delivery::{MessageId, message_id},
    effects::decode_result,
    persistence::{decode, fingerprint, load_replay},
};
use crate::{JournalError, Result};

/// Verify relationships SQLite foreign keys and individual table constraints
/// cannot express. Called within the store's reopen validation transaction.
pub(crate) fn validate_consistency(tx: &Transaction<'_>) -> Result<()> {
    check_records(tx).map_err(|error| match error {
        OpsError::Store(error) => error,
        _ => JournalError::InvalidDatabase,
    })
}

fn check_records(tx: &Transaction<'_>) -> OpsResult<()> {
    let (records, outstanding): (u32, u32) = tx.query_row(
        "SELECT (SELECT count(*) FROM ops_records),
                (SELECT count(*) FROM ops_commands WHERE state != 'terminal')",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if records as usize + outstanding as usize > MAX_RECORDS {
        return Err(OpsError::Corrupt);
    }
    let configuration: Option<(Vec<u8>, Vec<u8>)> = tx
        .query_row(
            "SELECT stream, revocations FROM ops_authority WHERE singleton=1
         AND length(stream)<=8192 AND length(revocations)<=600000",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    if let Some((stream, revocations)) = configuration {
        let stream: Stream = decode(&stream)?;
        let _: RevocationSnapshot = decode(&revocations)?;
        load_replay(tx, stream)?;
    } else if records != 0 || contains(tx, "SELECT EXISTS (SELECT 1 FROM ops_authority)")? {
        return Err(OpsError::Corrupt);
    }
    if contains(tx, INVALID_RECORD_LINKS)?
        || contains(tx, INVALID_EFFECT_ATTEMPTS)?
        || contains(tx, INVALID_DELIVERY_ATTEMPTS)?
    {
        return Err(OpsError::Corrupt);
    }
    let mut permissions = tx.prepare("SELECT permission FROM ops_commands")?;
    let mut rows = permissions.query([])?;
    while let Some(row) = rows.next()? {
        let permission: String = row.get(0)?;
        let _: Permission = decode(permission.as_bytes())?;
    }
    check_receipts(tx)
}

fn contains(tx: &Transaction<'_>, query: &str) -> rusqlite::Result<bool> {
    tx.query_row(query, [], |row| row.get(0))
}

const INVALID_RECORD_LINKS: &str = "
SELECT EXISTS (
    SELECT 1 FROM ops_records r
    LEFT JOIN ops_commands c ON c.sequence=r.sequence
    LEFT JOIN ops_receipts s ON s.receipt_sequence=r.sequence
    WHERE (r.kind='command') != (c.sequence IS NOT NULL)
       OR (r.kind='receipt') != (s.receipt_sequence IS NOT NULL)
    UNION ALL
    SELECT 1 FROM ops_commands c
    LEFT JOIN ops_receipts s ON s.command_sequence=c.sequence
    LEFT JOIN ops_outbox o ON o.command_sequence=c.sequence
    WHERE (c.state='terminal') != (s.command_sequence IS NOT NULL)
       OR (c.state='terminal') != (o.command_sequence IS NOT NULL)
)";

const INVALID_EFFECT_ATTEMPTS: &str = "
SELECT EXISTS (
    SELECT 1 FROM ops_commands c
    LEFT JOIN ops_effect_evidence current
        ON current.command_sequence=c.sequence AND current.attempt=c.attempt
    WHERE (c.state!='pending' AND c.attempt=0)
       OR (c.state='terminal' AND current.verdict IS NOT 'terminal')
       OR (c.state='pending' AND c.attempt>0 AND current.verdict IS NOT 'absent')
       OR (c.state='held' AND current.attempt IS NOT NULL)
       OR (SELECT count(*) FROM ops_effect_evidence e
           WHERE e.command_sequence=c.sequence AND e.attempt<c.attempt AND e.verdict='absent')
           != max(c.attempt-1, 0)
       OR EXISTS (SELECT 1 FROM ops_effect_evidence e
           WHERE e.command_sequence=c.sequence AND e.attempt>c.attempt)
)";

const INVALID_DELIVERY_ATTEMPTS: &str = "
SELECT EXISTS (
    SELECT 1 FROM ops_outbox o
    LEFT JOIN ops_delivery_evidence current
        ON current.id=o.id AND current.attempt=o.attempt
    WHERE (o.state!='pending' AND o.attempt=0)
       OR (o.state='acknowledged' AND current.verdict IS NOT 'acknowledged')
       OR (o.state='pending' AND o.attempt>0 AND current.verdict IS NOT 'absent')
       OR (o.state='held' AND current.attempt IS NOT NULL)
       OR (SELECT count(*) FROM ops_delivery_evidence e
           WHERE e.id=o.id AND e.attempt<o.attempt AND e.verdict='absent')
           != max(o.attempt-1, 0)
       OR EXISTS (SELECT 1 FROM ops_delivery_evidence e WHERE e.id=o.id AND e.attempt>o.attempt)
)";

fn check_receipts(tx: &Transaction<'_>) -> OpsResult<()> {
    let mut query = tx.prepare(
        "SELECT c.envelope, c.payload, attempt.attempt, r.envelope, r.accepted_at, s.result, o.id
         FROM ops_receipts s
         JOIN ops_records c ON c.sequence=s.command_sequence
         JOIN ops_commands attempt ON attempt.sequence=c.sequence
         JOIN ops_records r ON r.sequence=s.receipt_sequence
         JOIN ops_outbox o USING(command_sequence)",
    )?;
    let mut rows = query.query([])?;
    while let Some(row) = rows.next()? {
        let command: Envelope = decode(row.get_ref(0)?.as_blob().map_err(|_| OpsError::Corrupt)?)?;
        let payload = row.get_ref(1)?.as_blob().map_err(|_| OpsError::Corrupt)?;
        let receipt: Envelope = decode(row.get_ref(3)?.as_blob().map_err(|_| OpsError::Corrupt)?)?;
        let accepted_at = u64::try_from(row.get::<_, i64>(4)?).map_err(|_| OpsError::Corrupt)?;
        let result = decode_result(&row.get::<_, String>(5)?)?;
        let id: MessageId = row.get(6)?;
        CommandLifecycle::restore_sent(command.clone(), payload, row.get(2)?)?.confirm(
            &receipt,
            result,
            accepted_at,
        )?;
        if id != message_id(&fingerprint(&command)?, &fingerprint(&receipt)?) {
            return Err(OpsError::Corrupt);
        }
    }
    Ok(())
}
