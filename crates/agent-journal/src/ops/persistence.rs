use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Serialize, de::DeserializeOwned};
use tixology_workflow::{
    managed_authority::{Admission, Authority, AuthorityPolicy, Permission, RevocationSnapshot},
    managed_events::{Envelope, RecordOutcome, ReplayWindow, Stream},
};

use super::{MAX_RECORDS, OpsError, OpsResult, current, sqlite};
use crate::generation;

pub(crate) const OPS_SCHEMA: &str = "
CREATE TABLE ops_authority (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    stream BLOB NOT NULL,
    revocations BLOB NOT NULL
) STRICT;
CREATE TABLE ops_records (
    sequence INTEGER PRIMARY KEY CHECK (sequence BETWEEN 1 AND 256),
    kind TEXT NOT NULL CHECK (kind IN ('command', 'receipt')),
    operation_key TEXT NOT NULL,
    envelope BLOB NOT NULL CHECK (length(envelope) <= 8192),
    payload BLOB NOT NULL CHECK (length(payload) <= 65536),
    accepted_at INTEGER NOT NULL CHECK (accepted_at >= 0),
    UNIQUE (kind, operation_key)
) STRICT;
CREATE TABLE ops_commands (
    sequence INTEGER PRIMARY KEY REFERENCES ops_records(sequence),
    permission TEXT NOT NULL,
    attempt INTEGER NOT NULL CHECK (attempt BETWEEN 0 AND 32),
    state TEXT NOT NULL CHECK (state IN ('pending', 'held', 'terminal'))
) STRICT;
CREATE TABLE ops_effect_evidence (
    command_sequence INTEGER NOT NULL REFERENCES ops_commands(sequence),
    attempt INTEGER NOT NULL CHECK (attempt BETWEEN 1 AND 32),
    verdict TEXT NOT NULL CHECK (verdict IN ('absent', 'terminal')),
    digest BLOB NOT NULL CHECK (length(digest) = 32),
    PRIMARY KEY (command_sequence, attempt)
) STRICT;
CREATE TABLE ops_receipts (
    command_sequence INTEGER PRIMARY KEY REFERENCES ops_commands(sequence),
    receipt_sequence INTEGER NOT NULL UNIQUE REFERENCES ops_records(sequence),
    result TEXT NOT NULL CHECK (result IN ('succeeded', 'failed', 'rejected'))
) STRICT;
CREATE TABLE ops_outbox (
    id BLOB PRIMARY KEY NOT NULL CHECK (length(id) = 32),
    command_sequence INTEGER NOT NULL UNIQUE REFERENCES ops_receipts(command_sequence),
    attempt INTEGER NOT NULL CHECK (attempt BETWEEN 0 AND 32),
    state TEXT NOT NULL CHECK (state IN ('pending', 'held', 'acknowledged'))
) STRICT;
CREATE TABLE ops_delivery_evidence (
    id BLOB NOT NULL REFERENCES ops_outbox(id),
    attempt INTEGER NOT NULL CHECK (attempt BETWEEN 1 AND 32),
    verdict TEXT NOT NULL CHECK (verdict IN ('absent', 'acknowledged')),
    digest BLOB NOT NULL CHECK (length(digest) = 32),
    PRIMARY KEY (id, attempt)
) STRICT;
";

pub(super) const MAX_ENVELOPE_BYTES: usize = 8192;

pub(super) fn encode(value: &impl Serialize) -> OpsResult<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| OpsError::Corrupt)
}

pub(super) fn decode<T: DeserializeOwned>(value: &[u8]) -> OpsResult<T> {
    serde_json::from_slice(value).map_err(|_| OpsError::Corrupt)
}

pub(super) fn load_replay(tx: &Transaction<'_>, stream: Stream) -> OpsResult<ReplayWindow> {
    if stream.generation != generation(tx)? {
        return Err(OpsError::Generation);
    }
    let mut replay = ReplayWindow::new(stream, MAX_RECORDS)?;
    let mut query = tx.prepare(
        "SELECT sequence, kind, operation_key, envelope, payload, accepted_at FROM ops_records ORDER BY sequence",
    )?;
    let mut rows = query.query([])?;
    while let Some(row) = rows.next()? {
        let envelope =
            decode::<Envelope>(row.get_ref(3)?.as_blob().map_err(|_| OpsError::Corrupt)?)?;
        let expected_kind = match envelope.kind {
            tixology_workflow::managed_events::EnvelopeKind::Command => "command",
            tixology_workflow::managed_events::EnvelopeKind::Receipt => "receipt",
            _ => return Err(OpsError::Corrupt),
        };
        let sequence = u64::try_from(row.get::<_, i64>(0)?).map_err(|_| OpsError::Corrupt)?;
        let kind: String = row.get(1)?;
        let key: String = row.get(2)?;
        if envelope.sequence != sequence || expected_kind != kind || envelope.operation_key != key {
            return Err(OpsError::Corrupt);
        }
        let payload = row.get_ref(4)?.as_blob().map_err(|_| OpsError::Corrupt)?;
        if replay.record(
            &envelope,
            payload,
            u64::try_from(row.get::<_, i64>(5)?).map_err(|_| OpsError::Corrupt)?,
        )? != RecordOutcome::Recorded
        {
            return Err(OpsError::Corrupt);
        }
    }
    Ok(replay)
}

pub(super) fn load_authority(
    tx: &Transaction<'_>,
    policy: AuthorityPolicy,
) -> OpsResult<Authority> {
    let state: Option<(Vec<u8>, Vec<u8>)> = tx
        .query_row(
            "SELECT stream, revocations FROM ops_authority WHERE singleton = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    match state {
        Some((stream, revocations)) => {
            let stream = decode(&stream)?;
            let revocations = decode::<RevocationSnapshot>(&revocations)?;
            let replay = load_replay(tx, stream)?;
            Ok(Authority::from_replay(policy, replay, revocations)?)
        }
        None => {
            if tx.query_row("SELECT EXISTS (SELECT 1 FROM ops_records)", [], |row| {
                row.get::<_, bool>(0)
            })? {
                return Err(OpsError::Corrupt);
            }
            let authority = Authority::new(policy, MAX_RECORDS)?;
            if authority.replay().stream().generation != generation(tx)? {
                return Err(OpsError::Generation);
            }
            Ok(authority)
        }
    }
}

pub(super) fn save_authority(tx: &Transaction<'_>, authority: &Authority) -> OpsResult<()> {
    tx.execute(
        "INSERT INTO ops_authority(singleton, stream, revocations) VALUES(1, ?1, ?2)
         ON CONFLICT(singleton) DO UPDATE SET revocations=excluded.revocations",
        params![
            encode(authority.replay().stream())?,
            encode(authority.revocations())?
        ],
    )?;
    Ok(())
}

pub(super) fn live_authority(
    tx: &Transaction<'_>,
    policy: AuthorityPolicy,
    input: Admission<'_>,
    now: u64,
) -> OpsResult<(Authority, RecordOutcome)> {
    current(input.envelope, now)?;
    let mut authority = load_authority(tx, policy)?;
    let outcome = authority.admit(input, now)?;
    Ok((authority, outcome))
}

pub(super) fn insert_record(
    tx: &Transaction<'_>,
    kind: &str,
    envelope: &Envelope,
    payload: &[u8],
    now: u64,
) -> OpsResult<()> {
    let raw = encode(envelope)?;
    if raw.len() > MAX_ENVELOPE_BYTES {
        return Err(OpsError::Limit);
    }
    tx.execute(
        "INSERT INTO ops_records(sequence, kind, operation_key, envelope, payload, accepted_at) VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
        params![sqlite(envelope.sequence)?, kind, envelope.operation_key, raw, payload, sqlite(now)?],
    )?;
    Ok(())
}

pub(super) struct CommandRow {
    pub envelope: Envelope,
    pub payload: Vec<u8>,
    pub permission: Permission,
    pub attempt: u32,
    pub state: String,
}

pub(super) fn command(tx: &Transaction<'_>, sequence: u64) -> OpsResult<CommandRow> {
    let (envelope, payload, permission, attempt, state): (Vec<u8>, Vec<u8>, String, u32, String) =
        tx.query_row(
            "SELECT r.envelope, r.payload, c.permission, c.attempt, c.state
             FROM ops_commands c JOIN ops_records r USING(sequence) WHERE c.sequence=?1",
            [sqlite(sequence)?],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .optional()?
        .ok_or(OpsError::Missing)?;
    Ok(CommandRow {
        envelope: decode(&envelope)?,
        payload,
        permission: decode(permission.as_bytes())?,
        attempt,
        state,
    })
}

pub(super) fn fingerprint(envelope: &Envelope) -> OpsResult<[u8; 32]> {
    Ok(tixology_workflow::managed_events::digest(&encode(
        envelope,
    )?))
}
