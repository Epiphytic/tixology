use std::path::Path;

use rusqlite::OpenFlags;
use serde::Serialize;

use super::{
    JournalError, Result, SCHEMA_VERSION, checked_journal_path, connect, existing,
    validate_database, validate_floors,
};

const MAX_INSPECTION_FILE_BYTES: u64 = 128 * 1024 * 1024;

/// Redacted aggregate view of one validated journal snapshot.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct JournalInspection {
    pub schema_version: u64,
    pub generation: u64,
    pub watermark: u64,
    pub pending_effects: u64,
    pub held_effects: u64,
    pub pending_deliveries: u64,
    pub held_deliveries: u64,
}

/// Inspect an offline journal including its committed WAL. Uses normal
/// SQLite locks and can maintain the transient `-shm` index. The connection
/// is read-only and never checkpoints the WAL.
/// The main database and its sidecars each have a 128 MiB inspection limit.
pub fn inspect_journal(
    path: &Path,
    instance_id: &str,
    minimum_generation: u64,
    minimum_watermark: u64,
) -> Result<JournalInspection> {
    validate_floors(instance_id, minimum_generation, minimum_watermark)?;
    let path = checked_journal_path(path)?;
    for suffix in ["", "-wal", "-shm"] {
        let mut file = path.as_os_str().to_os_string();
        file.push(suffix);
        if existing(Path::new(&file))?
            .is_some_and(|metadata| metadata.len() > MAX_INSPECTION_FILE_BYTES)
        {
            return Err(JournalError::Limit);
        }
    }
    let mut conn = connect(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    conn.pragma_update(None, "query_only", true)?;
    let tx = conn.transaction()?;
    let (generation, watermark) =
        validate_database(&tx, instance_id, minimum_generation, minimum_watermark)?;
    let report = tx.query_row(
        "SELECT (SELECT count(*) FROM ops_commands WHERE state = 'pending'),
                (SELECT count(*) FROM ops_commands WHERE state = 'held'),
                (SELECT count(*) FROM ops_outbox WHERE state = 'pending'),
                (SELECT count(*) FROM ops_outbox WHERE state = 'held')",
        [],
        |row| {
            Ok(JournalInspection {
                schema_version: SCHEMA_VERSION as u64,
                generation,
                watermark,
                pending_effects: u64::from(row.get::<_, u32>(0)?),
                held_effects: u64::from(row.get::<_, u32>(1)?),
                pending_deliveries: u64::from(row.get::<_, u32>(2)?),
                held_deliveries: u64::from(row.get::<_, u32>(3)?),
            })
        },
    )?;
    tx.commit()?;
    Ok(report)
}
