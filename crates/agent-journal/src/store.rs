use std::{
    fs::{self, File, Metadata, OpenOptions},
    io::ErrorKind,
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    time::Duration,
};

use rusqlite::{
    Connection, ErrorCode, OpenFlags, Transaction, TransactionBehavior, config::DbConfig,
};

const APPLICATION_ID: i64 = 0x5449_584a;
const SCHEMA_VERSION: i64 = 1;
const STORE_SCHEMA: &str = "
CREATE TABLE journal_identity (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    instance_id TEXT NOT NULL,
    generation INTEGER NOT NULL CHECK(generation > 0),
    watermark INTEGER NOT NULL CHECK(watermark >= 0)
) STRICT;
";
use crate::ops::OPS_SCHEMA;

pub type Result<T> = std::result::Result<T, JournalError>;

#[derive(Debug)]
pub enum JournalError {
    Busy,
    InvalidPath,
    AlreadyExists,
    Missing,
    InvalidDatabase,
    InstanceMismatch,
    Rollback,
    Limit,
    Sqlite(rusqlite::Error),
    Io(std::io::Error),
}

impl std::fmt::Display for JournalError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Busy => formatter.write_str("journal database is busy"),
            Self::InvalidPath => formatter.write_str("journal path or permissions are unsafe"),
            Self::AlreadyExists => formatter.write_str("a file already exists at the journal path"),
            Self::Missing => formatter.write_str("journal database is missing"),
            Self::InvalidDatabase => {
                formatter.write_str("journal database is invalid or incompatible")
            }
            Self::InstanceMismatch => {
                formatter.write_str("journal instance identity does not match")
            }
            Self::Rollback => {
                formatter.write_str("journal generation or watermark is below the required minimum")
            }
            Self::Limit => formatter.write_str("journal value is out of range"),
            Self::Sqlite(error) => write!(formatter, "journal database error: {error}"),
            Self::Io(error) => write!(formatter, "journal filesystem error: {error}"),
        }
    }
}

impl std::error::Error for JournalError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Sqlite(error) => Some(error),
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<rusqlite::Error> for JournalError {
    fn from(error: rusqlite::Error) -> Self {
        match error.sqlite_error_code() {
            Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => Self::Busy,
            Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase) => Self::InvalidDatabase,
            _ => Self::Sqlite(error),
        }
    }
}

impl From<std::io::Error> for JournalError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

pub struct Journal {
    pub(crate) conn: Connection,
}

impl Journal {
    /// Initialize a new journal in a private directory. The caller assigns
    /// a fresh identity for this journal incarnation and retains it externally.
    pub fn create(path: &Path, instance_id: &str, generation: u64) -> Result<Self> {
        validate_floors(instance_id, generation, 0)?;
        let path = private_path(path)?;
        let parent = path.parent().ok_or(JournalError::InvalidPath)?;
        if existing(&path)?.is_some() {
            return Err(JournalError::AlreadyExists);
        }
        if let Err(error) = sidecars(&path, false) {
            return if existing(&path)?.is_some() {
                Err(JournalError::AlreadyExists)
            } else {
                Err(error)
            };
        }
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(|error| match error.kind() {
                ErrorKind::AlreadyExists => JournalError::AlreadyExists,
                _ => error.into(),
            })?;

        let mut conn = connect(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        durability(&conn)?;
        // Commit the application marker into the main database before opening
        // WAL. Reopen can check the marker without accessing foreign sidecars.
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        initialize_schema(&tx)?;
        tx.pragma_update(None, "application_id", APPLICATION_ID)?;
        tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        tx.execute(
            "INSERT INTO journal_identity VALUES (1, ?1, ?2, 0)",
            (
                instance_id,
                i64::try_from(generation).map_err(|_| JournalError::Limit)?,
            ),
        )?;
        tx.commit()?;
        let mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
        if mode != "wal" {
            return Err(JournalError::InvalidDatabase);
        }
        File::open(parent)?.sync_all()?;
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, false)?;
        Ok(Self { conn })
    }

    /// Reopen an existing journal. The independently stored identity and
    /// floors must survive host replacement and restore from an older backup.
    pub fn open(
        path: &Path,
        instance_id: &str,
        minimum_generation: u64,
        minimum_watermark: u64,
    ) -> Result<Self> {
        validate_floors(instance_id, minimum_generation, minimum_watermark)?;
        let path = private_path(path)?;
        let metadata = existing(&path)?.ok_or(JournalError::Missing)?;
        private_file(&metadata)?;
        sidecars(&path, true)?;
        check_application_marker(&path)?;

        let mut conn = connect(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        conn.pragma_update(None, "query_only", true)?;
        // These reads share one SQLite snapshot. A live writer may advance
        // the journal concurrently, but it cannot alter that snapshot.
        let tx = conn.transaction()?;
        validate_database(&tx, instance_id, minimum_generation, minimum_watermark)?;
        tx.commit()?;
        conn.pragma_update(None, "query_only", false)?;
        durability(&conn)?;
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, false)?;
        Ok(Self { conn })
    }

    pub fn generation(&self) -> Result<u64> {
        read_generation(&self.conn)
    }

    pub fn watermark(&self) -> Result<u64> {
        nonnegative(self.conn.query_row(
            "SELECT watermark FROM journal_identity WHERE singleton = 1",
            [],
            |row| row.get(0),
        )?)
    }
}

fn validate_floors(instance_id: &str, generation: u64, watermark: u64) -> Result<()> {
    if instance_id.is_empty()
        || instance_id.len() > 128
        || !instance_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
        || generation == 0
        || i64::try_from(generation).is_err()
        || i64::try_from(watermark).is_err()
    {
        return Err(JournalError::Limit);
    }
    Ok(())
}

fn private_path(path: &Path) -> Result<PathBuf> {
    let parent = path.parent().ok_or(JournalError::InvalidPath)?;
    let name = path.file_name().ok_or(JournalError::InvalidPath)?;
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let metadata = fs::symlink_metadata(parent)?;
    if !metadata.is_dir() || metadata.uid() != effective_uid() || metadata.mode() & 0o7777 != 0o700
    {
        return Err(JournalError::InvalidPath);
    }
    Ok(parent.canonicalize()?.join(name))
}

fn effective_uid() -> u32 {
    // This libc call has no arguments and does not dereference memory.
    unsafe { libc::geteuid() }
}

fn existing(path: &Path) -> Result<Option<Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn private_file(metadata: &Metadata) -> Result<()> {
    if !metadata.is_file()
        || metadata.uid() != effective_uid()
        || metadata.nlink() != 1
        || metadata.mode() & 0o7777 != 0o600
    {
        return Err(JournalError::InvalidPath);
    }
    Ok(())
}

fn sidecars(path: &Path, reopen: bool) -> Result<()> {
    for suffix in ["-journal", "-wal", "-shm"] {
        let mut sidecar = path.as_os_str().to_os_string();
        sidecar.push(suffix);
        if let Some(metadata) = existing(Path::new(&sidecar))? {
            private_file(&metadata)?;
            // A WAL journal has no rollback journal. Never let SQLite recover
            // a rollback journal supplied alongside an existing path.
            if !reopen || suffix == "-journal" {
                return Err(JournalError::InvalidPath);
            }
        }
    }
    Ok(())
}

fn connect(path: &Path, flags: OpenFlags) -> Result<Connection> {
    let conn = Connection::open_with_flags(path, flags | OpenFlags::SQLITE_OPEN_NOFOLLOW)?;
    conn.busy_timeout(Duration::ZERO)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    Ok(conn)
}

fn check_application_marker(path: &Path) -> Result<()> {
    // Immutable mode only probes the marker in the main database. Normal
    // validation below uses a locked snapshot that includes committed WAL.
    let mut uri = String::from("file:");
    for byte in path.as_os_str().as_bytes() {
        if byte.is_ascii_alphanumeric() || b"/-._".contains(byte) {
            uri.push(char::from(*byte));
        } else {
            use std::fmt::Write as _;
            write!(&mut uri, "%{byte:02X}").expect("writing to String cannot fail");
        }
    }
    uri.push_str("?immutable=1");
    let header = connect(
        Path::new(&uri),
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )?;
    if header.pragma_query_value(None, "application_id", |row| row.get::<_, i64>(0))?
        != APPLICATION_ID
    {
        return Err(JournalError::InvalidDatabase);
    }
    Ok(())
}

fn durability(conn: &Connection) -> Result<()> {
    conn.pragma_update(None, "foreign_keys", true)?;
    conn.pragma_update(None, "synchronous", "FULL")?;
    conn.pragma_update(None, "fullfsync", true)?;
    conn.pragma_update(None, "checkpoint_fullfsync", true)?;
    Ok(())
}

fn initialize_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(STORE_SCHEMA)?;
    conn.execute_batch(OPS_SCHEMA)?;
    Ok(())
}

type CatalogEntry = (String, String, String, Option<String>);

fn catalog(conn: &Connection) -> Result<Vec<CatalogEntry>> {
    let mut query = conn
        .prepare("SELECT type, name, tbl_name, sql FROM main.sqlite_schema ORDER BY type, name")?;
    let rows = query.query_map([], |row| {
        Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

fn validate_database(
    tx: &Transaction<'_>,
    instance_id: &str,
    min_generation: u64,
    min_watermark: u64,
) -> Result<()> {
    let version: i64 = tx.pragma_query_value(None, "user_version", |row| row.get(0))?;
    let app: i64 = tx.pragma_query_value(None, "application_id", |row| row.get(0))?;
    let mode: String = tx.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
    if app != APPLICATION_ID || version != SCHEMA_VERSION || mode != "wal" {
        return Err(JournalError::InvalidDatabase);
    }
    let reference = Connection::open_in_memory()?;
    initialize_schema(&reference)?;
    if catalog(tx)? != catalog(&reference)? {
        return Err(JournalError::InvalidDatabase);
    }
    let integrity: String = tx.pragma_query_value(None, "integrity_check", |row| row.get(0))?;
    if integrity != "ok" {
        return Err(JournalError::InvalidDatabase);
    }
    if tx
        .prepare("PRAGMA foreign_key_check")?
        .query([])?
        .next()?
        .is_some()
    {
        return Err(JournalError::InvalidDatabase);
    }
    let (stored_id, generation, watermark): (String, i64, i64) = tx
        .query_row(
            "SELECT instance_id, generation, watermark FROM journal_identity WHERE singleton = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .map_err(|error| match error {
            rusqlite::Error::QueryReturnedNoRows => JournalError::InvalidDatabase,
            _ => error.into(),
        })?;
    if stored_id != instance_id {
        return Err(JournalError::InstanceMismatch);
    }
    if nonnegative(generation)? < min_generation || nonnegative(watermark)? < min_watermark {
        return Err(JournalError::Rollback);
    }
    Ok(())
}

fn read_generation(conn: &Connection) -> Result<u64> {
    nonnegative(conn.query_row(
        "SELECT generation FROM journal_identity WHERE singleton = 1",
        [],
        |row| row.get(0),
    )?)
}

pub(crate) fn generation(tx: &Transaction<'_>) -> Result<u64> {
    read_generation(tx)
}

pub(crate) fn bump_watermark(tx: &Transaction<'_>) -> Result<u64> {
    let mut update = tx.prepare(
        "UPDATE journal_identity SET watermark = watermark + 1
         WHERE singleton = 1 AND watermark < 9223372036854775807
         RETURNING watermark",
    )?;
    let watermark = update
        .query_row([], |row| row.get(0))
        .map_err(|error| match error {
            rusqlite::Error::QueryReturnedNoRows => JournalError::Limit,
            _ => error.into(),
        })?;
    nonnegative(watermark)
}

fn nonnegative(value: i64) -> Result<u64> {
    u64::try_from(value).map_err(|_| JournalError::InvalidDatabase)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marker_probe_preserves_other_sqlite_connection_locks() {
        const CHILD_DB: &str = "TIX_TEST_JOURNAL_LOCK_DB";
        if let Some(path) = std::env::var_os(CHILD_DB) {
            use std::os::fd::AsRawFd;
            let file = File::open(path).unwrap();
            // Probe SQLite's shared-reader lock range from a different process.
            // F_GETLK only reports locks held by another process.
            let mut probe: libc::flock = unsafe { std::mem::zeroed() };
            probe.l_type = i16::try_from(i64::from(libc::F_WRLCK)).unwrap();
            probe.l_whence = i16::try_from(libc::SEEK_SET).unwrap();
            probe.l_start = 0x4000_0002;
            probe.l_len = 510;
            let result = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETLK, &mut probe) };
            assert_eq!(result, 0);
            assert_eq!(i64::from(probe.l_type), i64::from(libc::F_RDLCK));
            return;
        }
        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(
            directory.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        let path = directory.path().canonicalize().unwrap().join("journal");
        let mut journal = Journal::create(&path, "authority", 1).unwrap();
        let tx = journal.conn.transaction().unwrap();
        assert_eq!(generation(&tx).unwrap(), 1);
        check_application_marker(&path).unwrap();
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "store::tests::marker_probe_preserves_other_sqlite_connection_locks",
            ])
            .env(CHILD_DB, &path)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stdout)
        );
    }

    #[test]
    fn write_contention_maps_to_busy_and_counter_advances_only_with_commit() {
        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(
            directory.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        let path = directory.path().join("journal");
        let mut first = Journal::create(&path, "authority", 2).unwrap();
        let backup = directory.path().join("old-backup");
        // No writes have reached WAL yet. This copy has the original watermark.
        fs::copy(&path, &backup).unwrap();
        let mut second = Journal::open(&path, "authority", 2, 0).unwrap();
        let transaction = first
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        assert_eq!(generation(&transaction).unwrap(), 2);
        assert_eq!(bump_watermark(&transaction).unwrap(), 1);
        let error = second
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap_err();
        assert!(matches!(JournalError::from(error), JournalError::Busy));
        assert_eq!(second.watermark().unwrap(), 0);
        transaction.rollback().unwrap();
        let transaction = second
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        assert_eq!(bump_watermark(&transaction).unwrap(), 1);
        transaction.commit().unwrap();
        let floor = first.watermark().unwrap();
        assert_eq!(floor, 1);
        assert!(matches!(
            Journal::open(&backup, "authority", 2, floor),
            Err(JournalError::Rollback)
        ));
        assert_eq!(
            Journal::open(&path, "authority", 2, 1)
                .unwrap()
                .watermark()
                .unwrap(),
            1
        );
    }
}
