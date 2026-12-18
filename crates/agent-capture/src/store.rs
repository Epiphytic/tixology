use std::{
    fs::{self, File, OpenOptions},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    time::Duration,
};

use rusqlite::{Connection, OpenFlags, TransactionBehavior, config::DbConfig, params};
use tixology_workflow::managed_events::{ReplayWindow, digest};

use crate::{
    Audit, Error, EventKind, Limits, MAX_AGE_MS, MAX_AUDITS, MAX_EVENTS, MAX_PAGE, Pin, Result,
};

const APP: i64 = 0x5449_5843;
const SCHEMA: &str = "
CREATE TABLE capture (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    pin BLOB NOT NULL CHECK(length(pin)=32),
    event_head INTEGER NOT NULL,
    audit_head INTEGER NOT NULL,
    observed INTEGER NOT NULL
) STRICT;
CREATE TABLE events (
    seq INTEGER PRIMARY KEY,
    at_ms INTEGER NOT NULL,
    kind TEXT NOT NULL
) STRICT;
CREATE TABLE audits (
    seq INTEGER PRIMARY KEY,
    at_ms INTEGER NOT NULL,
    kind TEXT NOT NULL,
    reader BLOB NOT NULL CHECK(length(reader)=32)
) STRICT;
";

pub struct CaptureJournal {
    pub(crate) conn: Connection,
    pub(crate) pin: Pin,
    pub(crate) limits: Limits,
    _lock: Lock,
    record_enabled: bool,
}

impl CaptureJournal {
    pub fn pin(&self) -> &Pin {
        &self.pin
    }

    pub fn create(path: &Path, pin: &Pin, limits: Limits, now_ms: u64) -> Result<Self> {
        Self::initialize(path, pin, limits, now_ms, true)
    }

    /// A reopened observer emits a durable restart gap before recording
    /// further observations. The old observer must relinquish ownership.
    pub fn open(path: &Path, pin: &Pin, limits: Limits, now_ms: u64) -> Result<Self> {
        let mut journal = Self::initialize(path, pin, limits, now_ms, false)?;
        journal.record(EventKind::GapRestart, now_ms)?;
        Ok(journal)
    }

    /// Reopen an inactive journal for authorized reads and retention sweeps.
    /// Takes the same exclusive owner lock, preserves the event sequence, and
    /// permits durable access audits. Observation writes require `open`.
    pub fn open_for_read(path: &Path, pin: &Pin, limits: Limits, now_ms: u64) -> Result<Self> {
        let mut journal = Self::initialize(path, pin, limits, now_ms, false)?;
        state(&journal.conn, now_ms)?;
        journal.record_enabled = false;
        Ok(journal)
    }

    fn initialize(
        path: &Path,
        pin: &Pin,
        limits: Limits,
        now_ms: u64,
        create: bool,
    ) -> Result<Self> {
        let fingerprint = pin_digest(pin, limits)?;
        let now = integer(now_ms)?;
        let path = private_path(path)?;
        let lock_path = suffix(&path, ".lock");
        let lock_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(lock_path)
            .map_err(|_| Error::Invalid)?;
        if !private_file(&lock_file.metadata().map_err(|_| Error::Invalid)?) {
            return Err(Error::Invalid);
        }
        // SAFETY: lock_file owns a valid descriptor.
        if unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(Error::Busy);
        }
        let lock = Lock(lock_file);
        for name in ["-wal", "-shm", "-journal"] {
            match fs::symlink_metadata(suffix(&path, name)) {
                Ok(meta) if !create && name == "-journal" && private_file(&meta) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                _ => return Err(Error::Invalid),
            }
        }
        if create {
            OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&path)
                .map_err(|_| Error::Invalid)?;
        }
        if !private_file(&fs::symlink_metadata(&path).map_err(|_| Error::Invalid)?) {
            return Err(Error::Invalid);
        }
        let mut conn = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
        conn.busy_timeout(Duration::ZERO)?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.pragma_update(None, "secure_delete", true)?;
        if create {
            let tx = conn.transaction()?;
            tx.execute_batch(SCHEMA)?;
            tx.pragma_update(None, "application_id", APP)?;
            tx.pragma_update(None, "user_version", 1)?;
            tx.execute(
                "INSERT INTO capture VALUES(1,?1,0,0,?2)",
                params![&fingerprint[..], now],
            )?;
            tx.commit()?;
            File::open(path.parent().ok_or(Error::Invalid)?)
                .and_then(|file| file.sync_all())
                .map_err(|_| Error::Storage)?;
        } else {
            let app: i64 = conn.pragma_query_value(None, "application_id", |row| row.get(0))?;
            let version: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
            let mode: String = conn.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
            if app != APP || version != 1 || mode != "delete" {
                return Err(Error::Invalid);
            }
            let stored: Vec<u8> =
                conn.query_row("SELECT pin FROM capture WHERE singleton=1", [], |row| {
                    row.get(0)
                })?;
            if stored.as_slice() != fingerprint {
                return Err(Error::Invalid);
            }
        }
        Ok(Self {
            conn,
            pin: pin.clone(),
            limits,
            _lock: lock,
            record_enabled: true,
        })
    }

    /// Record one typed observation using caller-provided trusted time.
    pub fn record(&mut self, kind: EventKind, now_ms: u64) -> Result<u64> {
        if !self.record_enabled {
            return Err(Error::Closed);
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let state = state(&tx, now_ms)?;
        let sequence = state.event_head.checked_add(1).ok_or(Error::Limit)?;
        tx.execute(
            "INSERT INTO events VALUES(?1,?2,?3)",
            params![sequence, state.now, encode(&kind)?],
        )?;
        tx.execute(
            "UPDATE capture SET event_head=?1,observed=?2 WHERE singleton=1",
            params![sequence, state.now],
        )?;
        prune_events(&tx, sequence, now_ms, self.limits)?;
        prune_audits(&tx, state.audit_head, now_ms, self.limits)?;
        tx.commit()?;
        unsigned(sequence)
    }

    /// Expire rows even when capture and authorized reads are idle. The host
    /// schedules this on the current journal owner or opens an inactive journal
    /// with `open_for_read`. Use the same trusted nondecreasing Unix clock as
    /// recording and access. Neither sequence is advanced by maintenance.
    pub fn sweep_retention(&mut self, now_ms: u64) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let head = state(&tx, now_ms)?;
        prune_events(&tx, head.event_head, now_ms, self.limits)?;
        prune_audits(&tx, head.audit_head, now_ms, self.limits)?;
        tx.execute(
            "UPDATE capture SET observed=?1 WHERE singleton=1 AND observed<?1",
            [head.now],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Read durable access evidence from the trusted local host only.
    /// The remote screen and transcript interfaces never expose this method.
    pub fn audit_page(&self, after: u64, limit: u32) -> Result<Vec<Audit>> {
        if !(1..=MAX_PAGE).contains(&limit) {
            return Err(Error::Limit);
        }
        let mut stmt = self.conn.prepare(
            "SELECT seq,at_ms,kind,reader FROM audits WHERE seq>?1 ORDER BY seq LIMIT ?2",
        )?;
        let mut rows = stmt.query(params![integer(after)?, limit])?;
        let mut result = Vec::new();
        while let Some(row) = rows.next()? {
            let fingerprint: Vec<u8> = row.get(3)?;
            result.push(Audit {
                sequence: unsigned(row.get(0)?)?,
                at_ms: unsigned(row.get(1)?)?,
                kind: decode(&row.get::<_, String>(2)?)?,
                reader_fingerprint: fingerprint.try_into().map_err(|_| Error::Storage)?,
            });
        }
        Ok(result)
    }
}

pub(crate) struct Head {
    pub event_head: i64,
    pub audit_head: i64,
    pub now: i64,
}

pub(crate) fn state(conn: &Connection, now_ms: u64) -> Result<Head> {
    let now = integer(now_ms)?;
    let (event_head, audit_head, observed): (i64, i64, i64) = conn.query_row(
        "SELECT event_head,audit_head,observed FROM capture WHERE singleton=1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    if now < observed {
        return Err(Error::Clock);
    }
    Ok(Head {
        event_head,
        audit_head,
        now,
    })
}

pub(crate) fn prune_events(
    conn: &Connection,
    head: i64,
    now_ms: u64,
    limits: Limits,
) -> Result<()> {
    conn.execute(
        "DELETE FROM events WHERE seq<=?1 OR at_ms<=?2",
        params![
            head - i64::from(limits.max_events),
            expiry_cutoff(now_ms, limits)?
        ],
    )?;
    Ok(())
}

pub(crate) fn prune_audits(
    conn: &Connection,
    head: i64,
    now_ms: u64,
    limits: Limits,
) -> Result<()> {
    conn.execute(
        "DELETE FROM audits WHERE seq<=?1 OR at_ms<=?2",
        params![
            head - i64::from(limits.max_audits),
            expiry_cutoff(now_ms, limits)?
        ],
    )?;
    Ok(())
}

fn expiry_cutoff(now_ms: u64, limits: Limits) -> Result<i64> {
    Ok(now_ms
        .checked_sub(limits.max_age_ms)
        .map(integer)
        .transpose()?
        .unwrap_or(-1))
}

fn pin_digest(pin: &Pin, limits: Limits) -> Result<[u8; 32]> {
    if pin.assignment == 0
        || pin.stream.generation > i64::MAX as u64
        || !(1..=MAX_EVENTS).contains(&limits.max_events)
        || !(1..=MAX_AUDITS).contains(&limits.max_audits)
        || !(1..=MAX_AGE_MS).contains(&limits.max_age_ms)
    {
        return Err(Error::Limit);
    }
    ReplayWindow::new(pin.stream.clone(), 1).map_err(|_| Error::Invalid)?;
    Ok(digest(
        &serde_json::to_vec(&("tix-capture-pin-v1", pin, limits)).map_err(|_| Error::Invalid)?,
    ))
}

pub(crate) fn integer(value: u64) -> Result<i64> {
    i64::try_from(value).map_err(|_| Error::Limit)
}

pub(crate) fn unsigned(value: i64) -> Result<u64> {
    u64::try_from(value).map_err(|_| Error::Storage)
}

pub(crate) fn encode(value: &impl serde::Serialize) -> Result<String> {
    serde_json::to_string(value).map_err(|_| Error::Invalid)
}

pub(crate) fn decode<T: serde::de::DeserializeOwned>(value: &str) -> Result<T> {
    serde_json::from_str(value).map_err(|_| Error::Storage)
}

fn private_path(path: &Path) -> Result<PathBuf> {
    let parent = path
        .parent()
        .filter(|value| !value.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let meta = fs::symlink_metadata(parent).map_err(|_| Error::Invalid)?;
    if !meta.is_dir() || meta.uid() != uid() || meta.mode() & 0o7777 != 0o700 {
        return Err(Error::Invalid);
    }
    Ok(parent
        .canonicalize()
        .map_err(|_| Error::Invalid)?
        .join(path.file_name().ok_or(Error::Invalid)?))
}

fn suffix(path: &Path, extension: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(extension);
    PathBuf::from(name)
}

fn private_file(meta: &fs::Metadata) -> bool {
    meta.is_file() && meta.uid() == uid() && meta.nlink() == 1 && meta.mode() & 0o7777 == 0o600
}

fn uid() -> u32 {
    // SAFETY: geteuid has no arguments or memory preconditions.
    unsafe { libc::geteuid() }
}

struct Lock(File);

impl Drop for Lock {
    fn drop(&mut self) {
        // SAFETY: the File still owns a valid descriptor.
        while unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) } != 0
            && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
        {}
    }
}
