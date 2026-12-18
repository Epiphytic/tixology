use std::{
    fs::{self, File},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

use rusqlite::{Connection, OpenFlags, config::DbConfig, params};
use rustix::fs::{CWD, RenameFlags, renameat_with};
use tixology_identity::managed_authority::valid_principal;

use crate::{Error, HoldReason, InboxItem, MAX_PAGE, Pin, Result, Status};

const APPLICATION_ID: i64 = 0x5449_5852;
const SCHEMA_VERSION: i64 = 1;
const SCHEMA: &str = "
CREATE TABLE state (
    pin TEXT NOT NULL, sequence INTEGER NOT NULL, cursor TEXT, held TEXT,
    wake INTEGER, counter INTEGER NOT NULL, checkpoint_digest BLOB, checkpoint_sequence INTEGER
) STRICT;
CREATE TABLE fences (
    sequence INTEGER PRIMARY KEY, digest BLOB NOT NULL, operation_key TEXT UNIQUE
) STRICT;
CREATE TABLE seen_references (reference TEXT PRIMARY KEY NOT NULL, routed INTEGER NOT NULL) STRICT;
CREATE TABLE inbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT, sequence INTEGER NOT NULL,
    reference TEXT NOT NULL, coalescing_key TEXT UNIQUE
) STRICT;
";

pub struct Router {
    pub(crate) conn: Connection,
    pub(crate) pin: Pin,
}

impl Router {
    /// Create a new inbox in an owner-only directory, refusing an existing path.
    pub fn create(path: &Path, pin: &Pin) -> Result<Self> {
        Self::create_with(path, pin, || Ok(()))
    }

    fn create_with(
        path: &Path,
        pin: &Pin,
        after_create_file: impl FnOnce() -> Result<()>,
    ) -> Result<Self> {
        validate_pin(pin)?;
        let path = validate_path(path, false)?;
        let parent = path.parent().ok_or(Error::Invalid)?;
        let staged = tempfile::Builder::new()
            .prefix(".router-init-")
            .permissions(fs::Permissions::from_mode(0o600))
            .tempfile_in(parent)
            .map_err(|_| Error::Storage)?;
        after_create_file()?;
        let mut conn = connect(staged.path())?;
        let tx = conn.transaction()?;
        tx.execute_batch(SCHEMA)?;
        tx.pragma_update(None, "application_id", APPLICATION_ID)?;
        tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        let policy = encode(pin)?;
        tx.execute(
            "INSERT INTO state VALUES (?1,0,NULL,NULL,NULL,0,NULL,NULL)",
            [policy],
        )?;
        tx.commit()?;
        conn.close().map_err(|(_, error)| Error::from(error))?;
        staged.as_file().sync_all().map_err(|_| Error::Storage)?;
        // Publish the initialized database in one step. A hard-link fallback
        // could leave two names after a crash, which the inbox refuses to open.
        renameat_with(CWD, staged.path(), CWD, &path, RenameFlags::NOREPLACE).map_err(|error| {
            if error == rustix::io::Errno::EXIST {
                Error::Invalid
            } else {
                Error::Storage
            }
        })?;
        File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| Error::Storage)?;
        drop(staged);
        Self::open(&path, pin)
    }

    /// Reopen against the entire immutable selector and stream pin.
    pub fn open(path: &Path, pin: &Pin) -> Result<Self> {
        validate_pin(pin)?;
        let path = validate_path(path, true)?;
        let conn = connect(&path)?;
        let app: i64 = conn.pragma_query_value(None, "application_id", |row| row.get(0))?;
        let version: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if app != APPLICATION_ID || version != SCHEMA_VERSION {
            return Err(Error::Invalid);
        }
        let policy: String = conn.query_row("SELECT pin FROM state", [], |row| row.get(0))?;
        if policy != encode(pin)? {
            return Err(Error::Invalid);
        }
        Ok(Self {
            conn,
            pin: pin.clone(),
        })
    }

    pub fn status(&self) -> Result<Status> {
        status(&self.conn)
    }

    /// Return pending attention in durable inbox order, with a bounded limit.
    pub fn pending(&self, limit: u32) -> Result<Vec<InboxItem>> {
        if !(1..=MAX_PAGE as u32).contains(&limit) {
            return Err(Error::Invalid);
        }
        let mut stmt = self
            .conn
            .prepare("SELECT id,sequence,reference FROM inbox ORDER BY id LIMIT ?1")?;
        let mut rows = stmt.query([limit])?;
        let mut items = Vec::new();
        while let Some(row) = rows.next()? {
            items.push(InboxItem {
                id: nn(row.get(0)?)?,
                sequence: nn(row.get(1)?)?,
                reference: decode(&row.get::<_, String>(2)?)?,
            });
        }
        Ok(items)
    }

    pub fn ack(&mut self, id: u64) -> Result<()> {
        self.conn
            .execute("DELETE FROM inbox WHERE id=?1", [integer(id)?])?;
        Ok(())
    }

    pub fn ack_wake(&mut self, id: u64) -> Result<()> {
        self.conn.execute(
            "UPDATE state SET wake=NULL WHERE wake=?1 AND NOT EXISTS(SELECT 1 FROM inbox)",
            [integer(id)?],
        )?;
        Ok(())
    }

    /// Persist a hold on an authenticated transport or parsing failure.
    pub fn hold(&mut self, reason: HoldReason) -> Result<()> {
        self.conn.execute(
            "UPDATE state SET held=coalesce(held,?1)",
            [encode(&reason)?],
        )?;
        Ok(())
    }

    /// Retry the pinned stream unless its retained history is exhausted.
    pub fn resume(&mut self) -> Result<()> {
        let updated = self.conn.execute(
            "UPDATE state SET held=NULL WHERE held IS NOT ?1",
            [encode(&HoldReason::GenerationExhausted)?],
        )?;
        if updated == 0 {
            return Err(Error::Held(HoldReason::GenerationExhausted));
        }
        Ok(())
    }
}

pub(crate) fn status(conn: &Connection) -> Result<Status> {
    let (sequence, cursor, held, wake): (i64, Option<String>, Option<String>, Option<i64>) =
        conn.query_row("SELECT sequence,cursor,held,wake FROM state", [], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })?;
    Ok(Status {
        sequence: nn(sequence)?,
        cursor,
        held: held.as_deref().map(decode).transpose()?,
        wake: if held.is_none() {
            wake.map(nn).transpose()?
        } else {
            None
        },
    })
}

pub(crate) fn encode(value: &impl serde::Serialize) -> Result<String> {
    serde_json::to_string(value).map_err(|_| Error::Invalid)
}

pub(crate) fn decode<T: serde::de::DeserializeOwned>(value: &str) -> Result<T> {
    serde_json::from_str(value).map_err(|_| Error::Storage)
}

fn nn(value: i64) -> Result<u64> {
    u64::try_from(value).map_err(|_| Error::Storage)
}

pub(crate) fn integer(value: u64) -> Result<i64> {
    i64::try_from(value).map_err(|_| Error::Invalid)
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
}

fn validate_pin(pin: &Pin) -> Result<()> {
    let selector = &pin.selector;
    if valid_principal(&pin.publisher)
        && valid_principal(&pin.reader)
        && (1..=i64::MAX as u64).contains(&pin.generation)
        && pin.project == selector.project
        && pin.task == selector.task
        && [&pin.project, &pin.task, &selector.role, &selector.lifecycle]
            .into_iter()
            .all(|value| valid_id(value))
        && selector.workflow.as_deref().is_none_or(valid_id)
        && selector.supervisor.as_deref().is_none_or(valid_id)
    {
        Ok(())
    } else {
        Err(Error::Invalid)
    }
}

fn validate_path(path: &Path, reopen: bool) -> Result<PathBuf> {
    let parent = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let metadata = fs::symlink_metadata(parent).map_err(|_| Error::Invalid)?;
    // Effective user only; both the database and rollback journal are private.
    let uid = unsafe { libc::geteuid() };
    if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o7777 != 0o700 {
        return Err(Error::Invalid);
    }
    for suffix in ["", "-journal", "-wal", "-shm"] {
        let mut file = path.as_os_str().to_os_string();
        file.push(suffix);
        match fs::symlink_metadata(file) {
            Ok(meta)
                if reopen
                    && suffix != "-wal"
                    && suffix != "-shm"
                    && meta.is_file()
                    && meta.uid() == uid
                    && meta.nlink() == 1
                    && meta.mode() & 0o7777 == 0o600 => {}
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound
                    && (!reopen || !suffix.is_empty()) => {}
            _ => return Err(Error::Invalid),
        }
    }
    let name = path.file_name().ok_or(Error::Invalid)?;
    Ok(parent
        .canonicalize()
        .map_err(|_| Error::Invalid)?
        .join(name))
}

fn connect(path: &Path) -> Result<Connection> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    conn.busy_timeout(Duration::from_secs(1))?;
    conn.pragma_update(None, "synchronous", "FULL")?;
    Ok(conn)
}

pub(crate) fn raise_wake(conn: &Connection) -> Result<()> {
    conn.execute(
        "UPDATE state SET counter=counter+1,wake=counter+1 WHERE wake IS NULL",
        params![],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests;
