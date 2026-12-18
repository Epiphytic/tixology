use std::{
    fs::{self, File, Metadata, OpenOptions},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    time::Duration,
};

use rusqlite::{Connection, OpenFlags, config::DbConfig};
use serde::Serialize;

use crate::{Assignment, Error, Result};

const APPLICATION_ID: i64 = 0x5449_5841;
const VERSION: i64 = 2;
const RETIREMENT_SCHEMA: &str = "
CREATE TABLE queue_retirement(
    singleton INTEGER PRIMARY KEY CHECK (singleton=1),
    evidence TEXT NOT NULL
) STRICT;
";
const SCHEMA: &str = "
CREATE TABLE queue_state (
    singleton INTEGER PRIMARY KEY CHECK (singleton=1),
    pin TEXT NOT NULL,
    phase TEXT NOT NULL,
    startup TEXT,
    bootstrap TEXT,
    gate_receipt TEXT
) STRICT;
CREATE TABLE messages (
    ordinal INTEGER PRIMARY KEY,
    id TEXT NOT NULL UNIQUE,
    digest BLOB NOT NULL,
    content TEXT,
    phase TEXT NOT NULL,
    accepted TEXT,
    completed TEXT
) STRICT;
";

pub(crate) struct Store {
    pub conn: Connection,
    _lock: Lock,
    pub inbox: InboxLocation,
}

impl Store {
    pub fn open(path: &Path, pin: &str, create: bool) -> Result<Self> {
        let parent = path
            .parent()
            .filter(|value| !value.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let parent = checked_dir(parent, true)?;
        let path = parent.join(path.file_name().ok_or(Error::Invalid)?);
        let _lock = lock(&suffix(&path, ".lock"))?;
        if create {
            check_sidecars(&path, true)?;
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .map_err(|_| Error::Invalid)?;
        }
        let inbox = InboxLocation::new(path, pin.to_owned())?;
        let mut conn = connect(&inbox.path, create)?;
        if create {
            let tx = conn.transaction()?;
            tx.execute_batch(SCHEMA)?;
            tx.pragma_update(None, "application_id", APPLICATION_ID)?;
            install_retirement_schema(&tx)?;
            tx.execute(
                "INSERT INTO queue_state VALUES(1,?1,'new',NULL,NULL,NULL)",
                [pin],
            )?;
            tx.commit()?;
            File::open(parent)
                .and_then(|file| file.sync_all())
                .map_err(|_| Error::Storage)?;
        } else {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let version = validate_pin(&tx, pin)?;
            if version == 1 {
                install_retirement_schema(&tx)?;
            }
            tx.execute(
                "UPDATE queue_state SET phase='held' WHERE phase NOT IN ('new','retired')",
                [],
            )?;
            tx.commit()?;
        }
        Ok(Self { conn, _lock, inbox })
    }
}

// The enqueue capability retains an identity for the original private file
// without holding the owner's flock or any SQLite connection across calls.
#[derive(Clone)]
pub(crate) struct InboxLocation {
    path: PathBuf,
    identity: (u64, u64),
    pub pin: String,
}

impl InboxLocation {
    fn new(path: PathBuf, pin: String) -> Result<Self> {
        Ok(Self {
            identity: identity(&path)?,
            path,
            pin,
        })
    }

    pub fn connect(&self) -> Result<Connection> {
        let parent = self.path.parent().ok_or(Error::Invalid)?;
        if checked_dir(parent, true)? != parent || identity(&self.path)? != self.identity {
            return Err(Error::Invalid);
        }
        let conn = connect(&self.path, false)?;
        if identity(&self.path)? != self.identity {
            return Err(Error::Invalid);
        }
        if validate_pin(&conn, &self.pin)? != VERSION {
            return Err(Error::Invalid);
        }
        Ok(conn)
    }
}

fn connect(path: &Path, create: bool) -> Result<Connection> {
    private_file(path)?;
    check_sidecars(path, create)?;
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    // Writers overlap only during short SQLite transactions, never dispatch
    // or receipt polling. Bound contention without spuriously holding turns.
    conn.busy_timeout(Duration::from_secs(2))?;
    conn.pragma_update(None, "synchronous", "FULL")?;
    Ok(conn)
}

fn check_sidecars(path: &Path, create: bool) -> Result<()> {
    for name in ["-wal", "-shm", "-journal"] {
        match fs::symlink_metadata(suffix(path, name)) {
            Ok(meta) if !create && name == "-journal" && safe_file(&meta) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Err(Error::Invalid),
        }
    }
    Ok(())
}

fn install_retirement_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(RETIREMENT_SCHEMA)?;
    conn.pragma_update(None, "user_version", VERSION)?;
    Ok(())
}

fn validate_pin(conn: &Connection, pin: &str) -> Result<i64> {
    let app: i64 = conn.pragma_query_value(None, "application_id", |row| row.get(0))?;
    let version: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    let mode: String = conn.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
    if app != APPLICATION_ID || !(1..=VERSION).contains(&version) || mode != "delete" {
        return Err(Error::Invalid);
    }
    let stored: String =
        conn.query_row("SELECT pin FROM queue_state WHERE singleton=1", [], |row| {
            row.get(0)
        })?;
    if pin != stored {
        return Err(Error::Invalid);
    }
    Ok(version)
}

pub(crate) fn pin(assignment: &Assignment) -> Result<String> {
    assignment.validate()?;
    let launch = &assignment.launch;
    let home = checked_dir(&launch.home, true)?;
    let worktree = checked_dir(&launch.worktree, false)?;
    if !launch.home.is_absolute()
        || !launch.worktree.is_absolute()
        || home != launch.home
        || worktree != launch.worktree
        || home.starts_with(&worktree)
        || worktree.starts_with(&home)
    {
        return Err(Error::Invalid);
    }
    let executable = &launch.executable;
    if !executable.is_absolute()
        || executable.starts_with(&worktree)
        || executable.starts_with(&home)
        || executable.canonicalize().map_err(|_| Error::Invalid)? != *executable
    {
        return Err(Error::Invalid);
    }
    let executable_meta = fs::symlink_metadata(executable).map_err(|_| Error::Invalid)?;
    if !executable_meta.is_file()
        || executable_meta.mode() & 0o022 != 0
        || executable_meta.mode() & 0o111 == 0
        || (executable_meta.uid() != uid() && executable_meta.uid() != 0)
    {
        return Err(Error::Invalid);
    }
    encode(&(
        assignment,
        identity(&home)?,
        identity(&worktree)?,
        (executable_meta.dev(), executable_meta.ino()),
    ))
}

pub(crate) fn encode(value: &impl Serialize) -> Result<String> {
    serde_json::to_string(value).map_err(|_| Error::Invalid)
}

pub(crate) fn decode<T: serde::de::DeserializeOwned>(value: &str) -> Result<T> {
    serde_json::from_str(value).map_err(|_| Error::Storage)
}

fn checked_dir(path: &Path, private: bool) -> Result<PathBuf> {
    let meta = fs::symlink_metadata(path).map_err(|_| Error::Invalid)?;
    if !meta.is_dir()
        || meta.uid() != uid()
        || meta.mode() & 0o022 != 0
        || (private && meta.mode() & 0o7777 != 0o700)
    {
        return Err(Error::Invalid);
    }
    path.canonicalize().map_err(|_| Error::Invalid)
}

fn identity(path: &Path) -> Result<(u64, u64)> {
    let meta = fs::symlink_metadata(path).map_err(|_| Error::Invalid)?;
    Ok((meta.dev(), meta.ino()))
}

fn uid() -> u32 {
    // SAFETY: geteuid takes no arguments and has no preconditions.
    unsafe { libc::geteuid() }
}

fn private_file(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path).map_err(|_| Error::Invalid)?;
    if safe_file(&metadata) {
        Ok(())
    } else {
        Err(Error::Invalid)
    }
}

fn safe_file(meta: &Metadata) -> bool {
    meta.is_file() && meta.nlink() == 1 && meta.uid() == uid() && meta.mode() & 0o7777 == 0o600
}

fn suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut value = path.as_os_str().to_os_string();
    value.push(suffix);
    PathBuf::from(value)
}

struct Lock(File);

impl Drop for Lock {
    fn drop(&mut self) {
        // SAFETY: the File still owns the descriptor.
        while unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) } != 0
            && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
        {}
    }
}

fn lock(path: &Path) -> Result<Lock> {
    let options = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| Error::Invalid)?;
    if !safe_file(&options.metadata().map_err(|_| Error::Invalid)?) {
        return Err(Error::Invalid);
    }
    // SAFETY: the File owns a valid descriptor.
    if unsafe { libc::flock(options.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(Error::Busy);
    }
    Ok(Lock(options))
}
