use std::{
    fs::{self, File, Metadata, OpenOptions, Permissions},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

use rusqlite::{Connection, OpenFlags, config::DbConfig, params};

use crate::{Error, Result, custody::State};

const APP: i64 = 0x5449_5856;
const MAX_BYTES: usize = 4 * 1024 * 1024;

pub(crate) struct Store {
    conn: Connection,
    _lock: File,
}

impl Store {
    pub(crate) fn open(path: &Path, pin: &[u8; 32], create: Option<u64>) -> Result<Self> {
        let parent = private_path(path)?;
        let lock = lock(&suffix(path, ".lock"))?;
        for extension in ["-wal", "-shm", "-journal"] {
            match fs::symlink_metadata(suffix(path, extension)) {
                Ok(meta) if create.is_none() && extension == "-journal" && private(&meta) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                _ => return Err(Error::Invalid),
            }
        }
        if let Some(now) = create {
            initialize(path, parent, pin, now)?;
        }
        let conn = connect(path)?;
        let app: i64 = conn.pragma_query_value(None, "application_id", |row| row.get(0))?;
        let version: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
        let mode: String = conn.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
        if app != APP || version != 1 || mode != "delete" {
            return Err(Error::Invalid);
        }
        let actual: Option<Vec<u8>> = conn.query_row(
            "SELECT CASE WHEN length(pin)=32 THEN pin END FROM custody WHERE id=1",
            [],
            |row| row.get(0),
        )?;
        if actual.as_deref() != Some(pin) {
            return Err(Error::Invalid);
        }
        let store = Self { conn, _lock: lock };
        store.load()?;
        Ok(store)
    }

    pub(crate) fn load(&self) -> Result<State> {
        let bytes: Vec<u8> = self.conn.query_row(
            "SELECT state FROM custody WHERE id=1 AND length(state)<=?1",
            [MAX_BYTES as u32],
            |row| row.get(0),
        )?;
        let state: State = serde_json::from_slice(&bytes).map_err(|_| Error::Storage)?;
        state.validate()?;
        Ok(state)
    }

    pub(crate) fn save(&mut self, state: &State) -> Result<()> {
        let changed = self
            .conn
            .execute("UPDATE custody SET state=?1 WHERE id=1", [encode(state)?])?;
        if changed != 1 {
            return Err(Error::Storage);
        }
        Ok(())
    }
}

impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Self::Storage
    }
}

fn initialize(path: &Path, parent: &Path, pin: &[u8; 32], now: u64) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        _ => return Err(Error::Invalid),
    }
    let temp = tempfile::Builder::new()
        .prefix(".tix-supervisor-init-")
        .permissions(Permissions::from_mode(0o600))
        .tempfile_in(parent)
        .map_err(|_| Error::Storage)?;
    let mut conn = connect(temp.path())?;
    let tx = conn.transaction()?;
    tx.execute_batch(
        "CREATE TABLE custody (id INTEGER PRIMARY KEY CHECK(id=1), pin BLOB NOT NULL,
         state BLOB NOT NULL) STRICT;",
    )?;
    tx.pragma_update(None, "application_id", APP)?;
    tx.pragma_update(None, "user_version", 1)?;
    tx.execute(
        "INSERT INTO custody VALUES(1,?1,?2)",
        params![pin, encode(&State::new(now))?],
    )?;
    tx.commit()?;
    conn.close().map_err(|_| Error::Storage)?;
    temp.as_file().sync_all().map_err(|_| Error::Storage)?;
    rustix::fs::renameat_with(
        rustix::fs::CWD,
        temp.path(),
        rustix::fs::CWD,
        path,
        rustix::fs::RenameFlags::NOREPLACE,
    )
    .map_err(|error| {
        if error == rustix::io::Errno::EXIST {
            Error::Invalid
        } else {
            Error::Storage
        }
    })?;
    File::open(parent)
        .and_then(|dir| dir.sync_all())
        .map_err(|_| Error::Storage)
}

fn encode(state: &State) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(state).map_err(|_| Error::Storage)?;
    if bytes.len() > MAX_BYTES {
        Err(Error::Capacity)
    } else {
        Ok(bytes)
    }
}

fn connect(path: &Path) -> Result<Connection> {
    if !private(&fs::symlink_metadata(path).map_err(|_| Error::Invalid)?) {
        return Err(Error::Invalid);
    }
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    conn.busy_timeout(Duration::ZERO)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    conn.pragma_update(None, "synchronous", "FULL")?;
    Ok(conn)
}

fn suffix(path: &Path, extension: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(extension);
    name.into()
}

fn private_path(path: &Path) -> Result<&Path> {
    let parent = path.parent().ok_or(Error::Invalid)?;
    if !path.is_absolute()
        || path.file_name().is_none()
        || parent
            .canonicalize()
            .map_err(|_| Error::Invalid)?
            .as_os_str()
            != parent.as_os_str()
    {
        return Err(Error::Invalid);
    }
    let meta = fs::symlink_metadata(parent).map_err(|_| Error::Invalid)?;
    if !meta.is_dir() || meta.uid() != uid() || meta.mode() & 0o7777 != 0o700 {
        return Err(Error::Invalid);
    }
    for ancestor in parent.ancestors().skip(1) {
        let meta = fs::symlink_metadata(ancestor).map_err(|_| Error::Invalid)?;
        if !meta.is_dir()
            || (meta.uid() != uid() && meta.uid() != 0)
            || (meta.mode() & 0o022 != 0 && (meta.uid() != 0 || meta.mode() & 0o1000 == 0))
        {
            return Err(Error::Invalid);
        }
    }
    Ok(parent)
}

fn lock(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| Error::Invalid)?;
    if !private(&file.metadata().map_err(|_| Error::Storage)?) {
        return Err(Error::Invalid);
    }
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(Error::Busy),
        Err(std::fs::TryLockError::Error(_)) => Err(Error::Storage),
    }
}

fn private(meta: &Metadata) -> bool {
    meta.is_file() && meta.uid() == uid() && meta.nlink() == 1 && meta.mode() & 0o7777 == 0o600
}

fn uid() -> u32 {
    // SAFETY: geteuid takes no arguments and has no memory preconditions.
    unsafe { libc::geteuid() }
}
