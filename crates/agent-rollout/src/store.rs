use std::{
    fs::{self, File, OpenOptions},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    time::Duration,
};

use rusqlite::{Connection, OpenFlags, config::DbConfig, params};

use crate::{Error, MAX_ATTEMPTS, Result, Scope, Status, model::token};

const APP: i64 = 0x5449_5855;
const MAX_STATE_BYTES: usize = 4 * 1024 * 1024;

pub(crate) struct Store {
    conn: Connection,
    _lock: Lock,
}

impl Store {
    pub fn open(path: &Path, scope: &Scope, create: bool) -> Result<Self> {
        Self::open_inner(path, scope, create, || {})
    }

    fn open_inner(
        path: &Path,
        scope: &Scope,
        create: bool,
        before_publish: impl FnOnce(),
    ) -> Result<Self> {
        if !token(&scope.host) || !token(&scope.session) {
            return Err(Error::Invalid);
        }
        let scope = serde_json::to_string(scope).map_err(|_| Error::Invalid)?;
        let path = checked_path(path)?;
        let lock = lock(&suffix(&path, ".lock"))?;
        for name in ["-wal", "-shm", "-journal"] {
            match fs::symlink_metadata(suffix(&path, name)) {
                Ok(meta) if !create && name == "-journal" && private_file(&meta) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                _ => return Err(Error::Invalid),
            }
        }
        if create {
            initialize(&path, &scope, before_publish)?;
        }
        let conn = connect(&path)?;
        let app: i64 = conn.pragma_query_value(None, "application_id", |row| row.get(0))?;
        let version: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
        let mode: String = conn.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
        if app != APP || version != 1 || mode != "delete" {
            return Err(Error::Invalid);
        }
        let actual: String =
            conn.query_row("SELECT scope FROM rollout WHERE singleton=1", [], |row| {
                row.get(0)
            })?;
        if actual != scope {
            return Err(Error::Invalid);
        }
        let store = Self { conn, _lock: lock };
        store.load()?;
        Ok(store)
    }

    pub fn load(&self) -> Result<Status> {
        let bytes: Vec<u8> = self.conn.query_row(
            "SELECT state FROM rollout WHERE singleton=1 AND length(state)<=?1",
            [MAX_STATE_BYTES as u32],
            |row| row.get(0),
        )?;
        let status: Status = serde_json::from_slice(&bytes).map_err(|_| Error::Storage)?;
        if status.attempts.len() > MAX_ATTEMPTS {
            return Err(Error::Storage);
        }
        Ok(status)
    }

    pub fn save(&mut self, status: &Status) -> Result<()> {
        self.conn.execute(
            "UPDATE rollout SET state=?1 WHERE singleton=1",
            [encode(status)?],
        )?;
        Ok(())
    }
}

fn initialize(path: &Path, scope: &str, before_publish: impl FnOnce()) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        _ => return Err(Error::Invalid),
    }
    let parent = path.parent().ok_or(Error::Invalid)?;
    let temp = tempfile::Builder::new()
        .prefix(".tix-rollout-init-")
        .tempfile_in(parent)
        .map_err(|_| Error::Storage)?;
    let mut conn = connect(temp.path())?;
    let tx = conn.transaction()?;
    tx.execute_batch("CREATE TABLE rollout (singleton INTEGER PRIMARY KEY CHECK(singleton=1),scope TEXT NOT NULL,state BLOB NOT NULL) STRICT;")?;
    tx.pragma_update(None, "application_id", APP)?;
    tx.pragma_update(None, "user_version", 1)?;
    tx.execute(
        "INSERT INTO rollout VALUES(1,?1,?2)",
        params![scope, encode(&Status::default())?],
    )?;
    tx.commit()?;
    conn.close().map_err(|_| Error::Storage)?;
    temp.as_file().sync_all().map_err(|_| Error::Storage)?;
    before_publish();
    // A private, fully initialized file is published atomically without
    // replacing any existing journal, even after a concurrent path change.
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
        .map_err(|_| Error::Storage)?;
    Ok(())
}

fn connect(path: &Path) -> Result<Connection> {
    if !private_file(&fs::symlink_metadata(path).map_err(|_| Error::Invalid)?) {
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

fn encode(status: &Status) -> Result<Vec<u8>> {
    let state = serde_json::to_vec(status).map_err(|_| Error::Storage)?;
    if state.len() > MAX_STATE_BYTES {
        Err(Error::Limit)
    } else {
        Ok(state)
    }
}

fn checked_path(path: &Path) -> Result<PathBuf> {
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

fn suffix(path: &Path, ext: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(ext);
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
        // SAFETY: File still owns the descriptor.
        while unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) } != 0
            && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
        {}
    }
}

fn lock(path: &Path) -> Result<Lock> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| Error::Invalid)?;
    if !private_file(&file.metadata().map_err(|_| Error::Invalid)?) {
        return Err(Error::Invalid);
    }
    // SAFETY: File owns a valid descriptor.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(Error::Busy);
    }
    Ok(Lock(file))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn scope() -> Scope {
        Scope {
            host: "host-a".into(),
            session: "session-a".into(),
        }
    }

    #[test]
    fn interrupted_create_never_publishes_an_empty_database() {
        const CHILD_PATH: &str = "TIX_ROLLOUT_CREATE_TEST_PATH";
        if let Some(child_path) = std::env::var_os(CHILD_PATH) {
            let _ = Store::open_inner(Path::new(&child_path), &scope(), true, || {
                std::process::exit(39);
            });
            panic!("child did not reach the publication boundary");
        }
        let dir = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let path = dir.path().join("rollout");
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "store::tests::interrupted_create_never_publishes_an_empty_database",
            ])
            .env(CHILD_PATH, &path)
            .output()
            .unwrap();
        assert_eq!(child.status.code(), Some(39));
        assert!(!path.exists());
        drop(Store::open(&path, &scope(), true).unwrap());
        assert!(Store::open(&path, &scope(), false).is_ok());
    }

    #[test]
    fn publication_never_replaces_file_created_at_destination() {
        let dir = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let path = dir.path().join("rollout");
        let created = Store::open_inner(&path, &scope(), true, || {
            fs::write(&path, b"existing rollout marker").unwrap();
        });
        assert!(matches!(created, Err(Error::Invalid)));
        assert_eq!(fs::read(&path).unwrap(), b"existing rollout marker");
    }
}
