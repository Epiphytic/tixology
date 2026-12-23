use std::{
    fs::{self, File},
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, PermissionsExt},
    },
    path::Path,
    time::Duration,
};

use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use sha2::{Digest, Sha256};

use super::{Config, Error, Fault, Simulator};
use crate::{
    Create, Evidence, Identity, Instance,
    budget::{BudgetLedger, check_file, check_path},
};

const MARKER: i32 = 0x54495349;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum State {
    Pending,
    Running,
    Cancelled,
    Deleted,
}

pub(super) struct Entry {
    pub request: Create,
    pub state: State,
    pub drained: bool,
    pub deletion: Option<String>,
    id: String,
}

impl Entry {
    pub fn new(request: &Create) -> Self {
        let digest = Sha256::new()
            .chain_update(b"tixology/offline-instance/v1\0")
            .chain_update(request.owner.token)
            .chain_update(request.token.as_bytes())
            .finalize();
        Self {
            request: request.clone(),
            state: State::Pending,
            drained: false,
            deletion: None,
            id: format!("sim-{digest:x}"),
        }
    }

    pub fn instance(&self) -> Instance {
        Instance {
            identity: Identity {
                fence: self.request.owner.clone(),
                create_token: self.request.token.clone(),
                id: self.id.clone(),
            },
            placement: self.request.placement.clone(),
            drained: self.drained,
        }
    }

    pub fn create_evidence(&self) -> Option<Evidence> {
        match self.state {
            State::Pending => None,
            State::Cancelled => Some(Evidence::NotExecuted),
            State::Running | State::Deleted => {
                let mut created = self.instance();
                created.drained = false;
                Some(Evidence::Applied(Box::new(created)))
            }
        }
    }

    pub fn by_token(db: &Connection, token: &str) -> Option<Option<Self>> {
        Self::read(
            db,
            "SELECT request, status, drained, delete_token, instance_id FROM instances WHERE token=?1",
            token,
        )
    }

    pub fn by_id(db: &Connection, id: &str) -> Option<Option<Self>> {
        Self::read(
            db,
            "SELECT request, status, drained, delete_token, instance_id FROM instances WHERE instance_id=?1",
            id,
        )
    }

    fn read(db: &Connection, query: &str, key: &str) -> Option<Option<Self>> {
        let record = db
            .query_row(query, [key], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, u8>(1)?,
                    row.get::<_, bool>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, String>(4)?,
                ))
            })
            .optional()
            .ok()?;
        let Some((request, status, drained, deletion, id)) = record else {
            return Some(None);
        };
        let request: Create = serde_json::from_slice(&request).ok()?;
        let state = match status {
            0 => State::Pending,
            1 => State::Running,
            2 => State::Cancelled,
            3 => State::Deleted,
            _ => return None,
        };
        Some(Some(Self {
            request,
            state,
            drained,
            deletion,
            id,
        }))
    }

    pub fn insert(&self, tx: &Transaction<'_>) -> Option<()> {
        tx.execute(
            "INSERT INTO instances VALUES (?1,?2,?3,?4,?5,?6)",
            params![
                self.request.token,
                self.id,
                serde_json::to_vec(&self.request).ok()?,
                self.state as u8,
                self.drained,
                self.deletion,
            ],
        )
        .ok()
        .filter(|count| *count == 1)
        .map(|_| ())
    }

    pub fn store(&self, tx: &Transaction<'_>) -> Option<()> {
        tx.execute(
            "UPDATE instances SET status=?1, drained=?2, delete_token=?3 WHERE token=?4",
            params![
                self.state as u8,
                self.drained,
                self.deletion,
                self.request.token
            ],
        )
        .ok()
        .filter(|count| *count == 1)
        .map(|_| ())
    }
}

pub(super) fn clock(db: &Connection) -> Option<u64> {
    db.query_row("SELECT clock FROM metadata", [], |row| row.get::<_, i64>(0))
        .ok()
        .and_then(|clock| clock.try_into().ok())
}

pub(super) fn consume_fault(tx: &Transaction<'_>, fault: Fault) -> Option<bool> {
    tx.execute(
        "UPDATE metadata SET fault=NULL WHERE fault=?1",
        [fault as i64],
    )
    .ok()
    .map(|count| count == 1)
}

impl Simulator {
    pub(super) fn connect(path: &Path, config: Config<'_>, create: bool) -> Result<Self, Error> {
        if config.access_key == &[0; 32]
            || config.provider.project != config.budget.project
            || config
                .provider
                .providers
                .get(&config.budget.definition.provider)
                != config.budget.definition.provider().ok().as_ref()
        {
            return Err(Error::Authority);
        }

        let budget =
            BudgetLedger::open(config.budget_path, config.budget).map_err(|_| Error::Authority)?;
        let provider = tixology_agent_provider::Ledger::open(config.provider_path, config.provider)
            .map_err(|_| Error::Authority)?;
        let digest = config.budget.digest().map_err(|_| Error::Authority)?;
        let incarnation = provider.incarnation().map_err(|_| Error::Authority)?;
        // A new budget with the same policy must not replace the ledger that
        // charged existing instances. The private database stays pinned across
        // SQLite commits and controller restarts.
        let budget_file = config
            .budget_path
            .symlink_metadata()
            .map_err(|_| Error::Storage)?;
        let pin = Sha256::new()
            .chain_update(b"tixology/offline-instance-store/v1\0")
            .chain_update(digest)
            .chain_update(incarnation)
            .chain_update(budget_file.dev().to_le_bytes())
            .chain_update(budget_file.ino().to_le_bytes())
            .chain_update(config.budget_path.as_os_str().as_bytes())
            .chain_update(config.access_key)
            .finalize();

        check_path(path).map_err(|_| Error::Storage)?;
        if create {
            Self::initialize(path, &pin[..])?;
        }
        let connection = Self::open_sqlite(path)?;
        let marker: i32 = connection
            .pragma_query_value(None, "application_id", |row| row.get(0))
            .map_err(|_| Error::Storage)?;
        let stored: Vec<u8> = connection
            .query_row("SELECT access_pin FROM metadata", [], |row| row.get(0))
            .map_err(|_| Error::Storage)?;
        if marker != MARKER || stored != pin.as_slice() {
            return Err(Error::Authority);
        }
        connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS warm_loans(token TEXT PRIMARY KEY, borrower BLOB NOT NULL) STRICT;",
        ).map_err(|_| Error::Storage)?;
        Ok(Self {
            connection,
            provider,
            budget,
            policy: config.budget.clone(),
            digest,
        })
    }

    fn open_sqlite(path: &Path) -> Result<Connection, Error> {
        let metadata = path.symlink_metadata().map_err(|_| Error::Storage)?;
        check_file(&metadata).map_err(|_| Error::Storage)?;
        let connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|_| Error::Storage)?;
        connection
            .busy_timeout(Duration::ZERO)
            .map_err(|_| Error::Storage)?;
        connection
            .execute_batch(
                "PRAGMA synchronous=FULL; PRAGMA fullfsync=ON; PRAGMA trusted_schema=OFF;",
            )
            .map_err(|_| Error::Storage)?;
        Ok(connection)
    }

    fn initialize(path: &Path, access_pin: &[u8]) -> Result<(), Error> {
        let parent = path.parent().ok_or(Error::Storage)?;
        let name = path.file_name().ok_or(Error::Storage)?;
        for suffix in ["-wal", "-shm", "-journal"] {
            let mut sidecar = name.to_owned();
            sidecar.push(suffix);
            match parent.join(sidecar).symlink_metadata() {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                _ => return Err(Error::Storage),
            }
        }
        let directory = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(parent)
            .map_err(|_| Error::Storage)?;
        let staging =
            tempfile::NamedTempFile::new_in(directory.path()).map_err(|_| Error::Storage)?;
        let mut connection = Self::open_sqlite(staging.path())?;
        let tx = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::Storage)?;
        tx.pragma_update(None, "application_id", MARKER)
            .map_err(|_| Error::Storage)?;
        tx.execute_batch(
            "CREATE TABLE metadata(access_pin BLOB NOT NULL, clock INTEGER NOT NULL, fault INTEGER) STRICT;
             CREATE TABLE instances(
                token TEXT PRIMARY KEY, instance_id TEXT UNIQUE NOT NULL, request BLOB NOT NULL,
                status INTEGER NOT NULL, drained INTEGER NOT NULL, delete_token TEXT UNIQUE
             ) STRICT;",
        ).map_err(|_| Error::Storage)?;
        tx.execute("INSERT INTO metadata VALUES (?1,1,NULL)", [access_pin])
            .map_err(|_| Error::Storage)?;
        tx.commit().map_err(|_| Error::Storage)?;
        connection.close().map_err(|_| Error::Storage)?;
        staging.as_file().sync_all().map_err(|_| Error::Storage)?;
        staging
            .persist_noclobber(path)
            .map_err(|_| Error::Storage)?;
        File::open(parent)
            .and_then(|dir| dir.sync_all())
            .map_err(|_| Error::Storage)
    }

    pub(super) fn transact<T>(
        &mut self,
        run: impl FnOnce(&Transaction<'_>) -> Option<T>,
    ) -> Option<T> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .ok()?;
        let result = run(&tx)?;
        tx.commit().ok()?;
        Some(result)
    }
}
