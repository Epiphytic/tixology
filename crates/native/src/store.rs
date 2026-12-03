use std::{fmt::Write, path::PathBuf, time::Duration};

use rusqlite::{
    Connection, OpenFlags, OptionalExtension, TransactionBehavior,
    ffi::{SQLITE_CONSTRAINT_PRIMARYKEY, SQLITE_CONSTRAINT_UNIQUE},
    params,
};
use sha2::{Digest, Sha256};
use tixology::{MIGRATION_V1, Node};

#[derive(Clone)]
pub struct Store {
    directory: PathBuf,
}

pub enum StoreError {
    Conflict,
    Io(std::io::Error),
    Version(u32),
    Sql(rusqlite::Error),
}

impl From<rusqlite::Error> for StoreError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sql(error)
    }
}

impl Store {
    pub fn new(directory: PathBuf) -> Self {
        Self { directory }
    }

    pub fn create(&self, project: &str, node: Node) -> Result<Node, StoreError> {
        let mut connection = self.connect(self.path(project), OpenFlags::SQLITE_OPEN_CREATE)?;
        migrate(&mut connection)?;
        let inserted = connection.execute(
            "INSERT INTO nodes (id, path, title) VALUES (?1, ?2, ?3)",
            params![node.id, node.path, node.title],
        );
        match inserted {
            Ok(_) => Ok(node),
            Err(rusqlite::Error::SqliteFailure(error, _))
                if matches!(
                    error.extended_code,
                    SQLITE_CONSTRAINT_PRIMARYKEY | SQLITE_CONSTRAINT_UNIQUE
                ) =>
            {
                Err(StoreError::Conflict)
            }
            Err(error) => Err(error.into()),
        }
    }

    pub fn get(&self, project: &str, id: &str) -> Result<Option<Node>, StoreError> {
        let path = self.path(project);
        // Keep missing reads from creating empty project databases.
        if !path.try_exists().map_err(StoreError::Io)? {
            return Ok(None);
        }
        let mut connection = self.connect(path, OpenFlags::empty())?;
        migrate(&mut connection)?;
        Ok(connection
            .query_row(
                "SELECT id, path, title FROM nodes WHERE id = ?1",
                [id],
                |row| {
                    Ok(Node {
                        id: row.get(0)?,
                        path: row.get(1)?,
                        title: row.get(2)?,
                    })
                },
            )
            .optional()?)
    }

    fn path(&self, project: &str) -> PathBuf {
        // A fixed-width digest keeps distinct case-sensitive IDs distinct on case-insensitive filesystems.
        let mut name = String::with_capacity(72);
        for byte in Sha256::digest(project) {
            write!(name, "{byte:02x}").expect("writing to a string cannot fail");
        }
        name.push_str(".sqlite3");
        self.directory.join(name)
    }

    fn connect(&self, path: PathBuf, flags: OpenFlags) -> rusqlite::Result<Connection> {
        let connection = Connection::open_with_flags(
            path,
            flags | OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        connection.busy_timeout(Duration::from_secs(5))?;
        connection.pragma_update(None, "foreign_keys", true)?;
        Ok(connection)
    }
}

fn migrate(connection: &mut Connection) -> Result<(), StoreError> {
    match schema_version(connection)? {
        1 => return Ok(()),
        0 => {}
        version => return Err(StoreError::Version(version)),
    }

    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    // Re-read after obtaining the write lock in case another request migrated first.
    match schema_version(&transaction)? {
        0 => {
            transaction.execute_batch(MIGRATION_V1)?;
            transaction.pragma_update(None, "user_version", 1)?;
        }
        1 => {}
        version => return Err(StoreError::Version(version)),
    }
    transaction.commit()?;
    Ok(())
}

fn schema_version(connection: &Connection) -> rusqlite::Result<u32> {
    connection.pragma_query_value(None, "user_version", |row| row.get(0))
}
