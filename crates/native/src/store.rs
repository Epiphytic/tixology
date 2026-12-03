use std::{
    collections::HashMap,
    error::Error,
    fmt::Write,
    path::{Path, PathBuf},
    sync::mpsc::{self, Receiver, RecvTimeoutError, Sender},
    time::Duration,
};

use rusqlite::{
    Connection, OpenFlags, TransactionBehavior, params_from_iter,
    types::{Value as SqlValue, ValueRef},
};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use tixology::MIGRATION_V1;
use tixology_domain::{
    Db, Failure, MIGRATION_V2, MIGRATION_V3, Reply, Request, dispatch, next_deadline,
    parse_root_recipient, reap_expired,
};

const OPEN_PROJECT: OpenFlags =
    OpenFlags::SQLITE_OPEN_READ_WRITE.union(OpenFlags::SQLITE_OPEN_NOFOLLOW);

#[derive(Clone)]
pub struct Store {
    directory: PathBuf,
    lease_changes: Sender<PathBuf>,
}

impl Store {
    pub fn new(directory: PathBuf) -> std::io::Result<Self> {
        let mut deadlines = HashMap::new();
        for entry in directory.read_dir()? {
            let entry = entry?;
            let name = entry.file_name();
            if entry.file_type()?.is_file()
                && name
                    .to_str()
                    .and_then(|name| name.strip_suffix(".sqlite3"))
                    .is_some_and(|stem| {
                        stem.len() == 64 && stem.bytes().all(|byte| byte.is_ascii_hexdigit())
                    })
            {
                deadlines.insert(entry.path(), 0);
            }
        }
        let (lease_changes, changes) = mpsc::channel();
        std::thread::Builder::new()
            .name("project-lease-timer".to_owned())
            .spawn(move || run_lease_timer(deadlines, changes))?;
        Ok(Self {
            directory,
            lease_changes,
        })
    }

    pub fn request(
        &self,
        project: &str,
        mut request: Request,
    ) -> Result<Result<Reply, Failure>, Box<dyn Error + Send + Sync>> {
        let path = self.path(project);
        let mut connection = if path.try_exists()? {
            open_project(&path, OPEN_PROJECT)?
        } else if request.method == "POST"
            && request.route.split('?').next() == Some("/bootstrap")
            && request.principal == request.operator
        {
            if let Err(failure) = parse_root_recipient(&request.body) {
                return Ok(Err(failure));
            }
            open_project(&path, OPEN_PROJECT | OpenFlags::SQLITE_OPEN_CREATE)?
        } else {
            let (status, error) = match request.method.as_str() {
                "POST" | "PUT" | "PATCH" => (403, "permission denied"),
                _ => (404, "project not found"),
            };
            return Ok(Err(Failure {
                status,
                body: serde_json::json!({"error": error}),
            }));
        };
        migrate(&mut connection)?;

        let read_only = request.method == "GET"
            || (request.method == "POST" && request.route.starts_with("/exports/"));
        let behavior = if read_only {
            TransactionBehavior::Deferred
        } else {
            TransactionBehavior::Immediate
        };
        let transaction = connection.transaction_with_behavior(behavior)?;
        request.now = crate::unix_seconds();
        let result = if request.now > request.valid_until {
            Err(Failure {
                status: 401,
                body: serde_json::json!({"error": "authentication event expired"}),
            })
        } else {
            dispatch(&Sqlite(&transaction), &request)
        };
        if result.is_ok() {
            if !read_only {
                // The scheduler takes the same SQLite write lock before observing changes.
                // A failed notification therefore aborts this transaction before commit.
                self.lease_changes.send(path)?;
            }
            transaction.commit()?;
        } else {
            transaction.rollback()?;
        }
        Ok(result)
    }

    fn path(&self, project: &str) -> PathBuf {
        // A fixed-width digest keeps case-sensitive IDs distinct on case-insensitive filesystems.
        let mut name = String::with_capacity(72);
        for byte in Sha256::digest(project) {
            write!(name, "{byte:02x}").expect("writing to a string cannot fail");
        }
        name.push_str(".sqlite3");
        self.directory.join(name)
    }
}

fn open_project(path: &Path, flags: OpenFlags) -> rusqlite::Result<Connection> {
    let connection = Connection::open_with_flags(path, flags)?;
    connection.busy_timeout(Duration::from_secs(5))?;
    connection.pragma_update(None, "foreign_keys", true)?;
    Ok(connection)
}

fn run_lease_timer(mut deadlines: HashMap<PathBuf, i64>, changes: Receiver<PathBuf>) {
    loop {
        // A notification invalidates our estimate. Fetch the current deadline under
        // the write lock, even if notifications from concurrent commits arrive out of order.
        for path in changes.try_iter().take(256) {
            deadlines.insert(path, 0);
        }
        let now = crate::unix_seconds();
        deadlines.retain(|path, deadline| {
            if *deadline > now {
                return true;
            }
            match recover_leases(path) {
                Ok(Some(next)) => *deadline = next,
                Ok(None) => return false,
                Err(error) => {
                    eprintln!("project lease recovery for {}: {error}", path.display());
                    *deadline = crate::unix_seconds() + 1;
                }
            }
            true
        });

        let change = match deadlines.values().min() {
            Some(deadline) => {
                let until = std::time::UNIX_EPOCH + Duration::from_secs(*deadline as u64);
                let remaining = until
                    .duration_since(std::time::SystemTime::now())
                    .unwrap_or_default();
                changes.recv_timeout(remaining)
            }
            None => changes.recv().map_err(|_| RecvTimeoutError::Disconnected),
        };
        match change {
            Ok(path) => {
                deadlines.insert(path, 0);
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
}

fn recover_leases(path: &Path) -> Result<Option<i64>, Box<dyn Error + Send + Sync>> {
    if !path.try_exists()? {
        return Ok(None);
    }
    let mut connection = open_project(path, OPEN_PROJECT)?;
    // Older schemas cannot contain leases. They migrate on demand.
    if schema_version(&connection)? != 3 {
        return Ok(None);
    }
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let db = Sqlite(&transaction);
    reap_expired(&db, crate::unix_seconds()).map_err(|error| error.body.to_string())?;
    let next = next_deadline(&db).map_err(|error| error.body.to_string())?;
    transaction.commit()?;
    Ok(next)
}

fn migrate(connection: &mut Connection) -> Result<(), Box<dyn Error + Send + Sync>> {
    if schema_version(connection)? == 3 {
        return Ok(());
    }

    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    // Re-read after obtaining the write lock in case another request migrated first.
    let version = schema_version(&transaction)?;
    match version {
        0 => transaction.execute_batch(MIGRATION_V1)?,
        1 | 2 => {}
        3 => return Ok(()),
        version => return Err(format!("unsupported schema version {version}").into()),
    }
    if version < 2 {
        transaction.execute_batch(MIGRATION_V2)?;
    }
    transaction.execute_batch(MIGRATION_V3)?;
    transaction.pragma_update(None, "user_version", 3)?;
    transaction.commit()?;
    Ok(())
}

fn schema_version(connection: &Connection) -> rusqlite::Result<u32> {
    connection.pragma_query_value(None, "user_version", |row| row.get(0))
}

struct Sqlite<'a>(&'a Connection);

impl Db for Sqlite<'_> {
    fn query(&self, sql: &str, args: &[Value]) -> Result<Vec<Value>, String> {
        let mut statement = self.0.prepare(sql).map_err(|error| error.to_string())?;
        let columns: Vec<_> = statement
            .column_names()
            .into_iter()
            .map(str::to_owned)
            .collect();
        let parameters = args.iter().map(sql_value).collect::<Result<Vec<_>, _>>()?;
        let mut cursor = statement
            .query(params_from_iter(parameters))
            .map_err(|error| error.to_string())?;
        let mut result = Vec::new();
        while let Some(row) = cursor.next().map_err(|error| error.to_string())? {
            let mut object = Map::new();
            for (index, column) in columns.iter().enumerate() {
                let value = row.get_ref(index).map_err(|error| error.to_string())?;
                let value = match value {
                    ValueRef::Null => Value::Null,
                    ValueRef::Integer(value) => Value::from(value),
                    ValueRef::Real(value) => Value::from(value),
                    ValueRef::Text(value) => {
                        Value::from(std::str::from_utf8(value).map_err(|error| error.to_string())?)
                    }
                    ValueRef::Blob(_) => return Err("unsupported SQLite blob column".to_owned()),
                };
                object.insert(column.clone(), value);
            }
            result.push(Value::Object(object));
        }
        Ok(result)
    }
}

fn sql_value(value: &Value) -> Result<SqlValue, String> {
    match value {
        Value::Null => Ok(SqlValue::Null),
        Value::Bool(value) => Ok(SqlValue::Integer(i64::from(*value))),
        Value::Number(number) if number.is_i64() => Ok(SqlValue::Integer(number.as_i64().unwrap())),
        Value::Number(number) if number.is_f64() => Ok(SqlValue::Real(number.as_f64().unwrap())),
        Value::String(value) => Ok(SqlValue::Text(value.clone())),
        _ => Err("unsupported SQLite parameter".to_owned()),
    }
}

#[cfg(test)]
mod scheduler_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn scheduler_failure_does_not_commit_a_reported_failure() {
        let directory = tempfile::tempdir().unwrap();
        let (lease_changes, receiver) = mpsc::channel();
        drop(receiver);
        let store = Store {
            directory: directory.path().canonicalize().unwrap(),
            lease_changes,
        };
        let key = "a".repeat(64);
        let req = Request {
            method: "POST".into(),
            route: "/bootstrap".into(),
            principal: key.clone(),
            operator: key.clone(),
            body: json!({"recipient":key}).to_string().into_bytes(),
            event_id: "1".repeat(64),
            now: 0,
            valid_until: i64::MAX,
        };
        assert!(store.request("scheduler", req).is_err());
        let db = Connection::open(store.path("scheduler")).unwrap();
        let grants: i64 = db
            .query_row("SELECT count(*) FROM grants", [], |r| r.get(0))
            .unwrap();
        assert_eq!(grants, 0);
    }
}
