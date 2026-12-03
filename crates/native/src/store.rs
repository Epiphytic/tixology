use std::{error::Error, fmt::Write, path::PathBuf, time::Duration};

use rusqlite::{
    Connection, OpenFlags, TransactionBehavior, params_from_iter,
    types::{Value as SqlValue, ValueRef},
};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use tixology::MIGRATION_V1;
use tixology_domain::{Db, Failure, MIGRATION_V2, Reply, Request, dispatch, parse_root_recipient};

#[derive(Clone)]
pub struct Store {
    directory: PathBuf,
}

impl Store {
    pub fn new(directory: PathBuf) -> Self {
        Self { directory }
    }

    pub fn request(
        &self,
        project: &str,
        mut request: Request,
    ) -> Result<Result<Reply, Failure>, Box<dyn Error + Send + Sync>> {
        let path = self.path(project);
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let mut connection = if path.try_exists()? {
            Connection::open_with_flags(path, flags)?
        } else if request.method == "POST"
            && request.route.split('?').next() == Some("/bootstrap")
            && request.principal == request.operator
        {
            if let Err(failure) = parse_root_recipient(&request.body) {
                return Ok(Err(failure));
            }
            Connection::open_with_flags(path, flags | OpenFlags::SQLITE_OPEN_CREATE)?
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
        connection.busy_timeout(Duration::from_secs(5))?;
        connection.pragma_update(None, "foreign_keys", true)?;
        migrate(&mut connection)?;

        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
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

fn migrate(connection: &mut Connection) -> Result<(), Box<dyn Error + Send + Sync>> {
    if schema_version(connection)? == 2 {
        return Ok(());
    }

    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    // Re-read after obtaining the write lock in case another request migrated first.
    match schema_version(&transaction)? {
        0 => transaction.execute_batch(MIGRATION_V1)?,
        1 => {}
        2 => return Ok(()),
        version => return Err(format!("unsupported schema version {version}").into()),
    }
    transaction.execute_batch(MIGRATION_V2)?;
    transaction.pragma_update(None, "user_version", 2)?;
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
