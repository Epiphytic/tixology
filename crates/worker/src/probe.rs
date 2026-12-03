use serde::Deserialize;
use worker::*;

use crate::transaction_sync;

#[derive(Deserialize)]
struct JsonProbe {
    json_value: String,
}

#[derive(Deserialize)]
struct FoundTitle {
    title: String,
}

#[derive(Deserialize)]
struct ReturnedValue {
    value: i32,
}

pub fn run(storage: &Storage, sql: &SqlStorage) -> Result<Response> {
    let rollback = transaction_sync(storage, || {
        sql.exec(
            "INSERT INTO nodes (id, path, title) VALUES \
             ('rolled-back', '/spec/rolled-back/', 'Must roll back')",
            None,
        )?;
        sql.exec(
            "INSERT INTO edges (from_id, to_id, kind) VALUES ('rolled-back', 'missing', 'references')",
            None,
        )?;
        Ok(())
    });
    if !rollback.is_err_and(|error| error.to_string().contains("FOREIGN KEY constraint failed")) {
        return Err(Error::from("SQLite did not reject the dangling edge"));
    }

    transaction_sync(storage, || {
        let matches = sql
            .exec("SELECT id FROM nodes WHERE id = 'rolled-back'", None)?
            .count();
        if matches != 0 {
            return Err(Error::from("The failed transaction left a node behind"));
        }

        sql.exec(
            "INSERT INTO node_fts (rowid, title) VALUES (-1, 'Café CSV')",
            None,
        )?;
        let titles = sql
            .exec(
                "SELECT title FROM node_fts WHERE rowid = -1 AND node_fts MATCH 'cafe'",
                None,
            )?
            .to_array::<FoundTitle>()?;
        if !matches!(titles.as_slice(), [row] if row.title == "Café CSV") {
            return Err(Error::from(
                "FTS5 unicode61 did not match the accented title",
            ));
        }
        sql.exec("DELETE FROM node_fts WHERE rowid = -1", None)?;

        sql.exec("CREATE TABLE tixology_probe (value INTEGER) STRICT", None)?;
        let invalid = sql.exec("INSERT INTO tixology_probe VALUES ('text')", None);
        if !invalid.is_err_and(|error| error.to_string().contains("cannot store TEXT")) {
            return Err(Error::from("SQLite STRICT accepted invalid column data"));
        }
        let rows = sql
            .exec(
                "INSERT INTO tixology_probe VALUES (7) RETURNING value",
                None,
            )?
            .to_array::<ReturnedValue>()?;
        if !matches!(rows.as_slice(), [ReturnedValue { value: 7 }]) {
            return Err(Error::from("SQLite RETURNING did not return the insert"));
        }
        sql.exec("DROP TABLE tixology_probe", None)?;
        Ok(())
    })?;

    let capabilities = sql
        .exec(
            "SELECT json_extract('{\"value\": \"works\"}', '$.value') AS json_value",
            None,
        )?
        .one::<JsonProbe>()?;
    if capabilities.json_value != "works" {
        return Err(Error::from("SQLite json_extract returned the wrong value"));
    }

    Response::ok("SQLite capabilities verified")
}
