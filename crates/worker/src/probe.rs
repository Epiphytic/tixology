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

pub async fn archive_projection(
    storage: &Storage,
    sql: &SqlStorage,
    env: &Env,
    bucket: &Bucket,
    project: &str,
    body: &[u8],
) -> Result<Response> {
    use tixology_domain::ticket_archive_document::{
        ColdTicketDocument, projection_fixture_document, qualify_projection, qualify_recovery,
        restore_ticket_document, ticket_document_digest,
    };
    use tixology_ticket_archive::{ArchiveKeys, ArchiveRecord, r2::ArchiveBucket};

    let storage_error = |error| Error::from(format!("archive projection R2 fixture: {error:?}"));
    let mode: serde_json::Value = serde_json::from_slice(body)?;
    let additional_bucket;
    let bucket = if mode["mode"].is_string() {
        additional_bucket = env.bucket(super::archive::BUCKET)?;
        &additional_bucket
    } else {
        bucket
    };
    let original = projection_fixture_document();
    let record = ArchiveRecord::new(project, "projection-example", 3, original.as_bytes())
        .map_err(storage_error)?;
    let version = if mode["mode"] == "unkeyed" { 2 } else { 1 };
    let keys = ArchiveKeys::new(version, [31; 32], [51; 32]).map_err(storage_error)?;
    let adapter = ArchiveBucket::new(bucket, &keys);
    let verified = adapter
        .put_verified(&record, original.as_bytes())
        .await
        .map_err(storage_error)?;
    let reference = verified.reference();
    let cold = ColdTicketDocument {
        task_id: "projection-example".into(),
        node_version: 3,
        completed_at: 200,
        object_key: reference.key.clone(),
        key_version: reference.key_version,
        original_digest: ticket_document_digest(&original),
    };
    if mode["mode"] == "restore" {
        transaction_sync(storage, || {
            restore_ticket_document(&crate::Sqlite(sql), &cold, &original)
                .map_err(crate::database_error)?;
            Ok(())
        })?;
        return Response::from_json(&serde_json::json!({"restored": true}));
    }
    let fixture =
        || qualify_projection(&crate::Sqlite(sql), &original, &cold).map_err(crate::database_error);
    let rollback = transaction_sync(storage, || {
        fixture()?;
        Err::<(), _>(Error::from("archive projection rollback witness"))
    });
    if !rollback.is_err_and(|error| {
        error
            .to_string()
            .contains("archive projection rollback witness")
    }) {
        return Err(Error::from(
            "archive projection fixture did not reach rollback",
        ));
    }
    let projection = std::cell::RefCell::new(None);
    transaction_sync(storage, || {
        projection.replace(Some(fixture()?));
        Ok(())
    })?;
    if matches!(mode["mode"].as_str(), Some("keep" | "corrupt" | "unkeyed")) {
        if mode["mode"] == "corrupt" {
            bucket.put(&reference.key, vec![0u8; 80]).execute().await?;
        }
        return Response::from_json(&serde_json::json!({"original": original}));
    }
    let recovered = adapter
        .read(&record, reference)
        .await
        .map_err(storage_error)?;
    let recovered =
        std::str::from_utf8(&recovered).map_err(|_| Error::from("invalid fixture UTF-8"))?;
    let report = std::cell::RefCell::new(None);
    transaction_sync(storage, || {
        let projection = projection
            .take()
            .ok_or_else(|| Error::from("missing archive projection fixture"))?;
        let result = qualify_recovery(&crate::Sqlite(sql), projection, &cold, recovered)
            .map_err(crate::database_error)?;
        report.replace(Some(result));
        Ok(())
    })?;
    let report = report
        .into_inner()
        .ok_or_else(|| Error::from("missing archive recovery report"))?;
    Response::from_json(&report)
}
