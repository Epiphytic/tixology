//! The project DO journals only ordered archive metadata. R2 stores the
//! authenticated public output, and both writes can be replayed after restart.

use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_domain::{Db, Failure};
use tixology_ticket_archive::ci_log::{Chunk, Stream, finish_redacted, write_redacted_chunk};
use worker::Env;

use crate::archive::ci_upload_storage;

const MAX_UPLOAD_CHUNK: usize = 16 * 1024;
const MAX_UPLOAD_CHUNKS: usize = 512;

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Input {
    Append {
        run_id: String,
        generation: u32,
        position: usize,
        stream: Stream,
        data: String,
    },
    Finish {
        run_id: String,
        generation: u32,
        chunks: usize,
        complete: bool,
    },
}

impl Input {
    pub(super) fn parse(body: &[u8]) -> Result<Self, Failure> {
        if body.len() > tixology_domain::ticket_ci_receipt::MAX_LOG_UPLOAD_BODY {
            return Err(failure(413, "CI log upload body too large"));
        }
        serde_json::from_slice(body).map_err(|_| failure(400, "invalid CI log upload"))
    }

    pub(super) fn binding(&self) -> (&str, u32) {
        match self {
            Self::Append {
                run_id, generation, ..
            }
            | Self::Finish {
                run_id, generation, ..
            } => (run_id, *generation),
        }
    }
}

fn failure(status: u16, error: &'static str) -> Failure {
    Failure {
        status,
        body: json!({"error":error}),
    }
}

fn conflict() -> Failure {
    failure(409, "CI log upload conflicts with the current stream")
}

fn internal() -> Failure {
    failure(500, "CI archive state unavailable")
}

fn unavailable() -> Failure {
    failure(503, "CI archive unavailable")
}

fn query(db: &dyn Db, sql: &str, args: &[Value]) -> Result<Vec<Value>, Failure> {
    db.query(sql, args).map_err(|_| internal())
}

// These records are specific to the Worker archive adapter. The native
// domain does not initialize or write them.
const CREATE_UPLOAD: &str = "CREATE TABLE IF NOT EXISTS ci_log_upload (
    run TEXT PRIMARY KEY, key_version INTEGER NOT NULL,
    complete INTEGER, result TEXT
) STRICT";
const CREATE_CHUNKS: &str = "CREATE TABLE IF NOT EXISTS ci_log_upload_chunk (
    run TEXT NOT NULL, position INTEGER NOT NULL, fingerprint TEXT NOT NULL,
    reference TEXT, PRIMARY KEY(run, position)
) STRICT";

pub(super) struct Upload {
    pub command: Command,
    pub key_version: u32,
}

pub(super) enum Command {
    Append {
        position: usize,
        stream: Stream,
        bytes: Vec<u8>,
    },
    Finish {
        complete: bool,
        chunks: Vec<Chunk>,
    },
    Replay(Value),
}

pub(super) fn prepare(db: &dyn Db, input: Input, active_key: u32) -> Result<Upload, Failure> {
    query(db, CREATE_UPLOAD, &[])?;
    query(db, CREATE_CHUNKS, &[])?;
    let run = input.binding().0.to_owned();
    let run_args = &[json!(run)];
    let current = query(
        db,
        "SELECT key_version, complete, result FROM ci_log_upload WHERE run=?1",
        run_args,
    )?
    .pop();
    let key_version = current
        .as_ref()
        .and_then(|row| row["key_version"].as_u64())
        .unwrap_or(u64::from(active_key));
    let key_version = u32::try_from(key_version).map_err(|_| internal())?;
    let command = match input {
        Input::Append {
            position,
            stream,
            data,
            ..
        } => {
            if position >= MAX_UPLOAD_CHUNKS || data.len() > MAX_UPLOAD_CHUNK.div_ceil(3) * 4 {
                return Err(failure(400, "invalid CI log chunk size or position"));
            }
            let bytes = STANDARD
                .decode(data)
                .map_err(|_| failure(400, "invalid CI log chunk encoding"))?;
            if bytes.is_empty() || bytes.len() > MAX_UPLOAD_CHUNK {
                return Err(failure(400, "invalid CI log chunk size"));
            }
            if current
                .as_ref()
                .is_some_and(|row| !row["complete"].is_null())
            {
                return Err(conflict());
            }
            let fingerprint = format!("{}:{}", stream as u8, hex::encode(Sha256::digest(&bytes)));
            let position_args = &[json!(run), json!(position)];
            let existing = query(db, "SELECT fingerprint, reference FROM ci_log_upload_chunk WHERE run=?1 AND position=?2", position_args)?.pop();
            if let Some(existing) = existing {
                if existing["fingerprint"] != fingerprint {
                    return Err(conflict());
                }
                if !existing["reference"].is_null() {
                    return Ok(Upload {
                        key_version,
                        command: Command::Replay(json!({"next_position": position + 1})),
                    });
                }
            } else {
                let tip = query(db, "SELECT count(*) AS count, count(reference) AS stored FROM ci_log_upload_chunk WHERE run=?1", run_args)?.pop().ok_or_else(internal)?;
                if tip["count"] != position || tip["stored"] != position {
                    return Err(conflict());
                }
                query(
                    db,
                    "INSERT OR IGNORE INTO ci_log_upload(run, key_version) VALUES (?1, ?2)",
                    &[json!(run), json!(key_version)],
                )?;
                query(
                    db,
                    "INSERT INTO ci_log_upload_chunk(run, position, fingerprint) VALUES (?1, ?2, ?3)",
                    &[json!(run), json!(position), json!(fingerprint)],
                )?;
            }
            Command::Append {
                position,
                stream,
                bytes,
            }
        }
        Input::Finish {
            chunks, complete, ..
        } => {
            if chunks > MAX_UPLOAD_CHUNKS {
                return Err(failure(400, "invalid CI log chunk count"));
            }
            if let Some(current) = current
                && !current["complete"].is_null()
                && current["complete"] != i32::from(complete)
            {
                return Err(conflict());
            }
            let rows = query(
                db,
                "SELECT position, reference FROM ci_log_upload_chunk WHERE run=?1 ORDER BY position",
                run_args,
            )?;
            if rows.len() != chunks {
                return Err(conflict());
            }
            let chunks = rows
                .into_iter()
                .enumerate()
                .map(|(position, row)| {
                    if row["position"] != position {
                        return Err(conflict());
                    }
                    serde_json::from_str(row["reference"].as_str().ok_or_else(conflict)?)
                        .map_err(|_| internal())
                })
                .collect::<Result<Vec<_>, _>>()?;
            let state = query(
                db,
                "SELECT result FROM ci_log_upload WHERE run=?1",
                run_args,
            )?
            .pop();
            if let Some(text) = state.as_ref().and_then(|row| row["result"].as_str()) {
                Command::Replay(serde_json::from_str(text).map_err(|_| internal())?)
            } else {
                query(
                    db,
                    "INSERT INTO ci_log_upload(run, key_version, complete) VALUES (?1, ?2, ?3)
                    ON CONFLICT(run) DO UPDATE SET complete=excluded.complete",
                    &[json!(run), json!(key_version), json!(complete)],
                )?;
                Command::Finish { complete, chunks }
            }
        }
    };
    Ok(Upload {
        command,
        key_version,
    })
}

pub(super) enum Stored {
    Chunk { position: usize, record: Chunk },
    Finish(Value),
    Replay(Value),
}

pub(super) async fn write(
    env: &Env,
    scope: &tixology_ticket_archive::ci_log::RunScope,
    summary_limit: usize,
    upload: Upload,
) -> Result<Stored, Failure> {
    if let Command::Replay(value) = upload.command {
        return Ok(Stored::Replay(value));
    }
    let (bucket, keys) = ci_upload_storage(env, upload.key_version).ok_or_else(unavailable)?;
    let store = tixology_ticket_archive::r2::RunLogBucket::new(&bucket, scope.clone())
        .map_err(|_| unavailable())?;
    match upload.command {
        Command::Append {
            position,
            stream,
            bytes,
        } => {
            let record = write_redacted_chunk(&store, &keys, scope, position, stream, &bytes)
                .await
                .map_err(|_| unavailable())?;
            Ok(Stored::Chunk { position, record })
        }
        Command::Finish { complete, chunks } => {
            let (manifest, summary) =
                finish_redacted(&store, &keys, scope, complete, chunks, summary_limit)
                    .await
                    .map_err(|_| unavailable())?;
            Ok(Stored::Finish(json!({
                "archive": {"manifest": manifest.object.key, "sha256": hex::encode(manifest.sha256), "complete":manifest.complete},
                "archive_key_version": manifest.object.key_version,
                "error_tail": summary.lines,
                "truncated": summary.truncated
            })))
        }
        Command::Replay(_) => unreachable!(),
    }
}

pub(super) fn commit(db: &dyn Db, run: &str, stored: Stored) -> Result<Value, Failure> {
    match stored {
        Stored::Chunk { position, record } => {
            let record = serde_json::to_string(&record).map_err(|_| internal())?;
            query(
                db,
                "UPDATE ci_log_upload_chunk SET reference=?3 WHERE run=?1 AND position=?2 AND reference IS NULL",
                &[json!(run), json!(position), json!(record)],
            )?;
            Ok(json!({"next_position":position+1}))
        }
        Stored::Finish(value) => {
            query(
                db,
                "UPDATE ci_log_upload SET result=?2 WHERE run=?1 AND result IS NULL",
                &[json!(run), json!(value.to_string())],
            )?;
            Ok(value)
        }
        Stored::Replay(value) => Ok(value),
    }
}
