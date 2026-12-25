//! Dev ontology batch publication coordinator matching
//! `deploy/cloudflare/ontology_batch.py`.

use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::{
    error::{OntologyOpsError, OntologyResult},
    fs_and_proc::{
        atomic_write_private, ensure_private_dir, is_valid_git_sha, now_unix_secs,
        open_private_read, try_flock,
    },
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BatchMode {
    Tick,
    Status,
    Flush,
}

/// One writer per deployment and Git common directory. Git is the queue.
pub fn coordinate(
    directory: &Path,
    mode: BatchMode,
    now: i64,
    maximum: i64,
    mut head: impl FnMut() -> OntologyResult<String>,
    mut changes: impl FnMut(&str, &str) -> OntologyResult<(Vec<(String, i64)>, bool)>,
    mut publish: impl FnMut(&str) -> OntologyResult<Vec<Value>>,
) -> OntologyResult<Value> {
    if !(1..=86_400).contains(&maximum) {
        return Err(OntologyOpsError::new(
            "invalid_input",
            "maximum age must be 1..86400 seconds",
        ));
    }
    ensure_private_dir(directory, true)?;
    let receipt_path = directory.join("receipt.json");
    let lock_path = directory.join("writer.lock");
    let lock_opt = try_flock(&lock_path, mode == BatchMode::Status)?;
    let busy = lock_opt.is_none();
    if busy && mode == BatchMode::Flush {
        return Err(OntologyOpsError::new(
            "busy",
            "another ontology coordinator holds writer.lock",
        ));
    }

    let mut record: Map<String, Value> = match open_private_read(&receipt_path, 1024 * 1024) {
        Ok(bytes) => {
            let v: Value = serde_json::from_slice(&bytes)?;
            v.as_object().cloned().ok_or_else(|| {
                OntologyOpsError::new("invalid_receipt", "invalid coordinator receipt")
            })?
        }
        Err(err) if err.code == "not_found" => Map::new(),
        Err(err) => return Err(err),
    };

    let last = record
        .get("last_verified")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let tip = head()?;
    if !is_valid_git_sha(&tip) || last.as_deref().is_some_and(|l| !is_valid_git_sha(l)) {
        return Err(OntologyOpsError::new(
            "invalid_input",
            "expected complete Git commit IDs",
        ));
    }
    let (mut pending, boundary) = match last.as_deref() {
        Some(l) if l != tip => changes(l, &tip)?,
        _ => (Vec::new(), false),
    };
    let mut interrupted = record.get("attempt").is_some_and(|v| {
        !v.is_null() && v != &Value::Bool(false) && v != &Value::String(String::new())
    });
    let mut age = pending
        .iter()
        .map(|(_, t)| *t)
        .min()
        .map(|min_t| (now - min_t).max(0))
        .unwrap_or(0);

    let mut reason = if interrupted {
        "retry"
    } else if last.is_none() {
        "initial"
    } else if pending.is_empty() {
        "current"
    } else if boundary {
        "phase"
    } else if age >= maximum || pending.iter().any(|(_, t)| *t > now) {
        "overdue"
    } else {
        "waiting"
    };

    if busy {
        reason = "busy";
        interrupted = true;
    } else if mode != BatchMode::Status
        && (mode == BatchMode::Flush || !matches!(reason, "current" | "waiting"))
    {
        let mut attempt_rec = record.clone();
        attempt_rec.insert("attempt".into(), Value::String(tip.clone()));
        let attempt_bytes = tixology_turn_policy::python_json_dumps(&Value::Object(attempt_rec))
            .map_err(|e| OntologyOpsError::new(e.code, e.message))?;
        atomic_write_private(&receipt_path, attempt_bytes.as_bytes())?;

        let sources = publish(&tip)?;
        if head()? != tip {
            return Err(OntologyOpsError::new(
                "main_moved",
                "main moved during publication, run tick again",
            ));
        }
        record = Map::new();
        record.insert("last_verified".into(), Value::String(tip.clone()));
        record.insert("sources".into(), Value::Array(sources));
        record.insert("verified_at".into(), json!(now_unix_secs()));
        let rec_bytes = tixology_turn_policy::python_json_dumps(&Value::Object(record.clone()))
            .map_err(|e| OntologyOpsError::new(e.code, e.message))?;
        atomic_write_private(&receipt_path, rec_bytes.as_bytes())?;
        pending.clear();
        age = 0;
        interrupted = false;
        reason = "published";
    }

    let mut out = record.clone();
    out.insert("busy".into(), Value::Bool(busy));
    out.insert(
        "active".into(),
        if interrupted {
            Value::Null
        } else {
            record.get("last_verified").cloned().unwrap_or(Value::Null)
        },
    );
    out.insert("main".into(), Value::String(tip));
    out.insert(
        "pending".into(),
        Value::Array(pending.into_iter().map(|(s, _)| Value::String(s)).collect()),
    );
    out.insert("age_seconds".into(), json!(age));
    out.insert("reason".into(), Value::String(reason.to_owned()));
    out.insert("max_age_seconds".into(), json!(maximum));
    Ok(Value::Object(out))
}
