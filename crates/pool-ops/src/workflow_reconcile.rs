//! Frozen recovery-inventory workflow reconciliation with a private `0600`
//! SQLite ledger matching `deploy/workflow-reconcile.py` verbatim.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

use rusqlite::{Connection, params};
use serde_json::{Map, Value, json};

use crate::{
    error::{PoolOpsError, PoolResult},
    fs_and_proc::{current_uid, is_sha256_hex, sha256_hex},
};

pub const MAX_BYTES: usize = 1_048_576;
pub const MAX_ITEMS: usize = 4096;
pub const MAX_PAGE: usize = 32;

fn is_valid_id(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=128).contains(&b.len())
        && b[0].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(*c, b'_' | b'.' | b'-'))
}

pub fn check_inventory(items: &[Value], allow_unbound: bool) -> PoolResult<()> {
    if items.is_empty() || items.len() > MAX_ITEMS {
        return Err(PoolOpsError::new(
            "invalid_input",
            format!("inventory must contain between 1 and {MAX_ITEMS} items"),
        ));
    }
    let mut seen = BTreeSet::new();
    let required: BTreeSet<&str> = ["task", "revision", "workflow_digest", "state"]
        .into_iter()
        .collect();
    let allowed: BTreeSet<&str> = [
        "task",
        "revision",
        "workflow_digest",
        "state",
        "required_event",
        "sequence",
    ]
    .into_iter()
    .collect();
    for rec in items {
        let obj = rec
            .as_object()
            .ok_or_else(|| PoolOpsError::new("invalid_input", "inventory record must be object"))?;
        let task = obj
            .get("task")
            .and_then(Value::as_str)
            .filter(|s| is_valid_id(s))
            .ok_or_else(|| PoolOpsError::new("invalid_input", "invalid inventory task"))?;
        if !seen.insert(task) {
            return Err(PoolOpsError::new(
                "invalid_input",
                "duplicated inventory task",
            ));
        }
        if allow_unbound && obj.len() == 1 {
            continue;
        }
        let keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
        if !required.is_subset(&keys) || !keys.is_subset(&allowed) {
            return Err(PoolOpsError::new(
                "invalid_input",
                "invalid inventory evidence keys",
            ));
        }
        if obj["revision"].as_i64().is_none_or(|v| v <= 0)
            || obj["state"]
                .as_str()
                .is_none_or(|s| s.is_empty() || s.len() > 512)
            || !obj["workflow_digest"].as_str().is_some_and(is_sha256_hex)
        {
            return Err(PoolOpsError::new(
                "invalid_input",
                "invalid inventory evidence",
            ));
        }
        if let Some(ev) = obj.get("required_event")
            && !ev.as_str().is_some_and(is_sha256_hex)
        {
            return Err(PoolOpsError::new("invalid_input", "invalid required_event"));
        }
        if let Some(seq) = obj.get("sequence")
            && seq.as_i64().is_none_or(|v| v <= 0)
        {
            return Err(PoolOpsError::new("invalid_input", "invalid sequence"));
        }
    }
    Ok(())
}

pub fn frozen_manifest(
    raw: &[u8],
    inventory_id: &str,
    raw_digest: &str,
    evidence: &[Value],
) -> PoolResult<Vec<Value>> {
    if !is_valid_id(inventory_id) || !is_sha256_hex(raw_digest) {
        return Err(PoolOpsError::new(
            "invalid_input",
            "invalid frozen inventory identity or checksum",
        ));
    }
    if sha256_hex(raw) != raw_digest {
        return Err(PoolOpsError::new(
            "digest_mismatch",
            "frozen inventory checksum differs",
        ));
    }
    let source: Vec<Value> = serde_json::from_slice(raw)?;
    let mut rows = Vec::with_capacity(source.len());
    for entry in &source {
        let id = entry
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| PoolOpsError::new("invalid_input", "invalid frozen inventory row"))?;
        rows.push(json!({ "task": id }));
    }
    check_inventory(&rows, true)?;
    if !evidence.is_empty() {
        check_inventory(evidence, false)?;
    }
    let by_task: BTreeMap<String, Value> = evidence
        .iter()
        .map(|e| (e["task"].as_str().unwrap_or("").to_owned(), e.clone()))
        .collect();
    let row_ids: BTreeSet<&str> = rows.iter().filter_map(|r| r["task"].as_str()).collect();
    if by_task.keys().any(|k| !row_ids.contains(k.as_str())) {
        return Err(PoolOpsError::new(
            "invalid_input",
            "evidence contains a task outside the inventory",
        ));
    }
    Ok(rows
        .into_iter()
        .map(|r| {
            let k = r["task"].as_str().unwrap_or("");
            by_task.get(k).cloned().unwrap_or(r)
        })
        .collect())
}

pub fn classify(record: &Value, view: Option<&Value>) -> PoolResult<Value> {
    let task = record["task"].as_str().unwrap_or("");
    let mut expected = Map::new();
    if let Some(obj) = record.as_object() {
        for (k, v) in obj {
            if k != "task" {
                expected.insert(k.clone(), v.clone());
            }
        }
    }
    let mut result = Map::new();
    result.insert("task".into(), Value::String(task.to_owned()));
    result.insert("expected".into(), Value::Object(expected));

    let Some(view) = view else {
        result.insert("status".into(), Value::String("skipped_unavailable".into()));
        return Ok(Value::Object(result));
    };
    let pin = match view.get("workflow") {
        None | Some(Value::Null) => {
            result.insert("status".into(), Value::String("skipped_unpinned".into()));
            return Ok(Value::Object(result));
        }
        Some(p) if p.is_object() => p,
        _ => return Err(PoolOpsError::new("invalid_input", "invalid workflow pin")),
    };
    let receipts = view
        .get("receipts")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut scope = Map::new();
    scope.insert(
        "revision".into(),
        view.get("work_revision").cloned().unwrap_or(Value::Null),
    );
    scope.insert(
        "workflow_digest".into(),
        pin.get("digest").cloned().unwrap_or(Value::Null),
    );
    scope.insert(
        "state".into(),
        pin.get("state").cloned().unwrap_or(Value::Null),
    );
    if let Some(max_seq) = receipts
        .iter()
        .filter_map(|r| r.get("sequence").and_then(Value::as_i64))
        .max()
    {
        scope.insert("sequence".into(), json!(max_seq));
    }
    result.insert("observed".into(), Value::Object(scope.clone()));
    if record.get("revision").is_none() {
        result.insert(
            "status".into(),
            Value::String("skipped_missing_frozen_scope".into()),
        );
        return Ok(Value::Object(result));
    }
    let mut stale = false;
    for (k, v) in &scope {
        if let Some(exp) = record.get(k)
            && exp != v
        {
            stale = true;
            break;
        }
    }
    if record.get("sequence").is_some() && !scope.contains_key("sequence") {
        stale = true;
    }
    if stale {
        result.insert("status".into(), Value::String("stale".into()));
        return Ok(Value::Object(result));
    }
    let req_event = record.get("required_event").and_then(Value::as_str);
    for receipt in &receipts {
        if let Some(ev) = req_event
            && receipt.get("event_id").and_then(Value::as_str) == Some(ev)
            && receipt.get("to_state") == scope.get("state")
            && receipt.get("work_revision") == scope.get("revision")
            && receipt.get("workflow_digest") == scope.get("workflow_digest")
            && (record.get("sequence").is_none()
                || receipt.get("sequence") == record.get("sequence"))
        {
            result.insert("status".into(), Value::String("preview_match".into()));
            result.insert("evidence_event".into(), Value::String(ev.to_owned()));
            return Ok(Value::Object(result));
        }
    }
    result.insert(
        "status".into(),
        Value::String("investigate_missing_evidence".into()),
    );
    Ok(Value::Object(result))
}

pub fn open_ledger(path: &Path) -> PoolResult<Connection> {
    if !path.exists() {
        let mut opts = OpenOptions::new();
        opts.write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        drop(opts.open(path)?);
    } else {
        let meta = fs::symlink_metadata(path)?;
        if !meta.file_type().is_file() || meta.uid() != current_uid() || meta.mode() & 0o077 != 0 {
            return Err(PoolOpsError::new(
                "insecure_path",
                "ledger must be a private regular file",
            ));
        }
    }
    let conn = Connection::open(path)?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    Ok(conn)
}

/// Resumable paged scan using the exact `cursor` + `observations` SQLite schema
/// shared with `deploy/workflow-reconcile.py`.
#[allow(clippy::too_many_arguments)]
pub fn scan(
    ledger_path: &Path,
    origin: &str,
    project: &str,
    inventory_id: &str,
    items: &[Value],
    limit: usize,
    signer_scope: Option<&str>,
    raw_digest: Option<&str>,
    mut read_fn: impl FnMut(&str) -> PoolResult<Option<Value>>,
) -> PoolResult<Value> {
    check_inventory(items, raw_digest.is_some())?;
    if !(1..=MAX_PAGE).contains(&limit) {
        return Err(PoolOpsError::new(
            "invalid_input",
            format!("page size must be 1 to {MAX_PAGE}"),
        ));
    }
    let items_val = Value::Array(items.to_vec());
    let digest =
        sha256_hex(tixology_turn_policy::python_json_compact_ascii(&items_val)?.as_bytes());
    let scope_val = json!([
        origin,
        project,
        signer_scope,
        inventory_id,
        raw_digest,
        digest,
    ]);
    let scope = sha256_hex(tixology_turn_policy::python_json_compact_ascii(&scope_val)?.as_bytes());

    let mut conn = open_ledger(ledger_path)?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS cursor (
            id INTEGER PRIMARY KEY CHECK (id = 1), scope TEXT NOT NULL, generation INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS observations (task TEXT PRIMARY KEY, result TEXT NOT NULL);",
    )?;
    conn.execute(
        "INSERT INTO cursor VALUES (1, ?1, 0) ON CONFLICT DO NOTHING",
        params![scope],
    )?;
    let (saved_scope, mut generation): (String, i64) = conn.query_row(
        "SELECT scope, generation FROM cursor WHERE id = 1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    if saved_scope != scope || !(0..i64::MAX - MAX_PAGE as i64).contains(&generation) {
        return Err(PoolOpsError::new(
            "invalid_input",
            "ledger is bound to a different inventory or scope",
        ));
    }
    let mut position = (generation as usize) % items.len();
    let count = limit.min(items.len() - position);
    let mut observations = Vec::with_capacity(count);
    let mut changed = 0usize;

    for _ in 0..count {
        let item = &items[position];
        let task = item["task"].as_str().unwrap_or("");
        let view = read_fn(task)?;
        let res = classify(item, view.as_ref())?;
        let encoded = tixology_turn_policy::python_json_compact_ascii(&res)?;
        let tx = conn.transaction()?;
        let adv = tx.execute(
            "UPDATE cursor SET generation = generation + 1 WHERE id = 1 AND generation = ?1",
            params![generation],
        )?;
        if adv != 1 {
            return Err(PoolOpsError::new(
                "busy",
                "another reconciliation scan advanced the cursor",
            ));
        }
        changed += tx.execute(
            "INSERT INTO observations VALUES (?1, ?2)
             ON CONFLICT(task) DO UPDATE SET result = excluded.result
             WHERE observations.result <> excluded.result",
            params![task, encoded],
        )?;
        tx.commit()?;
        observations.push(res);
        position = (position + 1) % items.len();
        generation += 1;
    }

    Ok(json!({
        "mode": "preview",
        "inventory_id": inventory_id,
        "inventory_sha256": digest,
        "source_sha256": raw_digest,
        "cursor": position,
        "changed": changed,
        "observations": observations,
    }))
}
