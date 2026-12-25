//! Offline historical outbox activity review matching
//! `integrations/native-pool/historical_activity_review.py`.

use std::{collections::BTreeSet, fs, os::unix::fs::MetadataExt, path::Path};

use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde_json::{Map, Value, json};
use tixology_turn_policy::parse_unique_json;
use url::Url;

use crate::{
    error::{PoolOpsError, PoolResult},
    fs_and_proc::{
        current_uid, encode_py_canonical_json, encode_py_default_json_line,
        flock_directory_nonblocking, is_hex_lower, is_sha256_hex, lexists, now_unix_secs,
        open_existing_flock_nonblocking, open_private_read, publish_exclusive, sha256_hex,
        sqlite_ro_immutable_uri,
    },
    held_alias_policy,
};

pub const MAX_ROWS: usize = 128;
pub const MAX_DB_BYTES: usize = 16 * 1024 * 1024;
pub const ACTION_PAGE_LIMIT: usize = 100;
const HISTORICAL_ACTIONS: &[&str] = &[
    "coverage_gap",
    "git_command",
    "git_ref_update",
    "file_batch",
    "command_execution",
];

fn refuse(msg: impl Into<String>) -> PoolOpsError {
    PoolOpsError::new("refused", msg)
}

fn is_identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn keys_eq(obj: &Map<String, Value>, expected: &[&str]) -> bool {
    if obj.len() != expected.len() {
        return false;
    }
    expected.iter().all(|k| obj.contains_key(*k))
}

fn as_strict_i64(val: &Value) -> Option<i64> {
    if val.is_boolean() {
        return None;
    }
    val.as_i64()
}

fn decode_unique(raw: &str) -> PoolResult<Value> {
    let val = parse_unique_json(raw).map_err(|_| refuse("invalid JSON evidence"))?;
    check_finite(&val)?;
    Ok(val)
}

fn check_finite(val: &Value) -> PoolResult<()> {
    match val {
        Value::Number(n) => {
            if let Some(f) = n.as_f64()
                && !f.is_finite()
            {
                return Err(refuse("nonfinite JSON number"));
            }
            Ok(())
        }
        Value::Array(a) => a.iter().try_for_each(check_finite),
        Value::Object(m) => m.values().try_for_each(check_finite),
        _ => Ok(()),
    }
}

fn valid_https_origin(raw: &str) -> bool {
    let Ok(url) = Url::parse(raw) else {
        return false;
    };
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return false;
    }
    // Python urlsplit rejects any explicit path slash/query/fragment.
    let rest = raw.strip_prefix("https://").unwrap_or("");
    !rest.is_empty() && !rest.contains('/') && !rest.contains('?') && !rest.contains('#')
}

pub(crate) fn activity_events(
    raw: &str,
    run: &str,
    kind: &str,
    observed: i64,
) -> PoolResult<Vec<Value>> {
    let body = decode_unique(raw)?;
    let obj = body
        .as_object()
        .ok_or_else(|| refuse("activity body differs from its queue row"))?;
    if !keys_eq(obj, &["run_id", "events"]) || obj["run_id"].as_str() != Some(run) {
        return Err(refuse("activity body differs from its queue row"));
    }
    let events = obj["events"]
        .as_array()
        .ok_or_else(|| refuse("activity body differs from its queue row"))?;
    if events.is_empty() || events.len() > ACTION_PAGE_LIMIT {
        return Err(refuse("activity body differs from its queue row"));
    }
    for event in events {
        let ev = event
            .as_object()
            .ok_or_else(|| refuse("activity event differs from its queue row"))?;
        if !keys_eq(
            ev,
            &["event_id", "version", "type", "observed_at", "payload"],
        ) || !ev["event_id"].as_str().is_some_and(|s| is_hex_lower(s, 32))
            || as_strict_i64(&ev["version"]) != Some(1)
            || ev["type"].as_str() != Some(kind)
            || as_strict_i64(&ev["observed_at"]) != Some(observed)
            || !ev["payload"].is_object()
        {
            return Err(refuse("activity event differs from its queue row"));
        }
    }
    Ok(events.clone())
}

fn activity_event(
    raw: &str,
    run: &str,
    kind: &str,
    observed: i64,
    expected_payload: &Value,
) -> PoolResult<Value> {
    let events = activity_events(raw, run, kind, observed)?;
    if events.len() != 1 {
        return Err(refuse("activity body differs from its queue row"));
    }
    if &events[0]["payload"] != expected_payload {
        return Err(refuse("activity payload differs from its queue row"));
    }
    Ok(events.into_iter().next().unwrap())
}

fn matches_action_page(page: &Value, binding: &Value, events: &[Value]) -> bool {
    let Some(obj) = page.as_object() else {
        return false;
    };
    if obj.get("has_more").and_then(Value::as_bool) != Some(false) {
        return false;
    }
    let Some(actions) = obj.get("actions").and_then(Value::as_array) else {
        return false;
    };
    if actions.len() != events.len() || actions.is_empty() {
        return false;
    }
    for (action, event) in actions.iter().zip(events.iter()) {
        let Some(aobj) = action.as_object() else {
            return false;
        };
        if aobj.get("binding") != Some(binding)
            || aobj.contains_key("unknown")
            || !aobj
                .get("cursor")
                .and_then(Value::as_str)
                .is_some_and(|s| is_hex_lower(s, 32))
            || aobj.get("received_at").and_then(as_strict_i64).is_none()
        {
            return false;
        }
        let Some(eobj) = event.as_object() else {
            return false;
        };
        let mut projected = Map::new();
        for key in eobj.keys() {
            let Some(val) = aobj.get(key) else {
                return false;
            };
            projected.insert(key.clone(), val.clone());
        }
        if encode_py_canonical_json(&Value::Object(projected)) != encode_py_canonical_json(event) {
            return false;
        }
    }
    obj.get("next_cursor") == actions.last().and_then(|a| a.get("cursor"))
}

fn load_evidence(path: &Path, expected_sha256: &str) -> PoolResult<Value> {
    let raw = open_private_read(path, Some(0o600), true, Some(8 * 1024 * 1024))?;
    if !is_sha256_hex(expected_sha256) || sha256_hex(&raw) != expected_sha256 {
        return Err(refuse("evidence differs from its approved digest"));
    }
    let text = std::str::from_utf8(&raw).map_err(|_| refuse("invalid evidence encoding"))?;
    let evidence = decode_unique(text)?;
    let obj = evidence
        .as_object()
        .ok_or_else(|| refuse("invalid evidence envelope"))?;
    if !keys_eq(
        obj,
        &[
            "version",
            "scope",
            "as_of",
            "sequences",
            "acquisition",
            "completion",
            "action_page",
            "database_sha256",
            "source",
        ],
    ) || as_strict_i64(&obj["version"]) != Some(1)
    {
        return Err(refuse("invalid evidence envelope"));
    }
    Ok(evidence)
}

fn validate_scope(evidence: &Value, outbox_path: &Path, now_secs: i64) -> PoolResult<Value> {
    let scope = evidence["scope"]
        .as_object()
        .ok_or_else(|| refuse("invalid evidence scope"))?;
    if !keys_eq(
        scope,
        &[
            "origin",
            "signer",
            "slot",
            "project",
            "task",
            "generation",
            "run_id",
            "worktree_id",
            "host",
        ],
    ) {
        return Err(refuse("invalid evidence scope"));
    }
    let origin = scope["origin"].as_str().unwrap_or("");
    let project = scope["project"].as_str().unwrap_or("");
    let task = scope["task"].as_str().unwrap_or("");
    let signer = scope["signer"].as_str().unwrap_or("");
    let generation = scope["generation"].as_str().unwrap_or("");
    let run_id = scope["run_id"].as_str().unwrap_or("");
    let worktree_id = scope["worktree_id"].as_str().unwrap_or("");
    let host = scope["host"].as_str().unwrap_or("");
    let slot = as_strict_i64(&scope["slot"]).unwrap_or(0);
    let expected_name = format!("{worktree_id}.sqlite3");
    if !valid_https_origin(origin)
        || !is_identifier(project)
        || !is_identifier(task)
        || !is_sha256_hex(signer)
        || !is_sha256_hex(generation)
        || !is_hex_lower(run_id, 32)
        || !is_hex_lower(worktree_id, 32)
        || !matches!(host, "codex" | "claude_code")
        || slot <= 0
        || outbox_path.file_name().and_then(|n| n.to_str()) != Some(expected_name.as_str())
    {
        return Err(refuse("invalid historical scope or outbox path"));
    }

    let as_of = as_strict_i64(&evidence["as_of"])
        .ok_or_else(|| refuse("historical claim or replacement completion differs"))?;
    let claim = evidence["acquisition"]
        .as_object()
        .ok_or_else(|| refuse("historical claim or replacement completion differs"))?;
    let completion = evidence["completion"]
        .as_object()
        .ok_or_else(|| refuse("historical claim or replacement completion differs"))?;
    if !keys_eq(
        claim,
        &["task", "owner", "generation", "claim_id", "expires_at"],
    ) || !keys_eq(completion, &["task", "owner", "generation", "completed_at"])
    {
        return Err(refuse("historical claim or replacement completion differs"));
    }
    let expires_at = as_strict_i64(&claim["expires_at"])
        .ok_or_else(|| refuse("historical claim or replacement completion differs"))?;
    let completed_at = as_strict_i64(&completion["completed_at"])
        .ok_or_else(|| refuse("historical claim or replacement completion differs"))?;
    if claim["task"].as_str() != Some(task)
        || completion["task"].as_str() != Some(task)
        || claim["owner"].as_str() != Some(signer)
        || claim["generation"].as_str() != Some(generation)
        || !claim["claim_id"].as_str().is_some_and(is_sha256_hex)
        || !completion["owner"].as_str().is_some_and(is_sha256_hex)
        || !completion["generation"].as_str().is_some_and(is_sha256_hex)
        || completion["generation"].as_str() == Some(generation)
        || !(0 < expires_at
            && expires_at <= completed_at
            && completed_at <= as_of
            && as_of <= now_secs)
    {
        return Err(refuse("historical claim or replacement completion differs"));
    }

    let seqs = evidence["sequences"]
        .as_array()
        .ok_or_else(|| refuse("invalid approved stale row sequences"))?;
    if seqs.is_empty() || seqs.len() > MAX_ROWS {
        return Err(refuse("invalid approved stale row sequences"));
    }
    let mut parsed_seqs = Vec::with_capacity(seqs.len());
    for s in seqs {
        let v = as_strict_i64(s).ok_or_else(|| refuse("invalid approved stale row sequences"))?;
        if v <= 0 {
            return Err(refuse("invalid approved stale row sequences"));
        }
        parsed_seqs.push(v);
    }
    let mut dedup = parsed_seqs.clone();
    dedup.sort_unstable();
    dedup.dedup();
    if dedup != parsed_seqs {
        return Err(refuse("invalid approved stale row sequences"));
    }
    Ok(evidence["scope"].clone())
}

fn no_sidecars(path: &Path) -> PoolResult<()> {
    for suffix in ["-wal", "-shm", "-journal"] {
        let sidecar = format!("{}{suffix}", path.display());
        if lexists(Path::new(&sidecar)) {
            return Err(refuse("outbox has SQLite sidecars"));
        }
    }
    Ok(())
}

type RunRow = (String, String, String, String, String, i64, Option<String>);

fn review_rows(db: &Connection, evidence: &Value, scope: &Value) -> PoolResult<Vec<Value>> {
    db.execute_batch("PRAGMA trusted_schema = OFF; BEGIN;")?;
    let mut stmt = db.prepare(
        "SELECT name, type FROM sqlite_schema WHERE name IN ('queue', 'runs', 'overflow')",
    )?;
    let objects: BTreeSet<(String, String)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    let expected_objs: BTreeSet<(String, String)> = ["queue", "runs", "overflow"]
        .into_iter()
        .map(|n| (n.to_owned(), "table".to_owned()))
        .collect();
    if objects != expected_objs {
        return Err(refuse("outbox source tables are missing"));
    }
    let check: String = db.query_row("PRAGMA quick_check(1)", [], |r| r.get(0))?;
    if check != "ok" {
        return Err(refuse("outbox integrity check failed"));
    }
    let has_overflow: Option<i64> = db
        .query_row("SELECT 1 FROM overflow LIMIT 1", [], |r| r.get(0))
        .optional()?;
    if has_overflow.is_some() {
        return Err(refuse("outbox has an overflow record"));
    }
    let as_of = as_strict_i64(&evidence["as_of"]).unwrap();
    let has_newer: Option<i64> = db
        .query_row(
            "SELECT 1 FROM queue WHERE observed_at > ?1 LIMIT 1",
            [as_of],
            |r| r.get(0),
        )
        .optional()?;
    if has_newer.is_some() {
        return Err(refuse(
            "outbox contains activity newer than the approved cutoff",
        ));
    }

    let run = scope["run_id"].as_str().unwrap();
    let mut non_stmt = db.prepare(
        "SELECT sequence, run FROM queue WHERE delivery IS NOT 'accepted' ORDER BY sequence LIMIT ?1",
    )?;
    let nonaccepted: Vec<(i64, String)> = non_stmt
        .query_map([(MAX_ROWS + 1) as i64], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    let expected_seqs: Vec<i64> = evidence["sequences"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| as_strict_i64(v).unwrap())
        .collect();
    let actual_seqs: Vec<i64> = nonaccepted.iter().map(|(s, _)| *s).collect();
    if actual_seqs != expected_seqs || nonaccepted.iter().any(|(_, r)| r != run) {
        return Err(refuse("outbox has different nonaccepted rows"));
    }

    let mut run_stmt = db.prepare(
        "SELECT origin, signer, project, task, outcome, last_seen, registration_error FROM runs WHERE id = ?1 LIMIT 2",
    )?;
    let run_rows: Vec<RunRow> = run_stmt
        .query_map([run], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
            ))
        })?
        .collect::<Result<_, _>>()?;
    if run_rows.len() != 1 {
        return Err(refuse("outbox run is missing or ambiguous"));
    }
    let (r_origin, r_signer, r_project, r_task, r_outcome, last_seen, reg_err) = &run_rows[0];
    if r_origin != scope["origin"].as_str().unwrap()
        || r_signer != scope["signer"].as_str().unwrap()
        || r_project != scope["project"].as_str().unwrap()
        || r_task != scope["task"].as_str().unwrap()
        || !matches!(
            r_outcome.as_str(),
            "success" | "failure" | "interrupted" | "unknown"
        )
        || reg_err.is_some()
    {
        return Err(refuse("outbox run differs from scope"));
    }

    let limit = (MAX_ROWS + ACTION_PAGE_LIMIT + 2) as i64;
    let mut hist_stmt = db.prepare(
        "SELECT sequence, kind, body, observed_at, delivery, reason FROM queue WHERE run = ?1 ORDER BY sequence LIMIT ?2",
    )?;
    let history: Vec<(i64, String, String, i64, String, Option<String>)> = hist_stmt
        .query_map(rusqlite::params![run, limit], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
            ))
        })?
        .collect::<Result<_, _>>()?;
    if history.len() < 3 || history.len() > MAX_ROWS + ACTION_PAGE_LIMIT + 1 {
        return Err(refuse("outbox run history is incomplete or exceeds limits"));
    }

    let registration = &history[0];
    let start = &history[1];
    let tail = &history[2..];

    let mut binding_obj = Map::new();
    for key in [
        "project",
        "task",
        "generation",
        "run_id",
        "worktree_id",
        "host",
    ] {
        binding_obj.insert(key.to_owned(), scope[key].clone());
    }
    let local_binding = decode_unique(&registration.2)?;
    if let Some(parent_val) = local_binding.as_object().and_then(|o| o.get("parent_run")) {
        let parent = parent_val
            .as_str()
            .ok_or_else(|| refuse("invalid parent run"))?;
        if !is_hex_lower(parent, 32) || parent == run {
            return Err(refuse("invalid parent run"));
        }
        binding_obj.insert("parent_run".to_owned(), json!(parent));
    }
    if registration.1 != "registration"
        || local_binding != Value::Object(binding_obj.clone())
        || start.1 != "run_start"
        || registration.4 != "accepted"
        || registration.5.is_some()
        || start.4 != "accepted"
        || start.5.is_some()
        || registration.3 <= 0
        || registration.3 > start.3
    {
        return Err(refuse("accepted registration or run start differs"));
    }
    let mut accepted = vec![activity_event(
        &start.2,
        run,
        "run_start",
        start.3,
        &json!({}),
    )?];

    let last_tail = tail
        .last()
        .ok_or_else(|| refuse("outbox does not end at the approved stale run end"))?;
    if last_tail.1 != "run_end"
        || last_tail.3 != *last_seen
        || last_tail.4 != "undelivered"
        || last_tail.5.as_deref() != Some("action_stale_claim")
    {
        return Err(refuse("outbox does not end at the approved stale run end"));
    }

    let mut rows = Vec::new();
    let mut prior = start.3;
    let mut stale_ids = BTreeSet::new();
    for (sequence, kind, raw, observed, delivery, reason) in tail {
        let is_last = *sequence == last_tail.0;
        if !(HISTORICAL_ACTIONS.contains(&kind.as_str()) || (kind == "run_end" && is_last)) {
            return Err(refuse("unexpected activity kind"));
        }
        if *observed < prior || *observed > as_of {
            return Err(refuse(
                "activity timestamps are outside the reviewed window",
            ));
        }
        prior = *observed;
        let events = activity_events(raw, run, kind, *observed)?;
        if delivery == "accepted" && reason.is_none() {
            if !rows.is_empty() {
                return Err(refuse("accepted activity follows the stale tail"));
            }
            accepted.extend(events);
            continue;
        }
        if delivery != "undelivered"
            || reason.as_deref() != Some("action_stale_claim")
            || !matches!(kind.as_str(), "git_command" | "run_end")
        {
            return Err(refuse("activity is not an approved stale terminal kind"));
        }
        if kind == "run_end" {
            activity_event(raw, run, kind, *observed, &json!({"outcome": r_outcome}))?;
        }
        let mut ids = Vec::with_capacity(events.len());
        let mut local_set = BTreeSet::new();
        for ev in &events {
            let id = ev["event_id"].as_str().unwrap().to_owned();
            if !local_set.insert(id.clone()) || !stale_ids.insert(id.clone()) {
                return Err(refuse("duplicate stale event ID"));
            }
            ids.push(id);
        }
        let row_digest = sha256_hex(&encode_py_default_json_line(&json!([
            sequence, run, kind, raw, observed, delivery, reason
        ])));
        rows.push(json!({
            "sequence": sequence,
            "kind": kind,
            "event_ids": ids,
            "observed_at": observed,
            "sha256": row_digest,
        }));
    }

    let mut accepted_ids = BTreeSet::new();
    for ev in &accepted {
        let id = ev["event_id"].as_str().unwrap().to_owned();
        if !accepted_ids.insert(id) {
            return Err(refuse("accepted history overlaps the stale tail"));
        }
    }
    if accepted.len() > ACTION_PAGE_LIMIT || accepted_ids.intersection(&stale_ids).next().is_some()
    {
        return Err(refuse("accepted history overlaps the stale tail"));
    }

    let page = &evidence["action_page"];
    let mut reporter_binding = binding_obj;
    reporter_binding.insert("reporter".to_owned(), scope["signer"].clone());
    if !matches_action_page(page, &Value::Object(reporter_binding), &accepted) {
        return Err(refuse(
            "authenticated action history differs from the accepted local history",
        ));
    }
    let actions = page["actions"].as_array().unwrap();
    for pair in actions.windows(2) {
        if as_strict_i64(&pair[0]["received_at"]).unwrap()
            > as_strict_i64(&pair[1]["received_at"]).unwrap()
        {
            return Err(refuse(
                "authenticated action history differs from the accepted local history",
            ));
        }
    }
    let first_rx = as_strict_i64(&actions[0]["received_at"]).unwrap();
    let last_rx = as_strict_i64(&actions.last().unwrap()["received_at"]).unwrap();
    let expires_at = as_strict_i64(&evidence["acquisition"]["expires_at"]).unwrap();
    let completed_at = as_strict_i64(&evidence["completion"]["completed_at"]).unwrap();
    if first_rx >= expires_at || last_rx > completed_at {
        return Err(refuse(
            "authenticated action history differs from the accepted local history",
        ));
    }
    Ok(rows)
}

/// Review pinned historical outbox evidence offline and publish a private 0600
/// non-delivery proof without modifying the outbox or creating missing locks.
pub fn review(
    pool: &Path,
    outbox: &Path,
    evidence_path: &Path,
    evidence_sha256: &str,
    output: &Path,
) -> PoolResult<String> {
    let evidence = load_evidence(evidence_path, evidence_sha256)?;
    let expected_source = json!({
        "pool": pool.to_string_lossy(),
        "outbox": outbox.to_string_lossy(),
    });
    if evidence["source"] != expected_source {
        return Err(refuse("source paths differ from the approved snapshot"));
    }
    let now_secs = now_unix_secs() as i64;
    let scope = validate_scope(&evidence, outbox, now_secs)?;
    let slot_name = format!("slot-{}", as_strict_i64(&scope["slot"]).unwrap());
    let slot = held_alias_policy::slot_for(pool, &slot_name)?;

    let out_parent = output
        .parent()
        .ok_or_else(|| refuse("proof output directory must be canonical and private"))?;
    if !out_parent.is_absolute() || out_parent.canonicalize().ok().as_deref() != Some(out_parent) {
        return Err(refuse(
            "proof output directory must be canonical and private",
        ));
    }
    let p_meta = fs::symlink_metadata(out_parent)?;
    if p_meta.uid() != current_uid() || p_meta.mode() & 0o077 != 0 {
        return Err(refuse(
            "proof output directory must be canonical and private",
        ));
    }

    let _op_lock = flock_directory_nonblocking(&slot)?;
    let _guardian_lock = open_existing_flock_nonblocking(&pool.join("guardian.lock"))?;
    let _launch_lock = open_existing_flock_nonblocking(&slot.join("launch.lock"))?;
    let _outbox_lock = open_existing_flock_nonblocking(&outbox.with_extension("lock"))?;

    no_sidecars(outbox)?;
    let before_meta = fs::symlink_metadata(outbox)?;
    if !before_meta.file_type().is_file() {
        return Err(refuse("outbox must be a regular file"));
    }
    let db_bytes = open_private_read(outbox, Some(0o600), true, Some(MAX_DB_BYTES))?;
    let database_hash = sha256_hex(&db_bytes);
    if evidence["database_sha256"].as_str() != Some(database_hash.as_str()) {
        return Err(refuse("outbox differs from approved snapshot"));
    }

    let uri = sqlite_ro_immutable_uri(outbox)?;
    let conn = Connection::open_with_flags(
        &uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )?;
    let rows = review_rows(&conn, &evidence, &scope)?;
    drop(conn);

    no_sidecars(outbox)?;
    let after_meta = fs::symlink_metadata(outbox)?;
    let after_bytes = open_private_read(outbox, Some(0o600), true, Some(MAX_DB_BYTES))?;
    if sha256_hex(&after_bytes) != database_hash
        || before_meta.dev() != after_meta.dev()
        || before_meta.ino() != after_meta.ino()
    {
        return Err(refuse("outbox changed during review"));
    }
    if load_evidence(evidence_path, evidence_sha256)? != evidence {
        return Err(refuse("evidence changed during review"));
    }

    let proof_value = json!({
        "version": 1,
        "disposition": "historical_non_delivery",
        "scope": scope,
        "as_of": evidence["as_of"],
        "acquisition": evidence["acquisition"],
        "completion": evidence["completion"],
        "rows": rows,
        "evidence_sha256": evidence_sha256,
        "database_sha256": database_hash,
    });
    let proof_bytes = encode_py_default_json_line(&proof_value);
    publish_exclusive(output, &proof_bytes, 0o600)?;
    Ok(sha256_hex(&proof_bytes))
}
