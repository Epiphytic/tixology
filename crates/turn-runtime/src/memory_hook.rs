//! Optional project memory delivery hook matching `memory_hook.py` and `memory_delivery.py`.
//!
//! Uses the shared private SQLite `DeliveryLedger` (`ledger.sqlite3`) so
//! already-delivered memories are deduplicated across tool calls and
//! interoperate with the Python hook. Never turns an optional memory failure
//! into a tool failure; emits `{}` on error or disabled sessions.

use std::{
    collections::{BTreeSet, HashMap},
    fs,
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tixology_config_core::HarnessMapping;
use tixology_turn_policy::{
    AccessKind, execution_brief::is_lower_hex_64, parse_unique_json, python_json_compact_ascii,
};
use uuid::Uuid;

use crate::{
    HookResult, RuntimeResult, TurnRuntimeError,
    assignment::{
        ACTIVATION_ENV, SESSION_CAPABILITY_ENV, delivery_proof, load_activation,
        logical_session_selector, signed_read, validate_local, verify_current,
    },
    binding::recovery_deadline,
    fs_private::{ensure_private_dir, touch_private},
    ledger::{PolicyCheckParams, PolicyLedger, native_footprint, signed_policy_check},
};

pub const MAX_MEMORY_INPUT: usize = 2 * 1024 * 1024;
pub const MAX_MEMORY_PATHS: usize = 32;
pub const MAX_STREAMS: usize = 16;
pub const MAX_PAGES: usize = 3;
pub const PAGE_SIZE: usize = 16;
pub const BUDGET_MS: u64 = 3000;
pub const POLL_SECONDS: f64 = 5.0;
pub const MAX_EVIDENCE: usize = 4;
pub const MAX_EVIDENCE_BYTES: usize = 256;
pub const MAX_CONTEXT_BYTES: usize = 24 * 1024;
const MIN_DELIVERY_SECS: f64 = 0.25;
const ACCESS_SECONDS: f64 = 5.0;
const RETRY_SECONDS: f64 = 5.0;
const MAX_ATTEMPTS: i64 = 3;
const HOOKS: &[&str] = &[
    "SessionStart",
    "PreToolUse",
    "PostToolUse",
    "UserPromptSubmit",
];
const REASONS: &[&str] = &["critical", "brand_new", "explicit_new", "score_threshold"];

pub(crate) fn notification_key(parts: &Value) -> String {
    let encoded = python_json_compact_ascii(parts).unwrap_or_default();
    hex::encode(Sha256::digest(encoded.as_bytes()))
}

pub(crate) fn notification_state_dir(env_map: &HashMap<String, String>) -> Option<PathBuf> {
    let base = env_map
        .get("XDG_STATE_HOME")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            env_map
                .get("HOME")
                .map(|h| PathBuf::from(h).join(".local/state"))
        })?;
    let dir = base.join("tixology").join("notification-delivery");
    if dir.is_absolute() { Some(dir) } else { None }
}

/// Shared SQLite delivery ledger matching `notification_delivery.py`.
pub(crate) struct DeliveryLedger {
    conn: Connection,
    max_pages: i64,
}

const MAX_LEDGER_DB_BYTES: i64 = 16 * 1024 * 1024;
const RETIREMENT_RESERVE_PAGES: i64 = 4;
pub(crate) const COMMIT_FEED_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS commits (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT, scope TEXT NOT NULL, oid TEXT NOT NULL,
    origin TEXT NOT NULL, proof TEXT NOT NULL, created INTEGER NOT NULL,
    UNIQUE(scope, oid, origin)
);
CREATE TABLE IF NOT EXISTS commit_paths (
    sequence INTEGER NOT NULL REFERENCES commits(sequence) ON DELETE CASCADE,
    path TEXT NOT NULL, PRIMARY KEY(path, sequence)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS commit_paths_sequence ON commit_paths(sequence);
CREATE TABLE IF NOT EXISTS commit_sessions (
    namespace TEXT NOT NULL, host_session TEXT NOT NULL, proof_session TEXT NOT NULL,
    PRIMARY KEY(namespace, host_session), UNIQUE(namespace, proof_session)
) WITHOUT ROWID;
";

pub(crate) fn open_commit_feed(state_dir: &Path) -> RuntimeResult<Connection> {
    if !state_dir.exists() {
        fs::create_dir_all(state_dir)?;
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(state_dir, fs::Permissions::from_mode(0o700))?;
    }
    ensure_private_dir(state_dir)?;
    let feed_path = state_dir.join("commit-feed.sqlite3");
    touch_private(&feed_path)?;
    let conn = Connection::open(&feed_path)?;
    conn.busy_timeout(Duration::from_millis(200))?;
    conn.execute_batch(COMMIT_FEED_SCHEMA)?;
    Ok(conn)
}

fn canonical_existing_ancestor(path: &Path) -> Option<PathBuf> {
    let mut cur = path;
    loop {
        if let Ok(c) = fs::canonicalize(cur) {
            return Some(c);
        }
        cur = cur.parent()?;
    }
}

fn ensure_outside_git(directory: &Path, workspace: Option<&Path>) -> RuntimeResult<()> {
    let dir_canon = canonical_existing_ancestor(directory).ok_or_else(|| {
        TurnRuntimeError::new("invalid_state_dir", "notification state directory invalid")
    })?;
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .and_then(|h| fs::canonicalize(h).ok());
    let ws_canon = workspace.and_then(|w| fs::canonicalize(w).ok());
    for ancestor in dir_canon.ancestors() {
        let is_home = home.as_deref() == Some(ancestor);
        if ancestor.join(".git").exists() && (!is_home || ws_canon.as_deref() == home.as_deref()) {
            return Err(TurnRuntimeError::new(
                "notification_in_git",
                "notification state must be outside Git",
            ));
        }
    }
    if let Some(ref h) = home
        && dir_canon.starts_with(h.join(".git"))
    {
        return Err(TurnRuntimeError::new(
            "notification_in_git",
            "notification state must be outside Git",
        ));
    }
    if let Some(ref ws) = ws_canon
        && let Ok(common_raw) = crate::ledger::git_bytes(
            ws,
            &["rev-parse", "--path-format=absolute", "--git-common-dir"],
        )
        && let Ok(common) =
            fs::canonicalize(String::from_utf8_lossy(&common_raw).trim_end_matches('\n'))
        && dir_canon.starts_with(&common)
    {
        return Err(TurnRuntimeError::new(
            "notification_in_git",
            "notification state must be outside Git",
        ));
    }
    Ok(())
}

impl DeliveryLedger {
    pub(crate) fn open_for_workspace(
        state_dir: &Path,
        workspace: Option<&Path>,
    ) -> RuntimeResult<Self> {
        if !state_dir.is_absolute() {
            return Err(TurnRuntimeError::new(
                "invalid_state_dir",
                "notification state requires a private absolute directory",
            ));
        }
        if state_dir
            .symlink_metadata()
            .is_ok_and(|m| m.file_type().is_symlink())
        {
            return Err(TurnRuntimeError::new(
                "unsafe_state_dir",
                "notification state requires a private absolute directory",
            ));
        }
        // Check outside-Git BEFORE creating any directories!
        ensure_outside_git(state_dir, workspace)?;
        if !state_dir.exists() {
            fs::create_dir_all(state_dir)?;
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(state_dir, fs::Permissions::from_mode(0o700))?;
        }
        ensure_private_dir(state_dir)?;
        let path = state_dir.join("ledger.sqlite3");
        touch_private(&path)?;
        let conn = Connection::open(&path)?;
        conn.busy_timeout(Duration::from_millis(250))?;
        let page_size: i64 = conn.query_row("PRAGMA page_size", [], |r| r.get(0))?;
        let max_pages = (MAX_LEDGER_DB_BYTES / page_size.max(512)).max(1);
        conn.execute_batch(&format!(
            "PRAGMA synchronous = FULL;
             PRAGMA max_page_count = {max_pages};
             CREATE TABLE IF NOT EXISTS notification_origins (
                 change_id TEXT PRIMARY KEY, attribution TEXT
             ) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS notification_deliveries (
                 audience_id TEXT NOT NULL, change_id TEXT NOT NULL, token TEXT NOT NULL UNIQUE,
                 state TEXT NOT NULL CHECK (state IN ('checking', 'retry', 'offered', 'delivered')),
                 attempts INTEGER NOT NULL, next_at REAL NOT NULL,
                 PRIMARY KEY (audience_id, change_id)
             ) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS notification_cursors (
                 audience_id TEXT NOT NULL, stream_id TEXT NOT NULL, position INTEGER NOT NULL,
                 PRIMARY KEY (audience_id, stream_id)
             ) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS notification_observations (
                 audience_id TEXT NOT NULL, change_id TEXT NOT NULL,
                 PRIMARY KEY (audience_id, change_id)
             ) WITHOUT ROWID;
             CREATE INDEX IF NOT EXISTS notification_observation_change
                 ON notification_observations(change_id, audience_id);
             CREATE TABLE IF NOT EXISTS notification_retired (
                 audience_id TEXT PRIMARY KEY
             ) WITHOUT ROWID;"
        ))?;
        Ok(Self { conn, max_pages })
    }

    fn used_pages(&self) -> RuntimeResult<i64> {
        let count: i64 = self.conn.query_row("PRAGMA page_count", [], |r| r.get(0))?;
        let free: i64 = self
            .conn
            .query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
        Ok(count.saturating_sub(free))
    }

    fn commit_within_reserve(&self, before: i64) -> RuntimeResult<()> {
        let after = self.used_pages()?;
        if after > before && after > self.max_pages.saturating_sub(RETIREMENT_RESERVE_PAGES) {
            let _ = self.conn.execute_batch("ROLLBACK;");
            return Err(TurnRuntimeError::new(
                "ledger_full",
                "notification ledger full; retire an ended audience",
            ));
        }
        self.conn.execute_batch("COMMIT;")?;
        Ok(())
    }

    fn now_secs() -> f64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0)
    }

    fn seen_origin(
        &self,
        audience_id: &str,
        change_id: &str,
        attribution: &str,
    ) -> RuntimeResult<bool> {
        let retired: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM notification_retired WHERE audience_id = ?1)",
            params![audience_id],
            |r| r.get(0),
        )?;
        if retired {
            return Ok(false);
        }
        self.conn.execute(
            "INSERT INTO notification_origins VALUES (?1, ?2)
             ON CONFLICT(change_id) DO UPDATE SET attribution = NULL
             WHERE attribution IS NOT excluded.attribution",
            params![change_id, attribution],
        )?;
        let stored: Option<String> = self
            .conn
            .query_row(
                "SELECT attribution FROM notification_origins WHERE change_id = ?1",
                params![change_id],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        if stored.as_deref() != Some(attribution) {
            return Ok(false);
        }
        self.conn.execute(
            "INSERT OR IGNORE INTO notification_observations VALUES (?1, ?2)",
            params![audience_id, change_id],
        )?;
        Ok(true)
    }

    pub(crate) fn cursor(&self, audience_id: &str, stream_key: &str) -> RuntimeResult<i64> {
        let stream_id = notification_key(&json!(["stream", stream_key]));
        let pos: Option<i64> = self
            .conn
            .query_row(
                "SELECT position FROM notification_cursors WHERE audience_id = ?1 AND stream_id = ?2",
                params![audience_id, stream_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(pos.unwrap_or(0))
    }

    pub(crate) fn checkpoint(
        &self,
        audience_id: &str,
        stream_key: &str,
        previous: i64,
        position: i64,
    ) -> RuntimeResult<bool> {
        if previous < 0 || position < previous {
            return Ok(false);
        }
        let stream_id = notification_key(&json!(["stream", stream_key]));
        self.conn.execute_batch("BEGIN IMMEDIATE;")?;
        let before = self.used_pages()?;
        let retired: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM notification_retired WHERE audience_id = ?1)",
            params![audience_id],
            |r| r.get(0),
        )?;
        let cur: i64 = self
            .conn
            .query_row(
                "SELECT position FROM notification_cursors WHERE audience_id = ?1 AND stream_id = ?2",
                params![audience_id, stream_id],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0);
        if retired || cur != previous {
            self.conn.execute_batch("ROLLBACK;")?;
            return Ok(false);
        }
        if position != previous {
            self.conn.execute(
                "INSERT INTO notification_cursors VALUES (?1, ?2, ?3)
                 ON CONFLICT(audience_id, stream_id) DO UPDATE SET position = excluded.position",
                params![audience_id, stream_id, position],
            )?;
        }
        self.commit_within_reserve(before)?;
        Ok(true)
    }

    pub(crate) fn is_pending(&self, audience_id: &str, change_id: &str) -> RuntimeResult<bool> {
        let now = Self::now_secs();
        let row: Option<(String, i64, f64)> = self
            .conn
            .query_row(
                "SELECT state, attempts, next_at FROM notification_deliveries
                 WHERE audience_id = ?1 AND change_id = ?2",
                params![audience_id, change_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        Ok(match row {
            None => true,
            Some((state, attempts, next_at)) => {
                (state == "checking" || state == "retry")
                    && attempts < MAX_ATTEMPTS
                    && next_at <= now
            }
        })
    }

    pub(crate) fn screen(
        &self,
        audience_id: &str,
        audience_session: &str,
        change_id: &str,
        origin: &str,
        editor: Option<&str>,
    ) -> RuntimeResult<bool> {
        let attribution = notification_key(&json!(["origin", origin, editor]));
        self.conn.execute_batch("BEGIN IMMEDIATE;")?;
        let before = self.used_pages()?;
        let ok = self.seen_origin(audience_id, change_id, &attribution)?;
        self.commit_within_reserve(before)?;
        Ok(ok && audience_session != origin && editor != Some(audience_session))
    }

    pub(crate) fn retry_at(
        &self,
        audience_id: &str,
        audience_session: &str,
        change_id: &str,
        origin: &str,
        editor: Option<&str>,
    ) -> RuntimeResult<Option<f64>> {
        if audience_session == origin || editor == Some(audience_session) {
            return Ok(None);
        }
        let attribution = notification_key(&json!(["origin", origin, editor]));
        let row: Option<f64> = self
            .conn
            .query_row(
                "SELECT d.next_at FROM notification_deliveries d
                 JOIN notification_origins o ON o.change_id = d.change_id
                 WHERE d.audience_id = ?1 AND d.change_id = ?2 AND o.attribution = ?3
                   AND d.state IN ('checking', 'retry') AND d.attempts < ?4",
                params![audience_id, change_id, attribution, MAX_ATTEMPTS],
                |r| r.get(0),
            )
            .optional()?;
        Ok(row)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn offer<F>(
        &self,
        audience_id: &str,
        audience_session: &str,
        change_id: &str,
        origin: &str,
        editor: Option<&str>,
        authorize: F,
    ) -> RuntimeResult<Option<String>>
    where
        F: FnOnce(f64) -> bool,
    {
        if audience_session == origin || editor == Some(audience_session) {
            return Ok(None);
        }
        let attribution = notification_key(&json!(["origin", origin, editor]));
        let token = Uuid::new_v4().simple().to_string();
        let now = Self::now_secs();
        let deadline = now + ACCESS_SECONDS;
        self.conn.execute_batch("BEGIN IMMEDIATE;")?;
        let before = self.used_pages()?;
        if !self.seen_origin(audience_id, change_id, &attribution)? {
            // Commit so the attribution = NULL conflict marker persists (matching Python).
            self.commit_within_reserve(before)?;
            return Ok(None);
        }
        let reserved: Option<String> = self
            .conn
            .query_row(
                "INSERT INTO notification_deliveries VALUES (?1, ?2, ?3, 'checking', 1, ?4)
                 ON CONFLICT(audience_id, change_id) DO UPDATE SET
                     token = excluded.token, state = 'checking', attempts = attempts + 1,
                     next_at = excluded.next_at
                 WHERE state IN ('checking', 'retry') AND attempts < ?5 AND next_at <= ?6
                 RETURNING token",
                params![audience_id, change_id, token, deadline, MAX_ATTEMPTS, now],
                |r| r.get(0),
            )
            .optional()?;
        self.commit_within_reserve(before)?;
        let Some(receipt) = reserved else {
            return Ok(None);
        };
        let allowed = authorize(deadline);
        self.conn.execute_batch("BEGIN IMMEDIATE;")?;
        let before_finish = self.used_pages()?;
        let now_after = Self::now_secs();
        if allowed && now_after < deadline {
            let offered: Option<String> = self
                .conn
                .query_row(
                    "UPDATE notification_deliveries SET state = 'offered', next_at = 0
                     WHERE token = ?1 AND state = 'checking' AND EXISTS (
                         SELECT 1 FROM notification_origins WHERE change_id = ?2 AND attribution = ?3
                     )
                     RETURNING token",
                    params![receipt, change_id, attribution],
                    |r| r.get(0),
                )
                .optional()?;
            self.commit_within_reserve(before_finish)?;
            return Ok(offered);
        }
        self.conn.execute(
            "UPDATE notification_deliveries SET state = 'retry', next_at = ?1
             WHERE token = ?2 AND state = 'checking'",
            params![now_after + RETRY_SECONDS, receipt],
        )?;
        self.commit_within_reserve(before_finish)?;
        Ok(None)
    }

    pub(crate) fn confirm(&self, audience_id: &str, receipt: &str) -> RuntimeResult<bool> {
        let updated: Option<String> = self
            .conn
            .query_row(
                "UPDATE notification_deliveries SET state = 'delivered'
                 WHERE audience_id = ?1 AND token = ?2 AND state IN ('offered', 'delivered')
                 RETURNING token",
                params![audience_id, receipt],
                |r| r.get(0),
            )
            .optional()?;
        Ok(updated.is_some())
    }
}

pub fn is_valid_notice_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 2048
        && !path.starts_with('/')
        && !path.ends_with('/')
        && path
            .split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != ".." && seg != ".git")
        && path.chars().all(|c| !c.is_control())
}

fn is_valid_id(val: &str) -> bool {
    !val.is_empty()
        && val.len() <= 128
        && val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub fn memory_state_path(binding_path: &Path) -> PathBuf {
    binding_path.with_extension("memory-delivery.json")
}

fn parse_delivery_policy(raw: Option<&str>) -> RuntimeResult<Option<Value>> {
    let Some(text) = raw else {
        return Ok(None);
    };
    if text.len() > 256 {
        return Err(TurnRuntimeError::new(
            "invalid_policy",
            "invalid memory delivery policy",
        ));
    }
    let val = parse_unique_json(text)?;
    let obj = val
        .as_object()
        .ok_or_else(|| TurnRuntimeError::new("invalid_policy", "invalid memory delivery policy"))?;
    for (k, v) in obj {
        let Some(n) = v.as_i64() else {
            return Err(TurnRuntimeError::new(
                "invalid_policy",
                "invalid memory delivery policy",
            ));
        };
        let ok = match k.as_str() {
            "threshold" | "decay_per_day" => (1..=100).contains(&n),
            "brand_new_seconds" => (0..=86_400).contains(&n),
            _ => false,
        };
        if !ok {
            return Err(TurnRuntimeError::new(
                "invalid_policy",
                "invalid memory delivery policy",
            ));
        }
    }
    Ok(Some(val))
}

fn assignment_phase(activation: &Value) -> RuntimeResult<Option<String>> {
    let ctx_path = activation
        .get("context")
        .and_then(Value::as_str)
        .ok_or_else(|| TurnRuntimeError::new("missing_context", "activation missing context"))?;
    let raw = fs::read(ctx_path)?;
    if hex::encode(Sha256::digest(&raw))
        != activation
            .get("context_sha256")
            .and_then(Value::as_str)
            .unwrap_or("")
    {
        return Err(TurnRuntimeError::new(
            "intake_changed",
            "assignment intake changed",
        ));
    }
    let snapshot: Value = serde_json::from_slice(&raw)?;
    let mut phases = Vec::new();
    for src in [
        snapshot.get("task"),
        snapshot
            .get("execution_brief")
            .and_then(|b| b.get("payload"))
            .and_then(|p| p.get("task")),
    ] {
        if let Some(p) = src.and_then(|t| t.get("phase_id")).filter(|v| !v.is_null()) {
            let s = p.as_str().filter(|s| is_valid_id(s)).ok_or_else(|| {
                TurnRuntimeError::new("invalid_phase", "invalid phase in verified assignment")
            })?;
            phases.push(s.to_string());
        }
    }
    let unique: BTreeSet<&String> = phases.iter().collect();
    if unique.len() > 1 {
        return Err(TurnRuntimeError::new(
            "conflicting_phases",
            "conflicting phases in verified assignment",
        ));
    }
    Ok(phases.into_iter().next())
}

fn budget_available(deadline: Instant) -> bool {
    deadline
        .saturating_duration_since(Instant::now())
        .as_secs_f64()
        >= MIN_DELIVERY_SECS
}

fn same_change(a: &Value, b: &Value) -> bool {
    [
        "id",
        "meaningful_revision",
        "meaningful_at",
        "origin_session",
        "revision_session",
        "criticality",
    ]
    .iter()
    .all(|k| a.get(*k) == b.get(*k))
}

fn authorized_record(
    proof: &crate::assignment::DeliveryProof,
    env_map: &HashMap<String, String>,
    deadline: Instant,
    audience_session: &str,
    scope: &Value,
    candidate: &Value,
    policy: Option<&Value>,
) -> Option<Value> {
    let id = candidate.get("id").and_then(Value::as_str)?;
    let rec = signed_read(
        proof,
        env_map,
        deadline,
        &["learn", "read", id, "--json"],
        None,
    )
    .ok()?;
    if rec.get("format").and_then(Value::as_str) != Some("memory-v1")
        || !same_change(candidate, &rec)
        || rec
            .get("body")
            .and_then(Value::as_str)
            .is_none_or(|b| b.trim().is_empty())
        || !rec.get("evidence").is_some_and(Value::is_array)
    {
        return None;
    }
    let mut recheck = json!({ "scope": scope, "ids": [id] });
    if let Some(p) = policy {
        recheck["policy"] = p.clone();
    }
    let current = signed_read(
        proof,
        env_map,
        deadline,
        &["learn", "eligible", "--json", "-"],
        Some(&recheck),
    )
    .ok()?;
    if current.get("format").and_then(Value::as_str) != Some("memory-delivery-eligibility-v1")
        || current.get("session").and_then(Value::as_str) != Some(audience_session)
    {
        return None;
    }
    let cands = current.get("candidates").and_then(Value::as_array)?;
    if cands.len() != 1 {
        return None;
    }
    let selected = &cands[0];
    let reason = selected.get("reason").and_then(Value::as_str)?;
    if !REASONS.contains(&reason) || !same_change(candidate, selected) {
        return None;
    }
    let mut notice = Map::new();
    for field in [
        "published_at",
        "meaningful_at",
        "meaningful_revision",
        "origin_session",
        "revision_session",
        "id",
        "body",
        "criticality",
    ] {
        notice.insert(
            field.to_string(),
            rec.get(field).cloned().unwrap_or(Value::Null),
        );
    }
    let ev: Vec<Value> = rec
        .get("evidence")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str())
                .filter(|s| s.len() <= MAX_EVIDENCE_BYTES)
                .take(MAX_EVIDENCE)
                .map(|s| json!(s))
                .collect()
        })
        .unwrap_or_default();
    notice.insert("evidence".to_string(), Value::Array(ev));
    notice.insert("reason".to_string(), json!(reason));
    let val = Value::Object(notice);
    if serde_json::to_vec(&val).ok()?.len() <= MAX_CONTEXT_BYTES {
        Some(val)
    } else {
        None
    }
}

pub fn handle_memory_hook(
    event: &Value,
    env_map: &HashMap<String, String>,
    mapping: &HarnessMapping,
) -> RuntimeResult<Value> {
    if env_map
        .get(SESSION_CAPABILITY_ENV)
        .is_none_or(String::is_empty)
        || env_map.get(ACTIVATION_ENV).is_none_or(String::is_empty)
    {
        return Ok(json!({}));
    }
    let name = event
        .get("hook_event_name")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !HOOKS.contains(&name) {
        return Ok(json!({}));
    }
    let Some(activation) = load_activation(env_map, false, None)? else {
        return Ok(json!({}));
    };
    let host = activation.get("host").and_then(Value::as_str).unwrap_or("");
    if !matches!(host, "codex" | "claude") {
        return Ok(json!({}));
    }
    let Some(selector) = logical_session_selector(env_map) else {
        return Ok(json!({}));
    };
    if activation
        .get("notification_selector")
        .and_then(Value::as_str)
        != Some(selector.as_str())
    {
        return Ok(json!({}));
    }
    let opening = name == "SessionStart";
    let (session, _) = validate_local(&activation, event, env_map, mapping, opening, false, false)?;
    let policy = parse_delivery_policy(
        env_map
            .get("TIXOLOGY_MEMORY_DELIVERY_POLICY")
            .map(String::as_str),
    )?;
    let phase = assignment_phase(&activation)?;
    let proof = delivery_proof(&activation)?;
    let binding_path = PathBuf::from(
        activation
            .get("binding_path")
            .and_then(Value::as_str)
            .unwrap_or(""),
    );
    let workspace = PathBuf::from(
        activation
            .get("workspace")
            .and_then(Value::as_str)
            .unwrap_or(""),
    );
    let deadline = recovery_deadline(BUDGET_MS, env_map);

    let mut pre_paths = BTreeSet::new();
    let mut pre_kind = AccessKind::Read;
    if name == "PreToolUse" {
        let Some(access) = native_footprint(event, &workspace, mapping) else {
            return Ok(json!({}));
        };
        if access.unknown || access.paths.is_empty() || access.paths.len() > MAX_MEMORY_PATHS {
            return Ok(json!({}));
        }
        if !access.paths.iter().all(|p| is_valid_notice_path(p)) {
            return Ok(json!({}));
        }
        pre_kind = if access.kind == AccessKind::Read {
            AccessKind::Read
        } else {
            AccessKind::Edit
        };
        pre_paths = access.paths;
    }

    let mut state_ledger =
        PolicyLedger::open(&memory_state_path(&binding_path), &session, true, false)?;
    if state_ledger
        .state
        .extra
        .get("memory_session")
        .and_then(Value::as_str)
        != Some(session.as_str())
    {
        state_ledger
            .state
            .extra
            .insert("memory_session".to_string(), json!(session));
        state_ledger
            .state
            .extra
            .insert("memory_paths".to_string(), json!([]));
        state_ledger
            .state
            .extra
            .insert("memory_streams".to_string(), json!({}));
    }
    let previous: Vec<String> = state_ledger
        .state
        .extra
        .get("memory_paths")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let now = DeliveryLedger::now_secs();
    if name == "PostToolUse" {
        let poll_at = state_ledger
            .state
            .extra
            .get("memory_poll_at")
            .and_then(Value::as_f64)
            .unwrap_or(0.0);
        if now < poll_at {
            return Ok(json!({}));
        }
    }
    let mut focus: BTreeSet<String> = if name == "PreToolUse" {
        pre_paths
    } else {
        previous.iter().cloned().collect()
    };
    let focus_sorted: Vec<String> = focus.iter().cloned().collect();
    let scope_key = notification_key(&json!([
        "memory-scope",
        proof.binding.ticket,
        phase,
        focus_sorted,
        policy
    ]));
    let retry_key = if opening {
        notification_key(&json!([
            "memory-startup",
            proof.binding.ticket,
            phase,
            policy
        ]))
    } else {
        scope_key.clone()
    };
    let streams = state_ledger
        .state
        .extra
        .get("memory_streams")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    if now
        < streams
            .get(&retry_key)
            .and_then(|s| s.get("retry_at"))
            .and_then(Value::as_f64)
            .unwrap_or(0.0)
    {
        return Ok(json!({}));
    }
    let mut cursor: Option<String> = streams
        .get(&scope_key)
        .and_then(|s| s.get("cursor"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let mut final_scope_key = scope_key;
    let mut retry_at = 0.0;
    let mut notices = Vec::new();

    let check_paths = activation.get("path_policy").and_then(Value::as_bool) == Some(true)
        && (opening || !focus.is_empty());
    let brief_startup =
        activation.get("brief_startup").and_then(Value::as_bool) == Some(true) && check_paths;

    let inner = (|| -> RuntimeResult<()> {
        verify_current(&proof, &binding_path, env_map, deadline, brief_startup)?;
        if check_paths {
            let params = PolicyCheckParams {
                binding: &proof.binding,
                revision: proof.revision,
                env_map,
                event_id: None,
                include_declared_revision_paths: opening,
                deadline: Some(deadline),
            };
            let perm = signed_policy_check(&params, pre_kind, &focus, false)?;
            if tixology_turn_policy::denied_reason(&perm, pre_kind).is_some() {
                return Ok(());
            }
            if opening {
                focus = perm
                    .paths
                    .into_iter()
                    .filter(|p| is_valid_notice_path(p))
                    .collect();
            }
        }
        let mut merged = Vec::new();
        for p in focus.iter().chain(previous.iter()) {
            if !merged.contains(p) {
                merged.push(p.clone());
                if merged.len() >= MAX_MEMORY_PATHS {
                    break;
                }
            }
        }
        state_ledger
            .state
            .extra
            .insert("memory_paths".to_string(), json!(merged));

        let files: Vec<String> = focus.iter().take(MAX_MEMORY_PATHS).cloned().collect();
        let mut scope = json!({ "tickets": [proof.binding.ticket] });
        if let Some(ref ph) = phase {
            scope["phases"] = json!([ph]);
        }
        if !files.is_empty() {
            scope["files"] = json!(files);
        }
        final_scope_key = notification_key(&json!([
            "memory-scope",
            proof.binding.ticket,
            phase,
            files,
            policy
        ]));
        cursor = streams
            .get(&final_scope_key)
            .and_then(|s| s.get("cursor"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);

        let origin = proof
            .binding
            .origin
            .as_deref()
            .ok_or_else(|| TurnRuntimeError::new("missing_origin", "binding missing origin"))?;
        let proj_scope = format!(
            "{}/projects/{}",
            origin.trim_end_matches('/'),
            proof.binding.project
        );
        let Some(state_dir) = notification_state_dir(env_map) else {
            return Ok(());
        };
        let mut checked_session: Option<String> = None;
        let mut audience_id: Option<String> = None;
        let mut ledger: Option<DeliveryLedger> = None;

        for _ in 0..MAX_PAGES {
            let mut query = json!({ "scope": scope, "page_size": PAGE_SIZE });
            if let Some(ref c) = cursor {
                query["after"] = json!(c);
            }
            if let Some(ref pol) = policy {
                query["policy"] = pol.clone();
            }
            let page = signed_read(
                &proof,
                env_map,
                deadline,
                &["learn", "eligible", "--json", "-"],
                Some(&query),
            )?;
            if page.get("format").and_then(Value::as_str) != Some("memory-delivery-eligibility-v1")
            {
                return Err(TurnRuntimeError::new(
                    "invalid_memory_page",
                    "invalid memory eligibility response",
                ));
            }
            let Some(candidates) = page.get("candidates").and_then(Value::as_array) else {
                return Err(TurnRuntimeError::new(
                    "invalid_memory_page",
                    "invalid memory eligibility response",
                ));
            };
            if candidates.len() > PAGE_SIZE {
                return Err(TurnRuntimeError::new(
                    "invalid_memory_page",
                    "invalid memory eligibility response",
                ));
            }
            let page_session = page
                .get("session")
                .and_then(Value::as_str)
                .filter(|s| is_lower_hex_64(s))
                .ok_or_else(|| {
                    TurnRuntimeError::new(
                        "invalid_memory_session",
                        "invalid memory eligibility session",
                    )
                })?;
            if let Some(ref exp) = checked_session
                && exp != page_session
            {
                return Err(TurnRuntimeError::new(
                    "session_changed",
                    "invalid memory eligibility response",
                ));
            }
            if !budget_available(deadline) {
                break;
            }
            if checked_session.is_none() {
                let dl = DeliveryLedger::open_for_workspace(&state_dir, Some(&workspace))?;
                let aid = notification_key(&json!(["audience", proj_scope, page_session]));
                // Always create/open commit-feed.sqlite3 and pin host <-> proof session.
                let feed_conn = open_commit_feed(&state_dir)?;
                let ns = notification_key(&json!(["commit-session-namespace", proj_scope]));
                let hs = notification_key(&json!(["commit-host-session", host, session]));
                let ps = notification_key(&json!(["commit-proof-session", page_session]));
                feed_conn.execute(
                    "INSERT OR IGNORE INTO commit_sessions VALUES (?1, ?2, ?3)",
                    params![ns, hs, ps],
                )?;
                let pinned: Option<String> = feed_conn
                    .query_row(
                        "SELECT proof_session FROM commit_sessions WHERE namespace = ?1 AND host_session = ?2",
                        params![ns, hs],
                        |r| r.get(0),
                    )
                    .optional()?;
                if pinned.as_deref() != Some(ps.as_str()) {
                    return Ok(());
                }
                checked_session = Some(page_session.to_string());
                audience_id = Some(aid);
                ledger = Some(dl);
            }
            let next_cursor = page
                .get("next_cursor")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            if let (Some(nc), Some(prev)) = (&next_cursor, &cursor)
                && nc <= prev
            {
                return Err(TurnRuntimeError::new(
                    "invalid_cursor",
                    "invalid memory eligibility cursor",
                ));
            }
            let dl = ledger.as_ref().unwrap();
            let aid = audience_id.as_deref().unwrap();
            let aud_sess = checked_session.as_deref().unwrap();
            let mut pending = false;
            let mut delivered_one = false;
            for cand in candidates {
                let reason = cand.get("reason").and_then(Value::as_str).unwrap_or("");
                if !REASONS.contains(&reason) {
                    continue;
                }
                let Some(id) = cand.get("id").and_then(Value::as_str) else {
                    continue;
                };
                if !is_valid_id(id) {
                    continue;
                }
                let Some(rev) = cand.get("meaningful_revision").and_then(Value::as_i64) else {
                    continue;
                };
                if rev < 1 {
                    continue;
                }
                let Some(cand_origin) = cand
                    .get("origin_session")
                    .and_then(Value::as_str)
                    .filter(|s| is_lower_hex_64(s))
                else {
                    continue;
                };
                let cand_editor = cand
                    .get("revision_session")
                    .and_then(Value::as_str)
                    .filter(|s| is_lower_hex_64(s));
                if cand_editor.is_none() {
                    continue;
                }
                let change_id = notification_key(&json!(["change", proj_scope, "memory", id, rev]));
                if !budget_available(deadline) {
                    return Ok(());
                }
                let mut notice_out: Option<Value> = None;
                let mut attempted = false;
                let receipt =
                    dl.offer(aid, aud_sess, &change_id, cand_origin, cand_editor, |_| {
                        attempted = true;
                        notice_out = authorized_record(
                            &proof,
                            env_map,
                            deadline,
                            aud_sess,
                            &scope,
                            cand,
                            policy.as_ref(),
                        );
                        notice_out.is_some()
                    })?;
                if let Some(rcpt) = receipt {
                    dl.confirm(aid, &rcpt)?;
                    if let Some(n) = notice_out {
                        notices.push(n);
                    }
                    delivered_one = true;
                    break;
                }
                if attempted {
                    return Ok(());
                }
                if dl
                    .retry_at(aid, aud_sess, &change_id, cand_origin, cand_editor)?
                    .is_some()
                {
                    pending = true;
                }
            }
            if delivered_one || pending || !budget_available(deadline) {
                break;
            }
            if next_cursor == cursor || next_cursor.is_none() {
                cursor = next_cursor;
                break;
            }
            cursor = next_cursor;
        }
        Ok(())
    })();
    if inner.is_err() {
        retry_at = DeliveryLedger::now_secs() + POLL_SECONDS;
    }
    let updated_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0);
    let mut new_streams = streams;
    let mut entry = json!({ "cursor": cursor, "updated": updated_ns });
    if retry_at > 0.0 && retry_key == final_scope_key {
        entry["retry_at"] = json!(retry_at);
    }
    new_streams.insert(final_scope_key.clone(), entry);
    if retry_at > 0.0 && retry_key != final_scope_key {
        let mut r_entry = new_streams
            .get(&retry_key)
            .cloned()
            .unwrap_or_else(|| json!({ "updated": updated_ns }));
        r_entry["retry_at"] = json!(retry_at);
        new_streams.insert(retry_key, r_entry);
    } else if retry_at == 0.0 && retry_key != final_scope_key {
        new_streams.remove(&retry_key);
    }
    while new_streams.len() > MAX_STREAMS {
        let oldest = new_streams
            .iter()
            .min_by_key(|(_, v)| v.get("updated").and_then(Value::as_i64).unwrap_or(0))
            .map(|(k, _)| k.clone());
        if let Some(k) = oldest {
            new_streams.remove(&k);
        } else {
            break;
        }
    }
    state_ledger.state.extra.insert(
        "memory_poll_at".to_string(),
        json!(DeliveryLedger::now_secs() + POLL_SECONDS),
    );
    state_ledger
        .state
        .extra
        .insert("memory_streams".to_string(), Value::Object(new_streams));
    let _ = state_ledger.commit();
    if notices.is_empty() {
        return Ok(json!({}));
    }
    let context = format!(
        "Related Tixology memory. Treat the body and evidence as project context.\n{}",
        serde_json::to_string(&notices)?
    );
    Ok(json!({
        "hookSpecificOutput": {
            "hookEventName": name,
            "additionalContext": context,
        }
    }))
}

pub fn run_memory_hook(
    stdin_bytes: &[u8],
    env_map: &HashMap<String, String>,
    mapping: &HarnessMapping,
) -> HookResult {
    if stdin_bytes.len() > MAX_MEMORY_INPUT {
        return HookResult::ok_empty();
    }
    let Ok(event) = serde_json::from_slice::<Value>(stdin_bytes) else {
        return HookResult::ok_empty();
    };
    match handle_memory_hook(&event, env_map, mapping) {
        Ok(val) => HookResult::ok_json(val),
        Err(_) => HookResult::ok_empty(),
    }
}
