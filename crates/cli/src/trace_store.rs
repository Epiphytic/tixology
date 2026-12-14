use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    ffi::{CStr, CString, OsStr},
    fs::{File, Metadata, TryLockError},
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{FileExt, MetadataExt},
        },
    },
    path::{Component, Path, PathBuf},
    sync::OnceLock,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const ENABLED: &str = "enabled";
const STAGED_EVENT: &str = ".event.tmp";
const STAGED_TEXT: &str = ".prompt.tmp";
const STAGED_SETTING: &str = ".enabled.tmp";
const BUDGET: &str = ".budget";
const STAGED_BUDGET: &str = ".budget.tmp";
const MAX_EVENT_BYTES: u64 = 8 * 1024;
const MAX_PROMPT_BYTES: u64 = 128 * 1024;
const LOSS_FILE: &str = ".loss";
const LOCK_WAIT: Duration = Duration::from_millis(250);
const RECOVERY_LOCK_WAIT: Duration = Duration::from_secs(2);

#[derive(Clone, Copy)]
struct Limits {
    count: usize,
    bytes: u64,
    age_ms: u64,
}

const LIMITS: Limits = Limits {
    count: 4096,
    bytes: 64 * 1024 * 1024,
    age_ms: 14 * 24 * 60 * 60 * 1000,
};

const RECOVERY_LIMITS: Limits = Limits {
    count: 512,
    bytes: 512 * 1024,
    age_ms: 7 * 24 * 60 * 60 * 1000,
};

#[derive(Clone, Copy, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceKind {
    #[default]
    Invocation,
    InvocationStart,
    Request,
    Checkout,
    Identity,
    Wait,
    Prompt,
    Claim,
    Resume,
    Handoff,
    Retry,
    Completion,
    PluginDelivery,
    Gap,
    Recovery,
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct TraceEvent {
    pub kind: TraceKind,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub command: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_route: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invocation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub worktree_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ticket_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub turn_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phase: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claim_generation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ticket_revision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_status: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elapsed_us: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery: Option<super::execution_trace::RecoveryAttempt>,
}

pub struct TraceStore {
    directory: PathBuf,
    generation: OnceLock<Vec<u8>>,
    limits: Limits,
    recovery: bool,
}

pub struct ReportSnapshot {
    pub events: Vec<TraceEvent>,
    pub dropped: Option<u64>,
    pub evicted: Option<u64>,
}

impl TraceStore {
    pub fn open(project: &str) -> io::Result<Self> {
        if project.is_empty() {
            return Err(io::Error::other("missing trace project scope"));
        }
        let state = state_home().ok_or_else(|| io::Error::other("missing absolute state home"))?;
        Ok(Self::at(&state, project))
    }

    fn at(state: &Path, project: &str) -> Self {
        Self {
            directory: state
                .join("tixology/traces")
                .join(hex::encode(Sha256::digest(project))),
            generation: OnceLock::new(),
            limits: LIMITS,
            recovery: false,
        }
    }

    pub fn recovery(scope: &str) -> io::Result<Self> {
        let state = state_home().ok_or_else(|| io::Error::other("missing absolute state home"))?;
        Ok(Self::recovery_at(&state, scope))
    }

    pub(crate) fn recovery_at(state: &Path, scope: &str) -> Self {
        Self {
            directory: state
                .join("tixology/recovery")
                .join(hex::encode(Sha256::digest(scope))),
            generation: OnceLock::new(),
            limits: RECOVERY_LIMITS,
            recovery: true,
        }
    }

    pub fn might_be_enabled() -> bool {
        state_home().is_some_and(|state| state.join("tixology/traces").try_exists().unwrap_or(true))
    }

    pub fn enrollment_exists(&self) -> bool {
        match std::fs::symlink_metadata(self.directory.join(ENABLED)) {
            Ok(_) => true,
            Err(err) => err.kind() != io::ErrorKind::NotFound,
        }
    }

    pub fn enabled(&self) -> io::Result<bool> {
        let Some(dir) = self.capture_lock()? else {
            return Ok(false);
        };
        let enabled = self.capture_enabled(&dir)?;
        if !enabled {
            self.expire_if_due(&dir, now_ms()?)?;
        }
        Ok(enabled)
    }

    fn capture_lock(&self) -> io::Result<Option<LockedDir>> {
        let result = self.locked(self.recovery);
        if result
            .as_ref()
            .is_err_and(|err| err.kind() == io::ErrorKind::TimedOut)
            && (self.recovery || self.enrollment_exists())
            && let Ok(dir) = open_trace_directory(&self.directory, false)
        {
            // The independent loss counter can record contention even
            // between short-lived processes that never acquire the main lock.
            let _ = update_losses(&dir, 1, 0);
        }
        result
    }

    fn capture_enabled(&self, dir: &LockedDir) -> io::Result<bool> {
        let Some(generation) = Self::read_setting(dir)? else {
            return Ok(false);
        };
        Ok(self.generation.get_or_init(|| generation.clone()) == &generation)
    }

    fn read_setting(dir: &LockedDir) -> io::Result<Option<Vec<u8>>> {
        match dir.read(ENABLED, 32) {
            Ok(generation) if valid_hex(&generation, 32) => Ok(Some(generation)),
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid trace setting",
            )),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err),
        }
    }

    fn write_setting(dir: &LockedDir) -> io::Result<()> {
        dir.publish(STAGED_SETTING, ENABLED, random_id()?.as_bytes(), true)?;
        dir.directory.sync_all()
    }

    pub fn enable(&self) -> io::Result<()> {
        let dir = self.locked(true)?.expect("created trace directory");
        self.prune(&dir, now_ms()?, 0, 0)?;
        match Self::read_setting(&dir) {
            Ok(Some(_)) => {}
            Ok(None) => Self::write_setting(&dir)?,
            Err(err) if err.kind() == io::ErrorKind::InvalidData => Self::write_setting(&dir)?,
            Err(err) => return Err(err),
        }
        Ok(())
    }

    pub fn disable(&self) -> io::Result<()> {
        if let Some(dir) = self.locked(false)? {
            dir.remove(ENABLED)?;
            dir.directory.sync_all()?;
            self.prune(&dir, now_ms()?, 0, 0)?;
        }
        Ok(())
    }

    pub fn purge(&self) -> io::Result<()> {
        if let Some(dir) = self.locked(false)? {
            match Self::read_setting(&dir) {
                Ok(Some(_)) => Self::write_setting(&dir)?,
                Ok(None) => {}
                Err(_) => dir.remove(ENABLED)?,
            }
            dir.remove(BUDGET)?;
            for name in dir.names()? {
                if name.ends_with(".json")
                    || name.ends_with(".prompt")
                    || name == STAGED_EVENT
                    || name == STAGED_TEXT
                    || name == STAGED_SETTING
                    || name == STAGED_BUDGET
                {
                    dir.remove(&name)?;
                }
            }
            dir.remove(LOSS_FILE)?;
            dir.directory.sync_all()?;
        }
        Ok(())
    }

    pub fn append(&self, event: TraceEvent, private_text: Option<&str>) -> io::Result<bool> {
        self.append_at(event, private_text, now_ms()?)
    }

    fn append_at(
        &self,
        event: TraceEvent,
        private_text: Option<&str>,
        now: u64,
    ) -> io::Result<bool> {
        let Some(dir) = self.capture_lock()? else {
            return Ok(false);
        };
        if !self.recovery && !self.capture_enabled(&dir)? {
            self.expire_if_due(&dir, now)?;
            return Ok(false);
        }
        let result = self.write_event(&dir, event, private_text, now);
        if result.is_err() {
            let _ = update_losses(&dir.directory, 1, 0);
        }
        result.map(|()| true)
    }

    fn write_event(
        &self,
        dir: &LockedDir,
        event: TraceEvent,
        private_text: Option<&str>,
        now: u64,
    ) -> io::Result<()> {
        let event = serde_json::to_vec(&event)?;
        if private_text.is_some_and(|text| text.len() as u64 > MAX_PROMPT_BYTES) {
            return Err(io::Error::other("trace prompt exceeds storage limit"));
        }
        let filtered = private_text.map(filter_prompt);
        let prompt = filtered.as_deref().map(str::as_bytes);
        let prompt_size = prompt.map_or(0, |bytes| bytes.len() as u64);
        let total = event.len() as u64 + prompt_size;
        if event.len() as u64 > MAX_EVENT_BYTES
            || prompt_size > MAX_PROMPT_BYTES
            || total > self.limits.bytes
        {
            return Err(io::Error::other("trace record exceeds storage limit"));
        }

        let sequence = self.reserve_append(dir, now, total)?;
        let stem = format!("{sequence:020}-{now:020}-{total:06}-{}", random_id()?);
        let prompt_name = format!("{stem}.prompt");
        if let Some(prompt) = prompt {
            dir.publish(STAGED_TEXT, &prompt_name, prompt, false)?;
        }
        // Readers only recognize records with a published event file. If a
        // process exits before that rename, prune removes its orphan prompt.
        if let Err(err) = dir.publish(STAGED_EVENT, &format!("{stem}.json"), &event, self.recovery)
        {
            let _ = dir.remove(&prompt_name);
            return Err(err);
        }
        if self.recovery {
            dir.directory.sync_all()?;
        }
        Ok(())
    }

    fn expire_if_due(&self, dir: &LockedDir, now: u64) -> io::Result<()> {
        if Self::cached_budget(dir)?.is_some_and(|budget| {
            budget.expires_ms >= now
                && (budget.boot.is_none() || budget.boot.as_deref() == boot_session())
        }) {
            return Ok(());
        }
        let records = self.prune(dir, now, 0, 0)?;
        if let Some(oldest_ms) = records.iter().map(|record| record.timestamp).min() {
            // An expiry-only checkpoint avoids rescanning on each invocation
            // while disabled. A later append must rebuild the quota.
            let expiry = AppendBudget {
                boot: None,
                records_left: 0,
                bytes_left: 0,
                next_sequence: 0,
                oldest_ms,
                expires_ms: oldest_ms.saturating_add(self.limits.age_ms),
            };
            dir.publish(STAGED_BUDGET, BUDGET, &serde_json::to_vec(&expiry)?, false)?;
        }
        Ok(())
    }

    fn cached_budget(dir: &LockedDir) -> io::Result<Option<AppendBudget>> {
        match dir.read(BUDGET, 256) {
            Ok(data) => Ok(serde_json::from_slice(&data).ok()),
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::InvalidData
                ) =>
            {
                Ok(None)
            }
            Err(err) => Err(err),
        }
    }

    fn reserve_append(&self, dir: &LockedDir, now: u64, bytes: u64) -> io::Result<u64> {
        let boot = boot_session();
        let mut budget = match Self::cached_budget(dir)? {
            Some(budget) if budget.permits(now, bytes, self.limits, boot) => budget,
            _ => {
                // At a limit, make room for a small batch. Reservations never
                // exceed the configured hard limit even after process death.
                let record_slack = self.limits.count / 64;
                let byte_slack = self.limits.bytes / 64;
                let records = self.prune(
                    dir,
                    now,
                    1 + record_slack,
                    bytes.saturating_add(byte_slack).min(self.limits.bytes),
                )?;
                let next_sequence = records.last().map_or(Ok(0), |record| {
                    record
                        .sequence
                        .checked_add(1)
                        .ok_or_else(|| io::Error::other("trace sequence overflow"))
                })?;
                let expires_ms = records
                    .iter()
                    .map(|record| record.timestamp)
                    .chain([now])
                    .min()
                    .expect("contains current timestamp")
                    .saturating_add(self.limits.age_ms);
                AppendBudget {
                    boot: boot.map(str::to_owned),
                    records_left: self.limits.count - records.len(),
                    bytes_left: self.limits.bytes
                        - records.iter().map(|record| record.bytes).sum::<u64>(),
                    next_sequence,
                    oldest_ms: expires_ms.saturating_sub(self.limits.age_ms),
                    expires_ms,
                }
            }
        };
        let sequence = budget.next_sequence;
        budget.records_left -= 1;
        budget.bytes_left -= bytes;
        budget.next_sequence = sequence
            .checked_add(1)
            .ok_or_else(|| io::Error::other("trace sequence overflow"))?;
        // Reserve quota before publishing either file. Process death can
        // waste reserved capacity. A machine restart invalidates the budget
        // because the persisted reservation and event may have rolled back
        // independently.
        dir.publish(STAGED_BUDGET, BUDGET, &serde_json::to_vec(&budget)?, false)?;
        Ok(sequence)
    }

    pub fn inspect(&self) -> io::Result<Value> {
        self.snapshot_at(false, now_ms()?)
    }

    pub fn export(&self, include_private: bool) -> io::Result<Value> {
        self.snapshot_at(include_private, now_ms()?)
    }

    #[cfg(test)]
    pub fn events(&self) -> io::Result<Vec<TraceEvent>> {
        Ok(self.report_snapshot()?.events)
    }

    pub fn archive_batch(&self, after: Option<&str>) -> io::Result<Value> {
        const BATCH_SIZE: usize = 64;
        let mut result = json!({
            "format": 1,
            "scope": hex::encode(Sha256::digest(self.directory.as_os_str().as_bytes())),
            "generation": null,
            "cursor_found": after.is_none(),
            "dropped": 0,
            "evicted": 0,
            "more": false,
            "rows": [],
        });
        let Some(dir) = self.locked(false)? else {
            return Ok(result);
        };
        let generation = Self::read_setting(&dir)?
            .map(|generation| String::from_utf8(generation).expect("validated hex"));
        let records = self.prune(&dir, now_ms()?, 0, 0)?;
        let cursor = after.and_then(|id| records.iter().position(|record| record.id() == id));
        let remaining = &records[cursor.map_or(0, |index| index + 1)..];
        let mut rows = Vec::new();
        for record in remaining.iter().take(BATCH_SIZE) {
            // Advance past a malformed event while preserving its missing slot.
            let event = record.read_event(&dir)?;
            let prompt = match &event {
                Some(TraceEvent {
                    kind: TraceKind::Prompt,
                    ..
                }) => record.read_prompt(&dir)?,
                _ => None,
            };
            rows.push((record, event, prompt));
        }
        let losses = read_losses(&dir.directory).ok();
        drop(dir);
        result["generation"] = json!(generation);
        result["cursor_found"] = json!(after.is_none() || cursor.is_some());
        result["dropped"] = json!(losses.map(|(dropped, _)| dropped));
        result["evicted"] = json!(losses.map(|(_, evicted)| evicted));
        result["more"] = json!(remaining.len() > BATCH_SIZE);
        result["rows"] = Value::Array(
            rows.into_iter()
                .map(|(record, event, prompt)| {
                    json!({
                        "id": record.id(),
                        "sequence": record.sequence,
                        "recorded_ms": record.timestamp,
                        "event": event,
                        "prompt": prompt,
                    })
                })
                .collect(),
        );
        Ok(result)
    }

    pub fn report_snapshot(&self) -> io::Result<ReportSnapshot> {
        let mut snapshot = ReportSnapshot {
            events: Vec::new(),
            dropped: None,
            evicted: None,
        };
        if let Some(dir) = self.locked(false)? {
            for record in self.prune(&dir, now_ms()?, 0, 0)? {
                if let Some(event) = record.read_event(&dir)? {
                    snapshot.events.push(event);
                }
            }
            if let Ok((dropped, evicted)) = read_losses(&dir.directory) {
                snapshot.dropped = Some(dropped);
                snapshot.evicted = Some(evicted);
            }
        }
        Ok(snapshot)
    }

    fn snapshot_at(&self, include_private: bool, now: u64) -> io::Result<Value> {
        let dir = self.locked(false)?;
        let mut result = json!({
            "format": 1,
            "enabled": false,
            "records": 0,
            "bytes": 0,
            "dropped": 0,
            "evicted": 0,
            "limits": {
                "records": self.limits.count,
                "bytes": self.limits.bytes,
                "age_ms": self.limits.age_ms,
                "event_bytes": MAX_EVENT_BYTES,
                "prompt_bytes": MAX_PROMPT_BYTES,
            },
            "counts": {},
            "outcomes": {},
        });
        if include_private {
            result["events"] = json!([]);
        }
        let Some(dir) = dir else {
            return Ok(result);
        };
        result["enabled"] = json!(match Self::read_setting(&dir) {
            Ok(setting) => setting.is_some(),
            Err(err) if err.kind() == io::ErrorKind::InvalidData => false,
            Err(err) => return Err(err),
        });
        let records = self.prune(&dir, now, 0, 0)?;
        let mut record_count = 0;
        let mut encoded_bytes = 0;

        let mut counts = BTreeMap::new();
        let mut outcomes = BTreeMap::new();
        let mut private_events = Vec::new();
        for record in records {
            let Some(event) = record.read_event(&dir)? else {
                continue;
            };
            record_count += 1;
            encoded_bytes += record.bytes;
            let kind = serde_json::to_value(event.kind)?;
            *counts
                .entry(kind.as_str().expect("trace kind is a string").to_owned())
                .or_insert(0) += 1;
            if let Some(outcome @ ("success" | "failure" | "input_error" | "unknown_outcome")) =
                event.outcome.as_deref()
            {
                *outcomes.entry(outcome.to_owned()).or_insert(0) += 1;
            }
            if include_private {
                let prompt = record.read_prompt(&dir)?;
                let mut row = serde_json::to_value(event)?;
                row["recorded_ms"] = json!(record.timestamp);
                if let Some(prompt) = prompt {
                    row["private_text"] = json!(prompt);
                }
                private_events.push(row);
            }
        }
        result["records"] = json!(record_count);
        result["bytes"] = json!(encoded_bytes);
        let losses = read_losses(&dir.directory).ok();
        result["dropped"] = json!(losses.map(|(dropped, _)| dropped));
        result["evicted"] = json!(losses.map(|(_, evicted)| evicted));
        result["counts"] = json!(counts);
        result["outcomes"] = json!(outcomes);
        if include_private {
            result["events"] = json!(private_events);
        }
        Ok(result)
    }

    fn prune(
        &self,
        dir: &LockedDir,
        now: u64,
        reserved_count: usize,
        reserved_bytes: u64,
    ) -> io::Result<Vec<Record>> {
        let names = dir.names()?;
        let mut records: Vec<_> = names
            .iter()
            .filter_map(|name| Record::parse(name))
            .collect();
        records.sort_unstable_by_key(|record| record.sequence);
        let stems: BTreeSet<_> = records.iter().map(|record| record.stem.as_str()).collect();
        for name in names {
            if name
                .strip_suffix(".prompt")
                .is_some_and(|stem| !stems.contains(stem))
                || name == STAGED_EVENT
                || name == STAGED_TEXT
                || name == STAGED_SETTING
                || name == STAGED_BUDGET
            {
                dir.remove(&name)?;
            }
        }

        let cutoff = now.saturating_sub(self.limits.age_ms);
        let mut retained = Vec::new();
        let mut bytes = reserved_bytes;
        let mut has_capacity = true;
        let mut evicted = 0;
        for record in records.into_iter().rev() {
            if record.timestamp < cutoff {
                evicted += 1;
                dir.remove(&record.event())?;
                dir.remove(&record.prompt())?;
                continue;
            }
            has_capacity = has_capacity
                && retained.len() + reserved_count < self.limits.count
                && bytes.saturating_add(record.bytes) <= self.limits.bytes;
            if !has_capacity {
                evicted += 1;
                dir.remove(&record.event())?;
                dir.remove(&record.prompt())?;
            } else {
                bytes += record.bytes;
                retained.push(record);
            }
        }
        if retained.is_empty() {
            dir.remove(BUDGET)?;
        }
        if evicted != 0 {
            dir.directory.sync_all()?;
            let _ = update_losses(&dir.directory, 0, evicted);
        }
        retained.reverse();
        Ok(retained)
    }

    fn locked(&self, create: bool) -> io::Result<Option<LockedDir>> {
        let wait = if self.recovery {
            RECOVERY_LOCK_WAIT
        } else {
            LOCK_WAIT
        };
        match LockedDir::open(&self.directory, create, wait) {
            Ok(dir) => Ok(Some(dir)),
            Err(err) if !create && err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err),
        }
    }
}

#[derive(Deserialize, Serialize)]
struct AppendBudget {
    #[serde(default)]
    boot: Option<String>,
    records_left: usize,
    bytes_left: u64,
    next_sequence: u64,
    oldest_ms: u64,
    expires_ms: u64,
}

impl AppendBudget {
    fn permits(&self, now: u64, bytes: u64, limits: Limits, boot: Option<&str>) -> bool {
        boot.is_some()
            && self.boot.as_deref() == boot
            && self.records_left > 0
            && self.records_left <= limits.count
            && bytes <= self.bytes_left
            && self.bytes_left <= limits.bytes
            && now >= self.oldest_ms
            && now <= self.expires_ms
            && self.expires_ms == self.oldest_ms.saturating_add(limits.age_ms)
    }
}

struct Record {
    stem: String,
    sequence: u64,
    timestamp: u64,
    bytes: u64,
}

impl Record {
    fn parse(name: &str) -> Option<Self> {
        let stem = name.strip_suffix(".json")?;
        let mut parts = stem.split('-');
        let sequence = parts.next()?.parse().ok()?;
        let timestamp = parts.next()?.parse().ok()?;
        let bytes = parts.next()?.parse().ok()?;
        if !valid_hex(parts.next()?.as_bytes(), 32) || parts.next().is_some() {
            return None;
        }
        Some(Self {
            stem: stem.to_owned(),
            sequence,
            timestamp,
            bytes,
        })
    }

    fn read_event(&self, dir: &LockedDir) -> io::Result<Option<TraceEvent>> {
        let event = match dir.read(&self.event(), MAX_EVENT_BYTES) {
            Ok(bytes) => serde_json::from_slice(&bytes).ok(),
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::InvalidData
                ) =>
            {
                None
            }
            Err(err) => return Err(err),
        };
        if event.is_none() {
            dir.remove(&self.event())?;
            dir.remove(&self.prompt())?;
            dir.directory.sync_all()?;
            let _ = update_losses(&dir.directory, 1, 0);
        }
        Ok(event)
    }

    fn read_prompt(&self, dir: &LockedDir) -> io::Result<Option<String>> {
        match dir.read(&self.prompt(), MAX_PROMPT_BYTES) {
            Ok(bytes) => Ok(String::from_utf8(bytes).ok()),
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::InvalidData
                ) =>
            {
                Ok(None)
            }
            Err(err) => Err(err),
        }
    }

    fn id(&self) -> &str {
        self.stem.rsplit('-').next().expect("validated record stem")
    }

    fn event(&self) -> String {
        format!("{}.json", self.stem)
    }

    fn prompt(&self) -> String {
        format!("{}.prompt", self.stem)
    }
}

// Callers must remove structured secret-provider output and known credential
// values before capture. This also filters common credential presentations in
// otherwise unstructured prompt text.
fn filter_prompt(prompt: &str) -> String {
    let mut text = String::with_capacity(prompt.len());
    let mut key_block = false;
    let mut block_indent = None;
    for line in prompt.split_inclusive('\n') {
        let indent = line.len() - line.trim_start_matches([' ', '\t']).len();
        if let Some(parent_indent) = block_indent {
            if line.trim().is_empty() || indent > parent_indent {
                continue;
            }
            block_indent = None;
        }
        let lower = line.to_ascii_lowercase();
        let key_start = lower.contains("-----begin ") && lower.contains("private key");
        let key_end = lower.contains("-----end ") && lower.contains("private key");
        if key_start {
            key_block = true;
            text.push_str("[REDACTED]");
            if line.ends_with('\n') {
                text.push('\n');
            }
        }
        if key_block {
            if key_end {
                key_block = false;
            }
            continue;
        }

        // YAML block scalars put the value on subsequent indented lines.
        if let Some((label, value)) = lower.trim_start().split_once(':')
            && credential_label(label.trim_matches([' ', '\t', '\'', '"']))
            && matches!(value.trim().chars().next(), Some('|' | '>') | None)
        {
            block_indent = Some(indent);
        }

        let credential = lower.match_indices([':', '=']).any(|(index, _)| {
            let label = lower[..index]
                .trim_end_matches([' ', '\t', '"', '\''])
                .rsplit(|character: char| {
                    !character.is_ascii_alphanumeric() && character != '_' && character != '-'
                })
                .next()
                .unwrap_or_default();
            credential_label(label)
        }) || lower.contains("bearer ")
            || lower.split_whitespace().any(|word| {
                matches!(
                    word.trim_matches(['"', '\'', '[', ']', ',', '(', ')']),
                    "--password"
                        | "--passwd"
                        | "--token"
                        | "--secret"
                        | "--api-key"
                        | "--lease-token"
                )
            })
            || lower.match_indices("://").any(|(index, _)| {
                let authority = lower[index + 3..]
                    .split(['/', '?', '#', ' ', '\t', '\n'])
                    .next()
                    .unwrap_or_default();
                authority.contains('@')
            })
            || line
                .split(|character: char| {
                    !character.is_ascii_alphanumeric() && !matches!(character, '.' | '-' | '_')
                })
                .any(credential_token);
        if credential {
            text.push_str("[REDACTED]");
            if line.ends_with('\n') {
                text.push('\n');
            }
        } else {
            text.push_str(line);
        }
    }
    text
}

fn credential_label(label: &str) -> bool {
    matches!(
        label,
        "authorization"
            | "proxy-authorization"
            | "password"
            | "passwd"
            | "secret"
            | "token"
            | "apikey"
            | "cookie"
            | "set-cookie"
            | "secret_provider_output"
            | "secret-provider-output"
    ) || [
        "_token",
        "-token",
        "_secret",
        "-secret",
        "_password",
        "-password",
        "_key",
        "-key",
    ]
    .iter()
    .any(|suffix| label.ends_with(suffix))
}

fn credential_token(token: &str) -> bool {
    let length = token.len();
    (length >= 50 && token.starts_with("nsec1"))
        || (length >= 40 && token.starts_with("eyJ") && token.matches('.').count() == 2)
        || (length >= 24
            && [
                "ghp_",
                "gho_",
                "ghu_",
                "ghs_",
                "ghr_",
                "github_pat_",
                "sk-",
                "xoxb-",
                "xoxp-",
            ]
            .iter()
            .any(|prefix| token.starts_with(prefix)))
        || (length == 20
            && (token.starts_with("AKIA") || token.starts_with("ASIA"))
            && token
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit()))
}

pub(crate) fn state_home() -> Option<PathBuf> {
    env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| {
            env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|path| path.is_absolute())
                .map(|path| path.join(".local/state"))
        })
}

fn boot_session() -> Option<&'static str> {
    static BOOT: OnceLock<Option<String>> = OnceLock::new();
    BOOT.get_or_init(|| {
        #[cfg(target_os = "linux")]
        let id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
        #[cfg(target_os = "macos")]
        let id = {
            let mut buffer = [0_u8; 64];
            let mut length = buffer.len();
            // SAFETY: sysctlbyname writes no more than length bytes to buffer.
            syscall(unsafe {
                libc::sysctlbyname(
                    c"kern.bootsessionuuid".as_ptr(),
                    buffer.as_mut_ptr().cast(),
                    &mut length,
                    std::ptr::null_mut(),
                    0,
                )
            })
            .ok()?;
            CStr::from_bytes_until_nul(buffer.get(..length)?)
                .ok()?
                .to_str()
                .ok()?
                .to_owned()
        };
        let id = id.trim();
        (!id.is_empty()).then(|| hex::encode(Sha256::digest(id)))
    })
    .as_deref()
}

fn now_ms() -> io::Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_millis()
        .try_into()
        .map_err(io::Error::other)
}

fn random_id() -> io::Result<String> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|err| io::Error::other(err.to_string()))?;
    Ok(hex::encode(bytes))
}

fn valid_hex(bytes: &[u8], size: usize) -> bool {
    bytes.len() == size && bytes.iter().all(|byte| byte.is_ascii_hexdigit())
}

// Open each path component relative to the previous descriptor. The locked
// directory descriptor also anchors every subsequent operation and cannot
// be redirected by replacing a pathname after validation.
struct LockedDir {
    directory: File,
    _lock: File,
}

impl LockedDir {
    fn open(path: &Path, create: bool, wait: Duration) -> io::Result<Self> {
        let directory = open_trace_directory(path, create)?;
        let name = c".lock";
        let flags = libc::O_RDWR | libc::O_NONBLOCK;
        let lock = match open_relative(&directory, name, flags) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                match open_relative(&directory, name, flags | libc::O_CREAT | libc::O_EXCL) {
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                        open_relative(&directory, name, flags)
                    }
                    result => result,
                }
            }
            result => result,
        }?;
        validate_file(&lock.metadata()?)?;
        lock_file(&lock, wait)?;
        Ok(Self {
            directory,
            _lock: lock,
        })
    }

    fn read(&self, name: &str, limit: u64) -> io::Result<Vec<u8>> {
        let name = entry_name(name)?;
        let file = open_relative(&self.directory, &name, libc::O_RDONLY | libc::O_NONBLOCK)?;
        let metadata = file.metadata()?;
        validate_file(&metadata)?;
        if metadata.len() > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "trace file exceeds storage limit",
            ));
        }
        let mut bytes = Vec::new();
        file.take(limit + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "trace file exceeds storage limit",
            ));
        }
        Ok(bytes)
    }

    fn publish(&self, staged: &str, target: &str, bytes: &[u8], durable: bool) -> io::Result<()> {
        self.remove(staged)?;
        let staged_name = entry_name(staged)?;
        let target_name = entry_name(target)?;
        let mut file = open_relative(
            &self.directory,
            &staged_name,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        )?;
        let fd = self.directory.as_raw_fd();
        file.write_all(bytes)?;
        if durable {
            file.sync_all()?;
        }
        // Rename under the lock so no reader observes partial writes.
        // SAFETY: both names and the directory descriptor remain valid.
        syscall(unsafe { libc::renameat(fd, staged_name.as_ptr(), fd, target_name.as_ptr()) })
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        let name = entry_name(name)?;
        // SAFETY: unlinkat removes directory entries without following symlinks.
        let result =
            syscall(unsafe { libc::unlinkat(self.directory.as_raw_fd(), name.as_ptr(), 0) });
        match result {
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }

    fn names(&self) -> io::Result<Vec<String>> {
        let file = open_relative(&self.directory, c".", libc::O_DIRECTORY | libc::O_RDONLY)?;
        // SAFETY: the duplicate descriptor stays owned by file if fdopendir fails.
        let stream = unsafe { libc::fdopendir(file.as_raw_fd()) };
        if stream.is_null() {
            return Err(io::Error::last_os_error());
        }
        std::mem::forget(file);
        let stream = DirectoryStream(stream);
        let mut names = Vec::new();
        loop {
            errno_clear();
            // SAFETY: the stream is live, and the entry is used before iterating.
            let entry = unsafe { libc::readdir(stream.0) };
            if entry.is_null() {
                let error = io::Error::last_os_error();
                return if error.raw_os_error() == Some(0) {
                    Ok(names)
                } else {
                    Err(error)
                };
            }
            // SAFETY: the entry from readdir contains a NUL-terminated name.
            let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
            if let Ok(name) = name.to_str() {
                names.push(name.to_owned());
            }
        }
    }
}

fn open_trace_directory(path: &Path, create: bool) -> io::Result<File> {
    let mut directory = File::open("/")?;
    let mut components = path.components();
    if components.next() != Some(Component::RootDir) {
        return Err(io::Error::other("trace state path must be absolute"));
    }
    let count = components.clone().count();
    for (index, component) in components.enumerate() {
        let Component::Normal(name) = component else {
            return Err(io::Error::other("invalid trace state path"));
        };
        check_outside_git(&directory)?;
        directory = open_directory(&directory, name, create)?;
        if index + 3 >= count {
            let mask = if index + 3 == count { 0o022 } else { 0o077 };
            let metadata = directory.metadata()?;
            if metadata.uid() != effective_uid() || metadata.mode() & mask != 0 {
                return Err(io::Error::other("trace directory permissions are unsafe"));
            }
        }
    }

    Ok(directory)
}

fn lock_file(file: &File, wait: Duration) -> io::Result<()> {
    let start = Instant::now();
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(()),
            Err(TryLockError::WouldBlock) if start.elapsed() < wait => {
                thread::sleep(Duration::from_millis(1));
            }
            Err(TryLockError::WouldBlock) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "trace collector is busy",
                ));
            }
            Err(TryLockError::Error(err)) => return Err(err),
        }
    }
}

fn loss_file(directory: &File, create: bool) -> io::Result<File> {
    let flags = libc::O_RDWR | libc::O_NONBLOCK | if create { libc::O_CREAT } else { 0 };
    let name = entry_name(LOSS_FILE)?;
    let file = open_relative(directory, &name, flags)?;
    validate_file(&file.metadata()?)?;
    lock_file(&file, Duration::from_millis(20))?;
    Ok(file)
}

fn loss_counts(file: &File) -> io::Result<(u64, u64)> {
    let mut counts = [0; 16];
    match file.metadata()?.len() {
        0 => Ok((0, 0)),
        16 => {
            file.read_exact_at(&mut counts, 0)?;
            Ok((
                u64::from_le_bytes(counts[..8].try_into().expect("fixed counter width")),
                u64::from_le_bytes(counts[8..].try_into().expect("fixed counter width")),
            ))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid trace loss counters",
        )),
    }
}

fn read_losses(directory: &File) -> io::Result<(u64, u64)> {
    match loss_file(directory, false) {
        Ok(file) => loss_counts(&file),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok((0, 0)),
        Err(err) => Err(err),
    }
}

fn update_losses(directory: &File, dropped: u64, evicted: u64) -> io::Result<()> {
    let file = loss_file(directory, true)?;
    let (existing_dropped, existing_evicted) = match loss_counts(&file) {
        Ok(counts) => counts,
        Err(err) if err.kind() == io::ErrorKind::InvalidData => {
            file.set_len(0)?;
            (0, 0)
        }
        Err(err) => return Err(err),
    };
    let mut counts = [0; 16];
    counts[..8].copy_from_slice(&existing_dropped.saturating_add(dropped).to_le_bytes());
    counts[8..].copy_from_slice(&existing_evicted.saturating_add(evicted).to_le_bytes());
    file.write_all_at(&counts, 0)
}

struct DirectoryStream(*mut libc::DIR);

impl Drop for DirectoryStream {
    fn drop(&mut self) {
        // SAFETY: this owns the stream and closes it once.
        unsafe { libc::closedir(self.0) };
    }
}

fn errno_clear() {
    // SAFETY: libc provides a writable thread-local errno location.
    #[cfg(target_os = "macos")]
    unsafe {
        *libc::__error() = 0;
    }
    #[cfg(target_os = "linux")]
    unsafe {
        *libc::__errno_location() = 0;
    }
}

fn effective_uid() -> u32 {
    // SAFETY: geteuid takes no arguments.
    unsafe { libc::geteuid() }
}

fn validate_file(metadata: &Metadata) -> io::Result<()> {
    if !metadata.is_file()
        || metadata.uid() != effective_uid()
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
    {
        return Err(io::Error::other(
            "trace file permissions or type are unsafe",
        ));
    }
    Ok(())
}

fn entry_name(name: &str) -> io::Result<CString> {
    if name.contains('/') {
        return Err(io::Error::other("invalid trace entry"));
    }
    CString::new(name).map_err(io::Error::other)
}

fn open_relative(parent: &File, name: &CStr, flags: libc::c_int) -> io::Result<File> {
    // SAFETY: the descriptor and NUL-terminated name are valid, and openat
    // returns a new owned descriptor on success.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            0o600,
        )
    };
    syscall(fd)?;
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn open_directory(parent: &File, name: &OsStr, create: bool) -> io::Result<File> {
    let name = CString::new(name.as_bytes()).map_err(io::Error::other)?;
    let flags = libc::O_DIRECTORY | libc::O_RDONLY;
    match open_relative(parent, &name, flags) {
        Err(err) if create && err.kind() == io::ErrorKind::NotFound => {
            // SAFETY: descriptor and NUL-terminated entry name are valid.
            let result =
                syscall(unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) });
            match result {
                Ok(()) => parent.sync_all()?,
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(err),
            }
            open_relative(parent, &name, flags)
        }
        result => result,
    }
}

fn check_outside_git(parent: &File) -> io::Result<()> {
    let mut status = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fstatat initializes status on success and does not follow links.
    let result = syscall(unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            c".git".as_ptr(),
            status.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    });
    match result {
        Ok(()) => Err(io::Error::other(
            "trace storage must be outside Git checkouts",
        )),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn syscall(result: libc::c_int) -> io::Result<()> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
        sync::Arc,
        thread,
    };

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let path = fs::canonicalize(env::temp_dir())
                .unwrap()
                .join(format!("tix-trace-test-{}", random_id().unwrap()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn store(&self, scope: &str) -> TraceStore {
            TraceStore::at(&self.0, scope)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn opt_in_scope_and_explicit_private_export() {
        let fixture = Fixture::new();
        let store = fixture.store("origin A / project");
        let other = fixture.store("origin B / project");
        assert!(!store.enabled().unwrap());
        assert!(!store.append(TraceEvent::default(), None).unwrap());
        assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 0);
        store.enable().unwrap();
        assert!(!other.enabled().unwrap());

        let event = TraceEvent {
            agent_id: Some("private-metadata-sentinel".into()),
            ..TraceEvent::default()
        };
        assert!(
            store
                .append(event, Some("private-prompt-sentinel"))
                .unwrap()
        );
        let aggregate = store.export(false).unwrap().to_string();
        assert!(!aggregate.contains("private-"));
        assert_eq!(store.export(false).unwrap()["counts"]["invocation"], 1);
        let private = store.export(true).unwrap().to_string();
        assert!(private.contains("private-prompt-sentinel"));
        assert!(private.contains("private-metadata-sentinel"));
        assert_eq!(other.inspect().unwrap()["records"], 0);
        assert_eq!(
            fs::metadata(&store.directory).unwrap().mode() & 0o777,
            0o700
        );
        for entry in fs::read_dir(&store.directory).unwrap() {
            assert_eq!(entry.unwrap().metadata().unwrap().mode() & 0o777, 0o600);
        }
    }

    #[test]
    fn concurrent_appends_and_lifecycle_do_not_resurrect_old_events() {
        let fixture = Fixture::new();
        let store = Arc::new(fixture.store("project"));
        store.enable().unwrap();
        assert!(store.enabled().unwrap());
        let deadline = Instant::now() + Duration::from_secs(10);
        thread::scope(|scope| {
            for _ in 0..8 {
                let store = Arc::clone(&store);
                scope.spawn(move || {
                    for _ in 0..32 {
                        loop {
                            match store.append(TraceEvent::default(), Some("fixture")) {
                                Ok(saved) => {
                                    assert!(saved);
                                    break;
                                }
                                // This timeout occurs before the append acquires its lock.
                                Err(error)
                                    if error.kind() == io::ErrorKind::TimedOut
                                        && Instant::now() < deadline => {}
                                Err(error) => panic!("trace append did not complete: {error}"),
                            }
                        }
                    }
                });
            }
        });
        let admin = fixture.store("project");
        assert_eq!(admin.inspect().unwrap()["records"], 256);
        admin.purge().unwrap();
        assert!(admin.enabled().unwrap());
        assert_eq!(admin.inspect().unwrap()["records"], 0);
        assert!(!store.append(TraceEvent::default(), None).unwrap());
        admin.disable().unwrap();
        admin.enable().unwrap();
        assert!(!store.append(TraceEvent::default(), None).unwrap());
        assert_eq!(admin.inspect().unwrap()["records"], 0);
    }

    #[test]
    fn retention_evicts_by_age_count_and_bytes_and_removes_private_text() {
        let fixture = Fixture::new();
        let mut store = fixture.store("project");
        store.limits = Limits {
            count: 2,
            bytes: 2048,
            age_ms: 1000,
        };
        store.enable().unwrap();
        for (now, value) in [(100, "first"), (500, "second"), (700, "third")] {
            assert!(
                store
                    .append_at(TraceEvent::default(), Some(value), now)
                    .unwrap()
            );
        }
        let pages = store.snapshot_at(true, 700).unwrap().to_string();
        assert!(!pages.contains("first"));
        assert!(pages.contains("second"));
        assert!(pages.contains("third"));
        let over = "x".repeat(1600);
        assert!(
            store
                .append_at(TraceEvent::default(), Some(&over), 800)
                .unwrap()
        );
        assert!(
            store
                .append_at(TraceEvent::default(), Some(&over), 900)
                .unwrap()
        );
        assert_eq!(store.snapshot_at(true, 900).unwrap()["records"], 1);
        assert_eq!(store.snapshot_at(true, 1901).unwrap()["records"], 0);
        assert_eq!(store.snapshot_at(true, 1901).unwrap()["evicted"], 5);
        assert_eq!(fs::read_dir(&store.directory).unwrap().count(), 3);
    }

    #[test]
    fn excludes_credential_material_from_private_storage() {
        let fixture = Fixture::new();
        let store = fixture.store("project");
        store.enable().unwrap();
        let prompt = concat!(
            "read the ticket\nAuthorization: Bearer fixture-auth-sentinel\n",
            "secret_provider_output: fixture-output-sentinel\n",
            "{\"lease_token\":\"fixture-lease-sentinel\"}\n",
            "-----BEGIN PRIVATE KEY-----\nfixture-key-sentinel\n-----END PRIVATE KEY-----\n",
            "keep this line\n",
        );
        assert!(store.append(TraceEvent::default(), Some(prompt)).unwrap());
        let exported = store.export(true).unwrap().to_string();
        assert!(!exported.contains("sentinel"));
        assert!(exported.contains("[REDACTED]"));
        assert!(exported.contains("read the ticket"));
        assert!(exported.contains("keep this line"));
    }

    #[test]
    fn redacts_provider_tokens_urls_headers_and_flag_values() {
        let prompt = concat!(
            "-----BEGIN PGP PRIVATE KEY BLOCK-----\npgp-sentinel\n-----END PGP PRIVATE KEY BLOCK-----\n",
            "AWS_SECRET_ACCESS_KEY=aws-sentinel\nOPENAI_KEY=openai-sentinel\n",
            "X-Api-Key: header-sentinel\nx-auth-token: header2-sentinel\n",
            "token: token-sentinel\napikey=api-sentinel\nCookie: session=cookie-sentinel\n",
            "https://user:password-sentinel@host.example\n--password cli-sentinel\n",
            "ghp_githubsentinel0123456789abcdef0123456789\n",
            "sk-ant-anthropicsentinel0123456789abcdef\nAKIA0123456789ABCDEF\n",
            "secret_provider_output: |\n  provider-block-sentinel\n  second-line-sentinel\n",
            "[\"--password\", \"literal-flag-sentinel\"]\n",
            "keep ordinary context\n",
        );
        assert_eq!(filter_prompt(prompt).matches("[REDACTED]").count(), 15);
        assert!(!filter_prompt(prompt).contains("sentinel"));
        assert!(filter_prompt(prompt).ends_with("keep ordinary context\n"));
    }

    #[test]
    fn recovers_corrupt_events_budgets_and_enrollment() {
        let fixture = Fixture::new();
        let store = fixture.store("project");
        store.enable().unwrap();
        assert!(store.append(TraceEvent::default(), None).unwrap());
        let stem = format!(
            "{:020}-{:020}-000010-{}",
            99,
            now_ms().unwrap(),
            random_id().unwrap()
        );
        let bad = store.directory.join(format!("{stem}.json"));
        let text = store.directory.join(format!("{stem}.prompt"));
        for path in [&bad, &text] {
            fs::write(path, "").unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert_eq!(store.inspect().unwrap()["records"], 1);
        assert!(!bad.exists());
        assert!(!text.exists());

        fs::write(store.directory.join(BUDGET), "x".repeat(1024)).unwrap();
        assert!(store.append(TraceEvent::default(), None).unwrap());
        fs::write(store.directory.join(ENABLED), "").unwrap();
        assert!(!store.enabled().unwrap_or(false));
        store.enable().unwrap();
        let fresh = fixture.store("project");
        assert!(fresh.enabled().unwrap());
        assert_eq!(fresh.events().unwrap().len(), 2);
    }

    #[test]
    fn rebuilds_budget_from_older_boot_before_using_capacity() {
        let fixture = Fixture::new();
        let mut store = fixture.store("project");
        store.limits.count = 8;
        store.enable().unwrap();
        let event = TraceEvent::default();
        for _ in 0..8 {
            assert!(store.append(event.clone(), None).unwrap());
        }
        let now = now_ms().unwrap();
        let older = AppendBudget {
            boot: Some("previous boot".to_owned()),
            records_left: 7,
            bytes_left: store.limits.bytes,
            next_sequence: 1,
            oldest_ms: now,
            expires_ms: now + store.limits.age_ms,
        };
        fs::write(
            store.directory.join(BUDGET),
            serde_json::to_vec(&older).unwrap(),
        )
        .unwrap();
        for _ in 0..7 {
            assert!(store.append(event.clone(), None).unwrap());
        }
        let files = fs::read_dir(&store.directory)
            .unwrap()
            .filter(|entry| {
                entry
                    .as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".json")
            })
            .count();
        assert_eq!(files, 8);
        assert_eq!(store.inspect().unwrap()["evicted"], 7);
    }

    #[test]
    fn unreadable_loss_counts_do_not_hide_retained_events() {
        let fixture = Fixture::new();
        let store = fixture.store("project");
        store.enable().unwrap();
        assert!(store.append(TraceEvent::default(), None).unwrap());
        let counter = store.directory.join(".loss");
        fs::write(&counter, b"incomplete").unwrap();
        fs::set_permissions(&counter, fs::Permissions::from_mode(0o600)).unwrap();
        let report = store.inspect().unwrap();
        assert_eq!(report["records"], 1);
        assert_eq!(report["dropped"], Value::Null);
        assert_eq!(report["evicted"], Value::Null);
        let snapshot = store.report_snapshot().unwrap();
        assert_eq!(snapshot.events.len(), 1);
        assert_eq!(snapshot.dropped, None);
        assert_eq!(snapshot.evicted, None);
    }

    #[test]
    fn disabled_store_checkpoints_the_next_record_expiration() {
        let fixture = Fixture::new();
        let mut store = fixture.store("project");
        store.limits.age_ms = 1000;
        let now = now_ms().unwrap();
        store.enable().unwrap();
        assert!(store.append_at(TraceEvent::default(), None, now).unwrap());
        assert!(
            store
                .append_at(TraceEvent::default(), None, now + 250)
                .unwrap()
        );
        store.disable().unwrap();
        assert!(
            !store
                .append_at(TraceEvent::default(), None, now + 1100)
                .unwrap()
        );
        let dir = store.locked(false).unwrap().unwrap();
        let budget = TraceStore::cached_budget(&dir).unwrap().unwrap();
        assert_eq!(budget.expires_ms, now + 1250);
    }

    #[test]
    fn disabled_activity_expires_private_text() {
        let fixture = Fixture::new();
        let mut store = fixture.store("project");
        store.limits.age_ms = 1000;
        let now = now_ms().unwrap();
        store.enable().unwrap();
        assert!(
            store
                .append_at(TraceEvent::default(), Some("retained"), now)
                .unwrap()
        );
        store.disable().unwrap();
        assert!(
            !store
                .append_at(TraceEvent::default(), None, now + 1001)
                .unwrap()
        );
        assert!(!fs::read_dir(&store.directory).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".prompt")
        }));
    }

    #[test]
    fn purge_recovers_corrupt_setting_and_abandoned_writes() {
        let fixture = Fixture::new();
        let store = fixture.store("project");
        store.enable().unwrap();
        assert!(
            store
                .append(TraceEvent::default(), Some("committed text"))
                .unwrap()
        );

        let oversized = "x".repeat(MAX_PROMPT_BYTES as usize + 1);
        assert!(
            store
                .append(TraceEvent::default(), Some(&oversized))
                .is_err()
        );
        assert_eq!(store.inspect().unwrap()["dropped"], 1);
        fs::write(store.directory.join(ENABLED), "malformed").unwrap();
        fs::write(store.directory.join(STAGED_EVENT), "partial event").unwrap();
        fs::write(store.directory.join(STAGED_TEXT), "partial prompt").unwrap();
        assert!(store.enabled().is_err());
        store.purge().unwrap();
        assert!(!store.enabled().unwrap());
        assert_eq!(store.inspect().unwrap()["records"], 0);
        assert_eq!(store.inspect().unwrap()["dropped"], 0);
        assert_eq!(fs::read_dir(&store.directory).unwrap().count(), 1);
    }

    #[test]
    fn state_inside_checkout_is_rejected_without_writes() {
        let fixture = Fixture::new();
        fs::create_dir(fixture.0.join(".git")).unwrap();
        let store = fixture.store("project");
        assert!(store.enable().is_err());
        assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 1);
    }

    #[test]
    fn collector_lock_contention_returns_promptly() {
        let fixture = Fixture::new();
        let store = fixture.store("project");
        store.enable().unwrap();
        let _lock = store.locked(false).unwrap().unwrap();
        let (send, receive) = std::sync::mpsc::channel();
        let candidate = fixture.store("project");
        let contender = thread::spawn(move || {
            let result = candidate.append(TraceEvent::default(), None);
            send.send(result).unwrap();
        });
        let result = receive.recv_timeout(std::time::Duration::from_secs(1));
        drop(_lock);
        contender.join().unwrap();
        assert_eq!(result.unwrap().unwrap_err().kind(), io::ErrorKind::TimedOut);
        let oversized = "x".repeat(MAX_PROMPT_BYTES as usize + 1);
        assert!(
            store
                .append(TraceEvent::default(), Some(&oversized))
                .is_err()
        );
        assert_eq!(store.inspect().unwrap()["dropped"], 2);
    }

    #[test]
    #[ignore = "manual storage throughput profile"]
    fn store_profile() {
        let fixture = Fixture::new();
        let store = fixture.store("project");
        let prompt = "synthetic prompt line\n".repeat(48);
        let start = Instant::now();
        for _ in 0..6000 {
            assert!(!store.append(TraceEvent::default(), Some(&prompt)).unwrap());
        }
        println!("6000 disabled append checks: {:?}", start.elapsed());
        store.enable().unwrap();

        let event = TraceEvent {
            kind: TraceKind::Prompt,
            ..TraceEvent::default()
        };
        let start = Instant::now();
        for index in 1..=6000 {
            assert!(store.append(event.clone(), Some(&prompt)).unwrap());
            if [100, 1000, 4096, 6000].contains(&index) {
                println!("{index} cumulative enabled appends: {:?}", start.elapsed());
            }
        }
        let start = Instant::now();
        let stats = store.inspect().unwrap();
        println!("inspect: {:?}, {stats}", start.elapsed());
        let start = Instant::now();
        store.purge().unwrap();
        println!("purge: {:?}", start.elapsed());
    }

    #[test]
    fn refuses_symlinks_and_world_accessible_state() {
        let fixture = Fixture::new();
        let store = fixture.store("project");
        fs::create_dir_all(store.directory.parent().unwrap()).unwrap();
        let outside = fixture.0.join("outside");
        fs::create_dir(&outside).unwrap();
        symlink(&outside, &store.directory).unwrap();
        assert!(store.enable().is_err());
        assert!(store.export(true).is_err());
        fs::remove_file(&store.directory).unwrap();
        fs::create_dir(&store.directory).unwrap();
        fs::set_permissions(&store.directory, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(store.enable().is_err());
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    }
}
