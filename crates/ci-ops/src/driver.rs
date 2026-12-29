//! Serial CI listener slot driver with crash-recovery journal (`attempt.json`),
//! cross-chunk secret-redacting log `Archive`, cancelled stop acknowledgement,
//! and private shadow timing logs. Mirrors `.devcontainer/tix-ci/{driver,runner,shadow}.py`.

use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;

use crate::{
    ci_lock,
    error::{CiOpsError, CiResult},
    process::{
        ProcessOptions, append_private_line, atomic_write_private, ensure_private_dir,
        flock_exclusive_nonblocking, fsync_dir, is_sha256_hex, now_unix_ms, now_unix_ns,
        now_unix_secs, open_private_read, run_with_deadline,
    },
    statement,
};

pub const SHADOW_MAX_BYTES: usize = 64 * 1024 * 1024;
pub const ARCHIVE_CHUNK_BYTES: usize = 16 * 1024;
pub const MAX_REDACTION_LITERALS: usize = 64;
pub const MAX_REDACTION_LITERAL_BYTES: usize = 4096;

pub fn remaining_seconds(assignment: &Value) -> CiResult<i64> {
    let expires_at = assignment
        .get("expires_at")
        .and_then(Value::as_i64)
        .ok_or_else(|| CiOpsError::new("refused", "missing assignment expires_at"))?;
    Ok((expires_at - now_unix_ms()) / 1000)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostContext {
    pub listener: String,
    pub generation: i64,
    pub actor: String,
    pub audience: String,
    pub project: String,
    pub review_enabled: bool,
}

#[derive(Debug, Clone)]
pub struct RunOutcome {
    pub container: String,
    pub exit_code: i32,
    pub signal: Option<String>,
    pub result: String,
    pub summary: Option<String>,
    pub review: Option<Value>,
}

impl RunOutcome {
    pub fn to_json(&self) -> Value {
        let mut obj = serde_json::Map::new();
        obj.insert("container".into(), Value::String(self.container.clone()));
        let exit_code_val = if self.signal.is_some() || !(0..=255).contains(&self.exit_code) {
            Value::Null
        } else {
            json!(self.exit_code)
        };
        obj.insert("exit_code".into(), exit_code_val);
        obj.insert(
            "signal".into(),
            self.signal
                .as_ref()
                .map(|s| Value::String(s.clone()))
                .unwrap_or(Value::Null),
        );
        obj.insert("result".into(), Value::String(self.result.clone()));
        if let Some(s) = &self.summary {
            obj.insert("summary".into(), Value::String(s.clone()));
        }
        if let Some(r) = &self.review {
            obj.insert("review".into(), r.clone());
        }
        Value::Object(obj)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(default)]
pub struct ShadowCostRateCard {
    pub rate: Option<f64>,
    pub currency: Option<String>,
    pub rate_date: Option<String>,
    pub fx_cad: Option<f64>,
    pub fx_source: Option<String>,
    pub estimate: bool,
    pub uncertainty: Option<Value>,
}

impl Default for ShadowCostRateCard {
    fn default() -> Self {
        Self {
            rate: None,
            currency: None,
            rate_date: None,
            fx_cad: None,
            fx_source: None,
            estimate: true,
            uncertainty: None,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct ShadowEventContext {
    pub pair: Option<String>,
    pub scenario: Option<String>,
    pub row: Option<Value>,
    pub receipt: Option<String>,
    pub offset_ms: Option<f64>,
    pub error_ms: Option<f64>,
    pub pool: Option<String>,
    pub cache: Option<String>,
    pub load: Option<Value>,
    pub concurrency: Option<u64>,
    pub evidence: Option<Value>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(default)]
pub struct ShadowTimingConfig {
    pub meter: String,
    pub gap: String,
    pub cost: ShadowCostRateCard,
    pub event_context: ShadowEventContext,
}

impl Default for ShadowTimingConfig {
    fn default() -> Self {
        Self {
            meter: "listener-monotonic".into(),
            gap: "unsigned-listener-shadow".into(),
            cost: ShadowCostRateCard::default(),
            event_context: ShadowEventContext::default(),
        }
    }
}

/// Host adapter trait supplying authenticated service operations to `tick()`.
pub trait DriverHost {
    fn context(&self) -> &HostContext;
    fn shadow_timing_config(&self) -> ShadowTimingConfig {
        ShadowTimingConfig::default()
    }
    /// Fail-closed preflight check invoked before `ready()` or `claim()`.
    fn preflight(&self) -> CiResult<()> {
        Ok(())
    }
    fn ready(&mut self) -> CiResult<Value>;
    fn qualify(&mut self, _offer: &Value) -> CiResult<Value> {
        Err(CiOpsError::new(
            "unsupported",
            "review qualification is not implemented on this host",
        ))
    }
    fn source(&mut self, _offer: &Value) -> CiResult<(PathBuf, PathBuf, String, Value)> {
        Err(CiOpsError::new(
            "unsupported",
            "source verification is not implemented on this host",
        ))
    }
    fn prepare(&mut self, source: &Path, bundle: &Path, _binding: &Value) -> CiResult<()> {
        if !source.is_dir() || !bundle.is_dir() {
            return Err(CiOpsError::new(
                "refused",
                "source or bundle path does not exist",
            ));
        }
        Ok(())
    }
    fn sign_assignment(&mut self, offer: &Value) -> CiResult<Value>;
    fn claim(&mut self, signed: &Value) -> CiResult<Value>;
    fn reserve(&mut self, signed: &Value) -> CiResult<()>;
    fn running(&mut self, assignment: &Value) -> CiResult<()>;
    fn fail(&mut self, assignment: &Value) -> CiResult<()>;
    fn finish(&mut self, assignment: &Value) -> CiResult<()>;
    fn current(&self, offer: &Value) -> CiResult<bool>;
    fn terminal(&mut self, assignment: &Value, request: &Value) -> CiResult<bool>;
    fn post_log(&self, body: &Value) -> CiResult<Value>;
    fn seal(&mut self, offer: &Value, result: &Value, proof: &Value) -> CiResult<Value>;
    fn submit(&mut self, receipt: &Value) -> CiResult<Value>;
    fn recover_guest(&mut self, run: &str, image: &str, cid: &str) -> CiResult<()>;
    fn run_check(
        &self,
        offer: &Value,
        binding: &Value,
        archive: &mut Archive<'_>,
        cancelled: &mut dyn FnMut() -> bool,
        record_guest: &mut dyn FnMut(&str, &str, &str) -> CiResult<()>,
    ) -> CiResult<RunOutcome>;
    fn redaction_literals(&self, _offer: &Value) -> Vec<Vec<u8>> {
        Vec::new()
    }
}

fn is_route_id(s: &str) -> bool {
    let bytes = s.as_bytes();
    (1..=128).contains(&bytes.len())
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
}

pub fn authorize(ctx: &HostContext, offer: &Value) -> CiResult<Value> {
    let a = offer
        .get("assignment")
        .and_then(Value::as_object)
        .ok_or_else(|| CiOpsError::new("refused", "offer missing assignment"))?;
    let b = a
        .get("binding")
        .and_then(Value::as_object)
        .ok_or_else(|| CiOpsError::new("refused", "assignment missing binding"))?;
    let request = offer
        .get("request")
        .ok_or_else(|| CiOpsError::new("refused", "offer missing request"))?;
    let execution = offer
        .get("execution")
        .ok_or_else(|| CiOpsError::new("refused", "offer missing execution"))?;
    let run = a
        .get("run")
        .and_then(Value::as_str)
        .ok_or_else(|| CiOpsError::new("refused", "assignment missing run"))?;
    let req_digest = ci_lock::digest(request)?;

    if a.get("actor").and_then(Value::as_str) != Some(ctx.actor.as_str())
        || a.get("listener").and_then(Value::as_str) != Some(ctx.listener.as_str())
        || a.get("audience").and_then(Value::as_str) != Some(ctx.audience.as_str())
        || a.get("generation").and_then(Value::as_i64) != Some(ctx.generation)
        || !is_sha256_hex(run)
        || b.get("project").and_then(Value::as_str) != Some(ctx.project.as_str())
        || request.get("project").and_then(Value::as_str) != Some(ctx.project.as_str())
        || a.get("request_sha256").and_then(Value::as_str) != Some(req_digest.as_str())
        || b.get("policy_sha256") != request.get("policy_sha256")
        || b.get("platform")
            != execution
                .get("devcontainer")
                .and_then(|d| d.get("platform"))
        || b.get("image") != execution.get("image")
        || remaining_seconds(offer.get("assignment").unwrap())? <= 10
    {
        return Err(CiOpsError::new(
            "refused",
            "assignment binding does not match enrolled listener context",
        ));
    }
    let check_id = b
        .get("check")
        .and_then(Value::as_str)
        .ok_or_else(|| CiOpsError::new("refused", "binding missing check"))?;
    let checks = request
        .get("checks")
        .and_then(Value::as_array)
        .ok_or_else(|| CiOpsError::new("refused", "request missing checks"))?;
    let matching: Vec<&Value> = checks
        .iter()
        .filter(|c| c.get("check_id").and_then(Value::as_str) == Some(check_id))
        .collect();
    if matching.len() != 1 {
        return Err(CiOpsError::new("refused", "ambiguous or missing check"));
    }
    let check = matching[0];
    if check.get("kind").and_then(Value::as_str) == Some("pr_review") {
        if !ctx.review_enabled || check.get("reviewer") != a.get("actor") {
            return Err(CiOpsError::new(
                "refused",
                "pr_review assignment not permitted on this listener",
            ));
        }
    } else if check.get("kind").and_then(Value::as_str) != Some("command") || ctx.review_enabled {
        return Err(CiOpsError::new(
            "refused",
            "command assignment not permitted on review listener",
        ));
    }
    let mut binding = b.clone();
    binding.insert("request_check".into(), check.clone());
    binding.insert("run".into(), Value::String(run.to_owned()));
    binding.insert(
        "approval".into(),
        execution.get("approval").cloned().unwrap_or(Value::Null),
    );
    binding.insert(
        "execution_sha256".into(),
        offer
            .get("execution_sha256")
            .cloned()
            .unwrap_or(Value::Null),
    );
    Ok(Value::Object(binding))
}

fn save_attempt(path: &Path, entry: &Value) -> CiResult<()> {
    let bytes = ci_lock::encode(entry)?;
    atomic_write_private(path, &bytes)
}

/// Cross-chunk secret-redacting log uploader matching `.devcontainer/tix-ci/driver.py`.
pub struct Archive<'a> {
    run_id: String,
    generation: i64,
    post: &'a mut dyn FnMut(&Value) -> CiResult<Value>,
    position: u64,
    literals: Vec<Vec<u8>>,
    pending: Vec<u8>,
    sources: Vec<String>,
    closed: bool,
    buffer: Vec<u8>,
    stream: Option<String>,
}

impl<'a> Archive<'a> {
    pub fn new(
        assignment: &Value,
        literals: Vec<Vec<u8>>,
        post: &'a mut dyn FnMut(&Value) -> CiResult<Value>,
    ) -> CiResult<Self> {
        let run_id = assignment
            .get("run")
            .and_then(Value::as_str)
            .ok_or_else(|| CiOpsError::new("invalid_input", "missing run id"))?
            .to_owned();
        let generation = assignment
            .get("generation")
            .and_then(Value::as_i64)
            .ok_or_else(|| CiOpsError::new("invalid_input", "missing generation"))?;
        let mut dedup = literals;
        dedup.sort();
        dedup.dedup();
        dedup.sort_by_key(|b| std::cmp::Reverse(b.len()));
        if dedup.len() > MAX_REDACTION_LITERALS
            || dedup
                .iter()
                .any(|s| s.is_empty() || s.len() > MAX_REDACTION_LITERAL_BYTES)
        {
            return Err(CiOpsError::new(
                "invalid_input",
                "invalid redaction literal list",
            ));
        }
        Ok(Self {
            run_id,
            generation,
            post,
            position: 0,
            literals: dedup,
            pending: Vec::new(),
            sources: Vec::new(),
            closed: false,
            buffer: Vec::new(),
            stream: None,
        })
    }

    pub fn emit(&mut self, stream: &str, data: &[u8]) -> CiResult<()> {
        if self.closed || !matches!(stream, "stdout" | "stderr" | "tool" | "diagnostic") {
            return Err(CiOpsError::new("invalid_input", "invalid archive stream"));
        }
        for chunk in data.chunks(ARCHIVE_CHUNK_BYTES) {
            self.pending.extend_from_slice(chunk);
            self.sources
                .extend(std::iter::repeat_n(stream.to_owned(), chunk.len()));
            self.flush(false)?;
        }
        Ok(())
    }

    fn upload_buffer(&mut self) -> CiResult<()> {
        let stream = self.stream.clone().unwrap_or_else(|| "stdout".to_owned());
        let encoded = STANDARD.encode(&self.buffer);
        let body = json!({
            "run_id": self.run_id,
            "generation": self.generation,
            "action": "append",
            "position": self.position,
            "stream": stream,
            "data": encoded,
        });
        let reply = (self.post)(&body)?;
        if reply.get("next_position").and_then(Value::as_u64) != Some(self.position + 1) {
            return Err(CiOpsError::new("refused", "archive next_position mismatch"));
        }
        self.position += 1;
        self.buffer.clear();
        Ok(())
    }

    fn send_segment(&mut self, stream: &str, data: &[u8]) -> CiResult<()> {
        if self.stream.as_deref() != Some(stream) && !self.buffer.is_empty() {
            self.upload_buffer()?;
        }
        self.stream = Some(stream.to_owned());
        let mut i = 0;
        while i < data.len() {
            let take = (ARCHIVE_CHUNK_BYTES - self.buffer.len()).min(data.len() - i);
            self.buffer.extend_from_slice(&data[i..i + take]);
            i += take;
            if self.buffer.len() == ARCHIVE_CHUNK_BYTES {
                self.upload_buffer()?;
            }
        }
        Ok(())
    }

    fn flush(&mut self, final_flush: bool) -> CiResult<()> {
        if self.pending.is_empty() {
            if final_flush && !self.buffer.is_empty() {
                self.upload_buffer()?;
            }
            return Ok(());
        }
        let max_lit = self.literals.first().map(Vec::len).unwrap_or(0);
        let limit = if !final_flush && max_lit > 1 {
            self.pending.len().saturating_sub(max_lit - 1)
        } else {
            self.pending.len()
        };
        if limit == 0 {
            return Ok(());
        }
        let mut offset = 0usize;
        let mut cur_stream = self.sources[0].clone();
        let mut out = Vec::new();
        while offset < limit {
            if cur_stream != self.sources[offset] {
                let seg = std::mem::take(&mut out);
                self.send_segment(&cur_stream, &seg)?;
                cur_stream = self.sources[offset].clone();
            }
            let mut matched = false;
            for secret in &self.literals {
                if self.pending[offset..].starts_with(secret) {
                    out.extend_from_slice(b"[REDACTED]");
                    offset += secret.len();
                    matched = true;
                    break;
                }
            }
            if !matched {
                out.push(self.pending[offset]);
                offset += 1;
            }
        }
        if !out.is_empty() {
            self.send_segment(&cur_stream, &out)?;
        }
        if final_flush && !self.buffer.is_empty() {
            self.upload_buffer()?;
        }
        self.pending.drain(..offset);
        self.sources.drain(..offset);
        Ok(())
    }

    pub fn finish(&mut self) -> CiResult<Value> {
        if self.closed {
            return Err(CiOpsError::new("refused", "archive already closed"));
        }
        self.flush(true)?;
        let body = json!({
            "run_id": self.run_id,
            "generation": self.generation,
            "action": "finish",
            "chunks": self.position,
            "complete": true,
        });
        let reply = (self.post)(&body)?;
        if reply
            .get("archive")
            .and_then(|a| a.get("complete"))
            .and_then(Value::as_bool)
            != Some(true)
        {
            return Err(CiOpsError::new("refused", "archive finish unconfirmed"));
        }
        self.closed = true;
        Ok(reply)
    }
}

/// Reconcile a journaled `attempt.json` entry (used both on normal completion
/// and after process crash/restart).
pub fn reconcile(
    host: &mut dyn DriverHost,
    path: &Path,
    entry: &mut Value,
) -> CiResult<Option<Value>> {
    let a = entry
        .get("assignment")
        .cloned()
        .ok_or_else(|| CiOpsError::new("refused", "attempt missing assignment"))?;
    if let Some(guest) = entry.get("guest").and_then(Value::as_array).cloned()
        && guest.len() == 3
    {
        let (Some(run), Some(image), Some(cid)) =
            (guest[0].as_str(), guest[1].as_str(), guest[2].as_str())
        else {
            return Err(CiOpsError::new("refused", "invalid guest record"));
        };
        host.recover_guest(run, image, cid)?;
        if let Some(obj) = entry.as_object_mut() {
            obj.remove("guest");
        }
        save_attempt(path, entry)?;
    }

    let mut result = None;
    let phase = entry.get("phase").and_then(Value::as_str).unwrap_or("");
    if phase != "claim" {
        if remaining_seconds(&a)? >= 0 {
            let outcome = if let Some(receipt) = entry.get("receipt").cloned() {
                match host.submit(&receipt) {
                    Ok(res) => {
                        let expected_run = a.get("run").and_then(Value::as_str);
                        let expected_result = entry.get("result").and_then(Value::as_str);
                        if res.get("run_id").and_then(Value::as_str) != expected_run
                            || res.get("outcome").and_then(Value::as_str) != expected_result
                        {
                            return Err(CiOpsError::new("refused", "submit receipt mismatch"));
                        }
                        Ok(Some(res))
                    }
                    Err(err) => Err(err),
                }
            } else {
                host.fail(&a).map(|_| None)
            };
            match outcome {
                Ok(val) => result = val,
                Err(err) => {
                    let Some(request) = entry.get("request") else {
                        return Err(err);
                    };
                    if !host.terminal(&a, request)? {
                        return Err(err);
                    }
                }
            }
        }
        host.finish(&a)?;
    }
    if path.exists() {
        fs::remove_file(path)?;
    }
    if let Some(parent) = path.parent() {
        fsync_dir(parent)?;
    }
    Ok(result)
}

/// Format Unix nanoseconds as a UTC timestamp with a nine-digit fraction.
///
/// Panics if the timestamp is outside the four-digit UTC year range.
pub fn format_timestamp_ns(wall_ns: u128) -> String {
    let seconds = wall_ns / 1_000_000_000;
    assert!(seconds < 253_402_300_800, "timestamp exceeds year 9999");
    let nanos = wall_ns % 1_000_000_000;
    let day_seconds = seconds % 86_400;
    // Shift the civil calendar to March so the leap day ends the year.
    let days = seconds / 86_400 + 719_468;
    let era = days / 146_097;
    let day_of_era = days % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let march_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * march_month + 2) / 5 + 1;
    let month = if march_month < 10 {
        march_month + 3
    } else {
        march_month - 9
    };
    let year = era * 400 + year_of_era + u128::from(month <= 2);
    let hour = day_seconds / 3600;
    let minute = day_seconds / 60 % 60;
    let second = day_seconds % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{nanos:09}Z")
}

fn append_shadow_row(root: &Path, file: &str, mut row: Value, context: impl Serialize) {
    if let (Some(row), Ok(Value::Object(context))) =
        (row.as_object_mut(), serde_json::to_value(context))
    {
        row.extend(context);
        if let Ok(bytes) = serde_json::to_vec(row) {
            let _ = append_private_line(&root.join(file), &bytes, SHADOW_MAX_BYTES);
        }
    }
}

fn record_shadow_timing(
    root: &Path,
    offer: &Value,
    marks: &BTreeMap<String, (u128, u128)>,
    final_result: Option<&str>,
    timing_cfg: &ShadowTimingConfig,
) {
    let Some(req) = offer.get("request") else {
        return;
    };
    let Some(assignment) = offer.get("assignment") else {
        return;
    };
    let Some(binding) = assignment.get("binding") else {
        return;
    };
    let (quantity, period) = match (marks.get("assigned"), marks.get("released")) {
        (Some(&(wall_a, mono_a)), Some(&(wall_b, mono_b)))
            if mono_b >= mono_a
                && wall_b >= wall_a
                && (wall_b - wall_a).abs_diff(mono_b - mono_a) <= 100_000_000
                && marks
                    .get("finished")
                    .is_none_or(|&(wall, mono)| wall_b >= wall && mono_b >= mono) =>
        {
            (
                Some((mono_b - mono_a) as f64 / 1e9),
                Some([format_timestamp_ns(wall_a), format_timestamp_ns(wall_b)]),
            )
        }
        _ => (None, None),
    };
    let cost_row = json!({
        "system": "tix",
        "version": 1,
        "run": req.get("request_id"),
        "attempt": offer.get("attempt"),
        "job": assignment.get("run"),
        "resource": "listener",
        "unit": "slot_second",
        "quantity": quantity,
        "period": period,
        "meter": timing_cfg.meter,
        "gap": timing_cfg.gap,
        "platform": binding.get("platform"),
        "image": binding.get("image"),
    });
    append_shadow_row(root, "shadow-costs.jsonl", cost_row, &timing_cfg.cost);
    let job = assignment["run"].as_str().unwrap_or_default();
    let mut parents = Vec::<String>::new();
    for event in ["assigned", "started", "finished"] {
        let Some(&(wall, mono)) = marks.get(event) else {
            break;
        };
        let outcome = if event == "finished" {
            match final_result {
                Some("passed") => "success",
                Some("cancelled") => "cancelled",
                _ => "failure",
            }
        } else {
            "pending"
        };
        let event_id = format!("{job}:{event}");
        let event_row = json!({
            "system": "tix",
            "version": 1,
            "lane": "shadow",
            "run": req.get("request_id"),
            "attempt": offer.get("attempt"),
            "job": assignment.get("run"),
            "event": event,
            "outcome": outcome,
            "event_id": event_id,
            "parents": parents,
            "clock": timing_cfg.meter,
            "utc": format_timestamp_ns(wall),
            "gap": timing_cfg.gap,
            "repository": req.get("repository"),
            "head": req.get("head"),
            "tree": req.get("tree"),
            "plan_sha256": req.get("plan_sha256"),
            "ticket": req.get("ticket"),
            "revision": req.get("revision"),
            "monotonic_ns": mono as u64,
            "platform": binding.get("platform"),
            "image": binding.get("image"),
        });
        append_shadow_row(
            root,
            "shadow-events.jsonl",
            event_row,
            &timing_cfg.event_context,
        );
        parents = vec![event_id];
    }
}

/// Execute one serial CI listener slot tick with `slot.lock` exclusion and
/// `attempt.json` crash recovery.
pub fn tick(
    root: &Path,
    host: &mut dyn DriverHost,
    shadow_timing: bool,
) -> CiResult<Option<Value>> {
    ensure_private_dir(root)?;
    let _lock = flock_exclusive_nonblocking(&root.join("slot.lock"))?;
    let attempt_path = root.join("attempt.json");
    if attempt_path.exists() {
        let raw = open_private_read(&attempt_path, 4 * 1024 * 1024)?;
        let text = std::str::from_utf8(&raw)
            .map_err(|_| CiOpsError::new("invalid_input", "attempt.json is not valid UTF-8"))?;
        let mut entry = ci_lock::parse(text)?;
        return reconcile(host, &attempt_path, &mut entry);
    }
    host.preflight()?;
    let offer = host.ready()?;
    if offer.get("assignment").is_none() || offer.get("assignment") == Some(&Value::Null) {
        return Ok(None);
    }
    let mut binding = authorize(host.context(), &offer)?;
    let a = offer["assignment"].clone();
    let is_review = binding
        .get("request_check")
        .and_then(|c| c.get("kind"))
        .and_then(Value::as_str)
        == Some("pr_review");
    let expected_image_id = if is_review {
        let _approved = host.qualify(&offer)?;
        None
    } else {
        let (source_path, bundle_path, image_id, tools) = host.source(&offer)?;
        if let Some(obj) = binding.as_object_mut() {
            obj.insert("remaining".into(), json!(remaining_seconds(&a)?));
            obj.insert("tools".into(), tools);
        }
        host.prepare(&source_path, &bundle_path, &binding)?;
        Some(image_id)
    };
    let signed = host.sign_assignment(&offer)?;
    let mut entry = json!({
        "assignment": a,
        "phase": "claim",
        "request": offer["request"],
    });
    save_attempt(&attempt_path, &entry)?;
    let claimed = host.claim(&signed)?;
    if claimed.get("assignment") != Some(&a) {
        return Err(CiOpsError::new("refused", "claim assignment mismatch"));
    }
    entry["phase"] = Value::String("reserve".into());
    save_attempt(&attempt_path, &entry)?;

    let timing_cfg = shadow_timing.then(|| host.shadow_timing_config());
    let mut marks = BTreeMap::new();
    let mono_origin = Instant::now();
    let mut mark = |name: &str| {
        if shadow_timing {
            marks.insert(
                name.to_owned(),
                (now_unix_ns(), mono_origin.elapsed().as_nanos()),
            );
        }
    };

    let mut final_result = None;
    let response = (|| {
        host.reserve(&signed)?;
        mark("assigned");
        host.running(&a)?;
        entry["phase"] = Value::String("running".into());
        save_attempt(&attempt_path, &entry)?;

        let next_poll = Cell::new(Instant::now());
        let exhausted = Cell::new(false);
        let poll_error: RefCell<Option<CiOpsError>> = RefCell::new(None);
        let literals = host.redaction_literals(&offer);
        let expected_run = a.get("run").and_then(Value::as_str).unwrap_or("");
        let expected_image = expected_image_id
            .as_deref()
            .or_else(|| {
                a.get("binding")
                    .and_then(|b| b.get("image"))
                    .and_then(Value::as_str)
            })
            .unwrap_or("");

        let (out, proof) = {
            let host_ref: &dyn DriverHost = &*host;
            let mut post_fn = |body: &Value| -> CiResult<Value> { host_ref.post_log(body) };
            let mut archive = Archive::new(&a, literals, &mut post_fn)?;
            let mut cancelled = || -> bool {
                if remaining_seconds(&a).unwrap_or(0) <= 10 {
                    exhausted.set(true);
                    return true;
                }
                let now = Instant::now();
                if now < next_poll.get() {
                    return false;
                }
                match host_ref.current(&offer) {
                    Ok(true) => {
                        next_poll.set(now + Duration::from_secs(1));
                        false
                    }
                    Ok(false) => true,
                    Err(err) => {
                        // Never turn a transient current() poll error into a signed cancelled receipt.
                        *poll_error.borrow_mut() = Some(err);
                        true
                    }
                }
            };
            let mut record_guest = |run: &str, image: &str, cid: &str| -> CiResult<()> {
                next_poll.set(Instant::now());
                if run != expected_run || image != expected_image {
                    return Err(CiOpsError::new(
                        "refused",
                        "guest run or image does not match assignment",
                    ));
                }
                entry["guest"] = json!([run, image, cid]);
                save_attempt(&attempt_path, &entry)
            };
            mark("started");
            let run = host_ref.run_check(
                &offer,
                &binding,
                &mut archive,
                &mut cancelled,
                &mut record_guest,
            );
            mark("finished");
            let mut out = run?;
            if let Some(err) = poll_error.borrow_mut().take() {
                return Err(err);
            }
            if exhausted.get() && out.result == "cancelled" {
                out.result = "timeout".to_owned();
            }
            let proof = archive.finish()?;
            mark("finished");
            (out, proof)
        };
        final_result = Some(out.result.clone());
        if let Some(obj) = entry.as_object_mut() {
            obj.remove("guest");
        }
        let receipt = host.seal(&offer, &out.to_json(), &proof)?;
        if receipt.get("run_id").and_then(Value::as_str) != a.get("run").and_then(Value::as_str) {
            return Err(CiOpsError::new("refused", "sealed receipt run_id mismatch"));
        }
        entry["receipt"] = receipt;
        entry["result"] = Value::String(out.result.clone());
        save_attempt(&attempt_path, &entry)?;
        let response = reconcile(host, &attempt_path, &mut entry)?;
        mark("released");
        Ok(response)
    })();
    if let Some(timing_cfg) = timing_cfg {
        record_shadow_timing(root, &offer, &marks, final_result.as_deref(), &timing_cfg);
    }
    response
}

#[derive(Clone, Serialize, Deserialize)]
pub struct HostConfig {
    pub origin: String,
    pub project: String,
    pub profile: String,
    pub issuer_profile: String,
    pub listener: String,
    pub generation: i64,
    pub actor: String,
    pub audience: String,
    pub state: PathBuf,
    pub root: PathBuf,
    pub enrollment: PathBuf,
    pub agentd: PathBuf,
    pub tix: PathBuf,
    #[serde(default)]
    pub review_broker: Option<PathBuf>,
    #[serde(default)]
    pub source: Option<Value>,
    #[serde(default)]
    pub shadow_timing: Option<ShadowTimingConfig>,
}

impl std::fmt::Debug for HostConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostConfig")
            .field("origin", &self.origin)
            .field("project", &self.project)
            .field("listener", &self.listener)
            .field("generation", &self.generation)
            .field("review_enabled", &self.review_broker.is_some())
            .finish_non_exhaustive()
    }
}

pub fn load_host_config(path: &Path) -> CiResult<HostConfig> {
    if !path.is_absolute() {
        return Err(CiOpsError::new(
            "insecure_path",
            "host config path must be absolute",
        ));
    }
    let canon = path.canonicalize().map_err(|_| {
        CiOpsError::new("insecure_path", "host config path cannot be canonicalized")
    })?;
    if canon != path {
        return Err(CiOpsError::new(
            "insecure_path",
            "host config path must be canonical",
        ));
    }
    let raw = open_private_read(path, 65536)?;
    let text = std::str::from_utf8(&raw)
        .map_err(|_| CiOpsError::new("invalid_config", "host config is not valid UTF-8"))?;
    let cfg: HostConfig = serde_json::from_str(text)?;
    if cfg.profile == cfg.issuer_profile {
        return Err(CiOpsError::new(
            "invalid_config",
            "listener profile must differ from issuer_profile",
        ));
    }
    let parsed = Url::parse(&cfg.origin)
        .map_err(|_| CiOpsError::new("invalid_config", "invalid origin URL"))?;
    if parsed.scheme() != "https"
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || (parsed.path() != "" && parsed.path() != "/")
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(CiOpsError::new(
            "invalid_config",
            "host config origin must be a bare https URL",
        ));
    }
    for p in [
        &cfg.state,
        &cfg.root,
        &cfg.enrollment,
        &cfg.agentd,
        &cfg.tix,
    ] {
        if !p.is_absolute() {
            return Err(CiOpsError::new(
                "invalid_config",
                "host config paths must be absolute",
            ));
        }
    }
    if let Some(broker) = &cfg.review_broker {
        if cfg.source.is_some() || !broker.is_absolute() {
            return Err(CiOpsError::new(
                "invalid_config",
                "review host config cannot specify source and must use an absolute broker path",
            ));
        }
    } else if let Some(src) = &cfg.source {
        for key in ["path", "bundle"] {
            let p = src.get(key).and_then(Value::as_str).ok_or_else(|| {
                CiOpsError::new("invalid_config", "source missing path or bundle")
            })?;
            if !Path::new(p).is_absolute() {
                return Err(CiOpsError::new(
                    "invalid_config",
                    "source paths must be absolute",
                ));
            }
        }
    } else {
        return Err(CiOpsError::new(
            "invalid_config",
            "host config requires source or review_broker",
        ));
    }
    Ok(cfg)
}

pub struct SubprocessDriverHost {
    config: HostConfig,
    context: HostContext,
    signed: Option<Value>,
    start_secs: i64,
}

impl SubprocessDriverHost {
    pub fn new(config: HostConfig) -> Self {
        let context = HostContext {
            listener: config.listener.clone(),
            generation: config.generation,
            actor: config.actor.clone(),
            audience: config.audience.clone(),
            project: config.project.clone(),
            review_enabled: config.review_broker.is_some(),
        };
        Self {
            config,
            context,
            signed: None,
            start_secs: 0,
        }
    }

    fn call_json(&self, program: &Path, args: &[String], body: Option<&Value>) -> CiResult<Value> {
        let mut env = BTreeMap::new();
        for key in [
            "PATH",
            "HOME",
            "USER",
            "LANG",
            "DBUS_SESSION_BUS_ADDRESS",
            "XDG_RUNTIME_DIR",
            "XDG_CONFIG_HOME",
            "XDG_STATE_HOME",
            "TMPDIR",
        ] {
            if let Ok(val) = std::env::var(key) {
                env.insert(key.to_owned(), val);
            }
        }
        let body_bytes = body.map(ci_lock::encode).transpose()?;
        let opts = ProcessOptions {
            cwd: Some(&self.config.state),
            env: Some(&env),
            clear_env: true,
            stdin: body_bytes.as_deref(),
            timeout: Duration::from_secs(15),
            cancel_grace: Duration::ZERO,
            max_output_bytes: 4 * 1024 * 1024,
        };
        let out = run_with_deadline(&program.to_string_lossy(), args, &opts, None)?;
        if out.timed_out || out.status != 0 {
            return Err(CiOpsError::new(
                "subprocess_failed",
                "host adapter call failed",
            ));
        }
        let text = std::str::from_utf8(&out.stdout)
            .map_err(|_| CiOpsError::new("invalid_json", "adapter stdout is not UTF-8"))?;
        ci_lock::parse(text)
    }

    fn request(&self, method: &str, route: &str, body: Option<&Value>) -> CiResult<Value> {
        let mut args = vec![
            "--origin".to_owned(),
            self.config.origin.clone(),
            "--project".to_owned(),
            self.config.project.clone(),
            "--profile".to_owned(),
            self.config.profile.clone(),
            "request".to_owned(),
            method.to_owned(),
            route.to_owned(),
        ];
        if body.is_some() {
            args.push("--json".to_owned());
            args.push("-".to_owned());
        }
        self.call_json(&self.config.tix, &args, body)
    }

    fn control(&self, action: &str, extra: Value) -> CiResult<Value> {
        let mut body = extra;
        if let Some(obj) = body.as_object_mut() {
            obj.insert("action".into(), Value::String(action.to_owned()));
        }
        let args = vec![
            "--root".to_owned(),
            self.config.root.to_string_lossy().into_owned(),
            "ci-listener".to_owned(),
            self.config.listener.clone(),
        ];
        let status = self.call_json(&self.config.agentd, &args, Some(&body))?;
        if status.get("generation").and_then(Value::as_i64) != Some(self.config.generation)
            || status.get("id").and_then(Value::as_str) != Some(self.config.listener.as_str())
        {
            return Err(CiOpsError::new(
                "refused",
                "agentd listener status mismatch",
            ));
        }
        Ok(status)
    }

    fn update_state(&self, assignment: &Value, state: &str) -> CiResult<()> {
        let body = json!({
            "run_id": assignment["run"],
            "generation": assignment["generation"],
            "state": state,
        });
        let _ = self.request("POST", "/ci/update", Some(&body))?;
        Ok(())
    }

    fn dispatch_status(&self, req: &Value) -> CiResult<Value> {
        let ticket = req
            .get("ticket")
            .and_then(Value::as_str)
            .filter(|s| is_route_id(s))
            .ok_or_else(|| CiOpsError::new("refused", "invalid or missing ticket"))?;
        let request_id = req
            .get("request_id")
            .and_then(Value::as_str)
            .filter(|s| is_route_id(s))
            .ok_or_else(|| CiOpsError::new("refused", "invalid or missing request_id"))?;
        self.request(
            "GET",
            &format!("/tasks/{ticket}/ci/requests/{request_id}/dispatch"),
            None,
        )
    }
}

impl DriverHost for SubprocessDriverHost {
    fn shadow_timing_config(&self) -> ShadowTimingConfig {
        self.config.shadow_timing.clone().unwrap_or_default()
    }

    fn context(&self) -> &HostContext {
        &self.context
    }

    fn preflight(&self) -> CiResult<()> {
        Err(CiOpsError::new(
            "unsupported",
            "container/review execution is not implemented in SubprocessDriverHost; refusing to poll or sign unexecuted receipts",
        ))
    }

    fn ready(&mut self) -> CiResult<Value> {
        let status = self.control("status", json!({}))?;
        if status.get("accepts_assignments").and_then(Value::as_bool) != Some(true) {
            return Ok(json!({ "assignment": null }));
        }
        self.request(
            "POST",
            "/ci/ready",
            Some(&json!({
                "listener": self.config.listener,
                "generation": self.config.generation,
            })),
        )
    }

    fn qualify(&mut self, offer: &Value) -> CiResult<Value> {
        let broker = self
            .config
            .review_broker
            .as_ref()
            .ok_or_else(|| CiOpsError::new("refused", "review broker not configured"))?;
        self.call_json(broker, &["qualify".to_owned()], Some(offer))
    }

    fn source(&mut self, offer: &Value) -> CiResult<(PathBuf, PathBuf, String, Value)> {
        let pins = self
            .config
            .source
            .as_ref()
            .ok_or_else(|| CiOpsError::new("refused", "source config missing"))?;
        let req = offer
            .get("request")
            .ok_or_else(|| CiOpsError::new("refused", "offer missing request"))?;
        for field in ["repository", "head", "tree", "plan_sha256"] {
            let expected = pins
                .get(field)
                .ok_or_else(|| CiOpsError::new("refused", format!("source pin missing {field}")))?;
            if req.get(field) != Some(expected) {
                return Err(CiOpsError::new(
                    "refused",
                    format!("offer request {field} does not match pinned source"),
                ));
            }
        }
        let expected_approval = pins
            .get("approval")
            .ok_or_else(|| CiOpsError::new("refused", "source pin missing approval"))?;
        if offer.get("execution").and_then(|e| e.get("approval")) != Some(expected_approval) {
            return Err(CiOpsError::new(
                "refused",
                "execution approval does not match pinned source",
            ));
        }
        let source_path = PathBuf::from(
            pins.get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| CiOpsError::new("refused", "source pin missing path"))?,
        );
        let bundle_path = PathBuf::from(
            pins.get("bundle")
                .and_then(Value::as_str)
                .ok_or_else(|| CiOpsError::new("refused", "source pin missing bundle"))?,
        );
        if !source_path.is_dir() || !bundle_path.is_dir() {
            return Err(CiOpsError::new(
                "refused",
                "pinned source or bundle directory does not exist",
            ));
        }
        let image_id = pins
            .get("image_id")
            .and_then(Value::as_str)
            .ok_or_else(|| CiOpsError::new("refused", "source pin missing image_id"))?
            .to_owned();
        let tools = pins
            .get("tools")
            .cloned()
            .ok_or_else(|| CiOpsError::new("refused", "source pin missing tools"))?;
        Ok((source_path, bundle_path, image_id, tools))
    }

    fn prepare(&mut self, source: &Path, bundle: &Path, _binding: &Value) -> CiResult<()> {
        if !source.is_dir() || !bundle.is_dir() {
            return Err(CiOpsError::new(
                "refused",
                "source or bundle directory does not exist",
            ));
        }
        Err(CiOpsError::new(
            "unsupported",
            "container bundle preparation (runner.prepare) is not implemented in SubprocessDriverHost",
        ))
    }

    fn sign_assignment(&mut self, offer: &Value) -> CiResult<Value> {
        let a = &offer["assignment"];
        let enrollment = self.config.enrollment.to_string_lossy().into_owned();
        let issuer = self.call_json(
            &self.config.tix,
            &[
                "--profile".into(),
                self.config.issuer_profile.clone(),
                "ci".into(),
                "sign-assignment".into(),
                "--role".into(),
                "issuer".into(),
                "--enrollment".into(),
                enrollment.clone(),
            ],
            Some(a),
        )?;
        let listener = self.call_json(
            &self.config.tix,
            &[
                "--profile".into(),
                self.config.profile.clone(),
                "ci".into(),
                "sign-assignment".into(),
                "--role".into(),
                "listener".into(),
                "--enrollment".into(),
                enrollment,
            ],
            Some(a),
        )?;
        let signed = json!({
            "assignment": a,
            "issuer": issuer,
            "listener": listener,
        });
        self.signed = Some(signed.clone());
        Ok(signed)
    }

    fn claim(&mut self, signed: &Value) -> CiResult<Value> {
        self.request("POST", "/ci/claim", Some(signed))
    }

    fn reserve(&mut self, signed: &Value) -> CiResult<()> {
        let status = self.control("reserve", json!({ "signed": signed }))?;
        let run = signed["assignment"]["run"].as_str().unwrap_or_default();
        let has_op = status
            .get("operations")
            .and_then(Value::as_object)
            .is_some_and(|m| m.contains_key(run))
            || status
                .get("operations")
                .and_then(Value::as_array)
                .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(run)));
        if !has_op {
            return Err(CiOpsError::new("refused", "agentd did not reserve run"));
        }
        Ok(())
    }

    fn running(&mut self, assignment: &Value) -> CiResult<()> {
        self.update_state(assignment, "running")?;
        self.start_secs = now_unix_secs();
        Ok(())
    }

    fn fail(&mut self, assignment: &Value) -> CiResult<()> {
        if remaining_seconds(assignment)? >= 0 {
            self.update_state(assignment, "infrastructure_error")?;
        }
        Ok(())
    }

    fn finish(&mut self, assignment: &Value) -> CiResult<()> {
        let status = self.control("status", json!({}))?;
        let run = assignment["run"].as_str().unwrap_or_default();
        let present = status
            .get("operations")
            .and_then(Value::as_object)
            .is_some_and(|m| m.contains_key(run))
            || status
                .get("operations")
                .and_then(Value::as_array)
                .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(run)));
        if present {
            let _ = self.control("finish", json!({ "assignment": assignment }))?;
        }
        Ok(())
    }

    fn current(&self, offer: &Value) -> CiResult<bool> {
        let status = self.control("status", json!({}))?;
        let run = offer["assignment"]["run"].as_str().unwrap_or_default();
        let present = status
            .get("operations")
            .and_then(Value::as_object)
            .is_some_and(|m| m.contains_key(run))
            || status
                .get("operations")
                .and_then(Value::as_array)
                .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(run)));
        if !present {
            return Ok(false);
        }
        let dispatch = self.dispatch_status(&offer["request"])?;
        Ok(
            dispatch.get("state").and_then(Value::as_str) != Some("superseded")
                && dispatch
                    .get("checks")
                    .and_then(Value::as_array)
                    .is_some_and(|checks| {
                        checks.iter().any(|c| {
                            c.get("run_id").and_then(Value::as_str) == Some(run)
                                && c.get("state").and_then(Value::as_str) == Some("running")
                        })
                    }),
        )
    }

    fn terminal(&mut self, assignment: &Value, request: &Value) -> CiResult<bool> {
        let run = assignment["run"].as_str().unwrap_or_default();
        let status = self.dispatch_status(request)?;
        if let Some(checks) = status.get("checks").and_then(Value::as_array) {
            for check in checks {
                if check.get("run_id").and_then(Value::as_str) == Some(run) {
                    let state = check.get("state").and_then(Value::as_str).unwrap_or("");
                    if state == "cancelled" {
                        self.update_state(assignment, "cancelled")?;
                        return Ok(true);
                    }
                    return Ok(
                        status.get("state").and_then(Value::as_str) == Some("superseded")
                            || matches!(
                                state,
                                "passed" | "failed" | "expired" | "infrastructure_error"
                            ),
                    );
                }
            }
        }
        Ok(true)
    }

    fn post_log(&self, body: &Value) -> CiResult<Value> {
        self.request("POST", "/ci/log", Some(body))
    }

    fn seal(&mut self, offer: &Value, result: &Value, proof: &Value) -> CiResult<Value> {
        let doc =
            statement::build_statement(offer, result, proof, self.start_secs, now_unix_secs())?;
        let signed = self
            .signed
            .clone()
            .ok_or_else(|| CiOpsError::new("refused", "missing signed assignment"))?;
        let body = json!({
            "assignment": signed,
            "request": offer["request"],
            "attempt": offer["attempt"],
            "statement": doc,
        });
        let envelope = self.call_json(
            &self.config.tix,
            &[
                "--profile".into(),
                self.config.profile.clone(),
                "ci".into(),
                "sign-receipt".into(),
                "--enrollment".into(),
                self.config.enrollment.to_string_lossy().into_owned(),
            ],
            Some(&body),
        )?;
        let encoded = String::from_utf8(ci_lock::encode(&envelope)?)
            .map_err(|_| CiOpsError::new("invalid_json", "receipt envelope not UTF-8"))?;
        Ok(json!({
            "run_id": offer["assignment"]["run"],
            "archive_key_version": proof["archive_key_version"],
            "envelope": encoded,
        }))
    }

    fn submit(&mut self, receipt: &Value) -> CiResult<Value> {
        self.request("POST", "/ci/receipts", Some(receipt))
    }

    fn recover_guest(&mut self, _run: &str, _image: &str, _cid: &str) -> CiResult<()> {
        Err(CiOpsError::new(
            "unsupported",
            "container recovery (runner.recover) is not implemented; refusing to discard unverified guest record",
        ))
    }

    fn run_check(
        &self,
        _offer: &Value,
        _binding: &Value,
        _archive: &mut Archive<'_>,
        _cancelled: &mut dyn FnMut() -> bool,
        _record_guest: &mut dyn FnMut(&str, &str, &str) -> CiResult<()>,
    ) -> CiResult<RunOutcome> {
        Err(CiOpsError::new(
            "unsupported",
            "container/review execution is not implemented in SubprocessDriverHost; refusing to sign unexecuted check receipt",
        ))
    }
}
