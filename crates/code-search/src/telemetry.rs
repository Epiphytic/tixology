//! Bounded, privacy-safe search debug telemetry, config, and runtime convergence state.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::{improver::BenchmarkSnapshot, rank::ScoreBreakdown, tokenize::split_identifier};

pub const CONFIG_RELATIVE_PATH: &str = ".tixology/code-search.json";
pub const STATE_FILE: &str = "tix-code-search-state.json";
pub const TELEMETRY_FILE: &str = "tix-code-search-telemetry.jsonl";
pub const DEFAULT_MAX_EVENTS: usize = 500;
pub const DEFAULT_MAX_BYTES: usize = 1_048_576;
pub const DEFAULT_TOP_K_LOGGED: usize = 5;
pub const DEFAULT_REFINEMENT_WINDOW_SECS: u64 = 120;
pub const DEFAULT_NO_IMPROVEMENT_THRESHOLD: u32 = 6;
pub const DEFAULT_INTERVAL_SECONDS: u64 = 3600;
pub const DEFAULT_BENCHMARK_JSON_PATH: &str = "docs/benchmarks/code-search.json";
pub const DEFAULT_BENCHMARK_MD_PATH: &str = "docs/benchmarks/code-search.md";
pub const MAX_AUDIT_ENTRIES: usize = 32;
pub const MAX_QUERY_BYTES: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_max_events")]
    pub max_events: usize,
    #[serde(default = "default_max_bytes")]
    pub max_bytes: usize,
    #[serde(default = "default_top_k_logged")]
    pub top_k_logged: usize,
    #[serde(default = "default_refinement_window_secs")]
    pub refinement_window_secs: u64,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_events: DEFAULT_MAX_EVENTS,
            max_bytes: DEFAULT_MAX_BYTES,
            top_k_logged: DEFAULT_TOP_K_LOGGED,
            refinement_window_secs: DEFAULT_REFINEMENT_WINDOW_SECS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImproverConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_interval_seconds")]
    pub interval_seconds: u64,
    #[serde(default = "default_no_improvement_threshold")]
    pub no_improvement_threshold: u32,
    #[serde(default = "default_benchmark_json_path")]
    pub benchmark_json_path: String,
    #[serde(default = "default_benchmark_md_path")]
    pub benchmark_md_path: String,
    #[serde(default = "default_min_telemetry_events")]
    pub min_telemetry_events: usize,
    #[serde(default = "default_max_tickets_per_run")]
    pub max_tickets_per_run: usize,
}

impl Default for ImproverConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_seconds: DEFAULT_INTERVAL_SECONDS,
            no_improvement_threshold: DEFAULT_NO_IMPROVEMENT_THRESHOLD,
            benchmark_json_path: DEFAULT_BENCHMARK_JSON_PATH.to_owned(),
            benchmark_md_path: DEFAULT_BENCHMARK_MD_PATH.to_owned(),
            min_telemetry_events: 10,
            max_tickets_per_run: 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CodeSearchConfig {
    #[serde(default = "default_config_version")]
    pub version: u8,
    #[serde(default)]
    pub telemetry: TelemetryConfig,
    #[serde(default)]
    pub improver: ImproverConfig,
    #[serde(default, flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl Default for CodeSearchConfig {
    fn default() -> Self {
        Self {
            version: 1,
            telemetry: TelemetryConfig::default(),
            improver: ImproverConfig::default(),
            extra: BTreeMap::new(),
        }
    }
}

fn default_config_version() -> u8 {
    1
}
fn default_max_events() -> usize {
    DEFAULT_MAX_EVENTS
}
fn default_max_bytes() -> usize {
    DEFAULT_MAX_BYTES
}
fn default_top_k_logged() -> usize {
    DEFAULT_TOP_K_LOGGED
}
fn default_refinement_window_secs() -> u64 {
    DEFAULT_REFINEMENT_WINDOW_SECS
}
fn default_interval_seconds() -> u64 {
    DEFAULT_INTERVAL_SECONDS
}
fn default_no_improvement_threshold() -> u32 {
    DEFAULT_NO_IMPROVEMENT_THRESHOLD
}
fn default_benchmark_json_path() -> String {
    DEFAULT_BENCHMARK_JSON_PATH.to_owned()
}
fn default_benchmark_md_path() -> String {
    DEFAULT_BENCHMARK_MD_PATH.to_owned()
}
fn default_min_telemetry_events() -> usize {
    10
}
fn default_max_tickets_per_run() -> usize {
    2
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConvergenceAuditEntry {
    pub timestamp_unix: u64,
    pub event: String,
    pub consecutive_no_improvement: u32,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ConvergenceState {
    pub consecutive_no_improvement: u32,
    pub total_runs: u64,
    pub total_improvements: u64,
    pub converged: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_disabled_at_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_run_at_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_outcome: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_benchmark_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_benchmark_score_bits: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_benchmark_snapshot: Option<BenchmarkSnapshot>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub audit: Vec<ConvergenceAuditEntry>,
    #[serde(default, flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl ConvergenceState {
    pub fn push_audit(&mut self, timestamp_unix: u64, event: &str, reason: &str) {
        self.audit.push(ConvergenceAuditEntry {
            timestamp_unix,
            event: event.to_owned(),
            consecutive_no_improvement: self.consecutive_no_improvement,
            reason: reason.to_owned(),
        });
        if self.audit.len() > MAX_AUDIT_ENTRIES {
            let excess = self.audit.len() - MAX_AUDIT_ENTRIES;
            self.audit.drain(0..excess);
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RuntimeState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telemetry_enabled_override: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub improver_enabled_override: Option<bool>,
    #[serde(default)]
    pub convergence: ConvergenceState,
    #[serde(default, flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum StateLoad {
    Missing,
    Loaded(Box<RuntimeState>),
    Corrupt(String),
}

impl StateLoad {
    pub fn corrupt_reason(&self) -> Option<&str> {
        match self {
            Self::Corrupt(reason) => Some(reason.as_str()),
            _ => None,
        }
    }

    pub fn is_corrupt(&self) -> bool {
        matches!(self, Self::Corrupt(_))
    }

    pub fn into_state_or_default(self) -> RuntimeState {
        match self {
            Self::Loaded(state) => *state,
            Self::Missing | Self::Corrupt(_) => RuntimeState::default(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryFilters {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lang: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    pub limit: usize,
    pub excerpt: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completion: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryHit {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    pub score: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub breakdown: Option<ScoreBreakdown>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchTelemetryEvent {
    pub schema_version: u8,
    pub timestamp_unix: u64,
    pub source: String,
    pub query: String,
    pub query_redacted: bool,
    pub mode: String,
    pub filters: TelemetryFilters,
    pub elapsed_ms: u64,
    pub indexed_files: usize,
    pub total_matches: usize,
    pub returned_hits: usize,
    pub output_bytes: usize,
    pub estimated_tokens: usize,
    pub zero_hit: bool,
    pub used_soft_fallback: bool,
    pub refinement_of_previous: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub top_hits: Vec<TelemetryHit>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedText {
    pub text: String,
    pub redacted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryStatus {
    pub effective_enabled: bool,
    pub config_enabled: bool,
    pub runtime_override: Option<bool>,
    pub env_override: Option<bool>,
    pub converged_shutoff: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_corrupt: Option<String>,
    pub event_count: usize,
    pub log_bytes: usize,
    pub max_events: usize,
    pub max_bytes: usize,
    pub log_path: String,
    pub state_path: String,
}

/// Conservative token estimate (`ceil(bytes / 4)`).
pub fn estimated_tokens(bytes: usize) -> usize {
    bytes.div_ceil(4)
}

/// Resolve whether telemetry is effectively active.
///
/// Precedence:
/// 1. Active convergence shutoff always wins (returns `false`).
/// 2. Explicit env disable (`TIX_CODE_SEARCH_DEBUG=0`) acts as an immediate kill switch.
/// 3. Runtime override (`telemetry enable|disable`), env enable (`=1`), then repo config.
pub fn effective_telemetry_enabled(
    config: &CodeSearchConfig,
    state: &RuntimeState,
    env_override: Option<bool>,
) -> bool {
    if state.convergence.converged {
        return false;
    }
    if env_override == Some(false) {
        return false;
    }
    state
        .telemetry_enabled_override
        .or(env_override)
        .unwrap_or(config.telemetry.enabled)
}

/// Resolve whether the improver is effectively active.
///
/// Precedence:
/// 1. Active convergence shutoff always wins (returns `false`).
/// 2. Explicit env disable (`TIX_CODE_SEARCH_IMPROVER=0`) acts as an immediate kill switch.
/// 3. Runtime override (`improver enable|disable`), env enable (`=1`), then repo config.
pub fn effective_improver_enabled(
    config: &CodeSearchConfig,
    state: &RuntimeState,
    env_override: Option<bool>,
) -> bool {
    if state.convergence.converged {
        return false;
    }
    if env_override == Some(false) {
        return false;
    }
    state
        .improver_enabled_override
        .or(env_override)
        .unwrap_or(config.improver.enabled)
}

/// Reset convergence state so telemetry and improver can resume repo defaults.
pub fn reset_convergence(state: &mut RuntimeState, timestamp_unix: u64, reason: &str) {
    state.convergence.converged = false;
    state.convergence.consecutive_no_improvement = 0;
    state.convergence.auto_disabled_at_unix = None;
    state.telemetry_enabled_override = None;
    state.improver_enabled_override = None;
    state
        .convergence
        .push_audit(timestamp_unix, "reset", reason);
}

fn strip_quotes(s: &str) -> &str {
    s.trim_matches(|c: char| matches!(c, '"' | '\'' | '`' | ',' | ';' | '(' | ')' | '[' | ']'))
}

fn normalize_key(raw: &str) -> String {
    let trimmed = strip_quotes(raw).trim();
    let no_dashes = trimmed.trim_start_matches('-');
    no_dashes.to_ascii_lowercase().replace('-', "_")
}

/// Detect whether `path` is a sensitive or private path that must not be recorded in telemetry.
pub fn is_sensitive_path(path: &str) -> bool {
    let unquoted = strip_quotes(path.trim());
    if unquoted.is_empty() {
        return false;
    }
    let normalized = unquoted.to_ascii_lowercase().replace('\\', "/");
    let without_scheme = normalized.strip_prefix("file://").unwrap_or(&normalized);

    const PRIVATE_PREFIXES: &[&str] = &[
        "/users/",
        "/home/",
        "/etc/",
        "/private/",
        "/var/folders/",
        "/root/",
        "~/",
    ];
    if PRIVATE_PREFIXES
        .iter()
        .any(|p| without_scheme.starts_with(p))
    {
        return true;
    }
    // Windows drive-letter user profile paths (e.g. C:\Users\alice\...).
    let bytes = without_scheme.as_bytes();
    if bytes.len() >= 10
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'/'
        && without_scheme[2..].starts_with("/users/")
    {
        return true;
    }

    let trimmed_leading = without_scheme.trim_start_matches("./");
    let sensitive_dirs = [".ssh/", ".aws/", ".gnupg/", ".config/"];
    for dir in sensitive_dirs {
        if trimmed_leading.starts_with(dir) || without_scheme.contains(&format!("/{dir}")) {
            return true;
        }
    }
    if without_scheme.contains("tixology-lease") {
        return true;
    }

    let base = without_scheme.rsplit('/').next().unwrap_or(without_scheme);
    base == ".env"
        || base.starts_with(".env.")
        || base.ends_with(".pem")
        || base.ends_with(".key")
        || base.ends_with(".p12")
        || base.ends_with(".pfx")
        || base == ".netrc"
        || base == ".npmrc"
        || base == ".pypirc"
        || base == "identity.json"
        || base == "binding.json"
        || base == "auth.json"
        || base.starts_with("credentials")
        || base == "id_rsa"
        || base.starts_with("id_rsa.")
        || base == "id_ed25519"
        || base.starts_with("id_ed25519.")
        || base == "id_ecdsa"
        || base.starts_with("id_ecdsa.")
        || base == "id_dsa"
        || base.starts_with("id_dsa.")
}

/// Return a sanitized repository-relative path or `None` if sensitive.
pub fn sanitize_path_opt(path: Option<&str>) -> Option<String> {
    let raw = path?.trim();
    if raw.is_empty() || is_sensitive_path(raw) {
        return None;
    }
    Some(truncate_utf8(raw, 200))
}

/// Redact secrets, tokens, credentials, and private paths from a search query string.
pub fn sanitize_query(raw: &str) -> SanitizedText {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();

    if lower.contains("-----begin ") && lower.contains("private key") {
        return SanitizedText {
            text: "[REDACTED_PRIVATE_KEY]".to_owned(),
            redacted: true,
        };
    }

    let mut redacted = false;
    let mut out_parts: Vec<String> = Vec::new();
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    let mut idx = 0usize;

    while idx < parts.len() {
        let token = parts[idx];
        let token_unquoted = strip_quotes(token);
        let token_lower = token_unquoted.to_ascii_lowercase();

        // Handle "Bearer <token>" or "\"Bearer <token>\"" pairs.
        if token_lower == "bearer" && idx + 1 < parts.len() {
            out_parts.push("Bearer".to_owned());
            out_parts.push("[REDACTED_TOKEN]".to_owned());
            redacted = true;
            idx += 2;
            continue;
        }
        if (token_lower == "basic" || token_lower == "digest")
            && idx > 0
            && normalize_key(parts[idx - 1].trim_end_matches(':')) == "authorization"
            && idx + 1 < parts.len()
        {
            out_parts.push(token.to_owned());
            out_parts.push("[REDACTED_TOKEN]".to_owned());
            redacted = true;
            idx += 2;
            continue;
        }

        // Handle standalone "key = value" or "key : value" (3 tokens).
        if idx + 2 < parts.len()
            && matches!(parts[idx + 1], "=" | ":")
            && is_secret_key_name(&normalize_key(token))
        {
            out_parts.push(token.to_owned());
            out_parts.push(parts[idx + 1].to_owned());
            out_parts.push("[REDACTED_SECRET]".to_owned());
            redacted = true;
            idx += 3;
            continue;
        }

        // Handle "--password val", "secret: val", "Authorization: Basic tok", "x-api-key: val".
        if let Some(key_raw) = token_unquoted.strip_suffix(':')
            && !key_raw.ends_with(':')
        {
            let norm = normalize_key(key_raw);
            if is_secret_key_name(&norm) && idx + 1 < parts.len() {
                out_parts.push(token.to_owned());
                let next_lower = strip_quotes(parts[idx + 1]).to_ascii_lowercase();
                if matches!(next_lower.as_str(), "bearer" | "basic" | "digest")
                    && idx + 2 < parts.len()
                {
                    out_parts.push(parts[idx + 1].to_owned());
                    out_parts.push("[REDACTED_TOKEN]".to_owned());
                    redacted = true;
                    idx += 3;
                    continue;
                }
                out_parts.push("[REDACTED_SECRET]".to_owned());
                redacted = true;
                idx += 2;
                continue;
            }
        }
        if token_unquoted.starts_with("--")
            && !token_unquoted.contains('=')
            && is_secret_key_name(&normalize_key(token_unquoted))
            && idx + 1 < parts.len()
        {
            out_parts.push(token.to_owned());
            out_parts.push("[REDACTED_SECRET]".to_owned());
            redacted = true;
            idx += 2;
            continue;
        }

        // Handle URL userinfo and URL query params (also handles file:///Users/...).
        if let Some((scrubbed_url, url_redacted)) = scrub_url_token(token) {
            if url_redacted {
                redacted = true;
            }
            if is_sensitive_path(&scrubbed_url) {
                out_parts.push("[REDACTED_PATH]".to_owned());
                redacted = true;
            } else {
                out_parts.push(scrubbed_url);
            }
            idx += 1;
            continue;
        }

        // Handle leading query string "?access_token=abc&foo=bar".
        if token_unquoted.starts_with('?') && token_unquoted.contains('=') {
            let (scrubbed_qs, qs_redacted) = scrub_query_string(&token_unquoted[1..]);
            if qs_redacted {
                out_parts.push(format!("?{scrubbed_qs}"));
                redacted = true;
                idx += 1;
                continue;
            }
        }

        // Handle "KEY=VAL" (including quoted keys/values and path=/Users/...).
        if let Some((key, val)) = token_unquoted.split_once('=') {
            let norm = normalize_key(key);
            if is_secret_key_name(&norm) {
                out_parts.push(format!("{key}=[REDACTED_SECRET]"));
                redacted = true;
                idx += 1;
                continue;
            }
            if is_sensitive_path(val) {
                out_parts.push(format!("{key}=[REDACTED_PATH]"));
                redacted = true;
                idx += 1;
                continue;
            }
            if is_secret_token(val) {
                out_parts.push(format!("{key}=[REDACTED_TOKEN]"));
                redacted = true;
                idx += 1;
                continue;
            }
        }

        // Handle "KEY:VAL" and "\"KEY\":\"VAL\"" and "Authorization:Bearer tok" (avoid Rust "::").
        if let Some((key, val)) = split_single_colon(token_unquoted) {
            let norm = normalize_key(key);
            if is_secret_key_name(&norm) {
                let val_lower = strip_quotes(val).to_ascii_lowercase();
                if matches!(val_lower.as_str(), "bearer" | "basic" | "digest")
                    && idx + 1 < parts.len()
                {
                    out_parts.push(format!("{key}:{val}"));
                    out_parts.push("[REDACTED_TOKEN]".to_owned());
                    redacted = true;
                    idx += 2;
                    continue;
                }
                out_parts.push(format!("{key}:[REDACTED_SECRET]"));
                redacted = true;
                idx += 1;
                continue;
            }
            if is_sensitive_path(val) {
                out_parts.push(format!("{key}:[REDACTED_PATH]"));
                redacted = true;
                idx += 1;
                continue;
            }
            if is_secret_token(val) {
                out_parts.push(format!("{key}:[REDACTED_TOKEN]"));
                redacted = true;
                idx += 1;
                continue;
            }
        }

        // Redact known secret token prefixes, JWTs, 0x+64hex, and 32+ hex strings.
        if is_secret_token(token) {
            out_parts.push("[REDACTED_TOKEN]".to_owned());
            redacted = true;
            idx += 1;
            continue;
        }

        // Redact sensitive/private paths (even when quoted).
        if is_sensitive_path(token) {
            out_parts.push("[REDACTED_PATH]".to_owned());
            redacted = true;
            idx += 1;
            continue;
        }

        out_parts.push(token.to_owned());
        idx += 1;
    }

    let mut joined = out_parts.join(" ");
    if has_residual_credential(&joined) {
        joined = "<redacted>".to_owned();
        redacted = true;
    }
    SanitizedText {
        text: truncate_utf8(&joined, MAX_QUERY_BYTES),
        redacted,
    }
}

fn split_single_colon(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b':' {
            // Skip Rust "::" scope separators.
            if i + 1 < bytes.len() && bytes[i + 1] == b':' {
                return None;
            }
            if i > 0 && bytes[i - 1] == b':' {
                continue;
            }
            // Skip Windows drive letter like C:\ or C:/
            if i == 1 && bytes[0].is_ascii_alphabetic() {
                continue;
            }
            let key = &s[..i];
            let val = &s[i + 1..];
            if !key.is_empty() && !val.is_empty() {
                return Some((key, val));
            }
        }
    }
    None
}

fn scrub_url_token(token: &str) -> Option<(String, bool)> {
    let unquoted = strip_quotes(token);
    let scheme_end = unquoted.find("://")?;
    let scheme = &unquoted[..scheme_end];
    if scheme.is_empty()
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return None;
    }
    let after_scheme = &unquoted[scheme_end + 3..];
    let mut changed = false;

    // Split authority from path/query/fragment.
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    let rest = &after_scheme[authority_end..];

    let scrubbed_authority = if let Some(at_pos) = authority.rfind('@') {
        changed = true;
        format!("<redacted>@{}", &authority[at_pos + 1..])
    } else {
        authority.to_owned()
    };

    let scrubbed_rest = if let Some(q_pos) = rest.find('?') {
        let path_part = &rest[..q_pos];
        let after_q = &rest[q_pos + 1..];
        let (query_part, frag_part) = match after_q.find('#') {
            Some(f_pos) => (&after_q[..f_pos], &after_q[f_pos..]),
            None => (after_q, ""),
        };
        let (scrubbed_qs, qs_changed) = scrub_query_string(query_part);
        if qs_changed {
            changed = true;
        }
        format!("{path_part}?{scrubbed_qs}{frag_part}")
    } else {
        rest.to_owned()
    };

    Some((
        format!("{scheme}://{scrubbed_authority}{scrubbed_rest}"),
        changed,
    ))
}

fn scrub_query_string(qs: &str) -> (String, bool) {
    let mut changed = false;
    let parts: Vec<String> = qs
        .split('&')
        .map(|pair| {
            if let Some((k, v)) = pair.split_once('=') {
                if is_secret_url_param(&normalize_key(k)) && v != "[REDACTED_SECRET]" {
                    changed = true;
                    return format!("{k}=[REDACTED_SECRET]");
                }
                if is_secret_token(v) {
                    changed = true;
                    return format!("{k}=[REDACTED_TOKEN]");
                }
                if is_sensitive_path(v) {
                    changed = true;
                    return format!("{k}=[REDACTED_PATH]");
                }
            }
            pair.to_owned()
        })
        .collect();
    (parts.join("&"), changed)
}

fn is_secret_url_param(norm_key: &str) -> bool {
    matches!(
        norm_key,
        "access_token"
            | "token"
            | "api_key"
            | "apikey"
            | "key"
            | "secret"
            | "password"
            | "passwd"
            | "auth"
            | "sig"
            | "signature"
            | "refresh_token"
            | "auth_token"
            | "id_token"
            | "client_secret"
            | "credential"
    )
}

fn is_secret_key_name(norm_key: &str) -> bool {
    if matches!(
        norm_key,
        "api_key"
            | "apikey"
            | "access_key"
            | "client_secret"
            | "authorization"
            | "cookie"
            | "set_cookie"
            | "bearer"
            | "password"
            | "passwd"
            | "secret"
            | "token"
            | "credential"
            | "credentials"
            | "private_key"
            | "auth_token"
            | "access_token"
            | "refresh_token"
            | "lease_token"
            | "tixology_lease_token"
            | "x_api_key"
            | "x_auth_token"
    ) {
        return true;
    }
    const SUFFIXES: &[&str] = &[
        "_token",
        "_secret",
        "_password",
        "_passwd",
        "_key",
        "_apikey",
        "_credential",
        "_credentials",
    ];
    SUFFIXES.iter().any(|s| norm_key.ends_with(s))
}

fn is_secret_token(token: &str) -> bool {
    let stripped = strip_quotes(token);
    if stripped.len() < 12 {
        return false;
    }
    if stripped.starts_with("eyJ") && stripped.matches('.').count() == 2 {
        return true;
    }
    const PREFIXES: &[&str] = &[
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "glpat-",
        "npm_",
        "AIza",
        "sk-",
        "sk_live_",
        "pk_live_",
        "rk_live_",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "AKIA",
        "ASIA",
        "nsec1",
    ];
    if PREFIXES.iter().any(|p| stripped.starts_with(p)) {
        return true;
    }
    // 0x-prefixed 64-hex private key / digest token.
    if let Some(hex_part) = stripped
        .strip_prefix("0x")
        .or_else(|| stripped.strip_prefix("0X"))
        && hex_part.len() == 64
        && hex_part.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return true;
    }
    // 32+ character hex strings (lease tokens, private keys, opaque secrets, bare 64-hex).
    stripped.len() >= 32 && stripped.bytes().all(|b| b.is_ascii_hexdigit())
}

fn has_residual_credential(sanitized: &str) -> bool {
    let lower = sanitized.to_ascii_lowercase();
    if lower.contains("-----begin ") && lower.contains("private key") {
        return true;
    }
    if lower.contains("/users/")
        || lower.contains("/home/")
        || lower.contains("c:\\users\\")
        || lower.contains("c:/users/")
    {
        return true;
    }
    for tok in sanitized.split_whitespace() {
        let s = strip_quotes(tok);
        if s == "[REDACTED_TOKEN]"
            || s == "[REDACTED_SECRET]"
            || s == "[REDACTED_PATH]"
            || s == "[REDACTED_PRIVATE_KEY]"
            || s == "<redacted>"
        {
            continue;
        }
        if is_secret_token(s) {
            return true;
        }
        if let Some(pos) = s.find("://") {
            let after = &s[pos + 3..];
            let auth_end = after.find(['/', '?', '#']).unwrap_or(after.len());
            let auth = &after[..auth_end];
            if let Some(at) = auth.rfind('@')
                && &auth[..at] != "<redacted>"
            {
                return true;
            }
        }
    }
    false
}

/// Detect whether `query` at `now_unix` is a refinement of the previous telemetry event.
pub fn is_refinement(
    previous: &SearchTelemetryEvent,
    query: &str,
    now_unix: u64,
    window_secs: u64,
) -> bool {
    if now_unix < previous.timestamp_unix
        || now_unix.saturating_sub(previous.timestamp_unix) > window_secs
    {
        return false;
    }
    if previous.zero_hit {
        return true;
    }
    let prev_tokens: BTreeSet<String> = split_identifier(&previous.query).into_iter().collect();
    let curr_tokens: BTreeSet<String> = split_identifier(query).into_iter().collect();
    if prev_tokens.is_empty() || curr_tokens.is_empty() || prev_tokens == curr_tokens {
        return false;
    }
    prev_tokens.intersection(&curr_tokens).next().is_some()
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let end = s.floor_char_boundary(max_bytes);
    s[..end].to_owned()
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::{
        ffi::OsString,
        fs,
        io::{self, Read, Write},
        path::{Path, PathBuf},
        sync::atomic::{AtomicU64, Ordering},
        time::{SystemTime, UNIX_EPOCH},
    };

    use super::*;
    use crate::cache::git_root_and_dir;

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    pub fn unix_now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    pub fn parse_env_bool(name: &str) -> Option<bool> {
        let raw = std::env::var(name).ok()?;
        match raw.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Some(true),
            "0" | "false" | "no" | "off" => Some(false),
            _ => None,
        }
    }

    pub fn state_path(git_dir: &Path) -> PathBuf {
        git_dir.join(STATE_FILE)
    }

    pub fn telemetry_path(git_dir: &Path) -> PathBuf {
        git_dir.join(TELEMETRY_FILE)
    }

    pub(crate) fn lock_path_for(path: &Path) -> PathBuf {
        let mut os: OsString = path.as_os_str().to_os_string();
        os.push(".lock");
        PathBuf::from(os)
    }

    #[cfg(unix)]
    pub(crate) fn with_file_lock<T>(
        lock_path: &Path,
        f: impl FnOnce() -> Result<T, String>,
    ) -> Result<T, String> {
        use std::os::unix::{fs::OpenOptionsExt, io::AsRawFd};

        if let Some(parent) = lock_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| format!("create lock dir: {e}"))?;
        }
        let mut opts = fs::OpenOptions::new();
        opts.read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW);
        let file = opts
            .open(lock_path)
            .map_err(|e| format!("open lock file {}: {e}", lock_path.display()))?;
        let fd = file.as_raw_fd();
        loop {
            let rc = unsafe { libc::flock(fd, libc::LOCK_EX) };
            if rc == 0 {
                break;
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("lock file {}: {err}", lock_path.display()));
        }
        struct LockGuard(fs::File);
        impl Drop for LockGuard {
            fn drop(&mut self) {
                unsafe {
                    let _ = libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
                }
            }
        }
        let _guard = LockGuard(file);
        f()
    }

    #[cfg(not(unix))]
    pub(crate) fn with_file_lock<T>(
        lock_path: &Path,
        f: impl FnOnce() -> Result<T, String>,
    ) -> Result<T, String> {
        if let Ok(meta) = fs::symlink_metadata(lock_path)
            && meta.file_type().is_symlink()
        {
            return Err(format!(
                "refusing symlink lock file {}",
                lock_path.display()
            ));
        }
        f()
    }

    pub fn load_config(repo_root: &Path) -> CodeSearchConfig {
        let path = repo_root.join(CONFIG_RELATIVE_PATH);
        fs::read_to_string(path)
            .ok()
            .and_then(|text| serde_json::from_str::<CodeSearchConfig>(&text).ok())
            .unwrap_or_default()
    }

    fn read_regular_no_follow(path: &Path) -> io::Result<Option<String>> {
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "refusing to follow symlink",
                    ));
                }
                if !meta.is_file() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "path is not a regular file",
                    ));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        }
        let mut opts = fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = opts.open(path)?;
        let mut text = String::new();
        file.read_to_string(&mut text)?;
        Ok(Some(text))
    }

    pub fn load_state_checked(path: &Path) -> StateLoad {
        let text = match read_regular_no_follow(path) {
            Ok(Some(text)) => text,
            Ok(None) => return StateLoad::Missing,
            Err(err) => return StateLoad::Corrupt(format!("read state: {err}")),
        };
        match serde_json::from_str::<RuntimeState>(&text) {
            Ok(state) => StateLoad::Loaded(Box::new(state)),
            Err(err) => StateLoad::Corrupt(format!("parse state: {err}")),
        }
    }

    pub fn load_state(path: &Path) -> RuntimeState {
        load_state_checked(path).into_state_or_default()
    }

    pub fn save_state(path: &Path, state: &RuntimeState) -> Result<(), String> {
        if let StateLoad::Corrupt(reason) = load_state_checked(path) {
            return Err(format!(
                "refusing to overwrite corrupt state file {} ({reason}); run `tix code improver reset` to replace it",
                path.display()
            ));
        }
        let bytes = serde_json::to_vec_pretty(state).map_err(|e| e.to_string())?;
        atomic_write_private(path, &bytes).map_err(|e| format!("save state: {e}"))
    }

    pub fn reset_convergence_file(
        path: &Path,
        timestamp_unix: u64,
        reason: &str,
    ) -> Result<RuntimeState, String> {
        let lp = lock_path_for(path);
        with_file_lock(&lp, || {
            let mut state = match load_state_checked(path) {
                StateLoad::Loaded(s) => *s,
                StateLoad::Missing | StateLoad::Corrupt(_) => RuntimeState::default(),
            };
            reset_convergence(&mut state, timestamp_unix, reason);
            let bytes = serde_json::to_vec_pretty(&state).map_err(|e| e.to_string())?;
            atomic_write_private(path, &bytes).map_err(|e| format!("reset state: {e}"))?;
            Ok(state)
        })
    }

    pub fn atomic_write_private(path: &Path, data: &[u8]) -> io::Result<()> {
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "refusing to overwrite symlink target",
                    ));
                }
                if !meta.is_file() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "refusing to overwrite non-regular file",
                    ));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let base_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("code-search");
        let pid = std::process::id();

        let mut last_err = None;
        for _ in 0..32 {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let temp_name = format!(".{base_name}.tmp.{pid}.{nanos}.{seq}");
            let temp_path = parent.join(temp_name);
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
            }
            let mut file = match opts.open(&temp_path) {
                Ok(f) => f,
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                    last_err = Some(err);
                    continue;
                }
                Err(err) => return Err(err),
            };
            let write_res = (|| -> io::Result<()> {
                file.write_all(data)?;
                file.sync_all()?;
                drop(file);
                // Re-check target is not a symlink immediately before rename.
                if let Ok(meta) = fs::symlink_metadata(path)
                    && meta.file_type().is_symlink()
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "refusing to overwrite symlink target",
                    ));
                }
                fs::rename(&temp_path, path)?;
                Ok(())
            })();
            if write_res.is_err() {
                let _ = fs::remove_file(&temp_path);
            }
            return write_res;
        }
        Err(last_err.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                "could not create unique temp file",
            )
        }))
    }

    fn append_telemetry_event_unlocked(
        log_path: &Path,
        event: &SearchTelemetryEvent,
        config: &TelemetryConfig,
    ) -> Result<(), String> {
        if config.max_events == 0 || config.max_bytes == 0 {
            return Ok(());
        }
        let mut lines: Vec<String> = match read_regular_no_follow(log_path) {
            Ok(Some(text)) => text
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(str::to_owned)
                .collect(),
            Ok(None) => Vec::new(),
            Err(err) => return Err(format!("read telemetry log: {err}")),
        };

        let encoded = serde_json::to_string(event).map_err(|e| e.to_string())?;
        if encoded.len() + 1 > config.max_bytes {
            return Ok(());
        }
        lines.push(encoded);

        if lines.len() > config.max_events {
            let excess = lines.len() - config.max_events;
            lines.drain(0..excess);
        }
        while !lines.is_empty() {
            let total_bytes: usize = lines.iter().map(|l| l.len() + 1).sum();
            if total_bytes <= config.max_bytes {
                break;
            }
            lines.remove(0);
        }
        let mut payload = lines.join("\n");
        if !payload.is_empty() {
            payload.push('\n');
        }
        atomic_write_private(log_path, payload.as_bytes())
            .map_err(|e| format!("write telemetry log: {e}"))
    }

    pub fn append_telemetry_event(
        log_path: &Path,
        event: &SearchTelemetryEvent,
        config: &TelemetryConfig,
    ) -> Result<(), String> {
        let lp = lock_path_for(log_path);
        with_file_lock(&lp, || {
            append_telemetry_event_unlocked(log_path, event, config)
        })
    }

    pub fn read_telemetry_events(
        log_path: &Path,
        limit: usize,
    ) -> Result<Vec<SearchTelemetryEvent>, String> {
        let text = match read_regular_no_follow(log_path) {
            Ok(Some(text)) => text,
            Ok(None) => return Ok(Vec::new()),
            Err(err) => return Err(format!("read telemetry log: {err}")),
        };
        let mut events: Vec<SearchTelemetryEvent> = text
            .lines()
            .filter_map(|line| serde_json::from_str::<SearchTelemetryEvent>(line).ok())
            .collect();
        if limit > 0 && events.len() > limit {
            let excess = events.len() - limit;
            events.drain(0..excess);
        }
        Ok(events)
    }

    pub fn clear_telemetry_log(checkout: &Path) -> Result<bool, String> {
        let (_root, git_dir) = git_root_and_dir(checkout)?;
        let path = telemetry_path(&git_dir);
        let lp = lock_path_for(&path);
        with_file_lock(&lp, || match fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(format!("remove telemetry log: {err}")),
        })
    }

    pub fn set_telemetry_override(
        checkout: &Path,
        enabled: bool,
    ) -> Result<TelemetryStatus, String> {
        let (_root, git_dir) = git_root_and_dir(checkout)?;
        let sp = state_path(&git_dir);
        let lp = lock_path_for(&sp);
        with_file_lock(&lp, || {
            let mut state = match load_state_checked(&sp) {
                StateLoad::Missing => RuntimeState::default(),
                StateLoad::Loaded(s) => *s,
                StateLoad::Corrupt(reason) => {
                    return Err(format!(
                        "refusing to overwrite corrupt state file {} ({reason}); run `tix code improver reset` first",
                        sp.display()
                    ));
                }
            };
            if enabled && state.convergence.converged {
                return Err(
                    "telemetry is disabled by automatic convergence shutoff; run `tix code improver reset` first"
                        .to_owned(),
                );
            }
            state.telemetry_enabled_override = Some(enabled);
            save_state(&sp, &state)?;
            Ok(())
        })?;
        telemetry_status(checkout)
    }

    pub fn set_improver_override(checkout: &Path, enabled: bool) -> Result<RuntimeState, String> {
        let (_root, git_dir) = git_root_and_dir(checkout)?;
        let sp = state_path(&git_dir);
        let lp = lock_path_for(&sp);
        with_file_lock(&lp, || {
            let mut state = match load_state_checked(&sp) {
                StateLoad::Missing => RuntimeState::default(),
                StateLoad::Loaded(s) => *s,
                StateLoad::Corrupt(reason) => {
                    return Err(format!(
                        "refusing to overwrite corrupt state file {} ({reason}); run `tix code improver reset` first",
                        sp.display()
                    ));
                }
            };
            if enabled && state.convergence.converged {
                return Err(
                    "improver is disabled by automatic convergence shutoff; run `tix code improver reset` first"
                        .to_owned(),
                );
            }
            state.improver_enabled_override = Some(enabled);
            save_state(&sp, &state)?;
            Ok(state)
        })
    }

    pub fn telemetry_status(checkout: &Path) -> Result<TelemetryStatus, String> {
        let (root, git_dir) = git_root_and_dir(checkout)?;
        let cfg = load_config(&root);
        let sp = state_path(&git_dir);
        let loaded = load_state_checked(&sp);
        let lp = telemetry_path(&git_dir);
        let env_override = parse_env_bool("TIX_CODE_SEARCH_DEBUG");
        let log_bytes = fs::metadata(&lp).map(|m| m.len() as usize).unwrap_or(0);
        let event_count = read_regular_no_follow(&lp)
            .ok()
            .flatten()
            .map(|t| t.lines().filter(|l| !l.trim().is_empty()).count())
            .unwrap_or(0);
        let (effective, runtime_override, converged, state_corrupt) = match loaded {
            StateLoad::Corrupt(reason) => (false, None, false, Some(reason)),
            StateLoad::Missing => {
                let s = RuntimeState::default();
                (
                    effective_telemetry_enabled(&cfg, &s, env_override),
                    s.telemetry_enabled_override,
                    s.convergence.converged,
                    None,
                )
            }
            StateLoad::Loaded(s) => (
                effective_telemetry_enabled(&cfg, &s, env_override),
                s.telemetry_enabled_override,
                s.convergence.converged,
                None,
            ),
        };
        Ok(TelemetryStatus {
            effective_enabled: effective,
            config_enabled: cfg.telemetry.enabled,
            runtime_override,
            env_override,
            converged_shutoff: converged,
            state_corrupt,
            event_count,
            log_bytes,
            max_events: cfg.telemetry.max_events,
            max_bytes: cfg.telemetry.max_bytes,
            log_path: lp.display().to_string(),
            state_path: sp.display().to_string(),
        })
    }

    pub fn workspace_telemetry_enabled(
        checkout: &Path,
    ) -> Option<(CodeSearchConfig, PathBuf, PathBuf)> {
        let (root, git_dir) = git_root_and_dir(checkout).ok()?;
        let cfg = load_config(&root);
        let sp = state_path(&git_dir);
        let state = match load_state_checked(&sp) {
            StateLoad::Corrupt(_) => return None,
            StateLoad::Missing => RuntimeState::default(),
            StateLoad::Loaded(s) => *s,
        };
        let env_override = parse_env_bool("TIX_CODE_SEARCH_DEBUG");
        if effective_telemetry_enabled(&cfg, &state, env_override) {
            Some((cfg, root, git_dir))
        } else {
            None
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_search_event(
        checkout: &Path,
        source: &str,
        raw_query: &str,
        mode: &str,
        filters: TelemetryFilters,
        elapsed_ms: u64,
        indexed_files: usize,
        total_matches: usize,
        returned_hits: usize,
        output_bytes: usize,
        used_soft_fallback: bool,
        mut top_hits: Vec<TelemetryHit>,
    ) {
        let Some((cfg, _root, git_dir)) = workspace_telemetry_enabled(checkout) else {
            return;
        };
        let lp = telemetry_path(&git_dir);
        let lock = lock_path_for(&lp);
        let now = unix_now();
        let sanitized = sanitize_query(raw_query);
        top_hits.truncate(cfg.telemetry.top_k_logged);
        for hit in &mut top_hits {
            hit.path = sanitize_path_opt(hit.path.as_deref());
        }
        let safe_filters = TelemetryFilters {
            path: sanitize_path_opt(filters.path.as_deref()),
            ..filters
        };
        let _ = with_file_lock(&lock, || {
            let previous = read_telemetry_events(&lp, 1).ok().and_then(|mut v| v.pop());
            let refinement = previous.as_ref().is_some_and(|prev| {
                is_refinement(
                    prev,
                    &sanitized.text,
                    now,
                    cfg.telemetry.refinement_window_secs,
                )
            });
            let event = SearchTelemetryEvent {
                schema_version: 1,
                timestamp_unix: now,
                source: source.to_owned(),
                query: sanitized.text,
                query_redacted: sanitized.redacted,
                mode: mode.to_owned(),
                filters: safe_filters,
                elapsed_ms,
                indexed_files,
                total_matches,
                returned_hits,
                output_bytes,
                estimated_tokens: estimated_tokens(output_bytes),
                zero_hit: total_matches == 0,
                used_soft_fallback,
                refinement_of_previous: refinement,
                top_hits,
            };
            append_telemetry_event_unlocked(&lp, &event, &cfg.telemetry)
        });
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use native::{
    append_telemetry_event, atomic_write_private, clear_telemetry_log, load_config, load_state,
    load_state_checked, parse_env_bool, read_telemetry_events, record_search_event,
    reset_convergence_file, save_state, set_improver_override, set_telemetry_override, state_path,
    telemetry_path, telemetry_status, unix_now, workspace_telemetry_enabled,
};
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use native::{lock_path_for, with_file_lock};
