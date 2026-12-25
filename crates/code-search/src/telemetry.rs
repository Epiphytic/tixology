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

/// Sanitize `lang` and `path` telemetry filter values through the secret & path scrubber.
///
/// Returns `(sanitized_filters, any_redacted)`.
pub fn sanitize_filters(filters: TelemetryFilters) -> (TelemetryFilters, bool) {
    let mut redacted = false;
    let lang = filters.lang.map(|raw_lang| {
        let s = sanitize_query(&raw_lang);
        if s.redacted {
            redacted = true;
        }
        s.text
    });
    let path = match filters.path {
        Some(raw_path) => {
            let trimmed = raw_path.trim();
            if trimmed.is_empty() {
                None
            } else if is_sensitive_path(trimmed) {
                redacted = true;
                None
            } else {
                let s = sanitize_query(trimmed);
                if s.redacted {
                    redacted = true;
                    None
                } else {
                    sanitize_path_opt(Some(&s.text))
                }
            }
        }
        None => None,
    };
    (
        TelemetryFilters {
            lang,
            path,
            ..filters
        },
        redacted,
    )
}

/// Redact secrets, tokens, credentials, and private paths from a search query string.
///
/// Uses a deterministic, pure-Rust, UTF-8-safe whole-string scanner covering:
/// 1. PEM private key blocks.
/// 2. URL userinfo, `?query`, and `#fragment` parameter lists (plus `file://` private paths).
/// 3. Key-value pairs and `Authorization` / `Bearer` headers across arbitrary delimiters
///    and quoted values (with bare type-keyword exemption for non-password code identifiers).
/// 4. Known secret token prefixes, JWTs, `0x`+64-hex, and 32+ hex tokens at any non-alphanumeric boundary.
/// 5. Private filesystem paths anywhere in the string.
/// 6. Fail-closed residual re-scan replacing the whole string with `"<redacted>"` if anything remains.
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

    // Pass 1: URL scrubbing (userinfo + ?query + #fragment + file:// private paths).
    let (after_urls, urls_redacted) = scrub_urls(trimmed);
    redacted |= urls_redacted;

    // Pass 2: Key-value & Auth-header scanning across the whole string.
    let (after_kv, kv_redacted) = match scrub_key_values_and_auth(&after_urls) {
        Ok(res) => res,
        Err(()) => {
            return SanitizedText {
                text: "<redacted>".to_owned(),
                redacted: true,
            };
        }
    };
    redacted |= kv_redacted;

    // Pass 3: Token prefixes, JWTs, 0x+64-hex, and 32+ hex at any non-alphanumeric boundary.
    let (after_tokens, tokens_redacted) = scrub_token_spans(&after_kv);
    redacted |= tokens_redacted;

    // Pass 4: Private path scrubbing anywhere in the string.
    let (mut result, paths_redacted) = scrub_private_paths(&after_tokens);
    redacted |= paths_redacted;

    // Pass 5: Fail-closed residual check.
    if has_residual_credential(&result) {
        result = "<redacted>".to_owned();
        redacted = true;
    }

    SanitizedText {
        text: truncate_utf8(&result, MAX_QUERY_BYTES),
        redacted,
    }
}

fn is_non_alnum_boundary_before(s: &str, byte_idx: usize) -> bool {
    if byte_idx == 0 {
        return true;
    }
    s[..byte_idx]
        .chars()
        .next_back()
        .is_some_and(|c| !c.is_alphanumeric())
}

fn is_already_redacted_marker(s: &str) -> Option<usize> {
    const MARKERS: &[&str] = &[
        "[REDACTED_SECRET]",
        "[REDACTED_TOKEN]",
        "[REDACTED_PATH]",
        "[REDACTED_PRIVATE_KEY]",
        "<redacted>",
    ];
    MARKERS
        .iter()
        .find_map(|m| s.starts_with(m).then_some(m.len()))
}

fn split_key_words(raw: &str) -> Vec<String> {
    let trimmed = strip_quotes(raw).trim().trim_start_matches('-');
    let mut words = Vec::new();
    let chars: Vec<char> = trimmed.chars().collect();
    let mut current = String::new();

    for i in 0..chars.len() {
        let c = chars[i];
        if !c.is_ascii_alphanumeric() {
            if !current.is_empty() {
                words.push(std::mem::take(&mut current).to_ascii_lowercase());
            }
            continue;
        }
        if !current.is_empty() {
            let prev = chars[i - 1];
            let next = chars.get(i + 1).copied();
            let lower_to_upper =
                (prev.is_ascii_lowercase() || prev.is_ascii_digit()) && c.is_ascii_uppercase();
            let upper_run_to_word = prev.is_ascii_uppercase()
                && c.is_ascii_uppercase()
                && next.is_some_and(|n| n.is_ascii_lowercase());
            if lower_to_upper || upper_run_to_word {
                words.push(std::mem::take(&mut current).to_ascii_lowercase());
            }
        }
        current.push(c);
    }
    if !current.is_empty() {
        words.push(current.to_ascii_lowercase());
    }
    words
}

fn is_strong_secret_key(raw_key: &str) -> bool {
    let words = split_key_words(raw_key);
    let Some(last) = words.last().map(String::as_str) else {
        return false;
    };
    matches!(
        last,
        "password" | "passwd" | "pwd" | "pgpassword" | "pass" | "secret" | "authorization"
    )
}

fn is_secret_key_name_raw(raw_key: &str) -> bool {
    let words = split_key_words(raw_key);
    let Some(last) = words.last().map(String::as_str) else {
        return false;
    };
    if matches!(
        last,
        "password"
            | "passwd"
            | "pwd"
            | "pgpassword"
            | "pass"
            | "secret"
            | "token"
            | "apikey"
            | "authorization"
            | "cookie"
            | "credential"
            | "credentials"
            | "bearer"
    ) {
        return true;
    }
    if words.len() >= 2 {
        let pair = (words[words.len() - 2].as_str(), last);
        return matches!(
            pair,
            ("api", "key")
                | ("access", "key")
                | ("private", "key")
                | ("signing", "key")
                | ("session", "key")
                | ("secret", "key")
                | ("auth", "key")
                | ("encryption", "key")
                | ("client", "secret")
                | ("set", "cookie")
        );
    }
    false
}

fn is_bare_type_keyword(val: &str) -> bool {
    matches!(
        val,
        "usize"
            | "u8"
            | "u16"
            | "u32"
            | "u64"
            | "u128"
            | "isize"
            | "i8"
            | "i16"
            | "i32"
            | "i64"
            | "i128"
            | "f32"
            | "f64"
            | "bool"
            | "char"
            | "str"
            | "String"
            | "&str"
            | "Vec"
            | "Option"
            | "Result"
            | "Self"
    )
}

fn scrub_urls(input: &str) -> (String, bool) {
    let mut out = String::with_capacity(input.len());
    let mut changed = false;
    let mut cursor = 0usize;

    while cursor < input.len() {
        let Some(rel_pos) = input[cursor..].find("://") else {
            out.push_str(&input[cursor..]);
            break;
        };
        let scheme_end = cursor + rel_pos;
        // Walk back to find the start of the URL scheme.
        let bytes = input.as_bytes();
        let mut scheme_start = scheme_end;
        while scheme_start > cursor {
            let b = bytes[scheme_start - 1];
            if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.') {
                scheme_start -= 1;
            } else {
                break;
            }
        }
        let scheme = &input[scheme_start..scheme_end];
        let valid_scheme = !scheme.is_empty()
            && scheme.as_bytes()[0].is_ascii_alphabetic()
            && is_non_alnum_boundary_before(input, scheme_start);
        if !valid_scheme {
            let next = scheme_end + 3;
            out.push_str(&input[cursor..next]);
            cursor = next;
            continue;
        }

        // Emit everything before the URL.
        out.push_str(&input[cursor..scheme_start]);

        // Find the end of the URL span.
        let after_scheme_start = scheme_end + 3;
        let url_end = input[after_scheme_start..]
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | '`' | ')' | ']' | '}' | '>')
            })
            .map(|off| after_scheme_start + off)
            .unwrap_or(input.len());
        let url = &input[scheme_start..url_end];
        let (scrubbed_url, url_changed) = scrub_single_url(url);
        if url_changed {
            changed = true;
        }
        out.push_str(&scrubbed_url);
        cursor = url_end;
    }

    (out, changed)
}

fn scrub_single_url(url: &str) -> (String, bool) {
    let Some(scheme_end) = url.find("://") else {
        return (url.to_owned(), false);
    };
    let scheme = &url[..scheme_end];
    if scheme.eq_ignore_ascii_case("file") && is_sensitive_path(url) {
        return ("[REDACTED_PATH]".to_owned(), true);
    }

    let after_scheme = &url[scheme_end + 3..];
    let mut changed = false;

    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    let rest = &after_scheme[authority_end..];

    let scrubbed_authority = if let Some(at_pos) = authority.rfind('@') {
        if &authority[..at_pos] != "<redacted>" {
            changed = true;
        }
        format!("<redacted>@{}", &authority[at_pos + 1..])
    } else {
        authority.to_owned()
    };

    let scrubbed_rest = if let Some(sep_pos) = rest.find(['?', '#']) {
        let path_part = &rest[..sep_pos];
        let mut rebuilt = String::with_capacity(rest.len());
        rebuilt.push_str(path_part);
        let first_sep = rest.as_bytes()[sep_pos] as char;
        let tail = &rest[sep_pos + 1..];
        if first_sep == '?' {
            if let Some(hash_off) = tail.find('#') {
                let (q_scrubbed, q_changed) = scrub_param_list(&tail[..hash_off]);
                let (f_scrubbed, f_changed) = scrub_param_list(&tail[hash_off + 1..]);
                changed |= q_changed || f_changed;
                rebuilt.push('?');
                rebuilt.push_str(&q_scrubbed);
                rebuilt.push('#');
                rebuilt.push_str(&f_scrubbed);
            } else {
                let (q_scrubbed, q_changed) = scrub_param_list(tail);
                changed |= q_changed;
                rebuilt.push('?');
                rebuilt.push_str(&q_scrubbed);
            }
        } else {
            let (f_scrubbed, f_changed) = scrub_param_list(tail);
            changed |= f_changed;
            rebuilt.push('#');
            rebuilt.push_str(&f_scrubbed);
        }
        rebuilt
    } else {
        rest.to_owned()
    };

    (
        format!("{scheme}://{scrubbed_authority}{scrubbed_rest}"),
        changed,
    )
}

fn scrub_param_list(list: &str) -> (String, bool) {
    let mut out = String::with_capacity(list.len());
    let mut changed = false;
    let mut pos = 0usize;
    let bytes = list.as_bytes();

    while pos < list.len() {
        let start = pos;
        while pos < list.len() && !matches!(bytes[pos], b'&' | b';') {
            pos += 1;
        }
        let pair = &list[start..pos];
        if let Some((k, v)) = pair.split_once('=') {
            if is_already_redacted_marker(v).is_some() {
                out.push_str(pair);
            } else if is_secret_url_param(&normalize_key(k)) || is_secret_key_name_raw(k) {
                if !v.is_empty() {
                    out.push_str(k);
                    out.push_str("=[REDACTED_SECRET]");
                    changed = true;
                } else {
                    out.push_str(pair);
                }
            } else if match_token_span(v, 0).is_some() {
                out.push_str(k);
                out.push_str("=[REDACTED_TOKEN]");
                changed = true;
            } else if is_sensitive_path(v) {
                out.push_str(k);
                out.push_str("=[REDACTED_PATH]");
                changed = true;
            } else {
                out.push_str(pair);
            }
        } else {
            out.push_str(pair);
        }
        if pos < list.len() {
            out.push(bytes[pos] as char);
            pos += 1;
        }
    }

    (out, changed)
}

fn is_structural_val_stop(c: char) -> bool {
    c.is_whitespace() || matches!(c, '&' | ';' | ',' | '}' | ']' | ')' | '"' | '\'')
}

/// Consume a quoted value starting at `start` (which must point to `"` or `'`).
/// Returns `Ok(end_byte_exclusive)` on success, or `Err(())` if the quote is unterminated.
fn consume_quoted_value(s: &str, start: usize) -> Result<usize, ()> {
    let bytes = s.as_bytes();
    let quote = bytes[start];
    let mut i = start + 1;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() {
            // Advance past escaped char respecting UTF-8 char boundaries.
            let next_len = s[i + 1..].chars().next().map_or(1, char::len_utf8);
            i += 1 + next_len;
            continue;
        }
        if b == quote {
            return Ok(i + 1);
        }
        let step = s[i..].chars().next().map_or(1, char::len_utf8);
        i += step;
    }
    Err(())
}

fn consume_unquoted_value(s: &str, start: usize) -> usize {
    s[start..]
        .find(is_structural_val_stop)
        .map(|off| start + off)
        .unwrap_or(s.len())
}

fn scrub_key_values_and_auth(input: &str) -> Result<(String, bool), ()> {
    let mut out = String::with_capacity(input.len());
    let mut changed = false;
    let bytes = input.as_bytes();
    let mut i = 0usize;

    while i < input.len() {
        // Never re-scan already redacted markers.
        if let Some(len) = is_already_redacted_marker(&input[i..]) {
            out.push_str(&input[i..i + len]);
            i += len;
            continue;
        }

        // Handle standalone "Bearer <token>" (e.g. `"Bearer tok"` or `Bearer eyJ...`).
        if is_non_alnum_boundary_before(input, i)
            && input.len() - i > 6
            && input[i..i + 6].eq_ignore_ascii_case("bearer")
        {
            let after_word = i + 6;
            if let Some(ws_len) = input[after_word..]
                .find(|c: char| !c.is_whitespace())
                .filter(|&n| n > 0)
            {
                let val_start = after_word + ws_len;
                let rest = &input[val_start..];
                if let Some(mlen) = is_already_redacted_marker(rest) {
                    out.push_str(&input[i..val_start + mlen]);
                    i = val_start + mlen;
                    continue;
                }
                if !rest.is_empty() && !is_structural_val_stop(rest.chars().next().unwrap_or(' ')) {
                    let val_end = consume_unquoted_value(input, val_start);
                    if val_end > val_start {
                        out.push_str(&input[i..val_start]);
                        out.push_str("[REDACTED_TOKEN]");
                        changed = true;
                        i = val_end;
                        continue;
                    }
                }
            }
        }

        // Attempt to parse a key (optionally quoted or prefixed with `--`).
        if is_non_alnum_boundary_before(input, i) {
            let mut key_pos = i;
            let key_quote = if matches!(bytes[key_pos], b'"' | b'\'') {
                let q = bytes[key_pos];
                key_pos += 1;
                Some(q)
            } else {
                None
            };
            let has_double_dash = key_quote.is_none()
                && key_pos + 2 < bytes.len()
                && bytes[key_pos] == b'-'
                && bytes[key_pos + 1] == b'-'
                && bytes[key_pos + 2].is_ascii_alphabetic();
            if has_double_dash {
                key_pos += 2;
            }
            if key_pos < bytes.len() && bytes[key_pos].is_ascii_alphabetic() {
                let key_start = key_pos;
                while key_pos < bytes.len()
                    && (bytes[key_pos].is_ascii_alphanumeric()
                        || matches!(bytes[key_pos], b'_' | b'-' | b'.'))
                {
                    key_pos += 1;
                }
                let key_end = key_pos;
                let key_str = &input[key_start..key_end];
                let mut after_key = key_end;
                let quote_matched = match key_quote {
                    Some(q) if after_key < bytes.len() && bytes[after_key] == q => {
                        after_key += 1;
                        true
                    }
                    Some(_) => false,
                    None => true,
                };
                if quote_matched && is_secret_key_name_raw(key_str) {
                    // Skip whitespace before delimiter.
                    let ws1_len = input[after_key..]
                        .find(|c: char| !c.is_whitespace())
                        .unwrap_or(input.len() - after_key);
                    let delim_pos = after_key + ws1_len;
                    let delim_len: Option<usize> = if input[delim_pos..].starts_with("=>")
                        || input[delim_pos..].starts_with(":=")
                    {
                        Some(2)
                    } else if input[delim_pos..].starts_with('=') {
                        Some(1)
                    } else if input[delim_pos..].starts_with(':') {
                        let next_bytes = &bytes[delim_pos + 1..];
                        let is_scope = next_bytes.first() == Some(&b':');
                        let is_scheme = next_bytes.starts_with(b"//");
                        let is_win_drive =
                            key_str.len() == 1 && matches!(next_bytes.first(), Some(b'\\' | b'/'));
                        if is_scope || is_scheme || is_win_drive {
                            None
                        } else {
                            Some(1)
                        }
                    } else {
                        None
                    };

                    let (val_start, is_flag_form) = if let Some(dlen) = delim_len {
                        let after_d = delim_pos + dlen;
                        let ws2_len = input[after_d..]
                            .find(|c: char| !c.is_whitespace())
                            .unwrap_or(input.len() - after_d);
                        (after_d + ws2_len, false)
                    } else if has_double_dash && ws1_len > 0 && delim_pos < input.len() {
                        (delim_pos, true)
                    } else {
                        (input.len(), false)
                    };

                    if (delim_len.is_some() || is_flag_form) && val_start < input.len() {
                        let rest = &input[val_start..];
                        if let Some(mlen) = is_already_redacted_marker(rest) {
                            out.push_str(&input[i..val_start + mlen]);
                            i = val_start + mlen;
                            continue;
                        }

                        let words = split_key_words(key_str);
                        let is_auth_key = words.last().map(String::as_str) == Some("authorization");
                        let first_char = rest.chars().next().unwrap_or(' ');

                        // Authorization: Basic/Bearer/Digest/token <secret>
                        if is_auth_key && first_char.is_ascii_alphabetic() {
                            let scheme_end = consume_unquoted_value(input, val_start);
                            let scheme = &input[val_start..scheme_end];
                            if matches!(
                                scheme.to_ascii_lowercase().as_str(),
                                "bearer" | "basic" | "digest" | "token"
                            ) {
                                let ws3_len = input[scheme_end..]
                                    .find(|c: char| !c.is_whitespace())
                                    .unwrap_or(input.len() - scheme_end);
                                let tok_start = scheme_end + ws3_len;
                                if ws3_len > 0 && tok_start < input.len() {
                                    let tok_rest = &input[tok_start..];
                                    if let Some(mlen) = is_already_redacted_marker(tok_rest) {
                                        out.push_str(&input[i..tok_start + mlen]);
                                        i = tok_start + mlen;
                                        continue;
                                    }
                                    let tok_ch = tok_rest.chars().next().unwrap_or(' ');
                                    if matches!(tok_ch, '"' | '\'') {
                                        let tok_end = consume_quoted_value(input, tok_start)?;
                                        let q = tok_ch;
                                        out.push_str(&input[i..tok_start]);
                                        out.push(q);
                                        out.push_str("[REDACTED_TOKEN]");
                                        out.push(q);
                                        changed = true;
                                        i = tok_end;
                                        continue;
                                    } else if !is_structural_val_stop(tok_ch) {
                                        let tok_end = consume_unquoted_value(input, tok_start);
                                        if tok_end > tok_start {
                                            out.push_str(&input[i..tok_start]);
                                            out.push_str("[REDACTED_TOKEN]");
                                            changed = true;
                                            i = tok_end;
                                            continue;
                                        }
                                    }
                                }
                            }
                        }

                        // Quoted secret value (treated as one unit including spaces).
                        if matches!(first_char, '"' | '\'') {
                            let val_end = consume_quoted_value(input, val_start)?;
                            let inner = &input[val_start + 1..val_end - 1];
                            if inner.is_empty() || is_already_redacted_marker(inner).is_some() {
                                out.push_str(&input[i..val_end]);
                            } else {
                                out.push_str(&input[i..val_start]);
                                out.push(first_char);
                                out.push_str("[REDACTED_SECRET]");
                                out.push(first_char);
                                changed = true;
                            }
                            i = val_end;
                            continue;
                        }

                        // Unquoted secret value.
                        if !is_structural_val_stop(first_char) {
                            let val_end = consume_unquoted_value(input, val_start);
                            let val = &input[val_start..val_end];
                            if !val.is_empty() {
                                let exempt_type =
                                    !is_strong_secret_key(key_str) && is_bare_type_keyword(val);
                                if exempt_type {
                                    out.push_str(&input[i..val_end]);
                                } else {
                                    out.push_str(&input[i..val_start]);
                                    out.push_str("[REDACTED_SECRET]");
                                    changed = true;
                                }
                                i = val_end;
                                continue;
                            }
                        }
                    }
                }
            }
        }

        let ch = input[i..].chars().next().expect("valid utf-8 char");
        out.push(ch);
        i += ch.len_utf8();
    }

    Ok((out, changed))
}

fn is_token_span_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b'-')
}

/// If a secret token starts at `start` (which must be at a non-alphanumeric boundary),
/// return the exclusive end byte offset of the token span.
fn match_token_span(s: &str, start: usize) -> Option<usize> {
    if !is_non_alnum_boundary_before(s, start) {
        return None;
    }
    let slice = &s[start..];
    if slice.len() < 12 {
        return None;
    }
    let bytes = slice.as_bytes();
    let mut end = 0usize;
    while end < bytes.len() && is_token_span_char(bytes[end]) {
        end += 1;
    }
    if end < 12 {
        return None;
    }
    let tok = &slice[..end];

    // JWT: eyJ<seg>.<seg>.<seg>
    if tok.starts_with("eyJ") {
        let parts: Vec<&str> = tok.split('.').collect();
        if parts.len() == 3 && parts.iter().all(|p| !p.is_empty()) {
            return Some(start + end);
        }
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
    if PREFIXES.iter().any(|p| tok.starts_with(p)) {
        return Some(start + end);
    }

    // 0x + 64 hex digits.
    if let Some(hex_part) = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X"))
        && hex_part.len() == 64
        && hex_part.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Some(start + end);
    }

    // Bare 32+ hex digits (covers 48-hex lease tokens and 64-hex private keys).
    if tok.len() >= 32 && tok.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Some(start + end);
    }

    None
}

fn scrub_token_spans(input: &str) -> (String, bool) {
    let mut out = String::with_capacity(input.len());
    let mut changed = false;
    let mut i = 0usize;

    while i < input.len() {
        if let Some(len) = is_already_redacted_marker(&input[i..]) {
            out.push_str(&input[i..i + len]);
            i += len;
            continue;
        }
        if let Some(end) = match_token_span(input, i) {
            out.push_str("[REDACTED_TOKEN]");
            changed = true;
            i = end;
            continue;
        }
        let ch = input[i..].chars().next().expect("valid utf-8 char");
        out.push(ch);
        i += ch.len_utf8();
    }

    (out, changed)
}

fn match_private_path_span(s: &str, start: usize) -> Option<usize> {
    if !is_non_alnum_boundary_before(s, start) {
        return None;
    }
    let slice = &s[start..];
    let lower_slice = slice.to_ascii_lowercase();
    const PREFIXES: &[&str] = &[
        "file:///users/",
        "file:///home/",
        "file:///etc/",
        "file:///private/",
        "file:///var/folders/",
        "file:///root/",
        "/users/",
        "/home/",
        "/etc/",
        "/private/",
        "/var/folders/",
        "/root/",
    ];
    let matched_prefix = PREFIXES.iter().any(|p| lower_slice.starts_with(p)) || {
        let b = lower_slice.as_bytes();
        b.len() >= 9
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && (lower_slice[2..].starts_with("\\users\\")
                || lower_slice[2..].starts_with("/users/"))
    };
    if !matched_prefix {
        return None;
    }
    let end = slice
        .find(|c: char| {
            c.is_whitespace()
                || matches!(
                    c,
                    '"' | '\'' | '`' | ')' | ']' | '}' | '>' | ',' | ';' | '&'
                )
        })
        .map(|off| start + off)
        .unwrap_or(s.len());
    Some(end)
}

fn scrub_private_paths(input: &str) -> (String, bool) {
    let mut out = String::with_capacity(input.len());
    let mut changed = false;
    let mut i = 0usize;

    while i < input.len() {
        if let Some(len) = is_already_redacted_marker(&input[i..]) {
            out.push_str(&input[i..i + len]);
            i += len;
            continue;
        }
        if let Some(end) = match_private_path_span(input, i) {
            out.push_str("[REDACTED_PATH]");
            changed = true;
            i = end;
            continue;
        }
        let ch = input[i..].chars().next().expect("valid utf-8 char");
        out.push(ch);
        i += ch.len_utf8();
    }

    (out, changed)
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
            | "pwd"
            | "pass"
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
    // Check any remaining URL userinfo.
    let (_, url_changed) = scrub_urls(sanitized);
    if url_changed {
        return true;
    }
    // Check any remaining token prefix / JWT / hex at any non-alphanumeric boundary.
    let mut i = 0usize;
    while i < sanitized.len() {
        if let Some(len) = is_already_redacted_marker(&sanitized[i..]) {
            i += len;
            continue;
        }
        if match_token_span(sanitized, i).is_some() {
            return true;
        }
        let ch = sanitized[i..].chars().next().expect("valid utf-8 char");
        i += ch.len_utf8();
    }
    // Check any remaining unredacted secret key/value or auth header.
    match scrub_key_values_and_auth(sanitized) {
        Ok((_, changed)) => changed,
        Err(()) => true,
    }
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
        let (safe_filters, filters_redacted) = sanitize_filters(filters);
        let query_redacted = sanitized.redacted || filters_redacted;
        top_hits.truncate(cfg.telemetry.top_k_logged);
        for hit in &mut top_hits {
            hit.path = sanitize_path_opt(hit.path.as_deref());
        }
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
                query_redacted,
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
