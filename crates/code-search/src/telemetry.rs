//! Bounded, privacy-safe search debug telemetry, config, and runtime convergence state.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::{rank::ScoreBreakdown, tokenize::split_identifier};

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeSearchConfig {
    #[serde(default = "default_config_version")]
    pub version: u8,
    #[serde(default)]
    pub telemetry: TelemetryConfig,
    #[serde(default)]
    pub improver: ImproverConfig,
}

impl Default for CodeSearchConfig {
    fn default() -> Self {
        Self {
            version: 1,
            telemetry: TelemetryConfig::default(),
            improver: ImproverConfig::default(),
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

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub audit: Vec<ConvergenceAuditEntry>,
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

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telemetry_enabled_override: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub improver_enabled_override: Option<bool>,
    #[serde(default)]
    pub convergence: ConvergenceState,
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

/// Resolve whether telemetry is effectively active. An active convergence shutoff always wins.
pub fn effective_telemetry_enabled(
    config: &CodeSearchConfig,
    state: &RuntimeState,
    env_override: Option<bool>,
) -> bool {
    if state.convergence.converged {
        return false;
    }
    state
        .telemetry_enabled_override
        .or(env_override)
        .unwrap_or(config.telemetry.enabled)
}

/// Resolve whether the improver is effectively active. An active convergence shutoff always wins.
pub fn effective_improver_enabled(
    config: &CodeSearchConfig,
    state: &RuntimeState,
    env_override: Option<bool>,
) -> bool {
    if state.convergence.converged {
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

/// Detect whether `path` is a sensitive or private path that must not be recorded in telemetry.
pub fn is_sensitive_path(path: &str) -> bool {
    let lower = path.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    const PRIVATE_PREFIXES: &[&str] = &[
        "/users/",
        "/home/",
        "/etc/",
        "/private/",
        "/var/folders/",
        "/root/",
        "~/",
    ];
    if PRIVATE_PREFIXES.iter().any(|p| lower.starts_with(p)) {
        return true;
    }
    let base = lower.rsplit('/').next().unwrap_or(&lower);
    if base == ".env"
        || base.starts_with(".env.")
        || base.ends_with(".pem")
        || base.ends_with(".key")
        || base.ends_with(".p12")
        || base.ends_with(".pfx")
        || base == "identity.json"
        || base == "binding.json"
        || base == "credentials.json"
        || base == "id_rsa"
        || base == "id_ed25519"
    {
        return true;
    }
    lower.contains("/.ssh/")
        || lower.contains("/.aws/")
        || lower.contains("/.config/")
        || lower.contains("tixology-lease")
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
        let token_lower = token.to_ascii_lowercase();

        // Handle "Bearer <token>" pairs.
        if token_lower == "bearer" && idx + 1 < parts.len() {
            out_parts.push("Bearer".to_owned());
            out_parts.push("[REDACTED_TOKEN]".to_owned());
            redacted = true;
            idx += 2;
            continue;
        }

        // Handle key: value pairs such as "secret: value" or "token: value".
        if let Some(key) = token_lower.strip_suffix(':')
            && is_secret_key_name(key)
            && idx + 1 < parts.len()
        {
            out_parts.push(token.to_owned());
            out_parts.push("[REDACTED_SECRET]".to_owned());
            redacted = true;
            idx += 2;
            continue;
        }

        // Handle key=value pairs such as "password=..." or "lease_token=...".
        if let Some((key, _val)) = token.split_once('=')
            && is_secret_key_name(&key.to_ascii_lowercase())
        {
            out_parts.push(format!("{key}=[REDACTED_SECRET]"));
            redacted = true;
            idx += 1;
            continue;
        }

        // Redact known secret token prefixes and high-entropy hex strings.
        if is_secret_token(token) {
            out_parts.push("[REDACTED_TOKEN]".to_owned());
            redacted = true;
            idx += 1;
            continue;
        }

        // Redact sensitive/private paths.
        if is_sensitive_path(token) {
            out_parts.push("[REDACTED_PATH]".to_owned());
            redacted = true;
            idx += 1;
            continue;
        }

        out_parts.push(token.to_owned());
        idx += 1;
    }

    let joined = truncate_utf8(&out_parts.join(" "), MAX_QUERY_BYTES);
    SanitizedText {
        text: joined,
        redacted,
    }
}

fn is_secret_key_name(key: &str) -> bool {
    matches!(
        key,
        "password"
            | "passwd"
            | "secret"
            | "token"
            | "api_key"
            | "apikey"
            | "access_token"
            | "refresh_token"
            | "auth_token"
            | "lease_token"
            | "tixology_lease_token"
            | "credential"
            | "credentials"
            | "private_key"
    )
}

fn is_secret_token(token: &str) -> bool {
    let stripped = token.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | '(' | ')'));
    if stripped.len() < 12 {
        return false;
    }
    if stripped.starts_with("eyJ") && stripped.matches('.').count() == 2 {
        return true;
    }
    if stripped.starts_with("ghp_")
        || stripped.starts_with("gho_")
        || stripped.starts_with("ghu_")
        || stripped.starts_with("ghs_")
        || stripped.starts_with("github_pat_")
        || stripped.starts_with("sk-")
        || stripped.starts_with("AKIA")
        || stripped.starts_with("ASIA")
        || stripped.starts_with("nsec1")
        || stripped.starts_with("xoxb-")
        || stripped.starts_with("xoxp-")
    {
        return true;
    }
    // 32+ character hex strings (lease tokens, private keys, opaque secrets).
    stripped.len() >= 32 && stripped.bytes().all(|b| b.is_ascii_hexdigit())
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
        fs,
        io::{self, Write},
        path::{Path, PathBuf},
        time::{SystemTime, UNIX_EPOCH},
    };

    use super::*;
    use crate::cache::git_root_and_dir;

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

    pub fn load_config(repo_root: &Path) -> CodeSearchConfig {
        let path = repo_root.join(CONFIG_RELATIVE_PATH);
        fs::read_to_string(path)
            .ok()
            .and_then(|text| serde_json::from_str::<CodeSearchConfig>(&text).ok())
            .unwrap_or_default()
    }

    pub fn load_state(path: &Path) -> RuntimeState {
        fs::read_to_string(path)
            .ok()
            .and_then(|text| serde_json::from_str::<RuntimeState>(&text).ok())
            .unwrap_or_default()
    }

    pub fn save_state(path: &Path, state: &RuntimeState) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(state).map_err(|e| e.to_string())?;
        atomic_write_private(path, &bytes).map_err(|e| format!("save state: {e}"))
    }

    fn atomic_write_private(path: &Path, data: &[u8]) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let temp_name = format!(
            ".{}.tmp.{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("code-search"),
            std::process::id()
        );
        let temp_path = path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(temp_name);
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&temp_path)?;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp_path, path)?;
        Ok(())
    }

    pub fn append_telemetry_event(
        log_path: &Path,
        event: &SearchTelemetryEvent,
        config: &TelemetryConfig,
    ) -> Result<(), String> {
        if config.max_events == 0 || config.max_bytes == 0 {
            return Ok(());
        }
        let mut lines: Vec<String> = fs::read_to_string(log_path)
            .ok()
            .map(|text| {
                text.lines()
                    .filter(|l| !l.trim().is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();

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

    pub fn read_telemetry_events(
        log_path: &Path,
        limit: usize,
    ) -> Result<Vec<SearchTelemetryEvent>, String> {
        let text = match fs::read_to_string(log_path) {
            Ok(text) => text,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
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
        match fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(format!("remove telemetry log: {err}")),
        }
    }

    pub fn set_telemetry_override(
        checkout: &Path,
        enabled: bool,
    ) -> Result<TelemetryStatus, String> {
        let (root, git_dir) = git_root_and_dir(checkout)?;
        let cfg = load_config(&root);
        let sp = state_path(&git_dir);
        let mut state = load_state(&sp);
        if enabled && state.convergence.converged {
            return Err(
                "telemetry is disabled by automatic convergence shutoff; run `tix code improver reset` first"
                    .to_owned(),
            );
        }
        state.telemetry_enabled_override = Some(enabled);
        save_state(&sp, &state)?;
        telemetry_status(checkout).or_else(|_| {
            Ok(TelemetryStatus {
                effective_enabled: effective_telemetry_enabled(
                    &cfg,
                    &state,
                    parse_env_bool("TIX_CODE_SEARCH_DEBUG"),
                ),
                config_enabled: cfg.telemetry.enabled,
                runtime_override: state.telemetry_enabled_override,
                env_override: parse_env_bool("TIX_CODE_SEARCH_DEBUG"),
                converged_shutoff: state.convergence.converged,
                event_count: 0,
                log_bytes: 0,
                max_events: cfg.telemetry.max_events,
                max_bytes: cfg.telemetry.max_bytes,
                log_path: telemetry_path(&git_dir).display().to_string(),
                state_path: sp.display().to_string(),
            })
        })
    }

    pub fn set_improver_override(checkout: &Path, enabled: bool) -> Result<RuntimeState, String> {
        let (_root, git_dir) = git_root_and_dir(checkout)?;
        let sp = state_path(&git_dir);
        let mut state = load_state(&sp);
        if enabled && state.convergence.converged {
            return Err(
                "improver is disabled by automatic convergence shutoff; run `tix code improver reset` first"
                    .to_owned(),
            );
        }
        state.improver_enabled_override = Some(enabled);
        save_state(&sp, &state)?;
        Ok(state)
    }

    pub fn telemetry_status(checkout: &Path) -> Result<TelemetryStatus, String> {
        let (root, git_dir) = git_root_and_dir(checkout)?;
        let cfg = load_config(&root);
        let sp = state_path(&git_dir);
        let state = load_state(&sp);
        let lp = telemetry_path(&git_dir);
        let env_override = parse_env_bool("TIX_CODE_SEARCH_DEBUG");
        let log_bytes = fs::metadata(&lp).map(|m| m.len() as usize).unwrap_or(0);
        let event_count = fs::read_to_string(&lp)
            .map(|t| t.lines().filter(|l| !l.trim().is_empty()).count())
            .unwrap_or(0);
        Ok(TelemetryStatus {
            effective_enabled: effective_telemetry_enabled(&cfg, &state, env_override),
            config_enabled: cfg.telemetry.enabled,
            runtime_override: state.telemetry_enabled_override,
            env_override,
            converged_shutoff: state.convergence.converged,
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
        let state = load_state(&sp);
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
        let now = unix_now();
        let sanitized = sanitize_query(raw_query);
        let previous = read_telemetry_events(&lp, 1).ok().and_then(|mut v| v.pop());
        let refinement = previous.as_ref().is_some_and(|prev| {
            is_refinement(
                prev,
                &sanitized.text,
                now,
                cfg.telemetry.refinement_window_secs,
            )
        });
        top_hits.truncate(cfg.telemetry.top_k_logged);
        for hit in &mut top_hits {
            hit.path = sanitize_path_opt(hit.path.as_deref());
        }
        let safe_filters = TelemetryFilters {
            path: sanitize_path_opt(filters.path.as_deref()),
            ..filters
        };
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
        let _ = append_telemetry_event(&lp, &event, &cfg.telemetry);
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use native::{
    append_telemetry_event, clear_telemetry_log, load_config, load_state, parse_env_bool,
    read_telemetry_events, record_search_event, save_state, set_improver_override,
    set_telemetry_override, state_path, telemetry_path, telemetry_status, unix_now,
    workspace_telemetry_enabled,
};
