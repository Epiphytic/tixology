//! `github-events` `BridgePlugin` adapter wrapping `crate::event::{admit, supersede_stale, cancel_stale}`.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::Path,
    sync::Mutex,
};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tixology_plugin_sdk::{
    BridgeDisposition, BridgeEnvelope, BridgePlugin, ConformanceFault, ConformanceHooks,
    HealthStatus, PluginConfig, PluginError, PluginErrorKind, PluginManifest, PluginRegistry,
    PreflightContext, PreflightReport, TixPlugin,
};

use crate::{
    bridges::{BridgeLifecycleState, MAX_SEEN_DELIVERIES, load_embedded_plugin},
    error::{CiOpsError, CiResult},
    event,
    process::{
        FileLock, atomic_write_private, flock_exclusive_nonblocking, is_safe_repo_name,
        is_sha1_hex, now_unix_secs, open_private_read, sha256_hex, verify_webhook_signature,
    },
};

pub const MANIFEST_TOML: &str =
    include_str!("../../../../plugins/bridge/github-events/plugin.toml");
pub const SCHEMA_JSON: &str = include_str!("../../../../plugins/bridge/github-events/schema.json");

pub fn manifest() -> Result<PluginManifest, PluginError> {
    Ok(load_embedded_plugin(MANIFEST_TOML, SCHEMA_JSON)?.0)
}

pub fn register_github_events_plugin(registry: &mut PluginRegistry) -> Result<(), PluginError> {
    let (manifest, schema) = load_embedded_plugin(MANIFEST_TOML, SCHEMA_JSON)?;
    registry.register(manifest, Some(schema))
}

const POLL_EVENT: &str = "pull_request_poll";
const POLL_SOURCE: &str = "github-events-poll";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GithubAdmissionMode {
    Webhook,
    Polling,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PollConfig {
    pub repository: String,
    pub repository_id: i64,
    pub base_branch: String,
    pub per_page: u32,
}

impl PollConfig {
    pub fn validate(&self) -> CiResult<()> {
        if !is_safe_repo_name(&self.repository)
            || self.repository_id <= 0
            || self.base_branch.is_empty()
            || self
                .base_branch
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
            || !(1..=100).contains(&self.per_page)
        {
            return Err(CiOpsError::new(
                "invalid_config",
                "invalid GitHub polling configuration",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolledPullState {
    pub repository: String,
    pub repository_id: i64,
    pub base_branch: String,
    pub pr_number: i64,
    pub head_sha: String,
    pub base_sha: String,
    pub state: String,
}

impl PolledPullState {
    fn matches(&self, config: &PollConfig) -> bool {
        self.repository == config.repository
            && self.repository_id == config.repository_id
            && self.base_branch == config.base_branch
            && self.pr_number > 0
            && self.state == "open"
            && is_sha1_hex(&self.head_sha)
            && is_sha1_hex(&self.base_sha)
    }

    fn delivery_id(&self) -> String {
        format!(
            "poll:{}:{}:{}:{}:{}",
            self.repository_id, self.pr_number, self.state, self.head_sha, self.base_sha
        )
    }

    fn from_github(pull: &Value, config: &PollConfig) -> Option<Self> {
        for side in ["head", "base"] {
            let repo = &pull[side]["repo"];
            if repo["id"].as_i64() != Some(config.repository_id)
                || repo["full_name"].as_str() != Some(config.repository.as_str())
            {
                return None;
            }
        }
        let state = Self {
            repository: config.repository.clone(),
            repository_id: config.repository_id,
            base_branch: pull["base"]["ref"].as_str()?.to_owned(),
            pr_number: pull["number"].as_i64()?,
            head_sha: pull["head"]["sha"].as_str()?.to_owned(),
            base_sha: pull["base"]["sha"].as_str()?.to_owned(),
            state: pull["state"].as_str()?.to_owned(),
        };
        state.matches(config).then_some(state)
    }
}

const MAX_POLL_STATE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedPollState {
    version: u32,
    repository: String,
    repository_id: i64,
    base_branch: String,
    next_sequence: u64,
    checkpoint: Option<String>,
    entries: Vec<PersistedPollEntry>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedPollEntry {
    pr_number: i64,
    delivery_id: String,
}

fn lock_poll_state(path: &Path) -> CiResult<FileLock> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(CiOpsError::new("insecure_path", "invalid poll state path"));
    };
    if !path.is_absolute() {
        return Err(CiOpsError::new(
            "insecure_path",
            "poll state requires an absolute path",
        ));
    }
    crate::process::ensure_private_dir(parent)?;
    let mut lock_name = name.to_os_string();
    lock_name.push(".lock");
    flock_exclusive_nonblocking(&parent.join(lock_name))
}

fn valid_delivery_id(id: &str, repository_id: i64, pr_number: i64) -> bool {
    id.strip_prefix(&format!("poll:{repository_id}:{pr_number}:open:"))
        .and_then(|shas| shas.split_once(':'))
        .is_some_and(|(head, base)| is_sha1_hex(head) && is_sha1_hex(base))
}

pub struct GithubPrPoller {
    config: PollConfig,
    seen: BTreeMap<i64, String>,
    fifo: VecDeque<i64>,
    checkpoint: Option<String>,
}

impl GithubPrPoller {
    pub fn new(config: PollConfig) -> CiResult<Self> {
        config.validate()?;
        Ok(Self {
            config,
            seen: BTreeMap::new(),
            fifo: VecDeque::new(),
            checkpoint: None,
        })
    }

    pub fn seen_count(&self) -> usize {
        self.seen.len()
    }

    pub fn checkpoint(&self) -> Option<String> {
        self.checkpoint.clone()
    }

    fn read_candidate(&self, path: &Path) -> CiResult<(Self, u64)> {
        let mut candidate = Self::new(self.config.clone())?;
        let bytes = match open_private_read(path, MAX_POLL_STATE_BYTES) {
            Ok(bytes) => bytes,
            Err(err) if err.code == "not_found" => return Ok((candidate, 1)),
            Err(err) => return Err(err),
        };
        let state: PersistedPollState = serde_json::from_slice(&bytes)?;
        let invalid = || CiOpsError::new("invalid_input", "invalid GitHub poll state");
        if state.version != 1
            || state.repository != self.config.repository
            || state.repository_id != self.config.repository_id
            || state.base_branch != self.config.base_branch
            || state.next_sequence == 0
            || state.entries.len() > MAX_SEEN_DELIVERIES
        {
            return Err(invalid());
        }
        for entry in state.entries {
            if entry.pr_number <= 0
                || !valid_delivery_id(&entry.delivery_id, state.repository_id, entry.pr_number)
                || candidate
                    .seen
                    .insert(entry.pr_number, entry.delivery_id)
                    .is_some()
            {
                return Err(invalid());
            }
            candidate.fifo.push_back(entry.pr_number);
        }
        match &state.checkpoint {
            Some(checkpoint) if candidate.seen.values().any(|id| id == checkpoint) => {}
            None if candidate.seen.is_empty() => {}
            _ => return Err(invalid()),
        }
        candidate.checkpoint = state.checkpoint;
        Ok((candidate, state.next_sequence))
    }

    pub fn load_state(&mut self, state_path: &Path) -> CiResult<u64> {
        let _lock = lock_poll_state(state_path)?;
        let (candidate, sequence) = self.read_candidate(state_path)?;
        *self = candidate;
        Ok(sequence)
    }

    pub fn poll_open_pulls_locked(
        &mut self,
        state_path: &Path,
        github: &mut dyn event::GithubApi,
        revision: u64,
        next_sequence: &mut u64,
        mut emit: impl FnMut(&[BridgeEnvelope]) -> CiResult<()>,
    ) -> CiResult<Vec<BridgeEnvelope>> {
        if revision == 0 {
            return Err(CiOpsError::new(
                "invalid_input",
                "poll revision must be positive",
            ));
        }
        let _lock = lock_poll_state(state_path)?;
        let (mut candidate, loaded_sequence) = self.read_candidate(state_path)?;
        let mut sequence = loaded_sequence.max(*next_sequence);
        let envelopes = candidate.poll_open_pulls(github, revision, &mut sequence)?;
        let state = PersistedPollState {
            version: 1,
            repository: candidate.config.repository.clone(),
            repository_id: candidate.config.repository_id,
            base_branch: candidate.config.base_branch.clone(),
            next_sequence: sequence,
            checkpoint: candidate.checkpoint(),
            entries: candidate
                .fifo
                .iter()
                .map(|&pr_number| PersistedPollEntry {
                    pr_number,
                    delivery_id: candidate.seen[&pr_number].clone(),
                })
                .collect(),
        };
        let bytes = serde_json::to_vec(&state)?;
        if bytes.len() > MAX_POLL_STATE_BYTES {
            return Err(CiOpsError::new(
                "invalid_input",
                "GitHub poll state exceeds maximum size",
            ));
        }
        emit(&envelopes)?;
        atomic_write_private(state_path, &bytes)?;
        *self = candidate;
        *next_sequence = sequence;
        Ok(envelopes)
    }

    fn collect(
        &self,
        github: &mut dyn event::GithubApi,
        revision: u64,
        mut sequence: u64,
    ) -> CiResult<Vec<(i64, BridgeEnvelope)>> {
        if revision == 0 {
            return Err(CiOpsError::new(
                "invalid_input",
                "poll revision must be positive",
            ));
        }
        let response = github.get(&format!(
            "pulls?state=open&sort=updated&direction=desc&per_page={}",
            self.config.per_page
        ))?;
        let pulls = response.as_array().ok_or_else(|| {
            CiOpsError::new("invalid_input", "GitHub pull list must be a JSON array")
        })?;
        let mut page_seen = BTreeSet::new();
        let mut envelopes = Vec::new();
        for pull in pulls.iter().take(self.config.per_page as usize) {
            let Some(state) = PolledPullState::from_github(pull, &self.config) else {
                continue;
            };
            let pr_number = state.pr_number;
            let delivery_id = state.delivery_id();
            if !page_seen.insert(pr_number) || self.seen.get(&pr_number) == Some(&delivery_id) {
                continue;
            }
            let payload = serde_json::to_value(&state)?;
            let payload_digest = sha256_hex(&serde_json::to_vec(&payload)?);
            envelopes.push((
                pr_number,
                BridgeEnvelope {
                    delivery_id,
                    revision,
                    source: POLL_SOURCE.into(),
                    event_type: POLL_EVENT.into(),
                    sequence,
                    payload_digest,
                    payload,
                },
            ));
            sequence = sequence.checked_add(1).ok_or_else(|| {
                CiOpsError::new("invalid_input", "GitHub poll sequence exhausted")
            })?;
        }
        Ok(envelopes)
    }

    fn record(&mut self, pr_number: i64, envelope: &BridgeEnvelope) {
        if !self.seen.contains_key(&pr_number) {
            if self.seen.len() == MAX_SEEN_DELIVERIES
                && let Some(oldest) = self.fifo.pop_front()
            {
                self.seen.remove(&oldest);
            }
            self.fifo.push_back(pr_number);
        }
        self.seen.insert(pr_number, envelope.delivery_id.clone());
        self.checkpoint = Some(envelope.delivery_id.clone());
    }

    pub fn poll_open_pulls(
        &mut self,
        github: &mut dyn event::GithubApi,
        revision: u64,
        next_sequence: &mut u64,
    ) -> CiResult<Vec<BridgeEnvelope>> {
        let envelopes = self.collect(github, revision, *next_sequence)?;
        Ok(envelopes
            .into_iter()
            .map(|(pr_number, envelope)| {
                self.record(pr_number, &envelope);
                *next_sequence = envelope.sequence + 1;
                envelope
            })
            .collect())
    }
}

pub type ClockFn = Box<dyn Fn() -> i64 + Send + Sync>;

pub struct GithubEventsBridge {
    manifest: PluginManifest,
    schema: serde_json::Value,
    state: Mutex<BridgeLifecycleState>,
    mode: GithubAdmissionMode,
    poller: Option<GithubPrPoller>,
    webhook_secret: Option<Vec<u8>>,
    clock: Option<ClockFn>,
    github_api: Option<Box<dyn event::GithubApi + Send + Sync>>,
    tix_client: Option<Box<dyn event::TixCiClient + Send + Sync>>,
}

impl std::fmt::Debug for GithubEventsBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GithubEventsBridge")
            .field("id", &self.manifest.id)
            .field("has_webhook_secret", &self.webhook_secret.is_some())
            .finish_non_exhaustive()
    }
}

impl GithubEventsBridge {
    pub fn new() -> Result<Self, PluginError> {
        let (manifest, schema) = load_embedded_plugin(MANIFEST_TOML, SCHEMA_JSON)?;
        Ok(Self {
            manifest,
            schema,
            state: Mutex::new(BridgeLifecycleState::default()),
            mode: GithubAdmissionMode::Webhook,
            poller: None,
            webhook_secret: None,
            clock: None,
            github_api: None,
            tix_client: None,
        })
    }

    pub fn with_polling_mode(mut self, poller: GithubPrPoller) -> Self {
        self.mode = GithubAdmissionMode::Polling;
        self.poller = Some(poller);
        self.state = Mutex::new(BridgeLifecycleState::default());
        self
    }

    pub fn poll_once(
        &mut self,
        revision: u64,
        next_sequence: &mut u64,
    ) -> Result<Vec<BridgeDisposition>, PluginError> {
        self.lock_state()?.check_ingest_revision(revision)?;
        let (Some(poller), Some(github)) = (&self.poller, self.github_api.as_deref_mut()) else {
            return Err(Self::polling_backend_required());
        };
        let envelopes = poller
            .collect(github, revision, *next_sequence)
            .map_err(Self::map_ci_err)?;
        let mut dispositions = Vec::with_capacity(envelopes.len());
        for (pr_number, envelope) in envelopes {
            dispositions.push(self.ingest(&envelope)?);
            if let Some(poller) = &mut self.poller {
                poller.record(pr_number, &envelope);
            }
            *next_sequence = envelope.sequence + 1;
        }
        Ok(dispositions)
    }

    fn polling_backend_required() -> PluginError {
        PluginError::new(
            PluginErrorKind::Lifecycle,
            "polling_backend_required",
            "GitHub polling requires a configured poller and GitHub API backend",
        )
    }

    pub fn with_webhook_secret(mut self, secret: Vec<u8>) -> Self {
        self.webhook_secret = Some(secret);
        self
    }

    pub fn with_clock(mut self, clock: ClockFn) -> Self {
        self.clock = Some(clock);
        self
    }

    pub fn with_backends(
        mut self,
        github_api: Box<dyn event::GithubApi + Send + Sync>,
        tix_client: Box<dyn event::TixCiClient + Send + Sync>,
    ) -> Self {
        self.github_api = Some(github_api);
        self.tix_client = Some(tix_client);
        self
    }

    pub fn config_digest(&self) -> Option<String> {
        self.state
            .lock()
            .ok()
            .and_then(|s| s.config_digest().map(str::to_owned))
    }

    pub fn verify_config_digest(&self, expected: &str) -> Result<(), PluginError> {
        self.lock_state()?.verify_config_digest(expected)
    }

    fn now_secs(&self) -> i64 {
        self.clock
            .as_ref()
            .map(|c| c())
            .unwrap_or_else(now_unix_secs)
    }

    fn lock_state(&self) -> Result<std::sync::MutexGuard<'_, BridgeLifecycleState>, PluginError> {
        self.state.lock().map_err(|_| {
            PluginError::new(
                PluginErrorKind::Lifecycle,
                "state_poisoned",
                "github-events bridge state lock poisoned",
            )
        })
    }

    fn map_ci_err(err: CiOpsError) -> PluginError {
        let kind = match err.code.as_str() {
            "permission_denied" | "invalid_signature" => PluginErrorKind::PermissionDenied,
            _ => PluginErrorKind::InvalidConfig,
        };
        PluginError::new(kind, err.code, err.message)
    }

    fn verify_and_apply(&mut self, payload: &Value) -> Result<usize, PluginError> {
        // Always require a loaded webhook secret and authenticate the exact raw_body.
        let secret = self.webhook_secret.as_deref().ok_or_else(|| {
            PluginError::new(
                PluginErrorKind::MissingSecretRef,
                "secret_required",
                "github-events bridge requires a configured webhook secret before ingest",
            )
        })?;
        let env_obj = payload.as_object().ok_or_else(|| {
            PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_event_payload",
                "github-events payload must be a JSON object with signature and raw_body",
            )
        })?;
        let sig = env_obj
            .get("signature")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                PluginError::new(
                    PluginErrorKind::PermissionDenied,
                    "missing_signature",
                    "webhook signature is required",
                )
            })?;
        let raw_body = env_obj
            .get("raw_body")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                PluginError::new(
                    PluginErrorKind::PermissionDenied,
                    "missing_raw_body",
                    "raw_body is required for webhook signature verification",
                )
            })?;
        if !verify_webhook_signature(secret, raw_body.as_bytes(), sig) {
            return Err(PluginError::new(
                PluginErrorKind::PermissionDenied,
                "invalid_signature",
                "webhook HMAC-SHA256 signature verification failed",
            ));
        }

        // Parse the event strictly from the HMAC-verified raw_body (never unauthenticated outer fields).
        let verified: Value = serde_json::from_str(raw_body).map_err(|_| {
            PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_event_body",
                "HMAC-verified raw_body is not valid JSON",
            )
        })?;
        let obj = verified.as_object().ok_or_else(|| {
            PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_event_body",
                "HMAC-verified raw_body must be a JSON object",
            )
        })?;
        self.apply_event_fields(obj)
    }

    fn verify_poll_and_apply(&mut self, envelope: &BridgeEnvelope) -> Result<usize, PluginError> {
        let Some(poller) = &self.poller else {
            return Err(Self::polling_backend_required());
        };
        if self.github_api.is_none() {
            return Err(Self::polling_backend_required());
        }
        let state = PolledPullState::deserialize(&envelope.payload).ok();
        if envelope.source != POLL_SOURCE
            || !state.is_some_and(|state| {
                state.matches(&poller.config) && envelope.delivery_id == state.delivery_id()
            })
        {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_poll_payload",
                "polled pull request does not match the polling configuration",
            ));
        }
        Ok(0)
    }

    fn apply_event_fields(
        &mut self,
        obj: &serde_json::Map<String, Value>,
    ) -> Result<usize, PluginError> {
        let now = self.now_secs();

        let mut ran_check = false;
        let mut applied = 0usize;
        if let (Some(pin), Some(plan)) = (obj.get("pin"), obj.get("plan")) {
            event::validate_approved(pin, plan, now).map_err(Self::map_ci_err)?;
            ran_check = true;
        }
        if let (Some(target), Some(pr)) = (obj.get("target"), obj.get("pr")) {
            event::check_pull(target, pr).map_err(Self::map_ci_err)?;
            ran_check = true;
        }
        if obj.get("action").and_then(Value::as_str) == Some("supersede_stale") {
            let pin = obj.get("pin").ok_or_else(|| {
                PluginError::new(
                    PluginErrorKind::InvalidConfig,
                    "missing_pin",
                    "supersede_stale requires pin",
                )
            })?;
            let plan = obj.get("plan").ok_or_else(|| {
                PluginError::new(
                    PluginErrorKind::InvalidConfig,
                    "missing_plan",
                    "supersede_stale requires plan",
                )
            })?;
            let key = obj
                .get("request_id")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    PluginError::new(
                        PluginErrorKind::InvalidConfig,
                        "missing_request_id",
                        "supersede_stale requires request_id",
                    )
                })?;
            let (Some(gh), Some(client)) = (
                self.github_api.as_deref_mut(),
                self.tix_client.as_deref_mut(),
            ) else {
                return Err(PluginError::new(
                    PluginErrorKind::Lifecycle,
                    "unsupported",
                    "supersede_stale requires injected GitHub API and Tix CI client backends",
                ));
            };
            let superseded = event::supersede_stale(pin, plan, key, gh, client, now)
                .map_err(Self::map_ci_err)?;
            // Count ONLY confirmed mutating cancellations applied via the backend.
            applied += superseded.len();
            ran_check = true;
        }
        if !ran_check {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_event_payload",
                "verified webhook body lacks executable event fields (pin+plan, target+pr, or supersede_stale)",
            ));
        }
        Ok(applied)
    }
}

impl TixPlugin for GithubEventsBridge {
    fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }

    fn validate_config(&self, config: &PluginConfig) -> Result<(), PluginError> {
        BridgeLifecycleState::validate_config(&self.manifest, &self.schema, config)
    }

    fn preflight(&self, ctx: &PreflightContext) -> Result<PreflightReport, PluginError> {
        if self.mode == GithubAdmissionMode::Polling {
            let mut state = self.lock_state()?;
            let mut report = state.preflight_skip_secrets(
                &self.manifest,
                &self.schema,
                ctx,
                &["webhook_secret_ref"],
            )?;
            report.ready = self.github_api.is_some() && self.poller.is_some();
            if !report.ready {
                *state = BridgeLifecycleState::default();
            }
            report.checks.push(tixology_plugin_sdk::PreflightCheck {
                name: "polling_backend".into(),
                passed: report.ready,
                message: if report.ready {
                    "GitHub polling backend loaded".into()
                } else {
                    "GitHub polling backend unavailable".into()
                },
            });
            return Ok(report);
        }
        let mut report = self
            .lock_state()?
            .preflight(&self.manifest, &self.schema, ctx)?;
        let secret_loaded = self.webhook_secret.is_some();
        report.checks.push(tixology_plugin_sdk::PreflightCheck {
            name: "webhook_secret".into(),
            passed: secret_loaded,
            message: if secret_loaded {
                "webhook secret loaded".into()
            } else {
                "webhook secret is not loaded on bridge; ingest will refuse".into()
            },
        });
        if !secret_loaded {
            report.ready = false;
        }
        Ok(report)
    }

    fn health(&self) -> HealthStatus {
        self.state
            .lock()
            .map(|s| s.health())
            .unwrap_or_else(|_| HealthStatus {
                state: tixology_plugin_sdk::HealthState::Unhealthy,
                message: "bridge state unavailable".into(),
                active_handles: 0,
                revision: 0,
            })
    }

    fn shutdown(&mut self) -> Result<(), PluginError> {
        self.lock_state()?.shutdown()
    }
}

impl BridgePlugin for GithubEventsBridge {
    fn ingest(&mut self, event_env: &BridgeEnvelope) -> Result<BridgeDisposition, PluginError> {
        if (event_env.event_type == POLL_EVENT) != (self.mode == GithubAdmissionMode::Polling) {
            return Err(PluginError::new(
                PluginErrorKind::PermissionDenied,
                "admission_mode_mismatch",
                "GitHub event does not match the configured admission mode",
            ));
        }
        {
            let mut st = self.lock_state()?;
            if let Some(dup) = st.guard_ingest(event_env)? {
                return Ok(dup);
            }
        }
        let result = match self.mode {
            GithubAdmissionMode::Webhook => self.verify_and_apply(&event_env.payload),
            GithubAdmissionMode::Polling => self.verify_poll_and_apply(event_env),
        };
        let effects = match result {
            Ok(n) => n,
            Err(err) => {
                if let Ok(mut st) = self.lock_state() {
                    st.abort_ingest();
                }
                return Err(err);
            }
        };
        let cp = sha256_hex(
            format!(
                "github-events:{}:{}:{}",
                event_env.sequence, event_env.delivery_id, event_env.payload_digest
            )
            .as_bytes(),
        );
        let mut st = self.lock_state()?;
        Ok(st.record_accepted(event_env, cp, effects))
    }

    fn checkpoint(&self) -> Result<Option<String>, PluginError> {
        Ok(self.lock_state()?.checkpoint())
    }
}

impl ConformanceHooks for GithubEventsBridge {
    fn inject_fault(&mut self, fault: ConformanceFault) {
        if let Ok(mut st) = self.state.lock() {
            st.inject_fault(fault);
        }
    }

    fn effect_count(&self) -> usize {
        self.state.lock().map(|s| s.effect_count()).unwrap_or(0)
    }

    fn leaked_resources(&self) -> usize {
        self.state.lock().map(|s| s.leaked_resources()).unwrap_or(0)
    }
}
