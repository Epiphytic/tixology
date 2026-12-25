//! `github-events` `BridgePlugin` adapter wrapping `crate::event::{admit, supersede_stale, cancel_stale}`.

use std::sync::Mutex;

use serde_json::Value;
use tixology_plugin_sdk::{
    BridgeDisposition, BridgeEnvelope, BridgePlugin, ConformanceFault, ConformanceHooks,
    HealthStatus, PluginConfig, PluginError, PluginErrorKind, PluginManifest, PluginRegistry,
    PreflightContext, PreflightReport, TixPlugin,
};

use crate::{
    bridges::{BridgeLifecycleState, load_embedded_plugin},
    error::CiOpsError,
    event,
    process::{now_unix_secs, sha256_hex, verify_webhook_signature},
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

pub type ClockFn = Box<dyn Fn() -> i64 + Send + Sync>;

pub struct GithubEventsBridge {
    manifest: PluginManifest,
    schema: serde_json::Value,
    state: Mutex<BridgeLifecycleState>,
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
            webhook_secret: None,
            clock: None,
            github_api: None,
            tix_client: None,
        })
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
        {
            let mut st = self.lock_state()?;
            if let Some(dup) = st.guard_ingest(event_env)? {
                return Ok(dup);
            }
        }
        let effects = match self.verify_and_apply(&event_env.payload) {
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
