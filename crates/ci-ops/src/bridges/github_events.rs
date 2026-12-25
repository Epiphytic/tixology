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

pub struct GithubEventsBridge {
    manifest: PluginManifest,
    schema: serde_json::Value,
    state: Mutex<BridgeLifecycleState>,
    webhook_secret: Option<Vec<u8>>,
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
        })
    }

    pub fn with_webhook_secret(mut self, secret: Vec<u8>) -> Self {
        self.webhook_secret = Some(secret);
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

    fn verify_and_apply(&self, payload: &Value) -> Result<usize, PluginError> {
        let obj = payload.as_object().ok_or_else(|| {
            PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_event_payload",
                "github-events payload must be a JSON object",
            )
        })?;
        // Require HMAC-SHA256 verification whenever a secret is configured or signature fields appear.
        if let Some(secret) = &self.webhook_secret {
            let sig = obj
                .get("signature")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    PluginError::new(
                        PluginErrorKind::PermissionDenied,
                        "missing_signature",
                        "webhook signature required when webhook_secret is configured",
                    )
                })?;
            let raw_body = obj.get("raw_body").and_then(Value::as_str).ok_or_else(|| {
                PluginError::new(
                    PluginErrorKind::PermissionDenied,
                    "missing_raw_body",
                    "raw_body required for webhook signature verification",
                )
            })?;
            if !verify_webhook_signature(secret, raw_body.as_bytes(), sig) {
                return Err(PluginError::new(
                    PluginErrorKind::PermissionDenied,
                    "invalid_signature",
                    "webhook HMAC-SHA256 signature verification failed",
                ));
            }
        } else if obj.contains_key("signature") || obj.contains_key("raw_body") {
            return Err(PluginError::new(
                PluginErrorKind::PermissionDenied,
                "webhook_secret_missing",
                "signature provided but no webhook secret is configured on bridge",
            ));
        }

        let mut applied = 0usize;
        if let (Some(pin), Some(plan)) = (obj.get("pin"), obj.get("plan")) {
            let now = obj
                .get("now_secs")
                .and_then(Value::as_i64)
                .unwrap_or_else(now_unix_secs);
            event::validate_approved(pin, plan, now).map_err(Self::map_ci_err)?;
            applied += 1;
        }
        if let (Some(target), Some(pr)) = (obj.get("target"), obj.get("pr")) {
            event::check_pull(target, pr).map_err(Self::map_ci_err)?;
            applied += 1;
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
            let now = obj
                .get("now_secs")
                .and_then(Value::as_i64)
                .unwrap_or_else(now_unix_secs);
            struct MapGithub {
                responses: serde_json::Map<String, Value>,
            }
            impl event::GithubApi for MapGithub {
                fn get(&mut self, path: &str) -> crate::error::CiResult<Value> {
                    self.responses
                        .get(path)
                        .cloned()
                        .ok_or_else(|| CiOpsError::new("not_found", "github response missing"))
                }
            }
            struct MapClient {
                views: serde_json::Map<String, Value>,
            }
            impl event::TixCiClient for MapClient {
                fn request_ci(&mut self, args: &[String]) -> crate::error::CiResult<Value> {
                    match args.first().map(String::as_str) {
                        Some("inspect") => {
                            let req_id = args.get(2).map(String::as_str).unwrap_or("");
                            self.views
                                .get(req_id)
                                .cloned()
                                .ok_or_else(|| CiOpsError::new("not_found", "request not found"))
                        }
                        Some("supersede") => {
                            let req_id = args.get(2).map(String::as_str).unwrap_or("");
                            let entry = self
                                .views
                                .get_mut(req_id)
                                .ok_or_else(|| CiOpsError::new("not_found", "request not found"))?;
                            if let Some(dispatch) =
                                entry.get_mut("dispatch").and_then(Value::as_object_mut)
                            {
                                dispatch.insert("state".into(), Value::String("superseded".into()));
                                dispatch
                                    .insert("superseded_at".into(), Value::from(now_unix_secs()));
                            }
                            Ok(entry.clone())
                        }
                        _ => Err(CiOpsError::new("invalid_input", "unsupported ci command")),
                    }
                }
            }
            let gh_responses = obj
                .get("github_responses")
                .and_then(Value::as_object)
                .cloned()
                .ok_or_else(|| {
                    PluginError::new(
                        PluginErrorKind::InvalidConfig,
                        "missing_github_responses",
                        "supersede_stale requires github_responses map",
                    )
                })?;
            let views = obj
                .get("requests")
                .and_then(Value::as_object)
                .cloned()
                .ok_or_else(|| {
                    PluginError::new(
                        PluginErrorKind::InvalidConfig,
                        "missing_requests",
                        "supersede_stale requires requests map",
                    )
                })?;
            let mut gh = MapGithub {
                responses: gh_responses,
            };
            let mut client = MapClient { views };
            let superseded = event::supersede_stale(pin, plan, key, &mut gh, &mut client, now)
                .map_err(Self::map_ci_err)?;
            applied += superseded.len().max(1);
        }
        if applied == 0 {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_event_payload",
                "github-events payload lacks executable event fields (pin+plan, target+pr, or supersede_stale)",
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
        self.lock_state()?
            .preflight(&self.manifest, &self.schema, ctx)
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
        let mut st = self.lock_state()?;
        if let Some(dup) = st.guard_ingest(event_env)? {
            return Ok(dup);
        }
        let effects = match self.verify_and_apply(&event_env.payload) {
            Ok(n) => n,
            Err(err) => {
                st.abort_ingest();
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
