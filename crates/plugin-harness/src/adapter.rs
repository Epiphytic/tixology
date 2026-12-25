//! Uniform `HarnessPlugin` adapter covering `agy`, `claude`, `codex`, and
//! `opencode` with stored preflight revision/digest enforcement, idempotent
//! launch tracking, handle retention on failed cleanup, non-short-circuiting
//! shutdown, and zero secret echoing.

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    fmt,
    net::{SocketAddr, TcpStream},
    path::{Path, PathBuf},
};

use serde_json::Value;
use sha2::{Digest, Sha256};
use tixology_config_core::{
    mappings::HarnessMapping,
    model::CentralConfig,
    validate::{
        check_secret_hygiene_args, check_secret_hygiene_string, has_errors, validate_secret_ref,
    },
};
use tixology_plugin_sdk::{
    ConformanceFault, ConformanceHooks, HarnessEventMapping, HarnessPlugin, HealthState,
    HealthStatus, HookBundle, LaunchPlan, PluginConfig, PluginError, PluginErrorKind,
    PluginManifest, PluginPermissions, PreflightCheck, PreflightContext, PreflightReport,
    ProviderEvidence, TixPlugin, TurnLaunchSpec,
    validate::{secret_ref_within_scope, validate_plugin_config},
};
use tixology_turn_runtime::dispatch::load_harness_mapping;

use crate::{
    HarnessKind,
    config::{HarnessResolvedConfig, resolve_harness_config, validate_harness_config_values},
    hooks::render_hook_bundle,
    preflight::{
        run_codex_stdio_rpc, validate_opencode_server_url, verify_agy_installed_hooks,
        verify_agy_readiness_probe, verify_claude_auth_status, verify_codex_worker_hooks_response,
    },
    process::{ProcessRunner, ProcessSpec, SystemProcessRunner},
};

pub trait HarnessBackend {
    fn preflight_probe(
        &self,
        kind: HarnessKind,
        config: &HarnessResolvedConfig,
        ctx: &PreflightContext,
    ) -> Result<Vec<PreflightCheck>, PluginError>;

    fn prepare_launch(
        &mut self,
        kind: HarnessKind,
        delivery_id: &str,
        plan: &LaunchPlan,
    ) -> Result<(), PluginError>;

    fn cleanup_launch(&mut self, kind: HarnessKind, delivery_id: &str) -> Result<(), PluginError>;
}

/// Deterministic mock backend for SDK conformance and unit testing.
#[derive(Debug, Default)]
pub struct MockHarnessBackend {
    pub fail_preflight: bool,
    pub fail_cleanup_ids: BTreeSet<String>,
    pub active_launches: BTreeSet<String>,
    pub cleanup_attempts: Vec<String>,
}

impl HarnessBackend for MockHarnessBackend {
    fn preflight_probe(
        &self,
        kind: HarnessKind,
        _config: &HarnessResolvedConfig,
        _ctx: &PreflightContext,
    ) -> Result<Vec<PreflightCheck>, PluginError> {
        if self.fail_preflight {
            return Err(PluginError::new(
                PluginErrorKind::PreflightFailed,
                "mock_preflight_failed",
                format!("{} mock preflight probe failed", kind.as_str()),
            ));
        }
        Ok(vec![PreflightCheck {
            name: format!("backend.{}", kind.as_str()),
            passed: true,
            message: "mock harness backend ready".to_owned(),
        }])
    }

    fn prepare_launch(
        &mut self,
        _kind: HarnessKind,
        delivery_id: &str,
        _plan: &LaunchPlan,
    ) -> Result<(), PluginError> {
        self.active_launches.insert(delivery_id.to_owned());
        Ok(())
    }

    fn cleanup_launch(&mut self, _kind: HarnessKind, delivery_id: &str) -> Result<(), PluginError> {
        self.cleanup_attempts.push(delivery_id.to_owned());
        if self.fail_cleanup_ids.contains(delivery_id) {
            return Err(PluginError::new(
                PluginErrorKind::Lifecycle,
                "mock_cleanup_failed",
                "mock harness cleanup refused",
            ));
        }
        self.active_launches.remove(delivery_id);
        Ok(())
    }
}

/// Real system backend probing the configured harness executable with
/// `SystemProcessRunner` (process-group deadline + concurrent pipe draining).
pub struct SystemHarnessBackend<R: ProcessRunner = SystemProcessRunner> {
    runner: R,
    active_launches: BTreeSet<String>,
    env: Option<BTreeMap<String, String>>,
    repo_plugin_dir: Option<PathBuf>,
    home_dir: Option<PathBuf>,
    workspace_dir: Option<PathBuf>,
}

impl Default for SystemHarnessBackend<SystemProcessRunner> {
    fn default() -> Self {
        Self::new(SystemProcessRunner::default())
    }
}

impl<R: ProcessRunner> SystemHarnessBackend<R> {
    pub fn new(runner: R) -> Self {
        Self {
            runner,
            active_launches: BTreeSet::new(),
            env: None,
            repo_plugin_dir: None,
            home_dir: None,
            workspace_dir: None,
        }
    }

    pub fn with_probe_context(
        mut self,
        env: Option<BTreeMap<String, String>>,
        repo_plugin_dir: Option<PathBuf>,
        home_dir: Option<PathBuf>,
        workspace_dir: Option<PathBuf>,
    ) -> Self {
        self.env = env;
        self.repo_plugin_dir = repo_plugin_dir;
        self.home_dir = home_dir;
        self.workspace_dir = workspace_dir;
        self
    }

    pub fn runner(&self) -> &R {
        &self.runner
    }
}

fn collect_utf8_env(
    vars: impl IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
) -> BTreeMap<String, String> {
    vars.into_iter()
        .filter_map(|(k, v)| match (k.into_string(), v.into_string()) {
            (Ok(ks), Ok(vs)) => Some((ks, vs)),
            _ => None,
        })
        .collect()
}

impl<R: ProcessRunner> HarnessBackend for SystemHarnessBackend<R> {
    fn preflight_probe(
        &self,
        kind: HarnessKind,
        config: &HarnessResolvedConfig,
        ctx: &PreflightContext,
    ) -> Result<Vec<PreflightCheck>, PluginError> {
        let timeout = std::time::Duration::from_secs(u64::from(config.timeout_seconds.max(1)));
        let env = self
            .env
            .clone()
            .unwrap_or_else(|| collect_utf8_env(std::env::vars_os()));
        match kind {
            HarnessKind::Opencode => {
                if let Some(url) = &config.server_url {
                    let parsed = validate_opencode_server_url(url)?;
                    let pw_ref = config.server_password_ref.as_deref().ok_or_else(|| {
                        PluginError::new(
                            PluginErrorKind::MissingSecretRef,
                            "missing_secret_ref",
                            "opencode server_url requires server_password_ref",
                        )
                    })?;
                    if !ctx.available_secrets.contains(pw_ref) {
                        return Err(PluginError::new(
                            PluginErrorKind::MissingSecretRef,
                            "missing_secret_ref",
                            "opencode server_password_ref is unavailable",
                        ));
                    }
                    let port = parsed.port().ok_or_else(|| {
                        PluginError::new(
                            PluginErrorKind::InvalidConfig,
                            "invalid_server_url",
                            "opencode server_url is missing a port",
                        )
                    })?;
                    let addr = SocketAddr::from(([127, 0, 0, 1], port));
                    TcpStream::connect_timeout(&addr, timeout).map_err(|_| {
                        PluginError::new(
                            PluginErrorKind::PreflightFailed,
                            "opencode_server_unreachable",
                            "opencode loopback server is unreachable",
                        )
                    })?;
                    return Ok(vec![
                        PreflightCheck {
                            name: "opencode.server_url".to_owned(),
                            passed: true,
                            message: "opencode loopback server URL validated".to_owned(),
                        },
                        PreflightCheck {
                            name: "opencode.server_auth_ref".to_owned(),
                            passed: true,
                            message: "opencode server password reference is available".to_owned(),
                        },
                        PreflightCheck {
                            name: "opencode.server_reachable".to_owned(),
                            passed: true,
                            message: "opencode loopback server accepted connection".to_owned(),
                        },
                    ]);
                }
                let spec = ProcessSpec::new(&config.executable, timeout).args(["--version"]);
                let out = self.runner.run(&spec)?;
                if out.exit_code != 0 {
                    return Err(PluginError::new(
                        PluginErrorKind::PreflightFailed,
                        "harness_probe_failed",
                        "opencode executable --version probe failed",
                    ));
                }
                Ok(vec![PreflightCheck {
                    name: "opencode.version".to_owned(),
                    passed: true,
                    message: "opencode executable responded".to_owned(),
                }])
            }
            HarnessKind::Claude => {
                let spec = ProcessSpec::new(&config.executable, timeout).args(["--version"]);
                let out = self.runner.run(&spec)?;
                if out.exit_code != 0 {
                    return Err(PluginError::new(
                        PluginErrorKind::PreflightFailed,
                        "harness_probe_failed",
                        "claude executable --version probe failed",
                    ));
                }
                verify_claude_auth_status(&self.runner, &config.executable, &env, timeout)?;
                Ok(vec![
                    PreflightCheck {
                        name: "claude.version".to_owned(),
                        passed: true,
                        message: "claude executable responded".to_owned(),
                    },
                    PreflightCheck {
                        name: "claude.auth".to_owned(),
                        passed: true,
                        message: "claude authentication status verified".to_owned(),
                    },
                ])
            }
            HarnessKind::Agy => {
                let spec = ProcessSpec::new(&config.executable, timeout).args(["--version"]);
                let out = self.runner.run(&spec)?;
                if out.exit_code != 0 {
                    return Err(PluginError::new(
                        PluginErrorKind::PreflightFailed,
                        "harness_probe_failed",
                        "agy executable --version probe failed",
                    ));
                }
                let mut checks = vec![PreflightCheck {
                    name: "agy.version".to_owned(),
                    passed: true,
                    message: "agy executable responded".to_owned(),
                }];
                if !config.model.is_empty() && config.model != "configured-default" {
                    let agy_probe_timeout = timeout.max(std::time::Duration::from_secs(60));
                    verify_agy_readiness_probe(
                        &self.runner,
                        &config.executable,
                        &config.model,
                        &env,
                        agy_probe_timeout,
                    )?;
                    checks.push(PreflightCheck {
                        name: "agy.readiness".to_owned(),
                        passed: true,
                        message: "agy readiness probe returned READY".to_owned(),
                    });
                }
                if let Some(repo_plugin) = &self.repo_plugin_dir {
                    let home = self
                        .home_dir
                        .clone()
                        .or_else(|| env.get("HOME").map(PathBuf::from))
                        .ok_or_else(|| {
                            PluginError::new(
                                PluginErrorKind::PreflightFailed,
                                "agy_hooks_unavailable",
                                "HOME is required to verify installed Antigravity hooks",
                            )
                        })?;
                    verify_agy_installed_hooks(repo_plugin, &home)?;
                    checks.push(PreflightCheck {
                        name: "agy.hooks".to_owned(),
                        passed: true,
                        message: "agy installed hooks verified".to_owned(),
                    });
                }
                Ok(checks)
            }
            HarnessKind::Codex => {
                let spec = ProcessSpec::new(&config.executable, timeout).args(["--version"]);
                let out = self.runner.run(&spec)?;
                if out.exit_code != 0 {
                    return Err(PluginError::new(
                        PluginErrorKind::PreflightFailed,
                        "harness_probe_failed",
                        "codex executable --version probe failed",
                    ));
                }
                let cwd = self
                    .workspace_dir
                    .clone()
                    .or_else(|| std::env::current_dir().ok())
                    .ok_or_else(|| {
                        PluginError::new(
                            PluginErrorKind::PreflightFailed,
                            "invalid_workspace",
                            "cannot determine workspace directory for Codex hook probe",
                        )
                    })?;
                let argv = vec![
                    config.executable.clone(),
                    "app-server".to_owned(),
                    "--listen".to_owned(),
                    "stdio://".to_owned(),
                ];
                let replies = run_codex_stdio_rpc(
                    &argv,
                    &env,
                    &cwd,
                    timeout,
                    &[(
                        "hooks/list".to_owned(),
                        Some(serde_json::json!({ "cwds": [cwd] })),
                    )],
                )?;
                let response = replies.first().ok_or_else(|| {
                    PluginError::new(
                        PluginErrorKind::PreflightFailed,
                        "codex_hooks_unavailable",
                        "Codex hook probe returned no response",
                    )
                })?;
                if let Some(repo_plugin) = &self.repo_plugin_dir {
                    verify_codex_worker_hooks_response(response, &cwd, repo_plugin, false)?;
                } else {
                    let entries =
                        response
                            .get("data")
                            .and_then(Value::as_array)
                            .ok_or_else(|| {
                                PluginError::new(
                                    PluginErrorKind::PreflightFailed,
                                    "codex_hooks_unavailable",
                                    "Codex hook probe returned invalid hooks/list payload",
                                )
                            })?;
                    let canonical_cwd = std::fs::canonicalize(&cwd).map_err(|_| {
                        PluginError::new(
                            PluginErrorKind::PreflightFailed,
                            "codex_hooks_unavailable",
                            "cannot canonicalize workspace directory for Codex hook probe",
                        )
                    })?;
                    if entries.len() != 1 {
                        return Err(PluginError::new(
                            PluginErrorKind::PreflightFailed,
                            "codex_hooks_unavailable",
                            "Codex hook probe did not return workspace hook state",
                        ));
                    }
                    let entry = &entries[0];
                    let entry_cwd_ok = entry
                        .get("cwd")
                        .and_then(Value::as_str)
                        .and_then(|p| std::fs::canonicalize(p).ok())
                        .is_some_and(|p| p == canonical_cwd);
                    if !entry_cwd_ok
                        || entry
                            .get("errors")
                            .and_then(Value::as_array)
                            .is_none_or(|errs| !errs.is_empty())
                    {
                        return Err(PluginError::new(
                            PluginErrorKind::PreflightFailed,
                            "codex_hooks_unavailable",
                            "Codex hook probe reported workspace hook errors",
                        ));
                    }
                    let hooks = entry
                        .get("hooks")
                        .and_then(Value::as_array)
                        .ok_or_else(|| {
                            PluginError::new(
                                PluginErrorKind::PreflightFailed,
                                "codex_hooks_unavailable",
                                "Codex hook probe returned no hooks list",
                            )
                        })?;
                    let mut worker_hooks = hooks
                        .iter()
                        .filter(|h| {
                            h.get("source").and_then(Value::as_str) == Some("plugin")
                                && h.get("pluginId").and_then(Value::as_str)
                                    == Some("agent-turn@tixology")
                        })
                        .peekable();
                    let has_trusted_worker_hook = worker_hooks.peek().is_some()
                        && worker_hooks.all(|h| {
                            h.get("enabled").and_then(Value::as_bool) == Some(true)
                                && h.get("trustStatus").and_then(Value::as_str) == Some("trusted")
                        });
                    if !has_trusted_worker_hook {
                        return Err(PluginError::new(
                            PluginErrorKind::PreflightFailed,
                            "codex_hooks_unavailable",
                            "Codex hook probe requires all agent-turn@tixology hooks to be trusted and enabled",
                        ));
                    }
                }
                Ok(vec![
                    PreflightCheck {
                        name: "codex.version".to_owned(),
                        passed: true,
                        message: "codex executable responded".to_owned(),
                    },
                    PreflightCheck {
                        name: "codex.hooks".to_owned(),
                        passed: true,
                        message: "codex hooks/list probe succeeded".to_owned(),
                    },
                ])
            }
        }
    }

    fn prepare_launch(
        &mut self,
        _kind: HarnessKind,
        delivery_id: &str,
        _plan: &LaunchPlan,
    ) -> Result<(), PluginError> {
        self.active_launches.insert(delivery_id.to_owned());
        Ok(())
    }

    fn cleanup_launch(&mut self, _kind: HarnessKind, delivery_id: &str) -> Result<(), PluginError> {
        self.active_launches.remove(delivery_id);
        Ok(())
    }
}

#[derive(Clone)]
struct ApprovedState {
    revision: u64,
    config_digest: String,
    config: HarnessResolvedConfig,
    available_secrets: BTreeSet<String>,
    granted_permissions: PluginPermissions,
}

#[derive(Clone)]
struct CachedLaunch {
    spec_fingerprint: String,
    plan: LaunchPlan,
}

struct HarnessState<B: HarnessBackend> {
    backend: B,
    health: HealthState,
    approved: Option<ApprovedState>,
    last_approved: Option<(u64, String)>,
    last_launch: Option<(String, Vec<String>)>,
    pending_fault: ConformanceFault,
    effects: usize,
    launches: BTreeMap<(u64, String), CachedLaunch>,
    active_handles: BTreeSet<String>,
    config_digest: String,
}

pub struct HarnessAdapter<B: HarnessBackend> {
    kind: HarnessKind,
    manifest: PluginManifest,
    mapping: HarnessMapping,
    base_config: HarnessResolvedConfig,
    state: RefCell<HarnessState<B>>,
}

impl<B: HarnessBackend> fmt::Debug for HarnessAdapter<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let st = self.state.borrow();
        f.debug_struct("HarnessAdapter")
            .field("kind", &self.kind)
            .field("health", &st.health)
            .field("effects", &st.effects)
            .field("active_handles", &st.active_handles.len())
            .field("config_digest", &st.config_digest)
            .finish()
    }
}

impl HarnessAdapter<MockHarnessBackend> {
    pub fn with_mock_backend(
        kind: HarnessKind,
        resolved: HarnessResolvedConfig,
    ) -> Result<Self, PluginError> {
        Self::new(kind, resolved, MockHarnessBackend::default(), None)
    }
}

impl HarnessAdapter<SystemHarnessBackend<SystemProcessRunner>> {
    pub fn with_system_backend(
        kind: HarnessKind,
        resolved: HarnessResolvedConfig,
    ) -> Result<Self, PluginError> {
        Self::new(kind, resolved, SystemHarnessBackend::default(), None)
    }
}

impl<B: HarnessBackend> HarnessAdapter<B> {
    pub fn new(
        kind: HarnessKind,
        resolved: HarnessResolvedConfig,
        backend: B,
        schemas_dir: Option<&Path>,
    ) -> Result<Self, PluginError> {
        if resolved.harness_id != kind.as_str() {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "harness_id_mismatch",
                "resolved config harness_id does not match adapter kind",
            ));
        }
        let manifest = crate::manifest(kind);
        let mapping = load_harness_mapping(kind.as_str(), schemas_dir).map_err(|err| {
            PluginError::new(PluginErrorKind::InvalidConfig, err.code, err.message)
        })?;
        let cfg = resolved.to_plugin_config(0, manifest.permissions.clone());
        let diags = validate_plugin_config(&manifest, &cfg);
        if has_errors(&diags) {
            return Err(PluginError::with_diagnostics(
                PluginErrorKind::InvalidConfig,
                "invalid_config",
                "harness plugin configuration failed manifest validation",
                diags,
            ));
        }
        validate_harness_config_values(kind, &cfg.values)?;
        let config_digest = compute_config_digest(&cfg);
        Ok(Self {
            kind,
            manifest,
            mapping,
            base_config: resolved,
            state: RefCell::new(HarnessState {
                backend,
                health: HealthState::Healthy,
                approved: None,
                last_approved: None,
                last_launch: None,
                pending_fault: ConformanceFault::None,
                effects: 0,
                launches: BTreeMap::new(),
                active_handles: BTreeSet::new(),
                config_digest,
            }),
        })
    }

    pub fn from_central_config(
        central: &CentralConfig,
        kind: HarnessKind,
        profile: Option<&str>,
        preset: Option<&str>,
        backend: B,
        schemas_dir: Option<&Path>,
    ) -> Result<Self, PluginError> {
        let resolved =
            resolve_harness_config(central, Some(kind.as_str()), profile, preset, schemas_dir)?;
        Self::new(kind, resolved, backend, schemas_dir)
    }

    pub fn kind(&self) -> HarnessKind {
        self.kind
    }

    pub fn resolved_config(&self) -> &HarnessResolvedConfig {
        &self.base_config
    }

    pub fn with_backend<T>(&self, f: impl FnOnce(&B) -> T) -> T {
        let st = self.state.borrow();
        f(&st.backend)
    }

    pub fn with_backend_mut<T>(&mut self, f: impl FnOnce(&mut B) -> T) -> T {
        let st = self.state.get_mut();
        f(&mut st.backend)
    }

    /// Release one active launch handle; retains the handle if cleanup fails.
    pub fn release_launch(&mut self, delivery_id: &str) -> Result<(), PluginError> {
        let st = self.state.get_mut();
        if !st.active_handles.contains(delivery_id) {
            return Err(PluginError::new(
                PluginErrorKind::NotFound,
                "unknown_launch_handle",
                "launch handle is unknown or already released",
            ));
        }
        st.backend.cleanup_launch(self.kind, delivery_id)?;
        st.active_handles.remove(delivery_id);
        Ok(())
    }

    pub fn provider_evidence(&self, source_commit: &str, outcome: &str) -> ProviderEvidence {
        let st = self.state.borrow();
        let (cfg_digest, cfg) = match st.approved.as_ref() {
            Some(ap) => (ap.config_digest.clone(), ap.config.clone()),
            None => (st.config_digest.clone(), self.base_config.clone()),
        };
        let mut invocation_metadata = BTreeMap::new();
        invocation_metadata.insert("harness".to_owned(), Value::String(cfg.harness_id));
        invocation_metadata.insert("executable".to_owned(), Value::String(cfg.executable));
        let (ev_model, ev_args) = match st.last_launch.as_ref() {
            Some((m, a)) => (m.clone(), a.clone()),
            None => (cfg.model, cfg.args),
        };
        invocation_metadata.insert("model".to_owned(), Value::String(ev_model));
        invocation_metadata.insert("orchestrator".to_owned(), Value::String(cfg.orchestrator));
        invocation_metadata.insert("placement".to_owned(), Value::String(cfg.placement));
        invocation_metadata.insert("count".to_owned(), Value::Number(cfg.count.into()));
        invocation_metadata.insert(
            "args".to_owned(),
            Value::Array(ev_args.into_iter().map(Value::String).collect()),
        );
        if let Some(pin) = cfg.release_pin {
            invocation_metadata.insert("release_pin".to_owned(), Value::String(pin));
        }
        ProviderEvidence {
            plugin_id: self.manifest.id.clone(),
            plugin_kind: self.manifest.kind,
            plugin_version: self.manifest.version.clone(),
            config_digest: cfg_digest,
            source_commit: source_commit.to_owned(),
            invocation_metadata,
            outcome: outcome.to_owned(),
        }
    }

    fn take_fault(st: &mut HarnessState<B>) -> Result<(), PluginError> {
        let fault = std::mem::replace(&mut st.pending_fault, ConformanceFault::None);
        match fault {
            ConformanceFault::None => Ok(()),
            ConformanceFault::DisconnectNext => Err(PluginError::retryable(
                PluginErrorKind::Disconnected,
                "disconnected",
                "harness transport disconnected",
            )),
            ConformanceFault::TimeoutNext => Err(PluginError::retryable(
                PluginErrorKind::Timeout,
                "timeout",
                "harness operation timed out",
            )),
        }
    }

    fn require_approved(st: &HarnessState<B>, revision: u64) -> Result<ApprovedState, PluginError> {
        let approved = st.approved.clone().ok_or_else(|| {
            PluginError::new(
                PluginErrorKind::PreflightFailed,
                "preflight_required",
                "harness plugin requires preflight before lifecycle operations",
            )
        })?;
        if revision != approved.revision {
            return Err(PluginError::new(
                PluginErrorKind::StaleRevision,
                "stale_revision",
                "request revision does not match approved preflight revision",
            ));
        }
        Ok(approved)
    }
}

fn compute_config_digest(config: &PluginConfig) -> String {
    let mut hasher = Sha256::new();
    let values_bytes = serde_json::to_vec(&config.values).unwrap_or_default();
    let refs_bytes = serde_json::to_vec(&config.secret_refs).unwrap_or_default();
    hasher.update(&values_bytes);
    hasher.update(b"\0");
    hasher.update(&refs_bytes);
    hex::encode(hasher.finalize())
}

fn compute_launch_fingerprint(spec: &TurnLaunchSpec) -> String {
    let bytes = serde_json::to_vec(spec).unwrap_or_default();
    hex::encode(Sha256::digest(&bytes))
}

fn is_model_flag(arg: &str) -> bool {
    arg == "--model"
        || arg == "-m"
        || arg.starts_with("--model=")
        || arg.starts_with("-m=")
        || (arg.starts_with("-m") && arg.len() > 2)
}

fn extract_model_flag(args: &[String]) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--model" || a == "-m" {
            return args.get(i + 1).cloned();
        }
        if let Some(val) = a.strip_prefix("--model=").or_else(|| a.strip_prefix("-m=")) {
            return Some(val.to_owned());
        }
        if let Some(val) = a.strip_prefix("-m")
            && !val.is_empty()
        {
            return Some(val.to_owned());
        }
        i += 1;
    }
    None
}

fn build_argv(
    _kind: HarnessKind,
    approved_cfg: &HarnessResolvedConfig,
    spec: &TurnLaunchSpec,
) -> Result<(Vec<String>, String), PluginError> {
    if !spec.args.is_empty() && spec.args != approved_cfg.args {
        return Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "launch_args_mismatch",
            "launch args differ from preflight-approved configuration",
        ));
    }
    let mut argv = approved_cfg.args.clone();
    let model = if spec.model.is_empty() {
        approved_cfg.model.as_str()
    } else {
        spec.model.as_str()
    };
    if model.starts_with('-') {
        return Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_harness_model",
            "harness model must not start with '-'",
        ));
    }
    let split_pos = argv.iter().position(|a| a == "--").unwrap_or(argv.len());
    let has_model_flag = argv[..split_pos].iter().any(|a| is_model_flag(a));
    if has_model_flag {
        let existing_model = extract_model_flag(&argv[..split_pos]);
        if let Some(ref existing) = existing_model
            && !spec.model.is_empty()
            && spec.model != "configured-default"
            && existing != &spec.model
        {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "launch_model_mismatch",
                "launch model differs from model flag in preflight-approved args",
            ));
        }
        return Ok((argv, existing_model.unwrap_or_else(|| model.to_owned())));
    }
    if !model.is_empty() && model != "configured-default" {
        argv.insert(split_pos, model.to_owned());
        argv.insert(split_pos, "--model".to_owned());
    }
    Ok((argv, model.to_owned()))
}

impl<B: HarnessBackend> TixPlugin for HarnessAdapter<B> {
    fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }

    fn validate_config(&self, config: &PluginConfig) -> Result<(), PluginError> {
        let diags = validate_plugin_config(&self.manifest, config);
        if has_errors(&diags) {
            return Err(PluginError::with_diagnostics(
                PluginErrorKind::InvalidConfig,
                "invalid_config",
                "harness plugin configuration failed validation",
                diags,
            ));
        }
        validate_harness_config_values(self.kind, &config.values)
    }

    fn preflight(&self, ctx: &PreflightContext) -> Result<PreflightReport, PluginError> {
        // Clear active approval immediately so a failed preflight never leaves stale approval active,
        // while preserving last_approved as the comparison baseline for launch replay invalidation.
        {
            let mut st = self.state.borrow_mut();
            st.approved = None;
        }

        if ctx.plugin_id != self.manifest.id {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "plugin_id_mismatch",
                "preflight plugin_id does not match harness manifest id",
            ));
        }
        if ctx.config.revision != ctx.expected_revision {
            return Err(PluginError::new(
                PluginErrorKind::StaleRevision,
                "stale_revision",
                "harness configuration revision does not match expected revision",
            ));
        }
        if !self.manifest.platforms.contains(&ctx.platform) {
            return Err(PluginError::new(
                PluginErrorKind::PreflightFailed,
                "unsupported_platform",
                "harness plugin does not support requested platform",
            ));
        }

        let mut perm_cfg = ctx.config.clone();
        perm_cfg.granted_permissions = ctx.granted_permissions.clone();
        let perm_diags = validate_plugin_config(&self.manifest, &perm_cfg);
        if perm_diags.iter().any(|d| d.code == "permission_denied") {
            return Err(PluginError::new(
                PluginErrorKind::PermissionDenied,
                "permission_denied",
                "granted permissions do not satisfy harness plugin requirements",
            ));
        }
        self.validate_config(&perm_cfg)?;

        if let Some(val_pw_ref) = ctx.config.values.get("server_password_ref") {
            let Some(val_pw_str) = val_pw_ref.as_str() else {
                return Err(PluginError::new(
                    PluginErrorKind::InvalidConfig,
                    "invalid_secret_ref",
                    "server_password_ref must be a string",
                ));
            };
            if ctx
                .config
                .secret_refs
                .get("server_password_ref")
                .map(String::as_str)
                != Some(val_pw_str)
            {
                return Err(PluginError::new(
                    PluginErrorKind::InvalidConfig,
                    "secret_ref_mismatch",
                    "values.server_password_ref must match secret_refs.server_password_ref",
                ));
            }
        }

        let mut checks = Vec::new();
        for binding in &self.manifest.config.secret_refs {
            let explicit_ref = ctx
                .config
                .secret_refs
                .get(&binding.config_key)
                .map(String::as_str);
            let candidate = explicit_ref.or(binding.default_ref.as_deref());
            if let Some(ref_str) = candidate {
                if !validate_secret_ref(ref_str) {
                    return Err(PluginError::new(
                        PluginErrorKind::InvalidConfig,
                        "invalid_secret_ref",
                        "harness secret reference is malformed",
                    ));
                }
                if !self
                    .manifest
                    .permissions
                    .secret_scopes
                    .iter()
                    .any(|scope| secret_ref_within_scope(ref_str, scope))
                {
                    return Err(PluginError::new(
                        PluginErrorKind::PermissionDenied,
                        "permission_denied",
                        "harness secret reference is outside declared secret scopes",
                    ));
                }
                if (binding.required || explicit_ref.is_some())
                    && !ctx.available_secrets.contains(ref_str)
                {
                    return Err(PluginError::new(
                        PluginErrorKind::MissingSecretRef,
                        "missing_secret_ref",
                        "required harness secret reference is unavailable",
                    ));
                }
                if ctx.available_secrets.contains(ref_str) {
                    checks.push(PreflightCheck {
                        name: format!("secret_ref.{}", binding.config_key),
                        passed: true,
                        message: "secret reference is available".to_owned(),
                    });
                }
            } else if binding.required {
                return Err(PluginError::new(
                    PluginErrorKind::MissingSecretRef,
                    "missing_secret_ref",
                    "required harness secret reference is missing",
                ));
            }
        }
        // Also enforce availability for every explicitly supplied config.secret_refs entry
        // even when not declared as a required binding in plugin.toml.
        for ref_str in ctx.config.secret_refs.values() {
            if !validate_secret_ref(ref_str) {
                return Err(PluginError::new(
                    PluginErrorKind::InvalidConfig,
                    "invalid_secret_ref",
                    "harness secret reference is malformed",
                ));
            }
            if !self
                .manifest
                .permissions
                .secret_scopes
                .iter()
                .any(|scope| secret_ref_within_scope(ref_str, scope))
            {
                return Err(PluginError::new(
                    PluginErrorKind::PermissionDenied,
                    "permission_denied",
                    "harness secret reference is outside declared secret scopes",
                ));
            }
            if !ctx.available_secrets.contains(ref_str) {
                return Err(PluginError::new(
                    PluginErrorKind::MissingSecretRef,
                    "missing_secret_ref",
                    "explicitly configured harness secret reference is unavailable",
                ));
            }
        }

        let effective_cfg = HarnessResolvedConfig {
            harness_id: self.kind.as_str().to_owned(),
            executable: ctx
                .config
                .values
                .get("executable")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| self.base_config.executable.clone()),
            model: ctx
                .config
                .values
                .get("model")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| self.base_config.model.clone()),
            args: ctx
                .config
                .values
                .get("args")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_else(|| self.base_config.args.clone()),
            count: ctx
                .config
                .values
                .get("count")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(self.base_config.count),
            orchestrator: ctx
                .config
                .values
                .get("orchestrator")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| self.base_config.orchestrator.clone()),
            placement: self.base_config.placement.clone(),
            timeout_seconds: ctx
                .config
                .values
                .get("timeout_seconds")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(self.base_config.timeout_seconds),
            profile: self.base_config.profile.clone(),
            preset: ctx
                .config
                .values
                .get("preset")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .or_else(|| self.base_config.preset.clone()),
            release_pin: ctx
                .config
                .values
                .get("release_pin")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .or_else(|| self.base_config.release_pin.clone()),
            server_url: ctx
                .config
                .values
                .get("server_url")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .or_else(|| self.base_config.server_url.clone()),
            server_password_ref: ctx
                .config
                .secret_refs
                .get("server_password_ref")
                .cloned()
                .or_else(|| self.base_config.server_password_ref.clone())
                .or_else(|| {
                    self.manifest
                        .config
                        .secret_refs
                        .iter()
                        .find(|b| b.config_key == "server_password_ref")
                        .and_then(|b| b.default_ref.clone())
                }),
        };

        let digest = compute_config_digest(&ctx.config);
        let mut st = self.state.borrow_mut();
        let mut backend_checks = st.backend.preflight_probe(self.kind, &effective_cfg, ctx)?;
        checks.append(&mut backend_checks);
        checks.push(PreflightCheck {
            name: "config.valid".to_owned(),
            passed: true,
            message: "harness configuration validated".to_owned(),
        });

        let should_clear = st
            .last_approved
            .as_ref()
            .is_some_and(|(rev, dig)| *rev != ctx.expected_revision || dig != &digest);
        if should_clear {
            st.launches.clear();
            st.last_launch = None;
        }
        st.last_approved = Some((ctx.expected_revision, digest.clone()));
        st.config_digest = digest.clone();
        st.approved = Some(ApprovedState {
            revision: ctx.expected_revision,
            config_digest: digest,
            config: effective_cfg,
            available_secrets: ctx.available_secrets.clone(),
            granted_permissions: ctx.granted_permissions.clone(),
        });
        st.health = HealthState::Healthy;

        Ok(PreflightReport {
            plugin_id: self.manifest.id.clone(),
            ready: true,
            revision: ctx.expected_revision,
            checks,
        })
    }

    fn health(&self) -> HealthStatus {
        let st = self.state.borrow();
        let revision = st.approved.as_ref().map(|a| a.revision).unwrap_or(0);
        HealthStatus {
            state: st.health,
            message: match st.health {
                HealthState::Healthy => "ready".to_owned(),
                HealthState::Degraded => "degraded".to_owned(),
                HealthState::Unhealthy => "unhealthy".to_owned(),
                HealthState::Stopped => "stopped".to_owned(),
            },
            active_handles: st.active_handles.len(),
            revision,
        }
    }

    fn shutdown(&mut self) -> Result<(), PluginError> {
        let st = self.state.get_mut();
        let pending: Vec<String> = st.active_handles.iter().cloned().collect();
        let mut errors = Vec::new();
        for delivery_id in pending {
            match st.backend.cleanup_launch(self.kind, &delivery_id) {
                Ok(()) => {
                    st.active_handles.remove(&delivery_id);
                }
                Err(err) => {
                    errors.push(format!("{delivery_id}: {}", err.code));
                }
            }
        }
        st.pending_fault = ConformanceFault::None;
        st.launches.clear();
        st.last_launch = None;
        st.last_approved = None;
        if let Some(approved) = st.approved.as_mut() {
            approved.available_secrets.clear();
        }
        st.health = HealthState::Stopped;
        if errors.is_empty() {
            Ok(())
        } else {
            Err(PluginError::new(
                PluginErrorKind::Lifecycle,
                "shutdown_incomplete",
                format!(
                    "failed to release {} launch handle(s): {}",
                    errors.len(),
                    errors.join("; ")
                ),
            ))
        }
    }
}

impl<B: HarnessBackend> HarnessPlugin for HarnessAdapter<B> {
    fn event_mapping(&self) -> &HarnessEventMapping {
        &self.mapping
    }

    fn render_hook_config(&self, config: &PluginConfig) -> Result<HookBundle, PluginError> {
        self.validate_config(config)?;
        let st = self.state.borrow();
        if st.health == HealthState::Stopped {
            return Err(PluginError::new(
                PluginErrorKind::Lifecycle,
                "plugin_stopped",
                "harness plugin is stopped",
            ));
        }
        let approved = Self::require_approved(&st, config.revision)?;
        if compute_config_digest(config) != approved.config_digest {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "config_digest_mismatch",
                "hook config differs from preflight-approved configuration digest",
            ));
        }
        render_hook_bundle(self.kind, &self.mapping, config)
    }

    fn launch_command(&self, spec: &TurnLaunchSpec) -> Result<LaunchPlan, PluginError> {
        let mut st = self.state.borrow_mut();
        if st.health == HealthState::Stopped {
            return Err(PluginError::new(
                PluginErrorKind::Lifecycle,
                "plugin_stopped",
                "harness plugin is stopped",
            ));
        }
        let approved = Self::require_approved(&st, spec.revision)?;
        if spec.delivery_id.trim().is_empty() {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_delivery_id",
                "launch delivery_id must not be empty",
            ));
        }
        if spec.workspace_path.trim().is_empty() {
            return Err(PluginError::new(
                PluginErrorKind::InvalidConfig,
                "invalid_workspace_path",
                "launch workspace_path must not be empty",
            ));
        }
        let mut diags = Vec::new();
        check_secret_hygiene_string("launch.role", &spec.role, &mut diags);
        check_secret_hygiene_string("launch.model", &spec.model, &mut diags);
        check_secret_hygiene_args("launch.args", &spec.args, &mut diags);
        if has_errors(&diags) {
            return Err(PluginError::with_diagnostics(
                PluginErrorKind::InvalidConfig,
                "inline_secret_forbidden",
                "launch specification contains forbidden inline secret material",
                diags,
            ));
        }

        let mut env_refs = BTreeMap::new();
        for (env_name, sr) in &spec.env_refs {
            if !validate_secret_ref(sr.as_str()) {
                return Err(PluginError::new(
                    PluginErrorKind::InvalidConfig,
                    "invalid_secret_ref",
                    "launch env secret reference is malformed",
                ));
            }
            let in_manifest = self
                .manifest
                .permissions
                .secret_scopes
                .iter()
                .any(|scope| secret_ref_within_scope(sr.as_str(), scope));
            let in_granted = approved
                .granted_permissions
                .secret_scopes
                .iter()
                .any(|scope| secret_ref_within_scope(sr.as_str(), scope));
            if !in_manifest || !in_granted {
                return Err(PluginError::new(
                    PluginErrorKind::PermissionDenied,
                    "permission_denied",
                    "launch secret reference is outside permitted secret scopes",
                ));
            }
            if !approved.available_secrets.contains(sr.as_str()) {
                return Err(PluginError::new(
                    PluginErrorKind::MissingSecretRef,
                    "missing_secret_ref",
                    "launch secret reference is unavailable",
                ));
            }
            env_refs.insert(env_name.clone(), sr.as_str().to_owned());
        }

        Self::take_fault(&mut st)?;

        let key = (approved.revision, spec.delivery_id.clone());
        let fingerprint = compute_launch_fingerprint(spec);
        if let Some(existing) = st.launches.get(&key) {
            if existing.spec_fingerprint != fingerprint {
                return Err(PluginError::new(
                    PluginErrorKind::InvalidConfig,
                    "launch_idempotency_conflict",
                    "delivery_id was already launched at this revision with different parameters",
                ));
            }
            let mut replayed = existing.plan.clone();
            replayed.replayed = true;
            return Ok(replayed);
        }

        let (args, effective_model) = build_argv(self.kind, &approved.config, spec)?;
        let mut hasher = Sha256::new();
        hasher.update(self.manifest.id.as_bytes());
        hasher.update(b"\0");
        hasher.update(approved.config_digest.as_bytes());
        hasher.update(b"\0");
        hasher.update(fingerprint.as_bytes());
        let digest_sha256 = hex::encode(hasher.finalize());

        let plan = LaunchPlan {
            delivery_id: spec.delivery_id.clone(),
            executable: approved.config.executable.clone(),
            args: args.clone(),
            env_refs,
            replayed: false,
            digest_sha256,
        };
        st.backend
            .prepare_launch(self.kind, &spec.delivery_id, &plan)?;
        st.active_handles.insert(spec.delivery_id.clone());
        st.last_launch = Some((effective_model, args));
        st.launches.insert(
            key,
            CachedLaunch {
                spec_fingerprint: fingerprint,
                plan: plan.clone(),
            },
        );
        st.effects += 1;
        Ok(plan)
    }
}

impl<B: HarnessBackend> ConformanceHooks for HarnessAdapter<B> {
    fn inject_fault(&mut self, fault: ConformanceFault) {
        self.state.get_mut().pending_fault = fault;
    }

    fn effect_count(&self) -> usize {
        self.state.borrow().effects
    }

    fn leaked_resources(&self) -> usize {
        self.state.borrow().active_handles.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    #[test]
    fn collect_utf8_env_skips_non_utf8_without_panicking() {
        let non_utf8_val = OsString::from_vec(vec![0x66, 0x6f, 0x80, 0x6f]);
        let non_utf8_key = OsString::from_vec(vec![0xff, 0xfe]);
        let map = collect_utf8_env([
            (OsString::from("VALID_KEY"), OsString::from("valid_val")),
            (OsString::from("BAD_VAL"), non_utf8_val),
            (non_utf8_key, OsString::from("val")),
        ]);
        assert_eq!(map.len(), 1);
        assert_eq!(map.get("VALID_KEY").map(String::as_str), Some("valid_val"));
    }
}
