//! Conformance and failure-mode tests for the unified `PluginReviewDriverHost`
//! running directly on `tixology_ci_ops::driver::tick`.

use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use tixology_ci_ops::{
    CiOpsError, CiResult, ci_lock,
    driver::{self, HostContext},
    process::{ProcessOutput, now_unix_ms, sha256_hex},
    review::{
        CiServerClient, LocalProcessReviewRunner, MAX_REVIEW_OUTPUT_BYTES, PluginReviewDriverHost,
        PluginReviewDriverParams, ReviewCommandRunner, ReviewConfigOverrides, model_matches_pinned,
        parse_and_validate_review_output, parse_cli_version, render_review_prompt,
        resolve_review_listener_config,
    },
};
use tixology_config_core::model::CentralConfig;
use tixology_identity::{
    evidence::checks::{
        MAX_REVIEW_RECORD_FINDINGS_BYTES, ReviewFindingSeverity, Verdict, verify_review_record,
    },
    public_key,
};
use tixology_plugin_sdk::{
    CloudPlugin, CommandSpec, ExecReceipt, HarnessEventMapping, HarnessPlugin, HealthState,
    HealthStatus, HookBundle, LaunchPlan, PlacementRequest, PlacementSpec, PluginConfig,
    PluginError, PluginKind, PluginManifest, PluginPlatform, PreflightCheck, PreflightContext,
    PreflightReport, SandboxHandle, SandboxPlugin, SandboxSpec, SecretReadiness, SecretRef,
    TixPlugin, TurnLaunchSpec,
};

const AUTHOR_NPUB: &str = "npub1ccz8l9zpa47k6vz9gphftsrumpw80rjt3nhnefat4symjhrsnmjs38mnyd";
const REVIEWER_NPUB: &str = "npub10xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqpkge6d";

fn listener_npub() -> String {
    REVIEWER_NPUB.to_owned()
}

fn reviewer_secret() -> String {
    // Corresponds to REVIEWER_NPUB (`79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798`).
    format!("{:064x}", 1)
}

fn issuer_secret() -> String {
    format!("{:064x}", 2)
}

fn make_manifest(id: &str, kind: PluginKind, version: &str) -> PluginManifest {
    serde_json::from_value(json!({
        "schema_version": 1,
        "id": id,
        "kind": kind,
        "version": version,
        "display_name": id,
        "description": "test plugin",
        "platforms": ["macos", "linux"],
        "capabilities": ["test"],
        "entrypoint": {
            "crate": "test",
            "symbol": "register_test",
            "execution_mode": "in_process"
        },
        "permissions": {
            "filesystem": "workspace_read",
            "network": "none",
            "process_exec": true,
            "env_read": [],
            "secret_scopes": ["secret://clouds/gcp/"]
        },
        "config": {
            "section": format!("plugins.settings.{id}"),
            "required_keys": [],
            "optional_keys": [],
            "secret_refs": [],
            "schema_path": "schema.json"
        },
        "lifecycle": {
            "preflight_timeout_seconds": 10,
            "shutdown_timeout_seconds": 5,
            "supports_replay_idempotency": true,
            "supports_health_check": true
        }
    }))
    .unwrap()
}

struct StubHarness {
    manifest: PluginManifest,
    executable: String,
    mapping: HarnessEventMapping,
    preflight_calls: Cell<usize>,
    launch_calls: Cell<usize>,
}

impl StubHarness {
    fn new(id: &str, version: &str, executable: &str) -> Self {
        let mut raw: Value = serde_json::from_str(include_str!(
            "../../../schemas/harness-mappings/v1/claude.json"
        ))
        .unwrap();
        raw["harness_id"] = json!(id);
        raw["display_name"] = json!(id);
        raw["executable"] = json!(executable);
        let mapping: HarnessEventMapping = serde_json::from_value(raw).unwrap();
        Self {
            manifest: make_manifest(id, PluginKind::Harness, version),
            executable: executable.to_owned(),
            mapping,
            preflight_calls: Cell::new(0),
            launch_calls: Cell::new(0),
        }
    }
}

impl TixPlugin for StubHarness {
    fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }
    fn validate_config(&self, _config: &PluginConfig) -> Result<(), PluginError> {
        Ok(())
    }
    fn preflight(&self, ctx: &PreflightContext) -> Result<PreflightReport, PluginError> {
        self.preflight_calls.set(self.preflight_calls.get() + 1);
        Ok(PreflightReport {
            plugin_id: self.manifest.id.clone(),
            ready: true,
            revision: ctx.expected_revision,
            checks: vec![PreflightCheck {
                name: "stub.ready".into(),
                passed: true,
                message: "ready".into(),
            }],
        })
    }
    fn health(&self) -> HealthStatus {
        HealthStatus {
            state: HealthState::Healthy,
            message: "ok".into(),
            active_handles: 0,
            revision: 1,
        }
    }
    fn shutdown(&mut self) -> Result<(), PluginError> {
        Ok(())
    }
}

impl HarnessPlugin for StubHarness {
    fn event_mapping(&self) -> &HarnessEventMapping {
        &self.mapping
    }
    fn render_hook_config(&self, _config: &PluginConfig) -> Result<HookBundle, PluginError> {
        Ok(HookBundle {
            format: "json".into(),
            files: BTreeMap::new(),
            digest_sha256: "0".repeat(64),
        })
    }
    fn launch_command(&self, spec: &TurnLaunchSpec) -> Result<LaunchPlan, PluginError> {
        self.launch_calls.set(self.launch_calls.get() + 1);
        let mut args = spec.args.clone();
        if !args.iter().any(|a| a == "--model") {
            args.push("--model".into());
            args.push(spec.model.clone());
        }
        Ok(LaunchPlan {
            delivery_id: spec.delivery_id.clone(),
            executable: self.executable.clone(),
            args,
            env_refs: BTreeMap::new(),
            replayed: false,
            digest_sha256: sha256_hex(format!("{}:{:?}", self.executable, spec.args).as_bytes()),
        })
    }
}

struct StubSandbox {
    manifest: PluginManifest,
    prepared: usize,
    execs: usize,
    torndown: usize,
    teardown_by_id_calls: usize,
    fail_teardown: bool,
    fail_teardown_by_id: bool,
}

impl StubSandbox {
    fn new(id: &str) -> Self {
        Self {
            manifest: make_manifest(id, PluginKind::Sandbox, "1.0.0"),
            prepared: 0,
            execs: 0,
            torndown: 0,
            teardown_by_id_calls: 0,
            fail_teardown: false,
            fail_teardown_by_id: false,
        }
    }
}

impl TixPlugin for StubSandbox {
    fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }
    fn validate_config(&self, _config: &PluginConfig) -> Result<(), PluginError> {
        Ok(())
    }
    fn preflight(&self, ctx: &PreflightContext) -> Result<PreflightReport, PluginError> {
        Ok(PreflightReport {
            plugin_id: self.manifest.id.clone(),
            ready: true,
            revision: ctx.expected_revision,
            checks: Vec::new(),
        })
    }
    fn health(&self) -> HealthStatus {
        HealthStatus {
            state: HealthState::Healthy,
            message: "ok".into(),
            active_handles: 0,
            revision: 1,
        }
    }
    fn shutdown(&mut self) -> Result<(), PluginError> {
        Ok(())
    }
}

impl SandboxPlugin for StubSandbox {
    fn prepare(&mut self, spec: &SandboxSpec) -> Result<SandboxHandle, PluginError> {
        self.prepared += 1;
        Ok(SandboxHandle {
            handle_id: format!("sb-handle-{}", self.prepared),
            operation_id: spec.operation_id.clone(),
            plugin_id: self.manifest.id.clone(),
            revision: spec.revision,
            replayed: false,
        })
    }
    fn exec(
        &mut self,
        _handle: &SandboxHandle,
        cmd: &CommandSpec,
    ) -> Result<ExecReceipt, PluginError> {
        self.execs += 1;
        Ok(ExecReceipt {
            command_id: cmd.command_id.clone(),
            exit_code: 0,
            stdout_digest: "a".repeat(64),
            stderr_digest: "b".repeat(64),
            replayed: false,
        })
    }
    fn teardown(&mut self, _handle: &SandboxHandle) -> Result<(), PluginError> {
        self.torndown += 1;
        if self.fail_teardown {
            return Err(PluginError::new(
                tixology_plugin_sdk::PluginErrorKind::Lifecycle,
                "teardown_failed",
                "simulated teardown failure",
            ));
        }
        Ok(())
    }
    fn teardown_by_id(&mut self, _handle_id: &str) -> Result<(), PluginError> {
        self.teardown_by_id_calls += 1;
        if self.fail_teardown_by_id {
            return Err(PluginError::new(
                tixology_plugin_sdk::PluginErrorKind::Lifecycle,
                "teardown_by_id_failed",
                "simulated recovery teardown failure",
            ));
        }
        Ok(())
    }
}

struct StubCloud {
    manifest: PluginManifest,
}

impl StubCloud {
    fn new(id: &str) -> Self {
        Self {
            manifest: make_manifest(id, PluginKind::Cloud, "1.0.0"),
        }
    }
}

impl TixPlugin for StubCloud {
    fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }
    fn validate_config(&self, _config: &PluginConfig) -> Result<(), PluginError> {
        Ok(())
    }
    fn preflight(&self, ctx: &PreflightContext) -> Result<PreflightReport, PluginError> {
        Ok(PreflightReport {
            plugin_id: self.manifest.id.clone(),
            ready: true,
            revision: ctx.expected_revision,
            checks: Vec::new(),
        })
    }
    fn health(&self) -> HealthStatus {
        HealthStatus {
            state: HealthState::Healthy,
            message: "ok".into(),
            active_handles: 0,
            revision: 1,
        }
    }
    fn shutdown(&mut self) -> Result<(), PluginError> {
        Ok(())
    }
}

impl CloudPlugin for StubCloud {
    fn resolve_placement(&self, req: &PlacementRequest) -> Result<PlacementSpec, PluginError> {
        Ok(PlacementSpec {
            request_id: req.request_id.clone(),
            provider_id: "gcp-runner-1".into(),
            placement: req.target_placement.clone(),
            region: "us-central1".into(),
            endpoint: "https://gcp.example/review".into(),
            config_digest: "9".repeat(64),
            replayed: false,
        })
    }
    fn check_secret_refs(&self, refs: &[SecretRef]) -> Result<SecretReadiness, PluginError> {
        Ok(SecretReadiness {
            ready: true,
            present: refs.iter().map(|r| r.as_str().to_owned()).collect(),
            missing: Vec::new(),
        })
    }
}

struct MemoryServer {
    offer: Option<Value>,
    ready_calls: usize,
    claim_calls: usize,
    logs: RefCell<Vec<Value>>,
    receipts: Vec<Value>,
    fail_submit_once: bool,
}

impl MemoryServer {
    fn new(offer: Value) -> Self {
        Self {
            offer: Some(offer),
            ready_calls: 0,
            claim_calls: 0,
            logs: RefCell::new(Vec::new()),
            receipts: Vec::new(),
            fail_submit_once: false,
        }
    }

    fn decoded_logs(&self) -> String {
        let mut out = Vec::new();
        for row in self.logs.borrow().iter() {
            if row["action"] == "append" {
                let bytes = STANDARD.decode(row["data"].as_str().unwrap()).unwrap();
                out.extend_from_slice(&bytes);
            }
        }
        String::from_utf8(out).unwrap()
    }
}

impl CiServerClient for MemoryServer {
    fn ready(&mut self, _listener: &str, _generation: i64) -> CiResult<Value> {
        self.ready_calls += 1;
        Ok(self
            .offer
            .clone()
            .unwrap_or_else(|| json!({ "assignment": null })))
    }
    fn claim(&mut self, signed: &Value) -> CiResult<Value> {
        self.claim_calls += 1;
        Ok(json!({ "assignment": signed["assignment"] }))
    }
    fn update_state(&mut self, _run_id: &str, _generation: i64, _state: &str) -> CiResult<()> {
        Ok(())
    }
    fn post_log(&self, body: &Value) -> CiResult<Value> {
        self.logs.borrow_mut().push(body.clone());
        if body["action"] == "finish" {
            Ok(json!({
                "archive": {
                    "manifest": format!("v1/{}", "a".repeat(64)),
                    "sha256": "a".repeat(64),
                    "complete": true
                },
                "archive_key_version": 1,
                "error_tail": [],
                "truncated": false
            }))
        } else {
            let next = body["position"].as_u64().unwrap_or(0) + 1;
            Ok(json!({ "next_position": next }))
        }
    }
    fn submit_receipt(&mut self, receipt: &Value) -> CiResult<Value> {
        if self.fail_submit_once {
            self.fail_submit_once = false;
            return Err(CiOpsError::retryable(
                "disconnected",
                "simulated submit disconnect",
            ));
        }
        let outcome = {
            let env: Value = serde_json::from_str(receipt["envelope"].as_str().unwrap()).unwrap();
            let payload = STANDARD.decode(env["payload"].as_str().unwrap()).unwrap();
            let stmt: Value = serde_json::from_slice(&payload).unwrap();
            stmt["predicate"]["result_code"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        self.receipts.push(receipt.clone());
        self.offer = None;
        Ok(json!({
            "run_id": receipt["run_id"],
            "outcome": outcome,
        }))
    }
    fn dispatch_status(&self, _ticket: &str, _request_id: &str) -> CiResult<Value> {
        Ok(json!({
            "state": "running",
            "checks": [{
                "run_id": "1".repeat(64),
                "state": "running"
            }]
        }))
    }
}

struct CannedRunner {
    output: ProcessOutput,
    cli_version: String,
    harness_prefix: Option<String>,
    sandbox_calls: Cell<usize>,
    cloud_calls: Cell<usize>,
}

impl CannedRunner {
    fn new(output: ProcessOutput, harness_prefix: Option<&str>, cli_version: &str) -> Self {
        Self {
            output,
            cli_version: cli_version.to_owned(),
            harness_prefix: harness_prefix.map(str::to_owned),
            sandbox_calls: Cell::new(0),
            cloud_calls: Cell::new(0),
        }
    }
}

impl ReviewCommandRunner for CannedRunner {
    fn supports_placement(&self, _placement: &str) -> bool {
        true
    }

    fn probe_version(
        &self,
        _executable: &str,
        _timeout: Duration,
    ) -> CiResult<(Option<String>, String)> {
        Ok((self.harness_prefix.clone(), self.cli_version.clone()))
    }

    fn run(
        &self,
        _plan: &LaunchPlan,
        _workspace: &Path,
        _stdin: &[u8],
        _timeout: Duration,
        _cancelled: &mut dyn FnMut() -> bool,
    ) -> CiResult<ProcessOutput> {
        Ok(self.output.clone())
    }

    fn run_in_sandbox(
        &self,
        _handle: &SandboxHandle,
        _plan: &LaunchPlan,
        _workspace: &Path,
        _stdin: &[u8],
        _timeout: Duration,
        _cancelled: &mut dyn FnMut() -> bool,
    ) -> CiResult<ProcessOutput> {
        self.sandbox_calls.set(self.sandbox_calls.get() + 1);
        Ok(self.output.clone())
    }

    fn run_in_cloud(
        &self,
        _placement: &PlacementSpec,
        _plan: &LaunchPlan,
        _workspace: &Path,
        _stdin: &[u8],
        _timeout: Duration,
        _cancelled: &mut dyn FnMut() -> bool,
    ) -> CiResult<ProcessOutput> {
        self.cloud_calls.set(self.cloud_calls.get() + 1);
        Ok(self.output.clone())
    }
}

fn preflight_ctx(plugin_id: &str, kind: PluginKind, version: &str) -> PreflightContext {
    let m = make_manifest(plugin_id, kind, version);
    let mut secret_refs = BTreeMap::new();
    let mut available_secrets = BTreeSet::new();
    if kind == PluginKind::Cloud {
        secret_refs.insert("secret_ref".into(), "secret://clouds/gcp/default".into());
        available_secrets.insert("secret://clouds/gcp/default".into());
    }
    let config = PluginConfig {
        plugin_id: m.id.clone(),
        revision: 1,
        values: serde_json::Map::new(),
        secret_refs,
        granted_permissions: m.permissions.clone(),
    };
    PreflightContext {
        plugin_id: m.id,
        platform: if cfg!(target_os = "macos") {
            PluginPlatform::Macos
        } else {
            PluginPlatform::Linux
        },
        expected_revision: 1,
        available_secrets,
        granted_permissions: m.permissions,
        config,
    }
}

fn init_git_workspace(ws: &Path) -> (String, String) {
    let run_git = |args: &[&str]| -> String {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(ws)
            .env("GIT_AUTHOR_NAME", "Test Reviewer")
            .env("GIT_AUTHOR_EMAIL", "reviewer@example.invalid")
            .env("GIT_AUTHOR_DATE", "2026-01-01T00:00:00Z")
            .env("GIT_COMMITTER_NAME", "Test Reviewer")
            .env("GIT_COMMITTER_EMAIL", "reviewer@example.invalid")
            .env("GIT_COMMITTER_DATE", "2026-01-01T00:00:00Z")
            .output()
            .expect("git command must run");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    run_git(&["init", "-q"]);
    fs::write(ws.join("lib.rs"), "pub fn ok() {}\n").unwrap();
    run_git(&["add", "lib.rs"]);
    run_git(&["commit", "-q", "-m", "fixture commit"]);
    let head = run_git(&["rev-parse", "HEAD"]);
    let tree = run_git(&["rev-parse", "HEAD^{tree}"]);
    (head, tree)
}

#[allow(clippy::too_many_arguments)]
fn build_offer(
    harness: &str,
    model: &str,
    harness_version: &str,
    head: &str,
    tree: &str,
    diff: &[u8],
    instructions: &str,
    metadata: &Value,
    issued_ms: i64,
) -> (HostContext, Value) {
    let prompt = render_review_prompt(instructions, diff, metadata).unwrap();
    let request = json!({
        "version": 1,
        "state": "ready_for_ci",
        "project": "tixology",
        "ticket": "task-13",
        "revision": 1,
        "repository": "Epiphytic/tixology",
        "head": head,
        "tree": tree,
        "request_id": "req-13",
        "plan_sha256": "d".repeat(64),
        "policy_sha256": "e".repeat(64),
        "checks": [{
            "kind": "pr_review",
            "check_id": "review",
            "version": "1",
            "pr": 13,
            "base": "b".repeat(40),
            "diff_sha256": sha256_hex(diff),
            "author": AUTHOR_NPUB,
            "reviewer": listener_npub(),
            "harness": harness,
            "model": model,
            "harness_version": harness_version,
            "prompt_sha256": sha256_hex(prompt.as_bytes()),
        }]
    });
    let req_sha = ci_lock::digest(&request).unwrap();
    let img = format!("sha256:{}", "3".repeat(64));
    let offer = json!({
        "attempt": 1,
        "request": request,
        "execution_sha256": "f".repeat(64),
        "execution": {
            "approval": "7".repeat(64),
            "devcontainer": {
                "repository": "example/image",
                "commit": "d".repeat(40),
                "version": "1",
                "platform": "fixture",
            },
            "image": img,
            "error_tail_limit": 10,
        },
        "assignment": {
            "listener": "review-slot-1",
            "actor": listener_npub(),
            "audience": "aud",
            "generation": 1,
            "sequence": 1,
            "run": "1".repeat(64),
            "binding": {
                "project": "tixology",
                "policy_sha256": "e".repeat(64),
                "check": "review",
                "platform": "fixture",
                "image": img,
            },
            "request_sha256": req_sha,
            "issued_at": issued_ms,
            "expires_at": issued_ms + 120_000,
        }
    });
    let ctx = HostContext {
        listener: "review-slot-1".into(),
        generation: 1,
        actor: listener_npub(),
        audience: "aud".into(),
        project: "tixology".into(),
        review_enabled: true,
    };
    (ctx, offer)
}

fn private_dir(tmp: &tempfile::TempDir, name: &str) -> PathBuf {
    let p = tmp.path().join(name);
    fs::create_dir_all(&p).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
    p
}

#[test]
fn review_listener_happy_path_swap_deterministic_signing_and_replay() {
    let tmp = tempfile::tempdir().unwrap();
    let state = private_dir(&tmp, "state");
    let ws = private_dir(&tmp, "ws");
    let (head, tree) = init_git_workspace(&ws);
    let diff = b"diff --git a/a.rs b/a.rs\n+pub fn ok() {}\n";
    let instructions = "Review this change carefully.";
    let meta = json!({"pr": 13});
    let now_ms = now_unix_ms();
    let fixed_ts = (now_ms / 1000, now_ms / 1000 + 2);

    // 1. Central config drives claude auto mode locally.
    let mut cfg = CentralConfig::default();
    cfg.listeners.review.harness = "claude".into();
    cfg.listeners.review.mode = "auto".into();
    cfg.listeners.review.placement = "local".into();
    cfg.listeners.review.model = Some("opus".into());
    cfg.listeners.review.args = vec!["--permission-mode".into(), "auto".into(), "-p".into()];
    let resolved = resolve_review_listener_config(&cfg, &ReviewConfigOverrides::default()).unwrap();
    let harness = StubHarness::new("claude", "0.1.0", "claude");
    let (ctx, offer) = build_offer(
        "claude",
        "opus",
        "2.1.0",
        &head,
        &tree,
        diff,
        instructions,
        &meta,
        now_ms - 5_000,
    );
    let mut server = MemoryServer::new(offer.clone());
    let runner = CannedRunner::new(
        ProcessOutput {
            status: 0,
            stdout: serde_json::to_vec(&json!({
                "verdict": "approved",
                "summary": "Clean change with one advisory note",
                "model": "opus",
                "findings": [{
                    "severity": "advisory",
                    "file": "crates/ci-ops/src/review.rs",
                    "line": 10,
                    "message": "Consider adding a doc example"
                }]
            }))
            .unwrap(),
            stderr: b"token=TOP_SECRET_CANARY_999\n".to_vec(),
            timed_out: false,
            cancelled: false,
            truncated: false,
        },
        Some("claude"),
        "2.1.0",
    );
    let host = PluginReviewDriverHost::new(PluginReviewDriverParams {
        ctx,
        resolved,
        harness: &harness,
        harness_preflight_ctx: preflight_ctx("claude", PluginKind::Harness, "0.1.0"),
        cloud: None,
        sandbox: None,
        server: &mut server,
        runner: &runner,
        workspace_path: ws.clone(),
        diff_bytes: diff.to_vec(),
        instructions: instructions.into(),
        prompt_metadata: meta.clone(),
        redaction_literals: vec![b"TOP_SECRET_CANARY_999".to_vec()],
        timeout: Duration::from_secs(5),
        issuer_secret_hex: issuer_secret(),
        remote_issuer: None,
        listener_secret_hex: reviewer_secret(),
        fixed_timestamps: Some(fixed_ts),
    })
    .unwrap();
    let mut host = host;
    let res = driver::tick(&state, &mut host, false).unwrap().unwrap();
    assert_eq!(res["outcome"], "passed");
    assert_eq!(harness.preflight_calls.get(), 1);
    assert_eq!(harness.launch_calls.get(), 1);
    let art1 = host.take_artifacts().unwrap();
    let pubkey = public_key(&reviewer_secret()).unwrap();
    let verified1 = verify_review_record(art1.signed_review_envelope.as_bytes(), &pubkey).unwrap();
    assert_eq!(verified1.record().verdict, Verdict::Approved);
    assert_eq!(verified1.record().invocation.plugin_id, "claude");
    assert_eq!(verified1.record().invocation.plugin_version, "0.1.0");
    assert_eq!(verified1.record().invocation.harness_version, "2.1.0");
    assert_eq!(verified1.record().invocation.source_commit, head);
    assert_eq!(verified1.record().invocation.placement, "local");
    assert_eq!(verified1.record().invocation.mode, "auto");
    // No-op when queue is empty.
    assert!(driver::tick(&state, &mut host, false).unwrap().is_none());
    drop(host);
    let logs = server.decoded_logs();
    assert!(logs.contains("[REDACTED]"));
    assert!(!logs.contains("TOP_SECRET_CANARY_999"));
    assert!(!state.join("attempt.json").exists());

    // Replay deterministic signing: re-running same inputs yields byte-identical envelopes.
    let mut server_dup = MemoryServer::new(offer.clone());
    let resolved_dup =
        resolve_review_listener_config(&cfg, &ReviewConfigOverrides::default()).unwrap();
    let (ctx_dup, _) = build_offer(
        "claude",
        "opus",
        "2.1.0",
        &head,
        &tree,
        diff,
        instructions,
        &meta,
        now_ms - 5_000,
    );
    let mut host_dup = PluginReviewDriverHost::new(PluginReviewDriverParams {
        ctx: ctx_dup,
        resolved: resolved_dup,
        harness: &harness,
        harness_preflight_ctx: preflight_ctx("claude", PluginKind::Harness, "0.1.0"),
        cloud: None,
        sandbox: None,
        server: &mut server_dup,
        runner: &runner,
        workspace_path: ws.clone(),
        diff_bytes: diff.to_vec(),
        instructions: instructions.into(),
        prompt_metadata: meta.clone(),
        redaction_literals: vec![b"TOP_SECRET_CANARY_999".to_vec()],
        timeout: Duration::from_secs(5),
        issuer_secret_hex: issuer_secret(),
        remote_issuer: None,
        listener_secret_hex: reviewer_secret(),
        fixed_timestamps: Some(fixed_ts),
    })
    .unwrap();
    driver::tick(&state, &mut host_dup, false).unwrap().unwrap();
    let art2 = host_dup.take_artifacts().unwrap();
    assert_eq!(art1.signed_review_envelope, art2.signed_review_envelope);
    assert_eq!(art1.receipt_envelope, art2.receipt_envelope);
    assert_eq!(art1.record_sha256, art2.record_sha256);

    // 2. Plugin swappability: switch to agy purely via config + sandbox placement.
    let mut agy_cfg = CentralConfig::default();
    agy_cfg.listeners.review.harness = "agy".into();
    agy_cfg.listeners.review.mode = "auto".into();
    agy_cfg.listeners.review.placement = "devcontainer".into();
    agy_cfg.listeners.review.model = Some("neon".into());
    agy_cfg.listeners.review.args = Vec::new();
    let agy_resolved =
        resolve_review_listener_config(&agy_cfg, &ReviewConfigOverrides::default()).unwrap();
    let agy = StubHarness::new("agy", "0.1.0", "agy");
    let mut sandbox = StubSandbox::new("devcontainer");
    let (agy_ctx, agy_offer) = build_offer(
        "agy",
        "neon",
        "1.6.4",
        &head,
        &tree,
        diff,
        instructions,
        &meta,
        now_ms - 5_000,
    );
    let mut agy_server = MemoryServer::new(agy_offer);
    let agy_runner = CannedRunner::new(
        ProcessOutput {
            status: 0,
            stdout: serde_json::to_vec(&json!({
                "verdict": "changes_requested",
                "summary": "Found one blocking defect",
                "model": "neon",
                "findings": [
                    {
                        "severity": "advisory",
                        "file": "b.rs",
                        "line": 5,
                        "message": "Rename variable"
                    },
                    {
                        "severity": "blocking",
                        "file": "a.rs",
                        "line": 2,
                        "message": "Missing bounds check"
                    }
                ]
            }))
            .unwrap(),
            stderr: Vec::new(),
            timed_out: false,
            cancelled: false,
            truncated: false,
        },
        Some("agy"),
        "1.6.4",
    );
    let mut agy_host = PluginReviewDriverHost::new(PluginReviewDriverParams {
        ctx: agy_ctx,
        resolved: agy_resolved,
        harness: &agy,
        harness_preflight_ctx: preflight_ctx("agy", PluginKind::Harness, "0.1.0"),
        cloud: None,
        sandbox: Some((
            &mut sandbox,
            preflight_ctx("devcontainer", PluginKind::Sandbox, "1.0.0"),
        )),
        server: &mut agy_server,
        runner: &agy_runner,
        workspace_path: ws.clone(),
        diff_bytes: diff.to_vec(),
        instructions: instructions.into(),
        prompt_metadata: meta.clone(),
        redaction_literals: Vec::new(),
        timeout: Duration::from_secs(5),
        issuer_secret_hex: issuer_secret(),
        remote_issuer: None,
        listener_secret_hex: reviewer_secret(),
        fixed_timestamps: Some(fixed_ts),
    })
    .unwrap();
    let agy_res = driver::tick(&state, &mut agy_host, false).unwrap().unwrap();
    assert_eq!(agy_res["outcome"], "failed");
    let agy_art = agy_host.take_artifacts().unwrap();
    assert_eq!(agy_art.review_record.verdict, Verdict::ChangesRequested);
    assert_eq!(agy_art.review_record.invocation.plugin_id, "agy");
    assert_eq!(agy_art.review_record.invocation.plugin_version, "0.1.0");
    assert_eq!(agy_art.review_record.invocation.harness_version, "1.6.4");
    assert_eq!(agy_art.review_record.invocation.placement, "devcontainer");
    assert_eq!(
        agy_art
            .review_record
            .invocation
            .placement_plugin_id
            .as_deref(),
        Some("devcontainer")
    );
    assert_eq!(
        agy_art.review_record.findings[0].severity,
        ReviewFindingSeverity::Blocking
    );
    assert_eq!(
        agy_art.review_record.findings[1].severity,
        ReviewFindingSeverity::Advisory
    );
    // B4: sandbox harness executed exactly once through run_in_sandbox (never sandbox.exec + run_in_sandbox).
    assert_eq!(sandbox.prepared, 1);
    assert_eq!(sandbox.execs, 0);
    assert_eq!(agy_runner.sandbox_calls.get(), 1);
    assert_eq!(sandbox.torndown, 1);

    // 3. Cloud placement (gcp) injects CloudPlugin metadata deterministically.
    let mut gcp_cfg = CentralConfig::default();
    gcp_cfg.listeners.review.harness = "codex".into();
    gcp_cfg.listeners.review.placement = "gcp".into();
    gcp_cfg.listeners.review.model = Some("gpt-5".into());
    let gcp_resolved =
        resolve_review_listener_config(&gcp_cfg, &ReviewConfigOverrides::default()).unwrap();
    let codex = StubHarness::new("codex", "0.1.0", "codex");
    let cloud = StubCloud::new("gcp");
    let (gcp_ctx, gcp_offer) = build_offer(
        "codex",
        "gpt-5",
        "0.50.0",
        &head,
        &tree,
        diff,
        instructions,
        &meta,
        now_ms - 5_000,
    );
    let mut gcp_server = MemoryServer::new(gcp_offer);
    let gcp_runner = CannedRunner::new(
        ProcessOutput {
            status: 0,
            stdout: serde_json::to_vec(&json!({
                "verdict": "approved",
                "summary": "Cloud review passed",
                "model": "gpt-5",
                "findings": []
            }))
            .unwrap(),
            stderr: Vec::new(),
            timed_out: false,
            cancelled: false,
            truncated: false,
        },
        Some("codex"),
        "0.50.0",
    );
    let mut gcp_host = PluginReviewDriverHost::new(PluginReviewDriverParams {
        ctx: gcp_ctx,
        resolved: gcp_resolved,
        harness: &codex,
        harness_preflight_ctx: preflight_ctx("codex", PluginKind::Harness, "0.1.0"),
        cloud: Some((&cloud, preflight_ctx("gcp", PluginKind::Cloud, "1.0.0"))),
        sandbox: None,
        server: &mut gcp_server,
        runner: &gcp_runner,
        workspace_path: ws.clone(),
        diff_bytes: diff.to_vec(),
        instructions: instructions.into(),
        prompt_metadata: meta.clone(),
        redaction_literals: Vec::new(),
        timeout: Duration::from_secs(5),
        issuer_secret_hex: issuer_secret(),
        remote_issuer: None,
        listener_secret_hex: reviewer_secret(),
        fixed_timestamps: Some(fixed_ts),
    })
    .unwrap();
    let gcp_res = driver::tick(&state, &mut gcp_host, false).unwrap().unwrap();
    assert_eq!(gcp_res["outcome"], "passed");
    assert_eq!(gcp_runner.cloud_calls.get(), 1);
    let gcp_art = gcp_host.take_artifacts().unwrap();
    assert_eq!(gcp_art.review_record.invocation.placement, "gcp");
    assert_eq!(
        gcp_art
            .review_record
            .invocation
            .placement_plugin_id
            .as_deref(),
        Some("gcp")
    );
    assert_eq!(
        gcp_art
            .review_record
            .invocation
            .placement_endpoint
            .as_deref(),
        Some("https://gcp.example/review")
    );

    // 4. Crash-recovery replay: submit() disconnect leaves attempt.json; next tick replays receipt without re-running harness.
    let replay_state = private_dir(&tmp, "replay-state");
    let replay_harness = StubHarness::new("claude", "0.1.0", "claude");
    let (r_ctx, r_offer) = build_offer(
        "claude",
        "opus",
        "2.1.0",
        &head,
        &tree,
        diff,
        instructions,
        &meta,
        now_ms - 5_000,
    );
    let mut r_server = MemoryServer::new(r_offer);
    r_server.fail_submit_once = true;
    let r_resolved =
        resolve_review_listener_config(&cfg, &ReviewConfigOverrides::default()).unwrap();
    let mut r_host = PluginReviewDriverHost::new(PluginReviewDriverParams {
        ctx: r_ctx,
        resolved: r_resolved,
        harness: &replay_harness,
        harness_preflight_ctx: preflight_ctx("claude", PluginKind::Harness, "0.1.0"),
        cloud: None,
        sandbox: None,
        server: &mut r_server,
        runner: &runner,
        workspace_path: ws,
        diff_bytes: diff.to_vec(),
        instructions: instructions.into(),
        prompt_metadata: meta,
        redaction_literals: Vec::new(),
        timeout: Duration::from_secs(5),
        issuer_secret_hex: issuer_secret(),
        remote_issuer: None,
        listener_secret_hex: reviewer_secret(),
        fixed_timestamps: Some(fixed_ts),
    })
    .unwrap();
    let err = driver::tick(&replay_state, &mut r_host, false).unwrap_err();
    assert_eq!(err.code, "disconnected");
    assert!(replay_state.join("attempt.json").exists());
    assert_eq!(replay_harness.launch_calls.get(), 1);
    let replayed = driver::tick(&replay_state, &mut r_host, false)
        .unwrap()
        .unwrap();
    assert_eq!(replayed["outcome"], "passed");
    assert_eq!(replay_harness.launch_calls.get(), 1);
    assert!(!replay_state.join("attempt.json").exists());
}

#[test]
fn review_listener_refuses_invalid_config_output_and_kills_timed_out_process_group() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = private_dir(&tmp, "ws");
    let (head, tree) = init_git_workspace(&ws);
    let diff = b"diff --git a/x.rs b/x.rs\n+fn x() {}\n";
    let instructions = "Check x.";
    let meta = json!({});
    let now_ms = now_unix_ms();

    // Disabled listener refuses before ready().
    let mut disabled = CentralConfig::default();
    disabled.listeners.review.enabled = false;
    assert_eq!(
        resolve_review_listener_config(&disabled, &ReviewConfigOverrides::default())
            .unwrap_err()
            .code,
        "review_disabled"
    );

    // Disabled plugin or disallowed placement refuses.
    let mut bad_plugin = CentralConfig::default();
    bad_plugin.listeners.review.harness = "claude".into();
    bad_plugin.plugins.enabled.retain(|p| p != "claude");
    assert_eq!(
        resolve_review_listener_config(&bad_plugin, &ReviewConfigOverrides::default())
            .unwrap_err()
            .code,
        "plugin_disabled"
    );
    let mut bad_place = CentralConfig::default();
    bad_place.placement.allowed = vec!["local".into()];
    bad_place.listeners.review.placement = "gcp".into();
    assert_eq!(
        resolve_review_listener_config(&bad_place, &ReviewConfigOverrides::default())
            .unwrap_err()
            .code,
        "invalid_config"
    );

    // Missing sandbox plugin refuses in preflight() before ready().
    let state_missing = private_dir(&tmp, "missing-sb");
    let mut sb_cfg = CentralConfig::default();
    sb_cfg.listeners.review.harness = "claude".into();
    sb_cfg.listeners.review.placement = "devcontainer".into();
    let sb_resolved =
        resolve_review_listener_config(&sb_cfg, &ReviewConfigOverrides::default()).unwrap();
    let claude = StubHarness::new("claude", "0.1.0", "claude");
    let (ctx, offer) = build_offer(
        "claude",
        "opus",
        "2.1.0",
        &head,
        &tree,
        diff,
        instructions,
        &meta,
        now_ms - 5_000,
    );
    let mut srv = MemoryServer::new(offer.clone());
    let runner = CannedRunner::new(
        ProcessOutput {
            status: 0,
            stdout: b"{}".to_vec(),
            stderr: Vec::new(),
            timed_out: false,
            cancelled: false,
            truncated: false,
        },
        Some("claude"),
        "2.1.0",
    );
    let mut host = PluginReviewDriverHost::new(PluginReviewDriverParams {
        ctx,
        resolved: sb_resolved,
        harness: &claude,
        harness_preflight_ctx: preflight_ctx("claude", PluginKind::Harness, "0.1.0"),
        cloud: None,
        sandbox: None,
        server: &mut srv,
        runner: &runner,
        workspace_path: ws.clone(),
        diff_bytes: diff.to_vec(),
        instructions: instructions.into(),
        prompt_metadata: meta.clone(),
        redaction_literals: Vec::new(),
        timeout: Duration::from_secs(5),
        issuer_secret_hex: issuer_secret(),
        remote_issuer: None,
        listener_secret_hex: reviewer_secret(),
        fixed_timestamps: None,
    })
    .unwrap();
    assert_eq!(
        driver::tick(&state_missing, &mut host, false)
            .unwrap_err()
            .code,
        "missing_plugin"
    );
    assert_eq!(srv.ready_calls, 0);

    // Mismatched model refuses in qualify() before claim().
    let state_qual = private_dir(&tmp, "bad-qual");
    let mut local_cfg = CentralConfig::default();
    local_cfg.listeners.review.harness = "claude".into();
    local_cfg.listeners.review.placement = "local".into();
    local_cfg.listeners.review.model = Some("opus".into());
    let local_resolved =
        resolve_review_listener_config(&local_cfg, &ReviewConfigOverrides::default()).unwrap();
    let (q_ctx, q_offer) = build_offer(
        "claude",
        "different-model",
        "2.1.0",
        &head,
        &tree,
        diff,
        instructions,
        &meta,
        now_ms - 5_000,
    );
    let mut q_srv = MemoryServer::new(q_offer);
    let mut q_host = PluginReviewDriverHost::new(PluginReviewDriverParams {
        ctx: q_ctx,
        resolved: local_resolved.clone(),
        harness: &claude,
        harness_preflight_ctx: preflight_ctx("claude", PluginKind::Harness, "0.1.0"),
        cloud: None,
        sandbox: None,
        server: &mut q_srv,
        runner: &runner,
        workspace_path: ws.clone(),
        diff_bytes: diff.to_vec(),
        instructions: instructions.into(),
        prompt_metadata: meta.clone(),
        redaction_literals: Vec::new(),
        timeout: Duration::from_secs(5),
        issuer_secret_hex: issuer_secret(),
        remote_issuer: None,
        listener_secret_hex: reviewer_secret(),
        fixed_timestamps: None,
    })
    .unwrap();
    assert_eq!(
        driver::tick(&state_qual, &mut q_host, false)
            .unwrap_err()
            .code,
        "refused"
    );
    assert_eq!(q_srv.claim_calls, 0);

    // Approved with blocking finding or secret canary fails closed without sealing.
    for (bad_stdout, expected_code) in [
        (
            serde_json::to_vec(&json!({
                "verdict": "approved",
                "summary": "should fail",
                "model": "opus",
                "findings": [{
                    "severity": "blocking",
                    "file": "a.rs",
                    "line": 1,
                    "message": "fatal bug"
                }]
            }))
            .unwrap(),
            "refused",
        ),
        (
            serde_json::to_vec(&json!({
                "verdict": "approved",
                "summary": "leaked LEAKED_SECRET_42",
                "model": "opus",
                "findings": []
            }))
            .unwrap(),
            "secret_leak",
        ),
    ] {
        let sdir = private_dir(&tmp, expected_code);
        let (b_ctx, b_offer) = build_offer(
            "claude",
            "opus",
            "2.1.0",
            &head,
            &tree,
            diff,
            instructions,
            &meta,
            now_ms - 5_000,
        );
        let mut b_srv = MemoryServer::new(b_offer);
        let b_runner = CannedRunner::new(
            ProcessOutput {
                status: 0,
                stdout: bad_stdout,
                stderr: Vec::new(),
                timed_out: false,
                cancelled: false,
                truncated: false,
            },
            Some("claude"),
            "2.1.0",
        );
        let mut b_host = PluginReviewDriverHost::new(PluginReviewDriverParams {
            ctx: b_ctx,
            resolved: local_resolved.clone(),
            harness: &claude,
            harness_preflight_ctx: preflight_ctx("claude", PluginKind::Harness, "0.1.0"),
            cloud: None,
            sandbox: None,
            server: &mut b_srv,
            runner: &b_runner,
            workspace_path: ws.clone(),
            diff_bytes: diff.to_vec(),
            instructions: instructions.into(),
            prompt_metadata: meta.clone(),
            redaction_literals: vec![b"LEAKED_SECRET_42".to_vec()],
            timeout: Duration::from_secs(5),
            issuer_secret_hex: issuer_secret(),
            remote_issuer: None,
            listener_secret_hex: reviewer_secret(),
            fixed_timestamps: None,
        })
        .unwrap();
        let err = driver::tick(&sdir, &mut b_host, false).unwrap_err();
        assert_eq!(err.code, expected_code);
        assert!(b_srv.receipts.is_empty());
    }

    // Runaway subprocess with pipe-holding grandchild hits process-group deadline and yields timeout/execution_failure.
    let pid_file = tmp.path().join("hang-child.pid");
    let hang_script = tmp.path().join("hang-reviewer.sh");
    fs::write(
        &hang_script,
        format!(
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"claude 2.1.0\"; exit 0; fi\n(sleep 30) &\necho $! > '{}'\nwait\n",
            pid_file.to_string_lossy()
        ),
    )
    .unwrap();
    fs::set_permissions(&hang_script, fs::Permissions::from_mode(0o755)).unwrap();
    let hang_harness = StubHarness::new("claude", "0.1.0", &hang_script.to_string_lossy());
    let hang_state = private_dir(&tmp, "hang-state");
    let (h_ctx, h_offer) = build_offer(
        "claude",
        "opus",
        "2.1.0",
        &head,
        &tree,
        diff,
        instructions,
        &meta,
        now_ms - 5_000,
    );
    let mut h_srv = MemoryServer::new(h_offer);
    let mut h_host = PluginReviewDriverHost::new(PluginReviewDriverParams {
        ctx: h_ctx,
        resolved: local_resolved,
        harness: &hang_harness,
        harness_preflight_ctx: preflight_ctx("claude", PluginKind::Harness, "0.1.0"),
        cloud: None,
        sandbox: None,
        server: &mut h_srv,
        runner: &LocalProcessReviewRunner,
        workspace_path: ws,
        diff_bytes: diff.to_vec(),
        instructions: instructions.into(),
        prompt_metadata: meta,
        redaction_literals: Vec::new(),
        timeout: Duration::from_millis(300),
        issuer_secret_hex: issuer_secret(),
        remote_issuer: None,
        listener_secret_hex: reviewer_secret(),
        fixed_timestamps: None,
    })
    .unwrap();
    let started = Instant::now();
    let h_res = driver::tick(&hang_state, &mut h_host, false)
        .unwrap()
        .unwrap();
    assert!(started.elapsed() < Duration::from_secs(4));
    assert_eq!(h_res["outcome"], "timeout");
    let h_art = h_host.take_artifacts().unwrap();
    assert_eq!(h_art.review_record.verdict, Verdict::ExecutionFailure);
    let gc_pid: i32 = fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let mut alive = true;
    for _ in 0..20 {
        if is_process_dead_or_zombie(gc_pid) {
            alive = false;
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(!alive, "grandchild pid {gc_pid} leaked after timeout");

    // LocalProcessReviewRunner fails closed on non-local sandbox and cloud placements.
    let dummy_plan = LaunchPlan {
        delivery_id: "d1".into(),
        executable: "echo".into(),
        args: Vec::new(),
        env_refs: BTreeMap::new(),
        replayed: false,
        digest_sha256: "0".repeat(64),
    };
    let dummy_handle = SandboxHandle {
        handle_id: "h1".into(),
        operation_id: "op1".into(),
        plugin_id: "devcontainer".into(),
        revision: 1,
        replayed: false,
    };
    let dummy_place = PlacementSpec {
        request_id: "r1".into(),
        provider_id: "gcp-1".into(),
        placement: "gcp".into(),
        region: "us-central1".into(),
        endpoint: "https://gcp.example".into(),
        config_digest: "0".repeat(64),
        replayed: false,
    };
    let mut never = || false;
    assert_eq!(
        LocalProcessReviewRunner
            .run_in_sandbox(
                &dummy_handle,
                &dummy_plan,
                tmp.path(),
                b"",
                Duration::from_secs(1),
                &mut never,
            )
            .unwrap_err()
            .code,
        "unsupported"
    );
    assert_eq!(
        LocalProcessReviewRunner
            .run_in_cloud(
                &dummy_place,
                &dummy_plan,
                tmp.path(),
                b"",
                Duration::from_secs(1),
                &mut never,
            )
            .unwrap_err()
            .code,
        "unsupported"
    );

    // Invalid finding.code characters must be rejected.
    let bad_code = serde_json::to_vec(&json!({
        "verdict": "changes_requested",
        "summary": "bad code",
        "findings": [{
            "severity": "blocking",
            "file": "a.rs",
            "line": 1,
            "code": "bad code with spaces!",
            "message": "desc"
        }]
    }))
    .unwrap();
    assert_eq!(
        parse_and_validate_review_output(&bad_code, &[])
            .unwrap_err()
            .code,
        "refused"
    );
}

#[test]
fn review_listener_v2_regressions_cover_b1_to_b9_and_n1() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = private_dir(&tmp, "ws");
    let (head, tree) = init_git_workspace(&ws);
    let diff = b"diff --git a/a.rs b/a.rs\n+pub fn ok() {}\n";
    let instructions = "Review strictly.";
    let meta = json!({"pr": 13});
    let now_ms = now_unix_ms();
    let fixed_ts = (now_ms / 1000, now_ms / 1000 + 2);
    let harness = StubHarness::new("claude", "0.1.0", "claude");

    let mut cfg = CentralConfig::default();
    cfg.listeners.review.harness = "claude".into();
    cfg.listeners.review.mode = "auto".into();
    cfg.listeners.review.placement = "local".into();
    cfg.listeners.review.model = Some("opus".into());
    cfg.listeners.review.args = vec!["--permission-mode".into(), "auto".into(), "-p".into()];

    let local_resolved =
        resolve_review_listener_config(&cfg, &ReviewConfigOverrides::default()).unwrap();

    // B1: 20 blocking findings x 300 chars signs & submits cleanly as changes_requested (failed).
    {
        let sdir = private_dir(&tmp, "b1-ok");
        let (ctx, offer) = build_offer(
            "claude",
            "opus",
            "2.1.0",
            &head,
            &tree,
            diff,
            instructions,
            &meta,
            now_ms - 5_000,
        );
        let findings: Vec<Value> = (0..20)
            .map(|i| {
                json!({
                    "severity": "blocking",
                    "file": format!("src/f{i}.rs"),
                    "line": i + 1,
                    "message": "m".repeat(300)
                })
            })
            .collect();
        let runner = CannedRunner::new(
            ProcessOutput {
                status: 0,
                stdout: serde_json::to_vec(&json!({
                    "verdict": "changes_requested",
                    "summary": "20 blocking findings",
                    "model": "opus",
                    "findings": findings
                }))
                .unwrap(),
                stderr: Vec::new(),
                timed_out: false,
                cancelled: false,
                truncated: false,
            },
            Some("claude"),
            "2.1.0",
        );
        let mut srv = MemoryServer::new(offer);
        let mut host = PluginReviewDriverHost::new(PluginReviewDriverParams {
            ctx,
            resolved: local_resolved.clone(),
            harness: &harness,
            harness_preflight_ctx: preflight_ctx("claude", PluginKind::Harness, "0.1.0"),
            cloud: None,
            sandbox: None,
            server: &mut srv,
            runner: &runner,
            workspace_path: ws.clone(),
            diff_bytes: diff.to_vec(),
            instructions: instructions.into(),
            prompt_metadata: meta.clone(),
            redaction_literals: Vec::new(),
            timeout: Duration::from_secs(5),
            issuer_secret_hex: issuer_secret(),
            remote_issuer: None,
            listener_secret_hex: reviewer_secret(),
            fixed_timestamps: Some(fixed_ts),
        })
        .unwrap();
        let res = driver::tick(&sdir, &mut host, false).unwrap().unwrap();
        assert_eq!(res["outcome"], "failed");
        assert_eq!(host.take_artifacts().unwrap().review_record.blocking, 20);
        assert!(!sdir.join("attempt.json").exists());

        // Exceeding MAX_REVIEW_RECORD_FINDINGS_BYTES fails validation cleanly before signing.
        let too_big: Vec<Value> = (0..64)
            .map(|i| {
                json!({
                    "severity": "blocking",
                    "file": format!("crates/ci-ops/src/long_module_name_{i}.rs"),
                    "line": i + 1,
                    "code": "overflow_finding",
                    "message": "m".repeat(512)
                })
            })
            .collect();
        let raw_too_big = serde_json::to_vec(&json!({
            "verdict": "changes_requested",
            "summary": "too big",
            "model": "opus",
            "findings": too_big
        }))
        .unwrap();
        assert!(serde_json::to_vec(&too_big).unwrap().len() > MAX_REVIEW_RECORD_FINDINGS_BYTES);
        assert_eq!(
            parse_and_validate_review_output(&raw_too_big, &[])
                .unwrap_err()
                .code,
            "refused"
        );
    }

    // B2: non-git workspace, wrong HEAD, dirty tree, and missing observed model are refused.
    {
        let non_git = private_dir(&tmp, "b2-nongit");
        let sdir = private_dir(&tmp, "b2-nongit-state");
        let (ctx, offer) = build_offer(
            "claude",
            "opus",
            "2.1.0",
            &head,
            &tree,
            diff,
            instructions,
            &meta,
            now_ms - 5_000,
        );
        let runner = CannedRunner::new(
            ProcessOutput {
                status: 0,
                stdout: b"{}".to_vec(),
                stderr: Vec::new(),
                timed_out: false,
                cancelled: false,
                truncated: false,
            },
            Some("claude"),
            "2.1.0",
        );
        let mut srv = MemoryServer::new(offer);
        let mut host = PluginReviewDriverHost::new(PluginReviewDriverParams {
            ctx,
            resolved: local_resolved.clone(),
            harness: &harness,
            harness_preflight_ctx: preflight_ctx("claude", PluginKind::Harness, "0.1.0"),
            cloud: None,
            sandbox: None,
            server: &mut srv,
            runner: &runner,
            workspace_path: non_git,
            diff_bytes: diff.to_vec(),
            instructions: instructions.into(),
            prompt_metadata: meta.clone(),
            redaction_literals: Vec::new(),
            timeout: Duration::from_secs(5),
            issuer_secret_hex: issuer_secret(),
            remote_issuer: None,
            listener_secret_hex: reviewer_secret(),
            fixed_timestamps: Some(fixed_ts),
        })
        .unwrap();
        assert_eq!(
            driver::tick(&sdir, &mut host, false).unwrap_err().code,
            "refused"
        );
        assert_eq!(srv.claim_calls, 0);

        // Missing observed model fails closed without archiving a signed ReviewRecord.
        let sdir_nomodel = private_dir(&tmp, "b2-nomodel");
        let (ctx2, offer2) = build_offer(
            "claude",
            "opus",
            "2.1.0",
            &head,
            &tree,
            diff,
            instructions,
            &meta,
            now_ms - 5_000,
        );
        let runner_nomodel = CannedRunner::new(
            ProcessOutput {
                status: 0,
                stdout: serde_json::to_vec(&json!({
                    "verdict": "approved",
                    "summary": "No model reported",
                    "findings": []
                }))
                .unwrap(),
                stderr: Vec::new(),
                timed_out: false,
                cancelled: false,
                truncated: false,
            },
            Some("claude"),
            "2.1.0",
        );
        let mut srv2 = MemoryServer::new(offer2);
        let mut host2 = PluginReviewDriverHost::new(PluginReviewDriverParams {
            ctx: ctx2,
            resolved: local_resolved.clone(),
            harness: &harness,
            harness_preflight_ctx: preflight_ctx("claude", PluginKind::Harness, "0.1.0"),
            cloud: None,
            sandbox: None,
            server: &mut srv2,
            runner: &runner_nomodel,
            workspace_path: ws.clone(),
            diff_bytes: diff.to_vec(),
            instructions: instructions.into(),
            prompt_metadata: meta.clone(),
            redaction_literals: Vec::new(),
            timeout: Duration::from_secs(5),
            issuer_secret_hex: issuer_secret(),
            remote_issuer: None,
            listener_secret_hex: reviewer_secret(),
            fixed_timestamps: Some(fixed_ts),
        })
        .unwrap();
        assert_eq!(
            driver::tick(&sdir_nomodel, &mut host2, false)
                .unwrap_err()
                .code,
            "refused"
        );
        assert!(srv2.receipts.is_empty());
        assert!(!srv2.decoded_logs().contains("payloadType"));
        assert_eq!(
            parse_cli_version(b"claude 2.1.0\n").unwrap(),
            (Some("claude".into()), "2.1.0".into())
        );
    }

    // B3: dry-run and manual modes refuse before ready().
    for mode in ["dry-run", "manual"] {
        let mut mcfg = cfg.clone();
        mcfg.listeners.review.mode = mode.into();
        let mres =
            resolve_review_listener_config(&mcfg, &ReviewConfigOverrides::default()).unwrap();
        let sdir = private_dir(&tmp, &format!("b3-{mode}"));
        let (ctx, offer) = build_offer(
            "claude",
            "opus",
            "2.1.0",
            &head,
            &tree,
            diff,
            instructions,
            &meta,
            now_ms - 5_000,
        );
        let runner = CannedRunner::new(
            ProcessOutput {
                status: 0,
                stdout: b"{}".to_vec(),
                stderr: Vec::new(),
                timed_out: false,
                cancelled: false,
                truncated: false,
            },
            Some("claude"),
            "2.1.0",
        );
        let mut srv = MemoryServer::new(offer);
        let mut host = PluginReviewDriverHost::new(PluginReviewDriverParams {
            ctx,
            resolved: mres,
            harness: &harness,
            harness_preflight_ctx: preflight_ctx("claude", PluginKind::Harness, "0.1.0"),
            cloud: None,
            sandbox: None,
            server: &mut srv,
            runner: &runner,
            workspace_path: ws.clone(),
            diff_bytes: diff.to_vec(),
            instructions: instructions.into(),
            prompt_metadata: meta.clone(),
            redaction_literals: Vec::new(),
            timeout: Duration::from_secs(5),
            issuer_secret_hex: issuer_secret(),
            remote_issuer: None,
            listener_secret_hex: reviewer_secret(),
            fixed_timestamps: Some(fixed_ts),
        })
        .unwrap();
        assert_eq!(
            driver::tick(&sdir, &mut host, false).unwrap_err().code,
            "unsupported"
        );
        assert_eq!(srv.ready_calls, 0);
        assert_eq!(srv.claim_calls, 0);
        assert!(srv.receipts.is_empty());
    }

    // B4: LocalProcessReviewRunner with non-local placement refuses before ready() and never starts a container.
    {
        let mut scfg = cfg.clone();
        scfg.listeners.review.placement = "devcontainer".into();
        let sres =
            resolve_review_listener_config(&scfg, &ReviewConfigOverrides::default()).unwrap();
        let sdir = private_dir(&tmp, "b4-localrunner-sb");
        let (ctx, offer) = build_offer(
            "claude",
            "opus",
            "2.1.0",
            &head,
            &tree,
            diff,
            instructions,
            &meta,
            now_ms - 5_000,
        );
        let mut sandbox = StubSandbox::new("devcontainer");
        let mut srv = MemoryServer::new(offer);
        let mut host = PluginReviewDriverHost::new(PluginReviewDriverParams {
            ctx,
            resolved: sres,
            harness: &harness,
            harness_preflight_ctx: preflight_ctx("claude", PluginKind::Harness, "0.1.0"),
            cloud: None,
            sandbox: Some((
                &mut sandbox,
                preflight_ctx("devcontainer", PluginKind::Sandbox, "1.0.0"),
            )),
            server: &mut srv,
            runner: &LocalProcessReviewRunner,
            workspace_path: ws.clone(),
            diff_bytes: diff.to_vec(),
            instructions: instructions.into(),
            prompt_metadata: meta.clone(),
            redaction_literals: Vec::new(),
            timeout: Duration::from_secs(5),
            issuer_secret_hex: issuer_secret(),
            remote_issuer: None,
            listener_secret_hex: reviewer_secret(),
            fixed_timestamps: Some(fixed_ts),
        })
        .unwrap();
        assert_eq!(
            driver::tick(&sdir, &mut host, false).unwrap_err().code,
            "unsupported"
        );
        assert_eq!(srv.ready_calls, 0);
        assert_eq!(srv.claim_calls, 0);
        assert_eq!(sandbox.prepared, 0);
    }

    // B5: recover_guest fails closed without sandbox or on teardown failure, preserving attempt.json guest entry.
    {
        let sdir = private_dir(&tmp, "b5-recovery");
        let (ctx, offer) = build_offer(
            "claude",
            "opus",
            "2.1.0",
            &head,
            &tree,
            diff,
            instructions,
            &meta,
            now_ms - 5_000,
        );
        let guest_entry = json!({
            "assignment": offer["assignment"],
            "phase": "running",
            "request": offer["request"],
            "guest": [offer["assignment"]["run"], offer["assignment"]["binding"]["image"], "dc-abc12345678901234567890"],
        });
        let attempt_path = sdir.join("attempt.json");
        fs::write(&attempt_path, ci_lock::encode(&guest_entry).unwrap()).unwrap();
        fs::set_permissions(&attempt_path, fs::Permissions::from_mode(0o600)).unwrap();

        let runner = CannedRunner::new(
            ProcessOutput {
                status: 0,
                stdout: b"{}".to_vec(),
                stderr: Vec::new(),
                timed_out: false,
                cancelled: false,
                truncated: false,
            },
            Some("claude"),
            "2.1.0",
        );
        let mut srv = MemoryServer::new(offer.clone());
        let mut no_sb_host = PluginReviewDriverHost::new(PluginReviewDriverParams {
            ctx: ctx.clone(),
            resolved: local_resolved.clone(),
            harness: &harness,
            harness_preflight_ctx: preflight_ctx("claude", PluginKind::Harness, "0.1.0"),
            cloud: None,
            sandbox: None,
            server: &mut srv,
            runner: &runner,
            workspace_path: ws.clone(),
            diff_bytes: diff.to_vec(),
            instructions: instructions.into(),
            prompt_metadata: meta.clone(),
            redaction_literals: Vec::new(),
            timeout: Duration::from_secs(5),
            issuer_secret_hex: issuer_secret(),
            remote_issuer: None,
            listener_secret_hex: reviewer_secret(),
            fixed_timestamps: Some(fixed_ts),
        })
        .unwrap();
        assert_eq!(
            driver::tick(&sdir, &mut no_sb_host, false)
                .unwrap_err()
                .code,
            "missing_plugin"
        );
        assert!(attempt_path.exists());

        // Failing teardown_by_id keeps guest journal intact (separate dir avoids parallel fork/flock race).
        let sdir_fail = private_dir(&tmp, "b5-recovery-fail");
        let attempt_fail = sdir_fail.join("attempt.json");
        fs::write(&attempt_fail, ci_lock::encode(&guest_entry).unwrap()).unwrap();
        fs::set_permissions(&attempt_fail, fs::Permissions::from_mode(0o600)).unwrap();
        let mut failing_sb = StubSandbox::new("devcontainer");
        failing_sb.fail_teardown_by_id = true;
        let mut fail_host = PluginReviewDriverHost::new(PluginReviewDriverParams {
            ctx: ctx.clone(),
            resolved: local_resolved.clone(),
            harness: &harness,
            harness_preflight_ctx: preflight_ctx("claude", PluginKind::Harness, "0.1.0"),
            cloud: None,
            sandbox: Some((
                &mut failing_sb,
                preflight_ctx("devcontainer", PluginKind::Sandbox, "1.0.0"),
            )),
            server: &mut srv,
            runner: &runner,
            workspace_path: ws.clone(),
            diff_bytes: diff.to_vec(),
            instructions: instructions.into(),
            prompt_metadata: meta.clone(),
            redaction_literals: Vec::new(),
            timeout: Duration::from_secs(5),
            issuer_secret_hex: issuer_secret(),
            remote_issuer: None,
            listener_secret_hex: reviewer_secret(),
            fixed_timestamps: Some(fixed_ts),
        })
        .unwrap();
        assert_eq!(
            driver::tick(&sdir_fail, &mut fail_host, false)
                .unwrap_err()
                .code,
            "sandbox_teardown_failed"
        );
        assert!(attempt_fail.exists());
        assert_eq!(failing_sb.teardown_by_id_calls, 1);

        // Normal-path teardown failure also propagates and preserves guest in attempt.json.
        let sdir2 = private_dir(&tmp, "b5-normal-td");
        let mut scfg = cfg.clone();
        scfg.listeners.review.placement = "devcontainer".into();
        let sres =
            resolve_review_listener_config(&scfg, &ReviewConfigOverrides::default()).unwrap();
        let mut bad_td_sb = StubSandbox::new("devcontainer");
        bad_td_sb.fail_teardown = true;
        let mut srv2 = MemoryServer::new(offer);
        let mut td_host = PluginReviewDriverHost::new(PluginReviewDriverParams {
            ctx,
            resolved: sres,
            harness: &harness,
            harness_preflight_ctx: preflight_ctx("claude", PluginKind::Harness, "0.1.0"),
            cloud: None,
            sandbox: Some((
                &mut bad_td_sb,
                preflight_ctx("devcontainer", PluginKind::Sandbox, "1.0.0"),
            )),
            server: &mut srv2,
            runner: &runner,
            workspace_path: ws.clone(),
            diff_bytes: diff.to_vec(),
            instructions: instructions.into(),
            prompt_metadata: meta.clone(),
            redaction_literals: Vec::new(),
            timeout: Duration::from_secs(5),
            issuer_secret_hex: issuer_secret(),
            remote_issuer: None,
            listener_secret_hex: reviewer_secret(),
            fixed_timestamps: Some(fixed_ts),
        })
        .unwrap();
        assert_eq!(
            driver::tick(&sdir2, &mut td_host, false).unwrap_err().code,
            "sandbox_teardown_failed"
        );
        let saved: Value =
            ci_lock::parse(&fs::read_to_string(sdir2.join("attempt.json")).unwrap()).unwrap();
        assert!(saved.get("guest").is_some());
    }

    // B7: truncated valid approval JSON is refused.
    {
        let sdir = private_dir(&tmp, "b7-truncated");
        let (ctx, offer) = build_offer(
            "claude",
            "opus",
            "2.1.0",
            &head,
            &tree,
            diff,
            instructions,
            &meta,
            now_ms - 5_000,
        );
        let mut padded = serde_json::to_vec(&json!({
            "verdict": "approved",
            "summary": "looks good",
            "model": "opus",
            "findings": []
        }))
        .unwrap();
        padded.resize(MAX_REVIEW_OUTPUT_BYTES, b' ');
        let runner = CannedRunner::new(
            ProcessOutput {
                status: 0,
                stdout: padded,
                stderr: Vec::new(),
                timed_out: false,
                cancelled: false,
                truncated: true,
            },
            Some("claude"),
            "2.1.0",
        );
        let mut srv = MemoryServer::new(offer);
        let mut host = PluginReviewDriverHost::new(PluginReviewDriverParams {
            ctx,
            resolved: local_resolved.clone(),
            harness: &harness,
            harness_preflight_ctx: preflight_ctx("claude", PluginKind::Harness, "0.1.0"),
            cloud: None,
            sandbox: None,
            server: &mut srv,
            runner: &runner,
            workspace_path: ws.clone(),
            diff_bytes: diff.to_vec(),
            instructions: instructions.into(),
            prompt_metadata: meta.clone(),
            redaction_literals: Vec::new(),
            timeout: Duration::from_secs(5),
            issuer_secret_hex: issuer_secret(),
            remote_issuer: None,
            listener_secret_hex: reviewer_secret(),
            fixed_timestamps: Some(fixed_ts),
        })
        .unwrap();
        assert_eq!(
            driver::tick(&sdir, &mut host, false).unwrap_err().code,
            "refused"
        );
        assert!(srv.receipts.is_empty());
        assert!(!srv.decoded_logs().contains("payloadType"));
    }

    // B8: signing key in summary and canary in invocation.args are both refused before signing.
    for (label, summary, args, lits) in [
        (
            "listener-key",
            format!("key {}", reviewer_secret()),
            vec!["--permission-mode".into(), "auto".into()],
            Vec::new(),
        ),
        (
            "arg-canary",
            "clean".into(),
            vec!["--extra".into(), "ARGS_CANARY_987".into()],
            vec![b"ARGS_CANARY_987".to_vec()],
        ),
    ] {
        let mut bcfg = cfg.clone();
        bcfg.listeners.review.args = args;
        let bres =
            resolve_review_listener_config(&bcfg, &ReviewConfigOverrides::default()).unwrap();
        let sdir = private_dir(&tmp, &format!("b8-{label}"));
        let (ctx, offer) = build_offer(
            "claude",
            "opus",
            "2.1.0",
            &head,
            &tree,
            diff,
            instructions,
            &meta,
            now_ms - 5_000,
        );
        let runner = CannedRunner::new(
            ProcessOutput {
                status: 0,
                stdout: serde_json::to_vec(&json!({
                    "verdict": "approved",
                    "summary": summary,
                    "model": "opus",
                    "findings": []
                }))
                .unwrap(),
                stderr: Vec::new(),
                timed_out: false,
                cancelled: false,
                truncated: false,
            },
            Some("claude"),
            "2.1.0",
        );
        let mut srv = MemoryServer::new(offer);
        let mut host = PluginReviewDriverHost::new(PluginReviewDriverParams {
            ctx,
            resolved: bres,
            harness: &harness,
            harness_preflight_ctx: preflight_ctx("claude", PluginKind::Harness, "0.1.0"),
            cloud: None,
            sandbox: None,
            server: &mut srv,
            runner: &runner,
            workspace_path: ws.clone(),
            diff_bytes: diff.to_vec(),
            instructions: instructions.into(),
            prompt_metadata: meta.clone(),
            redaction_literals: lits,
            timeout: Duration::from_secs(5),
            issuer_secret_hex: issuer_secret(),
            remote_issuer: None,
            listener_secret_hex: reviewer_secret(),
            fixed_timestamps: Some(fixed_ts),
        })
        .unwrap();
        assert_eq!(
            driver::tick(&sdir, &mut host, false).unwrap_err().code,
            "secret_leak",
            "case {label} must fail with secret_leak"
        );
        assert!(srv.receipts.is_empty());
        assert!(!srv.decoded_logs().contains("payloadType"));
    }

    // B9: 600-char CJK summary (1800 UTF-8 bytes) is refused cleanly with no archived signed ReviewRecord.
    {
        let sdir = private_dir(&tmp, "b9-cjk");
        let (ctx, offer) = build_offer(
            "claude",
            "opus",
            "2.1.0",
            &head,
            &tree,
            diff,
            instructions,
            &meta,
            now_ms - 5_000,
        );
        let runner = CannedRunner::new(
            ProcessOutput {
                status: 0,
                stdout: serde_json::to_vec(&json!({
                    "verdict": "approved",
                    "summary": "審".repeat(600),
                    "model": "opus",
                    "findings": []
                }))
                .unwrap(),
                stderr: Vec::new(),
                timed_out: false,
                cancelled: false,
                truncated: false,
            },
            Some("claude"),
            "2.1.0",
        );
        let mut srv = MemoryServer::new(offer);
        let mut host = PluginReviewDriverHost::new(PluginReviewDriverParams {
            ctx,
            resolved: local_resolved.clone(),
            harness: &harness,
            harness_preflight_ctx: preflight_ctx("claude", PluginKind::Harness, "0.1.0"),
            cloud: None,
            sandbox: None,
            server: &mut srv,
            runner: &runner,
            workspace_path: ws.clone(),
            diff_bytes: diff.to_vec(),
            instructions: instructions.into(),
            prompt_metadata: meta.clone(),
            redaction_literals: Vec::new(),
            timeout: Duration::from_secs(5),
            issuer_secret_hex: issuer_secret(),
            remote_issuer: None,
            listener_secret_hex: reviewer_secret(),
            fixed_timestamps: Some(fixed_ts),
        })
        .unwrap();
        assert_eq!(
            driver::tick(&sdir, &mut host, false).unwrap_err().code,
            "refused"
        );
        assert!(srv.receipts.is_empty());
        assert!(!srv.decoded_logs().contains("payloadType"));
    }

    // V2-1..V2-4: Real CLI banners (claude, codex, agy, opencode), alias-vs-reported model IDs, and R2 skip-worktree.
    assert_eq!(
        parse_cli_version(b"2.1.356 (Claude Code)\n").unwrap(),
        (Some("claude".into()), "2.1.356".into())
    );
    assert_eq!(
        parse_cli_version(b"codex-cli 0.180.0\n").unwrap(),
        (Some("codex".into()), "0.180.0".into())
    );
    assert_eq!(
        parse_cli_version(b"1.6.4\n").unwrap(),
        (None, "1.6.4".into())
    );
    assert_eq!(
        parse_cli_version(b"opencode v2.4.6\n").unwrap(),
        (Some("opencode".into()), "v2.4.6".into())
    );
    assert!(model_matches_pinned("opus", "opus"));
    assert!(model_matches_pinned("opus", "claude-opus-5-6"));
    assert!(model_matches_pinned("sonnet", "claude-sonnet-4-6"));
    assert!(!model_matches_pinned("opus", "claude-haiku-4-5"));

    // Verify bare-version agy banner ("1.6.4") and codex-cli banner ("codex-cli 0.180.0") succeed without post-claim failure.
    {
        let agy_harness = StubHarness::new("agy", "0.1.0", "agy");
        let mut agy_cfg = cfg.clone();
        agy_cfg.listeners.review.harness = "agy".into();
        agy_cfg.listeners.review.model = Some("neon".into());
        agy_cfg.listeners.review.args = Vec::new();
        let agy_res =
            resolve_review_listener_config(&agy_cfg, &ReviewConfigOverrides::default()).unwrap();
        let sdir = private_dir(&tmp, "v2-agy-bare");
        let (ctx, offer) = build_offer(
            "agy",
            "neon",
            "1.6.4",
            &head,
            &tree,
            diff,
            instructions,
            &meta,
            now_ms - 5_000,
        );
        let runner = CannedRunner::new(
            ProcessOutput {
                status: 0,
                stdout: serde_json::to_vec(&json!({
                    "verdict": "approved",
                    "summary": "agy bare banner ok",
                    "model": "neon",
                    "findings": []
                }))
                .unwrap(),
                stderr: Vec::new(),
                timed_out: false,
                cancelled: false,
                truncated: false,
            },
            None,
            "1.6.4",
        );
        let mut srv = MemoryServer::new(offer);
        let mut host = PluginReviewDriverHost::new(PluginReviewDriverParams {
            ctx,
            resolved: agy_res,
            harness: &agy_harness,
            harness_preflight_ctx: preflight_ctx("agy", PluginKind::Harness, "0.1.0"),
            cloud: None,
            sandbox: None,
            server: &mut srv,
            runner: &runner,
            workspace_path: ws.clone(),
            diff_bytes: diff.to_vec(),
            instructions: instructions.into(),
            prompt_metadata: meta.clone(),
            redaction_literals: Vec::new(),
            timeout: Duration::from_secs(5),
            issuer_secret_hex: issuer_secret(),
            remote_issuer: None,
            listener_secret_hex: reviewer_secret(),
            fixed_timestamps: Some(fixed_ts),
        })
        .unwrap();
        assert_eq!(
            driver::tick(&sdir, &mut host, false).unwrap().unwrap()["outcome"],
            "passed"
        );
    }

    // Mismatched CLI banner refused in preflight() before ready().
    {
        let sdir = private_dir(&tmp, "v2-banner-mismatch");
        let (ctx, offer) = build_offer(
            "claude",
            "opus",
            "0.180.0",
            &head,
            &tree,
            diff,
            instructions,
            &meta,
            now_ms - 5_000,
        );
        let runner = CannedRunner::new(
            ProcessOutput {
                status: 0,
                stdout: b"{}".to_vec(),
                stderr: Vec::new(),
                timed_out: false,
                cancelled: false,
                truncated: false,
            },
            Some("codex"),
            "0.180.0",
        );
        let mut srv = MemoryServer::new(offer);
        let mut host = PluginReviewDriverHost::new(PluginReviewDriverParams {
            ctx,
            resolved: local_resolved.clone(),
            harness: &harness,
            harness_preflight_ctx: preflight_ctx("claude", PluginKind::Harness, "0.1.0"),
            cloud: None,
            sandbox: None,
            server: &mut srv,
            runner: &runner,
            workspace_path: ws.clone(),
            diff_bytes: diff.to_vec(),
            instructions: instructions.into(),
            prompt_metadata: meta.clone(),
            redaction_literals: Vec::new(),
            timeout: Duration::from_secs(5),
            issuer_secret_hex: issuer_secret(),
            remote_issuer: None,
            listener_secret_hex: reviewer_secret(),
            fixed_timestamps: Some(fixed_ts),
        })
        .unwrap();
        assert_eq!(
            driver::tick(&sdir, &mut host, false).unwrap_err().code,
            "preflight_failed"
        );
        assert_eq!(srv.ready_calls, 0);
    }

    // Claude concrete reported model ID (claude-opus-5-6) satisfies pinned alias opus; haiku is refused.
    {
        let sdir_ok = private_dir(&tmp, "v2-model-alias");
        let (ctx, offer) = build_offer(
            "claude",
            "opus",
            "2.1.356",
            &head,
            &tree,
            diff,
            instructions,
            &meta,
            now_ms - 5_000,
        );
        let runner_ok = CannedRunner::new(
            ProcessOutput {
                status: 0,
                stdout: serde_json::to_vec(&json!({
                    "verdict": "approved",
                    "summary": "Concrete opus ID",
                    "model": "claude-opus-5-6",
                    "findings": []
                }))
                .unwrap(),
                stderr: Vec::new(),
                timed_out: false,
                cancelled: false,
                truncated: false,
            },
            Some("claude"),
            "2.1.356",
        );
        let mut srv_ok = MemoryServer::new(offer.clone());
        let mut host_ok = PluginReviewDriverHost::new(PluginReviewDriverParams {
            ctx: ctx.clone(),
            resolved: local_resolved.clone(),
            harness: &harness,
            harness_preflight_ctx: preflight_ctx("claude", PluginKind::Harness, "0.1.0"),
            cloud: None,
            sandbox: None,
            server: &mut srv_ok,
            runner: &runner_ok,
            workspace_path: ws.clone(),
            diff_bytes: diff.to_vec(),
            instructions: instructions.into(),
            prompt_metadata: meta.clone(),
            redaction_literals: Vec::new(),
            timeout: Duration::from_secs(5),
            issuer_secret_hex: issuer_secret(),
            remote_issuer: None,
            listener_secret_hex: reviewer_secret(),
            fixed_timestamps: Some(fixed_ts),
        })
        .unwrap();
        assert_eq!(
            driver::tick(&sdir_ok, &mut host_ok, false)
                .unwrap()
                .unwrap()["outcome"],
            "passed"
        );
        let art = host_ok.take_artifacts().unwrap();
        assert_eq!(art.review_record.invocation.model, "opus");
        assert_eq!(
            art.review_record.invocation.reported_model.as_deref(),
            Some("claude-opus-5-6")
        );

        // Wrong model family (and uppercased issuer key in model) must fail closed without echoing secret material.
        let sdir_bad = private_dir(&tmp, "v2-model-wrong");
        let upper_issuer = issuer_secret().to_ascii_uppercase();
        let runner_bad = CannedRunner::new(
            ProcessOutput {
                status: 0,
                stdout: serde_json::to_vec(&json!({
                    "verdict": "approved",
                    "summary": "Wrong model",
                    "model": "claude-haiku-4-5",
                    "findings": []
                }))
                .unwrap(),
                stderr: Vec::new(),
                timed_out: false,
                cancelled: false,
                truncated: false,
            },
            Some("claude"),
            "2.1.356",
        );
        let mut srv_bad = MemoryServer::new(offer.clone());
        let mut host_bad = PluginReviewDriverHost::new(PluginReviewDriverParams {
            ctx: ctx.clone(),
            resolved: local_resolved.clone(),
            harness: &harness,
            harness_preflight_ctx: preflight_ctx("claude", PluginKind::Harness, "0.1.0"),
            cloud: None,
            sandbox: None,
            server: &mut srv_bad,
            runner: &runner_bad,
            workspace_path: ws.clone(),
            diff_bytes: diff.to_vec(),
            instructions: instructions.into(),
            prompt_metadata: meta.clone(),
            redaction_literals: Vec::new(),
            timeout: Duration::from_secs(5),
            issuer_secret_hex: issuer_secret(),
            remote_issuer: None,
            listener_secret_hex: reviewer_secret(),
            fixed_timestamps: Some(fixed_ts),
        })
        .unwrap();
        let err_bad = driver::tick(&sdir_bad, &mut host_bad, false).unwrap_err();
        assert_eq!(err_bad.code, "refused");
        assert!(
            !err_bad.message.contains("claude-haiku-4-5"),
            "model mismatch error echoed raw reported model"
        );
        assert!(srv_bad.receipts.is_empty());
        assert!(!srv_bad.decoded_logs().contains("payloadType"));

        // V3-2: uppercased issuer key in model field must never be echoed in error or logs.
        let sdir_key = private_dir(&tmp, "v3-model-key");
        let runner_key = CannedRunner::new(
            ProcessOutput {
                status: 0,
                stdout: serde_json::to_vec(&json!({
                    "verdict": "approved",
                    "summary": "Key in model",
                    "model": upper_issuer,
                    "findings": []
                }))
                .unwrap(),
                stderr: Vec::new(),
                timed_out: false,
                cancelled: false,
                truncated: false,
            },
            Some("claude"),
            "2.1.356",
        );
        let mut srv_key = MemoryServer::new(offer);
        let mut host_key = PluginReviewDriverHost::new(PluginReviewDriverParams {
            ctx,
            resolved: local_resolved.clone(),
            harness: &harness,
            harness_preflight_ctx: preflight_ctx("claude", PluginKind::Harness, "0.1.0"),
            cloud: None,
            sandbox: None,
            server: &mut srv_key,
            runner: &runner_key,
            workspace_path: ws.clone(),
            diff_bytes: diff.to_vec(),
            instructions: instructions.into(),
            prompt_metadata: meta.clone(),
            redaction_literals: Vec::new(),
            timeout: Duration::from_secs(5),
            issuer_secret_hex: issuer_secret(),
            remote_issuer: None,
            listener_secret_hex: reviewer_secret(),
            fixed_timestamps: Some(fixed_ts),
        })
        .unwrap();
        let err_key = driver::tick(&sdir_key, &mut host_key, false).unwrap_err();
        assert_eq!(err_key.code, "secret_leak");
        assert!(
            !err_key.message.contains(&upper_issuer),
            "error echoed uppercased issuer key"
        );
        assert!(
            !srv_key.decoded_logs().contains(&upper_issuer),
            "archived logs echoed uppercased issuer key"
        );
        assert!(srv_key.receipts.is_empty());
    }

    // V3-1: git ls-files -z -v handles large repos (>100 KiB index output) and rejects assume-unchanged.
    {
        let large_ws = private_dir(&tmp, "v3-large-git");
        let run_git = |args: &[&str]| -> String {
            let out = std::process::Command::new("git")
                .args(args)
                .current_dir(&large_ws)
                .env("GIT_AUTHOR_NAME", "Test Reviewer")
                .env("GIT_AUTHOR_EMAIL", "reviewer@example.invalid")
                .env("GIT_AUTHOR_DATE", "2026-01-01T00:00:00Z")
                .env("GIT_COMMITTER_NAME", "Test Reviewer")
                .env("GIT_COMMITTER_EMAIL", "reviewer@example.invalid")
                .env("GIT_COMMITTER_DATE", "2026-01-01T00:00:00Z")
                .output()
                .expect("git must run");
            assert!(out.status.success(), "git {:?} failed", args);
            String::from_utf8(out.stdout).unwrap().trim().to_owned()
        };
        run_git(&["init", "-q"]);
        let long_dir = large_ws.join("very/deeply/nested/repository/directory/path/segment");
        fs::create_dir_all(&long_dir).unwrap();
        for i in 0..1600 {
            fs::write(long_dir.join(format!("module_file_{i:04}.rs")), "").unwrap();
        }
        run_git(&["add", "."]);
        run_git(&["commit", "-q", "-m", "large index"]);
        let lhead = run_git(&["rev-parse", "HEAD"]);
        let ltree = run_git(&["rev-parse", "HEAD^{tree}"]);
        let raw_ls = std::process::Command::new("git")
            .args(["ls-files", "-z", "-v"])
            .current_dir(&large_ws)
            .output()
            .unwrap()
            .stdout;
        assert!(raw_ls.len() > 100_000, "expected >100 KiB ls-files output");
        assert_eq!(
            tixology_ci_ops::review::verify_git_workspace(&large_ws, &lhead, &ltree).unwrap(),
            lhead
        );

        let target = "very/deeply/nested/repository/directory/path/segment/module_file_0000.rs";
        run_git(&["update-index", "--assume-unchanged", target]);
        assert_eq!(
            tixology_ci_ops::review::verify_git_workspace(&large_ws, &lhead, &ltree)
                .unwrap_err()
                .code,
            "refused"
        );
        run_git(&["update-index", "--no-assume-unchanged", target]);
        run_git(&["update-index", "--skip-worktree", target]);
        assert_eq!(
            tixology_ci_ops::review::verify_git_workspace(&large_ws, &lhead, &ltree)
                .unwrap_err()
                .code,
            "refused"
        );
    }

    // R1: record_guest failure combined with fallback teardown failure preserves container ID and both errors.
    {
        use tixology_ci_ops::driver::{Archive, DriverHost};
        let mut scfg = cfg.clone();
        scfg.listeners.review.placement = "devcontainer".into();
        let sres =
            resolve_review_listener_config(&scfg, &ReviewConfigOverrides::default()).unwrap();
        let (ctx, offer) = build_offer(
            "claude",
            "opus",
            "2.1.356",
            &head,
            &tree,
            diff,
            instructions,
            &meta,
            now_ms - 5_000,
        );
        let mut bad_td_sb = StubSandbox::new("devcontainer");
        bad_td_sb.fail_teardown = true;
        let runner = CannedRunner::new(
            ProcessOutput {
                status: 0,
                stdout: b"{}".to_vec(),
                stderr: Vec::new(),
                timed_out: false,
                cancelled: false,
                truncated: false,
            },
            Some("claude"),
            "2.1.356",
        );
        let mut srv = MemoryServer::new(offer.clone());
        let host = PluginReviewDriverHost::new(PluginReviewDriverParams {
            ctx,
            resolved: sres,
            harness: &harness,
            harness_preflight_ctx: preflight_ctx("claude", PluginKind::Harness, "0.1.0"),
            cloud: None,
            sandbox: Some((
                &mut bad_td_sb,
                preflight_ctx("devcontainer", PluginKind::Sandbox, "1.0.0"),
            )),
            server: &mut srv,
            runner: &runner,
            workspace_path: ws.clone(),
            diff_bytes: diff.to_vec(),
            instructions: instructions.into(),
            prompt_metadata: meta.clone(),
            redaction_literals: Vec::new(),
            timeout: Duration::from_secs(5),
            issuer_secret_hex: issuer_secret(),
            remote_issuer: None,
            listener_secret_hex: reviewer_secret(),
            fixed_timestamps: Some(fixed_ts),
        })
        .unwrap();
        host.preflight().unwrap();
        let mut post = |_: &Value| Ok(json!({"next_position": 1}));
        let mut archive = Archive::new(&offer["assignment"], Vec::new(), &mut post).unwrap();
        let mut never = || false;
        let mut fail_record = |_: &str, _: &str, _: &str| {
            Err(CiOpsError::new("io_error", "simulated journal write error"))
        };
        let err = host
            .run_check(
                &offer,
                &offer["assignment"]["binding"],
                &mut archive,
                &mut never,
                &mut fail_record,
            )
            .unwrap_err();
        assert_eq!(err.code, "io_error");
        assert!(
            err.message.contains("sb-handle-1"),
            "missing container ID: {}",
            err.message
        );
        assert!(
            err.message.contains("simulated journal write error"),
            "missing journal error: {}",
            err.message
        );
        assert!(
            err.message.contains("simulated teardown failure"),
            "missing teardown error: {}",
            err.message
        );
    }

    // R2: modified file hidden via skip-worktree index flag is refused before claim().
    {
        let sw_ws = private_dir(&tmp, "r2-skip-worktree");
        let (sw_head, sw_tree) = init_git_workspace(&sw_ws);
        let st = std::process::Command::new("git")
            .args(["update-index", "--skip-worktree", "lib.rs"])
            .current_dir(&sw_ws)
            .status()
            .unwrap();
        assert!(st.success());
        fs::write(sw_ws.join("lib.rs"), "pub fn tampered() {}\n").unwrap();

        let sdir = private_dir(&tmp, "r2-state");
        let (ctx, offer) = build_offer(
            "claude",
            "opus",
            "2.1.356",
            &sw_head,
            &sw_tree,
            diff,
            instructions,
            &meta,
            now_ms - 5_000,
        );
        let runner = CannedRunner::new(
            ProcessOutput {
                status: 0,
                stdout: b"{}".to_vec(),
                stderr: Vec::new(),
                timed_out: false,
                cancelled: false,
                truncated: false,
            },
            Some("claude"),
            "2.1.356",
        );
        let mut srv = MemoryServer::new(offer);
        let mut host = PluginReviewDriverHost::new(PluginReviewDriverParams {
            ctx,
            resolved: local_resolved.clone(),
            harness: &harness,
            harness_preflight_ctx: preflight_ctx("claude", PluginKind::Harness, "0.1.0"),
            cloud: None,
            sandbox: None,
            server: &mut srv,
            runner: &runner,
            workspace_path: sw_ws,
            diff_bytes: diff.to_vec(),
            instructions: instructions.into(),
            prompt_metadata: meta.clone(),
            redaction_literals: Vec::new(),
            timeout: Duration::from_secs(5),
            issuer_secret_hex: issuer_secret(),
            remote_issuer: None,
            listener_secret_hex: reviewer_secret(),
            fixed_timestamps: Some(fixed_ts),
        })
        .unwrap();
        assert_eq!(
            driver::tick(&sdir, &mut host, false).unwrap_err().code,
            "refused"
        );
        assert_eq!(srv.claim_calls, 0);
    }

    // Real installed CLI probe smoke check (skips any binary not installed).
    for (exe, expected_harness) in [
        ("claude", Some("claude")),
        ("codex", Some("codex")),
        ("agy", None),
        ("opencode", Some("opencode")),
    ] {
        match LocalProcessReviewRunner.probe_version(exe, Duration::from_secs(10)) {
            Ok((banner_id, version)) => {
                assert_eq!(
                    banner_id.as_deref(),
                    expected_harness,
                    "unexpected banner harness for {exe}"
                );
                assert!(!version.is_empty(), "empty version for {exe}");
            }
            Err(err) if err.code == "spawn_failed" => {}
            Err(err) => panic!("probe_version({exe}) failed unexpectedly: {err}"),
        }
    }

    // N1: explicit --preset wins as a unit over [listeners.review].model and .args.
    {
        let mut ncfg = cfg.clone();
        ncfg.listeners.review.model = Some("opus".into());
        ncfg.listeners.review.args = vec!["--from-review".into()];
        ncfg.agents.presets.insert(
            "alt".into(),
            tixology_config_core::model::ModelArgPreset {
                harness: "claude".into(),
                model: "sonnet".into(),
                args: vec!["--x".into()],
                description: None,
            },
        );
        let nres = resolve_review_listener_config(
            &ncfg,
            &ReviewConfigOverrides {
                preset: Some("alt".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(nres.model, "sonnet");
        assert_eq!(nres.args, vec!["--x"]);
    }
}

#[test]
fn split_issuer_custody_signs_without_holding_issuer_secret() {
    use tixology_ci_ops::review::{
        AssignmentIssuer, sign_ci_assignment_issuer_only, sign_ci_assignment_listener_only,
    };

    struct MockRemoteIssuer {
        principal: String,
        signer_secret: String,
        forge: bool,
    }
    impl AssignmentIssuer for MockRemoteIssuer {
        fn issuer_principal_hex(&self) -> CiResult<String> {
            Ok(self.principal.clone())
        }
        fn sign_issuer_assignment(&self, assignment: &Value) -> CiResult<Value> {
            let mut signed = sign_ci_assignment_issuer_only(assignment, &self.signer_secret)?;
            if self.forge {
                signed["signature"] = json!("0".repeat(128));
            }
            Ok(signed)
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let ws = private_dir(&tmp, "ws");
    let state = private_dir(&tmp, "state");
    let (head, tree) = init_git_workspace(&ws);
    let diff = b"diff --git a/a b/a\n--- a/a\n+++ b/a\n@@ -1 +1 @@\n-x\n+y\n";
    let instructions = "Review strictly.";
    let meta = json!({ "pr": 42 });
    let now_ms = tixology_ci_ops::process::now_unix_secs() * 1000;
    let fixed_ts = (now_ms / 1000, now_ms / 1000 + 2);
    let mut cfg = CentralConfig::default();
    cfg.listeners.review.model = Some("opus".into());
    cfg.listeners.review.args = vec!["-p".into()];
    let resolved = resolve_review_listener_config(&cfg, &ReviewConfigOverrides::default()).unwrap();
    let harness = StubHarness::new("claude", "0.1.0", "claude");
    let (ctx, offer) = build_offer(
        "claude",
        "opus",
        "2.1.0",
        &head,
        &tree,
        diff,
        instructions,
        &meta,
        now_ms - 5_000,
    );
    let runner = CannedRunner::new(
        ProcessOutput {
            status: 0,
            stdout: serde_json::to_vec(&json!({
                "verdict": "approved",
                "summary": "Split custody verified",
                "model": "opus",
                "findings": []
            }))
            .unwrap(),
            stderr: Vec::new(),
            timed_out: false,
            cancelled: false,
            truncated: false,
        },
        Some("claude"),
        "2.1.0",
    );

    let issuer_pub = public_key(&issuer_secret()).unwrap();
    let reviewer_pub = public_key(&reviewer_secret()).unwrap();

    // Direct helper rejects forged signature and same principal.
    let good_remote = MockRemoteIssuer {
        principal: issuer_pub.clone(),
        signer_secret: issuer_secret(),
        forge: false,
    };
    let ok_issuer_sig = good_remote
        .sign_issuer_assignment(&offer["assignment"])
        .unwrap();
    assert!(
        sign_ci_assignment_listener_only(
            &offer["assignment"],
            ok_issuer_sig.clone(),
            &issuer_pub,
            &reviewer_secret(),
        )
        .is_ok()
    );
    assert!(
        sign_ci_assignment_listener_only(
            &offer["assignment"],
            ok_issuer_sig,
            &reviewer_pub,
            &reviewer_secret(),
        )
        .is_err()
    );
    let forged_remote = MockRemoteIssuer {
        principal: issuer_pub.clone(),
        signer_secret: issuer_secret(),
        forge: true,
    };
    let bad_sig = forged_remote
        .sign_issuer_assignment(&offer["assignment"])
        .unwrap();
    assert!(
        sign_ci_assignment_listener_only(
            &offer["assignment"],
            bad_sig,
            &issuer_pub,
            &reviewer_secret(),
        )
        .is_err()
    );

    // Host rejects BOTH local issuer key and remote issuer.
    let mut srv_both = MemoryServer::new(offer.clone());
    let both_err = PluginReviewDriverHost::new(PluginReviewDriverParams {
        ctx: ctx.clone(),
        resolved: resolved.clone(),
        harness: &harness,
        harness_preflight_ctx: preflight_ctx("claude", PluginKind::Harness, "0.1.0"),
        cloud: None,
        sandbox: None,
        server: &mut srv_both,
        runner: &runner,
        workspace_path: ws.clone(),
        diff_bytes: diff.to_vec(),
        instructions: instructions.into(),
        prompt_metadata: meta.clone(),
        redaction_literals: Vec::new(),
        timeout: Duration::from_secs(5),
        issuer_secret_hex: issuer_secret(),
        remote_issuer: Some(&good_remote),
        listener_secret_hex: reviewer_secret(),
        fixed_timestamps: Some(fixed_ts),
    });
    assert!(both_err.is_err());

    // Host rejects NEITHER local issuer key nor remote issuer.
    let mut srv_none = MemoryServer::new(offer.clone());
    let none_err = PluginReviewDriverHost::new(PluginReviewDriverParams {
        ctx: ctx.clone(),
        resolved: resolved.clone(),
        harness: &harness,
        harness_preflight_ctx: preflight_ctx("claude", PluginKind::Harness, "0.1.0"),
        cloud: None,
        sandbox: None,
        server: &mut srv_none,
        runner: &runner,
        workspace_path: ws.clone(),
        diff_bytes: diff.to_vec(),
        instructions: instructions.into(),
        prompt_metadata: meta.clone(),
        redaction_literals: Vec::new(),
        timeout: Duration::from_secs(5),
        issuer_secret_hex: String::new(),
        remote_issuer: None,
        listener_secret_hex: reviewer_secret(),
        fixed_timestamps: Some(fixed_ts),
    });
    assert!(none_err.is_err());

    // Host succeeds with ZERO issuer_secret_hex when remote_issuer is provided.
    let mut srv_ok = MemoryServer::new(offer);
    let mut host = PluginReviewDriverHost::new(PluginReviewDriverParams {
        ctx,
        resolved,
        harness: &harness,
        harness_preflight_ctx: preflight_ctx("claude", PluginKind::Harness, "0.1.0"),
        cloud: None,
        sandbox: None,
        server: &mut srv_ok,
        runner: &runner,
        workspace_path: ws,
        diff_bytes: diff.to_vec(),
        instructions: instructions.into(),
        prompt_metadata: meta,
        redaction_literals: Vec::new(),
        timeout: Duration::from_secs(5),
        issuer_secret_hex: String::new(),
        remote_issuer: Some(&good_remote),
        listener_secret_hex: reviewer_secret(),
        fixed_timestamps: Some(fixed_ts),
    })
    .unwrap();
    let res = driver::tick(&state, &mut host, false).unwrap().unwrap();
    assert_eq!(res["outcome"], "passed");
    assert_eq!(srv_ok.claim_calls, 1);
}

fn is_process_dead_or_zombie(pid: libc::pid_t) -> bool {
    let rc = unsafe { libc::kill(pid, 0) };
    if rc != 0 {
        return std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
    }
    #[cfg(target_os = "linux")]
    {
        match std::fs::read_to_string(format!("/proc/{pid}/status")) {
            Ok(status) => {
                return status
                    .lines()
                    .find_map(|line| line.strip_prefix("State:"))
                    .map(str::trim_start)
                    .is_some_and(|code| code.starts_with('Z') || code.starts_with('X'));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return true,
            Err(_) => {}
        }
    }
    false
}
