//! Thin CLI subcommands delegating CI driver, event admission, shadow gates,
//! release helpers, workflow conversion, image policy, and bridge plugins to
//! `tixology-ci-ops`.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
    time::Duration,
};

use serde::Deserialize;
use serde_json::{Value, json};
use tixology_ci_ops::{
    BeadsSyncBridge, CiOpsError, CiResult, GithubEventsBridge, QueueWatcherBridge,
    bridges::{
        beads_sync,
        queue_watcher::{self, Rules},
    },
    convert, driver, event, images,
    process::{now_unix_secs, open_private_read, sha256_hex},
    release::{self, SemVer},
    review::{
        CiServerClient, LocalProcessReviewRunner, MAX_REVIEW_DIFF_BYTES,
        MAX_REVIEW_INSTRUCTIONS_BYTES, MAX_REVIEW_METADATA_BYTES, PluginReviewDriverHost,
        PluginReviewDriverParams, ReviewConfigOverrides, resolve_review_listener_config,
    },
    schemas,
};
use tixology_config_core::{CliOverrides, native::load_workspace_config};
use tixology_identity::evidence::checks::{
    ReviewRecord, sign_review_record_deterministic, verify_review_record,
};
use tixology_plugin_harness::{HarnessAdapter, HarnessKind, SystemHarnessBackend};
use tixology_plugin_sdk::{
    BridgeConformanceFixture, BridgeEnvelope, PluginConfig, PluginPlatform, PreflightContext,
    SandboxPlugin, TixPlugin, assert_conformance_passed, run_bridge_conformance,
};
use url::Url;
use zeroize::Zeroizing;

#[derive(clap::Subcommand)]
pub enum CiOpsCommand {
    /// Serial CI listener slot operations
    #[command(subcommand)]
    Driver(DriverCmd),
    /// GitHub PR webhook admission and stale request controls
    #[command(subcommand)]
    Event(EventCmd),
    /// Shadow gate evaluation and reporting
    #[command(subcommand)]
    Shadow(ShadowCmd),
    /// Release version bump, dep-info check, and offline self-checks
    #[command(subcommand)]
    Release(ReleaseCmd),
    /// Frozen GitHub Actions workflow conversion and deterministic verification
    Convert(ConvertArgs),
    /// Container image policy and pin verification
    #[command(subcommand)]
    Images(ImagesCmd),
    /// Unified bridge plugin operations (github-events, beads-sync, queue-watcher)
    #[command(subcommand)]
    Bridge(BridgeCmd),
    /// Unified configurable plugin-backed ticket review listener
    #[command(subcommand)]
    Review(Box<ReviewCmd>),
}

#[derive(clap::Subcommand)]
pub enum ReviewCmd {
    /// Resolve effective review listener configuration from central config and overrides
    Resolve {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        overlay: Option<PathBuf>,
        #[arg(long)]
        no_overlay: bool,
        #[arg(long)]
        harness: Option<String>,
        #[arg(long)]
        mode: Option<String>,
        #[arg(long)]
        placement: Option<String>,
        #[arg(long)]
        model: Option<String>,
        #[arg(long = "arg")]
        args: Vec<String>,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        preset: Option<String>,
    },
    /// Execute one unified review listener tick using injected Layer 3 plugins on driver::tick
    Tick {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        overlay: Option<PathBuf>,
        #[arg(long)]
        no_overlay: bool,
        #[arg(long)]
        listener_config: PathBuf,
        #[arg(long)]
        workspace: PathBuf,
        #[arg(long)]
        diff: PathBuf,
        #[arg(long)]
        instructions: PathBuf,
        #[arg(long)]
        prompt_metadata: Option<PathBuf>,
        #[arg(long)]
        harness: Option<String>,
        #[arg(long)]
        mode: Option<String>,
        #[arg(long)]
        placement: Option<String>,
        #[arg(long)]
        model: Option<String>,
        #[arg(long = "arg")]
        args: Vec<String>,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        preset: Option<String>,
        #[arg(long = "redact-env")]
        redact_envs: Vec<String>,
        #[arg(long, default_value_t = 120)]
        timeout_seconds: u64,
        #[arg(long)]
        shadow_timing: bool,
    },
    /// Deterministically sign a canonical ReviewRecord JSON file with a private 0600 key file
    Sign {
        #[arg(long)]
        record: PathBuf,
        #[arg(long)]
        key_file: PathBuf,
    },
    /// Verify a signed DSSE ReviewRecord envelope against an expected signer pubkey
    Verify {
        #[arg(long)]
        envelope: PathBuf,
        #[arg(long)]
        pubkey: String,
        #[arg(long)]
        expected_record_sha256: Option<String>,
    },
}

#[derive(clap::Subcommand)]
pub enum DriverCmd {
    /// Run one serial CI listener slot tick
    Tick {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        shadow_timing: bool,
    },
}

#[derive(clap::Subcommand)]
pub enum EventCmd {
    /// Validate an approved pin and plan JSON pair and emit its canonical snapshot
    Snapshot {
        #[arg(long)]
        pin: PathBuf,
        #[arg(long)]
        plan: PathBuf,
    },
}

#[derive(clap::Subcommand)]
pub enum ShadowCmd {
    /// Evaluate a shadow gate over a JSON checks array
    EvaluateGate {
        #[arg(long)]
        input: PathBuf,
        #[arg(long, default_value_t = 1.0)]
        min_pass_rate: f64,
    },
}

#[derive(clap::Subcommand)]
pub enum ReleaseCmd {
    /// Compute the next semantic version from Angular commit messages
    Bump {
        #[arg(long)]
        version: String,
        #[arg(long = "message")]
        messages: Vec<String>,
    },
    /// Run offline self-check for release prepare/preview profile
    PrepareSelfCheck {
        #[arg(long, default_value = "prepare")]
        mode: String,
        #[arg(long)]
        phase_release_label: bool,
    },
    /// Run offline self-check for release select/publish profile
    PublishSelfCheck {
        #[arg(long, default_value = "select")]
        mode: String,
    },
    /// Verify a dep-info file against the covered git file list
    VerifyDepInfo {
        #[arg(long)]
        repo_root: PathBuf,
        #[arg(long)]
        dep_file: PathBuf,
        #[arg(long = "input")]
        inputs: Vec<String>,
    },
}

#[derive(clap::Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct ConvertArgs {
    /// Source repository root to convert (defaults to --repo or '.')
    #[arg(value_name = "ROOT")]
    pub root: Option<PathBuf>,
    /// Source repository root (alias for positional ROOT)
    #[arg(long)]
    pub repo: Option<PathBuf>,
    /// Convert only the named workflow file under .github/workflows/ (repeatable)
    #[arg(long = "workflow")]
    pub workflows: Vec<String>,
    /// Separate trusted policy JSON outside the source repository
    #[arg(long)]
    pub policy: Option<PathBuf>,
    /// Output directory outside the source repository
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Verify output directory against an independently approved candidate digest
    #[arg(long)]
    pub verify: Option<String>,
    #[command(subcommand)]
    pub command: Option<ConvertCmd>,
}

#[derive(clap::Subcommand)]
pub enum ConvertCmd {
    /// Generate a read-only deterministic conversion preview for workflows
    Preview {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// Convert only the named workflow file under .github/workflows/ (repeatable)
        #[arg(long = "workflow")]
        workflows: Vec<String>,
        /// Separate trusted policy JSON outside the source repository
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Output directory outside the source repository
        #[arg(long)]
        out: Option<PathBuf>,
        /// Verify output directory against an independently approved candidate digest
        #[arg(long)]
        verify: Option<String>,
    },
}

#[derive(clap::Subcommand)]
pub enum ImagesCmd {
    /// Verify every FROM instruction in a Dockerfile/Containerfile is digest-pinned
    ValidatePins { file: PathBuf },
    /// Print the embedded image-policy.json schema contract
    Policy,
    /// Evaluate whether an admission object triggers on an event JSON object
    EvaluateTrigger {
        #[arg(long)]
        admission: PathBuf,
        #[arg(long)]
        event: PathBuf,
    },
}

#[derive(clap::Subcommand)]
pub enum BridgeCmd {
    /// Run the 8-scenario SDK conformance suite across all 3 built-in bridge plugins
    Conformance,
    /// Compute a beads-sync SHA-256 identity digest
    BeadsDigest {
        #[arg(long)]
        domain: String,
        #[arg(long = "part")]
        parts: Vec<String>,
    },
    /// Run one locked queue-watcher poll reading/writing a private 0600 state file
    QueueWatcherPoll {
        #[arg(long)]
        state: PathBuf,
        #[arg(long = "scope")]
        scope: Vec<String>,
        #[arg(long)]
        rows: PathBuf,
        #[arg(long)]
        accepted: Option<PathBuf>,
        #[arg(long, default_value_t = 1800)]
        seconds: i64,
        #[arg(long, default_value_t = 3)]
        observations: i64,
        #[arg(long, default_value_t = 660)]
        max_gap: i64,
    },
}

fn read_json(path: &PathBuf) -> Result<Value, (u8, String)> {
    let raw =
        fs::read_to_string(path).map_err(|_| (2, "cannot read input JSON file".to_owned()))?;
    serde_json::from_str(&raw).map_err(|_| (2, "invalid input JSON".to_owned()))
}

fn print_json(value: &Value) -> Result<(), (u8, String)> {
    let encoded =
        serde_json::to_string(value).map_err(|_| (1, "JSON serialization failed".to_owned()))?;
    println!("{encoded}");
    Ok(())
}

fn map_err(err: tixology_ci_ops::CiOpsError) -> (u8, String) {
    (err.exit_code(), err.to_string())
}

fn make_conformance_fixture(
    plugin: &impl TixPlugin,
    secret_key: &str,
    secret_ref: &str,
    payload: Value,
) -> BridgeConformanceFixture {
    let manifest = plugin.manifest();
    let mut secret_refs = BTreeMap::new();
    secret_refs.insert(secret_key.to_owned(), secret_ref.to_owned());
    let valid_config = PluginConfig {
        plugin_id: manifest.id.clone(),
        revision: 1,
        values: serde_json::Map::new(),
        secret_refs,
        granted_permissions: manifest.permissions.clone(),
    };
    let mut available_secrets = BTreeSet::new();
    available_secrets.insert(secret_ref.to_owned());
    let payload_bytes = serde_json::to_vec(&payload).unwrap_or_default();
    BridgeConformanceFixture {
        valid_config: valid_config.clone(),
        preflight_context: PreflightContext {
            plugin_id: manifest.id.clone(),
            platform: if cfg!(target_os = "macos") {
                PluginPlatform::Macos
            } else {
                PluginPlatform::Linux
            },
            expected_revision: 1,
            available_secrets,
            granted_permissions: manifest.permissions.clone(),
            config: valid_config,
        },
        envelope: BridgeEnvelope {
            delivery_id: format!("cli-conf-{}", manifest.id),
            revision: 1,
            source: manifest.id.clone(),
            event_type: "delivery".to_owned(),
            sequence: 1,
            payload_digest: sha256_hex(&payload_bytes),
            payload,
        },
        secret_canary: "CLI_CONFORMANCE_CANARY_0001".to_owned(),
    }
}

impl CiOpsCommand {
    pub fn execute(&self) -> Result<(), (u8, String)> {
        match self {
            Self::Driver(DriverCmd::Tick {
                config,
                shadow_timing,
            }) => {
                let cfg = driver::load_host_config(config).map_err(map_err)?;
                let state_dir = cfg.state.clone();
                let mut host = driver::SubprocessDriverHost::new(cfg);
                let result =
                    driver::tick(&state_dir, &mut host, *shadow_timing).map_err(map_err)?;
                print_json(&result.unwrap_or(Value::Null))
            }
            Self::Event(EventCmd::Snapshot { pin, plan }) => {
                let pin_v = read_json(pin)?;
                let plan_v = read_json(plan)?;
                let (_target, ids) =
                    event::validate_approved(&pin_v, &plan_v, now_unix_secs()).map_err(map_err)?;
                let snap = event::build_snapshot(&pin_v, &plan_v).map_err(map_err)?;
                print_json(&json!({ "snapshot": snap, "checks": ids }))
            }
            Self::Shadow(ShadowCmd::EvaluateGate {
                input,
                min_pass_rate,
            }) => {
                let val = read_json(input)?;
                let checks = val
                    .as_array()
                    .ok_or_else(|| (2, "shadow input must be a JSON array".to_owned()))?;
                print_json(&event::evaluate_shadow_gate(checks, *min_pass_rate))
            }
            Self::Release(cmd) => match cmd {
                ReleaseCmd::Bump { version, messages } => {
                    let parsed = release::parse_release_tag(&format!(
                        "v{}",
                        version.trim_start_matches('v')
                    ))
                    .ok_or_else(|| (2, "invalid semantic version".to_owned()))?;
                    let next = release::bump(parsed, messages);
                    print_json(&json!({
                        "previous": format!("v{parsed}"),
                        "next": format!("v{next}"),
                        "major": next.major,
                        "minor": next.minor,
                        "patch": next.patch,
                    }))
                }
                ReleaseCmd::PrepareSelfCheck {
                    mode,
                    phase_release_label,
                } => print_json(
                    &release::prepare_self_check(mode, *phase_release_label).map_err(map_err)?,
                ),
                ReleaseCmd::PublishSelfCheck { mode } => {
                    print_json(&release::publish_self_check(mode).map_err(map_err)?)
                }
                ReleaseCmd::VerifyDepInfo {
                    repo_root,
                    dep_file,
                    inputs,
                } => {
                    let refs: Vec<&str> = inputs.iter().map(String::as_str).collect();
                    release::verify_repo_dep_info(repo_root, dep_file, &refs).map_err(map_err)?;
                    print_json(&json!({ "ok": true }))
                }
            },
            Self::Convert(args) => {
                let (repo_path, workflows, policy, out, verify) = match &args.command {
                    Some(ConvertCmd::Preview {
                        repo,
                        workflows,
                        policy,
                        out,
                        verify,
                    }) => (repo.as_path(), workflows, policy, out, verify),
                    None => {
                        let repo_path = match (&args.root, &args.repo) {
                            (Some(_), Some(_)) => {
                                return Err((
                                    2,
                                    "Conversion refused. Check source or policy path.".to_owned(),
                                ));
                            }
                            (Some(r), None) => r.as_path(),
                            (None, Some(r)) => r.as_path(),
                            (None, None) => Path::new("."),
                        };
                        (
                            repo_path,
                            &args.workflows,
                            &args.policy,
                            &args.out,
                            &args.verify,
                        )
                    }
                };
                let wf_slice = if workflows.is_empty() {
                    None
                } else {
                    Some(workflows.as_slice())
                };
                let opts = convert::ConvertOptions {
                    workflows: wf_slice,
                    policy: policy.as_deref(),
                    out: out.as_deref(),
                    verify: verify.as_deref(),
                };
                let res = convert::convert_workflows_with_validator(repo_path, &opts, |ttl| {
                    tixology_workflow::Package::parse_turtle(ttl)
                        .map(|_| ())
                        .map_err(|_| "invalid generated workflow Turtle".to_owned())
                })
                .map_err(map_err)?;
                print_json(&res)
            }
            Self::Images(cmd) => match cmd {
                ImagesCmd::ValidatePins { file } => {
                    let pins = images::validate_dockerfile_pins(file).map_err(map_err)?;
                    print_json(&json!({ "ok": true, "pins": pins }))
                }
                ImagesCmd::Policy => {
                    print!("{}", schemas::IMAGE_POLICY_JSON);
                    Ok(())
                }
                ImagesCmd::EvaluateTrigger { admission, event } => {
                    let adm = read_json(admission)?;
                    let ev = read_json(event)?;
                    print_json(&images::evaluate_trigger(&adm, &ev))
                }
            },
            Self::Bridge(cmd) => match cmd {
                BridgeCmd::Conformance => {
                    let mut reports = Vec::new();

                    struct ConfGithub {
                        head: String,
                        base: String,
                        tree: String,
                    }
                    impl tixology_ci_ops::event::GithubApi for ConfGithub {
                        fn get(&mut self, path: &str) -> tixology_ci_ops::CiResult<Value> {
                            if path == "git/ref/heads/main" {
                                Ok(json!({ "object": { "type": "commit", "sha": self.base } }))
                            } else if path == format!("git/commits/{}", self.head) {
                                Ok(json!({ "sha": self.head, "tree": { "sha": self.tree } }))
                            } else if path == "pulls/7" {
                                Ok(json!({
                                    "number": 7,
                                    "state": "closed",
                                    "head": { "sha": self.head, "repo": { "id": 42, "full_name": "Epiphytic/tixology" } },
                                    "base": { "ref": "main", "sha": self.base, "repo": { "id": 42, "full_name": "Epiphytic/tixology" } },
                                }))
                            } else {
                                Err(tixology_ci_ops::CiOpsError::new("not_found", "gh miss"))
                            }
                        }
                    }
                    struct ConfTixCi {
                        frozen: Value,
                        state: String,
                        superseded_at: Option<i64>,
                    }
                    impl ConfTixCi {
                        fn view(&self) -> Value {
                            let req_id = self.frozen["request_id"].as_str().unwrap();
                            let mut dispatch = json!({
                                "state": self.state,
                                "checks": [{
                                    "operation_id": format!("{req_id}.0"),
                                    "check_id": "unit",
                                    "required": 1,
                                    "retry_authorized": 0,
                                    "state": if self.state == "superseded" { "cancelled" } else { "queued" },
                                    "attempt": if self.state == "superseded" { json!(1) } else { Value::Null },
                                    "run_id": if self.state == "superseded" {
                                        json!(sha256_hex(format!("ci-run:\"{req_id}.0\":1").as_bytes()))
                                    } else {
                                        Value::Null
                                    },
                                }]
                            });
                            if let Some(ts) = self.superseded_at {
                                dispatch["superseded_at"] = json!(ts);
                            }
                            json!({ "request": self.frozen, "dispatch": dispatch })
                        }
                    }
                    impl tixology_ci_ops::event::TixCiClient for ConfTixCi {
                        fn request_ci(
                            &mut self,
                            args: &[String],
                        ) -> tixology_ci_ops::CiResult<Value> {
                            match args.first().map(String::as_str) {
                                Some("inspect") => Ok(self.view()),
                                Some("supersede") => {
                                    self.state = "superseded".into();
                                    self.superseded_at = Some(1_700_000_100);
                                    Ok(self.view())
                                }
                                _ => Err(tixology_ci_ops::CiOpsError::new(
                                    "invalid_input",
                                    "bad ci op",
                                )),
                            }
                        }
                    }

                    let gh_secret = b"0123456789abcdef0123456789abcdef".to_vec();
                    let gh_clock = 1_700_000_000i64;
                    let base = "a".repeat(40);
                    let head = "b".repeat(40);
                    let tree = "c".repeat(40);
                    let plan = json!({
                        "repository": "Epiphytic/tixology",
                        "head": head,
                        "tree": tree,
                        "checks": [{ "check_id": "unit", "kind": "command" }],
                        "execution": { "approval": "op-sig-1" },
                        "execution_sha256": "d".repeat(64),
                        "policy_sha256": "e".repeat(64),
                    });
                    let pin = json!({
                        "project": "tixology",
                        "ticket": "task-1",
                        "revision": 1,
                        "plan_sha256": tixology_ci_ops::process::canonical_json_sha256(&plan).map_err(map_err)?,
                        "repository_id": 42,
                        "pr": 7,
                        "base": base,
                        "expires_at": gh_clock + 3600,
                    });
                    let frozen =
                        tixology_ci_ops::event::build_snapshot(&pin, &plan).map_err(map_err)?;
                    let req_id = frozen["request_id"].as_str().unwrap().to_owned();
                    let gh_event = json!({
                        "action": "supersede_stale",
                        "pin": pin,
                        "plan": plan,
                        "request_id": req_id,
                    });
                    let mut gh = GithubEventsBridge::new()
                        .map_err(|e| (1, e.to_string()))?
                        .with_webhook_secret(gh_secret.clone())
                        .with_clock(Box::new(move || gh_clock))
                        .with_backends(
                            Box::new(ConfGithub { head, base, tree }),
                            Box::new(ConfTixCi {
                                frozen,
                                state: "waiting_for_listener".into(),
                                superseded_at: None,
                            }),
                        );
                    let raw_body = serde_json::to_string(&gh_event).unwrap();
                    let sig = format!(
                        "sha256={}",
                        tixology_ci_ops::process::hmac_sha256_hex(&gh_secret, raw_body.as_bytes())
                    );
                    let gh_payload = json!({
                        "raw_body": raw_body,
                        "signature": sig,
                    });
                    let gh_fix = make_conformance_fixture(
                        &gh,
                        "webhook_secret_ref",
                        "secret://bridges/github-events/webhook",
                        gh_payload,
                    );
                    let gh_rep = run_bridge_conformance(&mut gh, &gh_fix);
                    assert_conformance_passed(&gh_rep).map_err(|e| (1, e.to_string()))?;
                    reports.push(gh_rep);

                    struct InMemoryBeadsBackend {
                        export: Value,
                        statuses: BTreeMap<String, Value>,
                        issues: BTreeMap<String, Value>,
                    }
                    impl beads_sync::BeadsBackend for InMemoryBeadsBackend {
                        fn tix(
                            &mut self,
                            args: &[String],
                            _body: Option<&Value>,
                        ) -> tixology_ci_ops::CiResult<Value> {
                            match args.first().map(String::as_str) {
                                Some("export") => Ok(self.export.clone()),
                                Some("status") => {
                                    let task = args.get(2).map(String::as_str).unwrap_or("");
                                    self.statuses.get(task).cloned().ok_or_else(|| {
                                        tixology_ci_ops::CiOpsError::new(
                                            "not_found",
                                            "task missing",
                                        )
                                    })
                                }
                                _ => Err(tixology_ci_ops::CiOpsError::new(
                                    "invalid_input",
                                    "unsupported tix op",
                                )),
                            }
                        }
                        fn bd(&mut self, args: &[String]) -> tixology_ci_ops::CiResult<Value> {
                            match args.first().map(String::as_str) {
                                Some("list") | Some("show") => {
                                    Ok(Value::Array(self.issues.values().cloned().collect()))
                                }
                                Some("create") => {
                                    let mut id = String::new();
                                    let mut title = String::new();
                                    let mut ext = String::new();
                                    for a in &args[1..] {
                                        if let Some(v) = a.strip_prefix("--id=") {
                                            id = v.to_owned();
                                        } else if let Some(v) = a.strip_prefix("--title=") {
                                            title = v.to_owned();
                                        } else if let Some(v) = a.strip_prefix("--external-ref=") {
                                            ext = v.to_owned();
                                        }
                                    }
                                    let row = json!({
                                        "id": id,
                                        "title": title,
                                        "status": "open",
                                        "external_ref": ext,
                                    });
                                    self.issues.insert(id, row.clone());
                                    Ok(row)
                                }
                                Some("update") => Ok(json!({ "updated": true })),
                                _ => Err(tixology_ci_ops::CiOpsError::new(
                                    "invalid_input",
                                    "unsupported bd op",
                                )),
                            }
                        }
                    }

                    let bd_origin = "https://tix.dev.epiphytic.org";
                    let bd_project = "tixology";
                    let bd_task = "conf-t1";
                    let mut statuses = BTreeMap::new();
                    statuses.insert(
                        bd_task.to_owned(),
                        json!({ "id": bd_task, "path": "/task/conf/conf-t1/", "status": "open" }),
                    );
                    let bd_backend = InMemoryBeadsBackend {
                        export: json!({
                            "@graph": [{
                                "urn:tixology:vocab:id": [bd_task],
                                "urn:tixology:vocab:path": ["/task/conf/conf-t1/"],
                                "urn:tixology:vocab:title": ["Conf task"],
                            }]
                        }),
                        statuses,
                        issues: BTreeMap::new(),
                    };
                    let mut bd = BeadsSyncBridge::new()
                        .map_err(|e| (1, e.to_string()))?
                        .with_backend(Box::new(bd_backend));
                    let bd_payload = json!({
                        "config": {
                            "origin": bd_origin,
                            "project": bd_project,
                            "scope": "/task/conf/",
                            "tracker": "/tmp/tracker",
                            "prefix": "tix",
                        },
                        "check_only": false,
                    });
                    let bd_fix = make_conformance_fixture(
                        &bd,
                        "signer_ref",
                        "secret://bridges/beads-sync/signer",
                        bd_payload,
                    );
                    let bd_rep = run_bridge_conformance(&mut bd, &bd_fix);
                    assert_conformance_passed(&bd_rep).map_err(|e| (1, e.to_string()))?;
                    reports.push(bd_rep);

                    let mut qw = QueueWatcherBridge::new().map_err(|e| (1, e.to_string()))?;
                    let qw_payload = json!({
                        "rows": [{
                            "id": "conf-q1",
                            "eligible": true,
                            "next_action": "claim",
                            "blockers": [],
                            "lease": null,
                            "resumable": false,
                            "observed_at": 1000,
                            "work_revision": 1,
                            "node_version": 1,
                            "downstream_count": 1,
                            "role": "builder",
                        }]
                    });
                    let qw_fix = make_conformance_fixture(
                        &qw,
                        "signer_ref",
                        "secret://bridges/queue-watcher/signer",
                        qw_payload,
                    );
                    let qw_rep = run_bridge_conformance(&mut qw, &qw_fix);
                    assert_conformance_passed(&qw_rep).map_err(|e| (1, e.to_string()))?;
                    reports.push(qw_rep);

                    let val = serde_json::to_value(&reports)
                        .map_err(|_| (1, "serialization failed".to_owned()))?;
                    print_json(&json!({ "ok": true, "reports": val }))
                }
                BridgeCmd::BeadsDigest { domain, parts } => {
                    let mut dom = domain.as_bytes().to_vec();
                    dom.push(0);
                    let refs: Vec<&str> = parts.iter().map(String::as_str).collect();
                    let digest = beads_sync::beads_digest(&dom, &refs);
                    print_json(&json!({ "digest": digest }))
                }
                BridgeCmd::QueueWatcherPoll {
                    state,
                    scope,
                    rows,
                    accepted,
                    seconds,
                    observations,
                    max_gap,
                } => {
                    let rules = Rules {
                        seconds: *seconds,
                        observations: *observations,
                        max_gap: *max_gap,
                    }
                    .validate()
                    .map_err(map_err)?;
                    let rows_v = read_json(rows)?;
                    let row_list = rows_v
                        .as_array()
                        .ok_or_else(|| (2, "rows must be a JSON array".to_owned()))?;
                    let mut acc_map: BTreeMap<String, Option<i64>> = BTreeMap::new();
                    if let Some(acc_path) = accepted {
                        let acc_v = read_json(acc_path)?;
                        if let Some(obj) = acc_v.as_object() {
                            for (k, v) in obj {
                                acc_map.insert(k.clone(), v.as_i64());
                            }
                        }
                    }
                    let out = queue_watcher::run_locked_poll(
                        state,
                        scope,
                        row_list,
                        &acc_map,
                        rules,
                        |_| {
                            Ok(
                                "Model unavailable. Ask the operator to check eligibility and capacity."
                                    .to_owned(),
                            )
                        },
                    )
                    .map_err(map_err)?;
                    print_json(&out)
                }
            },
            Self::Review(cmd) => execute_review_cmd(cmd),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReviewListenerRuntimeConfig {
    origin: String,
    project: String,
    listener: String,
    generation: i64,
    actor: String,
    audience: String,
    state: PathBuf,
    listener_key_file: PathBuf,
    issuer_key_file: PathBuf,
}

fn validate_review_origin(raw: &str) -> Result<String, (u8, String)> {
    let parsed =
        Url::parse(raw).map_err(|_| (2, "invalid review listener origin URL".to_owned()))?;
    let is_loopback_http = parsed.scheme() == "http"
        && matches!(
            parsed.host_str(),
            Some("127.0.0.1") | Some("::1") | Some("[::1]")
        )
        && parsed.port().is_some();
    if (parsed.scheme() != "https" && !is_loopback_http)
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || (parsed.path() != "" && parsed.path() != "/")
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err((
            2,
            "review listener origin must be a bare https URL or loopback http://127.0.0.1:<port>"
                .to_owned(),
        ));
    }
    Ok(parsed.origin().ascii_serialization())
}

fn read_bounded_file(path: &Path, limit: usize, label: &str) -> Result<Vec<u8>, (u8, String)> {
    let mut file = File::open(path).map_err(|_| (2, format!("cannot open {label} file")))?;
    let meta = file
        .metadata()
        .map_err(|_| (2, format!("cannot inspect {label} file")))?;
    if !meta.file_type().is_file() {
        return Err((2, format!("{label} path must be a regular file")));
    }
    if meta.len() > limit as u64 {
        return Err((2, format!("{label} file exceeds {limit} byte limit")));
    }
    let mut buf = Vec::new();
    let mut limited = (&mut file).take((limit + 1) as u64);
    limited
        .read_to_end(&mut buf)
        .map_err(|_| (2, format!("cannot read {label} file")))?;
    if buf.len() > limit {
        return Err((2, format!("{label} file exceeds {limit} byte limit")));
    }
    Ok(buf)
}

fn resolve_redaction_env_literals(names: &[String]) -> Result<Vec<Vec<u8>>, (u8, String)> {
    let mut literals = Vec::with_capacity(names.len());
    for env_name in names {
        match std::env::var(env_name) {
            Ok(val) if !val.is_empty() => literals.push(val.into_bytes()),
            Ok(_) => {
                return Err((2, format!("redaction env var '{env_name}' is empty")));
            }
            Err(std::env::VarError::NotPresent) => {
                return Err((2, format!("redaction env var '{env_name}' is not set")));
            }
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err((
                    2,
                    format!("redaction env var '{env_name}' is not valid UTF-8"),
                ));
            }
        }
    }
    Ok(literals)
}

fn read_private_key_hex(path: &Path) -> Result<Zeroizing<String>, (u8, String)> {
    let bytes = open_private_read(path, 4096).map_err(map_err)?;
    let raw = std::str::from_utf8(&bytes)
        .map_err(|_| (2, "private key file must be valid UTF-8".to_owned()))?;
    let trimmed = raw.trim().to_owned();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err((
            2,
            "private key file must contain 64 hex characters".to_owned(),
        ));
    }
    Ok(Zeroizing::new(trimmed.to_ascii_lowercase()))
}

struct LoadedReviewRuntime {
    config: ReviewListenerRuntimeConfig,
    issuer_key: Zeroizing<String>,
    listener_key: Zeroizing<String>,
}

fn load_review_runtime_config(path: &Path) -> Result<LoadedReviewRuntime, (u8, String)> {
    let raw = open_private_read(path, 65536).map_err(map_err)?;
    let text = std::str::from_utf8(&raw).map_err(|_| {
        (
            2,
            "review listener runtime config must be valid UTF-8".to_owned(),
        )
    })?;
    let mut cfg: ReviewListenerRuntimeConfig = serde_json::from_str(text)
        .map_err(|_| (2, "invalid review listener runtime config JSON".to_owned()))?;
    cfg.origin = validate_review_origin(&cfg.origin)?;
    for p in [&cfg.state, &cfg.listener_key_file, &cfg.issuer_key_file] {
        if !p.is_absolute() {
            return Err((
                2,
                "review listener state and key file paths must be absolute".to_owned(),
            ));
        }
    }
    if cfg.generation <= 0 {
        return Err((2, "review listener generation must be positive".to_owned()));
    }
    let listener_key = read_private_key_hex(&cfg.listener_key_file)?;
    let issuer_key = read_private_key_hex(&cfg.issuer_key_file)?;
    let listener_pub = tixology_identity::public_key(&listener_key)
        .map_err(|_| (2, "invalid listener signing key".to_owned()))?;
    let issuer_pub = tixology_identity::public_key(&issuer_key)
        .map_err(|_| (2, "invalid issuer signing key".to_owned()))?;
    if listener_pub == issuer_pub {
        return Err((
            2,
            "listener and issuer signing keys must belong to distinct principals".to_owned(),
        ));
    }
    Ok(LoadedReviewRuntime {
        config: cfg,
        issuer_key,
        listener_key,
    })
}

struct HttpCiServerClient {
    agent: ureq::Agent,
    origin: String,
    project: String,
    listener_secret_hex: Zeroizing<String>,
}

impl HttpCiServerClient {
    fn new(origin: String, project: String, listener_secret_hex: Zeroizing<String>) -> Self {
        let agent = ureq::Agent::new_with_config(
            ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(30)))
                .http_status_as_error(false)
                .build(),
        );
        Self {
            agent,
            origin,
            project,
            listener_secret_hex,
        }
    }

    fn call(&self, method: &str, route: &str, body: Option<&Value>) -> CiResult<Value> {
        let url = format!("{}/projects/{}{}", self.origin, self.project, route);
        let body_bytes = match body {
            Some(v) => serde_json::to_vec(v)?,
            None => Vec::new(),
        };
        let mut nonce_raw = [0u8; 16];
        getrandom::fill(&mut nonce_raw)
            .map_err(|_| CiOpsError::new("io_error", "failed to generate request nonce"))?;
        let nonce = hex::encode(nonce_raw);
        let auth = tixology_identity::sign(
            &self.listener_secret_hex,
            &url,
            method,
            &body_bytes,
            now_unix_secs(),
            &nonce,
        )
        .map_err(|_| CiOpsError::new("refused", "failed to sign HTTP request"))?;

        let mut resp = match method {
            "GET" => self
                .agent
                .get(&url)
                .header("Authorization", &auth)
                .call()
                .map_err(|_| CiOpsError::retryable("disconnected", "server GET request failed"))?,
            "POST" => self
                .agent
                .post(&url)
                .header("Authorization", &auth)
                .header("Content-Type", "application/json")
                .send(&body_bytes)
                .map_err(|_| CiOpsError::retryable("disconnected", "server POST request failed"))?,
            _ => {
                return Err(CiOpsError::new(
                    "invalid_input",
                    "unsupported HTTP method for CI server client",
                ));
            }
        };

        let status = resp.status().as_u16();
        let raw = resp
            .body_mut()
            .with_config()
            .limit(4 * 1024 * 1024)
            .read_to_vec()
            .map_err(|_| CiOpsError::retryable("disconnected", "failed reading server response"))?;
        if (200..300).contains(&status) {
            return serde_json::from_slice(&raw)
                .map_err(|_| CiOpsError::new("invalid_json", "server returned invalid JSON"));
        }
        let code = match status {
            401 => "unauthorized",
            403 => "forbidden",
            404 => "not_found",
            409 => "conflict",
            500..=599 => "disconnected",
            _ => "http_error",
        };
        let msg = format!("server {method} {route} returned HTTP {status}");
        if (500..=599).contains(&status) {
            Err(CiOpsError::retryable(code, msg))
        } else {
            Err(CiOpsError::new(code, msg))
        }
    }
}

impl CiServerClient for HttpCiServerClient {
    fn ready(&mut self, listener: &str, generation: i64) -> CiResult<Value> {
        self.call(
            "POST",
            "/ci/ready",
            Some(&json!({ "listener": listener, "generation": generation })),
        )
    }

    fn claim(&mut self, signed: &Value) -> CiResult<Value> {
        self.call("POST", "/ci/claim", Some(signed))
    }

    fn update_state(&mut self, run_id: &str, generation: i64, state: &str) -> CiResult<()> {
        let _ = self.call(
            "POST",
            "/ci/update",
            Some(&json!({ "run_id": run_id, "generation": generation, "state": state })),
        )?;
        Ok(())
    }

    fn post_log(&self, body: &Value) -> CiResult<Value> {
        self.call("POST", "/ci/log", Some(body))
    }

    fn submit_receipt(&mut self, receipt: &Value) -> CiResult<Value> {
        self.call("POST", "/ci/receipts", Some(receipt))
    }

    fn dispatch_status(&self, ticket: &str, request_id: &str) -> CiResult<Value> {
        self.call(
            "GET",
            &format!("/tasks/{ticket}/ci/requests/{request_id}/dispatch"),
            None,
        )
    }
}

fn current_platform() -> PluginPlatform {
    if cfg!(target_os = "macos") {
        PluginPlatform::Macos
    } else if cfg!(target_os = "windows") {
        PluginPlatform::Windows
    } else {
        PluginPlatform::Linux
    }
}

fn build_harness_for_review(
    central: &tixology_config_core::model::CentralConfig,
    resolved: &tixology_ci_ops::review::ResolvedReviewConfig,
    profile: Option<&str>,
    preset: Option<&str>,
    timeout_seconds: u32,
) -> Result<(HarnessAdapter<SystemHarnessBackend>, PreflightContext), (u8, String)> {
    let kind = HarnessKind::parse(&resolved.harness).map_err(|e| (2, e.to_string()))?;
    let mut harness_cfg = tixology_plugin_harness::resolve_harness_config(
        central,
        Some(kind.as_str()),
        profile,
        preset,
        None,
    )
    .map_err(|e| (2, e.to_string()))?;
    harness_cfg.model = resolved.model.clone();
    harness_cfg.args = resolved.args.clone();
    harness_cfg.placement = resolved.placement.clone();
    harness_cfg.timeout_seconds = timeout_seconds.max(1);

    let manifest = tixology_plugin_harness::manifest(kind);
    let plugin_cfg = harness_cfg.to_plugin_config(1, manifest.permissions.clone());
    let mut available_secrets = BTreeSet::new();
    for v in plugin_cfg.secret_refs.values() {
        available_secrets.insert(v.clone());
    }
    let preflight_ctx = PreflightContext {
        plugin_id: manifest.id,
        platform: current_platform(),
        expected_revision: 1,
        available_secrets,
        granted_permissions: manifest.permissions,
        config: plugin_cfg,
    };
    let adapter = HarnessAdapter::new(kind, harness_cfg, SystemHarnessBackend::default(), None)
        .map_err(|e| (2, e.to_string()))?;
    Ok((adapter, preflight_ctx))
}

#[allow(clippy::too_many_arguments)]
fn execute_review_cmd(cmd: &ReviewCmd) -> Result<(), (u8, String)> {
    match cmd {
        ReviewCmd::Resolve {
            config,
            overlay,
            no_overlay,
            harness,
            mode,
            placement,
            model,
            args,
            profile,
            preset,
        } => {
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            let loaded = load_workspace_config(
                &cwd,
                config.as_deref(),
                overlay.as_deref(),
                !*no_overlay,
                &CliOverrides::default(),
            )
            .map_err(|e| (2, e.to_string()))?;
            let overrides = ReviewConfigOverrides {
                harness: harness.clone(),
                mode: mode.clone(),
                placement: placement.clone(),
                model: model.clone(),
                args: if args.is_empty() {
                    None
                } else {
                    Some(args.clone())
                },
                profile: profile.clone(),
                preset: preset.clone(),
                max_slots: None,
            };
            let resolved =
                resolve_review_listener_config(&loaded.config, &overrides).map_err(map_err)?;
            let kind = HarnessKind::parse(&resolved.harness).map_err(|e| (2, e.to_string()))?;
            let manifest = tixology_plugin_harness::manifest(kind);
            print_json(&json!({
                "ok": true,
                "listener": resolved,
                "plugin": {
                    "id": manifest.id,
                    "kind": manifest.kind,
                    "version": manifest.version,
                }
            }))
        }
        ReviewCmd::Tick {
            config,
            overlay,
            no_overlay,
            listener_config,
            workspace,
            diff,
            instructions,
            prompt_metadata,
            harness,
            mode,
            placement,
            model,
            args,
            profile,
            preset,
            redact_envs,
            timeout_seconds,
            shadow_timing,
        } => {
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            let loaded = load_workspace_config(
                &cwd,
                config.as_deref(),
                overlay.as_deref(),
                !*no_overlay,
                &CliOverrides::default(),
            )
            .map_err(|e| (2, e.to_string()))?;
            let overrides = ReviewConfigOverrides {
                harness: harness.clone(),
                mode: mode.clone(),
                placement: placement.clone(),
                model: model.clone(),
                args: if args.is_empty() {
                    None
                } else {
                    Some(args.clone())
                },
                profile: profile.clone(),
                preset: preset.clone(),
                max_slots: None,
            };
            let resolved =
                resolve_review_listener_config(&loaded.config, &overrides).map_err(map_err)?;
            let LoadedReviewRuntime {
                config: runtime,
                issuer_key,
                listener_key,
            } = load_review_runtime_config(listener_config)?;
            let diff_bytes = read_bounded_file(diff, MAX_REVIEW_DIFF_BYTES, "review diff")?;
            let instr_bytes = read_bounded_file(
                instructions,
                MAX_REVIEW_INSTRUCTIONS_BYTES,
                "review instructions",
            )?;
            let instr_text = String::from_utf8(instr_bytes)
                .map_err(|_| (2, "review instructions file must be valid UTF-8".to_owned()))?;
            let metadata = match prompt_metadata {
                Some(p) => {
                    let meta_bytes =
                        read_bounded_file(p, MAX_REVIEW_METADATA_BYTES, "review metadata")?;
                    serde_json::from_slice(&meta_bytes)
                        .map_err(|_| (2, "invalid review metadata JSON".to_owned()))?
                }
                None => json!({}),
            };
            let redaction_literals = resolve_redaction_env_literals(redact_envs)?;

            let timeout = Duration::from_secs((*timeout_seconds).max(1));
            let (adapter, harness_pctx) = build_harness_for_review(
                &loaded.config,
                &resolved,
                profile.as_deref(),
                preset.as_deref(),
                timeout.as_secs().min(u32::MAX as u64) as u32,
            )?;

            let mut devcontainer_holder = None;
            let mut sandbox_ctx_holder = None;
            let mut gcp_holder = None;
            let mut cloud_ctx_holder = None;

            match resolved.placement.as_str() {
                "local" => {}
                "devcontainer" => {
                    let sb_cfg = tixology_plugin_sandbox_devcontainer::resolve_devcontainer_config(
                        &loaded.config,
                        None,
                    )
                    .map_err(|e| (2, e.to_string()))?;
                    if sb_cfg.image_digest == "sha256:placeholder" {
                        return Err((
                            2,
                            "sandboxes.devcontainer.image_digest is still set to unusable placeholder"
                                .to_owned(),
                        ));
                    }
                    let smanifest = tixology_plugin_sandbox_devcontainer::manifest();
                    let pcfg = sb_cfg.to_plugin_config(1, smanifest.permissions.clone());
                    sandbox_ctx_holder = Some(PreflightContext {
                        plugin_id: smanifest.id,
                        platform: current_platform(),
                        expected_revision: 1,
                        available_secrets: BTreeSet::new(),
                        granted_permissions: smanifest.permissions,
                        config: pcfg,
                    });
                    devcontainer_holder = Some(
                        tixology_plugin_sandbox_devcontainer::DevcontainerPlugin::with_system_podman(
                            sb_cfg,
                        )
                        .map_err(|e| (2, e.to_string()))?,
                    );
                }
                "gcp" => {
                    let gcp_cfg =
                        tixology_plugin_cloud_gcp::resolve_gcp_config(&loaded.config, None)
                            .map_err(|e| (2, e.to_string()))?;
                    if gcp_cfg.project_id == "placeholder-project" {
                        return Err((
                            2,
                            "clouds.gcp.project_id is still set to unusable placeholder".to_owned(),
                        ));
                    }
                    let cmanifest = tixology_plugin_cloud_gcp::manifest();
                    let pcfg = gcp_cfg.to_plugin_config(1, cmanifest.permissions.clone());
                    let mut available = BTreeSet::new();
                    for v in pcfg.secret_refs.values() {
                        available.insert(v.clone());
                    }
                    cloud_ctx_holder = Some(PreflightContext {
                        plugin_id: cmanifest.id,
                        platform: current_platform(),
                        expected_revision: 1,
                        available_secrets: available,
                        granted_permissions: cmanifest.permissions,
                        config: pcfg,
                    });
                    gcp_holder = Some(
                        tixology_plugin_cloud_gcp::GcpPlugin::new(gcp_cfg)
                            .map_err(|e| (2, e.to_string()))?,
                    );
                }
                other => {
                    return Err((
                        2,
                        format!(
                            "live remote backend is not configured for review placement '{other}'"
                        ),
                    ));
                }
            }

            let cloud_opt = match (&gcp_holder, &cloud_ctx_holder) {
                (Some(c), Some(ctx)) => {
                    Some((c as &dyn tixology_plugin_sdk::CloudPlugin, ctx.clone()))
                }
                _ => None,
            };
            let sandbox_opt = match (&mut devcontainer_holder, &sandbox_ctx_holder) {
                (Some(s), Some(ctx)) => Some((s as &mut dyn SandboxPlugin, ctx.clone())),
                _ => None,
            };

            let state_dir = runtime.state.clone();
            let mut server =
                HttpCiServerClient::new(runtime.origin, runtime.project, listener_key.clone());
            let ctx = driver::HostContext {
                listener: runtime.listener,
                generation: runtime.generation,
                actor: runtime.actor,
                audience: runtime.audience,
                project: server.project.clone(),
                review_enabled: true,
            };
            let runner = LocalProcessReviewRunner;
            let mut host = PluginReviewDriverHost::new(PluginReviewDriverParams {
                ctx,
                resolved,
                harness: &adapter,
                harness_preflight_ctx: harness_pctx,
                cloud: cloud_opt,
                sandbox: sandbox_opt,
                server: &mut server,
                runner: &runner,
                workspace_path: workspace.clone(),
                diff_bytes,
                instructions: instr_text,
                prompt_metadata: metadata,
                redaction_literals,
                timeout,
                issuer_secret_hex: (*issuer_key).clone(),
                listener_secret_hex: (*listener_key).clone(),
                fixed_timestamps: None,
            })
            .map_err(map_err)?;

            let result = driver::tick(&state_dir, &mut host, *shadow_timing).map_err(map_err)?;
            let artifacts = host.take_artifacts();
            match result {
                None => print_json(&Value::Null),
                Some(res) => print_json(&json!({
                    "result": res,
                    "artifacts": artifacts,
                })),
            }
        }
        ReviewCmd::Sign { record, key_file } => {
            let val = read_json(record)?;
            let mut rec: ReviewRecord = serde_json::from_value(val)
                .map_err(|_| (2, "invalid ReviewRecord JSON".to_owned()))?;
            rec.canonicalize();
            let secret = read_private_key_hex(key_file)?;
            let env = sign_review_record_deterministic(&secret, &rec)
                .map_err(|e| (2, format!("failed to sign ReviewRecord: {e}")))?;
            let text = String::from_utf8(env)
                .map_err(|_| (1, "signed envelope is not valid UTF-8".to_owned()))?;
            println!("{text}");
            Ok(())
        }
        ReviewCmd::Verify {
            envelope,
            pubkey,
            expected_record_sha256,
        } => {
            let bytes = fs::read(envelope)
                .map_err(|_| (2, "cannot read signed ReviewRecord envelope".to_owned()))?;
            let verified = verify_review_record(&bytes, pubkey)
                .map_err(|e| (2, format!("ReviewRecord verification failed: {e}")))?;
            if let Some(expected) = expected_record_sha256
                && verified.record_sha256() != expected
            {
                return Err((2, "ReviewRecord SHA-256 mismatch".to_owned()));
            }
            print_json(&json!({
                "ok": true,
                "record_sha256": verified.record_sha256(),
                "signer": verified.signer_key(),
                "record": verified.record(),
            }))
        }
    }
}

#[allow(dead_code)]
fn _unused_semver_check(s: SemVer) -> String {
    s.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn repo_root() -> &'static Path {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
    }

    #[test]
    fn review_resolve_is_purely_config_driven_for_multiple_harnesses() {
        let cfg = repo_root().join(".tixology/config.toml");
        // Default repo config selects claude auto locally.
        execute_review_cmd(&ReviewCmd::Resolve {
            config: Some(cfg.clone()),
            overlay: None,
            no_overlay: true,
            harness: None,
            mode: None,
            placement: None,
            model: None,
            args: Vec::new(),
            profile: None,
            preset: None,
        })
        .expect("default review resolve must succeed");

        // Swapping harness/model via CLI overrides switches to agy with zero hardcoded logic.
        execute_review_cmd(&ReviewCmd::Resolve {
            config: Some(cfg),
            overlay: None,
            no_overlay: true,
            harness: Some("agy".into()),
            mode: Some("auto".into()),
            placement: Some("local".into()),
            model: Some("neon".into()),
            args: Vec::new(),
            profile: None,
            preset: None,
        })
        .expect("agy review resolve must succeed");
    }

    #[test]
    fn review_sign_and_verify_are_deterministic_and_reject_tampering() {
        let tmp = tempfile::tempdir().unwrap();
        let key_path = tmp.path().join("reviewer.key");
        let secret = format!("{:064x}", 1);
        let pubkey = tixology_identity::public_key(&secret).unwrap();
        fs::write(&key_path, &secret).unwrap();
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();

        let record = json!({
            "schema_version": 1,
            "project": "tixology",
            "ticket": "task-13",
            "revision": 1,
            "request_id": "req-13",
            "request_sha256": "a".repeat(64),
            "check_id": "review",
            "run_id": "b".repeat(64),
            "attempt": 1,
            "repository": "Epiphytic/tixology",
            "pr": 13,
            "base": "c".repeat(40),
            "head": "d".repeat(40),
            "diff_sha256": "e".repeat(64),
            "prompt_sha256": "f".repeat(64),
            "verdict": "approved",
            "summary": "Verified clean",
            "blocking": 0,
            "advisory": 0,
            "findings": [],
            "invocation": {
                "plugin_id": "claude",
                "plugin_kind": "harness",
                "plugin_version": "0.1.0",
                "config_digest": "1".repeat(64),
                "harness": "claude",
                "harness_version": "0.1.0",
                "model": "opus",
                "mode": "auto",
                "placement": "local",
                "executable": "claude",
                "args": ["--permission-mode", "auto"],
                "launch_plan_digest": "2".repeat(64),
                "source_commit": "d".repeat(40)
            }
        });
        let rec_obj: ReviewRecord = serde_json::from_value(record).unwrap();
        let e1 = sign_review_record_deterministic(&secret, &rec_obj).unwrap();
        let e2 = sign_review_record_deterministic(&secret, &rec_obj).unwrap();
        assert_eq!(e1, e2);

        let env_path = tmp.path().join("review.dsse.json");
        fs::write(&env_path, &e1).unwrap();
        execute_review_cmd(&ReviewCmd::Verify {
            envelope: env_path.clone(),
            pubkey: pubkey.clone(),
            expected_record_sha256: Some(rec_obj.digest().unwrap()),
        })
        .expect("verify must succeed");

        let other_pub = tixology_identity::public_key(&format!("{:064x}", 2)).unwrap();
        let (code, _) = execute_review_cmd(&ReviewCmd::Verify {
            envelope: env_path,
            pubkey: other_pub,
            expected_record_sha256: None,
        })
        .expect_err("wrong pubkey must fail");
        assert_eq!(code, 2);
    }

    #[test]
    fn review_runtime_config_rejects_non_loopback_http() {
        assert_eq!(
            validate_review_origin("https://TIX.EXAMPLE/").unwrap(),
            "https://tix.example"
        );
        assert_eq!(
            validate_review_origin("http://127.0.0.1:8787/").unwrap(),
            "http://127.0.0.1:8787"
        );
        assert!(validate_review_origin("http://example.com").is_err());
        assert!(validate_review_origin("https://tix.example/subpath").is_err());
    }

    #[test]
    fn review_redaction_env_and_bounded_reads_fail_closed() {
        // Missing env var must be a hard error (never silently ignored).
        let missing =
            resolve_redaction_env_literals(&["RCP13_DEFINITELY_UNSET_VAR_999".into()]).unwrap_err();
        assert_eq!(missing.0, 2);

        // Oversized diff file rejected without unbounded read.
        let tmp = tempfile::tempdir().unwrap();
        let big = tmp.path().join("big.diff");
        fs::write(&big, vec![b'a'; MAX_REVIEW_DIFF_BYTES + 1]).unwrap();
        let err = read_bounded_file(&big, MAX_REVIEW_DIFF_BYTES, "review diff").unwrap_err();
        assert_eq!(err.0, 2);
    }

    #[test]
    fn devcontainer_teardown_by_id_recovers_on_fresh_unpreflighted_instance() {
        use std::sync::{Arc, Mutex};
        use tixology_plugin_sandbox_devcontainer::{
            DevcontainerPlugin, DevcontainerResolvedConfig, launch::PodmanBackend,
        };
        use tixology_plugin_sdk::{PluginError, SandboxSpec};

        #[derive(Clone, Default)]
        struct SharedBackend(Arc<Mutex<(BTreeSet<String>, Vec<String>)>>);

        impl PodmanBackend for SharedBackend {
            fn start_container(
                &mut self,
                op: &str,
                _img: &str,
                _argv: &[String],
            ) -> Result<String, PluginError> {
                let cid = format!("{:064x}", op.len());
                self.0.lock().unwrap().0.insert(cid.clone());
                Ok(cid)
            }
            fn exec_in_container(
                &mut self,
                _cid: &str,
                _cmd: &str,
                _argv: &[String],
                _timeout: u32,
            ) -> Result<tixology_plugin_sandbox_devcontainer::launch::BackendExecOutput, PluginError>
            {
                unreachable!()
            }
            fn remove_container(&mut self, cid: &str) -> Result<(), PluginError> {
                let mut g = self.0.lock().unwrap();
                g.0.remove(cid);
                g.1.push(cid.to_owned());
                Ok(())
            }
        }

        let image = format!("sha256:{}", "a".repeat(64));
        let cfg = DevcontainerResolvedConfig {
            image_digest: image.clone(),
            network: Some("none".into()),
            memory: Some("1g".into()),
            cpus: Some(1.0),
            pids_limit: Some(128),
            profile: None,
        };
        let shared = SharedBackend::default();
        let manifest = tixology_plugin_sandbox_devcontainer::manifest();
        let pcfg = cfg.to_plugin_config(1, manifest.permissions.clone());
        let pctx = PreflightContext {
            plugin_id: manifest.id.clone(),
            platform: current_platform(),
            expected_revision: 1,
            available_secrets: BTreeSet::new(),
            granted_permissions: manifest.permissions.clone(),
            config: pcfg,
        };
        let mut p1 = DevcontainerPlugin::new(cfg.clone(), shared.clone()).unwrap();
        p1.preflight(&pctx).unwrap();
        let handle = p1
            .prepare(&SandboxSpec {
                operation_id: "op-restart-1".into(),
                revision: 1,
                profile: "default".into(),
                image_digest: image,
                workspace_path: "/tmp".into(),
                requested_permissions: manifest.permissions,
                secret_refs: Vec::new(),
            })
            .unwrap();
        assert_eq!(shared.0.lock().unwrap().0.len(), 1);
        drop(p1);

        // Fresh un-preflighted instance simulates process restart after crash.
        let mut p2 = DevcontainerPlugin::new(cfg, shared.clone()).unwrap();
        p2.teardown_by_id(&handle.handle_id).unwrap();
        assert_eq!(shared.0.lock().unwrap().0.len(), 0);
        assert_eq!(shared.0.lock().unwrap().1.len(), 1);
    }
}
