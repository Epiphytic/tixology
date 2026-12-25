//! Thin CLI subcommands delegating CI driver, event admission, shadow gates,
//! release helpers, workflow conversion, image policy, and bridge plugins to
//! `tixology-ci-ops`.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::PathBuf,
};

use serde_json::{Value, json};
use tixology_ci_ops::{
    BeadsSyncBridge, GithubEventsBridge, QueueWatcherBridge,
    bridges::{
        beads_sync,
        queue_watcher::{self, Rules},
    },
    convert, driver, event, images,
    process::{now_unix_secs, sha256_hex},
    release::{self, SemVer},
    schemas,
};
use tixology_plugin_sdk::{
    BridgeConformanceFixture, BridgeEnvelope, PluginConfig, PluginPlatform, PreflightContext,
    TixPlugin, assert_conformance_passed, run_bridge_conformance,
};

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
    /// Frozen GitHub Actions workflow conversion preview
    #[command(subcommand)]
    Convert(ConvertCmd),
    /// Container image policy and pin verification
    #[command(subcommand)]
    Images(ImagesCmd),
    /// Unified bridge plugin operations (github-events, beads-sync, queue-watcher)
    #[command(subcommand)]
    Bridge(BridgeCmd),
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

#[derive(clap::Subcommand)]
pub enum ConvertCmd {
    /// Generate a read-only deterministic conversion preview for workflows
    Preview {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long)]
        workflow: Option<String>,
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
            Self::Convert(ConvertCmd::Preview { repo, workflow }) => {
                let out = convert::preview_workflows(repo, workflow.as_deref()).map_err(map_err)?;
                print_json(&out)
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
        }
    }
}

#[allow(dead_code)]
fn _unused_semver_check(s: SemVer) -> String {
    s.to_string()
}
