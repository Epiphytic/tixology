use std::{collections::BTreeMap, fs, path::Path, process::Command, time::Duration};

use serde_json::{Value, json};
use tixology_ci_ops::{
    error::{CiOpsError, CiResult},
    process::ProcessOutput,
    review::{
        DetachedReviewServerClient, DetachedReviewTickOutcome, DetachedReviewTickParams,
        DisposableReviewCheckout, ResolvedReviewConfig, ReviewCommandRunner,
        run_detached_review_tick, verify_disposable_git_workspace,
    },
};
use tixology_identity::evidence::checks::{Verdict, verify_review_record};
use tixology_plugin_sdk::{
    HarnessEventMapping, HarnessPlugin, HealthState, HealthStatus, HookBundle, LaunchPlan,
    PluginConfig, PluginError, PluginKind, PluginManifest, PluginPlatform, PreflightContext,
    PreflightReport, TixPlugin, TurnLaunchSpec,
};

fn encode_npub(bytes: &[u8]) -> String {
    const CHARSET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let mut data = Vec::new();
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            data.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        data.push(((acc << (5 - bits)) & 31) as u8);
    }
    let polymod = |values: &[u8]| -> u32 {
        let r#gen = [
            0x3b6a57b2u32,
            0x26508e6d,
            0x1ea119fa,
            0x3d4233dd,
            0x2a1462b3,
        ];
        let mut chk = 1u32;
        for &v in values {
            let b = chk >> 25;
            chk = ((chk & 0x1ffffff) << 5) ^ u32::from(v);
            for (i, g) in r#gen.iter().enumerate() {
                if (b >> i) & 1 != 0 {
                    chk ^= g;
                }
            }
        }
        chk
    };
    let mut expanded = vec![3, 3, 3, 3, 0, 14, 16, 21, 2]; // hrp_expand("npub")
    expanded.extend_from_slice(&data);
    expanded.extend_from_slice(&[0; 6]);
    let pm = polymod(&expanded) ^ 1;
    let mut out = String::from("npub1");
    for d in data {
        out.push(CHARSET[d as usize] as char);
    }
    for i in 0..6 {
        out.push(CHARSET[((pm >> (5 * (5 - i))) & 31) as usize] as char);
    }
    out
}

fn git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(repo)
        .args([
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

fn seed_repo(repo: &Path) -> (String, String, String) {
    git(repo, &["init", "-q", "-b", "main"]);
    fs::write(repo.join("lib.rs"), "pub fn v() -> u32 { 1 }\n").unwrap();
    git(repo, &["add", "."]);
    git(repo, &["commit", "-q", "-m", "base"]);
    let base = git(repo, &["rev-parse", "HEAD"]);
    fs::write(repo.join("lib.rs"), "pub fn v() -> u32 { 2 }\n").unwrap();
    git(repo, &["add", "."]);
    git(repo, &["commit", "-q", "-m", "change"]);
    let head = git(repo, &["rev-parse", "HEAD"]);
    let tree = git(repo, &["rev-parse", "HEAD^{tree}"]);
    (base, head, tree)
}

fn make_manifest(id: &str) -> PluginManifest {
    serde_json::from_value(json!({
        "schema_version": 1,
        "id": id,
        "kind": PluginKind::Harness,
        "version": "1.0.0",
        "display_name": id,
        "description": "test harness",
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
            "secret_scopes": []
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

struct FakeHarness {
    manifest: PluginManifest,
    mapping: HarnessEventMapping,
}

impl FakeHarness {
    fn new() -> Self {
        let mut raw: Value = serde_json::from_str(include_str!(
            "../../../schemas/harness-mappings/v1/claude.json"
        ))
        .unwrap();
        raw["harness_id"] = json!("claude");
        raw["display_name"] = json!("claude");
        raw["executable"] = json!("fake-claude");
        Self {
            manifest: make_manifest("claude"),
            mapping: serde_json::from_value(raw).unwrap(),
        }
    }
}

impl TixPlugin for FakeHarness {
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
            checks: vec![],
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

impl HarnessPlugin for FakeHarness {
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
        Ok(LaunchPlan {
            delivery_id: spec.delivery_id.clone(),
            executable: "fake-claude".into(),
            args: vec!["--print".into()],
            env_refs: BTreeMap::new(),
            replayed: false,
            digest_sha256: "0".repeat(64),
        })
    }
}

struct FakeRunner {
    stdout: Vec<u8>,
    exit_code: i32,
    dirty_checkout: bool,
}

impl ReviewCommandRunner for FakeRunner {
    fn probe_version(&self, _exe: &str, _timeout: Duration) -> CiResult<(Option<String>, String)> {
        Ok((Some("claude".into()), "2.1.356".into()))
    }

    fn run(
        &self,
        _plan: &LaunchPlan,
        workspace: &Path,
        _stdin: &[u8],
        _timeout: Duration,
        _cancelled: &mut dyn FnMut() -> bool,
    ) -> CiResult<ProcessOutput> {
        if self.dirty_checkout {
            fs::write(workspace.join("rogue.txt"), "mutated").unwrap();
        }
        Ok(ProcessOutput {
            status: self.exit_code,
            stdout: self.stdout.clone(),
            stderr: vec![],
            timed_out: false,
            cancelled: false,
            truncated: false,
        })
    }
}

struct FakeDetachedServer {
    queue_rows: Vec<Value>,
    receipts: BTreeMap<String, Value>,
    reviewer_hex: String,
    owner_hex: String,
    last_decision: Option<Value>,
}

impl DetachedReviewServerClient for FakeDetachedServer {
    fn queue(&mut self, _after: Option<&str>) -> CiResult<Value> {
        Ok(json!({ "reviews": self.queue_rows, "next": null }))
    }

    fn inspect(&self, _task_id: &str) -> CiResult<Value> {
        Ok(self.queue_rows[0].clone())
    }

    fn acquire(&mut self, _task_id: &str, body: &Value) -> CiResult<Value> {
        Ok(json!({
            "task_id": "t1",
            "handoff_operation_id": body["handoff_operation_id"],
            "review_generation": "e".repeat(64),
            "state": "reviewing",
            "reviewer": self.reviewer_hex,
        }))
    }

    fn decide(&mut self, task_id: &str, body: &Value) -> CiResult<Value> {
        let receipt = json!({
            "task_id": task_id,
            "handoff_operation_id": body["handoff_operation_id"],
            "operation_id": body["operation_id"],
            "decision": body["decision"],
            "reviewer": self.reviewer_hex,
            "owner": self.owner_hex,
            "state": if body["decision"] == "accepted" { "accepted" } else { "requeued" },
            "requeue_reason": if body["decision"] == "changes_requested" { json!("changes_requested") } else { Value::Null },
            "builder_feedback": body.get("builder_feedback").cloned().unwrap_or(Value::Null),
        });
        self.last_decision = Some(receipt.clone());
        self.receipts.insert(
            body["operation_id"].as_str().unwrap().to_owned(),
            receipt.clone(),
        );
        Ok(receipt)
    }

    fn inspect_receipt(&self, _task_id: &str, op: &str) -> CiResult<Value> {
        self.receipts
            .get(op)
            .cloned()
            .ok_or_else(|| CiOpsError::new("not_found", "receipt missing"))
    }
}

fn preflight_ctx() -> PreflightContext {
    let m = make_manifest("claude");
    let config = PluginConfig {
        plugin_id: m.id.clone(),
        revision: 1,
        values: serde_json::Map::new(),
        secret_refs: BTreeMap::new(),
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
        available_secrets: Default::default(),
        granted_permissions: m.permissions,
        config,
    }
}

fn resolved_cfg() -> ResolvedReviewConfig {
    ResolvedReviewConfig {
        harness: "claude".into(),
        mode: "auto".into(),
        placement: "local".into(),
        signer_ref: "secret://roles/reviewer".into(),
        model: "opus".into(),
        args: vec![],
        max_slots: 1,
        config_digest: "a".repeat(64),
    }
}

#[test]
fn disposable_checkout_refuses_inplace_repo_and_cleans_up_after_use() {
    let repo = tempfile::tempdir().unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let (_base, head, tree) = seed_repo(repo.path());

    // Refuses reviewing in-place on the source repo.
    let err = verify_disposable_git_workspace(repo.path(), repo.path(), &head, &tree).unwrap_err();
    assert_eq!(err.code, "non_disposable_checkout");

    let checkout =
        DisposableReviewCheckout::create(repo.path(), scratch.path(), &head, &tree).unwrap();
    let wt_path = checkout.path().to_path_buf();
    assert!(wt_path.exists());
    assert!(checkout.verify_unmodified().is_ok());
    checkout.cleanup().unwrap();
    assert!(!wt_path.exists());
}

#[test]
fn detached_review_adapter_accepts_signs_dsse_and_tears_down_disposable_checkout() {
    let repo = tempfile::tempdir().unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let (base, head, _tree) = seed_repo(repo.path());
    let owner_sec = format!("{:064x}", 1u8);
    let rev_sec = format!("{:064x}", 2u8);
    let owner_pk = tixology_identity::public_key(&owner_sec).unwrap();
    let rev_pk = tixology_identity::public_key(&rev_sec).unwrap();

    let harness = FakeHarness::new();
    let runner = FakeRunner {
        stdout: serde_json::to_vec(&json!({
            "verdict": "approved",
            "summary": "Clean change verified",
            "model": "claude-opus-4-6",
            "findings": []
        }))
        .unwrap(),
        exit_code: 0,
        dirty_checkout: false,
    };
    let mut server = FakeDetachedServer {
        queue_rows: vec![json!({
            "task_id": "t1",
            "handoff_operation_id": "h1",
            "owner": owner_pk,
            "revision": 1,
            "artifact_head": head,
            "state": "awaiting_review",
            "review_expires_at": null,
        })],
        receipts: BTreeMap::new(),
        reviewer_hex: rev_pk.clone(),
        owner_hex: owner_pk.clone(),
        last_decision: None,
    };

    let outcome = run_detached_review_tick(DetachedReviewTickParams {
        project: "tixology".into(),
        repository: "epiphytic/tixology".into(),
        base_branch: base.clone(),
        pr_number: 811,
        resolved: resolved_cfg(),
        reviewer_pubkey: rev_pk.clone(),
        listener_secret_hex: rev_sec.clone(),
        harness: &harness,
        harness_preflight_ctx: preflight_ctx(),
        runner: &runner,
        server: &mut server,
        source_repo: repo.path().to_path_buf(),
        scratch_root: scratch.path().to_path_buf(),
        instructions: "Review diff carefully".into(),
        lease_seconds: 900,
        timeout: Duration::from_secs(30),
        redaction_literals: vec![],
        now_secs: 1000,
    })
    .unwrap();

    match outcome {
        DetachedReviewTickOutcome::Decided {
            decision,
            signed_review_envelope,
            disposable_cleaned,
            ..
        } => {
            assert_eq!(decision, "accepted");
            assert!(disposable_cleaned);
            let verified =
                verify_review_record(signed_review_envelope.as_bytes(), &rev_pk).unwrap();
            assert_eq!(verified.record().verdict, Verdict::Approved);
            assert_eq!(verified.record().head, head);
        }
        other => panic!("unexpected outcome: {other:?}"),
    }
    assert_eq!(fs::read_dir(scratch.path()).unwrap().count(), 0);

    // Self-review must fail closed even when owner is encoded as npub1.
    let rev_npub = encode_npub(&hex::decode(&rev_pk).unwrap());
    server.queue_rows[0]["owner"] = json!(rev_npub);
    let err = run_detached_review_tick(DetachedReviewTickParams {
        project: "tixology".into(),
        repository: "epiphytic/tixology".into(),
        base_branch: base.clone(),
        pr_number: 811,
        resolved: resolved_cfg(),
        reviewer_pubkey: rev_pk.clone(),
        listener_secret_hex: rev_sec.clone(),
        harness: &harness,
        harness_preflight_ctx: preflight_ctx(),
        runner: &runner,
        server: &mut server,
        source_repo: repo.path().to_path_buf(),
        scratch_root: scratch.path().to_path_buf(),
        instructions: "Review diff carefully".into(),
        lease_seconds: 900,
        timeout: Duration::from_secs(30),
        redaction_literals: vec![],
        now_secs: 1000,
    })
    .unwrap_err();
    assert_eq!(err.code, "forbidden_self_review");

    // Mutating the disposable checkout during review fails and still cleans up.
    server.queue_rows[0]["owner"] = json!(owner_pk);
    let dirty_runner = FakeRunner {
        stdout: serde_json::to_vec(&json!({
            "verdict": "approved",
            "summary": "Mutated",
            "model": "claude-opus-4-6",
            "findings": []
        }))
        .unwrap(),
        exit_code: 0,
        dirty_checkout: true,
    };
    let err = run_detached_review_tick(DetachedReviewTickParams {
        project: "tixology".into(),
        repository: "epiphytic/tixology".into(),
        base_branch: base,
        pr_number: 811,
        resolved: resolved_cfg(),
        reviewer_pubkey: rev_pk,
        listener_secret_hex: rev_sec,
        harness: &harness,
        harness_preflight_ctx: preflight_ctx(),
        runner: &dirty_runner,
        server: &mut server,
        source_repo: repo.path().to_path_buf(),
        scratch_root: scratch.path().to_path_buf(),
        instructions: "Review diff carefully".into(),
        lease_seconds: 900,
        timeout: Duration::from_secs(30),
        redaction_literals: vec![],
        now_secs: 1000,
    })
    .unwrap_err();
    assert_eq!(err.code, "refused");
    assert_eq!(fs::read_dir(scratch.path()).unwrap().count(), 0);
}
