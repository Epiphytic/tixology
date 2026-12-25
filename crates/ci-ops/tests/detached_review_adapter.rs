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
        cancelled: None,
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
        cancelled: None,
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
        cancelled: None,
    })
    .unwrap_err();
    assert_eq!(err.code, "refused");
    assert_eq!(fs::read_dir(scratch.path()).unwrap().count(), 0);
}

#[test]
fn b6_s6_n2_replay_after_expiry_fresh_op_id_three_dot_diff_and_nested_checkout_rejected() {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::{Arc, Mutex};

    let repo = tempfile::tempdir().unwrap();
    let (_base, head, tree) = seed_repo(repo.path());

    // Advance `main` with an unrelated file `later.txt` AFTER branch point `base`.
    git(repo.path(), &["checkout", "-q", "main"]);
    fs::write(repo.path().join("later.txt"), "landed on main later\n").unwrap();
    git(repo.path(), &["add", "later.txt"]);
    git(
        repo.path(),
        &["commit", "-q", "-m", "unrelated main commit"],
    );
    let moved_main = git(repo.path(), &["rev-parse", "HEAD"]);

    // N2: Nested checkout inside source_repo must be rejected.
    let nested_dir = repo.path().join("nested-review-wt");
    git(
        repo.path(),
        &[
            "worktree",
            "add",
            "--detach",
            nested_dir.to_str().unwrap(),
            &head,
        ],
    );
    let err = verify_disposable_git_workspace(&nested_dir, repo.path(), &head, &tree).unwrap_err();
    assert_eq!(err.code, "non_disposable_checkout");
    git(
        repo.path(),
        &[
            "worktree",
            "remove",
            "--force",
            nested_dir.to_str().unwrap(),
        ],
    );

    // N2: Scratch root created by DisposableReviewCheckout::create must be 0700.
    let scratch_parent = tempfile::tempdir().unwrap();
    let fresh_scratch = scratch_parent.path().join("scratch-0700");
    let co = DisposableReviewCheckout::create(repo.path(), &fresh_scratch, &head, &tree).unwrap();
    let mode = fs::metadata(&fresh_scratch).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, 0o700, "scratch root must be mode 0700");
    co.cleanup().unwrap();

    // B6 + S6: Capture acquire operation_ids and stdin prompt diff.
    struct CapturingServer {
        inner: FakeDetachedServer,
        acquire_ops: Vec<String>,
        generations: Vec<String>,
    }
    impl DetachedReviewServerClient for CapturingServer {
        fn queue(&mut self, after: Option<&str>) -> CiResult<Value> {
            self.inner.queue(after)
        }
        fn inspect(&self, task_id: &str) -> CiResult<Value> {
            self.inner.inspect(task_id)
        }
        fn acquire(&mut self, _task_id: &str, body: &Value) -> CiResult<Value> {
            let op = body["operation_id"].as_str().unwrap().to_owned();
            // Simulate real server replay semantics: same op_id returns old dead generation!
            if let Some(pos) = self.acquire_ops.iter().position(|x| x == &op) {
                return Ok(json!({
                    "task_id": "t1",
                    "handoff_operation_id": body["handoff_operation_id"],
                    "review_generation": self.generations[pos],
                    "state": "reviewing",
                    "reviewer": self.inner.reviewer_hex,
                }));
            }
            let generation = format!("{:064x}", self.generations.len() + 1);
            self.acquire_ops.push(op);
            self.generations.push(generation.clone());
            Ok(json!({
                "task_id": "t1",
                "handoff_operation_id": body["handoff_operation_id"],
                "review_generation": generation,
                "state": "reviewing",
                "reviewer": self.inner.reviewer_hex,
            }))
        }
        fn decide(&mut self, task_id: &str, body: &Value) -> CiResult<Value> {
            self.inner.decide(task_id, body)
        }
        fn inspect_receipt(&self, task_id: &str, op: &str) -> CiResult<Value> {
            self.inner.inspect_receipt(task_id, op)
        }
    }

    struct PromptCaptureRunner {
        prompts: Arc<Mutex<Vec<String>>>,
        exit_code: i32,
    }
    impl ReviewCommandRunner for PromptCaptureRunner {
        fn probe_version(&self, _exe: &str, _t: Duration) -> CiResult<(Option<String>, String)> {
            Ok((Some("claude".into()), "2.1.356".into()))
        }
        fn run(
            &self,
            _plan: &LaunchPlan,
            _ws: &Path,
            stdin: &[u8],
            _t: Duration,
            _c: &mut dyn FnMut() -> bool,
        ) -> CiResult<ProcessOutput> {
            self.prompts
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(stdin).into_owned());
            Ok(ProcessOutput {
                status: self.exit_code,
                stdout: serde_json::to_vec(&json!({
                    "verdict": "approved",
                    "summary": "Looks good",
                    "model": "claude-opus-4-6",
                    "findings": []
                }))
                .unwrap(),
                stderr: vec![],
                timed_out: false,
                cancelled: false,
                truncated: false,
            })
        }
    }

    let owner_sec = format!("{:064x}", 1u64);
    let rev_sec = format!("{:064x}", 2u64);
    let owner_pk = tixology_identity::public_key(&owner_sec).unwrap();
    let rev_pk = tixology_identity::public_key(&rev_sec).unwrap();
    let mut server = CapturingServer {
        inner: FakeDetachedServer {
            queue_rows: vec![json!({
                "task_id": "t1",
                "handoff_operation_id": "h-1",
                "owner": owner_pk,
                "artifact_head": head,
                "revision": 1,
                "state": "awaiting_review",
                "protocol": "detached-review-v1",
                "supported": true,
            })],
            receipts: BTreeMap::new(),
            reviewer_hex: rev_pk.clone(),
            owner_hex: owner_pk,
            last_decision: None,
        },
        acquire_ops: vec![],
        generations: vec![],
    };
    let prompts = Arc::new(Mutex::new(Vec::new()));
    let harness = FakeHarness::new();

    // Attempt 1: times out / fails inconclusive after acquire.
    let fail_runner = PromptCaptureRunner {
        prompts: prompts.clone(),
        exit_code: 1,
    };
    let out1 = run_detached_review_tick(DetachedReviewTickParams {
        project: "tixology".into(),
        repository: "epiphytic/tixology".into(),
        base_branch: moved_main.clone(),
        pr_number: 811,
        resolved: resolved_cfg(),
        reviewer_pubkey: rev_pk.clone(),
        listener_secret_hex: rev_sec.clone(),
        harness: &harness,
        harness_preflight_ctx: preflight_ctx(),
        runner: &fail_runner,
        server: &mut server,
        source_repo: repo.path().to_path_buf(),
        scratch_root: fresh_scratch.clone(),
        instructions: "Review diff carefully".into(),
        lease_seconds: 900,
        timeout: Duration::from_secs(30),
        redaction_literals: vec![],
        now_secs: 1000,
        cancelled: None,
    })
    .unwrap();
    assert!(matches!(
        out1,
        DetachedReviewTickOutcome::Inconclusive { .. }
    ));

    // Simulate lease expiry so row is re-acquired on attempt 2.
    server.inner.queue_rows[0]["state"] = json!("reviewing");
    server.inner.queue_rows[0]["review_expires_at"] = json!(900);

    // Attempt 2: succeeds with fresh operation_id and fresh review_generation!
    let ok_runner = PromptCaptureRunner {
        prompts: prompts.clone(),
        exit_code: 0,
    };
    let out2 = run_detached_review_tick(DetachedReviewTickParams {
        project: "tixology".into(),
        repository: "epiphytic/tixology".into(),
        base_branch: moved_main,
        pr_number: 811,
        resolved: resolved_cfg(),
        reviewer_pubkey: rev_pk,
        listener_secret_hex: rev_sec,
        harness: &harness,
        harness_preflight_ctx: preflight_ctx(),
        runner: &ok_runner,
        server: &mut server,
        source_repo: repo.path().to_path_buf(),
        scratch_root: fresh_scratch,
        instructions: "Review diff carefully".into(),
        lease_seconds: 900,
        timeout: Duration::from_secs(30),
        redaction_literals: vec![],
        now_secs: 1000,
        cancelled: None,
    })
    .unwrap();
    assert!(matches!(out2, DetachedReviewTickOutcome::Decided { .. }));

    assert_eq!(
        server.acquire_ops.len(),
        2,
        "must issue two distinct acquire operation_ids"
    );
    assert_ne!(
        server.acquire_ops[0], server.acquire_ops[1],
        "B6: post-expiry re-acquisition must use a fresh operation_id"
    );
    let captured_prompt = &prompts.lock().unwrap()[1];
    assert!(
        !captured_prompt.contains("later.txt"),
        "S6: 3-dot diff base...head must not include unrelated commits landed on main: {captured_prompt}"
    );
}

#[test]
fn r4_r13_cancellation_aborts_before_decide_and_nested_scratch_rejected_before_acquire() {
    let repo = tempfile::tempdir().unwrap();
    let (base, head, _tree) = seed_repo(repo.path());
    let scratch = tempfile::tempdir().unwrap();
    let owner_sec = format!("{:064x}", 1u64);
    let rev_sec = format!("{:064x}", 2u64);
    let owner_pk = tixology_identity::public_key(&owner_sec).unwrap();
    let rev_pk = tixology_identity::public_key(&rev_sec).unwrap();
    let harness = FakeHarness::new();

    // R13: Non-existent scratch_root inside source_repo must fail BEFORE acquire and leave no dir.
    let nested_scratch = repo.path().join("does-not-exist-nested");
    struct CountingServer {
        inner: FakeDetachedServer,
        acquires: usize,
        decides: usize,
    }
    impl DetachedReviewServerClient for CountingServer {
        fn queue(&mut self, a: Option<&str>) -> CiResult<Value> {
            self.inner.queue(a)
        }
        fn inspect(&self, t: &str) -> CiResult<Value> {
            self.inner.inspect(t)
        }
        fn acquire(&mut self, t: &str, b: &Value) -> CiResult<Value> {
            self.acquires += 1;
            self.inner.acquire(t, b)
        }
        fn decide(&mut self, t: &str, b: &Value) -> CiResult<Value> {
            self.decides += 1;
            self.inner.decide(t, b)
        }
        fn inspect_receipt(&self, t: &str, op: &str) -> CiResult<Value> {
            self.inner.inspect_receipt(t, op)
        }
    }
    let mut server = CountingServer {
        inner: FakeDetachedServer {
            queue_rows: vec![json!({
                "task_id": "t1",
                "handoff_operation_id": "h-1",
                "owner": owner_pk,
                "artifact_head": head,
                "revision": 1,
                "state": "awaiting_review",
                "protocol": "detached-review-v1",
                "supported": true,
            })],
            receipts: BTreeMap::new(),
            reviewer_hex: rev_pk.clone(),
            owner_hex: owner_pk,
            last_decision: None,
        },
        acquires: 0,
        decides: 0,
    };
    let runner = FakeRunner {
        stdout: serde_json::to_vec(&json!({
            "verdict": "approved",
            "summary": "Clean",
            "model": "claude-opus-4-6",
            "findings": []
        }))
        .unwrap(),
        exit_code: 0,
        dirty_checkout: false,
    };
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
        scratch_root: nested_scratch.clone(),
        instructions: "Review diff carefully".into(),
        lease_seconds: 900,
        timeout: Duration::from_secs(30),
        redaction_literals: vec![],
        now_secs: 1000,
        cancelled: None,
    })
    .unwrap_err();
    assert_eq!(err.code, "non_disposable_checkout");
    assert_eq!(
        server.acquires, 0,
        "R13: must not acquire lease before scratch check"
    );
    assert!(
        !nested_scratch.exists(),
        "R13: must not create nested scratch directory"
    );

    // N4: Non-existent RELATIVE scratch_root (`scratch-new`) when cwd is inside source_repo
    // must ALSO fail BEFORE acquire and leave no directory.
    let orig_cwd = std::env::current_dir().unwrap();
    struct CwdGuard(std::path::PathBuf);
    impl Drop for CwdGuard {
        fn drop(&mut self) {
            let _ = std::env::set_current_dir(&self.0);
        }
    }
    let _cwd_guard = CwdGuard(orig_cwd);
    std::env::set_current_dir(repo.path()).unwrap();
    let rel_scratch = Path::new("scratch-new");
    let err_rel = run_detached_review_tick(DetachedReviewTickParams {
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
        scratch_root: rel_scratch.to_path_buf(),
        instructions: "Review diff carefully".into(),
        lease_seconds: 900,
        timeout: Duration::from_secs(30),
        redaction_literals: vec![],
        now_secs: 1000,
        cancelled: None,
    })
    .unwrap_err();
    assert_eq!(err_rel.code, "non_disposable_checkout");
    assert_eq!(
        server.acquires, 0,
        "N4: must not acquire lease for relative nested scratch_root"
    );
    assert!(!repo.path().join("scratch-new").exists());
    drop(_cwd_guard);

    // Lexical `..` normalization: `nope/../<repo>/new` (where `nope` does not exist)
    // must ALSO fail BEFORE acquire!
    let repo_name = repo.path().file_name().unwrap().to_owned();
    let repo_parent = repo.path().parent().unwrap();
    let dotdot_scratch = repo_parent
        .join("nope")
        .join("..")
        .join(repo_name)
        .join("new");
    let err_dd = run_detached_review_tick(DetachedReviewTickParams {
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
        scratch_root: dotdot_scratch,
        instructions: "Review diff carefully".into(),
        lease_seconds: 900,
        timeout: Duration::from_secs(30),
        redaction_literals: vec![],
        now_secs: 1000,
        cancelled: None,
    })
    .unwrap_err();
    assert_eq!(err_dd.code, "non_disposable_checkout");
    assert_eq!(
        server.acquires, 0,
        "must not acquire lease for lexically nested `..` scratch_root"
    );

    // N1: Symlink `<ext>/link -> <repo>/sub` followed by `../new` must ALSO be rejected
    // before acquire (component-by-component symlink resolution before handling `..`)!
    let sub_in_repo = repo.path().join("sub");
    fs::create_dir_all(&sub_in_repo).unwrap();
    let ext_dir = tempfile::tempdir().unwrap();
    let link_path = ext_dir.path().join("link");
    std::os::unix::fs::symlink(&sub_in_repo, &link_path).unwrap();
    let symlink_dotdot = link_path.join("..").join("new");
    let err_sym = run_detached_review_tick(DetachedReviewTickParams {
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
        scratch_root: symlink_dotdot,
        instructions: "Review diff carefully".into(),
        lease_seconds: 900,
        timeout: Duration::from_secs(30),
        redaction_literals: vec![],
        now_secs: 1000,
        cancelled: None,
    })
    .unwrap_err();
    assert_eq!(err_sym.code, "non_disposable_checkout");
    assert_eq!(
        server.acquires, 0,
        "N1: must not acquire lease for symlink+`..` scratch_root resolving into source_repo"
    );
    assert!(!repo.path().join("new").exists());

    // R4: Cancellation after runner completes must abort as review_cancelled WITHOUT deciding!
    let mut cancel_now = || true;
    let out = run_detached_review_tick(DetachedReviewTickParams {
        project: "tixology".into(),
        repository: "epiphytic/tixology".into(),
        base_branch: base,
        pr_number: 811,
        resolved: resolved_cfg(),
        reviewer_pubkey: rev_pk,
        listener_secret_hex: rev_sec,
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
        cancelled: Some(&mut cancel_now),
    })
    .unwrap();
    match out {
        DetachedReviewTickOutcome::Inconclusive { reason, .. } => {
            assert_eq!(reason, "review_cancelled");
        }
        other => panic!("expected review_cancelled, got {other:?}"),
    }
    assert_eq!(
        server.decides, 0,
        "R4: cancelled tick must never post decision"
    );
}
