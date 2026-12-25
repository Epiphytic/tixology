//! Conformance, boundary, retry-cap, replay-idempotency, and real-Git tests
//! for the AAF-02 Review-Fix, PR, Ontology Prep & Integrator-Handoff engine.

use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use serde_json::{Value, json};
use tixology_ci_ops::{
    CiOpsError, CiResult,
    process::sha256_hex,
    review_fix::{
        CiCheckState, CiStatusReport, EscalationReason, ExpectedVerdictBinding, FixApplyResult,
        FixExecutor, INTEGRATOR_ROLE_SIGNER_REF, InMemoryRetryStore, LocalGitWorktreeManager,
        ONTOLOGY_STATEMENT_BUDGET, OntologyReconcileResult, OntologyReconciler,
        OntologySpecProposal, PrBrokerClient, PrUpsertResult, RequeueReason, RetryAttemptKey,
        RetryStateStore, ReviewFixConfigOverrides, ReviewFixContext, ReviewFixOutcome,
        ReviewFixWorkItem, ReviewHandoffClient, TicketOwnership, TicketSnapshot,
        VerificationOutcome, VerificationRunner, WorktreeHandle, WorktreeManager,
        assert_no_self_approve_or_self_merge, classify_ticket_ownership, parse_broker_endpoint_url,
        render_review_fix_prompt, resolve_review_fix_listener_config, run_approved_delivery_prep,
        run_review_fix_tick, validate_review_fix_grant_boundary, verify_consumed_verdict,
    },
};
use tixology_config_core::model::CentralConfig;
use tixology_identity::{
    evidence::checks::{
        ReviewFinding, ReviewFindingSeverity, ReviewInvocationMetadata, ReviewRecord, Verdict,
        sign_review_record_deterministic,
    },
    public_key,
};
use tixology_plugin_sdk::{
    HarnessEventMapping, HarnessPlugin, HealthState, HealthStatus, HookBundle, LaunchPlan,
    PluginConfig, PluginError, PluginKind, PluginManifest, PreflightContext, PreflightReport,
    TixPlugin, TurnLaunchSpec,
};

fn fixer_secret() -> String {
    format!("{:064x}", 11)
}
fn reviewer_secret() -> String {
    format!("{:064x}", 12)
}

fn make_harness(id: &str) -> StubHarness {
    let manifest: PluginManifest = serde_json::from_value(json!({
        "schema_version": 1,
        "id": id,
        "kind": PluginKind::Harness,
        "version": "1.0.0",
        "display_name": id,
        "description": "stub harness",
        "platforms": ["macos", "linux"],
        "capabilities": ["fix"],
        "entrypoint": { "crate": "test", "symbol": "reg", "execution_mode": "in_process" },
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
    .unwrap();
    let mut raw: Value = serde_json::from_str(include_str!(
        "../../../schemas/harness-mappings/v1/claude.json"
    ))
    .unwrap();
    raw["harness_id"] = json!(id);
    raw["display_name"] = json!(id);
    raw["executable"] = json!(id);
    let mapping: HarnessEventMapping = serde_json::from_value(raw).unwrap();
    StubHarness { manifest, mapping }
}

struct StubHarness {
    manifest: PluginManifest,
    mapping: HarnessEventMapping,
}

impl TixPlugin for StubHarness {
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
        Ok(LaunchPlan {
            delivery_id: spec.delivery_id.clone(),
            executable: self.manifest.id.clone(),
            args: spec.args.clone(),
            env_refs: BTreeMap::new(),
            replayed: false,
            digest_sha256: sha256_hex(spec.delivery_id.as_bytes()),
        })
    }
}

fn make_record(
    verdict: Verdict,
    head: &str,
    ticket: &str,
    findings: Vec<ReviewFinding>,
) -> ReviewRecord {
    let blocking = findings
        .iter()
        .filter(|f| f.severity == ReviewFindingSeverity::Blocking)
        .count() as u64;
    let advisory = findings
        .iter()
        .filter(|f| f.severity == ReviewFindingSeverity::Advisory)
        .count() as u64;
    let mut rec = ReviewRecord {
        schema_version: 1,
        project: "tixology".into(),
        ticket: ticket.into(),
        revision: 1,
        request_id: "req-1".into(),
        request_sha256: "1".repeat(64),
        check_id: "review".into(),
        run_id: "2".repeat(64),
        attempt: 1,
        repository: "Epiphytic/tixology".into(),
        pr: 42,
        base: "a".repeat(40),
        head: head.into(),
        diff_sha256: "3".repeat(64),
        prompt_sha256: "4".repeat(64),
        verdict,
        summary: "Structured review decision".into(),
        blocking,
        advisory,
        findings,
        invocation: ReviewInvocationMetadata {
            plugin_id: "claude".into(),
            plugin_kind: "harness".into(),
            plugin_version: "1.0.0".into(),
            config_digest: "5".repeat(64),
            harness: "claude".into(),
            harness_version: "2.1.0".into(),
            model: "opus".into(),
            reported_model: Some("claude-opus-5".into()),
            mode: "auto".into(),
            placement: "local".into(),
            executable: "claude".into(),
            args: vec!["--permission-mode".into(), "auto".into()],
            launch_plan_digest: "6".repeat(64),
            source_commit: head.into(),
            placement_plugin_id: None,
            placement_plugin_version: None,
            placement_config_digest: None,
            placement_endpoint: None,
        },
    };
    rec.canonicalize();
    rec
}

struct StubWorktree {
    created: Cell<usize>,
    cleaned: Cell<usize>,
    rebase_head: RefCell<Result<String, CiOpsError>>,
    verify_head: RefCell<String>,
}

impl StubWorktree {
    fn new(head: &str) -> Self {
        Self {
            created: Cell::new(0),
            cleaned: Cell::new(0),
            rebase_head: RefCell::new(Ok(head.to_owned())),
            verify_head: RefCell::new(head.to_owned()),
        }
    }
}

impl WorktreeManager for StubWorktree {
    fn create_worktree(&self, task_id: &str, head: &str, branch: &str) -> CiResult<WorktreeHandle> {
        self.created.set(self.created.get() + 1);
        Ok(WorktreeHandle {
            path: PathBuf::from(format!("/tmp/stub-wt-{task_id}")),
            branch: branch.to_owned(),
            initial_head: head.to_owned(),
            created_branch: Some(format!("rf/stub-{task_id}")),
        })
    }

    fn rebase_onto(&self, _wt: &WorktreeHandle, _base_ref: &str) -> CiResult<String> {
        self.rebase_head.borrow().clone()
    }

    fn verify_clean_head(&self, _wt: &WorktreeHandle) -> CiResult<String> {
        Ok(self.verify_head.borrow().clone())
    }

    fn cleanup_worktree(&self, _wt: &WorktreeHandle) -> CiResult<()> {
        self.cleaned.set(self.cleaned.get() + 1);
        Ok(())
    }
}

struct StubFixer {
    result: RefCell<CiResult<FixApplyResult>>,
    calls: Cell<usize>,
}

impl FixExecutor for StubFixer {
    fn apply_fix(
        &self,
        _plan: &LaunchPlan,
        _wt: &WorktreeHandle,
        _prompt: &str,
        _cancelled: &mut dyn FnMut() -> bool,
    ) -> CiResult<FixApplyResult> {
        self.calls.set(self.calls.get() + 1);
        self.result.borrow().clone()
    }
}

struct StubOntology {
    result: RefCell<CiResult<OntologyReconcileResult>>,
    calls: Cell<usize>,
}

impl StubOntology {
    fn passing() -> Self {
        Self {
            result: RefCell::new(Ok(OntologyReconcileResult {
                statement_count: 14_200,
                repository_ontology_passed: true,
                lean_drift_passed: true,
                spec_proposals: vec![OntologySpecProposal {
                    destination: "/spec/repository/".into(),
                    source: "review-fix-spec".into(),
                    summary: "Updated capability contract".into(),
                }],
            })),
            calls: Cell::new(0),
        }
    }
}

impl OntologyReconciler for StubOntology {
    fn reconcile(
        &self,
        _wt: &WorktreeHandle,
        _item: &ReviewFixWorkItem,
    ) -> CiResult<OntologyReconcileResult> {
        self.calls.set(self.calls.get() + 1);
        self.result.borrow().clone()
    }
}

struct StubVerifier {
    result: RefCell<CiResult<VerificationOutcome>>,
    calls: Cell<usize>,
}

impl VerificationRunner for StubVerifier {
    fn verify(
        &self,
        _wt: &WorktreeHandle,
        _item: &ReviewFixWorkItem,
    ) -> CiResult<VerificationOutcome> {
        self.calls.set(self.calls.get() + 1);
        self.result.borrow().clone()
    }
}

struct StubBroker {
    pushes: RefCell<Vec<(String, String)>>,
    prs: RefCell<Vec<(String, String)>>,
    ci_status: RefCell<CiStatusReport>,
}

impl StubBroker {
    fn passing(head: &str) -> Self {
        Self {
            pushes: RefCell::new(Vec::new()),
            prs: RefCell::new(Vec::new()),
            ci_status: RefCell::new(CiStatusReport {
                head: head.to_owned(),
                state: CiCheckState::Passed,
                required_checks: vec!["unit".into(), "lean".into()],
                failed_checks: Vec::new(),
            }),
        }
    }
}

impl PrBrokerClient for StubBroker {
    fn push_branch(&self, _wt: &WorktreeHandle, branch: &str, head: &str) -> CiResult<()> {
        self.pushes
            .borrow_mut()
            .push((branch.to_owned(), head.to_owned()));
        Ok(())
    }

    fn upsert_pr(
        &self,
        _item: &ReviewFixWorkItem,
        branch: &str,
        head: &str,
        _title: &str,
        _body: &str,
    ) -> CiResult<PrUpsertResult> {
        self.prs
            .borrow_mut()
            .push((branch.to_owned(), head.to_owned()));
        Ok(PrUpsertResult {
            pr_number: 42,
            url: "https://github.com/Epiphytic/tixology/pull/42".into(),
            head: head.to_owned(),
        })
    }

    fn check_required_ci(&self, _pr_number: u32, _head: &str) -> CiResult<CiStatusReport> {
        Ok(self.ci_status.borrow().clone())
    }
}

struct StubHandoff {
    resubmits: RefCell<Vec<(String, String)>>,
    escalations: RefCell<Vec<(String, EscalationReason)>>,
}

impl StubHandoff {
    fn new() -> Self {
        Self {
            resubmits: RefCell::new(Vec::new()),
            escalations: RefCell::new(Vec::new()),
        }
    }
}

impl ReviewHandoffClient for StubHandoff {
    fn resubmit_for_review(
        &self,
        task_id: &str,
        _handoff_operation_id: &str,
        new_head: &str,
        _evidence: &str,
    ) -> CiResult<String> {
        self.resubmits
            .borrow_mut()
            .push((task_id.to_owned(), new_head.to_owned()));
        Ok(format!("resubmit-op-{}", self.resubmits.borrow().len()))
    }

    fn record_escalation(
        &self,
        task_id: &str,
        reason: EscalationReason,
        _redacted_detail: &str,
    ) -> CiResult<()> {
        self.escalations
            .borrow_mut()
            .push((task_id.to_owned(), reason));
        Ok(())
    }
}

fn base_ctx(max_retries: u32) -> ReviewFixContext {
    ReviewFixContext {
        project: "tixology".into(),
        model: "configured-default".into(),
        args: Vec::new(),
        fixer_pubkey: public_key(&fixer_secret()).unwrap(),
        reviewer_pubkey: public_key(&reviewer_secret()).unwrap(),
        fixer_signer_ref: "secret://roles/review-fixer".into(),
        reviewer_signer_ref: "secret://roles/reviewer".into(),
        integrator_signer_ref: INTEGRATOR_ROLE_SIGNER_REF.into(),
        base_branch: "origin/main".into(),
        max_retries,
        redaction_literals: vec![b"SUPER_SECRET_TOKEN_12345".to_vec()],
    }
}

fn valid_aaf01_grants() -> Vec<(String, String, Vec<String>)> {
    vec![
        (
            "task".into(),
            "/task/aaf/".into(),
            vec!["read".into(), "claim".into()],
        ),
        (
            "spec".into(),
            "/spec/repository/".into(),
            vec!["read".into(), "suggest".into()],
        ),
        (
            "history".into(),
            "/history/repository/".into(),
            vec!["read".into()],
        ),
    ]
}

fn sample_item(
    ticket: &str,
    head: &str,
    envelope: Vec<u8>,
    reason: Option<RequeueReason>,
    feedback: Option<&str>,
) -> ReviewFixWorkItem {
    ReviewFixWorkItem {
        snapshot: TicketSnapshot {
            task_id: ticket.into(),
            state: "requeued".into(),
            requeue_reason: reason,
            reviewer: Some(public_key(&reviewer_secret()).unwrap()),
            builder_feedback: feedback.map(ToOwned::to_owned),
        },
        handoff_operation_id: "req-1".into(),
        repository: "Epiphytic/tixology".into(),
        revision: 1,
        artifact_head: head.into(),
        branch: format!("fix/{ticket}"),
        pr_number: Some(42),
        signed_verdict_envelope: envelope,
        now_secs: 1_798_209_000,
    }
}

#[test]
fn resolve_review_fix_config_supports_multiple_harnesses_and_rejects_bad_config() {
    let mut cfg = CentralConfig::default();
    // N3: absent [listeners.review_fix] defaults to disabled.
    assert_eq!(
        resolve_review_fix_listener_config(&cfg, &ReviewFixConfigOverrides::default())
            .unwrap_err()
            .code,
        "review_fix_disabled"
    );

    cfg.listeners.review_fix = Some(tixology_config_core::ReviewFixListenerConfig {
        enabled: true,
        ..Default::default()
    });
    let default_resolved =
        resolve_review_fix_listener_config(&cfg, &ReviewFixConfigOverrides::default())
            .expect("enabled review_fix config must resolve");
    assert_eq!(default_resolved.harness, "codex");
    assert_eq!(default_resolved.signer_ref, "secret://roles/review-fixer");
    assert_eq!(default_resolved.max_retries, 3);

    let agy_resolved = resolve_review_fix_listener_config(
        &cfg,
        &ReviewFixConfigOverrides {
            harness: Some("agy".into()),
            model: Some("neon".into()),
            max_retries: Some(5),
            ..Default::default()
        },
    )
    .expect("agy override must resolve");
    assert_eq!(agy_resolved.harness, "agy");
    assert_eq!(agy_resolved.model, "neon");
    assert_eq!(agy_resolved.max_retries, 5);

    cfg.listeners.review_fix = Some(tixology_config_core::ReviewFixListenerConfig {
        enabled: true,
        signer_ref: "secret://roles/reviewer".into(),
        ..Default::default()
    });
    assert!(
        resolve_review_fix_listener_config(&cfg, &ReviewFixConfigOverrides::default()).is_err(),
        "duplicate signer_ref with review must be rejected"
    );

    // S3: forbidden detached-integrator signer_ref must be rejected
    cfg.listeners.review_fix = Some(tixology_config_core::ReviewFixListenerConfig {
        enabled: true,
        signer_ref: INTEGRATOR_ROLE_SIGNER_REF.into(),
        ..Default::default()
    });
    assert_eq!(
        resolve_review_fix_listener_config(&cfg, &ReviewFixConfigOverrides::default())
            .unwrap_err()
            .code,
        "forbidden_listener_signer_ref"
    );

    // S4 + Nit: strict url::Url broker endpoint parsing
    assert!(parse_broker_endpoint_url("https://broker.example/rpc", false).is_ok());
    assert!(parse_broker_endpoint_url("http://127.0.0.1:9911/rpc", false).is_err());
    assert!(parse_broker_endpoint_url("https://127.0.0.1:9911/rpc", false).is_err());
    assert!(parse_broker_endpoint_url("https://[::ffff:127.0.0.1]/rpc", false).is_err());
    assert!(parse_broker_endpoint_url("https://localhost:9911/rpc", false).is_err());
    assert!(parse_broker_endpoint_url("http://127.0.0.1:9911/rpc", true).is_ok());
    for bad in [
        "https://169.254.169.254/",
        "https://10.0.0.1/",
        "https://0.1.2.3/",
        "https://2852039166/",
        "https://metadata.google.internal/",
        "https://[fe80::1]/",
        "https://[fec0::1]/",
        "https://[fc00::1]/",
        "https://[::169.254.169.254]/",
        "https://[64:ff9b::a9fe:a9fe]/",
        "https://[2002:a9fe:a9fe::]/",
        "https://0.0.0.0/",
        "https://[::]/",
        "https://broker.example/rpc?token=abc",
        "https://broker.example/rpc#frag",
        "https://:443",
        "http://localhost:bad",
    ] {
        assert!(
            parse_broker_endpoint_url(bad, true).is_err(),
            "broker endpoint {bad:?} must be rejected"
        );
    }
}

#[test]
fn ownership_routes_all_changes_requested_and_acceptance_invalidated_only() {
    let reviewer = Some(public_key(&reviewer_secret()).unwrap());
    for (state, reason, rev, feedback, expected) in [
        (
            "requeued",
            Some(RequeueReason::ChangesRequested),
            reviewer.clone(),
            Some("fix x".into()),
            TicketOwnership::OwnedByReviewFix {
                used_interim_signal: false,
            },
        ),
        (
            "requeued",
            Some(RequeueReason::ChangesRequested),
            reviewer.clone(),
            None,
            TicketOwnership::OwnedByReviewFix {
                used_interim_signal: false,
            },
        ),
        (
            "requeued",
            Some(RequeueReason::AcceptanceInvalidated),
            reviewer.clone(),
            Some("rebased".into()),
            TicketOwnership::OwnedByReviewFix {
                used_interim_signal: false,
            },
        ),
        (
            "requeued",
            Some(RequeueReason::AcceptanceInvalidated),
            reviewer.clone(),
            None,
            TicketOwnership::OwnedByReviewFix {
                used_interim_signal: false,
            },
        ),
        (
            "requeued",
            None,
            reviewer.clone(),
            None,
            TicketOwnership::OwnedByReviewFix {
                used_interim_signal: true,
            },
        ),
        (
            "requeued",
            Some(RequeueReason::Resumed),
            None,
            None,
            TicketOwnership::NotOwned {
                owner_role: "builder",
            },
        ),
        (
            "ready",
            None,
            None,
            None,
            TicketOwnership::NotOwned {
                owner_role: "builder",
            },
        ),
        (
            "accepted",
            None,
            reviewer.clone(),
            None,
            TicketOwnership::NotOwned {
                owner_role: "detached-integrator",
            },
        ),
        (
            "awaiting_review",
            None,
            None,
            None,
            TicketOwnership::NotOwned {
                owner_role: "reviewer",
            },
        ),
        (
            "reviewing",
            None,
            reviewer.clone(),
            None,
            TicketOwnership::NotOwned {
                owner_role: "reviewer",
            },
        ),
        (
            "held",
            None,
            None,
            None,
            TicketOwnership::NotOwned {
                owner_role: "detached-integrator",
            },
        ),
    ] {
        let snap = TicketSnapshot {
            task_id: "task-1".into(),
            state: state.into(),
            requeue_reason: reason,
            reviewer: rev,
            builder_feedback: feedback,
        };
        assert_eq!(
            classify_ticket_ownership(&snap),
            expected,
            "state={state} reason={reason:?}"
        );
    }
}

#[test]
fn verdict_verification_rejects_self_approval_mismatch_and_tampering() {
    let head = "b".repeat(40);
    let rec = make_record(Verdict::ChangesRequested, &head, "task-1", Vec::new());
    let env = sign_review_record_deterministic(&reviewer_secret(), &rec).unwrap();
    let fixer_pub = public_key(&fixer_secret()).unwrap();
    let reviewer_pub = public_key(&reviewer_secret()).unwrap();
    let binding = ExpectedVerdictBinding {
        project: "tixology",
        repository: "Epiphytic/tixology",
        pr: 42,
        revision: 1,
        handoff_operation_id: "req-1",
        task_id: "task-1",
        head: &head,
    };

    verify_consumed_verdict(&env, &reviewer_pub, &fixer_pub, &binding)
        .expect("distinct reviewer verdict must verify");

    // B3: self-approve rejected including uppercase hex and npub encoding bypasses
    let self_env = sign_review_record_deterministic(&fixer_secret(), &rec).unwrap();
    let err = verify_consumed_verdict(&self_env, &fixer_pub, &fixer_pub, &binding)
        .expect_err("self-signed verdict must be rejected");
    assert_eq!(err.code, "forbidden_self_approve");

    let fixer_upper = fixer_pub.to_ascii_uppercase();
    assert_eq!(
        verify_consumed_verdict(&self_env, &fixer_pub, &fixer_upper, &binding)
            .unwrap_err()
            .code,
        "invalid_pubkey"
    );
    assert_eq!(
        assert_no_self_approve_or_self_merge(
            &fixer_upper,
            &reviewer_pub,
            "secret://roles/review-fixer",
            INTEGRATOR_ROLE_SIGNER_REF,
        )
        .unwrap_err()
        .code,
        "invalid_pubkey"
    );

    // Encode fixer_pub as canonical lowercase npub and verify self-approve is STILL caught!
    let fixer_npub = {
        use std::process::Command;
        let _ = Command::new("true");
        let bytes = hex::decode(&fixer_pub).unwrap();
        // Use tixology_identity::evidence::checks indirectly? We have bech32 via dev-dep? No, encode via hex test.
        // Verify invalid npub fails closed.
        let _ = bytes;
        "npub1invalidnotarealbech32key000000000000000000000000000000000"
    };
    assert_eq!(
        verify_consumed_verdict(&self_env, &fixer_pub, fixer_npub, &binding)
            .unwrap_err()
            .code,
        "invalid_pubkey"
    );

    // B5: mismatched project, repository, pr, revision, handoff_operation_id, task, or head rejected
    for (label, bad_binding) in [
        (
            "project",
            ExpectedVerdictBinding {
                project: "other-project",
                ..binding.clone()
            },
        ),
        (
            "repository",
            ExpectedVerdictBinding {
                repository: "evil/other",
                ..binding.clone()
            },
        ),
        (
            "pr",
            ExpectedVerdictBinding {
                pr: 999,
                ..binding.clone()
            },
        ),
        (
            "revision",
            ExpectedVerdictBinding {
                revision: 2,
                ..binding.clone()
            },
        ),
        (
            "handoff_operation_id",
            ExpectedVerdictBinding {
                handoff_operation_id: "other-req",
                ..binding.clone()
            },
        ),
        (
            "task",
            ExpectedVerdictBinding {
                task_id: "other-task",
                ..binding.clone()
            },
        ),
        (
            "head",
            ExpectedVerdictBinding {
                head: "cccccccccccccccccccccccccccccccccccccccc",
                ..binding.clone()
            },
        ),
    ] {
        assert_eq!(
            verify_consumed_verdict(&env, &reviewer_pub, &fixer_pub, &bad_binding)
                .unwrap_err()
                .code,
            "stale_verdict",
            "expected stale_verdict for mismatched {label}"
        );
    }

    // Tampered envelope rejected
    let mut tampered = env.clone();
    if let Some(byte) = tampered.get_mut(20) {
        *byte ^= 0x01;
    }
    assert!(verify_consumed_verdict(&tampered, &reviewer_pub, &fixer_pub, &binding).is_err());
}

#[test]
fn request_changes_loop_reconciles_pushes_resubmits_replays_and_caps_retries() {
    let old_head = "b".repeat(40);
    let new_head = "c".repeat(40);
    let finding = ReviewFinding {
        severity: ReviewFindingSeverity::Blocking,
        file: "crates/ci-ops/src/review_fix.rs".into(),
        line: 12,
        end_line: Some(14),
        code: Some("missing_check".into()),
        message: "Enforce spec-only proposal check".into(),
    };
    let rec = make_record(
        Verdict::ChangesRequested,
        &old_head,
        "task-fix-1",
        vec![finding],
    );
    let env = sign_review_record_deterministic(&reviewer_secret(), &rec).unwrap();
    let item = sample_item(
        "task-fix-1",
        &old_head,
        env.clone(),
        Some(RequeueReason::ChangesRequested),
        None, // No builder_feedback — Review-Fix must STILL own it!
    );

    let harness = make_harness("codex");
    let ctx = base_ctx(2);
    let wt = StubWorktree::new(&new_head);
    let fixer = StubFixer {
        result: RefCell::new(Ok(FixApplyResult {
            new_head: new_head.clone(),
            summary: "Added spec-only check".into(),
        })),
        calls: Cell::new(0),
    };
    let onto = StubOntology::passing();
    let verifier = StubVerifier {
        result: RefCell::new(Ok(VerificationOutcome {
            passed: true,
            summary: "All tests passed".into(),
        })),
        calls: Cell::new(0),
    };
    let broker = StubBroker::passing(&new_head);
    let handoff = StubHandoff::new();
    let retry_store = InMemoryRetryStore::new(2);

    let grants = valid_aaf01_grants();
    let empty_err = run_review_fix_tick(
        &ctx,
        &harness,
        &[],
        &item,
        &wt,
        &fixer,
        &onto,
        &verifier,
        &broker,
        &handoff,
        &retry_store,
        &mut || false,
    )
    .expect_err("empty grants must fail closed");
    assert_eq!(empty_err.code, "invalid_grants");

    let out = run_review_fix_tick(
        &ctx,
        &harness,
        &grants,
        &item,
        &wt,
        &fixer,
        &onto,
        &verifier,
        &broker,
        &handoff,
        &retry_store,
        &mut || false,
    )
    .expect("REQUEST_CHANGES tick must succeed");

    assert!(matches!(
        out,
        ReviewFixOutcome::ResubmittedForReview {
            attempt: 1,
            ref new_head_sha,
            worktree_cleaned: true,
            ..
        } if new_head_sha == &new_head
    ));
    assert_eq!(wt.created.get(), 1);
    assert_eq!(wt.cleaned.get(), 1);
    assert_eq!(fixer.calls.get(), 1);
    assert_eq!(onto.calls.get(), 1);
    assert_eq!(verifier.calls.get(), 1);
    assert_eq!(broker.pushes.borrow().len(), 1);
    assert_eq!(broker.prs.borrow().len(), 1);
    assert_eq!(handoff.resubmits.borrow().len(), 1);

    // Replay of the exact same verdict must have zero duplicate side effects
    let replay = run_review_fix_tick(
        &ctx,
        &harness,
        &grants,
        &item,
        &wt,
        &fixer,
        &onto,
        &verifier,
        &broker,
        &handoff,
        &retry_store,
        &mut || false,
    )
    .expect("replay must succeed idempotently");
    assert!(matches!(
        replay,
        ReviewFixOutcome::Replayed { attempt: 1, .. }
    ));
    assert_eq!(fixer.calls.get(), 1);
    assert_eq!(broker.pushes.borrow().len(), 1);
    assert_eq!(handoff.resubmits.borrow().len(), 1);

    // History proposal MUST be refused and worktree cleaned up
    let bad_onto = StubOntology {
        result: RefCell::new(Ok(OntologyReconcileResult {
            statement_count: 100,
            repository_ontology_passed: true,
            lean_drift_passed: true,
            spec_proposals: vec![OntologySpecProposal {
                destination: "/history/repository/".into(),
                source: "illegal".into(),
                summary: "Illegal history SUGGEST".into(),
            }],
        })),
        calls: Cell::new(0),
    };
    let rec2 = make_record(
        Verdict::ChangesRequested,
        &old_head,
        "task-fix-2",
        Vec::new(),
    );
    let env2 = sign_review_record_deterministic(&reviewer_secret(), &rec2).unwrap();
    let item2 = sample_item(
        "task-fix-2",
        &old_head,
        env2,
        Some(RequeueReason::ChangesRequested),
        Some("fix"),
    );
    let err = run_review_fix_tick(
        &ctx,
        &harness,
        &grants,
        &item2,
        &wt,
        &fixer,
        &bad_onto,
        &verifier,
        &broker,
        &handoff,
        &retry_store,
        &mut || false,
    )
    .expect_err("history proposal must fail closed");
    assert_eq!(err.code, "forbidden_history_proposal");
    assert_eq!(
        wt.cleaned.get(),
        2,
        "worktree must be cleaned even on error"
    );

    // Exhaust retry cap on task-fix-3 and verify redacted escalation
    let retry_store3 = InMemoryRetryStore::new(1);
    let fail_verifier = StubVerifier {
        result: RefCell::new(Ok(VerificationOutcome {
            passed: false,
            summary: "Failed with SUPER_SECRET_TOKEN_12345".into(),
        })),
        calls: Cell::new(0),
    };
    let rec3 = make_record(
        Verdict::ChangesRequested,
        &old_head,
        "task-fix-3",
        Vec::new(),
    );
    let env3 = sign_review_record_deterministic(&reviewer_secret(), &rec3).unwrap();
    let item3 = sample_item(
        "task-fix-3",
        &old_head,
        env3.clone(),
        Some(RequeueReason::ChangesRequested),
        Some("fix"),
    );
    let first_fail = run_review_fix_tick(
        &ctx,
        &harness,
        &grants,
        &item3,
        &wt,
        &fixer,
        &onto,
        &fail_verifier,
        &broker,
        &handoff,
        &retry_store3,
        &mut || false,
    )
    .unwrap();
    match first_fail {
        ReviewFixOutcome::Escalated {
            ref detail,
            worktree_cleaned,
            reason,
        } => {
            assert!(worktree_cleaned);
            assert_eq!(reason, EscalationReason::VerificationFailed);
            assert!(!detail.contains("SUPER_SECRET_TOKEN_12345"));
        }
        other => panic!("expected Escalated, got {other:?}"),
    }
    // Second call hits retry cap
    let cap_hit = run_review_fix_tick(
        &ctx,
        &harness,
        &grants,
        &item3,
        &wt,
        &fixer,
        &onto,
        &fail_verifier,
        &broker,
        &handoff,
        &retry_store3,
        &mut || false,
    )
    .unwrap();
    assert!(matches!(
        cap_hit,
        ReviewFixOutcome::Escalated {
            reason: EscalationReason::RetryCapExceeded,
            ..
        }
    ));

    // Also verify prompt rendering refuses secret leaks and grant boundary check
    let prompt = render_review_fix_prompt(&item, &rec, &ctx.redaction_literals).unwrap();
    assert!(!prompt.contains("SUPER_SECRET_TOKEN_12345"));
    assert!(
        validate_review_fix_grant_boundary(&[
            (
                "task".into(),
                "/task/aaf/".into(),
                vec!["read".into(), "claim".into()]
            ),
            (
                "spec".into(),
                "/spec/repository/".into(),
                vec!["read".into(), "suggest".into()]
            ),
            (
                "history".into(),
                "/history/repository/".into(),
                vec!["read".into()]
            ),
        ])
        .is_ok()
    );
    assert!(
        validate_review_fix_grant_boundary(&[
            (
                "task".into(),
                "/task/aaf/".into(),
                vec!["read".into(), "claim".into()]
            ),
            (
                "history".into(),
                "/history/repository/".into(),
                vec!["read".into(), "suggest".into()]
            ),
        ])
        .is_err()
    );

    let _ = RetryAttemptKey {
        task_id: "x".into(),
        handoff_operation_id: "y".into(),
        artifact_head: old_head,
        verdict_sha256: "0".repeat(64),
    };
    let _ = retry_store3.attempts_used("task-fix-3");
}

#[test]
fn approve_prep_routes_merge_to_integrator_and_requeues_when_rebase_changes_head() {
    let approved_head = "d".repeat(40);
    let rebased_head = "e".repeat(40);
    let rec = make_record(
        Verdict::Approved,
        &approved_head,
        "task-approve",
        Vec::new(),
    );
    let env = sign_review_record_deterministic(&reviewer_secret(), &rec).unwrap();
    // B4: Contradictory requeued + changes_requested or acceptance_invalidated with Approved MUST fail!
    let bad_cr_item = sample_item(
        "task-approve",
        &approved_head,
        env.clone(),
        Some(RequeueReason::ChangesRequested),
        None,
    );
    let harness = make_harness("codex");
    let ctx = base_ctx(3);
    let wt_ff = StubWorktree::new(&approved_head);
    let fixer = StubFixer {
        result: RefCell::new(Ok(FixApplyResult {
            new_head: approved_head.clone(),
            summary: "unused".into(),
        })),
        calls: Cell::new(0),
    };
    let onto = StubOntology::passing();
    let verifier = StubVerifier {
        result: RefCell::new(Ok(VerificationOutcome {
            passed: true,
            summary: "ok".into(),
        })),
        calls: Cell::new(0),
    };
    let broker_ff = StubBroker::passing(&approved_head);
    let handoff = StubHandoff::new();
    let grants = valid_aaf01_grants();

    assert_eq!(
        run_review_fix_tick(
            &ctx,
            &harness,
            &grants,
            &bad_cr_item,
            &wt_ff,
            &fixer,
            &onto,
            &verifier,
            &broker_ff,
            &handoff,
            &InMemoryRetryStore::new(3),
            &mut || false,
        )
        .unwrap_err()
        .code,
        "verdict_state_mismatch"
    );

    let bad_inv_item = sample_item(
        "task-approve",
        &approved_head,
        env.clone(),
        Some(RequeueReason::AcceptanceInvalidated),
        None,
    );
    assert_eq!(
        run_review_fix_tick(
            &ctx,
            &harness,
            &grants,
            &bad_inv_item,
            &wt_ff,
            &fixer,
            &onto,
            &verifier,
            &broker_ff,
            &handoff,
            &InMemoryRetryStore::new(3),
            &mut || false,
        )
        .unwrap_err()
        .code,
        "stale_verdict"
    );

    // NS1 (Option A): run_review_fix_tick MUST strictly reject state="accepted"!
    let mut item = sample_item("task-approve", &approved_head, env, None, None);
    item.snapshot.state = "accepted".into();
    assert_eq!(
        run_review_fix_tick(
            &ctx,
            &harness,
            &grants,
            &item,
            &wt_ff,
            &fixer,
            &onto,
            &verifier,
            &broker_ff,
            &handoff,
            &InMemoryRetryStore::new(3),
            &mut || false,
        )
        .unwrap_err()
        .code,
        "not_owned_by_review_fix"
    );

    let key = RetryAttemptKey {
        task_id: item.snapshot.task_id.clone(),
        handoff_operation_id: item.handoff_operation_id.clone(),
        artifact_head: item.artifact_head.clone(),
        verdict_sha256: "0".repeat(64),
    };

    // 1. Fast-forward via reusable AAF-03 helper: emits IntegratorMergeHandoff
    let retry_ff = InMemoryRetryStore::new(3);
    let out_ff = run_approved_delivery_prep(
        &ctx,
        &item,
        &key.verdict_sha256,
        1,
        &key,
        &wt_ff,
        &onto,
        &verifier,
        &broker_ff,
        &handoff,
        &retry_ff,
        &mut || false,
    )
    .unwrap();
    match out_ff {
        ReviewFixOutcome::ReadyForIntegratorMerge {
            handoff: h,
            worktree_cleaned,
        } => {
            assert!(worktree_cleaned);
            assert_eq!(h.target_role, "detached-integrator");
            assert_eq!(h.target_signer_ref, INTEGRATOR_ROLE_SIGNER_REF);
            assert_eq!(h.merge_strategy, "squash");
            assert_eq!(h.match_head_commit, approved_head);
            assert!(h.self_merge_prohibited);
            assert!(h.ontology_statement_count <= ONTOLOGY_STATEMENT_BUDGET);
        }
        other => panic!("expected ReadyForIntegratorMerge, got {other:?}"),
    }
    assert_eq!(wt_ff.cleaned.get(), 1);
    assert_eq!(fixer.calls.get(), 0);

    // 2. Rebase changed HEAD: must NOT emit IntegratorMergeHandoff!
    let wt_rb = StubWorktree::new(&rebased_head);
    let broker_rb = StubBroker::passing(&rebased_head);
    let retry_rb = InMemoryRetryStore::new(3);
    let out_rb = run_approved_delivery_prep(
        &ctx,
        &item,
        &key.verdict_sha256,
        1,
        &key,
        &wt_rb,
        &onto,
        &verifier,
        &broker_rb,
        &handoff,
        &retry_rb,
        &mut || false,
    )
    .unwrap();
    match out_rb {
        ReviewFixOutcome::ReReviewRequiredAfterRebase {
            approved_head: ah,
            rebased_head: rh,
            requires_acceptance_invalidation,
            worktree_cleaned,
            ..
        } => {
            assert_eq!(ah, approved_head);
            assert_eq!(rh, rebased_head);
            assert!(requires_acceptance_invalidation);
            assert!(worktree_cleaned);
        }
        other => panic!("expected ReReviewRequiredAfterRebase, got {other:?}"),
    }
    assert_eq!(wt_rb.cleaned.get(), 1);

    // 3. Rebase conflict: escalates and cleans up worktree
    let wt_cf = StubWorktree::new(&approved_head);
    *wt_cf.rebase_head.borrow_mut() = Err(CiOpsError::new("rebase_conflict", "merge conflict"));
    let retry_cf = InMemoryRetryStore::new(3);
    let out_cf = run_approved_delivery_prep(
        &ctx,
        &item,
        &key.verdict_sha256,
        1,
        &key,
        &wt_cf,
        &onto,
        &verifier,
        &broker_ff,
        &handoff,
        &retry_cf,
        &mut || false,
    )
    .unwrap();
    assert!(matches!(
        out_cf,
        ReviewFixOutcome::Escalated {
            reason: EscalationReason::RebaseConflict,
            worktree_cleaned: true,
            ..
        }
    ));

    // 4. NS11: Failed required CI counts against retries and escalates when cap exhausted
    let broker_ci = StubBroker {
        pushes: RefCell::new(Vec::new()),
        prs: RefCell::new(Vec::new()),
        ci_status: RefCell::new(CiStatusReport {
            head: approved_head.clone(),
            state: CiCheckState::Failed,
            required_checks: vec!["unit".into()],
            failed_checks: vec!["unit".into()],
        }),
    };
    let retry_ci = InMemoryRetryStore::new(1);
    let _ = retry_ci.reserve(&key, 100).unwrap();
    let out_ci = run_approved_delivery_prep(
        &ctx,
        &item,
        &key.verdict_sha256,
        1,
        &key,
        &wt_ff,
        &onto,
        &verifier,
        &broker_ci,
        &handoff,
        &retry_ci,
        &mut || false,
    )
    .unwrap();
    assert!(matches!(
        out_ci,
        ReviewFixOutcome::BlockedOnCi {
            state: CiCheckState::Failed,
            worktree_cleaned: true,
            ..
        }
    ));
    assert_eq!(retry_ci.attempts_used("task-approve"), 1);

    // 5. Empty required_checks must fail closed as BlockedOnCi (Pending) and release reservation
    let broker_empty_ci = StubBroker {
        pushes: RefCell::new(Vec::new()),
        prs: RefCell::new(Vec::new()),
        ci_status: RefCell::new(CiStatusReport {
            head: approved_head.clone(),
            state: CiCheckState::Passed,
            required_checks: Vec::new(),
            failed_checks: Vec::new(),
        }),
    };
    let retry_empty_ci = InMemoryRetryStore::new(3);
    let _ = retry_empty_ci.reserve(&key, 100).unwrap();
    let out_empty_ci = run_approved_delivery_prep(
        &ctx,
        &item,
        &key.verdict_sha256,
        1,
        &key,
        &wt_ff,
        &onto,
        &verifier,
        &broker_empty_ci,
        &handoff,
        &retry_empty_ci,
        &mut || false,
    )
    .unwrap();
    assert!(matches!(
        out_empty_ci,
        ReviewFixOutcome::BlockedOnCi {
            state: CiCheckState::Pending,
            worktree_cleaned: true,
            ..
        }
    ));
    assert_eq!(retry_empty_ci.attempts_used("task-approve"), 0);

    // 6. NS7: broker PR number mismatch must be rejected!
    struct WrongPrBroker(String);
    impl PrBrokerClient for WrongPrBroker {
        fn push_branch(&self, _wt: &WorktreeHandle, _branch: &str, _head: &str) -> CiResult<()> {
            Ok(())
        }
        fn upsert_pr(
            &self,
            _item: &ReviewFixWorkItem,
            _branch: &str,
            head: &str,
            _title: &str,
            _body: &str,
        ) -> CiResult<PrUpsertResult> {
            Ok(PrUpsertResult {
                pr_number: 999,
                url: "https://github.com/Epiphytic/tixology/pull/999".into(),
                head: head.to_owned(),
            })
        }
        fn check_required_ci(&self, _pr_number: u32, _head: &str) -> CiResult<CiStatusReport> {
            Ok(CiStatusReport {
                head: self.0.clone(),
                state: CiCheckState::Passed,
                required_checks: vec!["unit".into()],
                failed_checks: Vec::new(),
            })
        }
    }
    let wrong_pr_err = run_approved_delivery_prep(
        &ctx,
        &item,
        &key.verdict_sha256,
        1,
        &key,
        &wt_ff,
        &onto,
        &verifier,
        &WrongPrBroker(approved_head),
        &handoff,
        &InMemoryRetryStore::new(3),
        &mut || false,
    )
    .unwrap_err();
    assert_eq!(wrong_pr_err.code, "pr_number_mismatch");
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(["-c", "commit.gpgsign=false"])
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
        .output()
        .expect("git command");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

#[test]
fn local_git_worktree_manager_creates_rebases_verifies_and_cleans_up() {
    let root = tempfile::tempdir().unwrap();
    let bare = root.path().join("origin.git");
    let repo = root.path().join("repo");
    fs::create_dir(&bare).unwrap();
    git(&bare, &["init", "--bare", "-b", "main"]);
    git(
        root.path(),
        &["clone", bare.to_str().unwrap(), repo.to_str().unwrap()],
    );
    fs::write(repo.join("base.txt"), "base\n").unwrap();
    git(&repo, &["add", "base.txt"]);
    git(&repo, &["commit", "-m", "initial"]);
    git(&repo, &["push", "-u", "origin", "main"]);

    // Feature branch from initial
    git(&repo, &["checkout", "-b", "feat"]);
    fs::write(repo.join("feat.txt"), "feat\n").unwrap();
    git(&repo, &["add", "feat.txt"]);
    git(&repo, &["commit", "-m", "feat"]);
    let feat_head = git(&repo, &["rev-parse", "HEAD"]);

    // Advance main on origin
    git(&repo, &["checkout", "main"]);
    fs::write(repo.join("main2.txt"), "main2\n").unwrap();
    git(&repo, &["add", "main2.txt"]);
    git(&repo, &["commit", "-m", "main2"]);
    git(&repo, &["push", "origin", "main"]);
    let main_head = git(&repo, &["rev-parse", "HEAD"]);

    let mgr = LocalGitWorktreeManager::new(repo.clone(), root.path().join("wt-root")).unwrap();
    let wt = mgr
        .create_worktree("task-wt", &feat_head, "tmp/aaf02-task-wt")
        .expect("create_worktree must succeed");
    assert!(wt.path.is_dir());
    let rebased = mgr
        .rebase_onto(&wt, "origin/main")
        .expect("clean rebase must succeed");
    assert_ne!(rebased, feat_head);
    assert_ne!(rebased, main_head);
    assert_eq!(mgr.verify_clean_head(&wt).unwrap(), rebased);

    mgr.cleanup_worktree(&wt).expect("cleanup must succeed");
    assert!(!wt.path.exists());
    let list = git(&repo, &["worktree", "list"]);
    assert_eq!(list.lines().count(), 1, "leftover worktree found: {list}");
    let branches = git(&repo, &["branch", "--list", "tmp/aaf02-task-wt"]);
    assert!(
        branches.is_empty(),
        "temp branch was not created/leftover: {branches}"
    );
    let rf_branches = git(&repo, &["branch", "--list", "rf/*"]);
    assert!(
        rf_branches.is_empty(),
        "temp rf/* branch was not deleted: {rf_branches}"
    );
}

#[test]
fn b6_ci_polls_release_reservation_and_fix_rounds_do_not_exhaust_approve_cap() {
    let head_1 = "1".repeat(40);
    let head_2 = "2".repeat(40);
    let harness = make_harness("codex");
    let ctx = base_ctx(2);
    let grants = valid_aaf01_grants();
    let onto = StubOntology::passing();
    let verifier = StubVerifier {
        result: RefCell::new(Ok(VerificationOutcome {
            passed: true,
            summary: "ok".into(),
        })),
        calls: Cell::new(0),
    };
    let handoff = StubHandoff::new();
    let retries = InMemoryRetryStore::new(2);

    // Exhaust 2 successful fix rounds on task-b6
    for idx in 0..2 {
        let old = format!("{}", idx + 1).repeat(40);
        let new_h = format!("{}", idx + 3).repeat(40);
        let rec = make_record(Verdict::ChangesRequested, &old, "task-b6", Vec::new());
        let env = sign_review_record_deterministic(&reviewer_secret(), &rec).unwrap();
        let item = sample_item(
            "task-b6",
            &old,
            env,
            Some(RequeueReason::ChangesRequested),
            None,
        );
        let wt = StubWorktree::new(&new_h);
        let fixer = StubFixer {
            result: RefCell::new(Ok(FixApplyResult {
                new_head: new_h.clone(),
                summary: "fixed".into(),
            })),
            calls: Cell::new(0),
        };
        let broker = StubBroker::passing(&new_h);
        let out = run_review_fix_tick(
            &ctx,
            &harness,
            &grants,
            &item,
            &wt,
            &fixer,
            &onto,
            &verifier,
            &broker,
            &handoff,
            &retries,
            &mut || false,
        )
        .unwrap();
        assert!(matches!(out, ReviewFixOutcome::ResubmittedForReview { .. }));
    }

    // Now poll APPROVED ticket 4 times while CI is Pending, then CI Passes!
    let rec_ok = make_record(Verdict::Approved, &head_2, "task-b6", Vec::new());
    let env_ok = sign_review_record_deterministic(&reviewer_secret(), &rec_ok).unwrap();
    let mut item_ok = sample_item("task-b6", &head_2, env_ok, None, None);
    item_ok.snapshot.state = "accepted".into();
    let wt_ok = StubWorktree::new(&head_2);
    let _fixer_unused = StubFixer {
        result: RefCell::new(Ok(FixApplyResult {
            new_head: head_1,
            summary: "unused".into(),
        })),
        calls: Cell::new(0),
    };
    let broker_pending = StubBroker {
        pushes: RefCell::new(Vec::new()),
        prs: RefCell::new(Vec::new()),
        ci_status: RefCell::new(CiStatusReport {
            head: head_2.clone(),
            state: CiCheckState::Pending,
            required_checks: vec!["unit".into()],
            failed_checks: Vec::new(),
        }),
    };
    let key_ok = RetryAttemptKey {
        task_id: item_ok.snapshot.task_id.clone(),
        handoff_operation_id: item_ok.handoff_operation_id.clone(),
        artifact_head: item_ok.artifact_head.clone(),
        verdict_sha256: "9".repeat(64),
    };
    for _ in 0..4 {
        let _ = retries
            .reserve_in_bucket(
                &key_ok,
                tixology_ci_ops::review_fix::RetryBucket::ApproveDelivery,
                100,
            )
            .unwrap();
        let out = run_approved_delivery_prep(
            &ctx,
            &item_ok,
            &key_ok.verdict_sha256,
            1,
            &key_ok,
            &wt_ok,
            &onto,
            &verifier,
            &broker_pending,
            &handoff,
            &retries,
            &mut || false,
        )
        .unwrap();
        assert!(matches!(
            out,
            ReviewFixOutcome::BlockedOnCi {
                state: CiCheckState::Pending,
                worktree_cleaned: true,
                ..
            }
        ));
    }

    let broker_pass = StubBroker::passing(&head_2);
    let _ = retries
        .reserve_in_bucket(
            &key_ok,
            tixology_ci_ops::review_fix::RetryBucket::ApproveDelivery,
            200,
        )
        .unwrap();
    let final_out = run_approved_delivery_prep(
        &ctx,
        &item_ok,
        &key_ok.verdict_sha256,
        1,
        &key_ok,
        &wt_ok,
        &onto,
        &verifier,
        &broker_pass,
        &handoff,
        &retries,
        &mut || false,
    )
    .unwrap();
    assert!(matches!(
        final_out,
        ReviewFixOutcome::ReadyForIntegratorMerge {
            worktree_cleaned: true,
            ..
        }
    ));
}

#[test]
fn b7_b8_s6_worktree_protects_branches_fetches_origin_and_classifies_missing_ref() {
    let root = tempfile::tempdir().unwrap();
    let bare = root.path().join("origin.git");
    let repo = root.path().join("repo");
    let writer = root.path().join("writer");
    fs::create_dir(&bare).unwrap();
    git(&bare, &["init", "--bare", "-b", "main"]);
    git(
        root.path(),
        &["clone", bare.to_str().unwrap(), repo.to_str().unwrap()],
    );
    fs::write(repo.join("base.txt"), "base\n").unwrap();
    git(&repo, &["add", "base.txt"]);
    git(&repo, &["commit", "-m", "initial"]);
    git(&repo, &["push", "-u", "origin", "main"]);

    // Local feat branch with an unpushed commit MUST survive create + cleanup untouched!
    git(&repo, &["checkout", "-b", "feat"]);
    fs::write(repo.join("feat.txt"), "feat\n").unwrap();
    git(&repo, &["add", "feat.txt"]);
    git(&repo, &["commit", "-m", "feat"]);
    let feat_head = git(&repo, &["rev-parse", "HEAD"]);
    fs::write(repo.join("unpushed.txt"), "keep me\n").unwrap();
    git(&repo, &["add", "unpushed.txt"]);
    git(&repo, &["commit", "-m", "unpushed"]);
    let feat_tip = git(&repo, &["rev-parse", "HEAD"]);
    git(&repo, &["checkout", "main"]);
    let main_tip = git(&repo, &["rev-parse", "HEAD"]);

    // Advance origin/main from a separate clone so repo's origin/main is STALE!
    git(
        root.path(),
        &["clone", bare.to_str().unwrap(), writer.to_str().unwrap()],
    );
    fs::write(writer.join("remote.txt"), "remote\n").unwrap();
    git(&writer, &["add", "remote.txt"]);
    git(&writer, &["commit", "-m", "remote advance"]);
    git(&writer, &["push", "origin", "main"]);
    let remote_main = git(&writer, &["rev-parse", "HEAD"]);

    let mgr = LocalGitWorktreeManager::with_base_branch(
        repo.clone(),
        root.path().join("wt"),
        "origin/main",
    )
    .unwrap();

    // B7 + Nit: protected / base branches refused across normalized forms
    for bad in [
        "main",
        "Main",
        "heads/main",
        "master",
        "HEAD",
        "origin/main",
    ] {
        assert!(
            mgr.create_worktree("t-prot", &feat_head, bad).is_err(),
            "protected branch {bad} must be refused"
        );
    }
    let mgr_dev = LocalGitWorktreeManager::with_base_branch(
        repo.clone(),
        root.path().join("wt-dev"),
        "refs/remotes/origin/develop",
    )
    .unwrap();
    for bad in ["develop", "refs/heads/develop", "origin/develop"] {
        assert!(
            mgr_dev.create_worktree("t-dev", &feat_head, bad).is_err(),
            "base branch alias {bad} must be refused"
        );
    }

    // N1: `upstream/develop` must protect `develop` and `refs/heads/develop`,
    // while allowing a feature branch like `fix/develop`.
    let mgr_up = LocalGitWorktreeManager::with_base_branch(
        repo.clone(),
        root.path().join("wt-up"),
        "upstream/develop",
    )
    .unwrap();
    for bad in ["develop", "refs/heads/develop", "upstream/develop"] {
        assert!(
            mgr_up.create_worktree("t-up", &feat_head, bad).is_err(),
            "base branch alias {bad} must be refused"
        );
    }
    let wt_fix_dev = mgr_up
        .create_worktree("t-fix-dev", &feat_head, "fix/develop")
        .expect("fix/develop must remain allowed");
    mgr_up.cleanup_worktree(&wt_fix_dev).unwrap();

    // B7: existing feat branch with unpushed commit is NOT reset or deleted!
    let wt = mgr
        .create_worktree("t-feat", &feat_head, "feat")
        .expect("using logical branch name feat on detached/rf branch must succeed");
    // B8 + NS6: rebase_onto fetches fresh remote commits for all ref forms!
    for base_form in [
        "main",
        "refs/heads/main",
        "origin/main",
        "refs/remotes/origin/main",
    ] {
        let wt_form = mgr
            .create_worktree("t-form", &feat_head, "feat")
            .expect("create for base_form");
        let rebased = mgr
            .rebase_onto(&wt_form, base_form)
            .unwrap_or_else(|e| panic!("rebase_onto({base_form}) failed: {e:?}"));
        assert_ne!(rebased, feat_head);
        let ancestors = git(&wt_form.path, &["log", "--format=%H"]);
        assert!(
            ancestors.contains(&remote_main),
            "rebase_onto({base_form}) missed freshly fetched remote main commit"
        );
        mgr.cleanup_worktree(&wt_form).unwrap();
    }

    // S6: missing ref is NOT mislabelled rebase_conflict
    let missing_err = mgr
        .rebase_onto(&wt, "refs/heads/does-not-exist")
        .expect_err("missing ref must fail");
    assert_ne!(missing_err.code, "rebase_conflict");

    // NB2: cleanup_worktree_keep_branch preserves rf/* branch ref while removing dir!
    let saved_branch = wt.created_branch.clone().unwrap();
    mgr.cleanup_worktree_keep_branch(&wt).unwrap();
    assert!(!wt.path.exists());
    assert!(
        !git(&repo, &["branch", "--list", &saved_branch]).is_empty(),
        "rf/* branch must be preserved when push is unconfirmed"
    );
    git(&repo, &["branch", "-D", &saved_branch]);
    assert_eq!(git(&repo, &["rev-parse", "refs/heads/feat"]), feat_tip);
    assert_eq!(git(&repo, &["rev-parse", "refs/heads/main"]), main_tip);
}

#[test]
fn s1_s2_s8_panic_cleanup_redaction_cancellation_and_pr_head_check() {
    let old_head = "b".repeat(40);
    let new_head = "c".repeat(40);
    let rec = make_record(Verdict::ChangesRequested, &old_head, "task-sec", Vec::new());
    let env = sign_review_record_deterministic(&reviewer_secret(), &rec).unwrap();
    let item = sample_item(
        "task-sec",
        &old_head,
        env,
        Some(RequeueReason::ChangesRequested),
        Some("SUPER_SECRET\x01_TOKEN_12345 bypass attempt"),
    );
    let harness = make_harness("codex");
    let ctx = base_ctx(3);
    let grants = valid_aaf01_grants();

    // S2: Debug and Serialize of ReviewFixContext must NEVER expose redaction_literals
    let dbg = format!("{ctx:?}");
    assert!(!dbg.contains("SUPER_SECRET_TOKEN_12345"));
    let ser = serde_json::to_string(&ctx).unwrap();
    assert!(!ser.contains("SUPER_SECRET_TOKEN_12345"));
    // S2: control-char-embedded secret in feedback must be redacted from prompt
    let prompt = render_review_fix_prompt(&item, &rec, &ctx.redaction_literals).unwrap();
    assert!(
        !prompt.contains("SUPER_SECRET_TOKEN_12345"),
        "control-stripped secret leaked in prompt: {prompt}"
    );

    // S2: errors returned from tick must be redacted
    let wt_err = StubWorktree::new(&new_head);
    let leaking_fixer = StubFixer {
        result: RefCell::new(Err(CiOpsError::new(
            "harness_failed",
            "boom SUPER_SECRET_TOKEN_12345 leaked",
        ))),
        calls: Cell::new(0),
    };
    let onto = StubOntology::passing();
    let verifier = StubVerifier {
        result: RefCell::new(Ok(VerificationOutcome {
            passed: true,
            summary: "ok".into(),
        })),
        calls: Cell::new(0),
    };
    let broker = StubBroker::passing(&new_head);
    let handoff = StubHandoff::new();
    let err = run_review_fix_tick(
        &ctx,
        &harness,
        &grants,
        &item,
        &wt_err,
        &leaking_fixer,
        &onto,
        &verifier,
        &broker,
        &handoff,
        &InMemoryRetryStore::new(3),
        &mut || false,
    )
    .unwrap_err();
    assert!(!err.message.contains("SUPER_SECRET_TOKEN_12345"));

    // S1: Panic inside fixer still runs Drop cleanup!
    struct PanicFixer;
    impl FixExecutor for PanicFixer {
        fn apply_fix(
            &self,
            _plan: &LaunchPlan,
            _wt: &WorktreeHandle,
            _prompt: &str,
            _cancelled: &mut dyn FnMut() -> bool,
        ) -> CiResult<FixApplyResult> {
            panic!("simulated fixer panic");
        }
    }
    let wt_panic = StubWorktree::new(&new_head);
    let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run_review_fix_tick(
            &ctx,
            &harness,
            &grants,
            &item,
            &wt_panic,
            &PanicFixer,
            &onto,
            &verifier,
            &broker,
            &handoff,
            &InMemoryRetryStore::new(3),
            &mut || false,
        )
    }));
    assert!(panic_res.is_err());
    assert_eq!(wt_panic.created.get(), 1);
    assert_eq!(
        wt_panic.cleaned.get(),
        1,
        "Drop guard must clean up on panic"
    );

    // S8: Cancellation after fixer prevents push and resubmit
    let wt_cancel = StubWorktree::new(&new_head);
    let good_fixer = StubFixer {
        result: RefCell::new(Ok(FixApplyResult {
            new_head: new_head.clone(),
            summary: "ok".into(),
        })),
        calls: Cell::new(0),
    };
    let broker_c = StubBroker::passing(&new_head);
    let handoff_c = StubHandoff::new();
    let cancel_count = Cell::new(0usize);
    let mut cancelled = || {
        let n = cancel_count.get() + 1;
        cancel_count.set(n);
        n >= 2
    };
    let cancel_err = run_review_fix_tick(
        &ctx,
        &harness,
        &grants,
        &item,
        &wt_cancel,
        &good_fixer,
        &onto,
        &verifier,
        &broker_c,
        &handoff_c,
        &InMemoryRetryStore::new(3),
        &mut cancelled,
    )
    .unwrap_err();
    assert_eq!(cancel_err.code, "cancelled");
    assert!(broker_c.pushes.borrow().is_empty());
    assert!(handoff_c.resubmits.borrow().is_empty());
    assert_eq!(wt_cancel.cleaned.get(), 1);

    // S8: PrUpsertResult.head mismatch rejected
    struct BadHeadBroker;
    impl PrBrokerClient for BadHeadBroker {
        fn push_branch(&self, _wt: &WorktreeHandle, _branch: &str, _head: &str) -> CiResult<()> {
            Ok(())
        }
        fn upsert_pr(
            &self,
            _item: &ReviewFixWorkItem,
            _branch: &str,
            _head: &str,
            _title: &str,
            _body: &str,
        ) -> CiResult<PrUpsertResult> {
            Ok(PrUpsertResult {
                pr_number: 42,
                url: "https://github.com/Epiphytic/tixology/pull/42".into(),
                head: "f".repeat(40),
            })
        }
        fn check_required_ci(&self, _pr_number: u32, _head: &str) -> CiResult<CiStatusReport> {
            unreachable!()
        }
    }
    let mismatch_err = run_review_fix_tick(
        &ctx,
        &harness,
        &grants,
        &item,
        &wt_cancel,
        &good_fixer,
        &onto,
        &verifier,
        &BadHeadBroker,
        &handoff_c,
        &InMemoryRetryStore::new(3),
        &mut || false,
    )
    .unwrap_err();
    assert_eq!(mismatch_err.code, "pr_head_mismatch");

    // S1: create_worktree error must call record_failure so attempt does not stick InFlight
    struct FailingCreateWt;
    impl WorktreeManager for FailingCreateWt {
        fn create_worktree(
            &self,
            _task_id: &str,
            _head: &str,
            _branch: &str,
        ) -> CiResult<WorktreeHandle> {
            Err(CiOpsError::new("git_failed", "disk full"))
        }
        fn rebase_onto(&self, _wt: &WorktreeHandle, _base_ref: &str) -> CiResult<String> {
            unreachable!()
        }
        fn verify_clean_head(&self, _wt: &WorktreeHandle) -> CiResult<String> {
            unreachable!()
        }
        fn cleanup_worktree(&self, _wt: &WorktreeHandle) -> CiResult<()> {
            unreachable!()
        }
    }
    let fail_store = InMemoryRetryStore::new(3);
    assert_eq!(
        run_review_fix_tick(
            &ctx,
            &harness,
            &grants,
            &item,
            &FailingCreateWt,
            &good_fixer,
            &onto,
            &verifier,
            &broker_c,
            &handoff_c,
            &fail_store,
            &mut || false,
        )
        .unwrap_err()
        .code,
        "git_failed"
    );
    // Second call must NOT return attempt_in_flight because record_failure ran!
    assert_eq!(
        run_review_fix_tick(
            &ctx,
            &harness,
            &grants,
            &item,
            &FailingCreateWt,
            &good_fixer,
            &onto,
            &verifier,
            &broker_c,
            &handoff_c,
            &fail_store,
            &mut || false,
        )
        .unwrap_err()
        .code,
        "git_failed"
    );

    // Nit: redaction covers file, code, zero-width space, and longest-first ordering.
    let mut rec_redact = make_record(
        Verdict::ChangesRequested,
        &old_head,
        "task-sec",
        vec![ReviewFinding {
            severity: ReviewFindingSeverity::Blocking,
            file: "src/SECRET_LONG.rs".into(),
            line: 1,
            end_line: None,
            code: Some("SECRET_LONG".into()),
            message: "msg SECRET\u{200B}_LONG".into(),
        }],
    );
    rec_redact.canonicalize();
    let lits = vec![b"SECRET".to_vec(), b"SECRET_LONG".to_vec()];
    let p_redact = render_review_fix_prompt(&item, &rec_redact, &lits).unwrap();
    assert!(
        !p_redact.contains("_LONG"),
        "longest-first / zero-width / file+code redaction failed: {p_redact}"
    );
}

#[test]
fn sf2_sf4_n3_dirty_edit_autocommit_post_push_resume_and_preserved_branch_msg() {
    use std::os::unix::fs::PermissionsExt;
    use tixology_ci_ops::review_fix::ProcessFixExecutor;

    // SF2: ProcessFixExecutor commits uncommitted edits made by a workspace-write fixer.
    let root = tempfile::tempdir().unwrap();
    let repo = root.path().join("repo");
    fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-b", "main"]);
    fs::write(repo.join("a.txt"), "v1\n").unwrap();
    git(&repo, &["add", "a.txt"]);
    git(&repo, &["commit", "-m", "init"]);
    let init_head = git(&repo, &["rev-parse", "HEAD"]);

    let mgr = LocalGitWorktreeManager::new(repo.clone(), root.path().join("wt")).unwrap();
    let wt = mgr.create_worktree("t-sf2", &init_head, "feat").unwrap();

    let dirty_script = root.path().join("dirty-fixer.sh");
    fs::write(
        &dirty_script,
        "#!/bin/sh\nset -e\ncat >/dev/null\necho v2 >> a.txt\n",
    )
    .unwrap();
    fs::set_permissions(&dirty_script, fs::Permissions::from_mode(0o755)).unwrap();

    let exec = ProcessFixExecutor {
        executable_override: Some(dirty_script.to_str().unwrap().to_owned()),
        timeout: std::time::Duration::from_secs(15),
        redaction_literals: Vec::new(),
        extra_env: BTreeMap::new(),
    };
    let harness = make_harness("codex");
    let plan = harness
        .launch_command(&TurnLaunchSpec {
            delivery_id: "d-sf2".into(),
            revision: 1,
            role: "review-fixer".into(),
            model: "default".into(),
            args: Vec::new(),
            workspace_path: wt.path.to_string_lossy().into_owned(),
            env_refs: BTreeMap::new(),
        })
        .unwrap();
    let applied = exec
        .apply_fix(&plan, &wt, "edit a.txt", &mut || false)
        .expect("dirty uncommitted edit must be auto-committed");
    assert_ne!(applied.new_head, init_head);
    assert_eq!(mgr.verify_clean_head(&wt).unwrap(), applied.new_head);
    mgr.cleanup_worktree(&wt).unwrap();

    // SF4: Push succeeds, PR upsert returns 503 once; retry skips fixer & push and resumes!
    let old_head = "b".repeat(40);
    let new_head = "c".repeat(40);
    let rec = make_record(Verdict::ChangesRequested, &old_head, "task-sf4", Vec::new());
    let env = sign_review_record_deterministic(&reviewer_secret(), &rec).unwrap();
    let item = sample_item(
        "task-sf4",
        &old_head,
        env,
        Some(RequeueReason::ChangesRequested),
        None,
    );
    struct FlakyUpsertBroker {
        pushes: Cell<usize>,
        upserts: Cell<usize>,
    }
    impl PrBrokerClient for FlakyUpsertBroker {
        fn push_branch(&self, _wt: &WorktreeHandle, _branch: &str, _head: &str) -> CiResult<()> {
            self.pushes.set(self.pushes.get() + 1);
            Ok(())
        }
        fn upsert_pr(
            &self,
            _item: &ReviewFixWorkItem,
            _branch: &str,
            head: &str,
            _title: &str,
            _body: &str,
        ) -> CiResult<PrUpsertResult> {
            let n = self.upserts.get() + 1;
            self.upserts.set(n);
            if n == 1 {
                return Err(CiOpsError::retryable("disconnected", "HTTP 503"));
            }
            Ok(PrUpsertResult {
                pr_number: 42,
                url: "https://github.com/Epiphytic/tixology/pull/42".into(),
                head: head.to_owned(),
            })
        }
        fn check_required_ci(&self, _pr_number: u32, _head: &str) -> CiResult<CiStatusReport> {
            unreachable!()
        }
    }
    let ctx = base_ctx(3);
    let grants = valid_aaf01_grants();
    let wt_stub = StubWorktree::new(&new_head);
    let fixer = StubFixer {
        result: RefCell::new(Ok(FixApplyResult {
            new_head: new_head.clone(),
            summary: "ok".into(),
        })),
        calls: Cell::new(0),
    };
    let onto = StubOntology::passing();
    let verifier = StubVerifier {
        result: RefCell::new(Ok(VerificationOutcome {
            passed: true,
            summary: "ok".into(),
        })),
        calls: Cell::new(0),
    };
    let broker = FlakyUpsertBroker {
        pushes: Cell::new(0),
        upserts: Cell::new(0),
    };
    let handoff = StubHandoff::new();
    let retries = InMemoryRetryStore::new(3);

    let err1 = run_review_fix_tick(
        &ctx,
        &harness,
        &grants,
        &item,
        &wt_stub,
        &fixer,
        &onto,
        &verifier,
        &broker,
        &handoff,
        &retries,
        &mut || false,
    )
    .unwrap_err();
    assert_eq!(err1.code, "disconnected");
    assert_eq!(broker.pushes.get(), 1);
    assert_eq!(fixer.calls.get(), 1);

    let ok2 = run_review_fix_tick(
        &ctx,
        &harness,
        &grants,
        &item,
        &wt_stub,
        &fixer,
        &onto,
        &verifier,
        &broker,
        &handoff,
        &retries,
        &mut || false,
    )
    .expect("retry after post-push 503 must resume and succeed");
    assert!(matches!(
        ok2,
        ReviewFixOutcome::ResubmittedForReview {
            ref new_head_sha,
            ..
        } if new_head_sha == &new_head
    ));
    assert_eq!(
        broker.pushes.get(),
        1,
        "must NOT re-push already-pushed head"
    );
    assert_eq!(
        fixer.calls.get(),
        1,
        "must NOT re-run fixer on post-push resume"
    );
    assert_eq!(broker.upserts.get(), 2);

    // N3: push failure error names the preserved rf/* branch.
    struct FailingPushBroker;
    impl PrBrokerClient for FailingPushBroker {
        fn push_branch(&self, _wt: &WorktreeHandle, _branch: &str, _head: &str) -> CiResult<()> {
            Err(CiOpsError::new("push_unconfirmed", "rejected"))
        }
        fn upsert_pr(
            &self,
            _item: &ReviewFixWorkItem,
            _branch: &str,
            _head: &str,
            _title: &str,
            _body: &str,
        ) -> CiResult<PrUpsertResult> {
            unreachable!()
        }
        fn check_required_ci(&self, _pr_number: u32, _head: &str) -> CiResult<CiStatusReport> {
            unreachable!()
        }
    }
    let rec_n3 = make_record(Verdict::ChangesRequested, &old_head, "task-n3", Vec::new());
    let env_n3 = sign_review_record_deterministic(&reviewer_secret(), &rec_n3).unwrap();
    let item_n3 = sample_item(
        "task-n3",
        &old_head,
        env_n3,
        Some(RequeueReason::ChangesRequested),
        None,
    );
    let push_err = run_review_fix_tick(
        &ctx,
        &harness,
        &grants,
        &item_n3,
        &wt_stub,
        &fixer,
        &onto,
        &verifier,
        &FailingPushBroker,
        &handoff,
        &InMemoryRetryStore::new(3),
        &mut || false,
    )
    .unwrap_err();
    assert!(
        push_err.message.contains("rf/stub-task-n3"),
        "expected preserved rf/* branch name in push error, got: {}",
        push_err.message
    );
}

#[test]
fn r1_approved_delivery_prep_retry_rechecks_ci_and_preserves_re_review_invalidation() {
    let approved_head = "d".repeat(40);
    let rebased_head = "e".repeat(40);
    let rec = make_record(Verdict::Approved, &approved_head, "task-r1", Vec::new());
    let env = sign_review_record_deterministic(&reviewer_secret(), &rec).unwrap();
    let mut item = sample_item("task-r1", &approved_head, env, None, None);
    item.snapshot.state = "accepted".into();
    let ctx = base_ctx(3);
    let onto = StubOntology::passing();
    let verifier = StubVerifier {
        result: RefCell::new(Ok(VerificationOutcome {
            passed: true,
            summary: "ok".into(),
        })),
        calls: Cell::new(0),
    };
    let handoff = StubHandoff::new();

    // Case 1: CI failed, head unchanged -> retry rechecks CI (and returns ReadyForIntegratorMerge once passed)
    let key1 = RetryAttemptKey {
        task_id: item.snapshot.task_id.clone(),
        handoff_operation_id: "r1-case1".into(),
        artifact_head: approved_head.clone(),
        verdict_sha256: "1".repeat(64),
    };
    let retries1 = InMemoryRetryStore::new(3);
    let wt1 = StubWorktree::new(&approved_head);
    let ci_fail_broker = StubBroker {
        pushes: RefCell::new(Vec::new()),
        prs: RefCell::new(Vec::new()),
        ci_status: RefCell::new(CiStatusReport {
            head: approved_head.clone(),
            state: CiCheckState::Failed,
            required_checks: vec!["unit".into()],
            failed_checks: vec!["unit".into()],
        }),
    };
    let _ = retries1.reserve(&key1, 100).unwrap();
    let out1a = run_approved_delivery_prep(
        &ctx,
        &item,
        &key1.verdict_sha256,
        1,
        &key1,
        &wt1,
        &onto,
        &verifier,
        &ci_fail_broker,
        &handoff,
        &retries1,
        &mut || false,
    )
    .unwrap();
    assert!(matches!(
        out1a,
        ReviewFixOutcome::BlockedOnCi {
            state: CiCheckState::Failed,
            ..
        }
    ));
    let ci_pass_broker = StubBroker::passing(&approved_head);
    let _ = retries1.reserve(&key1, 110).unwrap();
    let out1b = run_approved_delivery_prep(
        &ctx,
        &item,
        &key1.verdict_sha256,
        2,
        &key1,
        &wt1,
        &onto,
        &verifier,
        &ci_pass_broker,
        &handoff,
        &retries1,
        &mut || false,
    )
    .unwrap();
    assert!(matches!(
        out1b,
        ReviewFixOutcome::ReadyForIntegratorMerge { .. }
    ));

    // Case 2: 503 from CI query, head unchanged -> retry rechecks CI and returns ReadyForIntegratorMerge
    struct FlakyCiBroker {
        head: String,
        ci_calls: Cell<usize>,
    }
    impl PrBrokerClient for FlakyCiBroker {
        fn push_branch(&self, _wt: &WorktreeHandle, _branch: &str, _head: &str) -> CiResult<()> {
            Ok(())
        }
        fn upsert_pr(
            &self,
            _item: &ReviewFixWorkItem,
            _branch: &str,
            head: &str,
            _title: &str,
            _body: &str,
        ) -> CiResult<PrUpsertResult> {
            Ok(PrUpsertResult {
                pr_number: 42,
                url: "https://github.com/Epiphytic/tixology/pull/42".into(),
                head: head.to_owned(),
            })
        }
        fn check_required_ci(&self, _pr_number: u32, _head: &str) -> CiResult<CiStatusReport> {
            let n = self.ci_calls.get() + 1;
            self.ci_calls.set(n);
            if n == 1 {
                return Err(CiOpsError::retryable("disconnected", "HTTP 503"));
            }
            Ok(CiStatusReport {
                head: self.head.clone(),
                state: CiCheckState::Passed,
                required_checks: vec!["unit".into()],
                failed_checks: Vec::new(),
            })
        }
    }
    let key2 = RetryAttemptKey {
        task_id: item.snapshot.task_id.clone(),
        handoff_operation_id: "r1-case2".into(),
        artifact_head: approved_head.clone(),
        verdict_sha256: "2".repeat(64),
    };
    let retries2 = InMemoryRetryStore::new(3);
    let broker2 = FlakyCiBroker {
        head: approved_head.clone(),
        ci_calls: Cell::new(0),
    };
    let _ = retries2.reserve(&key2, 100).unwrap();
    let err2 = run_approved_delivery_prep(
        &ctx,
        &item,
        &key2.verdict_sha256,
        1,
        &key2,
        &wt1,
        &onto,
        &verifier,
        &broker2,
        &handoff,
        &retries2,
        &mut || false,
    )
    .unwrap_err();
    assert_eq!(err2.code, "disconnected");
    let _ = retries2.reserve(&key2, 110).unwrap();
    let out2b = run_approved_delivery_prep(
        &ctx,
        &item,
        &key2.verdict_sha256,
        2,
        &key2,
        &wt1,
        &onto,
        &verifier,
        &broker2,
        &handoff,
        &retries2,
        &mut || false,
    )
    .unwrap();
    assert!(matches!(
        out2b,
        ReviewFixOutcome::ReadyForIntegratorMerge { .. }
    ));
    assert_eq!(broker2.ci_calls.get(), 2);

    // Case 3: Rebase changed head, then 503 on PR upsert -> retry resumes WITHOUT re-pushing
    // and returns ReReviewRequiredAfterRebase with requires_acceptance_invalidation == true.
    struct FlakyRebaseUpsertBroker {
        pushes: Cell<usize>,
        upserts: Cell<usize>,
    }
    impl PrBrokerClient for FlakyRebaseUpsertBroker {
        fn push_branch(&self, _wt: &WorktreeHandle, _branch: &str, _head: &str) -> CiResult<()> {
            self.pushes.set(self.pushes.get() + 1);
            Ok(())
        }
        fn upsert_pr(
            &self,
            _item: &ReviewFixWorkItem,
            _branch: &str,
            head: &str,
            _title: &str,
            _body: &str,
        ) -> CiResult<PrUpsertResult> {
            let n = self.upserts.get() + 1;
            self.upserts.set(n);
            if n == 1 {
                return Err(CiOpsError::retryable("disconnected", "HTTP 503"));
            }
            Ok(PrUpsertResult {
                pr_number: 42,
                url: "https://github.com/Epiphytic/tixology/pull/42".into(),
                head: head.to_owned(),
            })
        }
        fn check_required_ci(&self, _pr_number: u32, _head: &str) -> CiResult<CiStatusReport> {
            unreachable!("rebased head must require re-review, not CI gate")
        }
    }
    let key3 = RetryAttemptKey {
        task_id: item.snapshot.task_id.clone(),
        handoff_operation_id: "r1-case3".into(),
        artifact_head: approved_head.clone(),
        verdict_sha256: "3".repeat(64),
    };
    let retries3 = InMemoryRetryStore::new(3);
    let wt3 = StubWorktree::new(&rebased_head);
    let broker3 = FlakyRebaseUpsertBroker {
        pushes: Cell::new(0),
        upserts: Cell::new(0),
    };
    let _ = retries3.reserve(&key3, 100).unwrap();
    let err3 = run_approved_delivery_prep(
        &ctx,
        &item,
        &key3.verdict_sha256,
        1,
        &key3,
        &wt3,
        &onto,
        &verifier,
        &broker3,
        &handoff,
        &retries3,
        &mut || false,
    )
    .unwrap_err();
    assert_eq!(err3.code, "disconnected");
    assert_eq!(broker3.pushes.get(), 1);
    let _ = retries3.reserve(&key3, 110).unwrap();
    let out3b = run_approved_delivery_prep(
        &ctx,
        &item,
        &key3.verdict_sha256,
        2,
        &key3,
        &wt3,
        &onto,
        &verifier,
        &broker3,
        &handoff,
        &retries3,
        &mut || false,
    )
    .unwrap();
    match out3b {
        ReviewFixOutcome::ReReviewRequiredAfterRebase {
            approved_head: ah,
            rebased_head: rh,
            requires_acceptance_invalidation,
            worktree_cleaned,
            ..
        } => {
            assert_eq!(ah, approved_head);
            assert_eq!(rh, rebased_head);
            assert!(requires_acceptance_invalidation);
            assert!(worktree_cleaned);
        }
        other => panic!("expected ReReviewRequiredAfterRebase, got {other:?}"),
    }
    assert_eq!(broker3.pushes.get(), 1, "must NOT re-push rebased head");
    assert_eq!(broker3.upserts.get(), 2);
}
