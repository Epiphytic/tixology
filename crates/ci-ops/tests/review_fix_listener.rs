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
        CiCheckState, CiStatusReport, EscalationReason, FixApplyResult, FixExecutor,
        INTEGRATOR_ROLE_SIGNER_REF, InMemoryRetryStore, LocalGitWorktreeManager,
        ONTOLOGY_STATEMENT_BUDGET, OntologyReconcileResult, OntologyReconciler,
        OntologySpecProposal, PrBrokerClient, PrUpsertResult, RequeueReason, RetryAttemptKey,
        RetryStateStore, ReviewFixConfigOverrides, ReviewFixContext, ReviewFixOutcome,
        ReviewFixWorkItem, ReviewHandoffClient, TicketOwnership, TicketSnapshot,
        VerificationOutcome, VerificationRunner, WorktreeHandle, WorktreeManager,
        classify_ticket_ownership, render_review_fix_prompt, resolve_review_fix_listener_config,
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
        handoff_operation_id: "submit-1".into(),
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
    let default_resolved =
        resolve_review_fix_listener_config(&cfg, &ReviewFixConfigOverrides::default())
            .expect("default review_fix config must resolve");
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
        signer_ref: "secret://roles/reviewer".into(),
        ..Default::default()
    });
    assert!(
        resolve_review_fix_listener_config(&cfg, &ReviewFixConfigOverrides::default()).is_err(),
        "duplicate signer_ref with review must be rejected"
    );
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

    verify_consumed_verdict(&env, &reviewer_pub, &fixer_pub, "task-1", &head)
        .expect("distinct reviewer verdict must verify");

    // Self-approve rejected
    let self_env = sign_review_record_deterministic(&fixer_secret(), &rec).unwrap();
    let err = verify_consumed_verdict(&self_env, &fixer_pub, &fixer_pub, "task-1", &head)
        .expect_err("self-signed verdict must be rejected");
    assert_eq!(err.code, "forbidden_self_approve");

    // Mismatched task or head rejected
    assert_eq!(
        verify_consumed_verdict(&env, &reviewer_pub, &fixer_pub, "other-task", &head)
            .unwrap_err()
            .code,
        "stale_verdict"
    );
    assert_eq!(
        verify_consumed_verdict(&env, &reviewer_pub, &fixer_pub, "task-1", &"c".repeat(40))
            .unwrap_err()
            .code,
        "stale_verdict"
    );

    // Tampered envelope rejected
    let mut tampered = env.clone();
    if let Some(byte) = tampered.get_mut(20) {
        *byte ^= 0x01;
    }
    assert!(
        verify_consumed_verdict(&tampered, &reviewer_pub, &fixer_pub, "task-1", &head).is_err()
    );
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
    let item = sample_item(
        "task-approve",
        &approved_head,
        env,
        Some(RequeueReason::ChangesRequested),
        None,
    );
    let harness = make_harness("codex");
    let ctx = base_ctx(3);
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
    let handoff = StubHandoff::new();

    let grants = valid_aaf01_grants();

    // 1. Fast-forward: emits IntegratorMergeHandoff with self_merge_prohibited = true
    let wt_ff = StubWorktree::new(&approved_head);
    let broker_ff = StubBroker::passing(&approved_head);
    let retry_ff = InMemoryRetryStore::new(3);
    let out_ff = run_review_fix_tick(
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
    let out_rb = run_review_fix_tick(
        &ctx,
        &harness,
        &grants,
        &item,
        &wt_rb,
        &fixer,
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
    let out_cf = run_review_fix_tick(
        &ctx,
        &harness,
        &grants,
        &item,
        &wt_cf,
        &fixer,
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

    // 4. Pending/failed required CI check: BlockedOnCi and cleans up worktree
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
    let retry_ci = InMemoryRetryStore::new(3);
    let out_ci = run_review_fix_tick(
        &ctx,
        &harness,
        &grants,
        &item,
        &wt_ff,
        &fixer,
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
            worktree_cleaned: true,
            ..
        }
    ));

    // 5. Empty required_checks must fail closed as BlockedOnCi (Pending)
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
    let out_empty_ci = run_review_fix_tick(
        &ctx,
        &harness,
        &grants,
        &item,
        &wt_ff,
        &fixer,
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
        "temp branch was not deleted: {branches}"
    );
}
