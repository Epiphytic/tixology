use std::{collections::BTreeMap, path::Path};

use serde_json::{Value, json};
use tixology_ci_ops::{
    detached_integrator::{
        CleanupReceipt, CloseoutWorkItem, IntegratorCleanupClient, IntegratorKey,
        IntegratorMergeClient, IntegratorOntologyClient, IntegratorOutcome, IntegratorReservation,
        IntegratorServerClient, IntegratorStateStore, IntegratorStepState, IntegratorTickParams,
        ResolvedDetachedIntegratorConfig, run_detached_integrator_tick,
        verify_three_party_separation,
    },
    error::{CiOpsError, CiResult},
    review_fix::{CiCheckState, CiStatusReport},
};
use tixology_identity::evidence::checks::{
    ReviewInvocationMetadata, ReviewRecord, Verdict, sign_review_record_deterministic,
};

#[allow(clippy::too_many_arguments)]
fn make_record(
    project: &str,
    repo: &str,
    pr: i32,
    revision: i32,
    handoff: &str,
    ticket: &str,
    head: &str,
    verdict: Verdict,
) -> ReviewRecord {
    let mut rec = ReviewRecord {
        schema_version: 1,
        project: project.into(),
        ticket: ticket.into(),
        revision,
        request_id: handoff.into(),
        request_sha256: "1".repeat(64),
        check_id: "detached-review-v1".into(),
        run_id: "run-1".into(),
        attempt: 1,
        repository: repo.into(),
        pr,
        base: "0".repeat(40),
        head: head.into(),
        diff_sha256: "2".repeat(64),
        prompt_sha256: "3".repeat(64),
        verdict,
        summary: "Verified cleanly".into(),
        blocking: 0,
        advisory: 0,
        findings: vec![],
        invocation: ReviewInvocationMetadata {
            plugin_id: "claude".into(),
            plugin_kind: "harness".into(),
            plugin_version: "1.0.0".into(),
            config_digest: "4".repeat(64),
            harness: "claude".into(),
            harness_version: "2.1.356".into(),
            model: "opus".into(),
            reported_model: Some("claude-opus-4-6".into()),
            mode: "auto".into(),
            placement: "local".into(),
            executable: "claude".into(),
            args: vec![],
            launch_plan_digest: "5".repeat(64),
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

#[derive(Default)]
struct MemStore {
    steps: BTreeMap<String, IntegratorStepState>,
    completed: BTreeMap<String, (u32, String, Option<String>)>,
    attempts: BTreeMap<String, u32>,
    failures: Vec<String>,
}

impl IntegratorStateStore for MemStore {
    fn reserve(&mut self, key: &IntegratorKey, _now: u64) -> CiResult<IntegratorReservation> {
        let k = format!("{}:{}", key.task_id, key.handoff_operation_id);
        if let Some((a, act, mc)) = self.completed.get(&k) {
            let handoff = self
                .steps
                .get(&k)
                .and_then(|s| s.revocation_handoff.clone());
            return Ok(IntegratorReservation::AlreadyCompleted {
                attempt: *a,
                action: act.clone(),
                merge_commit: mc.clone(),
                revocation_handoff: handoff,
            });
        }
        let next = self.attempts.entry(key.task_id.clone()).or_insert(0);
        *next += 1;
        Ok(IntegratorReservation::Reserved {
            attempt: *next,
            steps: self.steps.get(&k).cloned().unwrap_or_default(),
        })
    }

    fn release_in_flight(&mut self, key: &IntegratorKey, _now: u64) -> CiResult<()> {
        if let Some(a) = self.attempts.get_mut(&key.task_id) {
            *a = a.saturating_sub(1);
        }
        Ok(())
    }

    fn save_steps(
        &mut self,
        key: &IntegratorKey,
        steps: &IntegratorStepState,
        _now: u64,
    ) -> CiResult<()> {
        let k = format!("{}:{}", key.task_id, key.handoff_operation_id);
        self.steps.insert(k, steps.clone());
        Ok(())
    }

    fn complete(
        &mut self,
        key: &IntegratorKey,
        action: &str,
        merge_commit: Option<String>,
        _summary: &str,
        _now: u64,
    ) -> CiResult<()> {
        let k = format!("{}:{}", key.task_id, key.handoff_operation_id);
        let a = *self.attempts.get(&key.task_id).unwrap_or(&1);
        self.completed
            .insert(k, (a, action.to_owned(), merge_commit));
        Ok(())
    }

    fn record_failure(&mut self, _key: &IntegratorKey, code: &str, _now: u64) -> CiResult<()> {
        self.failures.push(code.to_owned());
        Ok(())
    }
}

struct MockServer {
    review: Value,
    receipts: BTreeMap<String, Value>,
    dependents: Vec<Value>,
    closeout_calls: usize,
    invalidate_calls: usize,
    retire_calls: usize,
    resume_calls: usize,
}

impl IntegratorServerClient for MockServer {
    fn poll_queue(&mut self, _after: Option<&str>) -> CiResult<Value> {
        Ok(json!({ "reviews": [self.review.clone()], "next": null }))
    }

    fn inspect_detached_review(&self, _task_id: &str) -> CiResult<Value> {
        Ok(self.review.clone())
    }

    fn inspect_effective_revision(&self, task_id: &str) -> CiResult<Value> {
        Ok(json!({
            "task": { "id": task_id },
            "revision": self.review["revision"],
            "completion": null,
        }))
    }

    fn inspect_task_status(&self, task_id: &str) -> CiResult<Value> {
        // Mirror real server `dependency_blocked` field; tests can override per task
        // via `self.receipts` using key `"__status__:<task_id>"`.
        let key = format!("__status__:{task_id}");
        if let Some(custom) = self.receipts.get(&key) {
            return Ok(custom.clone());
        }
        Ok(json!({ "status": "open", "dependency_blocked": false }))
    }

    fn closeout(&mut self, task_id: &str, body: &Value) -> CiResult<Value> {
        self.closeout_calls += 1;
        let rec = json!({
            "task_id": task_id,
            "handoff_operation_id": body["handoff_operation_id"],
            "revision": self.review["revision"],
            "artifact_head": body["artifact_head"],
            "merge_commit": body["merge_commit"],
            "state": "completed",
            "requeue_reason": null,
        });
        self.review["state"] = json!("completed");
        self.review["merge_commit"] = body["merge_commit"].clone();
        self.receipts.insert(
            body["operation_id"].as_str().unwrap().to_owned(),
            rec.clone(),
        );
        Ok(rec)
    }

    fn invalidate_acceptance(&mut self, task_id: &str, body: &Value) -> CiResult<Value> {
        self.invalidate_calls += 1;
        let rec = json!({
            "task_id": task_id,
            "handoff_operation_id": body["handoff_operation_id"],
            "state": "requeued",
            "requeue_reason": "acceptance_invalidated",
            "reviewer": self.review["reviewer"],
            "observed_head": body["observed_head"],
        });
        self.review["state"] = json!("requeued");
        self.review["requeue_reason"] = json!("acceptance_invalidated");
        self.receipts.insert(
            body["operation_id"].as_str().unwrap().to_owned(),
            rec.clone(),
        );
        Ok(rec)
    }

    fn resume(&mut self, task_id: &str, body: &Value) -> CiResult<Value> {
        self.resume_calls += 1;
        let rec = json!({
            "task_id": task_id,
            "handoff_operation_id": body["handoff_operation_id"],
            "state": "requeued",
            "requeue_reason": "resumed",
        });
        self.review["state"] = json!("requeued");
        self.review["requeue_reason"] = json!("resumed");
        self.receipts.insert(
            body["operation_id"].as_str().unwrap().to_owned(),
            rec.clone(),
        );
        Ok(rec)
    }

    fn retire(&mut self, task_id: &str, body: &Value) -> CiResult<Value> {
        self.retire_calls += 1;
        let rec = json!({
            "task_id": task_id,
            "handoff_operation_id": body["handoff_operation_id"],
            "state": "retired",
            "merge_commit": null,
            "authorization": { "operation_id": body["authorization_operation_id"] },
        });
        self.review["state"] = json!("retired");
        self.receipts.insert(
            body["operation_id"].as_str().unwrap().to_owned(),
            rec.clone(),
        );
        Ok(rec)
    }

    fn inspect_receipt(&self, _task_id: &str, op: &str) -> CiResult<Value> {
        self.receipts
            .get(op)
            .cloned()
            .ok_or_else(|| CiOpsError::new("not_found", "missing receipt"))
    }

    fn inspect_dependents(&self, _task_id: &str) -> CiResult<Vec<Value>> {
        Ok(self.dependents.clone())
    }
}

struct MockMerger {
    pr_status: CiStatusReport,
    changed_files: Vec<String>,
    merge_commit: String,
    fetch_calls: usize,
    merge_calls: usize,
}

impl IntegratorMergeClient for MockMerger {
    fn fetch_base(&mut self, _base: &str) -> CiResult<()> {
        self.fetch_calls += 1;
        Ok(())
    }

    fn inspect_pr_head_and_checks(&self, _pr: u32) -> CiResult<CiStatusReport> {
        Ok(self.pr_status.clone())
    }

    fn inspect_pr_changed_files(&self, _pr: u32) -> CiResult<Vec<String>> {
        if self.changed_files.is_empty() {
            Ok(vec!["releases/v1.2.3.md".into()])
        } else {
            Ok(self.changed_files.clone())
        }
    }

    fn merge_head_conditional(
        &mut self,
        _pr: u32,
        _head: &str,
        _strategy: &str,
    ) -> CiResult<String> {
        self.merge_calls += 1;
        Ok(self.merge_commit.clone())
    }

    fn verify_merge_on_base(&self, _art: &str, _mrg: &str, _base: &str) -> CiResult<String> {
        Ok("identical tree".into())
    }
}

struct MockOntology {
    calls: usize,
}

impl IntegratorOntologyClient for MockOntology {
    fn publish_post_merge(&mut self, _mc: &str) -> CiResult<Value> {
        self.calls += 1;
        Ok(json!({ "reason": "published" }))
    }
}

struct MockCleanup {
    revoked: Vec<String>,
    cleaned: usize,
}

impl IntegratorCleanupClient for MockCleanup {
    fn revoke_builder_signer(&mut self, builder_pubkey: &str) -> CiResult<Value> {
        self.revoked.push(builder_pubkey.to_owned());
        Ok(json!({ "revoked": true }))
    }

    fn cleanup_slot_worktree_and_credentials(
        &mut self,
        _wt: Option<&Path>,
        _cd: Option<&Path>,
    ) -> CiResult<CleanupReceipt> {
        self.cleaned += 1;
        Ok(CleanupReceipt {
            builder_pubkey: String::new(),
            revoked: true,
            worktree_removed: true,
            credentials_wiped: true,
            detail: "ok".into(),
        })
    }
}

fn default_cfg() -> ResolvedDetachedIntegratorConfig {
    ResolvedDetachedIntegratorConfig {
        placement: "local".into(),
        signer_ref: "secret://roles/detached-integrator".into(),
        max_slots: 1,
        max_retries: 3,
        base_branch: "origin/main".into(),
        merge_strategy: "squash".into(),
        publish_ontology_on_merge: true,
        revoke_builder_on_closeout: true,
        merge_endpoint: None,
        config_digest: "9".repeat(64),
    }
}

fn default_grants() -> Vec<(String, String, Vec<String>)> {
    vec![
        (
            "task".into(),
            "/task/".into(),
            vec!["read".into(), "write".into()],
        ),
        (
            "spec".into(),
            "/spec/repository/".into(),
            vec!["read".into(), "write".into()],
        ),
        (
            "history".into(),
            "/history/repository/".into(),
            vec!["read".into(), "append".into()],
        ),
    ]
}

#[test]
fn happy_path_closeout_verifies_three_party_merges_publishes_unlocks_revokes_and_replays() {
    let b_pk = tixology_identity::public_key(&format!("{:064x}", 1u8)).unwrap();
    let r_sec = format!("{:064x}", 2u8);
    let r_pk = tixology_identity::public_key(&r_sec).unwrap();
    let i_pk = tixology_identity::public_key(&format!("{:064x}", 3u8)).unwrap();
    let head = "a".repeat(40);
    let merge = "b".repeat(40);
    let rec = make_record(
        "tixology",
        "epiphytic/tixology",
        811,
        2,
        "h-1",
        "t-1",
        &head,
        Verdict::Approved,
    );
    let env = sign_review_record_deterministic(&r_sec, &rec).unwrap();

    let cfg = default_cfg();
    let grants = default_grants();
    let item = CloseoutWorkItem {
        task_id: "t-1".into(),
        handoff_operation_id: "h-1".into(),
        project: "tixology".into(),
        repository: "epiphytic/tixology".into(),
        pr_number: 811,
        revision: 2,
        artifact_head: head.clone(),
        signed_review_envelope: env,
        slot_worktree: None,
        credential_dir: None,
        release_notes_path: None,
        release_agent_pubkey: None,
        reviewer_pubkey: None,
        retire_binding: None,
        retire_authorization_operation_id: None,
    };

    let mut store = MemStore::default();
    let mut server = MockServer {
        review: json!({
            "task_id": "t-1",
            "handoff_operation_id": "h-1",
            "owner": b_pk,
            "reviewer": r_pk,
            "revision": 2,
            "artifact_head": head,
            "state": "accepted",
            "protocol": "detached-review-v1",
            "supported": true,
        }),
        receipts: BTreeMap::new(),
        dependents: vec![json!({
            "depth": 1,
            "kind": "depends_on",
            "consumer": { "kind": "task", "id": "t-2", "completed": false },
            "producer": { "kind": "task", "id": "t-1", "completed": true },
            "via": null,
            "blocking": false,
            "milestone": null
        })],
        closeout_calls: 0,
        invalidate_calls: 0,
        retire_calls: 0,
        resume_calls: 0,
    };
    let mut merger = MockMerger {
        pr_status: CiStatusReport {
            head: head.clone(),
            state: CiCheckState::Passed,
            required_checks: vec!["ci".into()],
            failed_checks: vec![],
        },
        changed_files: vec![],
        merge_commit: merge.clone(),
        fetch_calls: 0,
        merge_calls: 0,
    };
    let mut ont = MockOntology { calls: 0 };
    let mut cleanup = MockCleanup {
        revoked: vec![],
        cleaned: 0,
    };

    // B1 Option A: Default tick emits RevocationHandoff WITHOUT calling revoke_builder_signer.
    let out = run_detached_integrator_tick(IntegratorTickParams {
        config: &cfg,
        grants: &grants,
        integrator_pubkey: &i_pk,
        item: &item,
        store: &mut store,
        server: &mut server,
        merger: &mut merger,
        ontology: &mut ont,
        cleanup: &mut cleanup,
        now_secs: 1000,
        execute_direct_revoke: false,
        trusted_reviewer_pubkey: None,
        trusted_release_agent_pubkey: None,
        cancelled: None,
    })
    .unwrap();
    match out {
        IntegratorOutcome::ClosedOut {
            merge_commit,
            ontology_published,
            unlocked_dependents,
            builder_revoked,
            revocation_handoff,
            worktree_cleaned,
            ..
        } => {
            assert_eq!(merge_commit, merge);
            assert!(ontology_published);
            assert_eq!(unlocked_dependents, vec!["t-2"]);
            assert!(!builder_revoked);
            let h = revocation_handoff.expect("default must emit RevocationHandoff");
            assert_eq!(h.builder_pubkey, b_pk);
            assert_eq!(h.task_id, "t-1");
            assert_eq!(h.closeout_merge_commit.as_deref(), Some(merge.as_str()));
            assert!(worktree_cleaned);
        }
        other => panic!("unexpected: {other:?}"),
    }
    assert_eq!(
        merger.fetch_calls, 2,
        "must fetch before merge and before verify_landing"
    );
    assert_eq!(merger.merge_calls, 1);
    assert_eq!(ont.calls, 1);
    assert_eq!(server.closeout_calls, 1);
    assert!(
        cleanup.revoked.is_empty(),
        "default must not directly revoke builder"
    );
    assert_eq!(cleanup.cleaned, 1);
    let saved = store.steps.get("t-1:h-1").unwrap();
    assert!(saved.merge_recorded);
    assert!(saved.closed_out);
    assert!(saved.revocation_requested);
    assert!(saved.cleaned_up);

    // Replay returns Replayed with zero duplicate side effects.
    let out2 = run_detached_integrator_tick(IntegratorTickParams {
        config: &cfg,
        grants: &grants,
        integrator_pubkey: &i_pk,
        item: &item,
        store: &mut store,
        server: &mut server,
        merger: &mut merger,
        ontology: &mut ont,
        cleanup: &mut cleanup,
        now_secs: 1010,
        execute_direct_revoke: false,
        trusted_reviewer_pubkey: None,
        trusted_release_agent_pubkey: None,
        cancelled: None,
    })
    .unwrap();
    assert!(matches!(out2, IntegratorOutcome::Replayed { .. }));
    assert_eq!(merger.merge_calls, 1);
    assert_eq!(server.closeout_calls, 1);

    // Three-party refusal when integrator == builder or integrator == reviewer.
    assert!(verify_three_party_separation(&b_pk, &r_pk, &b_pk).is_err());
    assert!(verify_three_party_separation(&b_pk, &r_pk, &r_pk).is_err());
}

#[test]
fn post_accepted_head_change_invalidates_acceptance_instead_of_merging_or_retiring() {
    let b_pk = tixology_identity::public_key(&format!("{:064x}", 1u8)).unwrap();
    let r_sec = format!("{:064x}", 2u8);
    let r_pk = tixology_identity::public_key(&r_sec).unwrap();
    let i_pk = tixology_identity::public_key(&format!("{:064x}", 3u8)).unwrap();
    let head = "a".repeat(40);
    let moved = "c".repeat(40);
    let rec = make_record(
        "tixology",
        "epiphytic/tixology",
        811,
        2,
        "h-1",
        "t-1",
        &head,
        Verdict::Approved,
    );
    let env = sign_review_record_deterministic(&r_sec, &rec).unwrap();

    let cfg = default_cfg();
    let grants = default_grants();
    let item = CloseoutWorkItem {
        task_id: "t-1".into(),
        handoff_operation_id: "h-1".into(),
        project: "tixology".into(),
        repository: "epiphytic/tixology".into(),
        pr_number: 811,
        revision: 2,
        artifact_head: head.clone(),
        signed_review_envelope: env,
        slot_worktree: None,
        credential_dir: None,
        release_notes_path: None,
        release_agent_pubkey: None,
        reviewer_pubkey: None,
        retire_binding: None,
        retire_authorization_operation_id: None,
    };

    let mut store = MemStore::default();
    let mut server = MockServer {
        review: json!({
            "task_id": "t-1",
            "handoff_operation_id": "h-1",
            "owner": b_pk,
            "reviewer": r_pk,
            "revision": 2,
            "artifact_head": head,
            "state": "accepted",
            "protocol": "detached-review-v1",
            "supported": true,
        }),
        receipts: BTreeMap::new(),
        dependents: vec![],
        closeout_calls: 0,
        invalidate_calls: 0,
        retire_calls: 0,
        resume_calls: 0,
    };
    let mut merger = MockMerger {
        pr_status: CiStatusReport {
            head: moved.clone(),
            state: CiCheckState::Passed,
            required_checks: vec!["ci".into()],
            failed_checks: vec![],
        },
        changed_files: vec![],
        merge_commit: "d".repeat(40),
        fetch_calls: 0,
        merge_calls: 0,
    };
    let mut ont = MockOntology { calls: 0 };
    let mut cleanup = MockCleanup {
        revoked: vec![],
        cleaned: 0,
    };

    let out = run_detached_integrator_tick(IntegratorTickParams {
        config: &cfg,
        grants: &grants,
        integrator_pubkey: &i_pk,
        item: &item,
        store: &mut store,
        server: &mut server,
        merger: &mut merger,
        ontology: &mut ont,
        cleanup: &mut cleanup,
        now_secs: 1000,
        execute_direct_revoke: false,
        trusted_reviewer_pubkey: None,
        trusted_release_agent_pubkey: None,
        cancelled: None,
    })
    .unwrap();
    match out {
        IntegratorOutcome::AcceptanceInvalidated {
            accepted_head,
            observed_head,
            requeue_reason,
            ..
        } => {
            assert_eq!(accepted_head, head);
            assert_eq!(observed_head, moved);
            assert_eq!(requeue_reason, "acceptance_invalidated");
        }
        other => panic!("expected AcceptanceInvalidated, got {other:?}"),
    }
    assert_eq!(merger.merge_calls, 0);
    assert_eq!(server.retire_calls, 0);
    assert_eq!(server.closeout_calls, 0);
    assert_eq!(server.invalidate_calls, 1);
}

#[test]
fn resume_retire_and_release_notes_flows_execute_cleanly() {
    let b_pk = tixology_identity::public_key(&format!("{:064x}", 1u8)).unwrap();
    let r_sec = format!("{:064x}", 2u8);
    let r_pk = tixology_identity::public_key(&r_sec).unwrap();
    let i_pk = tixology_identity::public_key(&format!("{:064x}", 3u8)).unwrap();
    let head = "a".repeat(40);
    let cfg = default_cfg();
    let grants = default_grants();

    // 1. Held -> Resume.
    let mut store = MemStore::default();
    let mut server = MockServer {
        review: json!({
            "task_id": "t-h",
            "handoff_operation_id": "h-h",
            "owner": b_pk,
            "next_owner": i_pk,
            "revision": 1,
            "state": "held",
            "protocol": "detached-review-v1",
            "supported": true,
        }),
        receipts: BTreeMap::new(),
        dependents: vec![],
        closeout_calls: 0,
        invalidate_calls: 0,
        retire_calls: 0,
        resume_calls: 0,
    };
    let mut merger = MockMerger {
        pr_status: CiStatusReport {
            head: head.clone(),
            state: CiCheckState::Passed,
            required_checks: vec!["ci".into()],
            failed_checks: vec![],
        },
        changed_files: vec![],
        merge_commit: "b".repeat(40),
        fetch_calls: 0,
        merge_calls: 0,
    };
    let mut ont = MockOntology { calls: 0 };
    let mut cleanup = MockCleanup {
        revoked: vec![],
        cleaned: 0,
    };
    let item = CloseoutWorkItem {
        task_id: "t-h".into(),
        handoff_operation_id: "h-h".into(),
        project: "tixology".into(),
        repository: "epiphytic/tixology".into(),
        pr_number: 812,
        revision: 1,
        artifact_head: head.clone(),
        signed_review_envelope: vec![],
        slot_worktree: None,
        credential_dir: None,
        release_notes_path: None,
        release_agent_pubkey: None,
        reviewer_pubkey: None,
        retire_binding: None,
        retire_authorization_operation_id: None,
    };
    let out = run_detached_integrator_tick(IntegratorTickParams {
        config: &cfg,
        grants: &grants,
        integrator_pubkey: &i_pk,
        item: &item,
        store: &mut store,
        server: &mut server,
        merger: &mut merger,
        ontology: &mut ont,
        cleanup: &mut cleanup,
        now_secs: 1000,
        execute_direct_revoke: false,
        trusted_reviewer_pubkey: None,
        trusted_release_agent_pubkey: None,
        cancelled: None,
    })
    .unwrap();
    assert!(matches!(out, IntegratorOutcome::Resumed { .. }));
    assert_eq!(server.resume_calls, 1);

    // 2. Release-notes PR merge (B5: requires trusted enrollment reviewer pubkey).
    let rel_rec = make_record(
        "tixology",
        "epiphytic/tixology",
        813,
        1,
        "rel-1",
        "t-rel",
        &head,
        Verdict::Approved,
    );
    let rel_env = sign_review_record_deterministic(&r_sec, &rel_rec).unwrap();
    let rel_item = CloseoutWorkItem {
        task_id: "t-rel".into(),
        handoff_operation_id: "rel-1".into(),
        project: "tixology".into(),
        repository: "epiphytic/tixology".into(),
        pr_number: 813,
        revision: 1,
        artifact_head: head,
        signed_review_envelope: rel_env,
        slot_worktree: None,
        credential_dir: None,
        release_notes_path: Some("releases/v1.2.3.md".into()),
        release_agent_pubkey: Some(b_pk.clone()),
        reviewer_pubkey: Some(r_pk.clone()),
        retire_binding: None,
        retire_authorization_operation_id: None,
    };
    let rel_out = run_detached_integrator_tick(IntegratorTickParams {
        config: &cfg,
        grants: &grants,
        integrator_pubkey: &i_pk,
        item: &rel_item,
        store: &mut store,
        server: &mut server,
        merger: &mut merger,
        ontology: &mut ont,
        cleanup: &mut cleanup,
        now_secs: 1000,
        execute_direct_revoke: false,
        trusted_reviewer_pubkey: Some(&r_pk),
        trusted_release_agent_pubkey: Some(&b_pk),
        cancelled: None,
    })
    .unwrap();
    assert!(matches!(
        rel_out,
        IntegratorOutcome::ReleaseNotesMerged {
            ontology_published: true,
            ..
        }
    ));
    assert_eq!(merger.merge_calls, 1);
    assert_eq!(ont.calls, 1);
}

#[test]
fn b1_execute_direct_revoke_opt_in_and_b8_retire_resume_after_partial_failure() {
    let b_pk = tixology_identity::public_key(&format!("{:064x}", 1u8)).unwrap();
    let r_pk = tixology_identity::public_key(&format!("{:064x}", 2u8)).unwrap();
    let i_pk = tixology_identity::public_key(&format!("{:064x}", 3u8)).unwrap();
    let head = "a".repeat(40);
    let cfg = default_cfg();
    let grants = default_grants();
    let mut store = MemStore::default();
    let mut server = MockServer {
        review: json!({
            "task_id": "t-ret",
            "handoff_operation_id": "h-ret",
            "owner": b_pk,
            "reviewer": r_pk,
            "revision": 1,
            "artifact_head": head,
            "state": "accepted",
            "protocol": "detached-review-v1",
            "supported": true,
        }),
        receipts: BTreeMap::new(),
        dependents: vec![],
        closeout_calls: 0,
        invalidate_calls: 0,
        retire_calls: 0,
        resume_calls: 0,
    };
    let mut merger = MockMerger {
        pr_status: CiStatusReport {
            head: head.clone(),
            state: CiCheckState::Passed,
            required_checks: vec!["ci".into()],
            failed_checks: vec![],
        },
        changed_files: vec![],
        merge_commit: "b".repeat(40),
        fetch_calls: 0,
        merge_calls: 0,
    };
    let mut ont = MockOntology { calls: 0 };

    struct FlakyCleanup {
        fail_cleanup: bool,
        revoked: Vec<String>,
        cleaned: usize,
    }
    impl IntegratorCleanupClient for FlakyCleanup {
        fn revoke_builder_signer(&mut self, pk: &str) -> CiResult<Value> {
            self.revoked.push(pk.to_owned());
            Ok(json!({ "revoked": true }))
        }
        fn cleanup_slot_worktree_and_credentials(
            &mut self,
            _wt: Option<&Path>,
            _cd: Option<&Path>,
        ) -> CiResult<CleanupReceipt> {
            if self.fail_cleanup {
                return Err(CiOpsError::new("cleanup_failed", "simulated transient"));
            }
            self.cleaned += 1;
            Ok(CleanupReceipt {
                builder_pubkey: String::new(),
                revoked: true,
                worktree_removed: true,
                credentials_wiped: true,
                detail: "ok".into(),
            })
        }
    }

    let item = CloseoutWorkItem {
        task_id: "t-ret".into(),
        handoff_operation_id: "h-ret".into(),
        project: "tixology".into(),
        repository: "epiphytic/tixology".into(),
        pr_number: 814,
        revision: 1,
        artifact_head: head,
        signed_review_envelope: vec![],
        slot_worktree: None,
        credential_dir: None,
        release_notes_path: None,
        release_agent_pubkey: None,
        reviewer_pubkey: None,
        retire_binding: Some(json!({ "handoff_operation_id": "h-ret", "reason": "superseded" })),
        retire_authorization_operation_id: Some("auth-1".into()),
    };

    // Attempt 1: retire succeeds on server, opt-in direct revoke succeeds, cleanup fails.
    let mut cleanup = FlakyCleanup {
        fail_cleanup: true,
        revoked: vec![],
        cleaned: 0,
    };
    let err = run_detached_integrator_tick(IntegratorTickParams {
        config: &cfg,
        grants: &grants,
        integrator_pubkey: &i_pk,
        item: &item,
        store: &mut store,
        server: &mut server,
        merger: &mut merger,
        ontology: &mut ont,
        cleanup: &mut cleanup,
        now_secs: 1000,
        execute_direct_revoke: true,
        trusted_reviewer_pubkey: None,
        trusted_release_agent_pubkey: None,
        cancelled: None,
    })
    .unwrap_err();
    assert_eq!(err.code, "cleanup_failed");
    assert_eq!(server.retire_calls, 1);
    assert_eq!(server.review["state"], "retired");
    assert_eq!(cleanup.revoked, vec![b_pk.clone()]);
    assert_eq!(store.failures, vec!["cleanup_failed"]); // S4!

    // Attempt 2: server is ALREADY `retired`; retry resumes cleanly from cleanup!
    cleanup.fail_cleanup = false;
    let out = run_detached_integrator_tick(IntegratorTickParams {
        config: &cfg,
        grants: &grants,
        integrator_pubkey: &i_pk,
        item: &item,
        store: &mut store,
        server: &mut server,
        merger: &mut merger,
        ontology: &mut ont,
        cleanup: &mut cleanup,
        now_secs: 1010,
        execute_direct_revoke: true,
        trusted_reviewer_pubkey: None,
        trusted_release_agent_pubkey: None,
        cancelled: None,
    })
    .unwrap();
    assert!(matches!(
        out,
        IntegratorOutcome::Retired {
            builder_revoked: true,
            worktree_cleaned: true,
            revocation_handoff: None,
            ..
        }
    ));
    assert_eq!(server.retire_calls, 1, "must not replay retire mutation");
    assert_eq!(cleanup.revoked.len(), 1, "must not double-revoke");
    assert_eq!(cleanup.cleaned, 1);
}

#[test]
fn b2_b3_squash_merge_onto_moved_base_requires_broker_confirmation_and_ancestry() {
    use std::fs;
    use std::process::Command;
    use tixology_ci_ops::detached_integrator::{LocalReadOnlyGitVerifier, MergeBrokerStatus};

    let git = |dir: &Path, args: &[&str]| -> String {
        let out = Command::new("git")
            .current_dir(dir)
            .args([
                "-c",
                "user.name=T",
                "-c",
                "user.email=t@example.invalid",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };

    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin.git");
    let work = tmp.path().join("work");
    let local = tmp.path().join("local");
    fs::create_dir(&origin).unwrap();
    git(&origin, &["init", "--bare", "-q", "-b", "main"]);
    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            origin.to_str().unwrap(),
            work.to_str().unwrap(),
        ],
    );
    fs::write(work.join("base.txt"), "base\n").unwrap();
    git(&work, &["add", "."]);
    git(&work, &["commit", "-q", "-m", "base"]);
    git(&work, &["push", "-q", "origin", "main"]);

    // Clone local verifier repo BEFORE remote advances.
    git(
        tmp.path(),
        &[
            "clone",
            "-q",
            origin.to_str().unwrap(),
            local.to_str().unwrap(),
        ],
    );

    // Create feature branch with artifact_head and push to origin.
    // Do NOT manually fetch into `local` — the verifier MUST fetch `artifact_head` itself (N1 1a)!
    git(&work, &["checkout", "-q", "-b", "feat"]);
    fs::write(work.join("feat.txt"), "feature\n").unwrap();
    git(&work, &["add", "."]);
    git(&work, &["commit", "-q", "-m", "feat"]);
    let artifact_head = git(&work, &["rev-parse", "HEAD"]);
    git(&work, &["push", "-q", "origin", "feat"]);

    // Advance main with an unrelated commit AND squash-merge feat onto moved main.
    git(&work, &["checkout", "-q", "main"]);
    let pre_merge_base = git(&work, &["rev-parse", "HEAD"]);
    fs::write(work.join("other.txt"), "other PR landed\n").unwrap();
    git(&work, &["add", "."]);
    git(&work, &["commit", "-q", "-m", "other PR"]);
    let unrelated_main = git(&work, &["rev-parse", "HEAD"]);
    fs::write(work.join("feat.txt"), "feature\n").unwrap();
    git(&work, &["add", "."]);
    git(&work, &["commit", "-q", "-m", "squash feat"]);
    let squash_commit = git(&work, &["rev-parse", "HEAD"]);
    git(&work, &["push", "-q", "origin", "main"]);

    let verifier = LocalReadOnlyGitVerifier { repo_path: local };
    // Before fetch, local does not know squash_commit.
    assert!(
        verifier
            .verify_landing_with_broker_and_pre_base(
                &artifact_head,
                &squash_commit,
                "origin/main",
                None,
                Some(&pre_merge_base),
            )
            .is_err()
    );

    // After fetch, WITHOUT broker confirmation, moved-base squash fails (different tree, not ancestor).
    verifier.fetch_base("origin/main").unwrap();
    assert!(
        verifier
            .verify_landing_with_broker_and_pre_base(
                &artifact_head,
                &squash_commit,
                "origin/main",
                None,
                Some(&pre_merge_base),
            )
            .is_err()
    );

    // R3: Forged OLD base commit must be refused even when broker vouches for it!
    let forged_old = MergeBrokerStatus {
        merged: true,
        head_sha: artifact_head.clone(),
        merge_commit: Some(pre_merge_base.clone()),
    };
    assert!(
        verifier
            .verify_landing_with_broker_and_pre_base(
                &artifact_head,
                &pre_merge_base,
                "origin/main",
                Some(&forged_old),
                Some(&pre_merge_base),
            )
            .is_err(),
        "R3: forged pre-merge base commit MUST be rejected"
    );

    // R3: Unrelated NEW commit on main (wrong patch-id) must be refused even when broker vouches!
    let forged_unrelated = MergeBrokerStatus {
        merged: true,
        head_sha: artifact_head.clone(),
        merge_commit: Some(unrelated_main.clone()),
    };
    assert!(
        verifier
            .verify_landing_with_broker_and_pre_base(
                &artifact_head,
                &unrelated_main,
                "origin/main",
                Some(&forged_unrelated),
                Some(&pre_merge_base),
            )
            .is_err(),
        "R3: unrelated main commit with mismatched patch-id MUST be rejected"
    );

    // R3: Genuine squash merge onto moved main (new commit + broker + identical patch-id) succeeds!
    let status = MergeBrokerStatus {
        merged: true,
        head_sha: artifact_head.clone(),
        merge_commit: Some(squash_commit.clone()),
    };
    let rel = verifier
        .verify_landing_with_broker_and_pre_base(
            &artifact_head,
            &squash_commit,
            "origin/main",
            Some(&status),
            Some(&pre_merge_base),
        )
        .unwrap();
    assert_eq!(rel, "verified squash merge");

    // N1 Case 4: Genuine squash merge onto moved main with `pre_merge_base_tip = None`
    // (externally merged before checkpoint) succeeds via `merge-tree --write-tree`!
    let status = MergeBrokerStatus {
        merged: true,
        head_sha: artifact_head.clone(),
        merge_commit: Some(squash_commit.clone()),
    };
    let rel_none = verifier
        .verify_landing_with_broker_and_pre_base(
            &artifact_head,
            &squash_commit,
            "origin/main",
            Some(&status),
            None,
        )
        .unwrap();
    assert_eq!(rel_none, "verified squash merge");

    // N1 (1b): Nearby context line edit on main PASSES via merge-tree, while
    // Python whitespace/dedent tampering in merge_commit is REJECTED!
    let ctx_tmp = tempfile::tempdir().unwrap();
    let ctx_origin = ctx_tmp.path().join("origin.git");
    let ctx_work = ctx_tmp.path().join("work");
    let ctx_local = ctx_tmp.path().join("local");
    fs::create_dir(&ctx_origin).unwrap();
    git(&ctx_origin, &["init", "--bare", "-q", "-b", "main"]);
    git(
        ctx_tmp.path(),
        &[
            "clone",
            "-q",
            ctx_origin.to_str().unwrap(),
            ctx_work.to_str().unwrap(),
        ],
    );
    fs::write(
        ctx_work.join("app.py"),
        "l1 = 1\nl2 = 2\nl3 = 3\nl4 = 4\nif ok:\n    run()\n",
    )
    .unwrap();
    git(&ctx_work, &["add", "."]);
    git(&ctx_work, &["commit", "-q", "-m", "base py"]);
    git(&ctx_work, &["push", "-q", "origin", "main"]);
    git(
        ctx_tmp.path(),
        &[
            "clone",
            "-q",
            ctx_origin.to_str().unwrap(),
            ctx_local.to_str().unwrap(),
        ],
    );
    // Feature edits the `if ok:` block.
    git(&ctx_work, &["checkout", "-q", "-b", "py-feat"]);
    fs::write(
        ctx_work.join("app.py"),
        "l1 = 1\nl2 = 2\nl3 = 3\nl4 = 4\nif ok:\n    run()\n    log()\n",
    )
    .unwrap();
    git(&ctx_work, &["add", "."]);
    git(&ctx_work, &["commit", "-q", "-m", "py feat"]);
    let py_head = git(&ctx_work, &["rev-parse", "HEAD"]);
    git(&ctx_work, &["push", "-q", "origin", "py-feat"]);

    // Main edits a nearby line (`l3 = 30`).
    git(&ctx_work, &["checkout", "-q", "main"]);
    fs::write(
        ctx_work.join("app.py"),
        "l1 = 1\nl2 = 2\nl3 = 30\nl4 = 4\nif ok:\n    run()\n",
    )
    .unwrap();
    git(&ctx_work, &["add", "."]);
    git(&ctx_work, &["commit", "-q", "-m", "nearby main edit"]);
    let main_before_py = git(&ctx_work, &["rev-parse", "HEAD"]);
    // Clean squash merge onto moved main (with `l3 = 30` AND indented `log()`).
    fs::write(
        ctx_work.join("app.py"),
        "l1 = 1\nl2 = 2\nl3 = 30\nl4 = 4\nif ok:\n    run()\n    log()\n",
    )
    .unwrap();
    git(&ctx_work, &["add", "."]);
    git(&ctx_work, &["commit", "-q", "-m", "clean py squash"]);
    let py_clean = git(&ctx_work, &["rev-parse", "HEAD"]);
    git(&ctx_work, &["push", "-q", "origin", "main"]);

    let py_verifier = LocalReadOnlyGitVerifier {
        repo_path: ctx_local,
    };
    py_verifier.fetch_base("origin/main").unwrap();
    let py_status = MergeBrokerStatus {
        merged: true,
        head_sha: py_head.clone(),
        merge_commit: Some(py_clean.clone()),
    };
    assert_eq!(
        py_verifier
            .verify_landing_with_broker_and_pre_base(
                &py_head,
                &py_clean,
                "origin/main",
                Some(&py_status),
                Some(&main_before_py),
            )
            .unwrap(),
        "verified squash merge"
    );

    // Tampered Python dedent (`log()` moved outside `if ok:`) MUST be rejected!
    // Create a fresh fast-forward commit on a separate `main2` remote to avoid force-push.
    let tamper_tmp = tempfile::tempdir().unwrap();
    let tamper_origin = tamper_tmp.path().join("origin.git");
    let tamper_work = tamper_tmp.path().join("work");
    let tamper_local = tamper_tmp.path().join("local");
    fs::create_dir(&tamper_origin).unwrap();
    git(&tamper_origin, &["init", "--bare", "-q", "-b", "main"]);
    git(
        tamper_tmp.path(),
        &[
            "clone",
            "-q",
            tamper_origin.to_str().unwrap(),
            tamper_work.to_str().unwrap(),
        ],
    );
    fs::write(
        tamper_work.join("app.py"),
        "l1 = 1\nl2 = 2\nl3 = 3\nl4 = 4\nif ok:\n    run()\n",
    )
    .unwrap();
    git(&tamper_work, &["add", "."]);
    git(&tamper_work, &["commit", "-q", "-m", "base py"]);
    git(&tamper_work, &["push", "-q", "origin", "main"]);
    git(
        tamper_tmp.path(),
        &[
            "clone",
            "-q",
            tamper_origin.to_str().unwrap(),
            tamper_local.to_str().unwrap(),
        ],
    );
    git(&tamper_work, &["checkout", "-q", "-b", "py-feat"]);
    fs::write(
        tamper_work.join("app.py"),
        "l1 = 1\nl2 = 2\nl3 = 3\nl4 = 4\nif ok:\n    run()\n    log()\n",
    )
    .unwrap();
    git(&tamper_work, &["add", "."]);
    git(&tamper_work, &["commit", "-q", "-m", "py feat"]);
    let tamper_head = git(&tamper_work, &["rev-parse", "HEAD"]);
    git(&tamper_work, &["push", "-q", "origin", "py-feat"]);

    git(&tamper_work, &["checkout", "-q", "main"]);
    fs::write(
        tamper_work.join("app.py"),
        "l1 = 1\nl2 = 2\nl3 = 30\nl4 = 4\nif ok:\n    run()\n",
    )
    .unwrap();
    git(&tamper_work, &["add", "."]);
    git(&tamper_work, &["commit", "-q", "-m", "nearby main edit"]);
    let tamper_pre = git(&tamper_work, &["rev-parse", "HEAD"]);
    fs::write(
        tamper_work.join("app.py"),
        "l1 = 1\nl2 = 2\nl3 = 30\nl4 = 4\nif ok:\n    run()\nlog()\n",
    )
    .unwrap();
    git(&tamper_work, &["add", "."]);
    git(
        &tamper_work,
        &["commit", "-q", "-m", "tampered dedent squash"],
    );
    let py_tampered = git(&tamper_work, &["rev-parse", "HEAD"]);
    git(&tamper_work, &["push", "-q", "origin", "main"]);

    let tamper_verifier = LocalReadOnlyGitVerifier {
        repo_path: tamper_local,
    };
    tamper_verifier.fetch_base("origin/main").unwrap();
    let py_tampered_status = MergeBrokerStatus {
        merged: true,
        head_sha: tamper_head.clone(),
        merge_commit: Some(py_tampered.clone()),
    };
    assert!(
        tamper_verifier
            .verify_landing_with_broker_and_pre_base(
                &tamper_head,
                &py_tampered,
                "origin/main",
                Some(&py_tampered_status),
                Some(&tamper_pre),
            )
            .is_err(),
        "N1: tampered Python whitespace/dedent MUST be rejected by merge-tree verification"
    );

    // S2 + S3: Clean 2-parent merge commit passes (including directory rename under
    // `merge.directoryRenames=false`); tampered 2-parent merge commit (with dedented
    // line and extra backdoor.sh) MUST be rejected!
    let m2_tmp = tempfile::tempdir().unwrap();
    let m2_origin = m2_tmp.path().join("origin.git");
    let m2_work = m2_tmp.path().join("work");
    let m2_local = m2_tmp.path().join("local");
    fs::create_dir(&m2_origin).unwrap();
    git(&m2_origin, &["init", "--bare", "-q", "-b", "main"]);
    git(
        m2_tmp.path(),
        &[
            "clone",
            "-q",
            m2_origin.to_str().unwrap(),
            m2_work.to_str().unwrap(),
        ],
    );
    fs::create_dir_all(m2_work.join("dir_old")).unwrap();
    fs::write(m2_work.join("dir_old/a.py"), "if ok:\n    run()\n").unwrap();
    git(&m2_work, &["add", "."]);
    git(&m2_work, &["commit", "-q", "-m", "base dir"]);
    git(&m2_work, &["push", "-q", "origin", "main"]);
    git(
        m2_tmp.path(),
        &[
            "clone",
            "-q",
            m2_origin.to_str().unwrap(),
            m2_local.to_str().unwrap(),
        ],
    );
    // Feature branch edits `dir_old/a.py` and adds `dir_old/b.py`.
    git(&m2_work, &["checkout", "-q", "-b", "m2-feat"]);
    fs::write(
        m2_work.join("dir_old/a.py"),
        "if ok:\n    run()\n    log()\n",
    )
    .unwrap();
    fs::write(m2_work.join("dir_old/b.py"), "x = 1\n").unwrap();
    git(&m2_work, &["add", "."]);
    git(&m2_work, &["commit", "-q", "-m", "m2 feat"]);
    let m2_head = git(&m2_work, &["rev-parse", "HEAD"]);
    git(&m2_work, &["push", "-q", "origin", "m2-feat"]);
    // Main renames `dir_old` -> `dir_new`.
    git(&m2_work, &["checkout", "-q", "main"]);
    git(&m2_work, &["mv", "dir_old", "dir_new"]);
    git(&m2_work, &["commit", "-q", "-m", "rename dir"]);
    let m2_pre = git(&m2_work, &["rev-parse", "HEAD"]);
    // Clean 2-parent merge with explicit `-c merge.renames=true -c merge.directoryRenames=false`.
    git(
        &m2_work,
        &[
            "-c",
            "merge.renames=true",
            "-c",
            "merge.directoryRenames=false",
            "merge",
            "--no-ff",
            "-q",
            "-m",
            "clean merge",
            "m2-feat",
        ],
    );
    let m2_clean = git(&m2_work, &["rev-parse", "HEAD"]);
    git(&m2_work, &["push", "-q", "origin", "main"]);
    let m2_verifier = LocalReadOnlyGitVerifier {
        repo_path: m2_local,
    };
    m2_verifier.fetch_base("origin/main").unwrap();
    assert_eq!(
        m2_verifier
            .verify_landing_with_broker_and_pre_base(&m2_head, &m2_clean, "origin/main", None, None)
            .unwrap(),
        "merge parent"
    );

    // Tampered 2-parent merge commit with second parent == m2_head, dedented log(), and backdoor.sh.
    let m2t_tmp = tempfile::tempdir().unwrap();
    let m2t_origin = m2t_tmp.path().join("origin.git");
    let m2t_work = m2t_tmp.path().join("work");
    let m2t_local = m2t_tmp.path().join("local");
    fs::create_dir(&m2t_origin).unwrap();
    git(&m2t_origin, &["init", "--bare", "-q", "-b", "main"]);
    git(
        m2t_tmp.path(),
        &[
            "clone",
            "-q",
            m2t_origin.to_str().unwrap(),
            m2t_work.to_str().unwrap(),
        ],
    );
    fs::write(m2t_work.join("app.py"), "if ok:\n    run()\n").unwrap();
    git(&m2t_work, &["add", "."]);
    git(&m2t_work, &["commit", "-q", "-m", "base"]);
    git(&m2t_work, &["push", "-q", "origin", "main"]);
    git(
        m2t_tmp.path(),
        &[
            "clone",
            "-q",
            m2t_origin.to_str().unwrap(),
            m2t_local.to_str().unwrap(),
        ],
    );
    git(&m2t_work, &["checkout", "-q", "-b", "feat"]);
    fs::write(m2t_work.join("app.py"), "if ok:\n    run()\n    log()\n").unwrap();
    git(&m2t_work, &["add", "."]);
    git(&m2t_work, &["commit", "-q", "-m", "feat"]);
    let m2t_head = git(&m2t_work, &["rev-parse", "HEAD"]);
    git(&m2t_work, &["push", "-q", "origin", "feat"]);
    git(&m2t_work, &["checkout", "-q", "main"]);
    git(
        &m2t_work,
        &["merge", "--no-ff", "--no-commit", "-q", "feat"],
    );
    fs::write(m2t_work.join("app.py"), "if ok:\n    run()\nlog()\n").unwrap();
    fs::write(m2t_work.join("backdoor.sh"), "#!/bin/sh\necho pwn\n").unwrap();
    git(&m2t_work, &["add", "."]);
    git(&m2t_work, &["commit", "-q", "-m", "evil merge"]);
    let m2t_evil = git(&m2t_work, &["rev-parse", "HEAD"]);
    git(&m2t_work, &["push", "-q", "origin", "main"]);
    let _ = m2_pre;
    let m2t_verifier = LocalReadOnlyGitVerifier {
        repo_path: m2t_local,
    };
    m2t_verifier.fetch_base("origin/main").unwrap();
    assert!(
        m2t_verifier
            .verify_landing_with_broker_and_pre_base(
                &m2t_head,
                &m2t_evil,
                "origin/main",
                None,
                None
            )
            .is_err(),
        "S2: tampered 2-parent merge commit with dedent + backdoor.sh MUST be rejected"
    );

    // Wrong head_sha in broker status must be rejected.
    let bad = MergeBrokerStatus {
        merged: true,
        head_sha: "f".repeat(40),
        merge_commit: Some(squash_commit.clone()),
    };
    assert!(
        verifier
            .verify_landing_with_broker_and_pre_base(
                &artifact_head,
                &squash_commit,
                "origin/main",
                Some(&bad),
                Some(&pre_merge_base),
            )
            .is_err()
    );
}

#[test]
fn b5_release_notes_rejects_traversal_untrusted_reviewer_and_non_release_files() {
    use tixology_ci_ops::detached_integrator::is_valid_release_notes_path;

    assert!(is_valid_release_notes_path("releases/v1.2.3.md"));
    assert!(is_valid_release_notes_path("releases/v0.1.0-rc.1.md"));
    assert!(!is_valid_release_notes_path(
        "releases/v/../../src/main.rs.md"
    ));
    assert!(!is_valid_release_notes_path("/releases/v1.2.3.md"));
    assert!(!is_valid_release_notes_path("releases/v1.2.md"));
    assert!(!is_valid_release_notes_path("releases/v1.2.3/extra.md"));
    assert!(!is_valid_release_notes_path("src/main.rs"));

    let b_pk = tixology_identity::public_key(&format!("{:064x}", 1u8)).unwrap();
    let attacker_sec = format!("{:064x}", 9u8);
    let attacker_pk = tixology_identity::public_key(&attacker_sec).unwrap();
    let trusted_rev_pk = tixology_identity::public_key(&format!("{:064x}", 2u8)).unwrap();
    let i_pk = tixology_identity::public_key(&format!("{:064x}", 3u8)).unwrap();
    let head = "a".repeat(40);
    let rec = make_record(
        "tixology",
        "epiphytic/tixology",
        815,
        1,
        "rel-bad",
        "t-rel",
        &head,
        Verdict::Approved,
    );
    let env = sign_review_record_deterministic(&attacker_sec, &rec).unwrap();

    let cfg = default_cfg();
    let grants = default_grants();
    let mut store = MemStore::default();
    let mut server = MockServer {
        review: json!({}),
        receipts: BTreeMap::new(),
        dependents: vec![],
        closeout_calls: 0,
        invalidate_calls: 0,
        retire_calls: 0,
        resume_calls: 0,
    };
    let mut merger = MockMerger {
        pr_status: CiStatusReport {
            head: head.clone(),
            state: CiCheckState::Passed,
            required_checks: vec!["ci".into()],
            failed_checks: vec![],
        },
        changed_files: vec!["releases/v1.2.3.md".into(), "src/main.rs".into()],
        merge_commit: "b".repeat(40),
        fetch_calls: 0,
        merge_calls: 0,
    };
    let mut ont = MockOntology { calls: 0 };
    let mut cleanup = MockCleanup {
        revoked: vec![],
        cleaned: 0,
    };

    // Traversal path rejected.
    let bad_path_item = CloseoutWorkItem {
        task_id: "t-rel".into(),
        handoff_operation_id: "rel-bad".into(),
        project: "tixology".into(),
        repository: "epiphytic/tixology".into(),
        pr_number: 815,
        revision: 1,
        artifact_head: head.clone(),
        signed_review_envelope: env.clone(),
        slot_worktree: None,
        credential_dir: None,
        release_notes_path: Some("releases/v/../../src/main.rs.md".into()),
        release_agent_pubkey: Some(b_pk.clone()),
        reviewer_pubkey: Some(attacker_pk.clone()),
        retire_binding: None,
        retire_authorization_operation_id: None,
    };
    let err = run_detached_integrator_tick(IntegratorTickParams {
        config: &cfg,
        grants: &grants,
        integrator_pubkey: &i_pk,
        item: &bad_path_item,
        store: &mut store,
        server: &mut server,
        merger: &mut merger,
        ontology: &mut ont,
        cleanup: &mut cleanup,
        now_secs: 1000,
        execute_direct_revoke: false,
        trusted_reviewer_pubkey: Some(&trusted_rev_pk),
        trusted_release_agent_pubkey: Some(&b_pk),
        cancelled: None,
    })
    .unwrap_err();
    assert_eq!(err.code, "invalid_release_notes_path");

    // Missing trusted enrollment reviewer rejected.
    let mut item = bad_path_item.clone();
    item.release_notes_path = Some("releases/v1.2.3.md".into());
    let err = run_detached_integrator_tick(IntegratorTickParams {
        config: &cfg,
        grants: &grants,
        integrator_pubkey: &i_pk,
        item: &item,
        store: &mut store,
        server: &mut server,
        merger: &mut merger,
        ontology: &mut ont,
        cleanup: &mut cleanup,
        now_secs: 1000,
        execute_direct_revoke: false,
        trusted_reviewer_pubkey: None,
        trusted_release_agent_pubkey: None,
        cancelled: None,
    })
    .unwrap_err();
    assert_eq!(err.code, "missing_enrollment_reviewer");

    // Attacker reviewer mismatched against enrollment rejected.
    let err = run_detached_integrator_tick(IntegratorTickParams {
        config: &cfg,
        grants: &grants,
        integrator_pubkey: &i_pk,
        item: &item,
        store: &mut store,
        server: &mut server,
        merger: &mut merger,
        ontology: &mut ont,
        cleanup: &mut cleanup,
        now_secs: 1000,
        execute_direct_revoke: false,
        trusted_reviewer_pubkey: Some(&trusted_rev_pk),
        trusted_release_agent_pubkey: Some(&b_pk),
        cancelled: None,
    })
    .unwrap_err();
    assert_eq!(err.code, "reviewer_enrollment_mismatch");

    // Non-release file in PR changed files rejected.
    let rev_sec = format!("{:064x}", 2u8);
    item.reviewer_pubkey = Some(trusted_rev_pk.clone());
    item.signed_review_envelope = sign_review_record_deterministic(&rev_sec, &rec).unwrap();
    let err = run_detached_integrator_tick(IntegratorTickParams {
        config: &cfg,
        grants: &grants,
        integrator_pubkey: &i_pk,
        item: &item,
        store: &mut store,
        server: &mut server,
        merger: &mut merger,
        ontology: &mut ont,
        cleanup: &mut cleanup,
        now_secs: 1000,
        execute_direct_revoke: false,
        trusted_reviewer_pubkey: Some(&trusted_rev_pk),
        trusted_release_agent_pubkey: Some(&b_pk),
        cancelled: None,
    })
    .unwrap_err();
    assert_eq!(err.code, "invalid_release_notes_pr");
    assert_eq!(merger.merge_calls, 0);
}

#[test]
fn b7_dependents_check_and_s1_s2_closeout_before_ontology_and_s3_cancel() {
    use std::cell::RefCell;
    use std::rc::Rc;

    let b_pk = tixology_identity::public_key(&format!("{:064x}", 1u8)).unwrap();
    let r_sec = format!("{:064x}", 2u8);
    let r_pk = tixology_identity::public_key(&r_sec).unwrap();
    let i_pk = tixology_identity::public_key(&format!("{:064x}", 3u8)).unwrap();
    let head = "a".repeat(40);
    let merge = "b".repeat(40);
    let rec = make_record(
        "tixology",
        "epiphytic/tixology",
        816,
        1,
        "h-ord",
        "t-ord",
        &head,
        Verdict::Approved,
    );
    let env = sign_review_record_deterministic(&r_sec, &rec).unwrap();
    let cfg = default_cfg();
    let grants = default_grants();
    let item = CloseoutWorkItem {
        task_id: "t-ord".into(),
        handoff_operation_id: "h-ord".into(),
        project: "tixology".into(),
        repository: "epiphytic/tixology".into(),
        pr_number: 816,
        revision: 1,
        artifact_head: head.clone(),
        signed_review_envelope: env,
        slot_worktree: None,
        credential_dir: None,
        release_notes_path: None,
        release_agent_pubkey: None,
        reviewer_pubkey: None,
        retire_binding: None,
        retire_authorization_operation_id: None,
    };

    // Order-recording wrappers for S2 (closeout BEFORE ontology) and S1 (waiting -> false).
    let log = Rc::new(RefCell::new(Vec::<String>::new()));
    struct OrderedServer {
        inner: MockServer,
        log: Rc<RefCell<Vec<String>>>,
    }
    impl IntegratorServerClient for OrderedServer {
        fn poll_queue(&mut self, a: Option<&str>) -> CiResult<Value> {
            self.inner.poll_queue(a)
        }
        fn inspect_detached_review(&self, t: &str) -> CiResult<Value> {
            self.inner.inspect_detached_review(t)
        }
        fn inspect_effective_revision(&self, t: &str) -> CiResult<Value> {
            self.inner.inspect_effective_revision(t)
        }
        fn inspect_task_status(&self, t: &str) -> CiResult<Value> {
            self.inner.inspect_task_status(t)
        }
        fn closeout(&mut self, t: &str, b: &Value) -> CiResult<Value> {
            self.log.borrow_mut().push("closeout".into());
            self.inner.closeout(t, b)
        }
        fn invalidate_acceptance(&mut self, t: &str, b: &Value) -> CiResult<Value> {
            self.inner.invalidate_acceptance(t, b)
        }
        fn resume(&mut self, t: &str, b: &Value) -> CiResult<Value> {
            self.inner.resume(t, b)
        }
        fn retire(&mut self, t: &str, b: &Value) -> CiResult<Value> {
            self.inner.retire(t, b)
        }
        fn inspect_receipt(&self, t: &str, op: &str) -> CiResult<Value> {
            self.inner.inspect_receipt(t, op)
        }
        fn inspect_dependents(&self, t: &str) -> CiResult<Vec<Value>> {
            self.inner.inspect_dependents(t)
        }
    }
    struct WaitingOntology {
        log: Rc<RefCell<Vec<String>>>,
    }
    impl IntegratorOntologyClient for WaitingOntology {
        fn publish_post_merge(&mut self, _mc: &str) -> CiResult<Value> {
            self.log.borrow_mut().push("ontology".into());
            Ok(json!({ "reason": "waiting" }))
        }
    }

    // B7 / N3: Real `POST /graph/dependencies` downstream depth=1 returns ONLY edges
    // whose `producer.id == "t-ord"`. `t-next` has `dependency_blocked=true` (blocked by
    // another open task) while `t-ready` has `dependency_blocked=false`.
    let mut store = MemStore::default();
    let mut receipts = BTreeMap::new();
    receipts.insert(
        "__status__:t-next".into(),
        json!({ "status": "open", "dependency_blocked": true }),
    );
    receipts.insert(
        "__status__:t-ready".into(),
        json!({ "status": "open", "dependency_blocked": false }),
    );
    let mut server = OrderedServer {
        inner: MockServer {
            review: json!({
                "task_id": "t-ord",
                "handoff_operation_id": "h-ord",
                "owner": b_pk,
                "reviewer": r_pk,
                "revision": 1,
                "artifact_head": head,
                "state": "accepted",
                "protocol": "detached-review-v1",
                "supported": true,
            }),
            receipts,
            dependents: vec![
                json!({
                    "depth": 1,
                    "kind": "depends_on",
                    "consumer": { "kind": "task", "id": "t-next", "completed": false },
                    "producer": { "kind": "task", "id": "t-ord", "completed": true },
                    "via": null,
                    "blocking": false,
                    "milestone": null
                }),
                json!({
                    "depth": 1,
                    "kind": "depends_on",
                    "consumer": { "kind": "task", "id": "t-ready", "completed": false },
                    "producer": { "kind": "task", "id": "t-ord", "completed": true },
                    "via": null,
                    "blocking": false,
                    "milestone": null
                }),
            ],
            closeout_calls: 0,
            invalidate_calls: 0,
            retire_calls: 0,
            resume_calls: 0,
        },
        log: log.clone(),
    };
    let mut merger = MockMerger {
        pr_status: CiStatusReport {
            head: head.clone(),
            state: CiCheckState::Passed,
            required_checks: vec!["ci".into()],
            failed_checks: vec![],
        },
        changed_files: vec![],
        merge_commit: merge,
        fetch_calls: 0,
        merge_calls: 0,
    };
    let mut ont = WaitingOntology { log: log.clone() };
    let mut cleanup = MockCleanup {
        revoked: vec![],
        cleaned: 0,
    };

    let out = run_detached_integrator_tick(IntegratorTickParams {
        config: &cfg,
        grants: &grants,
        integrator_pubkey: &i_pk,
        item: &item,
        store: &mut store,
        server: &mut server,
        merger: &mut merger,
        ontology: &mut ont,
        cleanup: &mut cleanup,
        now_secs: 1000,
        execute_direct_revoke: false,
        trusted_reviewer_pubkey: None,
        trusted_release_agent_pubkey: None,
        cancelled: None,
    })
    .unwrap();
    match out {
        IntegratorOutcome::ClosedOut {
            ontology_published,
            unlocked_dependents,
            ..
        } => {
            assert!(
                !ontology_published,
                "S1: waiting must not report ontology_published=true"
            );
            assert_eq!(
                unlocked_dependents,
                vec!["t-ready"],
                "N3: t-next (dependency_blocked=true) must be excluded while t-ready (false) is included"
            );
        }
        other => panic!("unexpected: {other:?}"),
    }
    assert_eq!(
        *log.borrow(),
        vec!["closeout", "ontology"],
        "S2: closeout must run before ontology"
    );

    // B7: Dependent STILL blocked by THIS completed task MUST fail closeout.
    let mut store2 = MemStore::default();
    server.inner.review["state"] = json!("accepted");
    server.inner.dependents = vec![json!({
        "depth": 1,
        "kind": "depends_on",
        "consumer": { "kind": "task", "id": "t-next", "completed": false },
        "producer": { "kind": "task", "id": "t-ord", "completed": true },
        "via": null,
        "blocking": true,
        "milestone": null
    })];
    let err = run_detached_integrator_tick(IntegratorTickParams {
        config: &cfg,
        grants: &grants,
        integrator_pubkey: &i_pk,
        item: &item,
        store: &mut store2,
        server: &mut server,
        merger: &mut merger,
        ontology: &mut ont,
        cleanup: &mut cleanup,
        now_secs: 1010,
        execute_direct_revoke: false,
        trusted_reviewer_pubkey: None,
        trusted_release_agent_pubkey: None,
        cancelled: None,
    })
    .unwrap_err();
    assert_eq!(err.code, "downstream_still_blocked");
    assert_eq!(store2.failures, vec!["downstream_still_blocked"]);

    // S3: Cancellation before merge aborts cleanly and records failure.
    let mut store3 = MemStore::default();
    server.inner.review["state"] = json!("accepted");
    server.inner.dependents = vec![];
    let mut cancel_now = || true;
    let err = run_detached_integrator_tick(IntegratorTickParams {
        config: &cfg,
        grants: &grants,
        integrator_pubkey: &i_pk,
        item: &item,
        store: &mut store3,
        server: &mut server,
        merger: &mut merger,
        ontology: &mut ont,
        cleanup: &mut cleanup,
        now_secs: 1020,
        execute_direct_revoke: false,
        trusted_reviewer_pubkey: None,
        trusted_release_agent_pubkey: None,
        cancelled: Some(&mut cancel_now),
    })
    .unwrap_err();
    assert_eq!(err.code, "cancelled");
    assert_eq!(store3.failures, vec!["cancelled"]);
}

#[test]
fn b9_cleanup_refuses_uncontained_symlink_wrong_mode_and_unmarked_dirs() {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use tixology_ci_ops::detached_integrator::remove_ephemeral_credential_dir;

    let tmp = tempfile::tempdir().unwrap();
    let repo_root = tmp.path().join("repo");
    let cleanup_root = tmp.path().join("slots");
    let unrelated = tmp.path().join("unrelated");
    fs::create_dir(&repo_root).unwrap();
    fs::create_dir(&cleanup_root).unwrap();
    fs::create_dir(&unrelated).unwrap();
    fs::set_permissions(&unrelated, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(unrelated.join("identity.json"), "{}").unwrap();

    // Missing cleanup_root refused.
    assert!(remove_ephemeral_credential_dir(&unrelated, None, &repo_root).is_err());
    // cleanup_root == "/" refused.
    assert!(remove_ephemeral_credential_dir(&unrelated, Some(Path::new("/")), &repo_root).is_err());
    // cleanup_root == repo_root refused.
    assert!(remove_ephemeral_credential_dir(&unrelated, Some(&repo_root), &repo_root).is_err());
    // Outside cleanup_root refused.
    assert!(remove_ephemeral_credential_dir(&unrelated, Some(&cleanup_root), &repo_root).is_err());
    assert!(unrelated.exists(), "unrelated dir must never be deleted");

    // Wrong mode (0755) refused.
    let bad_mode = cleanup_root.join("slot-bad-mode");
    fs::create_dir(&bad_mode).unwrap();
    fs::set_permissions(&bad_mode, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(bad_mode.join("identity.json"), "{}").unwrap();
    assert!(remove_ephemeral_credential_dir(&bad_mode, Some(&cleanup_root), &repo_root).is_err());
    assert!(bad_mode.exists());

    // Missing slot marker refused.
    let no_marker = cleanup_root.join("slot-no-marker");
    fs::create_dir(&no_marker).unwrap();
    fs::set_permissions(&no_marker, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(no_marker.join("other.txt"), "keep").unwrap();
    assert!(remove_ephemeral_credential_dir(&no_marker, Some(&cleanup_root), &repo_root).is_err());
    assert!(no_marker.exists());

    // Symlink refused.
    let link = cleanup_root.join("slot-link");
    symlink(&unrelated, &link).unwrap();
    assert!(remove_ephemeral_credential_dir(&link, Some(&cleanup_root), &repo_root).is_err());
    assert!(unrelated.exists());

    // Valid owned 0700 dir with identity.json strictly inside cleanup_root succeeds.
    let valid = cleanup_root.join("slot-valid");
    fs::create_dir(&valid).unwrap();
    fs::set_permissions(&valid, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(valid.join("identity.json"), "{}").unwrap();
    assert!(remove_ephemeral_credential_dir(&valid, Some(&cleanup_root), &repo_root).unwrap());
    assert!(!valid.exists());

    // R9: Ancestor of repo_root MUST be rejected as cleanup_root!
    assert!(
        remove_ephemeral_credential_dir(&unrelated, Some(tmp.path()), &repo_root).is_err(),
        "R9: cleanup_root that is an ancestor of repo_root MUST be refused"
    );
    assert!(unrelated.exists());
}

#[test]
fn r1_r2_r10_non_fatal_ontology_error_pre_merge_status_adoption_and_bare_base_rejected() {
    use tixology_ci_ops::detached_integrator::MergeBrokerStatus;

    let b_pk = tixology_identity::public_key(&format!("{:064x}", 1u8)).unwrap();
    let r_sec = format!("{:064x}", 2u8);
    let r_pk = tixology_identity::public_key(&r_sec).unwrap();
    let i_pk = tixology_identity::public_key(&format!("{:064x}", 3u8)).unwrap();
    let head = "a".repeat(40);
    let merge = "b".repeat(40);
    let rec = make_record(
        "tixology",
        "epiphytic/tixology",
        817,
        1,
        "h-r1",
        "t-r1",
        &head,
        Verdict::Approved,
    );
    let env = sign_review_record_deterministic(&r_sec, &rec).unwrap();
    let mut cfg = default_cfg();
    let grants = default_grants();
    let item = CloseoutWorkItem {
        task_id: "t-r1".into(),
        handoff_operation_id: "h-r1".into(),
        project: "tixology".into(),
        repository: "epiphytic/tixology".into(),
        pr_number: 817,
        revision: 1,
        artifact_head: head.clone(),
        signed_review_envelope: env,
        slot_worktree: None,
        credential_dir: None,
        release_notes_path: None,
        release_agent_pubkey: None,
        reviewer_pubkey: None,
        retire_binding: None,
        retire_authorization_operation_id: None,
    };

    // R10: Bare base_branch ("main") rejected BEFORE reserving or merging.
    cfg.base_branch = "main".into();
    let mut store = MemStore::default();
    let mut server = MockServer {
        review: json!({
            "task_id": "t-r1", "handoff_operation_id": "h-r1",
            "owner": b_pk, "reviewer": r_pk, "revision": 1,
            "artifact_head": head, "state": "accepted",
            "protocol": "detached-review-v1", "supported": true,
        }),
        receipts: BTreeMap::new(),
        dependents: vec![],
        closeout_calls: 0,
        invalidate_calls: 0,
        retire_calls: 0,
        resume_calls: 0,
    };
    let mut merger = MockMerger {
        pr_status: CiStatusReport {
            head: head.clone(),
            state: CiCheckState::Passed,
            required_checks: vec!["ci".into()],
            failed_checks: vec![],
        },
        changed_files: vec![],
        merge_commit: merge.clone(),
        fetch_calls: 0,
        merge_calls: 0,
    };
    let mut ont = MockOntology { calls: 0 };
    let mut cleanup = MockCleanup {
        revoked: vec![],
        cleaned: 0,
    };
    let err = run_detached_integrator_tick(IntegratorTickParams {
        config: &cfg,
        grants: &grants,
        integrator_pubkey: &i_pk,
        item: &item,
        store: &mut store,
        server: &mut server,
        merger: &mut merger,
        ontology: &mut ont,
        cleanup: &mut cleanup,
        now_secs: 1000,
        execute_direct_revoke: false,
        trusted_reviewer_pubkey: None,
        trusted_release_agent_pubkey: None,
        cancelled: None,
    })
    .unwrap_err();
    assert_eq!(err.code, "invalid_config");
    assert_eq!(merger.merge_calls, 0);

    // N5: 40-hex SHA base_branch rejected BEFORE reserving or merging.
    cfg.base_branch = "0".repeat(40);
    let err_sha = run_detached_integrator_tick(IntegratorTickParams {
        config: &cfg,
        grants: &grants,
        integrator_pubkey: &i_pk,
        item: &item,
        store: &mut store,
        server: &mut server,
        merger: &mut merger,
        ontology: &mut ont,
        cleanup: &mut cleanup,
        now_secs: 1001,
        execute_direct_revoke: false,
        trusted_reviewer_pubkey: None,
        trusted_release_agent_pubkey: None,
        cancelled: None,
    })
    .unwrap_err();
    assert_eq!(err_sha.code, "invalid_config");
    assert_eq!(merger.merge_calls, 0);

    // N1 (1c): Unsupported `rebase` strategy rejected BEFORE reserving or merging.
    cfg.base_branch = "origin/main".into();
    cfg.merge_strategy = "rebase".into();
    let err_rebase = run_detached_integrator_tick(IntegratorTickParams {
        config: &cfg,
        grants: &grants,
        integrator_pubkey: &i_pk,
        item: &item,
        store: &mut store,
        server: &mut server,
        merger: &mut merger,
        ontology: &mut ont,
        cleanup: &mut cleanup,
        now_secs: 1002,
        execute_direct_revoke: false,
        trusted_reviewer_pubkey: None,
        trusted_release_agent_pubkey: None,
        cancelled: None,
    })
    .unwrap_err();
    assert_eq!(err_rebase.code, "unsupported_merge_strategy");
    assert_eq!(merger.merge_calls, 0);
    assert!(
        store.attempts.values().all(|&n| n == 0),
        "N2: unsupported rebase refusal must release reservation without burning retries: {:?}",
        store.attempts
    );
    assert!(
        store.failures.is_empty(),
        "N2: unsupported rebase refusal must not record a retry failure"
    );
    // Also verify release-notes flow releases reservation on rebase refusal!
    let mut rel_rebase_item = item.clone();
    rel_rebase_item.release_notes_path = Some("releases/v1.2.3.md".into());
    rel_rebase_item.release_agent_pubkey = Some(b_pk.clone());
    rel_rebase_item.reviewer_pubkey = Some(r_pk.clone());
    let mut rel_store = MemStore::default();
    let err_rel_rebase = run_detached_integrator_tick(IntegratorTickParams {
        config: &cfg,
        grants: &grants,
        integrator_pubkey: &i_pk,
        item: &rel_rebase_item,
        store: &mut rel_store,
        server: &mut server,
        merger: &mut merger,
        ontology: &mut ont,
        cleanup: &mut cleanup,
        now_secs: 1003,
        execute_direct_revoke: false,
        trusted_reviewer_pubkey: Some(&r_pk),
        trusted_release_agent_pubkey: Some(&b_pk),
        cancelled: None,
    })
    .unwrap_err();
    assert_eq!(err_rel_rebase.code, "unsupported_merge_strategy");
    assert!(
        rel_store.attempts.values().all(|&n| n == 0) && rel_store.failures.is_empty(),
        "N2: release-notes rebase refusal must release reservation without burning retries: {:?}",
        rel_store.attempts
    );
    cfg.merge_strategy = "squash".into();

    // S1: Force-pushed/pruned PR head MUST emit AcceptanceInvalidated WITHOUT calling fetch_commit!
    struct NoFetchPrunedMerger {
        moved_head: String,
    }
    impl IntegratorMergeClient for NoFetchPrunedMerger {
        fn fetch_base(&mut self, _b: &str) -> CiResult<()> {
            Ok(())
        }
        fn fetch_commit(&mut self, _b: &str, _c: &str) -> CiResult<()> {
            Err(CiOpsError::new(
                "landing_verification_failed",
                "S1 violation: fetch_commit must not run before PR head comparison",
            ))
        }
        fn inspect_pr_head_and_checks(&self, _pr: u32) -> CiResult<CiStatusReport> {
            Ok(CiStatusReport {
                head: self.moved_head.clone(),
                state: CiCheckState::Passed,
                required_checks: vec!["ci".into()],
                failed_checks: vec![],
            })
        }
        fn merge_head_conditional(&mut self, _pr: u32, _h: &str, _s: &str) -> CiResult<String> {
            panic!("must not merge moved PR head");
        }
        fn verify_merge_on_base(&self, _a: &str, _m: &str, _b: &str) -> CiResult<String> {
            panic!("must not verify moved PR head");
        }
    }
    let mut s1_store = MemStore::default();
    let mut s1_server = MockServer {
        review: json!({
            "task_id": "t-r1", "handoff_operation_id": "h-r1",
            "owner": b_pk, "reviewer": r_pk, "revision": 1,
            "artifact_head": head, "state": "accepted",
            "protocol": "detached-review-v1", "supported": true,
        }),
        receipts: BTreeMap::new(),
        dependents: vec![],
        closeout_calls: 0,
        invalidate_calls: 0,
        retire_calls: 0,
        resume_calls: 0,
    };
    let mut s1_merger = NoFetchPrunedMerger {
        moved_head: "e".repeat(40),
    };
    let s1_out = run_detached_integrator_tick(IntegratorTickParams {
        config: &cfg,
        grants: &grants,
        integrator_pubkey: &i_pk,
        item: &item,
        store: &mut s1_store,
        server: &mut s1_server,
        merger: &mut s1_merger,
        ontology: &mut ont,
        cleanup: &mut cleanup,
        now_secs: 1005,
        execute_direct_revoke: false,
        trusted_reviewer_pubkey: None,
        trusted_release_agent_pubkey: None,
        cancelled: None,
    })
    .unwrap();
    assert!(
        matches!(s1_out, IntegratorOutcome::AcceptanceInvalidated { .. }),
        "S1: pruned old PR head must cleanly invalidate acceptance, got {s1_out:?}"
    );
    assert_eq!(s1_server.invalidate_calls, 1);

    // R1 + R2: Already-merged status adopted without calling merge; failing ontology
    // publish happens AFTER handoff+cleanup and does NOT fail the tick!
    cfg.base_branch = "origin/main".into();
    struct AlreadyMergedMerger {
        status: MergeBrokerStatus,
        merge_calls: usize,
    }
    impl IntegratorMergeClient for AlreadyMergedMerger {
        fn fetch_base(&mut self, _b: &str) -> CiResult<()> {
            Ok(())
        }
        fn inspect_pr_head_and_checks(&self, _pr: u32) -> CiResult<CiStatusReport> {
            panic!("should not poll checks after adopting merged status");
        }
        fn inspect_merge_status(&self, _pr: u32) -> CiResult<Option<MergeBrokerStatus>> {
            Ok(Some(self.status.clone()))
        }
        fn merge_head_conditional(&mut self, _pr: u32, _h: &str, _s: &str) -> CiResult<String> {
            self.merge_calls += 1;
            Err(CiOpsError::new("http_error", "HTTP 405 already merged"))
        }
        fn verify_merge_on_base(&self, _a: &str, _m: &str, _b: &str) -> CiResult<String> {
            Ok("verified".into())
        }
    }
    struct FailingOntology;
    impl IntegratorOntologyClient for FailingOntology {
        fn publish_post_merge(&mut self, _mc: &str) -> CiResult<Value> {
            Err(CiOpsError::new("ontology_publish_failed", "main_moved"))
        }
    }
    let mut am_merger = AlreadyMergedMerger {
        status: MergeBrokerStatus {
            merged: true,
            head_sha: head,
            merge_commit: Some(merge.clone()),
        },
        merge_calls: 0,
    };
    let mut fail_ont = FailingOntology;
    let out = run_detached_integrator_tick(IntegratorTickParams {
        config: &cfg,
        grants: &grants,
        integrator_pubkey: &i_pk,
        item: &item,
        store: &mut store,
        server: &mut server,
        merger: &mut am_merger,
        ontology: &mut fail_ont,
        cleanup: &mut cleanup,
        now_secs: 1010,
        execute_direct_revoke: false,
        trusted_reviewer_pubkey: None,
        trusted_release_agent_pubkey: None,
        cancelled: None,
    })
    .unwrap();
    assert_eq!(
        am_merger.merge_calls, 0,
        "R2: must adopt existing merge without HTTP 405"
    );
    match out {
        IntegratorOutcome::ClosedOut {
            ontology_published,
            ontology_publish_error,
            revocation_handoff,
            worktree_cleaned,
            ..
        } => {
            assert!(!ontology_published);
            assert!(
                ontology_publish_error
                    .as_deref()
                    .is_some_and(|e| e.contains("main_moved")),
                "R1: must surface non-fatal ontology publish error"
            );
            assert!(
                revocation_handoff.is_some(),
                "R1: handoff must complete despite ontology error"
            );
            assert!(
                worktree_cleaned,
                "R1: cleanup must complete despite ontology error"
            );
        }
        other => panic!("expected ClosedOut, got {other:?}"),
    }
    assert_eq!(cleanup.cleaned, 1);

    // R8: Replayed outcome preserves full RevocationHandoff from ledger!
    let replay = run_detached_integrator_tick(IntegratorTickParams {
        config: &cfg,
        grants: &grants,
        integrator_pubkey: &i_pk,
        item: &item,
        store: &mut store,
        server: &mut server,
        merger: &mut am_merger,
        ontology: &mut fail_ont,
        cleanup: &mut cleanup,
        now_secs: 1020,
        execute_direct_revoke: false,
        trusted_reviewer_pubkey: None,
        trusted_release_agent_pubkey: None,
        cancelled: None,
    })
    .unwrap();
    match replay {
        IntegratorOutcome::Replayed {
            revocation_handoff, ..
        } => {
            let h = revocation_handoff.expect("R8: replayed must include RevocationHandoff");
            assert_eq!(h.builder_pubkey, b_pk);
            assert_eq!(h.closeout_merge_commit.as_deref(), Some(merge.as_str()));
        }
        other => panic!("expected Replayed, got {other:?}"),
    }
}
