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
}

impl IntegratorStateStore for MemStore {
    fn reserve(&mut self, key: &IntegratorKey, _now: u64) -> CiResult<IntegratorReservation> {
        let k = format!("{}:{}", key.task_id, key.handoff_operation_id);
        if let Some((a, act, mc)) = self.completed.get(&k) {
            return Ok(IntegratorReservation::AlreadyCompleted {
                attempt: *a,
                action: act.clone(),
                merge_commit: mc.clone(),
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

    fn record_failure(&mut self, _key: &IntegratorKey, _code: &str, _now: u64) -> CiResult<()> {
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

    fn inspect_task_status(&self, _task_id: &str) -> CiResult<Value> {
        Ok(json!({ "status": "open" }))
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
    merge_commit: String,
    merge_calls: usize,
}

impl IntegratorMergeClient for MockMerger {
    fn inspect_pr_head_and_checks(&self, _pr: u32) -> CiResult<CiStatusReport> {
        Ok(self.pr_status.clone())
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
        dependents: vec![json!({ "id": "t-2", "status": "ready", "blocked": false })],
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
        merge_commit: merge.clone(),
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
    })
    .unwrap();
    match out {
        IntegratorOutcome::ClosedOut {
            merge_commit,
            ontology_published,
            unlocked_dependents,
            builder_revoked,
            worktree_cleaned,
            ..
        } => {
            assert_eq!(merge_commit, merge);
            assert!(ontology_published);
            assert_eq!(unlocked_dependents, vec!["t-2"]);
            assert!(builder_revoked);
            assert!(worktree_cleaned);
        }
        other => panic!("unexpected: {other:?}"),
    }
    assert_eq!(merger.merge_calls, 1);
    assert_eq!(ont.calls, 1);
    assert_eq!(server.closeout_calls, 1);
    assert_eq!(cleanup.revoked, vec![b_pk.clone()]);
    assert_eq!(cleanup.cleaned, 1);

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
        merge_commit: "d".repeat(40),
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
        merge_commit: "b".repeat(40),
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
    })
    .unwrap();
    assert!(matches!(out, IntegratorOutcome::Resumed { .. }));
    assert_eq!(server.resume_calls, 1);

    // 2. Release-notes PR merge.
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
        release_agent_pubkey: Some(b_pk),
        reviewer_pubkey: Some(r_pk),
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
    })
    .unwrap();
    assert!(matches!(
        rel_out,
        IntegratorOutcome::ReleaseNotesMerged { .. }
    ));
    assert_eq!(merger.merge_calls, 1);
    assert_eq!(ont.calls, 1);
}
