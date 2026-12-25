//! Comprehensive tests for `crates/pool-ops`.

use std::{fs, os::unix::fs::PermissionsExt};

use serde_json::json;
use sha2::{Digest, Sha256};
use tixology_pool_ops::{
    builder_roster, held_alias_policy, rollout_and_custody, scheduler_guard, slot2_qualification,
    supervision, workflow_reconcile,
};

fn write_0600(path: &std::path::Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn builder_roster_admits_legacy_and_expanded_capacities() {
    let tmp = tempfile::tempdir().unwrap();
    let pool_buf = tmp.path().canonicalize().unwrap();
    let pool = pool_buf.as_path();
    fs::set_permissions(pool, fs::Permissions::from_mode(0o700)).unwrap();
    fs::create_dir(pool.join("slot-1")).unwrap();
    fs::create_dir(pool.join("slot-4")).unwrap();

    assert_eq!(builder_roster::builder_count(pool).unwrap(), 3);
    assert_eq!(
        builder_roster::admitted_slot(pool, &pool.join("slot-1")).unwrap(),
        1
    );
    assert!(builder_roster::admitted_slot(pool, &pool.join("slot-4")).is_err());

    fs::write(
        pool.join("builder-roster.json"),
        serde_json::to_vec(&json!({ "builder_capacity": 5 })).unwrap(),
    )
    .unwrap();
    assert_eq!(builder_roster::builder_count(pool).unwrap(), 5);
    assert_eq!(
        builder_roster::admitted_slot(pool, &pool.join("slot-4")).unwrap(),
        4
    );

    // Invalid capacity fails closed.
    fs::write(
        pool.join("builder-roster.json"),
        serde_json::to_vec(&json!({ "builder_capacity": 4 })).unwrap(),
    )
    .unwrap();
    assert!(builder_roster::builder_count(pool).is_err());

    // Launch lock contention fails closed.
    let _guard = builder_roster::lock_launch(&pool.join("slot-1")).unwrap();
    assert!(builder_roster::lock_launch(&pool.join("slot-1")).is_err());
}

#[test]
fn scheduler_guard_validates_genesis_and_cas_epoch_anchors() {
    let tmp = tempfile::tempdir().unwrap();
    let pool_buf = tmp.path().canonicalize().unwrap();
    let pool = pool_buf.as_path();
    let slot = pool.join("slot-2");
    let anchors = pool.join("scheduler-anchors");
    fs::create_dir_all(&slot).unwrap();
    fs::create_dir_all(&anchors).unwrap();
    fs::set_permissions(&slot, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&anchors, fs::Permissions::from_mode(0o700)).unwrap();

    // Genesis epoch 0.
    write_0600(
        &anchors.join("slot-2.json"),
        &serde_json::to_vec(&scheduler_guard::genesis_anchor()).unwrap(),
    );
    assert!(scheduler_guard::guardian_owns(&slot));

    // Epoch 1 matching digest with UNSORTED keys (value before authorization,
    // matching crates/agent-pool/src/migration.rs:166 and Python json.dumps).
    let raw_current = r#"{"value":{"epoch":1},"authorization":{"sig":"ab"}}"#;
    let mut h = Sha256::new();
    h.update(b"tixology/agent-pool/scheduler-anchor/v1\0");
    h.update(raw_current.as_bytes());
    let digest = hex::encode(h.finalize());
    let anchor = json!({ "epoch": 1, "owner": "guardian", "digest": digest });
    write_0600(
        &anchors.join("slot-2.json"),
        &serde_json::to_vec(&anchor).unwrap(),
    );
    write_0600(
        &slot.join("guardian-owner.json"),
        &serde_json::to_vec(&anchor).unwrap(),
    );
    write_0600(
        &slot.join("scheduler-owner.json"),
        format!(r#"{{"current":{raw_current},"staged":null}}"#).as_bytes(),
    );
    assert!(scheduler_guard::guardian_owns(&slot));

    // managed-owner.json immediately revokes guardian ownership.
    write_0600(&slot.join("managed-owner.json"), b"{}");
    assert!(!scheduler_guard::guardian_owns(&slot));

    // Canary shadow selection.
    let rows = vec![json!({ "slot": 2, "blockers": [] })];
    assert_eq!(scheduler_guard::shadow(&rows, 2).unwrap(), 2);
    assert!(scheduler_guard::shadow(&[json!({ "slot": 2, "blockers": ["held"] })], 2).is_err());
}

#[test]
fn held_alias_plugin_digest_rejects_pycache_and_slot2_fence_checks_disjointness() {
    let tmp = tempfile::tempdir().unwrap();
    let plugin = tmp.path().canonicalize().unwrap().join("plugin");
    fs::create_dir(&plugin).unwrap();
    fs::set_permissions(&plugin, fs::Permissions::from_mode(0o700)).unwrap();
    write_0600(&plugin.join("plugin.json"), br#"{"version":"0.12.0"}"#);
    assert_eq!(held_alias_policy::plugin_digest(&plugin).unwrap().len(), 64);

    fs::create_dir(plugin.join("__pycache__")).unwrap();
    assert!(held_alias_policy::plugin_digest(&plugin).is_err());

    let w1 = tmp.path().join("w1");
    let w2 = tmp.path().join("w2");
    let s2 = tmp.path().join("slot-2");
    fs::create_dir_all(&w1).unwrap();
    fs::create_dir_all(&w2).unwrap();
    fs::create_dir_all(&s2).unwrap();
    fs::set_permissions(&s2, fs::Permissions::from_mode(0o700)).unwrap();
    // Fail closed on nonexistent slot dir / missing outbox / full observe not implemented.
    let missing = slot2_qualification::qualify_fence(
        &tmp.path().join("nope1"),
        &tmp.path().join("nope2"),
        &tmp.path().join("nope-slot"),
        &"a".repeat(64),
        Some(&tmp.path().join("nope.sqlite3")),
    );
    assert_eq!(missing["qualified"], false);
    assert_eq!(missing["status"], "blocked");
    let bad = slot2_qualification::qualify_fence(&w1, &w1, &s2, &"a".repeat(64), None);
    assert_eq!(bad["qualified"], false);
    assert!(
        bad["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b == "worktrees_overlap")
    );
    // Unrelated SQLite DB without binding table must be rejected!
    let fake_db = tmp.path().join("unrelated.sqlite3");
    {
        let conn = rusqlite::Connection::open(&fake_db).unwrap();
        conn.execute("CREATE TABLE other (x TEXT)", []).unwrap();
    }
    let bad_db = slot2_qualification::qualify_fence(&w1, &w2, &s2, &"a".repeat(64), Some(&fake_db));
    assert_eq!(bad_db["qualified"], false);
    assert!(
        bad_db["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b.as_str().unwrap().starts_with("outbox_invalid:"))
    );

    // Non-ASCII plugin filename matches Python ensure_ascii=True digest.
    let uni_plugin = tmp.path().canonicalize().unwrap().join("uni-plugin");
    fs::create_dir(&uni_plugin).unwrap();
    fs::set_permissions(&uni_plugin, fs::Permissions::from_mode(0o700)).unwrap();
    write_0600(&uni_plugin.join("é.txt"), b"x");
    let expected_json = format!(
        r#"[["\u00e9.txt",384,"{}"]]"#,
        hex::encode(Sha256::digest(b"x"))
    );
    let expected_digest = hex::encode(Sha256::digest(expected_json.as_bytes()));
    assert_eq!(
        held_alias_policy::plugin_digest(&uni_plugin).unwrap(),
        expected_digest
    );

    // held_alias_policy::validate_approval enforces ticket, plugin_source, and hex digests.
    let pool_dir = tmp.path().canonicalize().unwrap().join("apool");
    fs::create_dir_all(pool_dir.join("slot-2")).unwrap();
    fs::set_permissions(pool_dir.join("slot-2"), fs::Permissions::from_mode(0o700)).unwrap();
    let shared_map: serde_json::Map<String, serde_json::Value> = held_alias_policy::SHARED_FILES
        .iter()
        .map(|k| ((*k).to_owned(), json!("a".repeat(64))))
        .collect();
    let aliases_map: serde_json::Map<String, serde_json::Value> = held_alias_policy::ALIAS_MODES
        .iter()
        .map(|(k, _)| ((*k).to_owned(), json!("b".repeat(64))))
        .collect();
    let bad_approval = json!({
        "original_slot": 1,
        "destination": "slot-2",
        "ticket": "bad/ticket",
        "generation": "a".repeat(64),
        "signer": "a".repeat(64),
        "operation": "a".repeat(64),
        "binary": "/usr/bin/codex",
        "plugin": "a".repeat(64),
        "plugin_path": "/tmp/plugin",
        "plugin_source": "",
        "shared": shared_map,
        "aliases": aliases_map,
        "worktree": "/tmp/wt",
        "checkpoint": "c".repeat(40),
    });
    assert!(held_alias_policy::validate_approval(&pool_dir, &bad_approval).is_err());
    let mut bad_hex = bad_approval.clone();
    bad_hex["ticket"] = json!("task-1");
    bad_hex["plugin_source"] = json!("repo");
    bad_hex["shared"]["launch.py"] = json!("not-hex");
    assert!(held_alias_policy::validate_approval(&pool_dir, &bad_hex).is_err());
}

#[test]
fn supervision_and_workflow_reconcile_sqlite_ledger_resume_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().canonicalize().unwrap().join("sup");
    fs::create_dir(&state_dir).unwrap();
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();

    // Reject snapshots without a valid configured_slots roster.
    assert!(supervision::assess(&json!({ "slots": [] }), Some(1000.0)).is_err());

    // Python-format snapshot with an unverified claim and a missing slot reports unresolved with 2 issues.
    let snap = json!({
        "configured_slots": ["slot-1", "slot-2"],
        "sampled_at": 1000.0,
        "slots": [{
            "slot": "slot-1",
            "host_state": "live",
            "scope_verified": true,
            "active_claim": true,
            "binding": {
                "origin": "https://tix.dev.epiphytic.org",
                "project": "tixology",
                "ticket": "t-1",
                "signer": "a".repeat(64),
                "generation": "b".repeat(64),
                "claim": "c".repeat(64),
            },
            "signed": null,
            "ready": [],
        }],
        "queue": { "state": "unknown" },
    });
    let r1 = supervision::run_cycle(&state_dir, &snap, 1000.0).unwrap();
    assert_eq!(r1["state"], "unresolved");
    assert_eq!(r1["healthy"], false);
    assert_eq!(r1["issues"].as_array().unwrap().len(), 2);
    assert!(!r1["due_kicks"].as_array().unwrap().is_empty());

    // Immediately re-running within backoff suppresses duplicate kicks.
    let r2 = supervision::run_cycle(&state_dir, &snap, 1010.0).unwrap();
    assert!(r2["due_kicks"].as_array().unwrap().is_empty());

    // Workflow reconcile SQLite ledger resume across two pages.
    let ledger = tmp.path().join("reconcile.sqlite3");
    let items = vec![
        json!({ "task": "t1", "revision": 1, "workflow_digest": "a".repeat(64), "state": "open", "required_event": "b".repeat(64) }),
        json!({ "task": "t2", "revision": 1, "workflow_digest": "a".repeat(64), "state": "open" }),
    ];
    let p1 = workflow_reconcile::scan(
        &ledger,
        "https://tix.example",
        "proj",
        "inv-1",
        &items,
        1,
        None,
        None,
        |task| {
            if task == "t1" {
                Ok(Some(json!({
                    "work_revision": 1,
                    "workflow": { "digest": "a".repeat(64), "state": "open" },
                    "receipts": [{
                        "event_id": "b".repeat(64),
                        "to_state": "open",
                        "work_revision": 1,
                        "workflow_digest": "a".repeat(64),
                        "sequence": 1,
                    }]
                })))
            } else {
                Ok(None)
            }
        },
    )
    .unwrap();
    assert_eq!(p1["cursor"], 1);
    assert_eq!(p1["observations"][0]["status"], "preview_match");

    let p2 = workflow_reconcile::scan(
        &ledger,
        "https://tix.example",
        "proj",
        "inv-1",
        &items,
        1,
        None,
        None,
        |_| Ok(None),
    )
    .unwrap();
    assert_eq!(p2["cursor"], 0);
    assert_eq!(p2["observations"][0]["status"], "skipped_unavailable");

    // Different scope is refused!
    assert!(
        workflow_reconcile::scan(
            &ledger,
            "https://other.example",
            "proj",
            "inv-1",
            &items,
            1,
            None,
            None,
            |_| Ok(None),
        )
        .is_err()
    );

    // Preflight pool summary fails closed when 0 slots are guardian-owned!
    let pool = tmp.path().join("pool");
    fs::create_dir(&pool).unwrap();
    fs::set_permissions(&pool, fs::Permissions::from_mode(0o700)).unwrap();
    let status = rollout_and_custody::summarize_pool_status(&pool).unwrap();
    assert_eq!(status["ready"], false);

    // Process-group deadline returns promptly when grandchild holds stdout.
    let t0 = std::time::Instant::now();
    let out = tixology_pool_ops::fs_and_proc::run_with_deadline(
        "sh",
        &["-c".into(), "sleep 40 & echo ok".into()],
        None,
        std::time::Duration::from_secs(1),
    )
    .unwrap();
    assert!(t0.elapsed() < std::time::Duration::from_secs(3));
    assert!(String::from_utf8_lossy(&out.stdout).contains("ok"));

    // Duplicate `current` key in scheduler-owner.json MUST fail closed!
    let dup_pool = tmp.path().canonicalize().unwrap().join("dup-pool");
    let dup_slot = dup_pool.join("slot-2");
    let dup_anchors = dup_pool.join("scheduler-anchors");
    fs::create_dir_all(&dup_slot).unwrap();
    fs::create_dir_all(&dup_anchors).unwrap();
    fs::set_permissions(&dup_slot, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&dup_anchors, fs::Permissions::from_mode(0o700)).unwrap();
    let raw_good = r#"{"value":{"epoch":1},"authorization":{"sig":"ab"}}"#;
    let mut dh = Sha256::new();
    dh.update(b"tixology/agent-pool/scheduler-anchor/v1\0");
    dh.update(raw_good.as_bytes());
    let d_anchor = json!({ "epoch": 1, "owner": "guardian", "digest": hex::encode(dh.finalize()) });
    write_0600(
        &dup_anchors.join("slot-2.json"),
        &serde_json::to_vec(&d_anchor).unwrap(),
    );
    write_0600(
        &dup_slot.join("guardian-owner.json"),
        &serde_json::to_vec(&d_anchor).unwrap(),
    );
    write_0600(
        &dup_slot.join("scheduler-owner.json"),
        format!(r#"{{"current":{raw_good},"current":{{"value":"EVIL"}},"staged":null}}"#)
            .as_bytes(),
    );
    assert!(!scheduler_guard::guardian_owns(&dup_slot));

    // Malformed supervision snapshots fail closed.
    let base_snap = json!({
        "configured_slots": ["slot-1"],
        "sampled_at": 1000.0,
        "slots": [],
    });
    assert!(
        supervision::assess(
            &json!({ "configured_slots": ["slot-1"], "slots": [] }),
            None
        )
        .is_err()
    );
    let mut bad_rq = base_snap.clone();
    bad_rq["role_queues"] = json!([{ "role": "builder", "visible_count": "0", "has_more": false }]);
    assert!(supervision::assess(&bad_rq, Some(1000.0)).is_err());
    bad_rq["role_queues"] = json!([{ "role": "builder", "visible_count": 0, "has_more": 0 }]);
    assert!(supervision::assess(&bad_rq, Some(1000.0)).is_err());
    bad_rq["role_queues"] = json!([{ "visible_count": 0, "has_more": false }]);
    assert!(supervision::assess(&bad_rq, Some(1000.0)).is_err());
    let mut bad_ri = base_snap.clone();
    bad_ri["role_issues"] = json!("not-an-array");
    assert!(supervision::assess(&bad_ri, Some(1000.0)).is_err());

    // Backoff attempt does NOT increment on skipped poll before retry_after, and healthy->unresolved kicks immediately.
    let tmp_root = tmp.path().canonicalize().unwrap();
    let bdir = tmp_root.join("sup-backoff");
    fs::create_dir(&bdir).unwrap();
    fs::set_permissions(&bdir, fs::Permissions::from_mode(0o700)).unwrap();
    let bad_snap = json!({
        "configured_slots": ["slot-1"],
        "sampled_at": 1000.0,
        "slots": [],
        "queue": { "state": "unknown" },
    });
    let c1 = supervision::run_cycle(&bdir, &bad_snap, 1000.0).unwrap();
    assert_eq!(c1["attempt"], 1);
    assert!(!c1["due_kicks"].as_array().unwrap().is_empty());
    let c2 = supervision::run_cycle(&bdir, &bad_snap, 1010.0).unwrap();
    assert_eq!(c2["attempt"], 1, "skipped poll must not increment attempt");
    assert!(c2["due_kicks"].as_array().unwrap().is_empty());

    // Simulate healthy state with a far-future retry_after -> transitioning to unresolved MUST kick immediately.
    let healthy_state = json!({
        "state": "queue_complete",
        "verification_version": supervision::VERIFICATION_VERSION,
        "sampled_at": 1000.0,
        "retry_after": 99999.0,
        "attempt": 1,
        "issues": [],
    });
    write_0600(
        &bdir.join("supervisor-state.json"),
        &serde_json::to_vec(&healthy_state).unwrap(),
    );
    let c3 = supervision::run_cycle(&bdir, &bad_snap, 1050.0).unwrap();
    assert!(!c3["due_kicks"].as_array().unwrap().is_empty());

    // Forged held-alias ledger fails rollout_and_custody::preflight_pool.
    let fpool = tmp.path().canonicalize().unwrap().join("forged-pool");
    fs::create_dir_all(fpool.join("slot-1")).unwrap();
    fs::set_permissions(&fpool, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(fpool.join("slot-1"), fs::Permissions::from_mode(0o700)).unwrap();
    write_0600(
        &fpool.join(held_alias_policy::LEDGER_FILE),
        format!(r#"{{"approval":"{}","phase":"installed"}}"#, "a".repeat(64)).as_bytes(),
    );
    let rep = rollout_and_custody::preflight_pool(&fpool).unwrap();
    assert!(!rep.ready);
    assert!(
        rep.checks
            .iter()
            .any(|c| c.name == "held_alias_ledger" && !c.passed)
    );

    // v3 #3: all 6 additional malformed supervision snapshot classes rejected.
    let mut s_rw = base_snap.clone();
    s_rw["slots"] = json!([{ "slot": "slot-1", "role_work": true }]);
    assert!(supervision::assess(&s_rw, Some(1000.0)).is_err());

    let mut s_or = base_snap.clone();
    s_or["slots"] = json!([{ "slot": "slot-1", "outstanding_roles": { "a": 1 } }]);
    assert!(supervision::assess(&s_or, Some(1000.0)).is_err());

    let mut s_noslot = base_snap.clone();
    s_noslot["slots"] = json!([{}]);
    assert!(supervision::assess(&s_noslot, Some(1000.0)).is_err());

    let mut s_nonobj = base_snap.clone();
    s_nonobj["slots"] = json!(["not-an-object"]);
    assert!(supervision::assess(&s_nonobj, Some(1000.0)).is_err());

    let mut s_bind = base_snap.clone();
    s_bind["slots"] = json!([{ "slot": "slot-1", "binding": "not-an-object" }]);
    assert!(supervision::assess(&s_bind, Some(1000.0)).is_err());

    let mut s_fexp = base_snap.clone();
    s_fexp["slots"] = json!([{ "slot": "slot-1", "signed": { "expires_at": 1500.5 } }]);
    assert!(supervision::assess(&s_fexp, Some(1000.0)).is_err());

    // v4 #4: outstanding_roles: null and non-string ready entries must fail closed.
    let mut s_ornull = base_snap.clone();
    s_ornull["slots"] = json!([{ "slot": "slot-1", "outstanding_roles": null }]);
    assert!(supervision::assess(&s_ornull, Some(1000.0)).is_err());

    let mut s_badready = base_snap.clone();
    s_badready["slots"] = json!([{ "slot": "slot-1", "ready": [{ "a": 1 }] }]);
    assert!(supervision::assess(&s_badready, Some(1000.0)).is_err());

    // v3 #4: retry counter reset parity with Python supervision.py:
    // Case A: 3 failures -> queue_complete -> new failure resets to attempt 1 (300s).
    let rdir_a = tmp_root.join("sup-reset-qc");
    fs::create_dir(&rdir_a).unwrap();
    fs::set_permissions(&rdir_a, fs::Permissions::from_mode(0o700)).unwrap();
    let fail_snap = |ts: f64| {
        json!({
            "configured_slots": ["slot-1"],
            "sampled_at": ts,
            "slots": [],
            "queue": { "state": "unknown" },
        })
    };
    let qc_snap = |ts: f64| {
        json!({
            "configured_slots": ["slot-1"],
            "sampled_at": ts,
            "slots": [{
                "slot": "slot-1",
                "host_state": "idle",
                "scope_verified": true,
                "active_claim": false,
                "ready": [],
            }],
            "queue": {
                "state": "complete",
                "source": "signed_queue_summary",
                "origin": "https://tix.dev.epiphytic.org",
                "project": "tixology",
                "scope": "/task/",
                "total": 1,
                "completed": 1,
                "remaining": 0,
                "observed_at": ts,
            },
        })
    };
    assert_eq!(
        supervision::run_cycle(&rdir_a, &fail_snap(1000.0), 1000.0).unwrap()["attempt"],
        1
    );
    assert_eq!(
        supervision::run_cycle(&rdir_a, &fail_snap(1400.0), 1400.0).unwrap()["attempt"],
        2
    );
    assert_eq!(
        supervision::run_cycle(&rdir_a, &fail_snap(2400.0), 2400.0).unwrap()["attempt"],
        3
    );
    let qcr = supervision::run_cycle(&rdir_a, &qc_snap(5000.0), 5000.0).unwrap();
    assert_eq!(qcr["state"], "queue_complete");
    assert!(qcr.get("attempt").is_none());
    assert!(qcr.get("retry_after").is_none());
    let after_qc = supervision::run_cycle(&rdir_a, &fail_snap(5010.0), 5010.0).unwrap();
    assert_eq!(after_qc["attempt"], 1);
    assert_eq!(after_qc["retry_after"], 5310.0);

    // Case B: 3 failures -> productive (past retry_after) -> new failure is attempt 2 (900s).
    let rdir_b = tmp_root.join("sup-reset-prod");
    fs::create_dir(&rdir_b).unwrap();
    fs::set_permissions(&rdir_b, fs::Permissions::from_mode(0o700)).unwrap();
    let prod_snap = |ts: f64| {
        json!({
            "configured_slots": ["slot-1"],
            "sampled_at": ts,
            "slots": [{
                "slot": "slot-1",
                "host_state": "live",
                "scope_verified": true,
                "active_claim": true,
                "owner": "a".repeat(64),
                "host": { "pid": 4242, "birth": 100.0 },
                "operation": "build",
                "command_at": ts,
                "ready": [],
                "binding": {
                    "origin": "https://tix.dev.epiphytic.org",
                    "project": "tixology",
                    "ticket": "t-1",
                    "signer": "a".repeat(64),
                    "generation": "b".repeat(64),
                    "claim": "c".repeat(64),
                },
                "signed": {
                    "id": "t-1",
                    "claimant": "a".repeat(64),
                    "generation": "b".repeat(64),
                    "status": "claimed",
                    "expires_at": (ts as i64) + 600,
                },
            }],
            "queue": { "state": "unknown" },
        })
    };
    assert_eq!(
        supervision::run_cycle(&rdir_b, &fail_snap(1000.0), 1000.0).unwrap()["attempt"],
        1
    );
    assert_eq!(
        supervision::run_cycle(&rdir_b, &fail_snap(1400.0), 1400.0).unwrap()["attempt"],
        2
    );
    assert_eq!(
        supervision::run_cycle(&rdir_b, &fail_snap(2400.0), 2400.0).unwrap()["attempt"],
        3
    );
    let pr = supervision::run_cycle(&rdir_b, &prod_snap(5000.0), 5000.0).unwrap();
    assert_eq!(pr["state"], "productive");
    assert_eq!(pr["attempt"], 1);
    let after_prod = supervision::run_cycle(&rdir_b, &fail_snap(5010.0), 5010.0).unwrap();
    assert_eq!(after_prod["attempt"], 2);
    assert_eq!(after_prod["retry_after"], 5910.0);

    // v4 #3: queue_complete at 6450 -> productive at 8250 (new hour!) -> failure at 8300
    // MUST yield attempt 2, retry_after 9200 matching Python supervision.py:kick_due.
    let rdir_c = tmp_root.join("sup-hour-cross");
    fs::create_dir(&rdir_c).unwrap();
    fs::set_permissions(&rdir_c, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        supervision::run_cycle(&rdir_c, &qc_snap(6450.0), 6450.0).unwrap()["state"],
        "queue_complete"
    );
    let pr_c = supervision::run_cycle(&rdir_c, &prod_snap(8250.0), 8250.0).unwrap();
    assert_eq!(pr_c["state"], "productive");
    assert_eq!(pr_c["attempt"], 1);
    let fail_c = supervision::run_cycle(&rdir_c, &fail_snap(8300.0), 8300.0).unwrap();
    assert_eq!(fail_c["attempt"], 2);
    assert_eq!(fail_c["retry_after"], 9200.0);
}
