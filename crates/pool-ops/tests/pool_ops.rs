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

    // Epoch 1 matching digest.
    let current = json!({ "owner": "guardian", "rev": 1 });
    let encoded = serde_json::to_vec(&current).unwrap();
    let mut h = Sha256::new();
    h.update(b"tixology/agent-pool/scheduler-anchor/v1\0");
    h.update(&encoded);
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
        &serde_json::to_vec(&json!({ "current": current, "staged": null })).unwrap(),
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
    let ok = slot2_qualification::qualify_fence(&w1, &w2, &s2, &"a".repeat(64), None);
    assert_eq!(ok["qualified"], true);
    let bad = slot2_qualification::qualify_fence(&w1, &w1, &s2, &"a".repeat(64), None);
    assert_eq!(bad["qualified"], false);
}

#[test]
fn supervision_and_workflow_reconcile_sqlite_ledger_resume_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("sup");
    fs::create_dir(&state_dir).unwrap();
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();

    let snap = json!({
        "slots": [
            { "slot": "slot-1", "pid": 100, "alive": true, "claim_id": "c1", "lease_expires_at": 1010.0 },
            { "slot": "slot-2", "pid": 100, "alive": false, "claim_id": "c1", "lease_expires_at": 2000.0 },
        ],
        "queue": { "ready": 1, "active": 0 },
    });
    let r1 = supervision::run_cycle(&state_dir, &snap, 1000.0).unwrap();
    assert_eq!(r1["healthy"], false);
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

    // Preflight pool summary.
    let pool = tmp.path().join("pool");
    fs::create_dir(&pool).unwrap();
    fs::set_permissions(&pool, fs::Permissions::from_mode(0o700)).unwrap();
    let status = rollout_and_custody::summarize_pool_status(&pool).unwrap();
    assert_eq!(status["ready"], true);
}
