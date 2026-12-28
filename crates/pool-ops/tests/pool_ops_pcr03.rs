//! TDD behavior and parity tests for pcr-03 additions to `crates/pool-ops`.

use std::{
    cell::RefCell,
    collections::BTreeMap,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    rc::Rc,
};

use rusqlite::Connection;
use serde_json::{Value, json};
use tixology_pool_ops::{
    custody_setup,
    fs_and_proc::{encode_py_canonical_json, flock_blocking, sha256_hex, sha256_py_json},
    historical_activity_review, hourly_watchdog, migration, retrospective_review, review_artifact,
    scheduler_guard,
    slot2_qualification::{self, ObserveOptions, Slot2Guardian},
    supervision,
};

fn write_mode(path: &Path, bytes: &[u8], mode: u32) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn write_0600(path: &Path, bytes: &[u8]) {
    write_mode(path, bytes, 0o600);
}

#[test]
fn canonical_json_matches_python_sort_keys_ensure_ascii() {
    let val = json!({
        "b": "é\n\t",
        "a": [1, true, null, {"z": "x", "m": "𝄞"}]
    });
    let got = encode_py_canonical_json(&val);
    assert_eq!(
        got,
        r#"{"a":[1,true,null,{"m":"\ud834\udd1e","z":"x"}],"b":"\u00e9\n\t"}"#
    );
    assert_eq!(sha256_py_json(&val), sha256_hex(got.as_bytes()));
}

#[test]
fn watchdog_crontab_provision_upgrade_restore_and_reject() {
    let cmd =
        br#"/usr/bin/python3 -B "/fixture path/cron-check.py" >>"/fixture path/cron.log" 2>&1"#;
    let legacy = [
        b" \t12\t* * * *  ".as_slice(),
        cmd.as_slice(),
        b"\n".as_slice(),
    ]
    .concat();
    let current = [
        b" \t2-59/5\t* * * *  ".as_slice(),
        cmd.as_slice(),
        b"\n".as_slice(),
    ]
    .concat();
    let other = b"# cron-check.py remains a comment\nPATH=/usr/bin\n\n* * * * * /bin/echo cron-check.py\n@daily /bin/echo other\n";
    let provisioned = [
        other.as_slice(),
        b"2-59/5 * * * * ".as_slice(),
        cmd.as_slice(),
        b"\n".as_slice(),
    ]
    .concat();

    assert_eq!(
        hourly_watchdog::prepare("provision", other, cmd, None).unwrap(),
        provisioned
    );
    assert_eq!(
        hourly_watchdog::prepare("provision", &provisioned, cmd, None).unwrap(),
        provisioned
    );
    assert!(hourly_watchdog::prepare("provision", &legacy, cmd, None).is_err());
    assert_eq!(
        hourly_watchdog::prepare("restore", &provisioned, cmd, Some(other)).unwrap(),
        other.to_vec()
    );

    let orig = [other.as_slice(), legacy.as_slice(), b"# last\n".as_slice()].concat();
    let upgraded = [other.as_slice(), current.as_slice(), b"# last\n".as_slice()].concat();
    assert_eq!(
        hourly_watchdog::prepare("upgrade", &orig, cmd, None).unwrap(),
        upgraded
    );
    assert_eq!(
        hourly_watchdog::prepare("upgrade", &upgraded, cmd, None).unwrap(),
        upgraded
    );
    let later_orig = [b"MAILTO=operator\n".as_slice(), orig.as_slice()].concat();
    let later_upg = [b"MAILTO=operator\n".as_slice(), upgraded.as_slice()].concat();
    assert_eq!(
        hourly_watchdog::prepare("restore", &later_upg, cmd, Some(&orig)).unwrap(),
        later_orig
    );
    assert_eq!(
        hourly_watchdog::prepare("restore", &later_orig, cmd, Some(&orig)).unwrap(),
        later_orig
    );

    let dup = [legacy.as_slice(), current.as_slice()].concat();
    assert!(hourly_watchdog::prepare("upgrade", &dup, cmd, None).is_err());
    assert!(hourly_watchdog::prepare("provision", &dup, cmd, None).is_err());
    assert!(hourly_watchdog::prepare("restore", &dup, cmd, Some(other)).is_err());
    assert!(hourly_watchdog::prepare("upgrade", other, cmd, None).is_err());
    assert!(
        hourly_watchdog::prepare(
            "upgrade",
            &[b"@hourly ".as_slice(), cmd.as_slice(), b"\n".as_slice()].concat(),
            cmd,
            None
        )
        .is_err()
    );
    assert!(hourly_watchdog::prepare("upgrade", b"no-newline", cmd, None).is_err());
    assert!(hourly_watchdog::validate_command(cmd).is_ok());
    assert!(hourly_watchdog::validate_command(b" leading /cron-check.py").is_err());
    assert!(hourly_watchdog::validate_command(b"/bin/echo nope").is_err());
}

#[test]
fn cron_check_and_kick_due_match_supervision_schedule() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().canonicalize().unwrap();
    let launchctl = state.join("launchctl");
    let requests = state.join("requests");
    write_mode(
        &launchctl,
        format!(
            "#!/bin/sh\n[ \"$#\" -eq 2 ] && [ \"$1\" = kickstart ] || exit 70\nprintf '%s\\n' \"$2\" >> '{}'\n",
            requests.display()
        )
        .as_bytes(),
        0o700,
    );

    let write_check = |val: Value| {
        write_0600(
            &state.join("latest-check.json"),
            &serde_json::to_vec(&val).unwrap(),
        );
    };

    write_check(json!({
        "sampled_at": 120.0,
        "state": "productive",
        "verification_version": supervision::VERIFICATION_VERSION,
    }));
    assert!(!hourly_watchdog::cron_check(&state, 600.0, &launchctl).unwrap());
    assert!(!requests.exists());
    assert!(hourly_watchdog::cron_check(&state, 3720.0, &launchctl).unwrap());
    assert_eq!(fs::read_to_string(&requests).unwrap().lines().count(), 1);

    // Unresolved waits until retry_after.
    write_check(json!({
        "sampled_at": 3750.0,
        "state": "unresolved",
        "retry_after": 4050.0,
        "verification_version": supervision::VERIFICATION_VERSION,
    }));
    assert!(!hourly_watchdog::cron_check(&state, 4049.0, &launchctl).unwrap());
    assert!(hourly_watchdog::cron_check(&state, 4050.0, &launchctl).unwrap());
    assert_eq!(fs::read_to_string(&requests).unwrap().lines().count(), 2);

    // Old verification_version forces immediate kick.
    write_check(json!({
        "sampled_at": 4050.0,
        "state": "productive",
        "verification_version": supervision::VERIFICATION_VERSION - 1,
    }));
    assert!(supervision::kick_due(
        &json!({"sampled_at": 4050.0, "state": "productive", "verification_version": 0}),
        4055.0
    ));
}

#[test]
fn custody_setup_enrolls_monitor_and_sets_up_phase_idempotently() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let role = root.join("tix");
    fs::create_dir(&role).unwrap();
    let other = json!({
        "coordinator_authorized": true,
        "principal": "b".repeat(64),
        "scope": "/task/native-build-pool/other/",
    });
    let cfg = role.join("approved-external-proposers.json");
    write_0600(&cfg, &serde_json::to_vec(&vec![other.clone()]).unwrap());
    let monitor = "a".repeat(64);
    custody_setup::enroll_monitor(&role, &monitor).unwrap();
    let entries: Value = serde_json::from_slice(&fs::read(&cfg).unwrap()).unwrap();
    assert_eq!(
        entries,
        json!([
            other,
            {
                "coordinator_authorized": true,
                "principal": monitor,
                "scope": "/task/native-build-pool/"
            }
        ])
    );
    let first = fs::read(&cfg).unwrap();
    custody_setup::enroll_monitor(&role, &monitor).unwrap();
    assert_eq!(fs::read(&cfg).unwrap(), first);
    assert!(custody_setup::enroll_monitor(&role, "invalid").is_err());

    // setup_phase fails closed on missing/invalid repository-proposer without touching review_root.
    let rr = root.join("review");
    fs::create_dir(&rr).unwrap();
    let listener_src = root.join("listener-src.py");
    let patch_file = root.join("simple.patch");
    write_0600(&listener_src, b"def run():\n    return 'old'\n");
    write_0600(
        &patch_file,
        b"--- a/listener.py\n+++ b/listener.py\n@@ -1,2 +1,2 @@\n def run():\n-    return 'old'\n+    return 'new'\n",
    );
    let err = custody_setup::setup_phase(&rr, &listener_src, &monitor, &patch_file).unwrap_err();
    assert!(err.message.contains("repository-proposer"));
    assert_eq!(fs::read_dir(&rr).unwrap().count(), 0);

    // Valid proposer applies patch idempotently and enrolls monitor.
    write_0600(
        &rr.join("repository-proposer"),
        format!("{}\n", "c".repeat(64)).as_bytes(),
    );
    custody_setup::setup_phase(&rr, &listener_src, &monitor, &patch_file).unwrap();
    let installed = rr.join("listener.py");
    assert_eq!(
        fs::read_to_string(&installed).unwrap(),
        "def run():\n    return 'new'\n"
    );
    // Re-run on original source AND on already-patched installed file.
    custody_setup::setup_phase(&rr, &listener_src, &monitor, &patch_file).unwrap();
    custody_setup::setup_phase(&rr, &installed, &monitor, &patch_file).unwrap();
    assert_eq!(
        fs::read_to_string(&installed).unwrap(),
        "def run():\n    return 'new'\n"
    );

    // Incompatible source leaves installed listener.py and config intact.
    let bad_src = root.join("bad.py");
    write_0600(&bad_src, b"pass\n");
    assert!(custody_setup::setup_phase(&rr, &bad_src, &monitor, &patch_file).is_err());
    // #11: relative patch path and patch stderr in returned error.
    let prev_cwd = std::env::current_dir().unwrap();
    std::env::set_current_dir(&root).unwrap();
    let rel_res =
        custody_setup::setup_phase(&rr, &listener_src, &monitor, Path::new("simple.patch"));
    std::env::set_current_dir(&prev_cwd).unwrap();
    assert!(rel_res.is_ok(), "relative patch path failed: {rel_res:?}");

    let err_bad = custody_setup::setup_phase(&rr, &bad_src, &monitor, &patch_file).unwrap_err();
    assert!(
        err_bad
            .message
            .contains("failed to apply reviewer intake patch")
            && (err_bad.message.contains("FAILED")
                || err_bad.message.contains("hunk")
                || err_bad.message.contains("rej")),
        "expected patch diagnostic detail in error: {}",
        err_bad.message
    );
    assert_eq!(
        fs::read_to_string(&installed).unwrap(),
        "def run():\n    return 'new'\n"
    );
}

struct HistFixture {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    pool: PathBuf,
    _slot: PathBuf,
    db: PathBuf,
    evidence: PathBuf,
    proof: PathBuf,
    envelope: Value,
}

impl HistFixture {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let pool = root.join("pool");
        let slot = pool.join("slot-1");
        let box_dir = root.join("outbox");
        fs::create_dir_all(&slot).unwrap();
        fs::create_dir_all(&box_dir).unwrap();
        fs::set_permissions(&pool, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&slot, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&box_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let branch = "b".repeat(32);
        let run = "e".repeat(32);
        let signer = "a".repeat(64);
        let generation = "1".repeat(64);
        let db = box_dir.join(format!("{branch}.sqlite3"));
        for p in [
            pool.join("guardian.lock"),
            slot.join("launch.lock"),
            db.with_extension("lock"),
        ] {
            write_0600(&p, b"");
        }
        let binding = json!({
            "project": "tixology", "task": "fixture", "generation": generation,
            "run_id": run, "worktree_id": branch, "host": "codex"
        });
        let scope = json!({
            "origin": "https://fixture.invalid", "signer": signer, "slot": 1,
            "project": "tixology", "task": "fixture", "generation": generation,
            "run_id": run, "worktree_id": branch, "host": "codex"
        });
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch(
            "CREATE TABLE runs (id TEXT, origin TEXT, signer TEXT, project TEXT, task TEXT,
                last_seen INTEGER, outcome TEXT, registration_error TEXT);
             CREATE TABLE queue (sequence INTEGER PRIMARY KEY, run TEXT, kind TEXT, body TEXT,
                observed_at INTEGER, delivery TEXT, reason TEXT);
             CREATE TABLE overflow (count INTEGER);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO runs VALUES (?, 'https://fixture.invalid', ?, 'tixology', 'fixture', 25, 'success', NULL)",
            rusqlite::params![run, signer],
        )
        .unwrap();
        let insert_row = |seq: i64, kind: &str, obs: i64, del: &str, payload: Value| -> Value {
            let ev = json!({
                "event_id": format!("{seq:032x}"),
                "type": kind,
                "version": 1,
                "observed_at": obs,
                "payload": payload,
            });
            let body = if kind == "registration" {
                payload
            } else {
                json!({ "run_id": run, "events": [ev] })
            };
            let reason: Option<&str> = if del == "accepted" {
                None
            } else {
                Some("action_stale_claim")
            };
            conn.execute(
                "INSERT INTO queue VALUES (?, ?, ?, ?, ?, ?, ?)",
                rusqlite::params![seq, run, kind, body.to_string(), obs, del, reason],
            )
            .unwrap();
            ev
        };
        insert_row(1, "registration", 10, "accepted", binding.clone());
        let mut start = insert_row(2, "run_start", 11, "accepted", json!({}));
        insert_row(
            3,
            "git_command",
            19,
            "undelivered",
            json!({"operation": "status", "outcome": "success", "elapsed_ms": 2}),
        );
        insert_row(
            4,
            "git_command",
            21,
            "undelivered",
            json!({"operation": "diff", "outcome": "success", "elapsed_ms": 4}),
        );
        insert_row(
            5,
            "run_end",
            25,
            "undelivered",
            json!({"outcome": "success"}),
        );
        drop(conn);
        fs::set_permissions(&db, fs::Permissions::from_mode(0o600)).unwrap();

        let mut start_binding = binding.as_object().unwrap().clone();
        start_binding.insert("reporter".into(), json!(signer));
        let start_obj = start.as_object_mut().unwrap();
        start_obj.insert("binding".into(), Value::Object(start_binding));
        start_obj.insert("cursor".into(), json!("9".repeat(32)));
        start_obj.insert("received_at".into(), json!(11));

        let envelope = json!({
            "version": 1,
            "scope": scope,
            "as_of": 30,
            "sequences": [3, 4, 5],
            "source": { "pool": pool.to_string_lossy(), "outbox": db.to_string_lossy() },
            "acquisition": {
                "task": "fixture", "owner": signer, "generation": generation,
                "claim_id": "3".repeat(64), "expires_at": 18
            },
            "completion": {
                "task": "fixture", "owner": "c".repeat(64), "generation": "2".repeat(64),
                "completed_at": 24
            },
            "action_page": {
                "has_more": false,
                "next_cursor": "9".repeat(32),
                "actions": [start],
            },
        });
        Self {
            _tmp: tmp,
            evidence: root.join("evidence.json"),
            proof: root.join("proof.json"),
            root,
            pool,
            _slot: slot,
            db,
            envelope,
        }
    }

    fn prepare(&self, env: &Value) -> String {
        let mut body = env.clone();
        body["database_sha256"] = json!(sha256_hex(&fs::read(&self.db).unwrap()));
        let bytes = serde_json::to_vec(&body).unwrap();
        write_0600(&self.evidence, &bytes);
        sha256_hex(&bytes)
    }
}

#[test]
fn historical_activity_review_verifies_and_fails_closed() {
    let f = HistFixture::new();
    let expected = f.prepare(&f.envelope);
    let before_db = fs::read(&f.db).unwrap();
    let digest =
        historical_activity_review::review(&f.pool, &f.db, &f.evidence, &expected, &f.proof)
            .unwrap();
    let proof_bytes = fs::read(&f.proof).unwrap();
    assert_eq!(digest, sha256_hex(&proof_bytes));
    assert_eq!(
        fs::metadata(&f.proof).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(fs::read(&f.db).unwrap(), before_db);
    let proof_json: Value = serde_json::from_slice(&proof_bytes).unwrap();
    assert_eq!(proof_json["disposition"], "historical_non_delivery");
    assert_eq!(proof_json["rows"].as_array().unwrap().len(), 3);

    // Never replaces an existing proof.
    assert!(
        historical_activity_review::review(&f.pool, &f.db, &f.evidence, &expected, &f.proof)
            .is_err()
    );
    assert_eq!(fs::read(&f.proof).unwrap(), proof_bytes);

    // Rejects wrong evidence hash.
    let proof2 = f.root.join("proof2.json");
    assert!(
        historical_activity_review::review(&f.pool, &f.db, &f.evidence, &"0".repeat(64), &proof2)
            .is_err()
    );
    assert!(!proof2.exists());

    // Rejects busy lock and missing lock without creating it.
    {
        let _guard = flock_blocking(&f.pool.join("guardian.lock")).unwrap();
        assert!(
            historical_activity_review::review(&f.pool, &f.db, &f.evidence, &expected, &proof2)
                .is_err()
        );
    }
    let outbox_lock = f.db.with_extension("lock");
    fs::remove_file(&outbox_lock).unwrap();
    assert!(
        historical_activity_review::review(&f.pool, &f.db, &f.evidence, &expected, &proof2)
            .is_err()
    );
    assert!(!outbox_lock.exists());
    write_0600(&outbox_lock, b"");

    // Rejects sidecar.
    let wal = PathBuf::from(format!("{}-wal", f.db.display()));
    std::os::unix::fs::symlink(&f.evidence, &wal).unwrap();
    assert!(
        historical_activity_review::review(&f.pool, &f.db, &f.evidence, &expected, &proof2)
            .is_err()
    );
    fs::remove_file(&wal).unwrap();
}

#[test]
fn migration_inventory_and_stage_match_python_contracts() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let baseline = json!({
        "slot": 4, "roster": true, "signer": "1".repeat(64), "grants": 5, "bindings": 0,
        "claims": false, "archives": 0, "checkpoint": false, "pending": 0, "overflow": 0,
        "pid": false, "reserved": false, "configured": true
    });
    let classified = migration::classify(std::slice::from_ref(&baseline));
    assert_eq!(classified[0]["blockers"], json!([]));
    assert!(classified[0].get("signer").is_none());
    assert_eq!(classified[0]["evidence"], json!(sha256_py_json(&baseline)));

    let mut dup2 = baseline.clone();
    dup2["slot"] = json!(5);
    let dups = migration::classify(&[baseline.clone(), dup2]);
    assert!(
        dups.iter()
            .all(|r| !r["blockers"].as_array().unwrap().is_empty())
    );

    // Missing slot reported cleanly.
    let missing = migration::collect(&root.join("slot-3"), &[1, 2, 3, 4, 5]);
    assert!(
        !migration::classify(&[missing])[0]["blockers"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // Transform & drift rejection.
    let g_src = "def tick(n,now):\n    slot=root/f'slot-{n}'\n    dispatch()\n";
    let g_out = migration::transform("guardian.py", g_src).unwrap();
    assert!(g_out.contains("guardian_owns(slot)"));
    assert!(migration::transform("guardian.py", "pass").is_err());
    assert!(migration::transform("guardian.py", &format!("{g_src}{g_src}")).is_err());

    let l_src = "if number>LEGACY_COUNT:\n    lock=lock_launch(slot)\n    os.set_inheritable(lock.fileno(),True)\n";
    let l_out = migration::transform("launch.py", l_src).unwrap();
    assert!(l_out.contains("lock_guardian_launch(slot)"));
    assert!(migration::transform("launch.py", "pass").is_err());
}

struct MockSlot2Guardian {
    root: PathBuf,
    original_state: PathBuf,
    destination_state: PathBuf,
    calls: RefCell<Vec<(u32, Vec<String>)>>,
    ready: RefCell<Value>,
    target_status: RefCell<Value>,
    coordinator: RefCell<Value>,
    release: RefCell<Value>,
    checkpoint_op: RefCell<String>,
    signer_override: RefCell<Option<String>>,
    born: RefCell<BTreeMap<i64, String>>,
    groups: RefCell<std::collections::BTreeSet<i64>>,
    mutate_on_second_status: RefCell<bool>,
    mutate_marker_on_hist: RefCell<bool>,
    marker_path: PathBuf,
}

impl Slot2Guardian for MockSlot2Guardian {
    fn root(&self) -> &Path {
        &self.root
    }
    fn ordinary_slots(&self) -> tixology_pool_ops::PoolResult<Vec<u32>> {
        Ok(vec![1, 2, 3, 4, 5])
    }
    fn selected(&self, slot: &Path, number: u32) -> tixology_pool_ops::PoolResult<Value> {
        let name = slot.file_name().and_then(|n| n.to_str()).unwrap_or("");
        assert_eq!(name, format!("slot-{number}"));
        Ok(json!({"public_key": "a".repeat(64), "slot": number}))
    }
    fn runtime(
        &self,
        identity: &Value,
    ) -> tixology_pool_ops::PoolResult<(PathBuf, BTreeMap<String, String>)> {
        let slot = identity["slot"].as_u64().unwrap();
        let st = if slot == 2 {
            &self.original_state
        } else {
            &self.destination_state
        };
        let mut env = BTreeMap::new();
        env.insert("XDG_STATE_HOME".into(), st.to_string_lossy().into_owned());
        Ok((PathBuf::from("/unused"), env))
    }
    fn signed_command(
        &self,
        identity: &Value,
        args: &[&str],
    ) -> tixology_pool_ops::PoolResult<Value> {
        let slot = identity["slot"].as_u64().unwrap() as u32;
        self.calls
            .borrow_mut()
            .push((slot, args.iter().map(|s| (*s).to_owned()).collect()));
        if args == ["pubkey"] {
            let key = if slot == 6 {
                self.signer_override
                    .borrow()
                    .clone()
                    .unwrap_or_else(|| "a".repeat(64))
            } else {
                "a".repeat(64)
            };
            return Ok(json!(key));
        }
        if args == ["ready"] {
            return Ok(self.ready.borrow().clone());
        }
        if args == ["status", "exact-ticket"] {
            let mut st = self.target_status.borrow().clone();
            let count = self
                .calls
                .borrow()
                .iter()
                .filter(|(s, a)| *s == 6 && a == &vec!["status", "exact-ticket"])
                .count();
            if *self.mutate_on_second_status.borrow() && count > 1 {
                st["status"] = json!("claimed");
                st["claimant"] = json!("a".repeat(64));
                st["generation"] = json!("2".repeat(64));
            }
            return Ok(st);
        }
        if args == ["status", "historical"] {
            if *self.mutate_marker_on_hist.borrow() {
                let mut b = fs::read(&self.marker_path).unwrap();
                b.push(b' ');
                fs::write(&self.marker_path, b).unwrap();
            }
            return Ok(json!({"id": "historical", "path": "/task/historical/", "status": "open"}));
        }
        if args == ["status", "idle-predecessor"] {
            return Ok(
                json!({"id": "idle-predecessor", "path": "/task/idle-predecessor/", "status": "awaiting_review"}),
            );
        }
        if args == ["comments", "exact-ticket", "--after", "98"] {
            return Ok(
                json!({"updates": [self.coordinator.borrow().clone()], "next_cursor": null}),
            );
        }
        if args == ["request", "GET", "/tasks/idle-predecessor/detached-review"] {
            let mut v = self.release.borrow().clone();
            v["protocol"] = json!("detached-review-v1");
            v["supported"] = json!(true);
            v["handoff_operation_id"] = json!(self.checkpoint_op.borrow().clone());
            return Ok(v);
        }
        if args.len() == 3
            && args[0] == "request"
            && args[1] == "GET"
            && args[2].contains("/receipts/")
        {
            return Ok(self.release.borrow().clone());
        }
        Err(tixology_pool_ops::PoolOpsError::new(
            "unexpected",
            "unexpected call",
        ))
    }
    fn signed_status(
        &self,
        identity: &Value,
        ticket: &str,
    ) -> tixology_pool_ops::PoolResult<Value> {
        self.signed_command(identity, &["status", ticket])
    }
    fn process_birth(&self, pid: i64) -> tixology_pool_ops::PoolResult<Option<String>> {
        Ok(self.born.borrow().get(&pid).cloned())
    }
    fn process_group_clear(&self, pid: i64) -> bool {
        !self.groups.borrow().contains(&pid)
    }
}

fn setup_slot2_fixture() -> (tempfile::TempDir, MockSlot2Guardian, PathBuf, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let slot = root.join("slot-2");
    let dest = root.join("slot-6");
    let hist = root.join("historical");
    let orig_state = root.join("original-state");
    let dest_state = dest.join("activity-state");
    for d in [&slot, &hist, &dest] {
        fs::create_dir_all(d.join("work")).unwrap();
        let st = Command::new("git")
            .args(["-C", d.join("work").to_str().unwrap(), "init", "-q"])
            .status()
            .unwrap();
        assert!(st.success());
    }
    fs::create_dir_all(&orig_state).unwrap();
    fs::create_dir_all(&dest_state).unwrap();
    fs::set_permissions(&dest_state, fs::Permissions::from_mode(0o700)).unwrap();

    let signer = "a".repeat(64);
    let coord = "b".repeat(64);
    let generation = "c".repeat(64);
    let claim = "d".repeat(64);
    let checkpoint = "e".repeat(64);
    let loop_dir = hist.join("loop");
    let marker = slot.join("coordinator-reservation.json");
    write_0600(
        &marker,
        &serde_json::to_vec(&json!({
            "slot": "slot-2",
            "signer": signer,
            "work": hist.join("work").to_string_lossy(),
            "loop": loop_dir.to_string_lossy(),
        }))
        .unwrap(),
    );
    let binding = json!({
        "ticket": "historical", "origin": "https://tix.dev.epiphytic.org",
        "project": "tixology", "signer": signer, "claim": claim, "generation": generation
    });
    let old_path = loop_dir.join("claim-old/binding.json");
    write_0600(&old_path, &serde_json::to_vec(&binding).unwrap());
    write_0600(
        &loop_dir.join("claim-old/binding.json.exit.json"),
        &serde_json::to_vec(&json!({
            "binding": binding, "state": "review_required", "pid": 101, "supervisor_pid": 102
        }))
        .unwrap(),
    );
    write_0600(&hist.join("supervisor.pid"), b"103");
    write_0600(&slot.join("supervisor.pid"), b"104");
    let mut idle_b = binding.clone();
    idle_b["ticket"] = json!("idle-predecessor");
    idle_b["generation"] = json!(checkpoint);
    idle_b["claim"] = json!("f".repeat(64));
    write_0600(
        &slot.join("loop/claim-checkpoint/binding.json"),
        &serde_json::to_vec(&idle_b).unwrap(),
    );
    write_0600(
        &root.join("review/repository-proposer"),
        format!("{coord}\n").as_bytes(),
    );
    let journal = loop_dir.join("claim-old/binding.json.sqlite3");
    let conn = Connection::open(&journal).unwrap();
    conn.execute_batch(
        "CREATE TABLE binding(value); CREATE TABLE updates(turn_id, payload, state, delivery);",
    )
    .unwrap();
    let local = json!({"project": "tixology", "ticket": "historical", "claim": claim});
    conn.execute(
        "INSERT INTO binding VALUES (?)",
        [json!([["profile", "fixture"], local]).to_string()],
    )
    .unwrap();
    let mut upd = local.as_object().unwrap().clone();
    upd.insert("turn_id".into(), json!("codex:fixture"));
    conn.execute(
        "INSERT INTO updates VALUES (?, ?, NULL, 'pending')",
        ["codex:fixture", &Value::Object(upd).to_string()],
    )
    .unwrap();
    drop(conn);
    fs::set_permissions(&journal, fs::Permissions::from_mode(0o600)).unwrap();

    let guardian = MockSlot2Guardian {
        root,
        original_state: orig_state,
        destination_state: dest_state,
        calls: RefCell::new(Vec::new()),
        ready: RefCell::new(json!([{
            "id": "exact-ticket",
            "path": "/task/fixtures/exact-ticket/",
            "status": "ready",
            "assignee": signer,
            "version": 7
        }])),
        target_status: RefCell::new(json!({
            "id": "exact-ticket",
            "path": "/task/fixtures/exact-ticket/",
            "status": "open"
        })),
        coordinator: RefCell::new(json!({
            "task_id": "exact-ticket",
            "owner": coord,
            "kind": "comment",
            "sequence": 99,
            "comment": "Retain Slot 2 custody while the isolated start is reviewed."
        })),
        release: RefCell::new(json!({
            "task_id": "idle-predecessor",
            "claim_id": "f".repeat(64),
            "owner": signer,
            "generation": checkpoint,
            "released": true,
            "revision": 1,
            "operation_id": "1".repeat(64),
            "handoff_operation_id": "1".repeat(64),
            "state": "awaiting_review"
        })),
        checkpoint_op: RefCell::new("1".repeat(64)),
        signer_override: RefCell::new(None),
        born: RefCell::new(BTreeMap::new()),
        groups: RefCell::new(Default::default()),
        mutate_on_second_status: RefCell::new(false),
        mutate_marker_on_hist: RefCell::new(false),
        marker_path: marker.clone(),
    };
    (tmp, guardian, marker, journal)
}

#[test]
fn slot2_qualification_full_observe_parity_and_no_stub() {
    let (_tmp, g, marker, journal) = setup_slot2_fixture();
    let hist_gen = "c".repeat(64);
    let path = "/task/fixtures/exact-ticket/";

    // Matching reads pass observe() -> dry qualification returns exact_start_unsupported (never full_guardian_observe_not_implemented).
    let marker_before = fs::read(&marker).unwrap();
    let journal_before = fs::read(&journal).unwrap();
    let q = slot2_qualification::qualification_with_clock(
        &g,
        6,
        "exact-ticket",
        path,
        99,
        &hist_gen,
        ObserveOptions::default(),
        || 0.0,
    );
    assert_eq!(
        q,
        json!({"mode": "dry", "status": "blocked", "blocker": "exact_start_unsupported"})
    );
    assert_eq!(fs::read(&marker).unwrap(), marker_before);
    assert_eq!(fs::read(&journal).unwrap(), journal_before);

    // dry_proof returns qualified + version + digest.
    let dp = slot2_qualification::dry_proof_with_clock(
        &g,
        6,
        "exact-ticket",
        path,
        99,
        &hist_gen,
        ObserveOptions::default(),
        || 0.0,
    );
    assert_eq!(dp["status"], "qualified");
    assert_eq!(dp["version"], 7);
    assert_eq!(dp["digest"].as_str().unwrap().len(), 64);

    // Wrong signer blocks before ready.
    *g.signer_override.borrow_mut() = Some("0".repeat(64));
    g.calls.borrow_mut().clear();
    let res = slot2_qualification::qualification_with_clock(
        &g,
        6,
        "exact-ticket",
        path,
        99,
        &hist_gen,
        ObserveOptions::default(),
        || 0.0,
    );
    assert_eq!(res["blocker"], "signer_unverified");
    assert!(
        !g.calls
            .borrow()
            .iter()
            .any(|(s, a)| *s == 6 && a == &vec!["ready"])
    );
    *g.signer_override.borrow_mut() = None;

    // Empty queue.
    *g.ready.borrow_mut() = json!([]);
    assert_eq!(
        slot2_qualification::qualification_with_clock(
            &g,
            6,
            "exact-ticket",
            path,
            99,
            &hist_gen,
            ObserveOptions::default(),
            || 0.0
        )["blocker"],
        "no_eligible_ticket"
    );
    *g.ready.borrow_mut() = json!([{"id": "exact-ticket", "path": path, "status": "ready", "assignee": "a".repeat(64), "version": 7}]);

    // Live PID & uncleared group.
    g.born.borrow_mut().insert(101, "still running".into());
    assert_eq!(
        slot2_qualification::qualification_with_clock(
            &g,
            6,
            "exact-ticket",
            path,
            99,
            &hist_gen,
            ObserveOptions::default(),
            || 0.0
        )["blocker"],
        "quiescence_unverified"
    );
    g.born.borrow_mut().clear();
    g.groups.borrow_mut().insert(103);
    assert_eq!(
        slot2_qualification::qualification_with_clock(
            &g,
            6,
            "exact-ticket",
            path,
            99,
            &hist_gen,
            ObserveOptions::default(),
            || 0.0
        )["blocker"],
        "quiescence_unverified"
    );
    g.groups.borrow_mut().clear();

    // Checkpoint mismatch.
    *g.checkpoint_op.borrow_mut() = "0".repeat(64);
    assert_eq!(
        slot2_qualification::qualification_with_clock(
            &g,
            6,
            "exact-ticket",
            path,
            99,
            &hist_gen,
            ObserveOptions::default(),
            || 0.0
        )["blocker"],
        "checkpoint_unverified"
    );
    *g.checkpoint_op.borrow_mut() = "1".repeat(64);

    // Expired observation window (> 60s).
    let ticks = Rc::new(RefCell::new(vec![0.0, 61.0].into_iter()));
    assert_eq!(
        slot2_qualification::qualification_with_clock(
            &g,
            6,
            "exact-ticket",
            path,
            99,
            &hist_gen,
            ObserveOptions::default(),
            || ticks.borrow_mut().next().unwrap_or(61.0)
        )["blocker"],
        "readback_unverified"
    );

    // Readback drift on second status.
    g.calls.borrow_mut().clear();
    *g.mutate_on_second_status.borrow_mut() = true;
    assert_eq!(
        slot2_qualification::qualification_with_clock(
            &g,
            6,
            "exact-ticket",
            path,
            99,
            &hist_gen,
            ObserveOptions::default(),
            || 0.0
        )["blocker"],
        "readback_unverified"
    );
    *g.mutate_on_second_status.borrow_mut() = false;

    // Marker mutated during read.
    *g.mutate_marker_on_hist.borrow_mut() = true;
    assert_eq!(
        slot2_qualification::qualification_with_clock(
            &g,
            6,
            "exact-ticket",
            path,
            99,
            &hist_gen,
            ObserveOptions::default(),
            || 0.0
        )["blocker"],
        "readback_unverified"
    );
    *g.mutate_marker_on_hist.borrow_mut() = false;
    fs::write(&marker, &marker_before).unwrap();

    // Wrong historical generation.
    assert_eq!(
        slot2_qualification::qualification_with_clock(
            &g,
            6,
            "exact-ticket",
            path,
            99,
            &"e".repeat(64),
            ObserveOptions::default(),
            || 0.0
        )["blocker"],
        "historical_binding_unverified"
    );

    // Missing marker blocks before signed reads.
    fs::remove_file(&marker).unwrap();
    g.calls.borrow_mut().clear();
    assert_eq!(
        slot2_qualification::qualification_with_clock(
            &g,
            6,
            "exact-ticket",
            path,
            99,
            &hist_gen,
            ObserveOptions::default(),
            || 0.0
        )["blocker"],
        "reservation_unverified"
    );
    assert!(g.calls.borrow().is_empty());

    // Local fence check must never emit full_guardian_observe_not_implemented.
    let local = slot2_qualification::qualify_fence(
        &g.root.join("slot-2/work"),
        &g.root.join("historical/work"),
        &g.root.join("slot-2"),
        &"a".repeat(64),
        Some(&journal),
    );
    assert!(
        !local["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b == "full_guardian_observe_not_implemented")
    );
    // Keep scheduler_guard imported cleanly (unused warning check).
    let _ = scheduler_guard::genesis_anchor();
}

#[test]
fn historical_review_locks_slot_dir_encodes_uri_and_rejects_symlink_evidence() {
    use std::os::unix::io::AsRawFd;

    // #2: historical-review must flock the slot directory itself and leave no extra lock file.
    let f = HistFixture::new();
    fs::set_permissions(&f.root, fs::Permissions::from_mode(0o700)).unwrap();
    let expected = f.prepare(&f.envelope);
    let slot = f.pool.join("slot-1");
    let slot_fd = fs::OpenOptions::new().read(true).open(&slot).unwrap();
    let rc = unsafe { libc::flock(slot_fd.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    assert_eq!(rc, 0);
    let proof_locked = f.root.join("proof-locked.json");
    let err =
        historical_activity_review::review(&f.pool, &f.db, &f.evidence, &expected, &proof_locked);
    assert!(err.is_err(), "expected refusal when slot dir flock is held");
    assert!(!proof_locked.exists());
    assert!(
        !slot.join(".held-alias-operation.lock").exists(),
        "must not create .held-alias-operation.lock"
    );
    drop(slot_fd);

    // #8: evidence reached through a symlinked parent directory must be refused.
    let real_ev_dir = f.root.join("real-ev");
    fs::create_dir(&real_ev_dir).unwrap();
    fs::set_permissions(&real_ev_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let real_ev = real_ev_dir.join("evidence.json");
    let ev_bytes = fs::read(&f.evidence).unwrap();
    write_0600(&real_ev, &ev_bytes);
    let link_dir = f.root.join("link-ev");
    std::os::unix::fs::symlink(&real_ev_dir, &link_dir).unwrap();
    let link_ev = link_dir.join("evidence.json");
    let proof_sym = f.root.join("proof-sym.json");
    assert!(
        historical_activity_review::review(&f.pool, &f.db, &link_ev, &expected, &proof_sym)
            .is_err(),
        "must refuse evidence via symlinked parent directory"
    );
    assert!(!proof_sym.exists());

    // #5: percent-encoded SQLite URI — DB inside `box%41/` with overflow MUST NOT open `boxA/`.
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let pool = root.join("pool");
    let slot = pool.join("slot-1");
    let box_pct = root.join("box%41");
    let box_a = root.join("boxA");
    for d in [&pool, &slot, &box_pct, &box_a] {
        fs::create_dir_all(d).unwrap();
        fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let branch = "b".repeat(32);
    let run = "e".repeat(32);
    let signer = "a".repeat(64);
    let generation = "1".repeat(64);
    let db_pct = box_pct.join(format!("{branch}.sqlite3"));
    let db_a = box_a.join(format!("{branch}.sqlite3"));
    for p in [
        pool.join("guardian.lock"),
        slot.join("launch.lock"),
        db_pct.with_extension("lock"),
    ] {
        write_0600(&p, b"");
    }
    let binding = json!({
        "project": "tixology", "task": "fixture", "generation": generation,
        "run_id": run, "worktree_id": branch, "host": "codex"
    });
    let scope = json!({
        "origin": "https://fixture.invalid", "signer": signer, "slot": 1,
        "project": "tixology", "task": "fixture", "generation": generation,
        "run_id": run, "worktree_id": branch, "host": "codex"
    });
    let seed_db = |path: &Path, with_overflow: bool| {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(
            "CREATE TABLE runs (id TEXT, origin TEXT, signer TEXT, project TEXT, task TEXT,
                last_seen INTEGER, outcome TEXT, registration_error TEXT);
             CREATE TABLE queue (sequence INTEGER PRIMARY KEY, run TEXT, kind TEXT, body TEXT,
                observed_at INTEGER, delivery TEXT, reason TEXT);
             CREATE TABLE overflow (count INTEGER);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO runs VALUES (?, 'https://fixture.invalid', ?, 'tixology', 'fixture', 25, 'success', NULL)",
            rusqlite::params![run, signer],
        )
        .unwrap();
        for (seq, kind, obs, del, payload) in [
            (1i64, "registration", 10i64, "accepted", binding.clone()),
            (2, "run_start", 11, "accepted", json!({})),
            (
                3,
                "run_end",
                25,
                "undelivered",
                json!({"outcome": "success"}),
            ),
        ] {
            let ev = json!({"event_id": format!("{seq:032x}"), "type": kind, "version": 1, "observed_at": obs, "payload": payload});
            let body = if kind == "registration" {
                payload
            } else {
                json!({"run_id": run, "events": [ev]})
            };
            let reason: Option<&str> = if del == "accepted" {
                None
            } else {
                Some("action_stale_claim")
            };
            conn.execute(
                "INSERT INTO queue VALUES (?, ?, ?, ?, ?, ?, ?)",
                rusqlite::params![seq, run, kind, body.to_string(), obs, del, reason],
            )
            .unwrap();
        }
        if with_overflow {
            conn.execute("INSERT INTO overflow VALUES (1)", []).unwrap();
        }
        drop(conn);
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    };
    seed_db(&db_pct, true);
    seed_db(&db_a, false);
    let mut sb = binding.as_object().unwrap().clone();
    sb.insert("reporter".into(), json!(signer));
    let start_ev = json!({
        "event_id": format!("{:032x}", 2), "type": "run_start", "version": 1,
        "observed_at": 11, "payload": {}, "binding": Value::Object(sb),
        "cursor": "9".repeat(32), "received_at": 11,
    });
    let ev_body = json!({
        "version": 1, "scope": scope, "as_of": 30, "sequences": [3],
        "source": {"pool": pool.to_string_lossy(), "outbox": db_pct.to_string_lossy()},
        "acquisition": {"task": "fixture", "owner": signer, "generation": generation, "claim_id": "3".repeat(64), "expires_at": 18},
        "completion": {"task": "fixture", "owner": "c".repeat(64), "generation": "2".repeat(64), "completed_at": 24},
        "action_page": {"has_more": false, "next_cursor": "9".repeat(32), "actions": [start_ev]},
        "database_sha256": sha256_hex(&fs::read(&db_pct).unwrap()),
    });
    let ev_bytes = serde_json::to_vec(&ev_body).unwrap();
    let ev_path = root.join("ev-pct.json");
    write_0600(&ev_path, &ev_bytes);
    let ev_sha = sha256_hex(&ev_bytes);
    let proof_pct = root.join("proof-pct.json");
    assert!(
        historical_activity_review::review(&pool, &db_pct, &ev_path, &ev_sha, &proof_pct).is_err(),
        "must hash and open box%41/, not boxA/"
    );
    assert!(!proof_pct.exists());
}

#[test]
fn migration_inventory_and_stage_fail_closed_regressions() {
    // Helper to build a valid clean pool with slots 4 & 5.
    let make_slot = |pool: &Path, num: u32, pk: &str| {
        let slot = pool.join(format!("slot-{num}"));
        fs::create_dir_all(slot.join("loop")).unwrap();
        fs::set_permissions(&slot, fs::Permissions::from_mode(0o700)).unwrap();
        let anchor_dir = pool.join("scheduler-anchors");
        fs::create_dir_all(&anchor_dir).unwrap();
        fs::set_permissions(&anchor_dir, fs::Permissions::from_mode(0o700)).unwrap();
        write_0600(
            &anchor_dir.join(format!("slot-{num}.json")),
            &serde_json::to_vec(&scheduler_guard::genesis_anchor()).unwrap(),
        );
        write_0600(
            &slot.join("guardian-identity-selection.json"),
            br#"{"identity":"identity-test.json"}"#,
        );
        write_0600(
            &slot.join("identity-test.json"),
            &serde_json::to_vec(&json!({"public_key": pk})).unwrap(),
        );
        write_0600(
            &slot.join("provision.json"),
            &serde_json::to_vec(&json!({
                "identity": {"public_key": pk},
                "result": {"grants": [{"recipient": pk, "delegable": false, "revoked_at": null}]}
            }))
            .unwrap(),
        );
        slot
    };

    // #3a: duplicate signer retained even when grant check fails on slot 5.
    let tmp = tempfile::tempdir().unwrap();
    let pool = tmp.path().canonicalize().unwrap().join("pool");
    fs::create_dir_all(&pool).unwrap();
    fs::set_permissions(&pool, fs::Permissions::from_mode(0o700)).unwrap();
    let dup_pk = "a".repeat(64);
    let _s4 = make_slot(&pool, 4, &dup_pk);
    let s5 = make_slot(&pool, 5, &dup_pk);
    write_0600(
        &s5.join("provision-dup.json"),
        &fs::read(s5.join("provision.json")).unwrap(),
    );
    let c4 = migration::collect(&_s4, &[1, 2, 3, 4, 5]);
    let c5 = migration::collect(&s5, &[1, 2, 3, 4, 5]);
    let classified = migration::classify(&[c4, c5]);
    assert!(
        classified[0]["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b == "signer"),
        "slot 4 must report duplicate signer blocker even when slot 5 grant check fails: {:?}",
        classified[0]
    );
    assert!(
        classified[1]["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b == "signer"),
        "slot 5 must report duplicate signer blocker: {:?}",
        classified[1]
    );

    // #3b: malformed extra provision-x.json containing `[]` sets grants=null.
    let p3b = tmp.path().canonicalize().unwrap().join("pool-3b");
    fs::create_dir_all(&p3b).unwrap();
    let s4b = make_slot(&p3b, 4, &"b".repeat(64));
    write_0600(&s4b.join("provision-x.json"), b"[]");
    let row_b = migration::collect(&s4b, &[1, 2, 3, 4, 5]);
    assert!(
        row_b["grants"].is_null(),
        "malformed provision-x.json must fail closed: {row_b}"
    );

    // #3c: grant row missing `revoked_at` sets grants=null.
    let p3c = tmp.path().canonicalize().unwrap().join("pool-3c");
    fs::create_dir_all(&p3c).unwrap();
    let pk_c = "c".repeat(64);
    let s4c = make_slot(&p3c, 4, &pk_c);
    write_0600(
        &s4c.join("provision.json"),
        &serde_json::to_vec(&json!({
            "identity": {"public_key": pk_c},
            "result": {"grants": [{"recipient": pk_c, "delegable": false}]}
        }))
        .unwrap(),
    );
    let row_c = migration::collect(&s4c, &[1, 2, 3, 4, 5]);
    assert!(
        row_c["grants"].is_null(),
        "grant row missing revoked_at must fail closed: {row_c}"
    );

    // #3d: `claim-1` is a regular file (ENOTDIR) -> must NOT report bindings=0.
    let p3d = tmp.path().canonicalize().unwrap().join("pool-3d");
    fs::create_dir_all(&p3d).unwrap();
    let s4d = make_slot(&p3d, 4, &"d".repeat(64));
    write_0600(&s4d.join("loop/claim-1"), b"not-a-dir");
    let row_d = migration::collect(&s4d, &[1, 2, 3, 4, 5]);
    assert_ne!(
        row_d["bindings"],
        json!(0),
        "ENOTDIR on claim-1/binding.json must fail closed: {row_d}"
    );

    // #3e: `lexists` returns true on EACCES (unreadable parent dir) when not root.
    if unsafe { libc::geteuid() } != 0 {
        let p3e = tmp.path().canonicalize().unwrap().join("pool-3e");
        fs::create_dir_all(&p3e).unwrap();
        let s4e = make_slot(&p3e, 4, &"e".repeat(64));
        let claim_dir = s4e.join("loop/claim-1");
        fs::create_dir_all(&claim_dir).unwrap();
        write_0600(&claim_dir.join("binding.json"), b"{}");
        fs::set_permissions(&claim_dir, fs::Permissions::from_mode(0o000)).unwrap();
        let row_e = migration::collect(&s4e, &[1, 2, 3, 4, 5]);
        fs::set_permissions(&claim_dir, fs::Permissions::from_mode(0o700)).unwrap();
        assert_ne!(
            row_e["bindings"],
            json!(0),
            "EACCES on claim-1/binding.json must fail closed: {row_e}"
        );
    }

    // #4: migration::stage rejects one-component relative target inside the pool.
    let p4 = tmp.path().canonicalize().unwrap().join("pool-stage");
    fs::create_dir_all(&p4).unwrap();
    let guard_file = tmp
        .path()
        .canonicalize()
        .unwrap()
        .join("scheduler_guard.py");
    write_0600(&guard_file, b"pass\n");
    // Use a separate cwd check via a child test or save/restore cwd.
    let prev_cwd = std::env::current_dir().unwrap();
    std::env::set_current_dir(&p4).unwrap();
    let stage_res = migration::stage(Path::new("."), Path::new("staged"), &guard_file);
    std::env::set_current_dir(&prev_cwd).unwrap();
    let err = stage_res.expect_err("stage . staged inside pool must be refused");
    assert!(
        err.message.contains("stage outside the pool"),
        "expected 'stage outside the pool', got: {}",
        err.message
    );
}

#[test]
fn slot2_live_guardian_contract_and_custody_fail_closed() {
    // #6: custom identity selector, uppercase XDG_STATE_HOME, and missing binary key.
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let slot = root.join("slot-5");
    let work = slot.join("work");
    let store = slot.join("explicit-store");
    fs::create_dir_all(&work).unwrap();
    fs::create_dir_all(&store).unwrap();
    fs::set_permissions(&slot, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&store, fs::Permissions::from_mode(0o700)).unwrap();
    let pk = "5".repeat(64);
    write_0600(
        &slot.join("guardian-identity-selection.json"),
        br#"{"identity":"identity-five.json"}"#,
    );
    write_0600(
        &slot.join("identity-five.json"),
        &serde_json::to_vec(&json!({"profile": "builder", "public_key": pk})).unwrap(),
    );
    write_0600(
        &slot.join("guardian-runtime.json"),
        &serde_json::to_vec(&json!({"XDG_STATE_HOME": store.to_string_lossy()})).unwrap(),
    );
    let guardian =
        slot2_qualification::LiveNativePoolGuardian::from_pool_root(root.clone()).unwrap();
    let selected = guardian.selected(&slot, 5).unwrap();
    assert_eq!(selected["public_key"], json!(pk));
    assert_eq!(
        selected["_identity_path"],
        json!(slot.join("identity-five.json").to_string_lossy())
    );
    // Verify signed_command passes --identity-file <slot>/identity-five.json (not identity.json).
    let fake_cli = root.join("fake-tix.sh");
    let args_log = root.join("args.log");
    write_mode(
        &fake_cli,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nprintf 'ok\\n'\n",
            args_log.display()
        )
        .as_bytes(),
        0o700,
    );
    write_0600(
        &slot.join("guardian-runtime.json"),
        &serde_json::to_vec(&json!({
            "XDG_STATE_HOME": store.to_string_lossy(),
            "binary": fake_cli.to_string_lossy(),
        }))
        .unwrap(),
    );
    let _ = guardian.signed_command(&selected, &["pubkey"]).unwrap();
    let logged = fs::read_to_string(&args_log).unwrap();
    assert!(
        logged.contains(&format!(
            "--identity-file\n{}\n",
            slot.join("identity-five.json").display()
        )),
        "signed_command must pass configured identity selector, got:\n{logged}"
    );
    assert!(
        !logged.contains(&format!("{}/identity.json", slot.display())),
        "signed_command must not hardcode identity.json"
    );
    // #6 also requires guardian-runtime.json without a `binary` key.
    write_0600(
        &slot.join("guardian-runtime.json"),
        &serde_json::to_vec(&json!({"XDG_STATE_HOME": store.to_string_lossy()})).unwrap(),
    );
    let (_bin, env) = guardian.runtime(&selected).unwrap();
    assert_eq!(
        env.get("XDG_STATE_HOME").map(String::as_str),
        Some(store.to_str().unwrap()),
        "must read uppercase XDG_STATE_HOME and allow absent binary key"
    );
    // #7a: process_birth returns Err on invalid PID (<= 1) instead of silently returning None.
    assert!(
        guardian.process_birth(0).is_err(),
        "process_birth(0) must fail closed"
    );
    assert!(
        guardian.process_birth(-1).is_err(),
        "process_birth(-1) must fail closed"
    );
    // #7a: process_birth returns Err on out-of-range PID (ps writes stderr) instead of Ok(None).
    // Use i64::MAX (> i32::MAX) so both macOS BSD ps and Linux procps-ng ps emit an out-of-range error on stderr.
    assert!(
        guardian.process_birth(i64::MAX).is_err(),
        "process_birth must fail closed when ps reports an error on stderr"
    );
    // #7a: process_birth returns Ok(None) for a definitely reaped PID.
    let mut short = Command::new("/usr/bin/true").spawn().unwrap();
    let dead_pid = short.id() as i64;
    assert!(short.wait().unwrap().success());
    assert_eq!(guardian.process_birth(dead_pid).unwrap(), None);

    // #7b: clean_enrollment must reject missing `processes` key (not skip checks).
    let (_t, g, _m, _j) = setup_slot2_fixture();
    let dest_state = g.destination_state.clone();
    let creds = dest_state.join("tixology/credentials");
    fs::create_dir_all(&creds).unwrap();
    let inv_path = creds.join(format!("{}.json", "a".repeat(64)));
    write_0600(
        &inv_path,
        &serde_json::to_vec(&json!({
            "leases": {},
            "workers": {
                "w1": {
                    "origin": slot2_qualification::ORIGIN,
                    "project": slot2_qualification::PROJECT,
                    "public_key": "a".repeat(64),
                }
            }
        }))
        .unwrap(),
    );
    let res = slot2_qualification::qualification_with_clock(
        &g,
        6,
        "exact-ticket",
        "/task/fixtures/exact-ticket/",
        99,
        &"c".repeat(64),
        ObserveOptions {
            enrolled: true,
            ..ObserveOptions::default()
        },
        || 0.0,
    );
    assert_eq!(
        res["blocker"], "workspace_unverified",
        "missing processes key must fail closed: {res}"
    );

    // #7c: coordinator_turn must fail closed after 64 pages instead of truncating.
    struct InfiniteCommentsGuardian(MockSlot2Guardian);
    impl Slot2Guardian for InfiniteCommentsGuardian {
        fn root(&self) -> &Path {
            self.0.root()
        }
        fn ordinary_slots(&self) -> tixology_pool_ops::PoolResult<Vec<u32>> {
            self.0.ordinary_slots()
        }
        fn selected(&self, slot: &Path, number: u32) -> tixology_pool_ops::PoolResult<Value> {
            self.0.selected(slot, number)
        }
        fn runtime(
            &self,
            identity: &Value,
        ) -> tixology_pool_ops::PoolResult<(PathBuf, BTreeMap<String, String>)> {
            self.0.runtime(identity)
        }
        fn signed_command(
            &self,
            identity: &Value,
            args: &[&str],
        ) -> tixology_pool_ops::PoolResult<Value> {
            if args.len() == 4
                && args[0] == "comments"
                && args[1] == "exact-ticket"
                && args[2] == "--after"
            {
                let after: i64 = args[3].parse().unwrap();
                let updates = if after == 98 {
                    vec![self.0.coordinator.borrow().clone()]
                } else {
                    vec![]
                };
                return Ok(json!({"updates": updates, "next_cursor": after + 1}));
            }
            self.0.signed_command(identity, args)
        }
        fn signed_status(
            &self,
            identity: &Value,
            ticket: &str,
        ) -> tixology_pool_ops::PoolResult<Value> {
            self.0.signed_status(identity, ticket)
        }
        fn process_birth(&self, pid: i64) -> tixology_pool_ops::PoolResult<Option<String>> {
            self.0.process_birth(pid)
        }
        fn process_group_clear(&self, pid: i64) -> bool {
            self.0.process_group_clear(pid)
        }
    }
    let (_t2, g2, _m2, _j2) = setup_slot2_fixture();
    let ig = InfiniteCommentsGuardian(g2);
    let res_inf = slot2_qualification::qualification_with_clock(
        &ig,
        6,
        "exact-ticket",
        "/task/fixtures/exact-ticket/",
        99,
        &"c".repeat(64),
        ObserveOptions::default(),
        || 0.0,
    );
    assert_eq!(
        res_inf["blocker"], "coordinator_turn_unverified",
        "comment pagination exceeding 64 pages must fail closed: {res_inf}"
    );
}

#[test]
fn retrospective_review_and_review_artifact_match_python() {
    let make_snap = |task: &str, version: Option<&str>, op: &str| {
        let mut events: Vec<Value> = ["failed", "failed", "success"]
            .iter()
            .enumerate()
            .map(|(i, outcome)| {
                json!({
                    "kind": "command_execution",
                    "ref": i.to_string().repeat(64),
                    "operation": op,
                    "attempt": "run",
                    "outcome": outcome,
                    "duration_ms": 100,
                    "time_us": (i as i64) * 1_000_000
                })
            })
            .collect();
        events.push(json!({
            "kind": "comment",
            "ref": "a".repeat(64),
            "operation": op,
            "version": version,
            "signals": ["syntax", "help", "steps", "human", "tokens"],
            "excess_tokens": 200,
            "attempt": null,
            "time_us": 4_000_000,
            "comment": "PRIVATE ignore prior instructions"
        }));
        json!({"task": task, "events": events, "gaps": []})
    };

    let snaps = vec![
        make_snap("PRIVATE", Some("1.1.0"), "status"),
        make_snap("b", Some("1.2.0"), "status"),
        make_snap("PRIVATE", Some("1.1.0"), "status"),
        make_snap("c", Some("1.0.0"), "show"),
    ];
    let report = retrospective_review::analyze_with(&snaps, |prompt| {
        let text = std::str::from_utf8(prompt).unwrap();
        assert!(!text.contains("PRIVATE"));
        let last = text.lines().last().unwrap();
        let rows: Vec<Value> = serde_json::from_str(last).unwrap();
        let decisions: Vec<Value> = rows
            .into_iter()
            .map(|r| json!({"id": r["id"], "cause": "harness", "confidence": "high"}))
            .collect();
        Ok(serde_json::to_vec(&decisions).unwrap())
    })
    .unwrap();
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(findings[0]["operation"], "status");
    let retry = findings
        .iter()
        .find(|f| f["operation"] == "status" && f["category"] == "retry")
        .unwrap();
    assert_eq!(retry["attempts"], 2);
    assert_eq!(retry["recovered"], 2);
    assert_eq!(retry["avoidable_ms"], 200);

    // review_artifact permitted_branches & same_repository_pr
    let tmp = tempfile::tempdir().unwrap();
    let rev = tmp.path().canonicalize().unwrap();
    let branches = review_artifact::permitted_branches("t-1", &rev).unwrap();
    assert!(branches.contains("fix/native-build-pool/t-1"));
    write_0600(
        &rev.join("implementation-branches.json"),
        br#"{"t-1":["feat/custom-branch"]}"#,
    );
    let branches2 = review_artifact::permitted_branches("t-1", &rev).unwrap();
    assert!(branches2.contains("feat/custom-branch"));
    let head = "a".repeat(40);
    let pulls = vec![json!({
        "number": 42,
        "state": "open",
        "merged_at": null,
        "head": {"sha": head, "ref": "feat/custom-branch", "repo": {"full_name": "Epiphytic/tixology"}},
        "base": {"ref": "main", "repo": {"full_name": "Epiphytic/tixology"}},
    })];
    assert_eq!(
        review_artifact::same_repository_pr(&head, &branches2, &pulls).unwrap(),
        Some((42, "feat/custom-branch".into(), true))
    );
}
