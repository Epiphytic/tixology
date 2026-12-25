//! End-to-end differential parity tests for `tix pool` subcommands added in pcr-03.

use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn tix_bin() -> PathBuf {
    if let Ok(p) = std::env::var("TIX_BIN") {
        return PathBuf::from(p);
    }
    PathBuf::from(env!("CARGO_BIN_EXE_tix"))
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn write_mode(path: &Path, bytes: &[u8], mode: u32) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[test]
fn watchdog_crontab_cli_matches_python_bytes() {
    let cmd =
        r#"/usr/bin/python3 -B "/fixture path/cron-check.py" >>"/fixture path/cron.log" 2>&1"#;
    let other = b"# cron-check.py remains a comment\nPATH=/usr/bin\n\n* * * * * /bin/echo cron-check.py\n@daily /bin/echo other\n";
    let expected = [
        other.as_slice(),
        b"2-59/5 * * * * ".as_slice(),
        cmd.as_bytes(),
        b"\n".as_slice(),
    ]
    .concat();

    let mut child = Command::new(tix_bin())
        .args(["pool", "hourly", "watchdog-crontab", "provision", cmd])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(other).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, expected);

    // If legacy Python script is still present (before retirement), verify byte-for-byte parity.
    let py_script = repo_root().join("deploy/hourly-build-check/watchdog-crontab.py");
    if py_script.is_file() {
        let mut py = Command::new("python3")
            .args(["-B", py_script.to_str().unwrap(), "provision", cmd])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        py.stdin.take().unwrap().write_all(other).unwrap();
        let py_out = py.wait_with_output().unwrap();
        assert!(py_out.status.success());
        assert_eq!(out.stdout, py_out.stdout);
    }

    // Reject duplicate watchdog entries with exit code 2 and empty stdout.
    let dup = [
        b"12 * * * * ".as_slice(),
        cmd.as_bytes(),
        b"\n2-59/5 * * * * ".as_slice(),
        cmd.as_bytes(),
        b"\n".as_slice(),
    ]
    .concat();
    let mut bad = Command::new(tix_bin())
        .args(["pool", "hourly", "watchdog-crontab", "upgrade", cmd])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    bad.stdin.take().unwrap().write_all(&dup).unwrap();
    let bad_out = bad.wait_with_output().unwrap();
    assert_eq!(bad_out.status.code(), Some(2));
    assert!(bad_out.stdout.is_empty());
}

#[test]
fn enroll_monitor_and_setup_phase_cli_work_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let rr = root.join("review");
    fs::create_dir(&rr).unwrap();
    write_mode(
        &rr.join("repository-proposer"),
        format!("{}\n", "b".repeat(64)).as_bytes(),
        0o600,
    );
    let src = root.join("listener.py");
    let patch = root.join("p.patch");
    write_mode(&src, b"def run():\n    return 1\n", 0o600);
    write_mode(
        &patch,
        b"--- a/listener.py\n+++ b/listener.py\n@@ -1,2 +1,2 @@\n def run():\n-    return 1\n+    return 2\n",
        0o600,
    );
    let monitor = "a".repeat(64);
    let st = Command::new(tix_bin())
        .args([
            "pool",
            "custody",
            "setup-phase",
            rr.to_str().unwrap(),
            src.to_str().unwrap(),
            &monitor,
            "--patch",
            patch.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&st.stderr)
    );
    assert_eq!(
        fs::read_to_string(rr.join("listener.py")).unwrap(),
        "def run():\n    return 2\n"
    );
    let cfg: Value =
        serde_json::from_slice(&fs::read(rr.join("tix/approved-external-proposers.json")).unwrap())
            .unwrap();
    assert_eq!(cfg.as_array().unwrap().len(), 1);
    assert_eq!(cfg[0]["principal"], monitor);
    assert_eq!(cfg[0]["scope"], "/task/native-build-pool/");
}

#[test]
fn historical_review_cli_matches_python_proof_bytes_when_present() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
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
        write_mode(&p, b"", 0o600);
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
    let mut sb = binding.as_object().unwrap().clone();
    sb.insert("reporter".into(), json!(signer));
    let start_ev = json!({
        "event_id": format!("{:032x}", 2),
        "type": "run_start",
        "version": 1,
        "observed_at": 11,
        "payload": {},
        "binding": Value::Object(sb),
        "cursor": "9".repeat(32),
        "received_at": 11,
    });
    let py_seed = r#"
import json, sqlite3, sys
db_path, run, signer, binding_json = sys.argv[1:5]
conn = sqlite3.connect(db_path)
conn.executescript("""
    CREATE TABLE runs (id TEXT, origin TEXT, signer TEXT, project TEXT, task TEXT,
        last_seen INTEGER, outcome TEXT, registration_error TEXT);
    CREATE TABLE queue (sequence INTEGER PRIMARY KEY, run TEXT, kind TEXT, body TEXT,
        observed_at INTEGER, delivery TEXT, reason TEXT);
    CREATE TABLE overflow (count INTEGER);
""")
conn.execute(
    "INSERT INTO runs VALUES (?, 'https://fixture.invalid', ?, 'tixology', 'fixture', 25, 'success', NULL)",
    (run, signer),
)
def ins(seq, kind, obs, delivery, payload):
    ev = {"event_id": f"{seq:032x}", "type": kind, "version": 1, "observed_at": obs, "payload": payload}
    body = payload if kind == "registration" else {"run_id": run, "events": [ev]}
    reason = None if delivery == "accepted" else "action_stale_claim"
    conn.execute("INSERT INTO queue VALUES (?, ?, ?, ?, ?, ?, ?)", (seq, run, kind, json.dumps(body), obs, delivery, reason))
ins(1, "registration", 10, "accepted", json.loads(binding_json))
ins(2, "run_start", 11, "accepted", {})
ins(3, "run_end", 25, "undelivered", {"outcome": "success"})
conn.commit()
conn.close()
"#;
    let seed_st = Command::new("python3")
        .args([
            "-B",
            "-c",
            py_seed,
            db.to_str().unwrap(),
            &run,
            &signer,
            &binding.to_string(),
        ])
        .status()
        .unwrap();
    assert!(seed_st.success());
    fs::set_permissions(&db, fs::Permissions::from_mode(0o600)).unwrap();

    let evidence = root.join("evidence.json");
    let ev_body = json!({
        "version": 1, "scope": scope, "as_of": 30, "sequences": [3],
        "source": {"pool": pool.to_string_lossy(), "outbox": db.to_string_lossy()},
        "acquisition": {"task": "fixture", "owner": signer, "generation": generation, "claim_id": "3".repeat(64), "expires_at": 18},
        "completion": {"task": "fixture", "owner": "c".repeat(64), "generation": "2".repeat(64), "completed_at": 24},
        "action_page": {"has_more": false, "next_cursor": "9".repeat(32), "actions": [start_ev]},
        "database_sha256": sha256_hex(&fs::read(&db).unwrap()),
    });
    let ev_bytes = serde_json::to_vec(&ev_body).unwrap();
    write_mode(&evidence, &ev_bytes, 0o600);
    let ev_sha = sha256_hex(&ev_bytes);

    let rs_proof = root.join("rs-proof.json");
    let rs_out = Command::new(tix_bin())
        .args([
            "pool",
            "historical-review",
            "--pool",
            pool.to_str().unwrap(),
            "--outbox",
            db.to_str().unwrap(),
            "--evidence",
            evidence.to_str().unwrap(),
            "--evidence-sha256",
            &ev_sha,
            "--output",
            rs_proof.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        rs_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&rs_out.stderr)
    );
    let rs_bytes = fs::read(&rs_proof).unwrap();
    assert_eq!(
        String::from_utf8_lossy(&rs_out.stdout).trim(),
        sha256_hex(&rs_bytes)
    );

    let py_script = repo_root().join("integrations/native-pool/historical_activity_review.py");
    if py_script.is_file() {
        let py_proof = root.join("py-proof.json");
        let py_out = Command::new("python3")
            .args([
                "-B",
                py_script.to_str().unwrap(),
                "--pool",
                pool.to_str().unwrap(),
                "--outbox",
                db.to_str().unwrap(),
                "--evidence",
                evidence.to_str().unwrap(),
                "--evidence-sha256",
                &ev_sha,
                "--output",
                py_proof.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            py_out.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&py_out.stderr)
        );
        assert_eq!(fs::read(&py_proof).unwrap(), rs_bytes);
        assert_eq!(
            String::from_utf8_lossy(&py_out.stdout).trim(),
            String::from_utf8_lossy(&rs_out.stdout).trim()
        );
    }
}

#[test]
fn slot2_qualify_and_migration_inventory_cli_behave_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    let fake_home = tmp.path().canonicalize().unwrap();
    // HOME override must NOT spoof installed guardian.
    let out = Command::new(tix_bin())
        .args([
            "pool",
            "slot2",
            "qualify",
            "6",
            "exact-ticket",
            "/task/fixtures/exact-ticket/",
            "99",
            &"c".repeat(64),
        ])
        .env("HOME", &fake_home)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["mode"], "dry");
    assert_eq!(val["status"], "blocked");
    assert_eq!(val["blocker"], "guardian_unavailable");

    // Migration inventory JSON output matches Python.
    let pool = fake_home.join("pool");
    fs::create_dir(&pool).unwrap();
    fs::set_permissions(&pool, fs::Permissions::from_mode(0o700)).unwrap();
    let rs_inv = Command::new(tix_bin())
        .args(["pool", "migration", "inventory", pool.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        rs_inv.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&rs_inv.stderr)
    );
    let rs_json: Value = serde_json::from_slice(&rs_inv.stdout).unwrap();
    assert_eq!(rs_json["advisory"], true);
    assert_eq!(rs_json["slots"].as_array().unwrap().len(), 3);

    let py_inv_script = repo_root().join("integrations/native-pool/migration_inventory.py");
    if py_inv_script.is_file() {
        let py_inv = Command::new("python3")
            .args([
                "-B",
                py_inv_script.to_str().unwrap(),
                pool.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(py_inv.status.success());
        let py_json: Value = serde_json::from_slice(&py_inv.stdout).unwrap();
        assert_eq!(rs_json, py_json);
    }

    // Migration transform parity on guardian.py.
    let g_src = "def tick(n,now):\n    slot=root/f'slot-{n}'\n    dispatch()\n";
    let mut tr = Command::new(tix_bin())
        .args(["pool", "migration", "transform", "guardian.py"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    tr.stdin
        .take()
        .unwrap()
        .write_all(g_src.as_bytes())
        .unwrap();
    let tr_out = tr.wait_with_output().unwrap();
    assert!(
        tr_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&tr_out.stderr)
    );
    let rs_tr = String::from_utf8(tr_out.stdout).unwrap();
    assert!(rs_tr.contains("guardian_owns(slot)"));
}

#[test]
fn retrospective_review_and_review_artifact_cli_work() {
    let tmp = tempfile::tempdir().unwrap();
    let rev = tmp.path().canonicalize().unwrap();
    let out = Command::new(tix_bin())
        .args([
            "pool",
            "review-artifact",
            "permitted-branches",
            "t-1",
            rev.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["branches"], json!(["fix/native-build-pool/t-1"]));

    // Retrospective review with a fake reviewer command.
    let snap = json!({
        "task": "t1",
        "gaps": [],
        "events": [
            {"kind": "command_execution", "ref": "0".repeat(64), "operation": "status", "attempt": "r1", "outcome": "failed", "duration_ms": 50, "time_us": 1000},
            {"kind": "command_execution", "ref": "1".repeat(64), "operation": "status", "attempt": "r1", "outcome": "failed", "duration_ms": 75, "time_us": 2000}
        ]
    });
    let mut child = Command::new(tix_bin())
        .args([
            "pool",
            "retrospective",
            "review",
            "--reviewer-cmd",
            r#"python3 -c 'import json,sys; rows=json.loads(sys.stdin.read().splitlines()[-1]); print(json.dumps([{"id":r["id"],"cause":"harness","confidence":"high"} for r in rows]))'"#,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "{snap}").unwrap();
    let res = child.wait_with_output().unwrap();
    assert!(
        res.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&res.stderr)
    );
    let parsed: Value = serde_json::from_slice(&res.stdout).unwrap();
    assert_eq!(parsed["excluded"][0]["category"], "retry");
    assert_eq!(parsed["excluded"][0]["avoidable_ms"], 75);
}
