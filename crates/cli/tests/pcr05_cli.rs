//! CLI-level integration tests for `pcr-05-ci-migration-drivers`.
//! Exercises real `tix ci images image-pipeline` SIGTERM cancellation & cleanup,
//! strict `checks-compare-logs` and `checks-evaluate` fail-closed guards,
//! `parity-verify-all`, `parity-verify-sample-repo`, and `checks-catalog` (80 checkpoints).

use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use tixology_ci_ops::process::sha256_hex;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn tix_bin() -> &'static str {
    env!("CARGO_BIN_EXE_tix")
}

fn run_tix_json(args: &[&str]) -> Value {
    let out = Command::new(tix_bin())
        .args(args)
        .current_dir(repo_root())
        .output()
        .expect("tix must run");
    assert!(
        out.status.success(),
        "tix {args:?} failed ({:?}):\nstdout={}\nstderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("valid JSON stdout")
}

#[test]
fn cli_sigterm_cancels_docker_child_and_cleans_up() {
    let root = repo_root();
    let recipe = root.join(".github/ci/Dockerfile");
    let recipe_sha = sha256_hex(&fs::read(&recipe).unwrap());
    let target = format!("127.0.0.1:5000/shadow/tixology-ci:amd64-{recipe_sha}");

    let tmp = tempfile::tempdir().unwrap();
    let tmp_path = tmp.path();
    let release = tmp_path.join("release");
    let pid_file = tmp_path.join("child.pid");
    let started = tmp_path.join("run.started");
    let removed_log = tmp_path.join("removed.log");
    let calls_log = tmp_path.join("calls.log");

    let fake_docker = tmp_path.join("docker");
    fs::write(
        &fake_docker,
        format!(
            r#"#!/usr/bin/env bash
set -euo pipefail
echo "$*" >> "$TEST_LOG"
case "$1" in
    buildx)
        [[ "$2" == "version" ]]
        echo "github.com/docker/buildx v0.39.1"
        ;;
    build)
        cmp - "$RECIPE_PATH"
        test -z "${{GH_TOKEN:-}}"
        ;;
    run)
        echo $$ > "{pid}"
        touch "{started}"
        while [[ ! -e "{release}" ]]; do sleep 0.05; done
        ;;
    image)
        [[ "$2" == "rm" ]]
        echo "$3" >> "$REMOVED_LOG"
        ;;
    *) exit 1 ;;
esac
"#,
            pid = pid_file.display(),
            started = started.display(),
            release = release.display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_docker, fs::Permissions::from_mode(0o700)).unwrap();

    let child = Command::new(tix_bin())
        .args([
            "ci",
            "images",
            "image-pipeline",
            "--arch",
            "amd64",
            "--phase",
            "all",
        ])
        .current_dir(&root)
        .env_clear()
        .env("PATH", format!("{}:/usr/bin:/bin", tmp_path.display()))
        .env("RUNNER_TEMP", tmp_path)
        .env("TEST_LOG", &calls_log)
        .env("REMOVED_LOG", &removed_log)
        .env("RECIPE_PATH", &recipe)
        .env("EXPECTED_TARGET", &target)
        .env("SHADOW_ACTOR", "shadow-ci")
        .env("SHADOW_TOKEN", "fixture-shadow-token-only")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn tix image-pipeline");

    let deadline = Instant::now() + Duration::from_secs(5);
    while !started.exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(50));
    }
    assert!(started.exists(), "fake docker run did not start");

    unsafe {
        libc::kill(child.id() as i32, libc::SIGTERM);
    }
    let output = child.wait_with_output().expect("wait tix");
    assert_eq!(output.status.code(), Some(128 + libc::SIGTERM));
    let payload: Value = serde_json::from_slice(&output.stdout).expect("valid JSON output");
    assert_eq!(payload["outcome"], json!("cancelled"));
    assert_eq!(
        payload["cleaned"],
        json!(true),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fs::read_to_string(&removed_log).unwrap().trim(), target);
    assert!(!fs::read_to_string(&calls_log).unwrap().contains("push"));
    let leftover_docker_dirs: Vec<_> = fs::read_dir(tmp_path)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with("docker."))
        .collect();
    assert!(leftover_docker_dirs.is_empty(), "docker.* temp dir leaked");

    let child_pid: i32 = fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let mut dead = false;
    for _ in 0..40 {
        if is_process_dead_or_zombie(child_pid) {
            dead = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    assert!(dead, "docker child {child_pid} survived SIGTERM");
}

#[test]
fn cli_rejects_malformed_upstream_and_missing_compare_log_fields() {
    let tmp = tempfile::tempdir().unwrap();
    let bad_ev = tmp.path().join("bad_ev.json");
    fs::write(
        &bad_ev,
        serde_json::to_vec(&json!({
            "event_name": "pull_request",
            "pr_number": 1,
            "run_id": 1,
            "run_attempt": 1,
            "head_repo_id": 1,
            "base_repo_id": 1,
            "changed_paths": ["crates/cli/src/main.rs"],
            "upstream_dependencies": ["failed"],
        }))
        .unwrap(),
    )
    .unwrap();
    let out = Command::new(tix_bin())
        .args([
            "ci",
            "migration",
            "checks-evaluate",
            "--system",
            "github",
            "--repo-root",
            repo_root().to_str().unwrap(),
            "--event",
            bad_ev.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());

    let bad_cmp = tmp.path().join("bad_cmp.json");
    fs::write(
        &bad_cmp,
        serde_json::to_vec(&json!({
            "tix_archive_complete": true,
            "tix_archive_sha256": sha256_hex(b""),
        }))
        .unwrap(),
    )
    .unwrap();
    let out2 = Command::new(tix_bin())
        .args([
            "ci",
            "migration",
            "checks-compare-logs",
            "--input",
            bad_cmp.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out2.status.success());
}

#[test]
fn cli_checks_catalog_parity_and_sample_repo() {
    let cat = run_tix_json(&["ci", "migration", "checks-catalog"]);
    assert_eq!(cat["rows"].as_array().unwrap().len(), 19);
    let cps: usize = cat["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["checkpoints"].as_array().unwrap().len())
        .sum();
    assert_eq!(cps, 80);

    let all = run_tix_json(&["ci", "migration", "parity-verify-all"]);
    assert_eq!(all["jobs_count"], json!(16));
    assert_eq!(all["rows_total"], json!(33));
    assert_eq!(all["unrunnable_locks"], json!(0));
    assert_eq!(all["tamper_rejected"], json!(true));
    assert_eq!(all["waves_valid"], json!(true));

    let sbs = run_tix_json(&["ci", "migration", "parity-side-by-side"]);
    assert_eq!(sbs["comparisons"], json!(128));
    assert_eq!(sbs["mismatches"], json!([]));

    let sr = run_tix_json(&["ci", "migration", "parity-verify-sample-repo"]);
    assert_eq!(sr["canary_leaked"], json!(false));
    assert_eq!(sr["rollback_v2_to_v1_verified"], json!(true));
    assert_eq!(sr["tamper_rejected"], json!(true));
}

#[test]
fn cli_evidence_export_billing_over_loopback_http() {
    use std::net::TcpListener;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let done = Arc::new(AtomicBool::new(false));
    let done_bg = Arc::clone(&done);
    let body = serde_json::to_string(&json!({
        "usageItems": [{
            "repositoryName": "tixology", "product": "actions",
            "date": "2026-12-24T00:00:00Z", "sku": "Actions Linux",
            "unitType": "Minutes", "quantity": 3,
            "grossAmount": 0.02, "discountAmount": 0.02, "netAmount": 0,
        }]
    }))
    .unwrap();
    let t = thread::spawn(move || {
        while !done_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let mut buf = [0u8; 4096];
                    let _ = s.read(&mut buf);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes());
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("bill");
    let res = run_tix_json(&[
        "ci",
        "migration",
        "evidence-export-billing",
        "--dest",
        dest.to_str().unwrap(),
        "--api-base",
        &format!("http://127.0.0.1:{port}"),
    ]);
    done.store(true, Ordering::SeqCst);
    let _ = t.join();
    assert_eq!(res["billing_rows"], json!(1));
    assert!(dest.join("billing_2026_12.csv").is_file());
}

fn is_process_dead_or_zombie(pid: libc::pid_t) -> bool {
    let rc = unsafe { libc::kill(pid, 0) };
    if rc != 0 {
        return std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
    }
    #[cfg(target_os = "linux")]
    {
        match std::fs::read_to_string(format!("/proc/{pid}/status")) {
            Ok(status) => {
                return status
                    .lines()
                    .find_map(|line| line.strip_prefix("State:"))
                    .map(str::trim_start)
                    .is_some_and(|code| code.starts_with('Z') || code.starts_with('X'));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return true,
            Err(_) => {}
        }
    }
    false
}
