//! Rust port of key tests from retired `docs/ci-migration/test_images.py`.
//! Covers conversion, concurrency (non-empty queue), Dockerfile pins, production target refusal,
//! buildx checksum-pinned download mismatch/cancel/error + `ci-images.yml` pin parity,
//! `invalid_digest`, `digest_mismatch`, `cleanup_failed`, stale `recipe_sha256` rejection,
//! SIGTERM-before-SIGKILL grandchild termination, expected-head mismatch, and macOS timeout.
//! Note: trigger filters, matrix fail-fast, token redaction, and the macOS pass case are
//! covered in `crates/ci-ops/tests/pcr01_migration.rs`; buildx retry-loop testing is not ported.
//! Pipeline tests call the library with `phase: "build"` and `"all"` (not standalone
//! `verify`/`publish`/`cleanup` CLI invocations).

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

static PATH_ENV_LOCK: Mutex<()> = Mutex::new(());

use serde_json::json;
use tixology_ci_ops::{
    images::{self, ConcurrencyController, ImagePipelineParams},
    process::{ProcessOptions, run_with_deadline, sha256_hex},
};

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
}

fn write_fake_docker(root: &Path, buildx_missing: bool, fail_rm: bool) {
    let fake = root.join("docker");
    let script = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
echo "$*" >> "$TEST_LOG"
case "$1" in
    buildx)
        if [[ "{buildx_missing}" == "true" && ! -x "${{DOCKER_CONFIG:-}}/cli-plugins/docker-buildx" ]]; then
            exit 1
        fi
        [[ "$2" == "version" ]]
        echo "github.com/docker/buildx v0.39.1"
        ;;
    build)
        cmp - "$RECIPE_PATH"
        test -z "${{GH_TOKEN:-}}"
        echo "$*" | grep -q -- "--provenance=false"
        ;;
    run)
        test -z "${{GH_TOKEN:-}}"
        echo "$*" | grep -q -- "--network none"
        ;;
    push)
        test "$2" == "$EXPECTED_TARGET"
        echo "$2: digest: sha256:{digest} size: 777"
        ;;
    image)
        [[ "$2" == "rm" ]]
        echo "$3" >> "$REMOVED_LOG"
        if [[ "{fail_rm}" == "true" ]]; then
            exit 1
        fi
        ;;
    *) exit 1 ;;
esac
"#,
        digest = "a".repeat(64)
    );
    fs::write(&fake, script).unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn convert_and_verify_matches_original_workflows() {
    let tmp = tempfile::tempdir().unwrap();
    let res =
        images::convert_and_verify(repo_root(), tmp.path(), images::DEFAULT_SHADOW_REPO, None)
            .unwrap();
    let plan = &res["plan"];
    let out = Path::new(res["out"].as_str().unwrap());
    assert_eq!(plan["active"], json!(false));
    assert_eq!(plan["missing"], json!([]));
    assert!(out.join("workflow.ttl").is_file());
    assert!(out.join("admission.json").is_file());
    assert!(out.join("j0r0/builder.lock.json").is_file());
    assert!(out.join("j0r1/builder.lock.json").is_file());
    assert!(out.join("j1r0/host.lock.json").is_file());
}

#[test]
fn concurrency_serialization_replaces_pending_only() {
    let mut ctrl = ConcurrencyController::new();
    let g = "phase-images-refs/heads/main";
    let d1 = ctrl.submit(g, "r1", false);
    assert_eq!(d1.active.as_deref(), Some("r1"));
    assert_eq!(d1.queued, 0);
    let d2 = ctrl.submit(g, "r2", false);
    assert_eq!(d2.active.as_deref(), Some("r1"));
    assert_eq!(d2.queued, 1);
    let d3 = ctrl.submit(g, "r3", false);
    assert_eq!(d3.cancelled, vec!["r2".to_owned()]);
    assert_eq!(d3.queued, 1);

    // cancel_in_progress cancels active only and preserves the queued run.
    let d4 = ctrl.submit(g, "r4", true);
    assert_eq!(d4.cancelled, vec!["r1".to_owned()]);
    assert_eq!(d4.active.as_deref(), Some("r4"));
    assert_eq!(d4.queued, 1);

    // cancel_active promotes the queued run (r3).
    assert_eq!(ctrl.cancel_active(g, "r4").unwrap().as_deref(), Some("r3"));
    // Completing or cancelling an inactive run returns an error.
    assert!(ctrl.complete(g, "r4").is_err());
    assert!(ctrl.cancel_active(g, "r4").is_err());

    assert_eq!(ctrl.complete(g, "r3").unwrap(), None);
    assert_eq!(ctrl.submit(g, "r5", false).active.as_deref(), Some("r5"));
}

#[test]
fn buildx_checksum_mismatch_and_download_failure_fail_closed() {
    let _guard = PATH_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let recipe = repo_root().join(".github/ci/Dockerfile");
    let tmp = tempfile::tempdir().unwrap();
    write_fake_docker(tmp.path(), true, false);

    // Override PATH safely in isolated command? Instead verify via ImagePipeline with fake docker on PATH:
    // Use subprocess-isolated check inside run_with_deadline? We test buildx callback directly!
    let prev_path = std::env::var("PATH").unwrap_or_default();
    let prev_log = std::env::var("TEST_LOG").ok();
    let prev_rm = std::env::var("REMOVED_LOG").ok();
    let prev_rec = std::env::var("RECIPE_PATH").ok();
    let prev_tgt = std::env::var("EXPECTED_TARGET").ok();
    let recipe_sha = images::validate_dockerfile_recipe_sha256(&recipe).unwrap();
    let target = format!("{}:amd64-{recipe_sha}", images::DEFAULT_SHADOW_REPO);

    // SAFETY: single-test env scoping guarded by restoring at end.
    unsafe {
        std::env::set_var("PATH", format!("{}:/usr/bin:/bin", tmp.path().display()));
        std::env::set_var("TEST_LOG", tmp.path().join("calls.log"));
        std::env::set_var("REMOVED_LOG", tmp.path().join("removed.log"));
        std::env::set_var("RECIPE_PATH", &recipe);
        std::env::set_var("EXPECTED_TARGET", &target);
    }

    let params = ImagePipelineParams {
        arch: "amd64",
        recipe: &recipe,
        shadow_repo: images::DEFAULT_SHADOW_REPO,
        runner_temp: tmp.path(),
        actor: "shadow-ci",
        token: "fixture-tok",
        phase: "build",
        expected_digest: None,
    };

    // 1. Checksum mismatch
    let mut bad_fetcher = |_url: &str, dest: &Path, _c: &mut dyn FnMut() -> bool| {
        fs::write(dest, b"corrupted-buildx-bytes")?;
        Ok(true)
    };
    let r_bad =
        images::run_image_pipeline_with_fetcher(&params, None, Some(&mut bad_fetcher)).unwrap();
    assert_eq!(r_bad["outcome"], json!("failed"));
    assert_eq!(r_bad["reason"], json!("buildx_checksum_mismatch"));
    assert_eq!(r_bad["cleaned"], json!(true));

    // 2. Download cancelled
    let mut cancel_fetcher = |_url: &str, _dest: &Path, _c: &mut dyn FnMut() -> bool| Ok(false);
    let r_can =
        images::run_image_pipeline_with_fetcher(&params, None, Some(&mut cancel_fetcher)).unwrap();
    assert_eq!(r_can["outcome"], json!("cancelled"));
    assert_eq!(r_can["cleaned"], json!(true));

    // 3. Download failed
    let mut fail_fetcher = |_url: &str, _dest: &Path, _c: &mut dyn FnMut() -> bool| {
        Err(tixology_ci_ops::CiOpsError::new(
            "download_failed",
            "net err",
        ))
    };
    let r_err =
        images::run_image_pipeline_with_fetcher(&params, None, Some(&mut fail_fetcher)).unwrap();
    assert_eq!(r_err["outcome"], json!("failed"));
    assert_eq!(r_err["reason"], json!("buildx_download_failed"));
    assert_eq!(r_err["cleaned"], json!(true));

    // Restore env
    unsafe {
        std::env::set_var("PATH", prev_path);
        match prev_log {
            Some(v) => std::env::set_var("TEST_LOG", v),
            None => std::env::remove_var("TEST_LOG"),
        }
        match prev_rm {
            Some(v) => std::env::set_var("REMOVED_LOG", v),
            None => std::env::remove_var("REMOVED_LOG"),
        }
        match prev_rec {
            Some(v) => std::env::set_var("RECIPE_PATH", v),
            None => std::env::remove_var("RECIPE_PATH"),
        }
        match prev_tgt {
            Some(v) => std::env::set_var("EXPECTED_TARGET", v),
            None => std::env::remove_var("EXPECTED_TARGET"),
        }
    }
    let _ = sha256_hex(b"ok");
}

#[test]
fn run_with_deadline_sends_sigterm_before_sigkill_for_grandchild() {
    for mode in ["cancel", "timeout"] {
        let tmp = tempfile::tempdir().unwrap();
        let pid_file = tmp.path().join("grandchild.pid");
        let ready_file = tmp.path().join("ready");
        let script = tmp.path().join("parent.py");
        fs::write(
            &script,
            format!(
                r#"import os, signal, subprocess, sys, time
from pathlib import Path
child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], start_new_session=True)
Path({pid:?}).write_text(str(child.pid))
def handle(signum, _frame):
    try:
        os.killpg(child.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    child.wait(timeout=5)
    raise SystemExit(128 + signum)
signal.signal(signal.SIGTERM, handle)
Path({ready:?}).write_text("ready")
while True:
    time.sleep(0.05)
"#,
                pid = pid_file.to_string_lossy(),
                ready = ready_file.to_string_lossy(),
            ),
        )
        .unwrap();

        let args = vec!["-B".to_owned(), script.to_string_lossy().into_owned()];
        if mode == "cancel" {
            let flag = Arc::new(AtomicBool::new(false));
            let flag_bg = Arc::clone(&flag);
            let ready_bg = ready_file.clone();
            let t = thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(5);
                while !ready_bg.exists() && Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(20));
                }
                flag_bg.store(true, Ordering::SeqCst);
            });
            let mut check = || flag.load(Ordering::SeqCst);
            let out = run_with_deadline(
                "python3",
                &args,
                &ProcessOptions {
                    timeout: Duration::from_secs(10),
                    cancel_grace: Duration::from_secs(3),
                    ..Default::default()
                },
                Some(&mut check),
            )
            .unwrap();
            t.join().unwrap();
            assert!(out.cancelled, "expected cancelled in cancel mode");
        } else {
            let out = run_with_deadline(
                "python3",
                &args,
                &ProcessOptions {
                    timeout: Duration::from_millis(500),
                    cancel_grace: Duration::from_secs(3),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
            assert!(out.timed_out, "expected timed_out in timeout mode");
        }

        let gpid: i32 = fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let mut dead = false;
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if is_process_dead_or_zombie(gpid) {
                dead = true;
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        assert!(dead, "grandchild {gpid} survived {mode}");
    }
}

#[test]
fn matrix_refuses_stale_recipe_sha_on_selective_rerun() {
    let tmp = tempfile::tempdir().unwrap();
    let ra = tmp.path().join("Dockerfile.a");
    let rb = tmp.path().join("Dockerfile.b");
    let d = "a".repeat(64);
    fs::write(&ra, format!("FROM ubuntu:24.04@sha256:{d}\n# A\n")).unwrap();
    fs::write(&rb, format!("FROM ubuntu:24.04@sha256:{d}\n# B\n")).unwrap();

    let first = images::run_image_matrix(
        &ra,
        images::DEFAULT_SHADOW_REPO,
        tmp.path(),
        "shadow-ci",
        "tok",
        None,
        None,
        &mut |p| Ok(json!({ "arch": p.arch, "outcome": "passed", "cleaned": true })),
    )
    .unwrap();
    assert_eq!(first["outcome"], json!("passed"));

    let only = vec!["arm64".to_owned()];
    assert!(
        images::run_image_matrix(
            &rb,
            images::DEFAULT_SHADOW_REPO,
            tmp.path(),
            "shadow-ci",
            "tok",
            Some(&only),
            Some(&first),
            &mut |p| Ok(json!({ "arch": p.arch, "outcome": "passed", "cleaned": true })),
        )
        .is_err()
    );
}

#[test]
fn dockerfile_pins_production_refusal_and_buildx_pin_match_workflow() {
    let root = repo_root();
    let df = root.join(".github/ci/Dockerfile");
    let pins = images::validate_dockerfile_pins(&df).unwrap();
    assert!(!pins.is_empty());

    let tmp = tempfile::tempdir().unwrap();
    let bad_tok = tmp.path().join("Dockerfile.tok");
    fs::write(
        &bad_tok,
        format!(
            "FROM ubuntu:24.04@sha256:{}\nENV X=$GITHUB_TOKEN\n",
            "a".repeat(64)
        ),
    )
    .unwrap();
    assert!(images::validate_dockerfile_pins(&bad_tok).is_err());

    let unpinned = tmp.path().join("Dockerfile.unpinned");
    fs::write(&unpinned, "FROM ubuntu:24.04\n").unwrap();
    assert!(images::validate_dockerfile_pins(&unpinned).is_err());

    for prod in [
        "ghcr.io/epiphytic/tixology-ci:main",
        "docker.io/library/ubuntu:latest",
    ] {
        assert!(images::assert_shadow_target(prod).is_err());
    }
    assert!(images::assert_shadow_target("127.0.0.1:5000/shadow/tixology-ci:amd64-x").is_ok());

    let wf = fs::read_to_string(root.join(".github/workflows/ci-images.yml")).unwrap();
    assert!(
        wf.contains(images::BUILDX_VERSION),
        "ci-images.yml missing buildx version"
    );
    assert!(
        wf.contains(images::BUILDX_SHA256_AMD64),
        "ci-images.yml missing amd64 buildx sha256"
    );
    assert!(
        wf.contains(images::BUILDX_SHA256_ARM64),
        "ci-images.yml missing arm64 buildx sha256"
    );
}

#[test]
fn pipeline_invalid_digest_digest_mismatch_and_cleanup_failed() {
    let _guard = PATH_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let recipe = repo_root().join(".github/ci/Dockerfile");
    let tmp = tempfile::tempdir().unwrap();
    let recipe_sha = images::validate_dockerfile_recipe_sha256(&recipe).unwrap();
    let target = format!("{}:amd64-{recipe_sha}", images::DEFAULT_SHADOW_REPO);

    let prev_path = std::env::var("PATH").unwrap_or_default();
    let save = |k: &str| (k.to_owned(), std::env::var(k).ok());
    let saved = [
        save("TEST_LOG"),
        save("REMOVED_LOG"),
        save("RECIPE_PATH"),
        save("EXPECTED_TARGET"),
    ];
    let restore = |saved: &[(String, Option<String>)], prev_path: &str| unsafe {
        std::env::set_var("PATH", prev_path);
        for (k, v) in saved {
            match v {
                Some(val) => std::env::set_var(k, val),
                None => std::env::remove_var(k),
            }
        }
    };

    // 1. invalid_digest when push omits a digest line
    let d1 = tmp.path().join("bin-nodigest");
    fs::create_dir_all(&d1).unwrap();
    let fake_nodigest = d1.join("docker");
    fs::write(
        &fake_nodigest,
        r#"#!/usr/bin/env bash
set -euo pipefail
case "$1" in
  buildx) echo "github.com/docker/buildx v0.39.1" ;;
  build|run) cat >/dev/null || true ;;
  push) echo "pushed without digest" ;;
  image) [[ "$2" == "rm" ]] ;;
  *) exit 1 ;;
esac
"#,
    )
    .unwrap();
    fs::set_permissions(&fake_nodigest, fs::Permissions::from_mode(0o700)).unwrap();
    unsafe {
        std::env::set_var("PATH", format!("{}:/usr/bin:/bin", d1.display()));
    }
    let p_all = ImagePipelineParams {
        arch: "amd64",
        recipe: &recipe,
        shadow_repo: images::DEFAULT_SHADOW_REPO,
        runner_temp: tmp.path(),
        actor: "shadow-ci",
        token: "tok",
        phase: "all",
        expected_digest: None,
    };
    let r_inv = images::run_image_pipeline_with_fetcher(&p_all, None, None).unwrap();
    assert_eq!(r_inv["outcome"], json!("failed"));
    assert_eq!(r_inv["reason"], json!("invalid_digest"));
    assert_eq!(r_inv["cleaned"], json!(true));

    // 2. digest_mismatch
    let d2 = tmp.path().join("bin-ok");
    fs::create_dir_all(&d2).unwrap();
    write_fake_docker(&d2, false, false);
    unsafe {
        std::env::set_var("PATH", format!("{}:/usr/bin:/bin", d2.display()));
        std::env::set_var("TEST_LOG", tmp.path().join("calls2.log"));
        std::env::set_var("REMOVED_LOG", tmp.path().join("removed2.log"));
        std::env::set_var("RECIPE_PATH", &recipe);
        std::env::set_var("EXPECTED_TARGET", &target);
    }
    let wrong = format!("sha256:{}", "b".repeat(64));
    let p_mm = ImagePipelineParams {
        expected_digest: Some(&wrong),
        ..p_all
    };
    let r_mm = images::run_image_pipeline_with_fetcher(&p_mm, None, None).unwrap();
    assert_eq!(r_mm["outcome"], json!("failed"));
    assert_eq!(r_mm["reason"], json!("digest_mismatch"));
    assert_eq!(r_mm["cleaned"], json!(true));

    // 3. cleanup_failed propagates on `phase = "all"` when `docker image rm` fails
    let d3 = tmp.path().join("bin-failrm");
    fs::create_dir_all(&d3).unwrap();
    write_fake_docker(&d3, false, true);
    unsafe {
        std::env::set_var("PATH", format!("{}:/usr/bin:/bin", d3.display()));
        std::env::set_var("TEST_LOG", tmp.path().join("calls3.log"));
        std::env::set_var("REMOVED_LOG", tmp.path().join("removed3.log"));
        std::env::set_var("RECIPE_PATH", &recipe);
        std::env::set_var("EXPECTED_TARGET", &target);
    }
    let r_cf = images::run_image_pipeline_with_fetcher(&p_all, None, None).unwrap();
    assert_eq!(r_cf["outcome"], json!("failed"));
    assert_eq!(r_cf["reason"], json!("cleanup_failed"));
    assert_eq!(r_cf["cleaned"], json!(false));

    restore(&saved, &prev_path);
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn qualify_macos_checks_expected_head_and_reports_timeout_as_failed_124() {
    let root = repo_root();
    let bad_head = "0".repeat(40);
    assert!(
        images::qualify_macos(
            root,
            Some(&bad_head),
            None,
            Some(false),
            Duration::from_secs(5),
            None
        )
        .is_err()
    );

    let tmp = tempfile::tempdir().unwrap();
    let probe = tmp.path().join("slow_probe.py");
    fs::write(&probe, "import time\ntime.sleep(10)\n").unwrap();
    let res = images::qualify_macos(
        root,
        None,
        Some(&probe),
        Some(false),
        Duration::from_millis(300),
        None,
    )
    .unwrap();
    assert_eq!(res["outcome"], json!("failed"));
    assert_eq!(res["exit_code"], json!(124));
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
