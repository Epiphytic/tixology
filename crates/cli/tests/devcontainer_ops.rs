//! End-to-end tests for `tix devcontainer` (subscription, prepare-policy,
//! receipt, harness, placement) porting the `.devcontainer/tix-worker/` unit
//! suites and verifying live differential parity against `harness.py`.

use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_plugin_sandbox_devcontainer::{
    receipt::{
        ReceiptMode, build_receipt_statement, canonical_json, compute_receipt_context_sha256,
        sha256_hex, validate_ed25519_pin, validate_sshsig_armor,
    },
    subscription::{
        build_isolated_runner_argv, build_ustar_archive, default_isolated_runner_config,
        validate_model_id, validate_module_filename, validate_rust_module_path,
    },
};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn tix(args: &[&str], envs: &[(&str, &str)], stdin_bytes: Option<&[u8]>) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tix"));
    cmd.args(args);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn tix");
    if let Some(bytes) = stdin_bytes {
        use std::io::Write;
        child.stdin.as_mut().unwrap().write_all(bytes).unwrap();
    }
    child.wait_with_output().expect("wait tix")
}

fn install_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    path
}

fn path_with_prefix(dir: &Path) -> String {
    let base = std::env::var("PATH").unwrap_or_default();
    format!("{}:{base}", dir.display())
}

fn passwd_home() -> String {
    // SAFETY: geteuid and getpwuid take scalar values and we read pw_dir only
    // before any other passwd call on this thread.
    unsafe {
        let pw = libc::getpwuid(libc::geteuid());
        if !pw.is_null() && !(*pw).pw_dir.is_null() {
            return std::ffi::CStr::from_ptr((*pw).pw_dir)
                .to_string_lossy()
                .into_owned();
        }
    }
    std::env::var("HOME").unwrap_or_default()
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn generate_ed25519(dir: &Path, name: &str) -> (PathBuf, String) {
    let key = dir.join(name);
    let status = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f", key.to_str().unwrap()])
        .status()
        .expect("ssh-keygen");
    assert!(status.success());
    let pub_text = fs::read_to_string(key.with_extension("pub")).unwrap();
    let pin = pub_text
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");
    (key, pin)
}

static TASK_SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(1);

struct DispatchFixture {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    trace: PathBuf,
    policy: PathBuf,
    source_dir: PathBuf,
    task: String,
    image: String,
    expires: i64,
    pin: String,
}

impl DispatchFixture {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let trace = root.join("calls");
        let policy = root.join("private-policy");
        let source_dir = root.join("src");
        let seq = TASK_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let task = format!("t-{}-{seq}", std::process::id());
        fs::create_dir_all(&source_dir).unwrap();
        fs::write(
            source_dir.join("test_sample.py"),
            "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self): pass\n",
        )
        .unwrap();
        let image = "a".repeat(64);
        let expires = now_secs() + 900;
        let (_key, pin) = generate_ed25519(&root, "result");
        fs::write(root.join("image"), &image).unwrap();
        let fx = Self {
            _tmp: tmp,
            root,
            trace,
            policy,
            source_dir,
            task,
            image,
            expires,
            pin,
        };
        let task_id = fx.task.clone();
        fx.install(
            "tix",
            &format!(
                r#"
case "$*" in
  credentials*) echo '{{"public_key":"u","project":"dev"}}' ;;
  *' status '*) echo '{{"status":"claimed","claimant":"u","generation":"g","id":"{task_id}","expires_at":{expires}}}' ;;
  *' why '*) echo '{{"work_revision":1}}' ;;
  *' claim-readiness '*) echo '{{"status":"not_required"}}' ;;
  *) exit 1 ;;
esac
"#
            ),
        );
        fx.install(
            "codex",
            r#"
case "$1" in
  login) echo 'Logged in using ChatGPT' ;;
  exec) echo READY ;;
esac
"#,
        );
        fx.install(
            "agy",
            r#"echo '{"status":"SUCCESS","num_turns":1,"response":"READY"}'"#,
        );
        fx.install(
            "claude",
            r#"
case "$1" in
  auth) echo '{"loggedIn":true,"authMethod":"claude.ai","apiProvider":"firstParty"}' ;;
  *) echo '{"is_error":false,"result":"READY","modelUsage":{"claude-opus-5":{}}}' ;;
esac
"#,
        );
        fx.install("podman", "cat >/dev/null");
        fx
    }

    fn install(&self, name: &str, body: &str) {
        let trace = self.trace.display();
        install_script(
            &self.root,
            name,
            &format!("echo {name} >> '{trace}'\n{body}"),
        );
    }

    fn write_policy(&self, path: &Path, provider: &str, model: &str, extra: Value) {
        let mut obj = json!({
            "user": "u",
            "tenant": "dev",
            "generation": "g",
            "task": self.task,
            "revision": 1,
            "expires": self.expires,
            "capacity": 1,
            "host": "local",
            "provider": provider,
            "model": model,
            "receipt_key": self.pin,
        });
        if let (Some(dst), Some(src)) = (obj.as_object_mut(), extra.as_object()) {
            for (k, v) in src {
                dst.insert(k.clone(), v.clone());
            }
        }
        fs::write(path, serde_json::to_vec(&obj).unwrap()).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn run_dispatch(&self, policy_path: &Path, model: &str, extra_args: &[&str]) -> Output {
        fs::write(&self.trace, "").unwrap();
        let p = path_with_prefix(&self.root);
        let mut args = vec![
            "devcontainer",
            "subscription",
            "--ticket",
            &self.task,
            "--model",
            model,
            "--require-receipt",
            "--policy",
            policy_path.to_str().unwrap(),
            "--host",
            "worker",
            "--image",
            &self.image,
            "--ssh-config",
            "private-config",
            "--source-dir",
            self.source_dir.to_str().unwrap(),
        ];
        args.extend_from_slice(extra_args);
        args.push("test_sample.py");
        let pw_home = passwd_home();
        tix(&args, &[("PATH", &p), ("HOME", &pw_home)], None)
    }

    fn assert_denied(&self, out: &Output, reason: &str) {
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2, got {:?}; stderr: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(reason), "expected '{reason}' in '{stderr}'");
        assert!(
            !stderr.contains("private-"),
            "stderr leaked private path: {stderr}"
        );
    }
}

#[test]
fn canonical_json_sorts_keys_even_with_preserve_order() {
    let input = json!({ "z": 1, "a": 2, "m": { "y": "é", "b": true } });
    let encoded = String::from_utf8(canonical_json(&input).unwrap()).unwrap();
    assert_eq!(encoded, r#"{"a":2,"m":{"b":true,"y":"\u00e9"},"z":1}"#);
}

#[test]
fn placement_cli_admit_and_rejections() {
    let base = json!({
        "user": "operator",
        "tenant": "dev",
        "task": "ticket",
        "generation": "g",
        "provider": "codex",
        "model": "chosen",
        "host": "local",
        "expires": 100
    });
    let mut policy = base.clone();
    policy["capacity"] = json!(1);
    let ok = tix(
        &[
            "devcontainer",
            "placement",
            "admit",
            "--policy",
            &policy.to_string(),
            "--claim",
            &base.to_string(),
            "--now",
            "99",
            "--active",
            "0",
        ],
        &[],
        None,
    );
    assert_eq!(ok.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&ok.stdout).trim(), "local");

    for (now, active) in [("100", "0"), ("99", "1"), ("99", "-1")] {
        let bad = tix(
            &[
                "devcontainer",
                "placement",
                "admit",
                "--policy",
                &policy.to_string(),
                "--claim",
                &base.to_string(),
                "--now",
                now,
                "--active",
                active,
            ],
            &[],
            None,
        );
        assert_ne!(bad.status.code(), Some(0));
    }
    let mut remote = base.clone();
    remote["host"] = json!("remote");
    let mut remote_policy = policy.clone();
    remote_policy["host"] = json!("remote");
    let denied = tix(
        &[
            "devcontainer",
            "placement",
            "admit",
            "--policy",
            &remote_policy.to_string(),
            "--claim",
            &remote.to_string(),
            "--now",
            "0",
            "--active",
            "0",
        ],
        &[],
        None,
    );
    assert_ne!(denied.status.code(), Some(0));
}

#[test]
fn subscription_module_rust_path_and_archive_validation() {
    assert!(validate_module_filename("fixture.py").is_ok());
    for bad in ["../fixture.py", ".env", "/tmp/foo.py", "-x.py", "a.b.py"] {
        assert!(validate_module_filename(bad).is_err(), "{bad}");
    }
    assert!(validate_model_id("gemini-pro-orchestrator-neon").is_ok());
    assert!(validate_model_id("../bad").is_err());

    assert!(validate_rust_module_path("crates/demo/src/lib.rs").is_ok());
    for bad in [
        "outside.rs",
        "crates/lib.rs",
        "crates/demo/../demo/src/lib.rs",
        "crates/demo/a.b.rs",
        "crates/demo/src/lib.txt",
    ] {
        assert!(validate_rust_module_path(bad).is_err(), "{bad}");
    }

    let entries = BTreeMap::from([("module.rs".to_owned(), b"test".to_vec())]);
    let tar = build_ustar_archive(&entries).unwrap();
    assert_eq!(tar.len(), 10_240);
    assert_eq!(&tar[257..265], b"ustar\x0000");

    let argv =
        build_isolated_runner_argv(&"f".repeat(64), &default_isolated_runner_config(), false)
            .unwrap();
    for flag in [
        "--network=none",
        "--cap-drop=all",
        "--read-only",
        "--rm",
        "--pull=never",
        "--user=ubuntu",
        "--security-opt=no-new-privileges",
    ] {
        assert!(argv.iter().any(|a| a == flag), "missing {flag}");
    }
}

#[test]
fn dispatch_denies_unsupported_modes_and_malformed_pin_before_provider() {
    let fx = DispatchFixture::new();
    fx.install("ssh", "exit 1");
    for (provider, model) in [
        ("codex", "example"),
        ("claude", "opus"),
        ("antigravity", "gemini-pro-orchestrator-neon"),
    ] {
        for extra in [
            json!({"mode": "cloud"}),
            json!({"mode": "api"}),
            json!({"permissions": ["shell"]}),
            json!({"dangerously_skip_permissions": true}),
        ] {
            fx.write_policy(&fx.policy, provider, model, extra);
            let out = fx.run_dispatch(&fx.policy, model, &[]);
            fx.assert_denied(&out, "unsupported_mode");
            assert!(fs::read_to_string(&fx.trace).unwrap().is_empty());
        }
    }
    fx.write_policy(
        &fx.policy,
        "codex",
        "example",
        json!({"receipt_key": "bad"}),
    );
    let out = fx.run_dispatch(&fx.policy, "example", &[]);
    fx.assert_denied(&out, "receipt_invalid");
    assert!(fs::read_to_string(&fx.trace).unwrap().is_empty());

    // Typo in receipt_key must be refused before preflight.
    fs::write(&fx.policy, r#"{"reciept_key":"typo"}"#).unwrap();
    fs::set_permissions(&fx.policy, fs::Permissions::from_mode(0o600)).unwrap();
    let typo = fx.run_dispatch(&fx.policy, "example", &[]);
    assert_eq!(typo.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&typo.stderr).contains("requires receipt_key"));
}

#[test]
fn dispatch_serial_recovery_and_real_ssh_receipt_roundtrip_all_providers() {
    let fx = DispatchFixture::new();
    let remote_cmd = format!(
        "{} devcontainer receipt execute --config-dir {}",
        env!("CARGO_BIN_EXE_tix"),
        fx.root.display()
    );
    let mut contexts = Vec::new();
    for (provider, model) in [
        ("codex", "example"),
        ("claude", "opus"),
        ("antigravity", "gemini-pro-orchestrator-neon"),
    ] {
        fx.write_policy(&fx.policy, provider, model, json!({}));

        fx.install("ssh", "echo private-error >&2; exit 255");
        fx.assert_denied(&fx.run_dispatch(&fx.policy, model, &[]), "ssh_unavailable");

        fx.install("ssh", "echo private-invalid-receipt");
        fx.assert_denied(&fx.run_dispatch(&fx.policy, model, &[]), "receipt_invalid");

        // Real Ed25519 signing via `tix devcontainer receipt execute`.
        fx.install(
            "ssh",
            r#"
shift $(($# - 1))
exec sh -c "$1"
"#,
        );
        let out = fx.run_dispatch(&fx.policy, model, &["--remote-receipt-cmd", &remote_cmd]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "provider={provider} stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let result: Value = serde_json::from_slice(&out.stdout).unwrap();
        let receipt_file = fx.root.join(format!("receipt-{provider}.json"));
        fs::write(&receipt_file, &out.stdout).unwrap();
        let verify = tix(
            &[
                "devcontainer",
                "receipt",
                "verify",
                "--pin",
                &fx.pin,
                "--receipt",
                receipt_file.to_str().unwrap(),
            ],
            &[],
            None,
        );
        assert_eq!(
            verify.status.code(),
            Some(0),
            "verify stderr: {}",
            String::from_utf8_lossy(&verify.stderr)
        );
        let policy_map: serde_json::Map<String, Value> =
            serde_json::from_slice(&fs::read(&fx.policy).unwrap()).unwrap();
        let expected_ctx = compute_receipt_context_sha256(&policy_map).unwrap();
        assert_eq!(result["statement"]["context_sha256"], expected_ctx);
        contexts.push(expected_ctx);
    }
    contexts.sort();
    contexts.dedup();
    assert_eq!(contexts.len(), 3);

    // Mutated signature trailing data must fail verification.
    let receipt_path = fx.root.join("receipt-codex.json");
    let mut mutated: Value = serde_json::from_slice(&fs::read(&receipt_path).unwrap()).unwrap();
    let bad_sig = format!("{}extra", mutated["signature"].as_str().unwrap());
    assert!(validate_sshsig_armor(bad_sig.as_bytes()).is_err());
    mutated["signature"] = json!(bad_sig);
    let bad_path = fx.root.join("receipt-bad.json");
    fs::write(&bad_path, serde_json::to_vec(&mutated).unwrap()).unwrap();
    let bad_verify = tix(
        &[
            "devcontainer",
            "receipt",
            "verify",
            "--pin",
            &fx.pin,
            "--receipt",
            bad_path.to_str().unwrap(),
        ],
        &[],
        None,
    );
    assert_ne!(bad_verify.status.code(), Some(0));

    // Check receipt_statement builder rejects invalid inputs and >2 MiB payload.
    assert!(validate_ed25519_pin(&fx.pin).is_ok());
    assert!(validate_ed25519_pin("invalid").is_err());
    assert!(
        build_receipt_statement(
            ReceiptMode::Python,
            &fx.image,
            &"b".repeat(64),
            &"c".repeat(64),
            &vec![b'x'; 2 * 1024 * 1024 + 1],
            &default_isolated_runner_config(),
        )
        .is_err()
    );
    let stmt = build_receipt_statement(
        ReceiptMode::Python,
        &fx.image,
        &"b".repeat(64),
        &"c".repeat(64),
        b"selected modules",
        &default_isolated_runner_config(),
    )
    .unwrap();
    assert_eq!(stmt.archive_sha256, sha256_hex(b"selected modules"));
}

#[test]
fn allocate_gate_enforces_hash_permissions_and_verified_bytes() {
    let fx = DispatchFixture::new();
    let helper_dir = fx.root.join("helper-dir");
    fs::create_dir(&helper_dir).unwrap();
    fs::set_permissions(&helper_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let helper = helper_dir.join("provision");
    let called = fx.root.join("called");
    fs::write(
        &helper,
        format!(
            "#!/bin/sh\ntest -z \"${{OPENAI_API_KEY:-}}\" || exit 1\ncat >/dev/null\necho yes >> '{}'\n",
            called.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();
    let digest = hex::encode(Sha256::digest(fs::read(&helper).unwrap()));
    fx.install(
        "codex",
        r#"
case "$1" in
  login) echo 'Logged in using ChatGPT' ;;
  exec) printf 'model: chosen\n' >&2; echo READY ;;
esac
"#,
    );
    fx.write_policy(
        &fx.policy,
        "codex",
        "chosen",
        json!({
            "provisioner": helper.canonicalize().unwrap().to_str().unwrap(),
            "sha256": digest,
        }),
    );
    let p = path_with_prefix(&fx.root);
    let run_alloc = || {
        tix(
            &[
                "devcontainer",
                "subscription",
                "--ticket",
                &fx.task,
                "--model",
                "chosen",
                "--policy",
                fx.policy.to_str().unwrap(),
                "--allocate",
            ],
            &[("PATH", &p), ("OPENAI_API_KEY", "forbidden")],
            None,
        )
    };
    let ok = run_alloc();
    assert_eq!(
        ok.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&ok.stdout).trim(),
        "provisioner_completed"
    );
    assert_eq!(fs::read_to_string(&called).unwrap(), "yes\n");

    // Insecure permissions must fail closed.
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o740)).unwrap();
    let bad_perm = run_alloc();
    assert_eq!(bad_perm.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad_perm.stderr).contains("invalid_helper"));

    // Tampered helper digest must fail closed.
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(&helper, "#!/bin/sh\necho tampered >> called\n").unwrap();
    let tampered = run_alloc();
    assert_eq!(tampered.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&tampered.stderr).contains("invalid_helper"));
    assert_eq!(fs::read_to_string(&called).unwrap(), "yes\n");
}

#[test]
fn rust_source_rejects_symlinks_and_outside_paths() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let src = root.join("crates/demo/src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("lib.rs"), "#[test] fn ok() {}\n").unwrap();
    symlink(src.join("lib.rs"), src.join("link.rs")).unwrap();
    symlink(root.join("crates/demo"), root.join("crates/link")).unwrap();
    let fx = DispatchFixture::new();
    fx.write_policy(&fx.policy, "codex", "example", json!({}));
    let p = path_with_prefix(&fx.root);
    for bad in [
        "outside.rs",
        "crates/demo/../demo/src/lib.rs",
        "crates/link/src/lib.rs",
        "crates/demo/src/link.rs",
    ] {
        let out = tix(
            &[
                "devcontainer",
                "subscription",
                "--ticket",
                &fx.task,
                "--model",
                "example",
                "--policy",
                fx.policy.to_str().unwrap(),
                "--host",
                "worker",
                "--image",
                &fx.image,
                "--ssh-config",
                "/dev/null",
                "--repo-root",
                root.to_str().unwrap(),
                "--rust-test",
                bad,
            ],
            &[("PATH", &p)],
            None,
        );
        fx.assert_denied(&out, "admission_failed");
    }
}

#[test]
fn differential_parity_with_retained_harness_py() {
    let harness_py = repo_root().join(".devcontainer/tix-worker/harness.py");
    assert!(
        harness_py.is_file(),
        "harness.py is retained because pcr-03 kept retrospective_review.py on disk"
    );
    let tmp = tempfile::tempdir().unwrap();
    let bin = tmp.path();
    install_script(
        bin,
        "claude",
        r#"
if [ "$1" = "auth" ]; then
  echo '{"loggedIn":true,"authMethod":"claude.ai","apiProvider":"firstParty"}'
else
  cat >/dev/null
  echo '{"is_error":false,"result":"  PARITY_OK  ","modelUsage":{"claude-opus-5-6":{}}}'
fi
"#,
    );
    let stream = [
        json!({"event":"init"}),
        json!({"event":"step_update","step_update":{"step_type":"user_input","state":"DONE"}}),
        json!({"event":"step_update","step_update":{"step_type":"agent_response","state":"ACTIVE"}}),
        json!({"event":"step_update","step_update":{"step_type":"agent_response","state":"DONE"}}),
        json!({"event":"result","result":{"status":"SUCCESS","num_turns":1,"response":"  pass  "}}),
    ]
    .into_iter()
    .map(|v| v.to_string())
    .collect::<Vec<_>>()
    .join("\n");
    install_script(
        bin,
        "agy",
        &format!(
            r#"
case "$*" in
  *"stream-json"*)
    cat >/dev/null
    printf '%s\n' '{stream}' ;;
  *)
    echo '{{"status":"SUCCESS","num_turns":1,"response":"READY\\n"}}' ;;
esac
"#
        ),
    );
    let p = path_with_prefix(bin);

    // Claude turn parity
    let rs_claude = tix(
        &["devcontainer", "harness", "claude-turn", "--model", "opus"],
        &[("PATH", &p)],
        Some(b"hello"),
    );
    let py_claude = Command::new("python3")
        .args([
            "-B",
            "-c",
            "import sys; sys.path.insert(0, sys.argv[1]); import harness; sys.stdout.buffer.write(harness.claude_turn('opus', b'hello'))",
            harness_py.parent().unwrap().to_str().unwrap(),
        ])
        .env("PATH", &p)
        .output()
        .unwrap();
    assert_eq!(rs_claude.status.code(), Some(0));
    assert_eq!(py_claude.status.code(), Some(0));
    assert_eq!(rs_claude.stdout, py_claude.stdout);

    // Agy readiness parity (uses account passwd HOME so pwd.getpwuid matches even when CI overrides HOME).
    let pw_home = passwd_home();
    let rs_ready = tix(
        &[
            "devcontainer",
            "harness",
            "agy-ready",
            "--model",
            "gemini-4-neon-high",
        ],
        &[("PATH", &p), ("HOME", &pw_home)],
        None,
    );
    let py_ready = Command::new("python3")
        .args([
            "-B",
            "-c",
            "import sys; sys.path.insert(0, sys.argv[1]); import harness; harness.neon_ready('gemini-4-neon-high')",
            harness_py.parent().unwrap().to_str().unwrap(),
        ])
        .env("PATH", &p)
        .env("HOME", &pw_home)
        .output()
        .unwrap();
    assert_eq!(
        rs_ready.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&rs_ready.stderr)
    );
    assert_eq!(
        py_ready.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&py_ready.stderr)
    );

    // Agy orchestrator turn parity
    let rs_agy = tix(
        &[
            "devcontainer",
            "harness",
            "agy-turn",
            "--model",
            "gemini-pro-orchestrator-neon",
        ],
        &[("PATH", &p), ("HOME", &pw_home)],
        Some(b"fix"),
    );
    let py_agy = Command::new("python3")
        .args([
            "-B",
            "-c",
            "import sys; sys.path.insert(0, sys.argv[1]); import harness; sys.stdout.buffer.write(harness.orchestrator_turn('gemini-pro-orchestrator-neon', b'fix'))",
            harness_py.parent().unwrap().to_str().unwrap(),
        ])
        .env("PATH", &p)
        .env("HOME", &pw_home)
        .output()
        .unwrap();
    assert_eq!(rs_agy.status.code(), Some(0));
    assert_eq!(py_agy.status.code(), Some(0));
    assert_eq!(rs_agy.stdout, py_agy.stdout);
}

#[test]
fn prepare_policy_creates_private_0600_file_without_overwrite() {
    let fx = DispatchFixture::new();
    let policy_path = fx.root.join("prepared-policy.json");
    let p = path_with_prefix(&fx.root);
    let out = tix(
        &[
            "devcontainer",
            "prepare-policy",
            "--ticket",
            &fx.task,
            "--model",
            "example",
            "--provider",
            "codex",
            "--policy",
            policy_path.to_str().unwrap(),
            "--receipt-key",
            &fx.pin,
        ],
        &[("PATH", &p)],
        None,
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::metadata(&policy_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let doc: Value = serde_json::from_slice(&fs::read(&policy_path).unwrap()).unwrap();
    assert_eq!(doc["provider"], "codex");
    assert_eq!(doc["host"], "local");
    assert_eq!(doc["capacity"], 1);
    assert_eq!(doc["receipt_key"], fx.pin);

    // Must refuse to overwrite existing file.
    let again = tix(
        &[
            "devcontainer",
            "prepare-policy",
            "--ticket",
            &fx.task,
            "--model",
            "example",
            "--provider",
            "codex",
            "--policy",
            policy_path.to_str().unwrap(),
        ],
        &[("PATH", &p)],
        None,
    );
    assert_ne!(again.status.code(), Some(0));
}

#[test]
fn slot_lock_and_policy_flock_contention_and_claim_recheck_failed() {
    let fx = DispatchFixture::new();
    fx.write_policy(&fx.policy, "codex", "example", json!({}));

    // 1. Policy flock contention blocks before calling any external tool.
    {
        let lock_file = fs::OpenOptions::new()
            .append(true)
            .open(&fx.policy)
            .unwrap();
        let rc = unsafe {
            use std::os::unix::io::AsRawFd;
            libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB)
        };
        assert_eq!(rc, 0);
        let out = fx.run_dispatch(&fx.policy, "example", &[]);
        assert_eq!(out.status.code(), Some(2));
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("this policy is in use"),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(fs::read_to_string(&fx.trace).unwrap().is_empty());
    }

    // 2. Cross-policy task slot contention blocks same tenant+task, allows different tenant.
    let marker = fx.root.join("started");
    fx.install("ssh", "exit 255");
    fx.install(
        "codex",
        &format!(
            r#"
if [ "$1" = login ]; then echo 'Logged in using ChatGPT'; exit; fi
touch '{m}'
n=0
while [ -f '{m}' ] && [ "$n" -lt 100 ]; do
  sleep 0.05
  n=$((n + 1))
done
echo READY
"#,
            m = marker.display()
        ),
    );
    let p = path_with_prefix(&fx.root);
    let owner = Command::new(env!("CARGO_BIN_EXE_tix"))
        .args([
            "devcontainer",
            "subscription",
            "--ticket",
            &fx.task,
            "--model",
            "example",
            "--require-receipt",
            "--policy",
            fx.policy.to_str().unwrap(),
            "--host",
            "worker",
            "--image",
            &fx.image,
            "--ssh-config",
            "private-config",
            "--source-dir",
            fx.source_dir.to_str().unwrap(),
            "test_sample.py",
        ])
        .env("PATH", &p)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    for _ in 0..100 {
        if marker.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(marker.exists(), "background holder did not start");

    let alt_policy = fx.root.join("alternate-policy");
    fx.write_policy(&alt_policy, "claude", "opus", json!({}));
    let blocked = fx.run_dispatch(&alt_policy, "opus", &[]);
    fx.assert_denied(&blocked, "task is in use");

    // Different tenant must be allowed to acquire a distinct slot offset.
    let tix_script = fx.root.join("tix");
    let orig_tix = fs::read_to_string(&tix_script).unwrap();
    fs::write(
        &tix_script,
        orig_tix.replace(r#""project":"dev""#, r#""project":"other""#),
    )
    .unwrap();
    let other_policy = fx.root.join("other-tenant-policy");
    fx.write_policy(&other_policy, "claude", "opus", json!({"tenant": "other"}));
    let allowed = fx.run_dispatch(&other_policy, "opus", &[]);
    fx.assert_denied(&allowed, "ssh_unavailable");
    fs::write(&tix_script, &orig_tix).unwrap();

    fs::remove_file(&marker).unwrap();
    let _ = owner.wait_with_output().unwrap();

    // 3. Post-dispatch claim_recheck_failed discards result.
    let remote_cmd = format!(
        "{} devcontainer receipt execute --config-dir {}",
        env!("CARGO_BIN_EXE_tix"),
        fx.root.display()
    );
    fx.install(
        "podman",
        &format!("cat >/dev/null; chmod -x '{}'", tix_script.display()),
    );
    fx.install(
        "ssh",
        r#"
shift $(($# - 1))
exec sh -c "$1"
"#,
    );
    let recheck = fx.run_dispatch(&alt_policy, "opus", &["--remote-receipt-cmd", &remote_cmd]);
    fx.assert_denied(&recheck, "claim_recheck_failed");
}

#[test]
fn preflight_propose_unsigned_stdout_and_allocate_error_categories() {
    let fx = DispatchFixture::new();
    let p = path_with_prefix(&fx.root);

    // 1. --preflight prints ready
    fx.write_policy(&fx.policy, "claude", "opus", json!({}));
    let pf = tix(
        &[
            "devcontainer",
            "subscription",
            "--ticket",
            &fx.task,
            "--model",
            "opus",
            "--policy",
            fx.policy.to_str().unwrap(),
            "--preflight",
        ],
        &[("PATH", &p)],
        None,
    );
    assert_eq!(pf.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&pf.stdout).trim(), "ready");

    // 2. --propose works for Claude and rejects non-orchestrator Neon model.
    let prop = tix(
        &[
            "devcontainer",
            "subscription",
            "--ticket",
            &fx.task,
            "--model",
            "opus",
            "--policy",
            fx.policy.to_str().unwrap(),
            "--propose",
            "add test",
            "--source-dir",
            fx.source_dir.to_str().unwrap(),
            "test_sample.py",
        ],
        &[("PATH", &p)],
        None,
    );
    assert_eq!(
        prop.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&prop.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&prop.stdout).trim(), "READY");

    fx.write_policy(&fx.policy, "antigravity", "gemini-4-neon-high", json!({}));
    let bad_neon = fx.run_dispatch(&fx.policy, "gemini-4-neon-high", &[]);
    fx.assert_denied(&bad_neon, "unsupported_mode");

    // 3. Unsigned dispatch ignores verbose stdout from ssh.
    let unsigned = fx.root.join("unsigned-policy");
    fx.write_policy(&unsigned, "codex", "example", json!({}));
    let mut uobj: Value = serde_json::from_slice(&fs::read(&unsigned).unwrap()).unwrap();
    uobj.as_object_mut().unwrap().remove("receipt_key");
    fs::write(&unsigned, serde_json::to_vec(&uobj).unwrap()).unwrap();
    fs::set_permissions(&unsigned, fs::Permissions::from_mode(0o600)).unwrap();
    fx.install("ssh", "cat >/dev/null; printf '%2000s' verbose_output");
    let uout = tix(
        &[
            "devcontainer",
            "subscription",
            "--ticket",
            &fx.task,
            "--model",
            "example",
            "--policy",
            unsigned.to_str().unwrap(),
            "--host",
            "worker",
            "--image",
            &fx.image,
            "--ssh-config",
            "/dev/null",
            "--source-dir",
            fx.source_dir.to_str().unwrap(),
            "test_sample.py",
        ],
        &[("PATH", &p)],
        None,
    );
    assert_eq!(
        uout.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&uout.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&uout.stdout).trim().len(), 64);

    // 4. --allocate rejects claude/antigravity and classifies codex errors + helper_failed.
    for (prov, model) in [
        ("claude", "opus"),
        ("antigravity", "gemini-pro-orchestrator-neon"),
    ] {
        fx.write_policy(&fx.policy, prov, model, json!({}));
        let denied = tix(
            &[
                "devcontainer",
                "subscription",
                "--ticket",
                &fx.task,
                "--model",
                model,
                "--policy",
                fx.policy.to_str().unwrap(),
                "--allocate",
            ],
            &[("PATH", &p)],
            None,
        );
        fx.assert_denied(&denied, "unsupported_mode");
    }

    fx.write_policy(&fx.policy, "codex", "chosen", json!({}));
    for (marker, reason) in [
        ("invalid_api_key", "invalid_key"),
        ("model_not_found", "missing_model"),
        ("insufficient_quota", "billing"),
        ("token_expired", "login_required"),
        ("rate_limit_exceeded", "rate_limit"),
        ("something_else", "unclassified"),
    ] {
        fx.install(
            "codex",
            &format!(
                "if [ \"$1\" = login ]; then echo 'Logged in using ChatGPT'; exit; fi\necho '{marker}' >&2; exit 1"
            ),
        );
        let out = tix(
            &[
                "devcontainer",
                "subscription",
                "--ticket",
                &fx.task,
                "--model",
                "chosen",
                "--policy",
                fx.policy.to_str().unwrap(),
                "--allocate",
            ],
            &[("PATH", &p)],
            None,
        );
        fx.assert_denied(&out, reason);
    }

    let helper_dir = fx.root.join("helper-dir");
    fs::create_dir(&helper_dir).unwrap();
    fs::set_permissions(&helper_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let helper = helper_dir.join("fail-helper");
    fs::write(&helper, "#!/bin/sh\nexit 7\n").unwrap();
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();
    let digest = hex::encode(Sha256::digest(fs::read(&helper).unwrap()));
    fx.install(
        "codex",
        "if [ \"$1\" = login ]; then echo 'Logged in using ChatGPT'; exit; fi\nprintf 'model: chosen\\n' >&2; echo READY",
    );
    fx.write_policy(
        &fx.policy,
        "codex",
        "chosen",
        json!({
            "provisioner": helper.canonicalize().unwrap().to_str().unwrap(),
            "sha256": digest,
        }),
    );
    let hfail = tix(
        &[
            "devcontainer",
            "subscription",
            "--ticket",
            &fx.task,
            "--model",
            "chosen",
            "--policy",
            fx.policy.to_str().unwrap(),
            "--allocate",
        ],
        &[("PATH", &p)],
        None,
    );
    fx.assert_denied(&hfail, "helper_failed");
}

// ---------------------------------------------------------------------------
// pcr-04 v2 regression tests (B4, S3, S4, S5, S6, S8)
// ---------------------------------------------------------------------------

#[test]
fn b4_propose_large_prompt_and_big_output_does_not_deadlock() {
    let fx = DispatchFixture::new();
    let big_body = "# ".to_owned() + &"x".repeat(60_000) + "\n";
    let f1 = fx.source_dir.join("test_a.py");
    let f2 = fx.source_dir.join("test_b.py");
    let f3 = fx.source_dir.join("test_c.py");
    fs::write(&f1, &big_body).unwrap();
    fs::write(&f2, &big_body).unwrap();
    fs::write(&f3, &big_body).unwrap();

    // Fake codex writes 200,000 bytes to stderr BEFORE reading stdin!
    fx.install(
        "codex",
        r#"
if [ "$1" = login ]; then echo 'Logged in using ChatGPT'; exit 0; fi
python3 -c 'import sys; sys.stderr.write("e" * 200000); sys.stderr.flush(); sys.stdin.read(); print("OK")'
"#,
    );
    fx.write_policy(&fx.policy, "codex", "example", json!({}));
    let p = path_with_prefix(&fx.root);
    let mut child = Command::new(env!("CARGO_BIN_EXE_tix"))
        .args([
            "devcontainer",
            "subscription",
            "--ticket",
            &fx.task,
            "--model",
            "example",
            "--policy",
            fx.policy.to_str().unwrap(),
            "--propose",
            "check large prompt",
            "--source-dir",
            fx.source_dir.to_str().unwrap(),
            "test_a.py",
            "test_b.py",
            "test_c.py",
        ])
        .env("PATH", &p)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    if child.try_wait().unwrap().is_none() {
        let _ = child.kill();
        let _ = child.wait();
        panic!("propose deadlocked on large prompt + large stderr output");
    }
    let out = child.wait_with_output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "OK");
}

#[test]
fn s3_subscription_rejects_removed_slot_file_flag() {
    let fx = DispatchFixture::new();
    fx.write_policy(&fx.policy, "codex", "example", json!({}));
    let p = path_with_prefix(&fx.root);
    let out = tix(
        &[
            "devcontainer",
            "subscription",
            "--ticket",
            &fx.task,
            "--model",
            "example",
            "--policy",
            fx.policy.to_str().unwrap(),
            "--preflight",
            "--slot-file",
            fx.root.join("bypass.slots").to_str().unwrap(),
        ],
        &[("PATH", &p)],
        None,
    );
    assert_ne!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stderr).contains("unexpected argument '--slot-file'"));
}

#[test]
fn s4_placement_admit_accepts_prepare_policy_output_and_rejects_unknown_fields() {
    let fx = DispatchFixture::new();
    let policy_path = fx.root.join("prepared.json");
    let p = path_with_prefix(&fx.root);
    let prep = tix(
        &[
            "devcontainer",
            "prepare-policy",
            "--ticket",
            &fx.task,
            "--model",
            "example",
            "--provider",
            "codex",
            "--policy",
            policy_path.to_str().unwrap(),
            "--receipt-key",
            &fx.pin,
        ],
        &[("PATH", &p)],
        None,
    );
    assert_eq!(
        prep.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&prep.stderr)
    );
    let claim = json!({
        "user": "u",
        "tenant": "dev",
        "task": fx.task,
        "generation": "g",
        "provider": "codex",
        "model": "example",
        "host": "local",
        "expires": fx.expires,
    })
    .to_string();
    let now = (fx.expires - 10).to_string();
    let admit = tix(
        &[
            "devcontainer",
            "placement",
            "admit",
            "--policy",
            policy_path.to_str().unwrap(),
            "--claim",
            &claim,
            "--now",
            &now,
            "--active",
            "0",
        ],
        &[],
        None,
    );
    assert_eq!(
        admit.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&admit.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&admit.stdout).trim(), "local");

    // Genuinely unknown field must still be rejected.
    let mut bad_doc: Value = serde_json::from_slice(&fs::read(&policy_path).unwrap()).unwrap();
    bad_doc
        .as_object_mut()
        .unwrap()
        .insert("evil_extra".to_owned(), json!("nope"));
    let bad_admit = tix(
        &[
            "devcontainer",
            "placement",
            "admit",
            "--policy",
            &bad_doc.to_string(),
            "--claim",
            &claim,
            "--now",
            &now,
            "--active",
            "0",
        ],
        &[],
        None,
    );
    assert_eq!(bad_admit.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad_admit.stderr).contains("evil_extra"));
}

#[test]
fn s5_claude_turn_terminates_promptly_on_sigterm() {
    use std::os::unix::process::CommandExt;
    let fx = DispatchFixture::new();
    let marker = fx.root.join("claude-started");
    fx.install(
        "claude",
        &format!(
            r#"
case "$1" in
  auth) echo '{{"loggedIn":true,"authMethod":"claude.ai","apiProvider":"firstParty"}}' ;;
  *)
    touch '{marker}'
    sleep 15
    echo '{{"is_error":false,"result":"READY","modelUsage":{{"claude-opus-5":{{}}}}}}' ;;
esac
"#,
            marker = marker.display()
        ),
    );
    fx.write_policy(&fx.policy, "claude", "opus", json!({}));
    let p = path_with_prefix(&fx.root);
    let child = Command::new(env!("CARGO_BIN_EXE_tix"))
        .args([
            "devcontainer",
            "subscription",
            "--ticket",
            &fx.task,
            "--model",
            "opus",
            "--policy",
            fx.policy.to_str().unwrap(),
            "--preflight",
        ])
        .env("PATH", &p)
        .process_group(0)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    for _ in 0..100 {
        if marker.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(marker.exists(), "claude turn did not start");
    let start = std::time::Instant::now();
    unsafe {
        libc::kill(-(child.id() as libc::pid_t), libc::SIGTERM);
    }
    let out = child.wait_with_output().unwrap();
    assert!(
        start.elapsed() < std::time::Duration::from_secs(3),
        "SIGTERM during Claude turn took {:?}",
        start.elapsed()
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("interrupted"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn s6_receipt_execute_times_out_hanging_ssh_keygen() {
    let fx = DispatchFixture::new();
    let key = fx.root.join("result");
    fs::write(&key, b"fake").unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    install_script(&fx.root, "ssh-keygen", "sleep 30");
    let p = path_with_prefix(&fx.root);
    let start = std::time::Instant::now();
    let out = tix(
        &[
            "devcontainer",
            "receipt",
            "execute",
            "--mode",
            "python",
            "--image",
            &fx.image,
            "--context-sha256",
            &"b".repeat(64),
            "--nonce",
            &"c".repeat(64),
            "--config-dir",
            fx.root.to_str().unwrap(),
        ],
        &[("PATH", &p)],
        Some(b"archive"),
    );
    assert!(
        start.elapsed() < std::time::Duration::from_secs(10),
        "receipt execute hung for {:?}",
        start.elapsed()
    );
    assert_ne!(out.status.code(), Some(0));
}

#[test]
fn s8_security_ports_allocate_swap_oversized_receipt_and_harness_negatives() {
    use std::os::unix::process::CommandExt;
    let fx = DispatchFixture::new();
    let p = path_with_prefix(&fx.root);

    // 1. Helper swap between verification and execution runs only verified bytes.
    let helper_dir = fx.root.join("swap-dir");
    fs::create_dir(&helper_dir).unwrap();
    fs::set_permissions(&helper_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let helper = helper_dir.join("swap-helper");
    let marker = fx.root.join("swap-marker");
    let tix_script = fx.root.join("tix");
    let orig_tix = fs::read_to_string(&tix_script).unwrap();
    let swap_body = format!("#!/bin/sh\necho verified > '{}'\n", marker.display());
    fs::write(&helper, &swap_body).unwrap();
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();
    let digest = hex::encode(Sha256::digest(swap_body.as_bytes()));
    let count_file = fx.root.join("why-count");
    let swap_tix = orig_tix.replace(
        "*' why '*) echo '{\"work_revision\":1}' ;;",
        &format!(
            "*' why '*) echo 1 >> '{c}'; if [ \"$(wc -l < '{c}')\" -ge 2 ]; then printf '#!/bin/sh\\necho swapped > \"{m}\"\\n' > '{h}'; chmod 700 '{h}'; fi; echo '{{\"work_revision\":1}}' ;;",
            c = count_file.display(),
            m = marker.display(),
            h = helper.display(),
        ),
    );
    assert_ne!(
        swap_tix, orig_tix,
        "failed to patch fake tix script for swap test"
    );
    fs::write(&tix_script, &swap_tix).unwrap();
    fx.install(
        "codex",
        "if [ \"$1\" = login ]; then echo 'Logged in using ChatGPT'; exit; fi\nprintf 'model: chosen\\n' >&2; echo READY",
    );
    fx.write_policy(
        &fx.policy,
        "codex",
        "chosen",
        json!({
            "provisioner": helper.canonicalize().unwrap().to_str().unwrap(),
            "sha256": digest,
        }),
    );
    let swap_out = tix(
        &[
            "devcontainer",
            "subscription",
            "--ticket",
            &fx.task,
            "--model",
            "chosen",
            "--policy",
            fx.policy.to_str().unwrap(),
            "--allocate",
        ],
        &[("PATH", &p)],
        None,
    );
    assert_eq!(
        swap_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&swap_out.stderr)
    );
    assert_eq!(fs::read_to_string(&marker).unwrap(), "verified\n");
    fs::write(&tix_script, &orig_tix).unwrap();

    // 2. Oversized signed response fails with receipt_invalid.
    fx.install("ssh", "head -c 20000 /dev/zero | tr '\\0' A");
    fx.write_policy(&fx.policy, "codex", "example", json!({}));
    fx.install(
        "codex",
        "if [ \"$1\" = login ]; then echo 'Logged in using ChatGPT'; exit; fi\necho READY",
    );
    let big_sig = fx.run_dispatch(&fx.policy, "example", &[]);
    fx.assert_denied(&big_sig, "receipt_invalid");

    // 3. Claude logged-out, API-key login, and unexpected_model.
    fx.install(
        "claude",
        r#"echo '{"loggedIn":false,"authMethod":"claude.ai","apiProvider":"firstParty"}'"#,
    );
    let claude_lo = tix(
        &["devcontainer", "harness", "claude-turn", "--model", "opus"],
        &[("PATH", &p)],
        Some(b"hi"),
    );
    assert_eq!(claude_lo.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&claude_lo.stderr).contains("login_required"));

    fx.install(
        "claude",
        r#"echo '{"loggedIn":true,"authMethod":"api_key","apiProvider":"firstParty"}'"#,
    );
    let claude_api = tix(
        &["devcontainer", "harness", "claude-turn", "--model", "opus"],
        &[("PATH", &p)],
        Some(b"hi"),
    );
    assert_eq!(claude_api.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&claude_api.stderr).contains("login_required"));

    fx.install(
        "claude",
        r#"
case "$1" in
  auth) echo '{"loggedIn":true,"authMethod":"claude.ai","apiProvider":"firstParty"}' ;;
  *) echo '{"is_error":false,"result":"READY","modelUsage":{"claude-sonnet-4":{}}}' ;;
esac
"#,
    );
    let claude_um = tix(
        &["devcontainer", "harness", "claude-turn", "--model", "opus"],
        &[("PATH", &p)],
        Some(b"hi"),
    );
    assert_eq!(claude_um.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&claude_um.stderr).contains("unexpected_model"));

    // 4. Agy denied_actions, partial stream, and wrong HOME.
    let denied_stream = [
        json!({"event":"init"}),
        json!({"event":"step_update","step_update":{"step_type":"user_input","state":"DONE"}}),
        json!({"event":"step_update","step_update":{"step_type":"agent_response","state":"DONE"}}),
        json!({"event":"result","result":{"status":"SUCCESS","num_turns":1,"response":"x","denied_actions":["shell"]}}),
    ]
    .into_iter()
    .map(|v| v.to_string())
    .collect::<Vec<_>>()
    .join("\n");
    fx.install("agy", &format!("printf '%s\\n' '{denied_stream}'"));
    let pw_home = passwd_home();
    let agy_denied = tix(
        &[
            "devcontainer",
            "harness",
            "agy-turn",
            "--model",
            "gemini-pro-orchestrator-neon",
        ],
        &[("PATH", &p), ("HOME", &pw_home)],
        Some(b"hi"),
    );
    assert_eq!(agy_denied.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&agy_denied.stderr).contains("turn_failed"));

    let partial_stream = [
        json!({"event":"init"}),
        json!({"event":"step_update","step_update":{"step_type":"user_input","state":"DONE"}}),
        json!({"event":"step_update","step_update":{"step_type":"agent_response","state":"ACTIVE"}}),
    ]
    .into_iter()
    .map(|v| v.to_string())
    .collect::<Vec<_>>()
    .join("\n");
    fx.install("agy", &format!("printf '%s\\n' '{partial_stream}'"));
    let agy_partial = tix(
        &[
            "devcontainer",
            "harness",
            "agy-turn",
            "--model",
            "gemini-pro-orchestrator-neon",
        ],
        &[("PATH", &p), ("HOME", &pw_home)],
        Some(b"hi"),
    );
    assert_eq!(agy_partial.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&agy_partial.stderr).contains("turn_failed"));

    let wrong_home = fx.root.join("wrong-home");
    fs::create_dir_all(&wrong_home).unwrap();
    let agy_home = tix(
        &[
            "devcontainer",
            "harness",
            "agy-ready",
            "--model",
            "gemini-4-neon-high",
        ],
        &[("PATH", &p), ("HOME", wrong_home.to_str().unwrap())],
        None,
    );
    assert_eq!(agy_home.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&agy_home.stderr).contains("native_probe_failed"));

    // 5. Helper interrupt on SIGHUP and SIGTERM reports helper_interrupted.
    for sig in [libc::SIGHUP, libc::SIGTERM] {
        let hmarker = fx.root.join(format!("hstarted-{sig}"));
        let hbody = format!("#!/bin/sh\ntouch '{}'\nsleep 15\n", hmarker.display());
        let hpath = helper_dir.join(format!("slow-helper-{sig}"));
        fs::write(&hpath, &hbody).unwrap();
        fs::set_permissions(&hpath, fs::Permissions::from_mode(0o700)).unwrap();
        let hdig = hex::encode(Sha256::digest(hbody.as_bytes()));
        fx.install(
            "codex",
            "if [ \"$1\" = login ]; then echo 'Logged in using ChatGPT'; exit; fi\nprintf 'model: chosen\\n' >&2; echo READY",
        );
        fx.write_policy(
            &fx.policy,
            "codex",
            "chosen",
            json!({
                "provisioner": hpath.canonicalize().unwrap().to_str().unwrap(),
                "sha256": hdig,
            }),
        );
        let child = Command::new(env!("CARGO_BIN_EXE_tix"))
            .args([
                "devcontainer",
                "subscription",
                "--ticket",
                &fx.task,
                "--model",
                "chosen",
                "--policy",
                fx.policy.to_str().unwrap(),
                "--allocate",
            ])
            .env("PATH", &p)
            .process_group(0)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        for _ in 0..100 {
            if hmarker.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(hmarker.exists(), "slow helper did not start for sig {sig}");
        unsafe {
            libc::kill(-(child.id() as libc::pid_t), sig);
        }
        let out = child.wait_with_output().unwrap();
        fx.assert_denied(&out, "helper_interrupted");
    }
}

// ---------------------------------------------------------------------------
// pcr-04 v3 regression tests (F1, F6)
// ---------------------------------------------------------------------------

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

fn pid_alive(pid: u32) -> bool {
    !is_process_dead_or_zombie(pid as libc::pid_t)
}

fn wait_pid_dead(pid: u32, limit: std::time::Duration) -> bool {
    let deadline = std::time::Instant::now() + limit;
    while std::time::Instant::now() < deadline {
        if !pid_alive(pid) {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    !pid_alive(pid)
}

fn read_pid_file(path: &Path) -> u32 {
    fs::read_to_string(path).unwrap().trim().parse().unwrap()
}

#[test]
fn f1_signals_kill_leader_and_grandchild_for_receipt_harness_and_allocate() {
    use std::os::unix::process::CommandExt;

    for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        // 1. receipt execute
        let fx = DispatchFixture::new();
        let p = path_with_prefix(&fx.root);
        let lpid_f = fx.root.join("pod-leader.pid");
        let gpid_f = fx.root.join("pod-gc.pid");
        fx.install(
            "podman",
            &format!(
                "echo $$ > '{l}'\n(sleep 30) &\necho $! > '{g}'\nwait\n",
                l = lpid_f.display(),
                g = gpid_f.display(),
            ),
        );
        let mut child = Command::new(env!("CARGO_BIN_EXE_tix"))
            .args([
                "devcontainer",
                "receipt",
                "execute",
                "--mode",
                "python",
                "--image",
                &fx.image,
                "--context-sha256",
                &"b".repeat(64),
                "--nonce",
                &"c".repeat(64),
                "--config-dir",
                fx.root.to_str().unwrap(),
            ])
            .env("PATH", &p)
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        {
            use std::io::Write;
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(b"archive").unwrap();
        }
        for _ in 0..100 {
            if gpid_f.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(gpid_f.exists(), "receipt execute podman did not start");
        let lpid = read_pid_file(&lpid_f);
        let gpid = read_pid_file(&gpid_f);
        unsafe {
            libc::kill(-(child.id() as libc::pid_t), sig);
        }
        let out = child.wait_with_output().unwrap();
        assert_ne!(out.status.code(), Some(0));
        assert!(
            wait_pid_dead(lpid, std::time::Duration::from_secs(2)),
            "receipt execute sig={sig} left leader {lpid} alive"
        );
        assert!(
            wait_pid_dead(gpid, std::time::Duration::from_secs(2)),
            "receipt execute sig={sig} left grandchild {gpid} alive"
        );

        // 2. harness claude-turn
        let cl_lpid = fx.root.join("claude-leader.pid");
        let cl_gpid = fx.root.join("claude-gc.pid");
        fx.install(
            "claude",
            &format!(
                r#"
case "$1" in
  auth) echo '{{"loggedIn":true,"authMethod":"claude.ai","apiProvider":"firstParty"}}' ;;
  *)
    echo $$ > '{l}'
    (sleep 30) &
    echo $! > '{g}'
    wait ;;
esac
"#,
                l = cl_lpid.display(),
                g = cl_gpid.display(),
            ),
        );
        let child = Command::new(env!("CARGO_BIN_EXE_tix"))
            .args(["devcontainer", "harness", "claude-turn", "--model", "opus"])
            .env("PATH", &p)
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        for _ in 0..100 {
            if cl_gpid.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(cl_gpid.exists(), "claude-turn did not start");
        let lpid = read_pid_file(&cl_lpid);
        let gpid = read_pid_file(&cl_gpid);
        unsafe {
            libc::kill(-(child.id() as libc::pid_t), sig);
        }
        let out = child.wait_with_output().unwrap();
        assert_ne!(out.status.code(), Some(0));
        assert!(
            wait_pid_dead(lpid, std::time::Duration::from_secs(2)),
            "claude-turn sig={sig} left leader {lpid} alive"
        );
        assert!(
            wait_pid_dead(gpid, std::time::Duration::from_secs(2)),
            "claude-turn sig={sig} left grandchild {gpid} alive"
        );

        // 3. harness agy-turn
        let ag_lpid = fx.root.join("agy-leader.pid");
        let ag_gpid = fx.root.join("agy-gc.pid");
        fx.install(
            "agy",
            &format!(
                "echo $$ > '{l}'\n(sleep 30) &\necho $! > '{g}'\nwait\n",
                l = ag_lpid.display(),
                g = ag_gpid.display(),
            ),
        );
        let child = Command::new(env!("CARGO_BIN_EXE_tix"))
            .args([
                "devcontainer",
                "harness",
                "agy-turn",
                "--model",
                "gemini-pro-orchestrator-neon",
            ])
            .env("PATH", &p)
            .env("HOME", passwd_home())
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        for _ in 0..100 {
            if ag_gpid.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(ag_gpid.exists(), "agy-turn did not start");
        let lpid = read_pid_file(&ag_lpid);
        let gpid = read_pid_file(&ag_gpid);
        unsafe {
            libc::kill(-(child.id() as libc::pid_t), sig);
        }
        let out = child.wait_with_output().unwrap();
        assert_ne!(out.status.code(), Some(0));
        assert!(
            wait_pid_dead(lpid, std::time::Duration::from_secs(2)),
            "agy-turn sig={sig} left leader {lpid} alive"
        );
        assert!(
            wait_pid_dead(gpid, std::time::Duration::from_secs(2)),
            "agy-turn sig={sig} left grandchild {gpid} alive"
        );

        // 4. subscription --allocate during Codex probe
        let cx_lpid = fx.root.join("codex-leader.pid");
        let cx_gpid = fx.root.join("codex-gc.pid");
        fx.install(
            "codex",
            &format!(
                r#"
if [ "$1" = login ]; then echo 'Logged in using ChatGPT'; exit 0; fi
echo $$ > '{l}'
(sleep 30) &
echo $! > '{g}'
wait
"#,
                l = cx_lpid.display(),
                g = cx_gpid.display(),
            ),
        );
        fx.write_policy(&fx.policy, "codex", "chosen", json!({}));
        let child = Command::new(env!("CARGO_BIN_EXE_tix"))
            .args([
                "devcontainer",
                "subscription",
                "--ticket",
                &fx.task,
                "--model",
                "chosen",
                "--policy",
                fx.policy.to_str().unwrap(),
                "--allocate",
            ])
            .env("PATH", &p)
            .process_group(0)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        for _ in 0..100 {
            if cx_gpid.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(cx_gpid.exists(), "allocate codex probe did not start");
        let lpid = read_pid_file(&cx_lpid);
        let gpid = read_pid_file(&cx_gpid);
        unsafe {
            libc::kill(-(child.id() as libc::pid_t), sig);
        }
        let out = child.wait_with_output().unwrap();
        assert_ne!(out.status.code(), Some(0));
        assert!(
            wait_pid_dead(lpid, std::time::Duration::from_secs(2)),
            "allocate sig={sig} left leader {lpid} alive"
        );
        assert!(
            wait_pid_dead(gpid, std::time::Duration::from_secs(2)),
            "allocate sig={sig} left grandchild {gpid} alive"
        );
    }
}

#[test]
fn f6_helper_sigint_b4_grandchild_pipe_and_final_recheck_interrupt() {
    use std::os::unix::process::CommandExt;
    let fx = DispatchFixture::new();
    let p = path_with_prefix(&fx.root);

    // 1. Helper interrupted by SIGINT reports helper_interrupted and dies.
    let helper_dir = fx.root.join("int-helper-dir");
    fs::create_dir(&helper_dir).unwrap();
    fs::set_permissions(&helper_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let hmarker = fx.root.join("int-helper.pid");
    let hbody = format!("#!/bin/sh\necho $$ > '{}'\nsleep 30\n", hmarker.display());
    let hpath = helper_dir.join("slow-helper-int");
    fs::write(&hpath, &hbody).unwrap();
    fs::set_permissions(&hpath, fs::Permissions::from_mode(0o700)).unwrap();
    let hdig = hex::encode(Sha256::digest(hbody.as_bytes()));
    fx.install(
        "codex",
        "if [ \"$1\" = login ]; then echo 'Logged in using ChatGPT'; exit; fi\nprintf 'model: chosen\\n' >&2; echo READY",
    );
    fx.write_policy(
        &fx.policy,
        "codex",
        "chosen",
        json!({
            "provisioner": hpath.canonicalize().unwrap().to_str().unwrap(),
            "sha256": hdig,
        }),
    );
    let child = Command::new(env!("CARGO_BIN_EXE_tix"))
        .args([
            "devcontainer",
            "subscription",
            "--ticket",
            &fx.task,
            "--model",
            "chosen",
            "--policy",
            fx.policy.to_str().unwrap(),
            "--allocate",
        ])
        .env("PATH", &p)
        .process_group(0)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    for _ in 0..100 {
        if hmarker.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(hmarker.exists());
    let hpid = read_pid_file(&hmarker);
    unsafe {
        libc::kill(-(child.id() as libc::pid_t), libc::SIGINT);
    }
    let out = child.wait_with_output().unwrap();
    fx.assert_denied(&out, "helper_interrupted");
    assert!(wait_pid_dead(hpid, std::time::Duration::from_secs(2)));

    // 2. B4: grandchild holding stdout open after codex exits does not hang --propose.
    fx.install(
        "codex",
        r#"
if [ "$1" = login ]; then echo 'Logged in using ChatGPT'; exit 0; fi
cat >/dev/null
echo READY
(sleep 15) &
exit 0
"#,
    );
    fx.write_policy(&fx.policy, "codex", "example", json!({}));
    let start = std::time::Instant::now();
    let prop = tix(
        &[
            "devcontainer",
            "subscription",
            "--ticket",
            &fx.task,
            "--model",
            "example",
            "--policy",
            fx.policy.to_str().unwrap(),
            "--propose",
            "grandchild pipe test",
            "--source-dir",
            fx.source_dir.to_str().unwrap(),
            "test_sample.py",
        ],
        &[("PATH", &p)],
        None,
    );
    assert!(
        start.elapsed() < std::time::Duration::from_secs(5),
        "grandchild holding pipe hung for {:?}",
        start.elapsed()
    );
    assert_eq!(prop.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&prop.stdout).trim(), "READY");

    // 3. S5: interrupt during final claim recheck reports `interrupted`, not `claim_recheck_failed`.
    let tix_script = fx.root.join("tix");
    let orig_tix = fs::read_to_string(&tix_script).unwrap();
    let why_cnt = fx.root.join("recheck-why-cnt");
    let recheck_marker = fx.root.join("recheck-waiting");
    let patched = orig_tix.replace(
        "*' why '*) echo '{\"work_revision\":1}' ;;",
        &format!(
            "*' why '*) echo 1 >> '{c}'; if [ \"$(wc -l < '{c}')\" -ge 3 ]; then touch '{m}'; sleep 15; fi; echo '{{\"work_revision\":1}}' ;;",
            c = why_cnt.display(),
            m = recheck_marker.display(),
        ),
    );
    assert_ne!(patched, orig_tix);
    fs::write(&tix_script, patched).unwrap();
    let remote_cmd = format!(
        "{} devcontainer receipt execute --config-dir {}",
        env!("CARGO_BIN_EXE_tix"),
        fx.root.display()
    );
    fx.install("podman", "cat >/dev/null");
    fx.install("ssh", "shift $(($# - 1)); exec sh -c \"$1\"");
    fx.write_policy(&fx.policy, "claude", "opus", json!({}));
    let child = Command::new(env!("CARGO_BIN_EXE_tix"))
        .args([
            "devcontainer",
            "subscription",
            "--ticket",
            &fx.task,
            "--model",
            "opus",
            "--require-receipt",
            "--policy",
            fx.policy.to_str().unwrap(),
            "--host",
            "worker",
            "--image",
            &fx.image,
            "--ssh-config",
            "private-config",
            "--source-dir",
            fx.source_dir.to_str().unwrap(),
            "--remote-receipt-cmd",
            &remote_cmd,
            "test_sample.py",
        ])
        .env("PATH", &p)
        .process_group(0)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    for _ in 0..150 {
        if recheck_marker.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(recheck_marker.exists(), "final recheck never started");
    unsafe {
        libc::kill(-(child.id() as libc::pid_t), libc::SIGTERM);
    }
    let out = child.wait_with_output().unwrap();
    fx.assert_denied(&out, "interrupted");
    assert!(
        !String::from_utf8_lossy(&out.stderr).contains("claim_recheck_failed"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    fs::write(&tix_script, &orig_tix).unwrap();

    // 4. Stale allocation: >15s between probe finish and claim recheck returns `stale`.
    let stale_marker = fx.root.join("ran-stale");
    let stale_body = format!("#!/bin/sh\ntouch '{}'\n", stale_marker.display());
    let stale_path = helper_dir.join("stale-helper");
    fs::write(&stale_path, &stale_body).unwrap();
    fs::set_permissions(&stale_path, fs::Permissions::from_mode(0o700)).unwrap();
    let stale_dig = hex::encode(Sha256::digest(stale_body.as_bytes()));
    fx.install(
        "codex",
        "if [ \"$1\" = login ]; then echo 'Logged in using ChatGPT'; exit; fi\nprintf 'model: chosen\\n' >&2; echo READY",
    );
    fx.write_policy(
        &fx.policy,
        "codex",
        "chosen",
        json!({
            "provisioner": stale_path.canonicalize().unwrap().to_str().unwrap(),
            "sha256": stale_dig,
        }),
    );
    let why_cnt2 = fx.root.join("stale-why-cnt");
    let patched2 = orig_tix.replace(
        "*' why '*) echo '{\"work_revision\":1}' ;;",
        &format!(
            "*' why '*) echo 1 >> '{c}'; if [ \"$(wc -l < '{c}')\" -ge 2 ]; then sleep 16; fi; echo '{{\"work_revision\":1}}' ;;",
            c = why_cnt2.display(),
        ),
    );
    assert_ne!(patched2, orig_tix);
    fs::write(&tix_script, patched2).unwrap();
    let stale_out = tix(
        &[
            "devcontainer",
            "subscription",
            "--ticket",
            &fx.task,
            "--model",
            "chosen",
            "--policy",
            fx.policy.to_str().unwrap(),
            "--allocate",
        ],
        &[("PATH", &p)],
        None,
    );
    fx.assert_denied(&stale_out, "stale");
    assert!(!fx.root.join("ran-stale").exists());
}

// ---------------------------------------------------------------------------
// pcr-04 v4 regression tests (G3, G4, G5)
// ---------------------------------------------------------------------------

#[test]
fn g3_stdin_open_exits_immediately_on_signals() {
    use std::os::unix::process::CommandExt;
    let fx = DispatchFixture::new();
    let p = path_with_prefix(&fx.root);
    let cases: Vec<Vec<String>> = vec![
        vec![
            "devcontainer".into(),
            "harness".into(),
            "claude-turn".into(),
            "--model".into(),
            "opus".into(),
        ],
        vec![
            "devcontainer".into(),
            "harness".into(),
            "agy-turn".into(),
            "--model".into(),
            "gemini-pro-orchestrator-neon".into(),
        ],
        vec![
            "devcontainer".into(),
            "receipt".into(),
            "execute".into(),
            "--mode".into(),
            "python".into(),
            "--image".into(),
            fx.image.clone(),
            "--context-sha256".into(),
            "b".repeat(64),
            "--nonce".into(),
            "c".repeat(64),
            "--config-dir".into(),
            fx.root.to_str().unwrap().into(),
        ],
    ];
    for args in &cases {
        for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            let mut child = Command::new(env!("CARGO_BIN_EXE_tix"))
                .args(args)
                .env("PATH", &p)
                .process_group(0)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            // Keep stdin open while signalling!
            std::thread::sleep(std::time::Duration::from_millis(80));
            let start = std::time::Instant::now();
            unsafe {
                libc::kill(-(child.id() as libc::pid_t), sig);
            }
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            while std::time::Instant::now() < deadline {
                if child.try_wait().unwrap().is_some() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            if child.try_wait().unwrap().is_none() {
                unsafe {
                    libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL);
                }
                let _ = child.wait();
                panic!("cmd={args:?} sig={sig} ignored signal while reading stdin");
            }
            assert!(start.elapsed() < std::time::Duration::from_secs(2));
        }
    }
}

#[test]
fn g4_sig_ign_sighup_nohup_lets_agy_turn_finish() {
    use std::os::unix::process::CommandExt;
    let fx = DispatchFixture::new();
    let p = path_with_prefix(&fx.root);
    let stream = [
        json!({"event":"init"}),
        json!({"event":"step_update","step_update":{"step_type":"user_input","state":"DONE"}}),
        json!({"event":"step_update","step_update":{"step_type":"agent_response","state":"DONE"}}),
        json!({"event":"result","result":{"status":"SUCCESS","num_turns":1,"response":"NOHUP_OK"}}),
    ]
    .into_iter()
    .map(|v| v.to_string())
    .collect::<Vec<_>>()
    .join("\n");
    let started = fx.root.join("agy-nohup-started");
    fx.install(
        "agy",
        &format!(
            "cat >/dev/null\ntouch '{}'\nsleep 0.5\nprintf '%s\\n' '{stream}'",
            started.display()
        ),
    );
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tix"));
    cmd.args([
        "devcontainer",
        "harness",
        "agy-turn",
        "--model",
        "gemini-pro-orchestrator-neon",
    ])
    .env("PATH", &p)
    .env("HOME", passwd_home())
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    unsafe {
        cmd.pre_exec(|| {
            libc::signal(libc::SIGHUP, libc::SIG_IGN);
            Ok(())
        });
    }
    let child = cmd.spawn().unwrap();
    for _ in 0..100 {
        if started.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(started.exists());
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGHUP);
    }
    let out = child.wait_with_output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "nohup SIGHUP should be ignored; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "NOHUP_OK");
}

#[test]
fn g5_agy_ready_signals_kill_leader_and_grandchild() {
    use std::os::unix::process::CommandExt;
    for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        let fx = DispatchFixture::new();
        let p = path_with_prefix(&fx.root);
        let lpid_f = fx.root.join("agyr-leader.pid");
        let gpid_f = fx.root.join("agyr-gc.pid");
        fx.install(
            "agy",
            &format!(
                "echo $$ > '{l}'\n(sleep 30) &\necho $! > '{g}'\nwait\n",
                l = lpid_f.display(),
                g = gpid_f.display(),
            ),
        );
        let child = Command::new(env!("CARGO_BIN_EXE_tix"))
            .args([
                "devcontainer",
                "harness",
                "agy-ready",
                "--model",
                "gemini-4-neon-high",
            ])
            .env("PATH", &p)
            .env("HOME", passwd_home())
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        for _ in 0..100 {
            if gpid_f.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(gpid_f.exists(), "agy-ready did not start");
        let lpid = read_pid_file(&lpid_f);
        let gpid = read_pid_file(&gpid_f);
        unsafe {
            libc::kill(-(child.id() as libc::pid_t), sig);
        }
        let out = child.wait_with_output().unwrap();
        assert_ne!(out.status.code(), Some(0));
        assert!(wait_pid_dead(lpid, std::time::Duration::from_secs(2)));
        assert!(wait_pid_dead(gpid, std::time::Duration::from_secs(2)));
    }
}
