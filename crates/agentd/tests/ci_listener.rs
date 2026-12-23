use std::{
    fs::{self, Permissions},
    io::Write,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use bech32::{Bech32, Hrp};
use serde_json::{Value, json};
use tixology_agentd::ci_listener::{Assignment, Binding, Listener, SignedAssignment};
use tixology_identity::{managed_authority::sign_request, public_key};

const ISSUER: &str = "0000000000000000000000000000000000000000000000000000000000000001";
const LISTENER: &str = "0000000000000000000000000000000000000000000000000000000000000002";
const OTHER: &str = "0000000000000000000000000000000000000000000000000000000000000003";

fn npub(secret: &str) -> String {
    let key = public_key(secret).unwrap();
    let bytes: Vec<_> = key
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|part| u8::from_str_radix(std::str::from_utf8(part).unwrap(), 16).unwrap())
        .collect();
    bech32::encode::<Bech32>(Hrp::parse("npub").unwrap(), &bytes).unwrap()
}

fn binding() -> Binding {
    Binding {
        project: "project".into(),
        policy_sha256: "a".repeat(64),
        check: "build".into(),
        platform: "linux/arm64".into(),
        image: format!("sha256:{}", "b".repeat(64)),
    }
}

fn listener(secret: &str) -> Listener {
    Listener {
        npub: npub(secret),
        issuer_npub: npub(ISSUER),
        audience: "test-host".into(),
        capacity: 1,
        bindings: vec![binding()],
    }
}

#[test]
fn listener_enrollment_uses_one_project_sequence_scope() {
    let mut enrolled = listener(LISTENER);
    let mut additional = binding();
    additional.check = "lint".into();
    enrolled.bindings.push(additional);
    enrolled.validate().unwrap();

    enrolled.bindings[1].project = "another-project".into();
    assert!(enrolled.validate().is_err());
}

fn assignment(generation: u64, sequence: u64) -> Assignment {
    let now: u64 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap();
    Assignment {
        listener: "ci".into(),
        actor: npub(LISTENER),
        audience: "test-host".into(),
        generation,
        sequence,
        run: format!("run-{sequence}"),
        binding: binding(),
        request_sha256: "c".repeat(64),
        issued_at: now,
        expires_at: now + 60_000,
    }
}

fn reserve(assignment: Assignment, secret: &str) -> Value {
    let sign = |key| {
        let request = assignment
            .signing_request(&public_key(key).unwrap())
            .unwrap();
        sign_request(key, request).unwrap()
    };
    json!({"action":"reserve","signed":SignedAssignment {
        issuer: sign(ISSUER),
        listener: sign(secret),
        assignment,
    }})
}

fn daemon(root: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_tix-agentd"));
    command
        .arg("--root")
        .arg(root)
        .args(args)
        .stderr(Stdio::piped());
    command
}

struct Running(Child);

impl Running {
    fn start(root: &Path) -> Self {
        let mut child = Self(daemon(root, &["run"]).spawn().unwrap());
        let deadline = Instant::now() + Duration::from_secs(5);
        while cli(root, &["status"], None).is_err() {
            assert!(Instant::now() < deadline && child.0.try_wait().unwrap().is_none());
            std::thread::sleep(Duration::from_millis(10));
        }
        child
    }

    fn kill(&mut self) {
        self.0.kill().unwrap();
        self.0.wait().unwrap();
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn cli(root: &Path, args: &[&str], input: Option<Value>) -> Result<Value, String> {
    let mut child = daemon(root, args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(input) = input {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&serde_json::to_vec(&input).unwrap())
            .unwrap();
    }
    let output = child.wait_with_output().unwrap();
    if output.status.success() {
        Ok(serde_json::from_slice(&output.stdout).unwrap())
    } else {
        Err(String::from_utf8(output.stderr).unwrap())
    }
}

fn config(root: &Path, enrolled: Listener) {
    let path = root.join("config.json");
    fs::write(
        &path,
        json!({"agents":[{"id":"coding"},{"id":"ci","ci":enrolled}]}).to_string(),
    )
    .unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn scope_capacity_rotation_and_daemon_recovery() {
    let folder = tempfile::tempdir().unwrap();
    let root = folder.path();
    fs::set_permissions(root, Permissions::from_mode(0o700)).unwrap();
    config(root, listener(LISTENER));
    let mut running = Running::start(root);
    let ci = |input| cli(root, &["ci-listener", "ci"], Some(input));
    let action = |name| ci(json!({"action":name}));
    let status = action("resume").unwrap();
    let generation = status["generation"].as_u64().unwrap();
    assert_eq!(status["mode"], "ready");
    assert!(
        cli(
            root,
            &["ci-listener", "coding"],
            Some(json!({"action":"resume"}))
        )
        .is_err()
    );

    let first = assignment(generation, 1);
    let mut denied = first.clone();
    denied.binding.project = "another".into();
    assert!(
        ci(reserve(denied, LISTENER))
            .unwrap_err()
            .contains("scope differs")
    );
    let mut denied = first.clone();
    denied.audience = "other-host".into();
    assert!(
        ci(reserve(denied, LISTENER))
            .unwrap_err()
            .contains("scope differs")
    );
    let mut denied = first.clone();
    denied.binding.image = format!("sha256:{}", "f".repeat(64));
    assert!(
        ci(reserve(denied, LISTENER))
            .unwrap_err()
            .contains("scope differs")
    );
    let mut denied = first.clone();
    denied.expires_at = denied.issued_at;
    assert!(
        ci(reserve(denied, LISTENER))
            .unwrap_err()
            .contains("validity window")
    );
    assert!(
        ci(reserve(first.clone(), OTHER))
            .unwrap_err()
            .contains("signature scope differs")
    );

    action("pause").unwrap();
    assert!(
        ci(reserve(first.clone(), LISTENER))
            .unwrap_err()
            .contains("unavailable")
    );
    action("resume").unwrap();
    let signed = reserve(first.clone(), LISTENER);
    ci(signed.clone()).unwrap();
    assert!(ci(signed.clone()).unwrap_err().contains("stale"));
    assert!(
        ci(reserve(assignment(generation, 2), LISTENER))
            .unwrap_err()
            .contains("capacity")
    );
    action("drain").unwrap();
    config(root, listener(OTHER));
    assert!(
        cli(root, &["reload"], None)
            .unwrap_err()
            .contains("drain and reconcile")
    );

    running.kill();
    let _replacement = Running::start(root);
    let recovered = action("status").unwrap();
    assert_eq!(recovered["mode"], "recovering");
    assert_eq!(recovered["operations"], json!([first.run]));
    assert!(action("resume").unwrap_err().contains("reconciliation"));
    assert!(
        ci(json!({"action":"finish","assignment":first}))
            .unwrap_err()
            .contains("stale")
    );
    ci(json!({"action":"reconcile","run":first.run})).unwrap();
    cli(root, &["reload"], None).unwrap();
    let rotated = action("resume").unwrap()["generation"].as_u64().unwrap();
    assert!(rotated > generation);
    assert!(ci(signed).is_err());
    let mut current = assignment(rotated, 1);
    current.actor = npub(OTHER);
    ci(reserve(current.clone(), OTHER)).unwrap();
    action("restart").unwrap();
    assert!(ci(json!({"action":"finish","assignment":current})).is_err());
    assert!(action("resume").is_err());
    ci(json!({"action":"reconcile","run":current.run})).unwrap();
    let before_revocation = action("resume").unwrap()["generation"].as_u64().unwrap();
    let mut revoked = assignment(before_revocation, 2);
    revoked.actor = npub(OTHER);
    let old_lease = reserve(revoked, OTHER);
    action("revoke").unwrap();
    let after_revocation = action("resume").unwrap()["generation"].as_u64().unwrap();
    assert!(after_revocation > before_revocation);
    assert!(ci(old_lease).unwrap_err().contains("stale"));
}

#[test]
fn generation_watermark_rejects_checkpoint_restored_after_activation() {
    let folder = tempfile::tempdir().unwrap();
    let root = folder.path();
    fs::set_permissions(root, Permissions::from_mode(0o700)).unwrap();
    config(root, listener(LISTENER));
    let ledger = root.join("ci-listeners.json");
    let mut running = Running::start(root);
    let old_checkpoint = fs::read(&ledger).unwrap();
    running.kill();
    let mut replacement = Running::start(root);
    replacement.kill();

    fs::write(&ledger, old_checkpoint).unwrap();
    assert_managed_invalid_config(root, "CI listener checkpoint generation is stale");
}

#[test]
fn generation_watermark_rejects_checkpoint_restored_after_restart_or_revocation() {
    for action in ["restart", "revoke"] {
        let folder = tempfile::tempdir().unwrap();
        let root = folder.path();
        fs::set_permissions(root, Permissions::from_mode(0o700)).unwrap();
        config(root, listener(LISTENER));
        let ledger = root.join("ci-listeners.json");
        let mut running = Running::start(root);
        let old_checkpoint = fs::read(&ledger).unwrap();
        cli(root, &["ci-listener", "ci"], Some(json!({"action":action}))).unwrap();
        running.kill();

        fs::write(&ledger, old_checkpoint).unwrap();
        assert_managed_invalid_config(root, "CI listener checkpoint generation is stale");
    }
}

#[test]
fn only_the_enrolled_issuer_can_reserve_and_finish_frees_capacity() {
    let folder = tempfile::tempdir().unwrap();
    let root = folder.path();
    fs::set_permissions(root, Permissions::from_mode(0o700)).unwrap();
    config(root, listener(LISTENER));
    let _running = Running::start(root);
    let ci = |operation| cli(root, &["ci-listener", "ci"], Some(operation));
    let generation = ci(json!({"action":"resume"})).unwrap()["generation"]
        .as_u64()
        .unwrap();
    let first = assignment(generation, 1);
    let signed = reserve(first.clone(), LISTENER);
    let mut forged = signed.clone();
    let rogue_request = first.signing_request(&public_key(OTHER).unwrap()).unwrap();
    forged["signed"]["issuer"]["signature"] =
        json!(sign_request(OTHER, rogue_request).unwrap().signature);
    assert!(
        ci(forged)
            .unwrap_err()
            .contains("invalid CI assignment signature")
    );
    ci(signed).unwrap();
    let freed = ci(json!({"action":"finish","assignment":first})).unwrap();
    assert_eq!(freed["in_flight"], 0);
    assert_eq!(freed["accepts_assignments"], true);
    ci(reserve(assignment(generation, 2), LISTENER)).unwrap();
}

#[test]
fn generation_recovery_accepts_a_checkpoint_ahead_of_the_watermark() {
    let folder = tempfile::tempdir().unwrap();
    let root = folder.path();
    fs::set_permissions(root, Permissions::from_mode(0o700)).unwrap();
    config(root, listener(LISTENER));
    let desired = root.join("desired.json");
    let mut running = Running::start(root);
    let earlier_watermark = fs::read(&desired).unwrap();
    let fenced = cli(
        root,
        &["ci-listener", "ci"],
        Some(json!({"action":"revoke"})),
    )
    .unwrap();
    running.kill();

    // Reproduce a stop after the ledger rename and before the watermark rename.
    fs::write(&desired, earlier_watermark).unwrap();
    let _replacement = Running::start(root);
    let status = cli(
        root,
        &["ci-listener", "ci"],
        Some(json!({"action":"status"})),
    )
    .unwrap();
    let generation = status["generation"].as_u64().unwrap();
    assert!(generation > fenced["generation"].as_u64().unwrap());
    let accepted: Value = serde_json::from_slice(&fs::read(desired).unwrap()).unwrap();
    assert_eq!(accepted["ci_generation"], generation);
}

#[test]
fn missing_ci_ledger_stops_managed_startup() {
    let folder = tempfile::tempdir().unwrap();
    let root = folder.path();
    fs::set_permissions(root, Permissions::from_mode(0o700)).unwrap();
    config(root, listener(LISTENER));
    let mut running = Running::start(root);
    running.kill();

    let ledger = root.join("ci-listeners.json");
    fs::remove_file(&ledger).unwrap();
    assert_managed_invalid_config(root, "CI listener checkpoint is missing");
    assert!(!ledger.exists());
}

#[test]
fn removing_last_ci_listener_preserves_the_checkpoint_requirement() {
    let folder = tempfile::tempdir().unwrap();
    let root = folder.path();
    fs::set_permissions(root, Permissions::from_mode(0o700)).unwrap();
    config(root, listener(LISTENER));
    let mut running = Running::start(root);
    fs::write(root.join("config.json"), br#"{"agents":[]}"#).unwrap();
    cli(root, &["reload"], None).unwrap();
    running.kill();
    fs::remove_file(root.join("ci-listeners.json")).unwrap();
    assert_managed_invalid_config(root, "CI listener checkpoint is missing");
}

#[test]
fn corrupt_ci_ledger_stops_managed_startup() {
    let folder = tempfile::tempdir().unwrap();
    let root = folder.path();
    fs::set_permissions(root, Permissions::from_mode(0o700)).unwrap();
    config(root, listener(LISTENER));
    let mut running = Running::start(root);
    running.kill();

    let ledger = root.join("ci-listeners.json");
    fs::write(&ledger, b"{").unwrap();
    fs::set_permissions(&ledger, Permissions::from_mode(0o600)).unwrap();
    assert_managed_invalid_config(root, "EOF");
}

fn assert_managed_invalid_config(root: &Path, expected: &str) {
    let mut running = Running(daemon(root, &["run", "--managed-launchd"]).spawn().unwrap());
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = running.0.try_wait().unwrap() {
            break status;
        }
        if cli(root, &["status"], None).is_ok() {
            panic!("managed daemon accepted invalid CI state");
        }
        assert!(Instant::now() < deadline, "daemon did not exit");
        std::thread::sleep(Duration::from_millis(10));
    };
    use std::io::Read;
    let mut stderr = String::new();
    running
        .0
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert!(status.success(), "{status}: {stderr}");
    assert!(stderr.contains("invalid startup configuration"), "{stderr}");
    assert!(stderr.contains(expected), "{stderr}");
}
