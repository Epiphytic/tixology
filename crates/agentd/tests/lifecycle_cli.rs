use std::{
    fs::{self, Permissions},
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

fn root() -> tempfile::TempDir {
    let root = tempfile::Builder::new()
        .prefix("tad-life-")
        .tempdir_in("/tmp")
        .unwrap();
    fs::set_permissions(root.path(), Permissions::from_mode(0o700)).unwrap();
    write_private(
        root.path(),
        "config.json",
        br#"{"agents":[{"id":"builder"}]}"#,
    );
    root
}

fn write_private(root: &Path, name: &str, contents: &[u8]) {
    let path = root.join(name);
    fs::write(&path, contents).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o600)).unwrap();
}

fn command(root: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tix-agentd"));
    cmd.arg("--root").arg(root);
    cmd
}

struct Daemon(Child);

impl Daemon {
    fn run(root: &Path, args: &[&str]) -> Self {
        Self(
            command(root)
                .args(args)
                .stdin(Stdio::null())
                .spawn()
                .unwrap(),
        )
    }

    fn wait(&mut self) -> std::process::ExitStatus {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < deadline, "daemon did not return");
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn ready(&mut self, root: &Path) {
        let deadline = Instant::now() + Duration::from_secs(3);
        while !command(root)
            .arg("status")
            .output()
            .unwrap()
            .status
            .success()
        {
            assert!(
                self.0.try_wait().unwrap().is_none(),
                "daemon exited before listen"
            );
            assert!(Instant::now() < deadline, "daemon did not listen");
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn lifecycle_is_opt_in_and_does_not_change_ordinary_listener_status() {
    let root = root();
    let mut daemon = Daemon::run(root.path(), &["run"]);
    daemon.ready(root.path());
    let denied = command(root.path())
        .args(["lifecycle-status", "builder"])
        .output()
        .unwrap();
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("lifecycle is not enabled"));
    assert!(!root.path().join("lifecycle-ledger.json").exists());
}

#[test]
fn invalid_lifecycle_startup_does_not_start_or_retry_a_managed_process() {
    let root = root();
    write_private(root.path(), "lifecycle-policy.json", b"invalid policy");
    let mut foreground = Daemon::run(root.path(), &["run"]);
    assert!(!foreground.wait().success());
    let mut managed = Daemon::run(root.path(), &["run", "--managed-launchd"]);
    assert!(managed.wait().success());
    assert!(!root.path().join("control.sock").exists());
    assert!(!root.path().join("lifecycle-ledger.json").exists());
}

fn policy() -> tixology_agent_host::LedgerPolicy {
    use tixology_agent_host::{
        Arch, Budget, Capability, Enrollment, HostSpec, LedgerPolicy, Operation, Os, Runtime,
        Sandbox, sign_enrollment,
    };
    let operator = format!("{:064x}", 1);
    let public_key = tixology_identity::public_key(&format!("{:064x}", 2)).unwrap();
    LedgerPolicy {
        operator: tixology_identity::public_key(&operator).unwrap(),
        enrollment: sign_enrollment(
            &operator,
            Enrollment {
                project: "fixture".into(),
                host: HostSpec {
                    id: "host".into(),
                    dedicated_account: "listener".into(),
                    public_key,
                    os: Os::Linux,
                    arch: Arch::X86_64,
                    maximum: Budget {
                        slots: 4,
                        cpu_millis: 4000,
                        memory_mib: 4096,
                    },
                    sandboxes: [Sandbox::Namespaces].into(),
                    runtimes: [(Runtime::Codex, "1.0".into())].into(),
                    capabilities: [Capability::Build].into(),
                    operations: [Operation::Admit].into(),
                },
            },
        )
        .unwrap(),
        cadence_ms: 1000,
        ttl_ms: 10000,
        max_recovery_attempts: 2,
    }
}

fn response(root: &Path, args: &[&str]) -> serde_json::Value {
    let reply = command(root).args(args).output().unwrap();
    assert!(
        reply.status.success(),
        "{}",
        String::from_utf8_lossy(&reply.stderr)
    );
    serde_json::from_slice(&reply.stdout).unwrap()
}

#[test]
fn lifecycle_epoch_is_durable_and_policy_cannot_reset_it() {
    let dir = root();
    let root = dir.path();
    let original = policy();
    write_private(
        root,
        "lifecycle-policy.json",
        &serde_json::to_vec(&original).unwrap(),
    );
    let init = response(root, &["lifecycle-init"]);
    assert_eq!(init["epoch"], 1);
    assert!(init["agent"].is_null());
    let ledger = root.join("lifecycle-ledger.json");
    let initial = fs::read(&ledger).unwrap();
    assert_eq!(
        fs::metadata(&ledger).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(
        !command(root)
            .arg("lifecycle-init")
            .output()
            .unwrap()
            .status
            .success()
    );
    assert_eq!(fs::read(&ledger).unwrap(), initial);

    let mut first = Daemon::run(root, &["run"]);
    first.ready(root);
    assert_eq!(response(root, &["lifecycle-status", "builder"])["epoch"], 2);
    let persisted = fs::read(&ledger).unwrap();
    assert_ne!(persisted, initial);
    assert_eq!(fs::read(&ledger).unwrap(), persisted);
    drop(first);

    let mut second = Daemon::run(root, &["run"]);
    second.ready(root);
    let baseline = response(root, &["lifecycle-status", "builder"]);
    assert_eq!(baseline["epoch"], 3);
    assert!(baseline["agent"].is_null());
    let mut alternate = original.clone();
    alternate.max_recovery_attempts += 1;
    write_private(
        root,
        "lifecycle-policy.json",
        &serde_json::to_vec(&alternate).unwrap(),
    );
    assert!(
        !command(root)
            .arg("reload")
            .output()
            .unwrap()
            .status
            .success()
    );
    assert_eq!(response(root, &["lifecycle-status", "builder"]), baseline);
    drop(second);

    let before_refusal = fs::read(&ledger).unwrap();
    let mut mismatch = Daemon::run(root, &["run", "--managed-launchd"]);
    assert!(mismatch.wait().success());
    assert_eq!(fs::read(&ledger).unwrap(), before_refusal);
    write_private(
        root,
        "lifecycle-policy.json",
        &serde_json::to_vec(&original).unwrap(),
    );
    let mut third = Daemon::run(root, &["run"]);
    third.ready(root);
    assert_eq!(response(root, &["lifecycle-status", "builder"])["epoch"], 4);
}

fn timestamp() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn signed_control(
    epoch: u64,
    generation: u64,
    sequence: u64,
    action: tixology_agent_host::ControlAction,
) -> tixology_agent_host::Signed<tixology_agent_host::AgentControl> {
    let now = timestamp();
    tixology_agent_host::sign_agent_control(
        &format!("{:064x}", 1),
        tixology_agent_host::AgentControl {
            project: "fixture".into(),
            host: "host".into(),
            agent: "builder".into(),
            epoch,
            generation,
            sequence,
            action,
            issued_at: now,
            expires_at: now + 5000,
        },
    )
    .unwrap()
}

fn submit(root: &Path, action: &str, signed: &impl serde::Serialize) -> std::process::Output {
    let mut process = command(root)
        .arg(action)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    serde_json::to_writer(process.stdin.take().unwrap(), signed).unwrap();
    process.wait_with_output().unwrap()
}

fn accepted(root: &Path, action: &str, signed: &impl serde::Serialize) -> serde_json::Value {
    let output = submit(root, action, signed);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn controls_recover_durably_and_reports_do_not_write_the_ledger() {
    use tixology_agent_host::{
        AgentReport, ControlAction, ObservedState, Runtime, sign_agent_report,
    };
    let dir = root();
    let root = dir.path();
    write_private(
        root,
        "lifecycle-policy.json",
        &serde_json::to_vec(&policy()).unwrap(),
    );
    response(root, &["lifecycle-init"]);
    let mut first = Daemon::run(root, &["run"]);
    first.ready(root);
    let epoch = response(root, &["lifecycle-status", "builder"])["epoch"]
        .as_u64()
        .unwrap();
    let register = signed_control(
        epoch,
        1,
        1,
        ControlAction::Register {
            desired_revision: 1,
            assignment: None,
        },
    );
    assert_eq!(
        accepted(root, "lifecycle-control", &register)["control_sequence"],
        1
    );
    let ledger = root.join("lifecycle-ledger.json");
    let bytes = fs::read(&ledger).unwrap();
    let modified = fs::metadata(&ledger).unwrap().modified().unwrap();
    let now = timestamp();
    let report = sign_agent_report(
        &format!("{:064x}", 2),
        AgentReport {
            project: "fixture".into(),
            host: "host".into(),
            agent: "builder".into(),
            epoch,
            generation: 1,
            sequence: 1,
            progress: 7,
            state: ObservedState::Ready,
            runtime_versions: [(Runtime::Codex, "1.0".into())].into(),
            acked_revision: 1,
            issued_at: now,
            expires_at: now + 2000,
        },
    )
    .unwrap();
    assert_eq!(
        accepted(root, "lifecycle-report", &report)["agent"]["observed"]["progress"],
        7
    );
    assert_eq!(fs::read(&ledger).unwrap(), bytes);
    assert_eq!(fs::metadata(&ledger).unwrap().modified().unwrap(), modified);
    let recover = |epoch, generation, sequence| {
        signed_control(
            epoch,
            generation,
            sequence,
            ControlAction::Recover {
                desired_revision: 1,
                assignment: None,
            },
        )
    };
    let first_recovery = recover(epoch, 2, 2);
    assert_eq!(
        accepted(root, "lifecycle-control", &first_recovery)["agent"]["recovery_attempts"],
        1
    );
    drop(first);

    let mut restarted = Daemon::run(root, &["run"]);
    restarted.ready(root);
    let status = response(root, &["lifecycle-status", "builder"]);
    assert_eq!(status["epoch"], epoch + 1);
    assert_eq!(status["control_sequence"], 2);
    assert_eq!(status["agent"]["generation"], 2);
    assert_eq!(status["agent"]["recovery_attempts"], 1);
    assert!(status["agent"]["observed"].is_null());
    let restored = fs::read(&ledger).unwrap();
    assert!(!submit(root, "lifecycle-report", &report).status.success());
    assert!(
        !submit(root, "lifecycle-control", &first_recovery)
            .status
            .success()
    );
    assert_eq!(fs::read(&ledger).unwrap(), restored);
    assert_eq!(
        accepted(root, "lifecycle-control", &recover(epoch + 1, 3, 3))["agent"]["recovery_attempts"],
        2
    );
    let exhausted = accepted(root, "lifecycle-control", &recover(epoch + 1, 4, 4));
    assert_eq!(exhausted["agent"]["desired"], "held");
    assert_eq!(exhausted["agent"]["generation"], 3);
    assert_eq!(exhausted["agent"]["recovery_attempts"], 2);
}

#[path = "lifecycle_cli/recovery.rs"]
mod recovery;
