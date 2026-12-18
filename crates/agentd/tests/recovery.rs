use std::{
    fs::{self, Permissions},
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Child, Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

fn root() -> tempfile::TempDir {
    let dir = tempfile::Builder::new()
        .prefix("tad-recover-")
        .tempdir_in("/tmp")
        .unwrap();
    fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
    let config = dir.path().join("config.json");
    fs::write(&config, br#"{"agents":[{"id":"listener"}]}"#).unwrap();
    fs::set_permissions(config, Permissions::from_mode(0o600)).unwrap();
    dir
}

fn invoke(binary: &str, root: &Path, args: &[&str]) -> Output {
    Command::new(binary)
        .arg("--root")
        .arg(root)
        .args(args)
        .output()
        .unwrap()
}

const DAEMON: &str = env!("CARGO_BIN_EXE_tix-agentd");
const RECOVER: &str = env!("CARGO_BIN_EXE_tix-agent-recover");

fn json(binary: &str, root: &Path, args: &[&str]) -> serde_json::Value {
    let output = invoke(binary, root, args);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

struct Service(Child);

impl Service {
    fn run(root: &Path) -> Self {
        let service = Self(
            Command::new(DAEMON)
                .arg("--root")
                .arg(root)
                .arg("run")
                .stdin(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(4);
        loop {
            if invoke(DAEMON, root, &["status"]).status.success() {
                return service;
            }
            assert!(Instant::now() < deadline, "daemon failed to become ready");
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn recovery_format_does_not_need_a_root() {
    let output = Command::new(DAEMON)
        .arg("--recovery-format")
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"1\n");
}

#[test]
fn pause_fences_live_writes_and_paused_start_does_not_create_desired_state() {
    let dir = root();
    let root = dir.path();
    json(RECOVER, root, &["pause"]);
    let service = Service::run(root);
    let status = json(DAEMON, root, &["status"]);
    assert_eq!(status["paused"], true);
    assert_eq!(status["revision"], 0);
    assert!(!root.join("desired.json").exists());
    assert!(
        !invoke(DAEMON, root, &["notify", "listener"])
            .status
            .success()
    );
    assert!(!invoke(DAEMON, root, &["reload"]).status.success());
    assert!(!invoke(DAEMON, root, &["install"]).status.success());
    let doctor = json(RECOVER, root, &["doctor"]);
    assert_eq!(doctor["paused"], true);
    assert_eq!(doctor["daemon"], "running");
    json(RECOVER, root, &["resume"]);
    let status = json(DAEMON, root, &["notify", "listener"]);
    assert_eq!(status["paused"], false);
    assert_eq!(status["revision"], 1);
    assert!(root.join("desired.json").is_file());
    let before = fs::read(root.join("desired.json")).unwrap();
    json(RECOVER, root, &["pause"]);
    assert!(!invoke(DAEMON, root, &["reload"]).status.success());
    assert_eq!(fs::read(root.join("desired.json")).unwrap(), before);
    drop(service);
    let doctor = json(RECOVER, root, &["doctor"]);
    assert_eq!(doctor["daemon"], "stale_socket");
    assert_eq!(doctor["paused"], true);
}
