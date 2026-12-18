use std::{
    fs::{self, Permissions},
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use serde_json::Value;

fn root() -> tempfile::TempDir {
    let directory = tempfile::Builder::new()
        .prefix("tad-")
        .tempdir_in("/tmp")
        .unwrap();
    fs::set_permissions(directory.path(), Permissions::from_mode(0o700)).unwrap();
    directory
}

fn config(root: &Path, bytes: &[u8]) {
    let path = root.join("config.json");
    fs::write(&path, bytes).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o600)).unwrap();
}

fn control(root: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_tix-agentd"));
    command.arg("--root").arg(root);
    command
}

struct Service(Child);

impl Service {
    fn start(root: &Path) -> Self {
        let service = Self(
            control(root)
                .arg("run")
                .stdin(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < deadline {
            if control(root)
                .arg("status")
                .output()
                .unwrap()
                .status
                .success()
            {
                return service;
            }
            thread::sleep(Duration::from_millis(20));
        }
        panic!("daemon never became available");
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn call(root: &Path, args: &[&str]) -> Value {
    let output = control(root).args(args).output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn event_reload_and_restart_keep_last_accepted_desired_state() {
    let directory = root();
    let root = directory.path();
    config(root, br#"{"agents":[{"id":"first"}]}"#);
    let first = Service::start(root);
    let status = call(root, &["status"]);
    assert_eq!(status["pid"], first.0.id());
    assert_eq!(status["revision"], 1);
    assert_eq!(status["agents"][0]["events"], 0);
    let status = call(root, &["notify", "first"]);
    assert_eq!(status["agents"][0]["events"], 1);
    config(root, br#"{"agents":[{"id":"second"},{"id":"first"}]}"#);
    let status = call(root, &["reload"]);
    assert_eq!(status["revision"], 2);
    assert_eq!(status["agents"][0]["id"], "first");
    assert_eq!(status["agents"][0]["events"], 1);
    config(root, br#"{"agents":[{"id":"second"},{"id":"second"}]}"#);
    assert!(
        !control(root)
            .arg("reload")
            .output()
            .unwrap()
            .status
            .success()
    );
    assert_eq!(call(root, &["status"]), status);
    drop(first);
    let mut restarted = Service::start(root);
    let status = call(root, &["status"]);
    assert_eq!(status["revision"], 2);
    assert_eq!(status["agents"][0]["events"], 0);
    assert_eq!(status["agents"][1]["id"], "second");
    assert_eq!(call(root, &["stop"]), status);
    assert!(restarted.0.wait().unwrap().success());
}
