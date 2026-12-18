use std::{
    fs::{self, Permissions},
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::Path,
    process::{Child, Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

#[path = "../src/manager/account.rs"]
mod account;

const DEFINITION_MISMATCH: &str =
    "tix-agent-recover: installed service definition has a different root or executable";

fn assert_foreign_service_refusal(
    recovery: &str,
    daemon: &Path,
    root: &Path,
    commands: &[&[&str]],
) -> bool {
    // The CLI also checks the account database home, independent of the
    // isolated HOME that invoke() supplies. Never modify an installed service.
    let home = account::home(unsafe { libc::geteuid() }).unwrap();
    let definitions: &[&str] = if cfg!(target_os = "macos") {
        &[
            "Library/Application Support/tix-agentd/org.epiphytic.tix-agentd.plist",
            "Library/LaunchAgents/org.epiphytic.tix-agentd.plist",
        ]
    } else {
        &[".config/systemd/user/tix-agentd.service"]
    };
    let mut installed = Vec::new();
    for path in definitions {
        let path = home.join(path);
        match fs::symlink_metadata(&path) {
            Ok(metadata) => {
                assert!(
                    metadata.is_file(),
                    "expected regular definition at {}",
                    path.display()
                );
                let bytes = fs::read(&path).unwrap();
                installed.push((path, bytes));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => panic!("failed to inspect {}: {error}", path.display()),
        }
    }
    if installed.is_empty() {
        return false;
    }
    let before = fs::read(daemon).unwrap();
    for command in commands {
        let denied = invoke(recovery, root, command);
        assert!(!denied.status.success());
        assert_eq!(
            String::from_utf8_lossy(&denied.stderr).trim_end(),
            DEFINITION_MISMATCH
        );
    }
    assert_eq!(fs::read(daemon).unwrap(), before);
    assert!(!root.join("recovery.upgrade-pending").exists());
    assert!(!daemon.with_file_name(".tix-agentd-upgrade").exists());
    for (path, bytes) in installed {
        assert_eq!(fs::read(path).unwrap(), bytes);
    }
    eprintln!(
        "An installed account service is present. Verified binding refusal; full swap and rollback require an account without an installed service."
    );
    true
}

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
        .env("HOME", root)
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
        Self::run_at(DAEMON, root)
    }

    fn run_at(binary: &str, root: &Path) -> Self {
        let service = Self(
            Command::new(binary)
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
    assert_eq!(json(RECOVER, root, &["doctor"])["paused"], false);
    assert!(!root.join("desired.json").exists());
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

#[test]
fn verifies_candidate_digest_and_rolls_back_without_executing_broken_daemon() {
    use sha2::{Digest, Sha256};

    let install = tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(std::env::home_dir().unwrap())
        .unwrap();
    let directory = install.path();
    let daemon = directory.join("tix-agentd");
    let recover = directory.join("tix-agent-recover");
    fs::copy(DAEMON, &daemon).unwrap();
    fs::copy(RECOVER, &recover).unwrap();
    for executable in [&daemon, &recover] {
        fs::set_permissions(executable, Permissions::from_mode(0o700)).unwrap();
    }
    let recover = recover.to_str().unwrap();
    let original = fs::read(&daemon).unwrap();
    let state = root();
    let state = state.path();
    let candidate = directory.join("candidate");
    let executed = directory.join("candidate-executed");
    let candidate_bytes = format!(
        "#!/bin/sh\nif [ \"$1\" = \"--recovery-format\" ]; then\n  : > '{}'\n  printf '1\\n'\n  exit 0\nfi\nexit 61\n",
        executed.display(),
    );
    fs::write(&candidate, &candidate_bytes).unwrap();
    fs::set_permissions(&candidate, Permissions::from_mode(0o700)).unwrap();
    let candidate = candidate.canonicalize().unwrap();
    let candidate = candidate.to_str().unwrap();
    let checksum = format!("{:x}", Sha256::digest(candidate_bytes.as_bytes()));
    let wrong = "0".repeat(64);

    json(recover, state, &["pause"]);
    if assert_foreign_service_refusal(
        recover,
        &daemon,
        state,
        &[
            &["upgrade", "--candidate", candidate, "--sha256", &wrong],
            &["upgrade", "--candidate", candidate, "--sha256", &checksum],
            &["rollback"],
        ],
    ) {
        assert!(!executed.exists(), "binding refusal executed the candidate");
        return;
    }
    assert!(
        !invoke(
            recover,
            state,
            &["upgrade", "--candidate", candidate, "--sha256", &wrong]
        )
        .status
        .success()
    );
    assert!(!executed.exists(), "candidate ran before its digest check");
    assert_eq!(fs::read(&daemon).unwrap(), original);
    let restored = json(recover, state, &["reconcile"]);
    assert_eq!(restored["next"], "no_interrupted_upgrade");

    let upgraded = json(
        recover,
        state,
        &["upgrade", "--candidate", candidate, "--sha256", &checksum],
    );
    assert_eq!(upgraded["phase"], "swapped");
    assert!(executed.exists());
    assert_eq!(fs::read(&daemon).unwrap(), candidate_bytes.as_bytes());
    let doctor = json(recover, state, &["doctor"]);
    assert_eq!(doctor["upgrade"]["phase"], "swapped");
    assert!(!invoke(recover, state, &["resume"]).status.success());
    assert!(!invoke(recover, state, &["verify"]).status.success());
    fs::remove_file(&executed).unwrap();
    assert_eq!(json(recover, state, &["rollback"])["phase"], "rolled_back");
    assert!(!executed.exists(), "rollback executed the broken daemon");
    assert_eq!(fs::read(&daemon).unwrap(), original);
    assert_eq!(json(recover, state, &["resume"])["paused"], false);
}

#[test]
fn optional_journal_inspection_has_only_redacted_counts() {
    let directory = root();
    let state = directory.path();
    let journal = state.join("journal.sqlite3");
    drop(tixology_agent_journal::Journal::create(&journal, "secret-instance", 3).unwrap());
    let journal = journal.to_str().unwrap();
    let before: Vec<_> = fs::read_dir(state)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    let reply = json(
        RECOVER,
        state,
        &[
            "inspect",
            "--journal",
            journal,
            "--instance",
            "secret-instance",
            "--generation",
            "3",
            "--watermark",
            "0",
        ],
    );
    assert_eq!(reply["journal"]["generation"], 3);
    assert_eq!(reply["journal"]["held_effects"], 0);
    let encoded = serde_json::to_string(&reply).unwrap();
    assert!(!encoded.contains("secret-instance"));
    assert!(!encoded.contains(journal));
    assert!(!state.join("desired.json").exists());
    for name in ["recovery.lock", "daemon.lock"] {
        assert!(
            !state.join(name).exists(),
            "inspection unexpectedly created {name}"
        );
    }
    assert!(before.iter().any(|entry| entry == "journal.sqlite3"));
}

struct InstalledFixture {
    _dir: tempfile::TempDir,
    daemon: String,
    recovery: String,
    candidate: String,
    checksum: String,
}

impl InstalledFixture {
    fn new() -> Self {
        use sha2::{Digest, Sha256};

        let dir = tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in(std::env::home_dir().unwrap())
            .unwrap();
        let path = dir.path().canonicalize().unwrap();
        for (source, name) in [(DAEMON, "tix-agentd"), (RECOVER, "tix-agent-recover")] {
            let target = path.join(name);
            fs::copy(source, &target).unwrap();
            fs::set_permissions(target, Permissions::from_mode(0o700)).unwrap();
        }
        let script = b"#!/bin/sh\nprintf '1\\n'\n";
        let candidate = path.join("candidate");
        fs::write(&candidate, script).unwrap();
        fs::set_permissions(&candidate, Permissions::from_mode(0o700)).unwrap();
        Self {
            _dir: dir,
            daemon: path
                .join("tix-agentd")
                .into_os_string()
                .into_string()
                .unwrap(),
            recovery: path
                .join("tix-agent-recover")
                .into_os_string()
                .into_string()
                .unwrap(),
            candidate: candidate.into_os_string().into_string().unwrap(),
            checksum: format!("{:x}", Sha256::digest(script)),
        }
    }

    fn upgrade(&self) -> [&str; 5] {
        [
            "upgrade",
            "--candidate",
            &self.candidate,
            "--sha256",
            &self.checksum,
        ]
    }
}

#[test]
fn swap_refuses_a_root_other_than_the_installed_service_definition() {
    let installed = InstalledFixture::new();
    let actual = root();
    let wrong = root();
    json(&installed.recovery, wrong.path(), &["pause"]);
    let home = tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(std::env::home_dir().unwrap())
        .unwrap();
    let (manager, definition) = if cfg!(target_os = "macos") {
        (
            "launchd",
            "Library/LaunchAgents/org.epiphytic.tix-agentd.plist",
        )
    } else {
        ("systemd", ".config/systemd/user/tix-agentd.service")
    };
    let unit = home.path().join(definition);
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(unit.parent().unwrap())
        .unwrap();
    let rendered = invoke(
        &installed.daemon,
        actual.path(),
        &["render", "--manager", manager],
    );
    assert!(
        rendered.status.success(),
        "{}",
        String::from_utf8_lossy(&rendered.stderr)
    );
    fs::write(&unit, rendered.stdout).unwrap();
    fs::set_permissions(&unit, Permissions::from_mode(0o600)).unwrap();
    let previous = fs::read(&installed.daemon).unwrap();
    for action in [&installed.upgrade()[..], &["rollback"][..]] {
        let denied = Command::new(&installed.recovery)
            .env("HOME", home.path())
            .arg("--root")
            .arg(wrong.path())
            .args(action)
            .output()
            .unwrap();
        assert!(!denied.status.success());
        assert!(String::from_utf8_lossy(&denied.stderr).contains("different root or executable"));
    }
    assert_eq!(fs::read(&installed.daemon).unwrap(), previous);
}

#[test]
fn swap_refuses_live_unmanaged_sibling_using_a_different_root() {
    let installed = InstalledFixture::new();
    let actual = root();
    let wrong = root();
    let service = Service::run_at(&installed.daemon, actual.path());
    json(&installed.recovery, wrong.path(), &["pause"]);
    let previous = fs::read(&installed.daemon).unwrap();
    for action in [&installed.upgrade()[..], &["rollback"][..]] {
        let denied = invoke(&installed.recovery, wrong.path(), action);
        assert!(!denied.status.success());
        assert!(String::from_utf8_lossy(&denied.stderr).contains("executable is in use"));
    }
    assert_eq!(fs::read(&installed.daemon).unwrap(), previous);
    assert_eq!(
        json(DAEMON, actual.path(), &["status"])["pid"],
        service.0.id()
    );
}

#[test]
fn local_stop_answers_for_a_cold_paused_daemon_without_activating() {
    let dir = root();
    let root = dir.path();
    json(RECOVER, root, &["pause"]);
    let mut service = Service::run(root);
    let status = json(DAEMON, root, &["stop"]);
    assert_eq!(status["paused"], true);
    assert!(!root.join("desired.json").exists());
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(status) = service.0.try_wait().unwrap() {
            assert!(status.success());
            break;
        }
        assert!(Instant::now() < deadline, "paused daemon did not stop");
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(json(RECOVER, root, &["doctor"])["paused"], true);
}

#[test]
fn explicit_no_rollback_rescues_an_unprobeable_prior_without_executing_it() {
    let installed = InstalledFixture::new();
    let state = root();
    let state = state.path();
    let executed = installed._dir.path().join("prior-executed");
    let prior = format!("#!/bin/sh\n: > '{}'\nexit 61\n", executed.display());
    fs::write(&installed.daemon, &prior).unwrap();
    json(&installed.recovery, state, &["pause"]);

    let mut rescue = installed.upgrade().to_vec();
    rescue.push("--no-rollback");
    if assert_foreign_service_refusal(
        &installed.recovery,
        Path::new(&installed.daemon),
        state,
        &[&installed.upgrade(), &rescue, &["rollback"]],
    ) {
        assert!(
            !executed.exists(),
            "binding refusal executed the prior binary"
        );
        return;
    }

    assert!(
        !invoke(&installed.recovery, state, &installed.upgrade())
            .status
            .success()
    );
    assert!(executed.exists());
    assert_eq!(fs::read_to_string(&installed.daemon).unwrap(), prior);
    fs::remove_file(&executed).unwrap();

    let status = json(&installed.recovery, state, &rescue);
    assert_eq!(status["phase"], "swapped");
    assert!(status["prior_format"].is_null());
    assert!(!executed.exists());
    let candidate = fs::read(&installed.daemon).unwrap();
    assert!(
        !invoke(&installed.recovery, state, &["rollback"])
            .status
            .success()
    );
    assert_eq!(fs::read(&installed.daemon).unwrap(), candidate);
    assert!(!executed.exists());
}
