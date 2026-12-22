use super::*;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, Permissions},
    io::{BufRead, BufReader, Write},
    os::unix::{fs::PermissionsExt, net::UnixListener},
    process::{Command as Process, Output},
    sync::mpsc,
};

fn private_file(path: &Path, bytes: &[u8], mode: u32) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

const FIXTURE_COMPLETED: &str = "recovery fixture assertions completed";

fn run_recovery_fixture(name: &str) -> Output {
    Process::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            name,
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .output()
        .unwrap()
}

fn recovery_fixture_completed(output: &Output) -> bool {
    output.status.success()
        && String::from_utf8_lossy(&output.stdout)
            .lines()
            .any(|line| line.ends_with(FIXTURE_COMPLETED))
}

fn assert_recovery_fixture(name: &str) {
    // A sibling test can fork while a flock is held and retain the open file
    // description until exec. Run the lock-sensitive assertions in their own process.
    let output = run_recovery_fixture(name);
    assert!(
        recovery_fixture_completed(&output),
        "{name} did not complete ({}), stdout={:?}, stderr={:?}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

#[test]
fn recovery_fixture_rejects_a_filter_that_runs_no_test() {
    let output = run_recovery_fixture("recovery::tests::absent_recovery_fixture");
    assert!(output.status.success());
    assert!(!recovery_fixture_completed(&output));
}

#[test]
fn verify_uses_paused_health_then_stops_exact_manager_before_recording_verification() {
    assert_recovery_fixture("recovery::tests::verification_assertions");
}

#[test]
#[ignore = "run alone by the verification test"]
fn verification_assertions() {
    let dir = tempfile::Builder::new()
        .prefix("tad-verify-")
        .tempdir_in("/tmp")
        .unwrap();
    fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
    let root = Root::open(dir.path()).unwrap();
    let home = std::env::home_dir().unwrap();
    let installed = tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(home)
        .unwrap();
    let installed_path = installed.path().canonicalize().unwrap();
    let daemon = installed_path.join("tix-agentd");
    let candidate = installed_path.join("candidate");
    let prior_bytes = b"#!/bin/sh\n[ \"$1\" = --recovery-format ] && printf '1\\n'\n";
    let candidate_bytes = b"#!/bin/sh\n[ \"$1\" = --recovery-format ] && printf '2\\n'\n";
    private_file(&daemon, prior_bytes, 0o700);
    private_file(&candidate, candidate_bytes, 0o700);
    private_file(&root.path().join("config.json"), br#"{"agents":[]}"#, 0o600);
    {
        let _recovery = recovery_guard::exclusive(&root).unwrap();
        recovery_guard::set_paused(&root, true).unwrap();
    }

    // The unit fixture stands in for a matching installed definition.
    let verify_fixture_binding = |checked_root: &Root, checked_daemon: &Path| {
        assert_eq!(checked_root.path(), root.path());
        assert_eq!(checked_daemon, daemon);
        Ok(())
    };
    operate(
        &root,
        &daemon,
        Command::Upgrade {
            candidate,
            sha256: format!("{:x}", Sha256::digest(candidate_bytes)),
            format_floor: 1,
            no_rollback: false,
        },
        |_| panic!("upgrade must not call the manager"),
        verify_fixture_binding,
    )
    .unwrap();
    assert!(recovery_guard::upgrade_pending(&root).unwrap());
    let rejected = operate(
        &root,
        &daemon,
        Command::Verify,
        |_| panic!("verify must not touch the manager before authenticated health"),
        |_, _| panic!("verify must not check the binding before authenticated health"),
    )
    .unwrap_err();
    assert_eq!(rejected.to_string(), "daemon is not running");

    let lock = root.lock().unwrap();
    let lifetime = recovery_guard::running_executable(&daemon).unwrap();
    {
        let _read = recovery_guard::inspect_lock(&root).unwrap();
        assert_eq!(
            inspect_upgrade(&daemon).unwrap().unwrap().phase,
            Phase::Swapped
        );
    }
    let listener = UnixListener::bind(root.socket()).unwrap();
    let socket = crate::files::SocketPath::secure(root.socket()).unwrap();
    let (stop_tx, stop_rx) = mpsc::channel();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = String::new();
        BufReader::new(&stream).read_line(&mut request).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&request).unwrap()["command"],
            "recovery_health"
        );
        writeln!(
            stream,
            "{{\"pid\":100,\"revision\":0,\"paused\":true,\"agents\":[]}}"
        )
        .unwrap();
        stop_rx.recv_timeout(Duration::from_secs(4)).unwrap();
        drop((socket, lock, lifetime));
    });
    let mut server = Some(server);
    operate(
        &root,
        &daemon,
        Command::Verify,
        |action| {
            assert!(matches!(action, Action::Stop));
            stop_tx.send(()).unwrap();
            server.take().unwrap().join().unwrap();
            Ok(())
        },
        verify_fixture_binding,
    )
    .unwrap();
    assert!(recovery_guard::paused(&root).unwrap());
    assert!(!recovery_guard::upgrade_pending(&root).unwrap());
    let _recovery = recovery_guard::exclusive(&root).unwrap();
    let _stopped = root.lock().unwrap();
    let _binary = recovery_guard::executable_lock(&daemon, true).unwrap();
    assert_eq!(
        Upgrade::new(&daemon)
            .unwrap()
            .status()
            .unwrap()
            .unwrap()
            .phase,
        Phase::Verified
    );
    println!("{FIXTURE_COMPLETED}");
}

#[test]
fn supervised_upgrade_is_explicit_and_requires_rollback() {
    let args = [
        "recover",
        "--root",
        "/private",
        "supervise-upgrade",
        "--candidate",
        "/candidate",
        "--sha256",
        "digest",
    ];
    assert!(Cli::try_parse_from(args).is_ok());
    assert!(Cli::try_parse_from(args.into_iter().chain(["--no-rollback"])).is_err());
}

#[test]
fn supervised_paused_health_verifies_rolls_back_or_holds() {
    assert_recovery_fixture("recovery::tests::supervised_health_assertions");
}

#[test]
#[ignore = "run alone by the supervised recovery test"]
fn supervised_health_assertions() {
    use super::supervise::{Candidate, Health};
    use std::cell::RefCell;
    for (health, phase, message) in [
        (Health::Passed, Phase::Verified, None),
        (
            Health::Rejected,
            Phase::RolledBack,
            Some("candidate failed paused health; prior executable restored"),
        ),
        (
            Health::Deadline,
            Phase::RolledBack,
            Some("candidate health timed out; prior executable restored"),
        ),
        (
            Health::Unknown,
            Phase::Swapped,
            Some("candidate health is unknown; reconcile the paused update"),
        ),
    ] {
        let dir = tempfile::Builder::new()
            .prefix("tad-supervise-")
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in("/tmp")
            .unwrap();
        let root = Root::open(dir.path()).unwrap();
        let installed = tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in(std::env::home_dir().unwrap())
            .unwrap();
        let installed = installed.path().canonicalize().unwrap();
        let daemon = installed.join("tix-agentd");
        let path = installed.join("candidate");
        let prior = b"#!/bin/sh\nprintf '1\\n'\n";
        let next = b"#!/bin/sh\nprintf '2\\n'\n";
        private_file(&daemon, prior, 0o700);
        private_file(&path, next, 0o700);
        let sha256 = format!("{:x}", Sha256::digest(next));
        let candidate = || Candidate {
            path: &path,
            sha256: &sha256,
            format_floor: 1,
        };
        let desired = root.path().join("config.json");
        private_file(&desired, br#"{"agents":[]}"#, 0o600);
        let _recovery = recovery_guard::exclusive(&root).unwrap();
        recovery_guard::set_paused(&root, true).unwrap();
        let calls = RefCell::new(Vec::new());
        let manage = |action| {
            assert_eq!(fs::read(&daemon).unwrap(), next);
            assert!(recovery_guard::upgrade_pending(&root).unwrap());
            calls.borrow_mut().push(action);
            Ok(())
        };
        let bind = |checked: &Root, binary: &Path| {
            assert_eq!(checked.path(), root.path());
            assert_eq!(binary, daemon);
            Ok(())
        };
        let result = supervise::run(&root, &daemon, candidate(), &mut { manage }, &bind, || {
            assert!(matches!(calls.borrow().as_slice(), [Action::Start]));
            assert_eq!(
                Upgrade::new(&daemon)
                    .unwrap()
                    .status()
                    .unwrap()
                    .unwrap()
                    .phase,
                Phase::Swapped
            );
            health
        });
        if let Some(message) = message {
            assert_eq!(result.unwrap_err().to_string(), message);
        } else {
            assert_eq!(result.unwrap().phase, Phase::Verified);
        }
        assert!(matches!(
            calls.borrow().as_slice(),
            [Action::Start, Action::Stop]
        ));
        assert_eq!(
            Upgrade::new(&daemon)
                .unwrap()
                .status()
                .unwrap()
                .unwrap()
                .phase,
            phase
        );
        assert_eq!(
            recovery_guard::upgrade_pending(&root).unwrap(),
            phase == Phase::Swapped
        );
        assert!(recovery_guard::paused(&root).unwrap());
        assert_eq!(fs::read(&desired).unwrap(), br#"{"agents":[]}"#);
        assert_eq!(
            fs::read(&daemon).unwrap(),
            if phase == Phase::RolledBack {
                prior
            } else {
                next
            }
        );
        if phase == Phase::Swapped {
            assert!(
                supervise::run(
                    &root,
                    &daemon,
                    candidate(),
                    &mut |_| panic!("must not start"),
                    &bind,
                    || panic!("must not probe")
                )
                .is_err()
            );
        }
    }
    println!("{FIXTURE_COMPLETED}");
}

#[test]
fn missing_paused_health_socket_times_out() {
    let dir = tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();
    let root = Root::open(dir.path()).unwrap();
    assert_eq!(
        supervise::health(&root, Duration::from_millis(20)),
        supervise::Health::Deadline
    );
}

#[test]
fn paused_socket_health_distinguishes_negative_and_unknown_replies() {
    use super::supervise::Health;
    for (reply, expected) in [
        (
            r#"{"pid":100,"revision":0,"paused":true,"agents":[]}"#,
            Health::Passed,
        ),
        (
            r#"{"error":"invalid accepted recovery state"}"#,
            Health::Rejected,
        ),
        (
            r#"{"pid":100,"revision":0,"paused":false,"agents":[]}"#,
            Health::Unknown,
        ),
        ("invalid frame", Health::Unknown),
    ] {
        let dir = tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in("/tmp")
            .unwrap();
        let root = Root::open(dir.path()).unwrap();
        let _lock = root.lock().unwrap();
        let listener = UnixListener::bind(root.socket()).unwrap();
        let _socket = crate::files::SocketPath::secure(root.socket()).unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = String::new();
            BufReader::new(&stream).read_line(&mut request).unwrap();
            assert_eq!(request.trim(), r#"{"command":"recovery_health"}"#);
            writeln!(stream, "{reply}").unwrap();
        });
        assert_eq!(supervise::health(&root, Duration::from_secs(1)), expected);
        server.join().unwrap();
    }
}

#[test]
fn ci_enrollment_blocks_rollback_to_format_one() {
    assert_recovery_fixture("recovery::tests::ci_enrollment_rollback_assertions");
}

#[test]
#[ignore = "run alone by the CI enrollment rollback test"]
fn ci_enrollment_rollback_assertions() {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
    let root = Root::open(dir.path()).unwrap();
    let installed = tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(std::env::home_dir().unwrap())
        .unwrap();
    let directory = installed.path().canonicalize().unwrap();
    let daemon = directory.join("tix-agentd");
    let candidate = directory.join("candidate");
    let prior_bytes = b"#!/bin/sh\n[ \"$1\" = --recovery-format ] && printf '1\\n'\n";
    let candidate_bytes = b"#!/bin/sh\n[ \"$1\" = --recovery-format ] && printf '2\\n'\n";
    private_file(&daemon, prior_bytes, 0o700);
    private_file(&candidate, candidate_bytes, 0o700);
    let upgrade = Upgrade::new(&daemon).unwrap();
    upgrade
        .install(
            &candidate,
            &format!("{:x}", Sha256::digest(candidate_bytes)),
            1,
            probe::format,
        )
        .unwrap();
    upgrade.verify().unwrap();

    let config = root.path().join("config.json");
    private_file(&config, br#"{"agents":[]}"#, 0o600);
    assert_eq!(effective_format_floor(&root, 1).unwrap(), 1);
    let runtime = crate::runtime().unwrap();
    runtime.block_on(async {
        let control = async {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            loop {
                if protocol::client(&root, Request::Status).await.is_ok() {
                    break;
                }
                assert!(tokio::time::Instant::now() < deadline, "daemon did not start");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let enrolled = serde_json::json!({"agents":[{"id":"ci","ci":{
                "npub":"npub1ccz8l9zpa47k6vz9gphftsrumpw80rjt3nhnefat4symjhrsnmjs38mnyd",
                "issuer_npub":"npub10xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqpkge6d",
                "audience":"fixture",
                "capacity":1,
                "bindings":[{"project":"fixture","policy_sha256":"a".repeat(64),"check":"build","platform":"linux/arm64","image":format!("sha256:{}","b".repeat(64))}]
            }}]});
            private_file(&config, &serde_json::to_vec(&enrolled).unwrap(), 0o600);
            protocol::client(&root, Request::Reload).await.unwrap();
            assert!(root.accepted_desired().unwrap().unwrap().config.agents[0].ci.is_some());

            assert_eq!(effective_format_floor(&root, 1).unwrap(), 2);

            // The watermark remains after the last listener is removed.
            private_file(&config, br#"{"agents":[]}"#, 0o600);
            protocol::client(&root, Request::Reload).await.unwrap();
            protocol::client(&root, Request::Stop).await.unwrap();
        };
        let (daemon, ()) = tokio::join!(crate::daemon::run(&root), control);
        daemon.unwrap();
    });

    {
        let _recovery = recovery_guard::exclusive(&root).unwrap();
        recovery_guard::set_paused(&root, true).unwrap();
    }
    let refusal = operate(
        &root,
        &daemon,
        Command::Rollback { format_floor: 1 },
        |_| panic!("rollback must not call the manager"),
        |_, _| Ok(()),
    )
    .unwrap_err();
    assert_eq!(
        refusal.to_string(),
        "executable recovery format 1 is below required format 2"
    );
    assert_eq!(fs::read(&daemon).unwrap(), candidate_bytes);
    assert_eq!(upgrade.status().unwrap().unwrap().format_floor, 2);
    println!("{FIXTURE_COMPLETED}");
}
