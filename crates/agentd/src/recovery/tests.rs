use super::*;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, Permissions},
    io::{BufRead, BufReader, Write},
    os::unix::{fs::PermissionsExt, net::UnixListener},
    sync::mpsc,
};

fn private_file(path: &Path, bytes: &[u8], mode: u32) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

#[test]
fn verify_uses_paused_health_then_stops_exact_manager_before_recording_verification() {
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
}
