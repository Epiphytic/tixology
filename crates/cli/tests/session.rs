#![cfg(unix)]

use std::process::Command;

#[test]
fn an_inherited_session_with_a_missing_endpoint_never_falls_back_to_a_key() {
    let output = Command::new(env!("CARGO_BIN_EXE_tix"))
        .args([
            "--origin",
            "http://localhost:8080",
            "--project",
            "fixture",
            "pubkey",
        ])
        .env("TIXOLOGY_SESSION_SOCKET", "/nonexistent-tix-session/sock")
        .env("TIXOLOGY_SESSION_CAPABILITY", "0".repeat(64))
        .env("TIXOLOGY_SECRET_KEY", format!("{:064x}", 1))
        .env_remove("TIXOLOGY_PROFILE")
        .env_remove("TIXOLOGY_ACCESS_TOKEN")
        .env_remove("TIXOLOGY_DPOP_SECRET_KEY")
        .env_remove("TIXOLOGY_IDENTITY_FILE")
        .env_remove("TIXOLOGY_SITE")
        .env("XDG_CONFIG_HOME", "/nonexistent-tix-session")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("signing session"));
}

#[test]
fn checking_without_a_session_fails_without_using_native_storage() {
    let output = Command::new(env!("CARGO_BIN_EXE_tix"))
        .env_clear()
        .args(["session", "check"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("signing session is unavailable"));
}

#[cfg(target_os = "macos")]
#[test]
fn macos_fixture_requires_a_private_keychain_without_falling_back() {
    let output = Command::new(env!("CARGO_BIN_EXE_tix"))
        .env_clear()
        .env("TIXOLOGY_QA_KEYCHAIN_NONINTERACTIVE", "1")
        .args(["--profile", "fixture", "pubkey"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("fixture requires an explicit keychain")
    );
}

#[test]
fn losing_broker_variables_cannot_downgrade_a_session_with_local_bookkeeping() {
    let output = Command::new(env!("CARGO_BIN_EXE_tix"))
        .env_clear()
        .env("TIXOLOGY_SESSION_INVENTORY", "0".repeat(64))
        .env("TIXOLOGY_SECRET_KEY", format!("{:064x}", 1))
        .arg("pubkey")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("signing session is unavailable"));
}

#[test]
fn missing_session_target_fails_before_resolving_the_signing_profile() {
    let output = Command::new(env!("CARGO_BIN_EXE_tix"))
        .env_clear()
        .env("TIXOLOGY_QA_KEYCHAIN_NONINTERACTIVE", "1")
        .args([
            "--profile",
            "fixture",
            "session",
            "run",
            "--",
            "/usr/bin/false",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("requires an origin and project"));
}

#[test]
fn codex_requires_a_live_session_when_broker_variables_are_inherited() {
    for capability in [None, Some("0".repeat(64))] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_tix"));
        command
            .env_clear()
            .env("TIXOLOGY_SESSION_SOCKET", "/nonexistent-tix-session/sock")
            .env("TIXOLOGY_SECRET_KEY", format!("{:064x}", 1))
            .env("TIXOLOGY_RECOVERY_BUDGET_MS", "0")
            .args([
                "--origin",
                "http://localhost:8080",
                "--project",
                "fixture",
                "codex",
            ]);
        if let Some(capability) = capability {
            command
                .env("TIXOLOGY_SESSION_CAPABILITY", capability)
                .env("TIXOLOGY_SESSION_INVENTORY", "0".repeat(64));
        }
        let output = command.output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("signing session is unavailable"),
            "{:?}",
            output
        );
    }
}

#[test]
fn codex_directs_managed_launches_to_the_managed_launcher() {
    for marker in [
        "TIXOLOGY_TURN_BINDING",
        "TIXOLOGY_HOOK_ACTIVATION",
        "TIXOLOGY_AUTHORIZED_ATTEMPT",
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_tix"))
            .env_clear()
            .env(marker, "/nonexistent-tix-session/record")
            .arg("codex")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("agent-launch.py"),
            "{output:?}"
        );
    }
}

#[test]
fn codex_reuses_the_checked_broker_and_forwards_arguments_and_exit_status() {
    verify_codex_argument_passthrough(false);
}

#[test]
fn codex_embedded_release_launcher_preserves_unsupported_invocations() {
    verify_codex_argument_passthrough(true);
}

fn verify_codex_argument_passthrough(release_state: bool) {
    use std::{
        ffi::OsString,
        fs,
        io::{BufRead, BufReader, Write},
        os::unix::{ffi::OsStringExt, fs::PermissionsExt, net::UnixListener},
        process::Stdio,
        thread,
        time::{Duration, Instant},
    };

    let directory = tempfile::Builder::new()
        .prefix("tix-codex-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();
    let socket = directory.path().join("sock");
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();

    let codex = directory.path().join("codex");
    fs::write(
        &codex,
        r#"#!/bin/sh
test "$TIXOLOGY_SESSION_SOCKET" = "$EXPECTED_SOCKET" || exit 11
test "${TIXOLOGY_SECRET_KEY+x}" != x || exit 12
printf '%s\0' "$@"
exit 42
"#,
    )
    .unwrap();
    fs::set_permissions(&codex, fs::Permissions::from_mode(0o700)).unwrap();
    let args = [
        OsString::from("--project"),
        OsString::from("codex project"),
        OsString::from("--help"),
        OsString::from("--"),
        OsString::new(),
        OsString::from_vec(vec![0xff]),
    ];
    let capability = "1".repeat(64);
    let mut command = Command::new(env!("CARGO_BIN_EXE_tix"));
    command.env_clear().env("PATH", directory.path());
    if release_state {
        let python_path = std::env::var_os("PATH").unwrap_or_default();
        let path = std::env::join_paths(
            std::iter::once(directory.path().to_path_buf())
                .chain(std::env::split_paths(&python_path)),
        )
        .unwrap();
        let home = directory.path().join("codex-home");
        fs::create_dir_all(home.join("tixology-releases")).unwrap();
        command.env("PATH", path).env("CODEX_HOME", home);
    }
    let child = command
        .env("EXPECTED_SOCKET", &socket)
        .env("TIXOLOGY_SESSION_SOCKET", &socket)
        .env("TIXOLOGY_SESSION_CAPABILITY", &capability)
        .env("TIXOLOGY_SESSION_INVENTORY", "0".repeat(64))
        .env("TIXOLOGY_SECRET_KEY", format!("{:064x}", 1))
        .env("TIXOLOGY_RECOVERY_BUDGET_MS", "0")
        .args([
            "--origin",
            "http://localhost:8080",
            "--project",
            "codex",
            "codex",
        ])
        .args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(2);
    let mut connections = Vec::new();
    for (action, response) in [
        (
            serde_json::json!("PublicKey"),
            serde_json::json!({"Ok": "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"}),
        ),
        (
            serde_json::json!({"Check": {"target": "http://localhost:8080/projects/codex/", "lease": null}}),
            serde_json::json!({"Ok": null}),
        ),
    ] {
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) => {
                    let output = child.wait_with_output().unwrap();
                    panic!("broker did not receive {action}: {error}; {output:?}");
                }
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let mut line = String::new();
        BufReader::new(&stream).read_line(&mut line).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&line).unwrap(),
            serde_json::json!({"capability": capability, "profile": "default", "action": action}),
        );
        stream
            .write_all(format!("{response}\n").as_bytes())
            .unwrap();
        connections.push(stream);
    }

    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(42), "{output:?}");
    let expected: Vec<_> = args
        .iter()
        .flat_map(|arg| arg.as_encoded_bytes().iter().copied().chain([0]))
        .collect();
    assert_eq!(output.stdout, expected);
    assert!(output.stderr.is_empty(), "{output:?}");
}
