use std::process::Command;

#[test]
fn access_request_controls_are_exposed() {
    for subcommand in ["request", "status", "wait", "cancel"] {
        let output = Command::new(env!("CARGO_BIN_EXE_tix"))
            .env_clear()
            .args(["access", subcommand, "--help"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("--state"));
    }
}

#[test]
fn access_request_occupied_handoff_path_fails_before_creating_request_state() {
    let fixture = tempfile::tempdir().unwrap();
    let state = fixture.path().join("state.json");
    let handoff = fixture.path().join("handoff.json");
    std::fs::write(&handoff, "existing").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_tix"))
        .env_clear()
        .env("TIXOLOGY_QA_KEYCHAIN_NONINTERACTIVE", "1")
        .env(
            "TIXOLOGY_KEYCHAIN",
            fixture.path().join("nonexistent.keychain"),
        )
        .args([
            "--origin",
            "http://localhost:1",
            "--project",
            "fixture",
            "--profile",
            "fixture",
            "join",
            "--scope",
            "/task/",
            "--permission",
            "read",
            "--reason",
            "fixture",
            "--state",
        ])
        .arg(&state)
        .arg("--handoff-file")
        .arg(&handoff)
        .output()
        .unwrap();
    assert!(!output.status.success());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        error.contains("handoff destination already exists"),
        "{error}"
    );
    assert!(!state.exists());
    assert_eq!(std::fs::read_to_string(&handoff).unwrap(), "existing");
}

#[test]
fn administrator_commands_are_exposed() {
    for subcommand in [
        "list", "pending", "inspect", "approve", "deny", "grant", "revoke",
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_tix"))
            .env_clear()
            .args(["access", subcommand, "--help"])
            .output()
            .unwrap();
        assert!(output.status.success(), "missing access {subcommand}");
    }
}

#[test]
fn administrator_rejects_private_proof_from_an_untrusted_origin() {
    use std::io::Write;
    use std::process::Stdio;

    let mut child = Command::new(env!("CARGO_BIN_EXE_tix"))
        .env_clear()
        .args([
            "--origin",
            "http://localhost:1",
            "--project",
            "fixture",
            "access",
            "inspect",
            "--proof-stdin",
        ])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let token = "f".repeat(64);
    writeln!(
        child.stdin.take().unwrap(),
        "http://localhost:2/v1/deployment/request#access={token}"
    )
    .unwrap();
    let output = child.wait_with_output().unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(!output.status.success());
    assert!(stderr.contains("untrusted link origin"), "{stderr}");
    assert!(!stderr.contains(&token));
}

#[test]
fn administrator_requires_explicit_target_before_signer_selection() {
    let output = Command::new(env!("CARGO_BIN_EXE_tix"))
        .env_clear()
        .env("TIXOLOGY_ORIGIN", "http://localhost:1")
        .env("TIXOLOGY_PROJECT", "fixture")
        .args(["access", "list"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("requires explicit --origin and --project")
    );
}

fn administrator_fixture(
    args: &[&str],
    proof: &str,
    status: u16,
    response: &str,
) -> (String, std::process::Output) {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::process::Stdio;
    use std::time::Duration;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let response = response.to_owned();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut reader = BufReader::new(&mut socket);
        let mut target = String::new();
        reader.read_line(&mut target).unwrap();
        let mut length = 0;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if line == "\r\n" || line.is_empty() {
                break;
            }
            if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                length = value.trim().parse().unwrap();
            }
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        write!(socket, "HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}", response.len()).unwrap();
        target
    });
    let mut child = Command::new(env!("CARGO_BIN_EXE_tix"))
        .env_clear()
        .env("TIXOLOGY_SECRET_KEY", format!("{:064x}", 1))
        .args(["--origin", &origin, "--project", "fixture", "access"])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(proof.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    (server.join().unwrap(), output)
}

#[test]
fn administrator_retries_a_confirmed_decision_without_preview() {
    let digest = "f".repeat(64);
    let request = "a".repeat(48);
    let (target, output) = administrator_fixture(
        &[
            "approve",
            "--proof-stdin",
            "--parent",
            "working",
            "--scope",
            "/task/fixture/",
            "--permission",
            "read",
            "--expires-at",
            "1",
            "--operation-id",
            "lost-reply",
            "--confirm-digest",
            &digest,
        ],
        &request,
        200,
        r#"{"decision":"approved"}"#,
    );
    assert_eq!(
        target,
        "POST /v1/deployment/requests/decisions HTTP/1.1\r\n"
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn administrator_reports_gateway_failure_as_unknown_outcome() {
    let digest = "f".repeat(64);
    let request = "a".repeat(48);
    let (target, output) = administrator_fixture(
        &[
            "approve",
            "--proof-stdin",
            "--parent",
            "working",
            "--scope",
            "/task/fixture/",
            "--permission",
            "read",
            "--expires-at",
            "1",
            "--operation-id",
            "lost-reply",
            "--confirm-digest",
            &digest,
        ],
        &request,
        502,
        r#"{"decision":"approved"}"#,
    );
    assert_eq!(
        target,
        "POST /v1/deployment/requests/decisions HTTP/1.1\r\n"
    );
    assert!(
        output.status.code() == Some(3),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn administrator_escapes_control_characters_in_pending_output() {
    let (target, output) = administrator_fixture(
        &["pending"],
        "",
        200,
        "{\"requests\":[\"before\u{202e}after\u{85}\u{7f}\"]}",
    );
    assert!(target.contains("/requests/pending"));
    assert!(output.status.success());
    let json = String::from_utf8(output.stdout).unwrap();
    assert!(json.contains(r"before\u202eafter\u0085\u007f"), "{json:?}");
}

#[test]
fn administrator_reports_unusable_success_as_unknown_outcome() {
    for body in ["bad JSON".to_owned(), " ".repeat(512 * 1024 + 1)] {
        let (_, output) = administrator_fixture(&["pending"], "", 200, &body);
        assert_eq!(output.status.code(), Some(3), "{:?}", output.stderr);
    }
}
