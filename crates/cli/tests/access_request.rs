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
