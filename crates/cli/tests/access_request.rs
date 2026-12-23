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
