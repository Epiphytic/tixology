use std::process::Command;

#[test]
fn secret_runtime_exposes_manager_and_worker_commands() {
    let output = Command::new(env!("CARGO_BIN_EXE_tix"))
        .args(["secrets", "--help"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    for command in ["serve", "session", "fetch", "exec", "evict"] {
        assert!(stdout.contains(command), "missing command {command}");
    }
}

#[test]
fn worker_consumer_requires_an_active_session() {
    let output = Command::new(env!("CARGO_BIN_EXE_tix"))
        .env_clear()
        .env("TIXOLOGY_SECRET_KEY", "01".repeat(32))
        .args([
            "--origin",
            "http://127.0.0.1:1",
            "--project",
            "p",
            "secrets",
            "exec",
            "deploy",
            "--",
            "/usr/bin/true",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("no active worker secret session"),
        "{stderr}"
    );
}

#[test]
fn consumer_environment_names_are_declared_by_the_caller() {
    let output = Command::new(env!("CARGO_BIN_EXE_tix"))
        .args(["secrets", "exec", "--help"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("--env <NAME>"));
}
