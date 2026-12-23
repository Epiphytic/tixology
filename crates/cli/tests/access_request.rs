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
