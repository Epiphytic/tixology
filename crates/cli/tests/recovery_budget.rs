use std::{
    fs,
    net::TcpListener,
    process::Command,
    time::{Duration, Instant},
};

#[test]
fn caller_budget_shortens_transient_connection_failure_and_records_it() {
    let temp = std::env::temp_dir().join(format!("tix-recovery-budget-{}", std::process::id()));
    fs::create_dir_all(&temp).unwrap();
    let port = TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut command = Command::new(env!("CARGO_BIN_EXE_tix"));
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("TIXOLOGY_") {
            command.env_remove(name);
        }
    }
    command
        .current_dir(&temp)
        .env("XDG_STATE_HOME", &temp)
        .env("TIXOLOGY_RECOVERY_BUDGET_MS", "180")
        .env("TIXOLOGY_ORIGIN", format!("http://127.0.0.1:{port}"))
        .env("TIXOLOGY_PROJECT", "budgettest")
        .env("TIXOLOGY_SECRET_KEY", format!("{:064x}", 3));
    let start = Instant::now();
    let result = command.args(["read", "ticket"]).output().unwrap();
    let elapsed = start.elapsed();
    assert!(!result.status.success());
    assert!(
        elapsed >= Duration::from_millis(140) && elapsed < Duration::from_secs(2),
        "{elapsed:?}"
    );
    assert!(result.stdout.is_empty());
    let mut report = Command::new(env!("CARGO_BIN_EXE_tix"));
    let output = report
        .current_dir(&temp)
        .env("XDG_STATE_HOME", &temp)
        .env("TIXOLOGY_ORIGIN", format!("http://127.0.0.1:{port}"))
        .env("TIXOLOGY_PROJECT", "budgettest")
        .args(["trace", "recovery-report"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        report["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["unresolved"].as_u64().unwrap_or(0) != 0),
        "{report}"
    );
    fs::remove_dir_all(temp).unwrap();
}
