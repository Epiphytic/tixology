//! Exercise the installed agent interface against the selected disposable runtime.
use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

#[test]
fn cli_can_claim_renew_and_finish_a_task() {
    let project = format!(
        "client-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let run = |args: &[&str], payload: Option<Value>, token: Option<&str>| {
        let mut command =
            Command::new(std::env::var("TIXOLOGY_TEST_CLI").expect("use python3 qa/run.py"));
        command
            .args(args)
            .env(
                "TIXOLOGY_ORIGIN",
                std::env::var("TIXOLOGY_TEST_URL").unwrap(),
            )
            .env("TIXOLOGY_PROJECT", &project)
            .env("TIXOLOGY_SECRET_KEY", format!("{:064x}", 1))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(token) = token {
            command.env("TIXOLOGY_LEASE_TOKEN", token);
        }
        let mut child = command.spawn().unwrap();
        if let Some(value) = payload {
            child
                .stdin
                .take()
                .unwrap()
                .write_all(value.to_string().as_bytes())
                .unwrap();
        }
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    run(&["bootstrap"], None, None);
    run(
        &["request", "POST", "/nodes", "--json", "-"],
        Some(json!({"id":"cli","path":"/task/cli/","title":"CLI work"})),
        None,
    );
    let ready = run(&["ready"], None, None);
    assert_eq!(ready[0]["id"], "cli");
    let claim = run(&["claim-next", "--lease-seconds", "30"], None, None);
    let token = claim["token"].as_str().unwrap();
    run(
        &["heartbeat", "cli", "--lease-seconds", "30"],
        None,
        Some(token),
    );
    run(&["complete", "cli"], None, Some(token));
    assert_eq!(run(&["ready"], None, None), json!([]));
}
