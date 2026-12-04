//! Exercise the installed agent interface against the selected disposable runtime.
use serde_json::{Value, json};
use std::{
    cell::Cell,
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
    let signer = Cell::new(1u8);
    let expected_exit = Cell::new(0);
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
            .env("TIXOLOGY_SECRET_KEY", format!("{:064x}", signer.get()))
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
        assert_eq!(
            output.status.code(),
            Some(expected_exit.get()),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        if expected_exit.get() != 0 {
            assert!(output.stdout.is_empty());
            return Value::Null;
        }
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
    let child_key = tixology_identity::public_key(&format!("{:064x}", 2)).unwrap();
    run(
        &["handoff", "-"],
        Some(json!({
            "parent_id":"cli","idempotency_key":"child-work",
            "task":{"id":"child","path":"/task/cli/child/","title":"Child work"},
            "assignee":child_key, "grants":[{"id":"child-grant","parent_id":"root-task",
            "branch":"/task/cli/child/","actions":["read","claim"]}]
        })),
        None,
    );
    signer.set(2);
    let claim = run(&["claim", "child"], None, None);
    let child_token = claim["token"].as_str().unwrap();
    signer.set(1);
    let proposal = run(
        &["revise", "child", "--revision", "1", "--json", "-"],
        Some(json!({"title":"Use the revised CSV format"})),
        None,
    );
    let revision = proposal["pending_revision"]["revision"]
        .as_u64()
        .unwrap()
        .to_string();
    run(
        &["comment", "child", "Updated format available."],
        None,
        None,
    );
    signer.set(2);
    let feed = run(&["comments", "child"], None, None);
    assert_eq!(feed["updates"][0]["comment"], "Updated format available.");
    expected_exit.set(1);
    run(&["complete", "child"], None, Some(child_token));
    expected_exit.set(0);
    run(
        &["ack", "child", "--revision", &revision],
        None,
        Some(child_token),
    );
    let archived = run(&["revision", "child", "1"], None, None);
    assert_eq!(archived["task"]["title"], "Child work");
    run(
        &["complete", "child", "--revision", &revision],
        None,
        Some(child_token),
    );
    expected_exit.set(1);
    run(&["complete", "child"], None, Some(child_token));
}
