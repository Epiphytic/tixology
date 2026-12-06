use serde_json::Value;
use std::{
    fs,
    io::Write,
    net::TcpListener,
    path::PathBuf,
    process::{Command, Output, Stdio},
};

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).unwrap();
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("tix-trace-{}", hex::encode(nonce)));
        for path in ["repo", "other", "state"] {
            fs::create_dir_all(root.join(path)).unwrap();
        }
        for path in ["repo", "other"] {
            assert!(
                Command::new("git")
                    .args(["init", "-q"])
                    .current_dir(root.join(path))
                    .status()
                    .unwrap()
                    .success()
            );
        }
        Self(root)
    }

    fn command(&self, repo: &str, origin: &str, args: &[&str]) -> Command {
        let mut command = self.local_command(repo);
        command
            .args(["--origin", origin, "--project", "fixture"])
            .args(args);
        command
    }

    fn local_command(&self, repo: &str) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_tix"));
        command
            .current_dir(self.0.join(repo))
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", &self.0)
            .env("XDG_CONFIG_HOME", &self.0)
            .env("XDG_STATE_HOME", self.0.join("state"))
            .env("TIXOLOGY_SECRET_KEY", format!("{:064}", 1));
        command
    }

    fn cli(&self, repo: &str, origin: &str, args: &[&str]) -> Output {
        self.command(repo, origin, args).output().unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn json(output: Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn trace_records_the_invocation_and_request_only_in_the_enrolled_checkout() {
    let fixture = Fixture::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let pubkey = fixture.cli("repo", &origin, &["pubkey"]);
    assert!(pubkey.status.success());
    assert_eq!(fs::read_dir(fixture.0.join("state")).unwrap().count(), 0);

    json(fixture.cli("repo", &origin, &["trace", "enable"]));
    let coverage = json(fixture.cli("repo", &origin, &["trace", "report"]))["coverage"].clone();
    assert_eq!(coverage["known_dropped_events"], 0);
    assert_eq!(coverage["known_evicted_events"], 0);
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        use std::io::{BufRead, BufReader};
        let mut reader = BufReader::new(&mut stream);
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                break;
            }
        }
        stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 15\r\n\r\nresponse-secret")
            .unwrap();
    });
    let failed = fixture.cli(
        "repo",
        &origin,
        &["--debug", "request", "GET", "/route-secret"],
    );
    server.join().unwrap();
    assert_eq!(failed.status.code(), Some(1));
    assert!(failed.stdout.is_empty());
    let stderr = String::from_utf8(failed.stderr).unwrap();
    let debug: Vec<_> = stderr
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .collect();
    assert!(
        debug
            .iter()
            .any(|event| event["kind"] == "request" && event["http_status"] == 404)
    );
    assert!(
        debug
            .iter()
            .all(|event| !event.to_string().contains("secret"))
    );
    let export = json(fixture.cli("repo", &origin, &["trace", "export", "--include-private"]));
    let events = export["events"].as_array().unwrap();
    let invocations: Vec<_> = events
        .iter()
        .filter(|event| event["kind"] == "invocation")
        .collect();
    assert_eq!(invocations.len(), 1);
    let invocation = invocations[0];
    assert_eq!(invocation["command"], serde_json::json!(["request"]));
    assert_eq!(invocation["outcome"], "failure");
    assert_eq!(invocation["exit_status"], 1);
    assert!(invocation["elapsed_us"].as_u64().unwrap() > 0);
    assert!(events.iter().any(|event| event["kind"] == "request"
        && event["invocation_id"] == invocation["invocation_id"]
        && event["request_route"] == "<custom>"
        && event["http_status"] == 404));
    assert!(!export.to_string().contains("secret"));

    assert_eq!(
        json(fixture.cli("other", &origin, &["trace", "inspect"]))["enabled"],
        false
    );
    json(fixture.cli("repo", &origin, &["trace", "disable"]));
    assert_eq!(
        fixture.cli("repo", &origin, &["pubkey"]).stdout,
        pubkey.stdout
    );
    let disabled = json(fixture.cli("repo", &origin, &["trace", "export", "--include-private"]));
    assert_eq!(disabled["events"].as_array().unwrap().len(), events.len());
    json(fixture.cli("repo", &origin, &["trace", "purge"]));
    assert_eq!(
        json(fixture.cli("repo", &origin, &["trace", "export", "--include-private"]))["events"],
        serde_json::json!([])
    );
}

#[test]
fn plugin_record_keeps_prompt_text_private_and_redacts_known_secrets() {
    let fixture = Fixture::new();
    let origin = "http://127.0.0.1:49152";
    let args = [
        "trace",
        "record",
        "prompt",
        "--host",
        "codex",
        "--role",
        "user",
        "--coverage",
        "partial",
        "--revision",
        "2",
    ];
    let mut disabled = fixture
        .command("repo", origin, &args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    // Keep the writer open so a reader would block waiting for EOF.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while disabled.try_wait().unwrap().is_none() {
        if std::time::Instant::now() >= deadline {
            disabled.kill().unwrap();
            disabled.wait().unwrap();
            panic!("disabled collector tried to read prompt input");
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(
        json(disabled.wait_with_output().unwrap())["recorded"],
        false
    );
    json(fixture.cli("repo", origin, &["trace", "enable"]));
    let mut child = fixture
        .command("repo", origin, &args)
        .env(
            "TIXOLOGY_TRACE_RUN_ID",
            "32161d7f-f89f-4f86-ab52-25004a158aba",
        )
        .env("TIXOLOGY_TRACE_TICKET_ID", "fixture-ticket")
        .env("TIXOLOGY_LEASE_TOKEN", "lease-token-sentinel")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"First line\nSecond line lease-token-sentinel\n")
        .unwrap();
    assert_eq!(json(child.wait_with_output().unwrap())["recorded"], true);
    let shareable = json(fixture.cli("repo", origin, &["trace", "export"]));
    for marker in ["First line", "Second line", "fixture-ticket", "32161d7f"] {
        assert!(!shareable.to_string().contains(marker));
    }
    let private = json(fixture.cli("repo", origin, &["trace", "export", "--include-private"]));
    let event = &private["events"][0];
    assert_eq!(event["kind"], "prompt");
    assert_eq!(event["coverage"], "partial");
    assert_eq!(event["role"], "user");
    assert_eq!(event["host"], "codex");
    assert_eq!(event["ticket_revision"], "2");
    assert_eq!(event["ticket_id"], "fixture-ticket");
    assert_eq!(event["run_id"], "32161d7ff89f4f86ab5225004a158aba");
    assert_eq!(
        event["private_text"],
        "First line\nSecond line [REDACTED]\n"
    );
}

#[test]
fn unrelated_failed_invocation_keeps_its_stderr_when_another_checkout_has_traces() {
    let fixture = Fixture::new();
    let origin = "http://127.0.0.1:49152";
    let args = [
        "--identity-file",
        "missing-identity",
        "status",
        "fixture-ticket",
    ];
    // Omit an explicit target to exercise pointer resolution by the collector.
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_tix"))
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", &fixture.0)
            .env("XDG_STATE_HOME", fixture.0.join("state"))
            .current_dir(fixture.0.join("other"))
            .args(args)
            .output()
            .unwrap()
    };
    let expected = run();
    assert!(!expected.status.success());
    json(fixture.cli("repo", origin, &["trace", "enable"]));
    let actual = run();
    assert_eq!(actual.status, expected.status);
    assert_eq!(actual.stdout, expected.stdout);
    assert_eq!(actual.stderr, expected.stderr);
}

#[test]
fn watch_control_frames_do_not_look_like_task_notifications() {
    use tungstenite::{
        Message,
        protocol::{CloseFrame, frame::coding::CloseCode},
    };
    let fixture = Fixture::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    json(fixture.cli("repo", &origin, &["trace", "enable"]));
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let mut ws = tungstenite::accept(stream).unwrap();
        ws.send(Message::Ping(vec![42].into())).unwrap();
        ws.send(Message::Text(r#"{"status":"ready"}"#.into()))
            .unwrap();
        assert_eq!(ws.read().unwrap(), Message::Pong(vec![42].into()));
        ws.close(Some(CloseFrame {
            code: CloseCode::Normal,
            reason: "".into(),
        }))
        .unwrap();
        assert!(matches!(
            ws.read(),
            Ok(Message::Close(_)) | Err(tungstenite::Error::ConnectionClosed)
        ));
    });
    let output = fixture.cli("repo", &origin, &["watch", "--task", "fixture-ticket"]);
    server.join().unwrap();
    assert_eq!(json(output)["status"], "ready");
    let value = json(fixture.cli("repo", &origin, &["trace", "export", "--include-private"]));
    let waits: Vec<_> = value["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["kind"] == "wait")
        .filter_map(|event| event["outcome"].as_str())
        .collect();
    assert_eq!(
        waits
            .iter()
            .filter(|&&outcome| outcome == "notification")
            .count(),
        1
    );
    assert!(waits.contains(&"closed"));
}

#[test]
fn enabled_truncated_prompt_drains_the_pipe_and_marks_the_input_partial() {
    let fixture = Fixture::new();
    let origin = "http://127.0.0.1:49152";
    json(fixture.cli("repo", origin, &["trace", "enable"]));
    let mut child = fixture
        .command(
            "repo",
            origin,
            &["trace", "record", "prompt", "--host", "codex"],
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    input.write_all(b"Complete first line\n").unwrap();
    input.write_all(&vec![b'x'; 2 * 1024 * 1024]).unwrap();
    drop(input);
    assert_eq!(json(child.wait_with_output().unwrap())["recorded"], true);
    let result = json(fixture.cli("repo", origin, &["trace", "export", "--include-private"]));
    assert_eq!(result["events"][0]["coverage"], "partial");
    assert_eq!(result["events"][0]["private_text"], "Complete first line\n");
}

#[test]
fn help_and_version_are_counted_in_the_enrolled_project_without_changing_output() {
    let fixture = Fixture::new();
    let origin = "http://127.0.0.1:49152";
    let calls: &[(&[&str], &str)] = &[
        (&["--help"], "help"),
        (&["credentials", "gc", "--help"], "help"),
        (&["help", "credentials", "gc"], "help"),
        (&["-V"], "version"),
    ];
    let baseline: Vec<_> = calls
        .iter()
        .map(|(args, _)| fixture.cli("repo", origin, args))
        .collect();
    assert!(baseline.iter().all(|output| output.status.success()));
    assert_eq!(fs::read_dir(fixture.0.join("state")).unwrap().count(), 0);

    json(fixture.cli("repo", origin, &["trace", "enable"]));
    for ((args, _), expected) in calls.iter().zip(&baseline) {
        let actual = fixture.cli("repo", origin, args);
        assert_eq!(actual.status, expected.status);
        assert_eq!(actual.stdout, expected.stdout);
        assert_eq!(actual.stderr, expected.stderr);
    }
    assert!(fixture.cli("other", origin, &["--help"]).status.success());
    assert!(
        fixture
            .cli("repo", "http://127.0.0.1:49153", &["--version"])
            .status
            .success()
    );

    assert!(
        fixture
            .cli(
                "repo",
                origin,
                &[
                    "credentials",
                    "gc",
                    "--project",
                    "nested-project-sentinel",
                    "--help"
                ]
            )
            .status
            .success()
    );
    let export = json(fixture.cli("repo", origin, &["trace", "export", "--include-private"]));
    assert!(!export.to_string().contains("nested-project-sentinel"));
    let events = export["events"].as_array().unwrap();
    let completed: Vec<_> = events
        .iter()
        .filter(|event| event["kind"] == "invocation")
        .collect();
    assert_eq!(completed.len(), calls.len());
    for (event, (_, command)) in completed.iter().zip(calls) {
        assert_eq!(event["command"], serde_json::json!([command]));
        assert_eq!(event["exit_status"], 0);
        assert!(
            events
                .iter()
                .any(|start| start["kind"] == "invocation_start"
                    && start["invocation_id"] == event["invocation_id"])
        );
    }
    let report = json(fixture.cli("repo", origin, &["trace", "report"]));
    let groups = report["invocations"]["groups"].as_array().unwrap();
    assert!(
        groups
            .iter()
            .any(|group| group["command"] == "help" && group["count"] == 3)
    );
    assert!(
        groups
            .iter()
            .any(|group| group["command"] == "version" && group["count"] == 1)
    );
}

#[test]
fn recovery_report_is_available_without_profiling_or_credentials() {
    let fixture = Fixture::new();
    let origin = "https://example.test";
    let run = "0123456789abcdef0123456789abcdef";
    let output = fixture
        .command(
            "repo",
            origin,
            &[
                "trace",
                "recovery-report",
                "--since-ms",
                "42",
                "--run-id",
                run,
            ],
        )
        .env_remove("TIXOLOGY_SECRET_KEY")
        .output()
        .unwrap();
    assert!(output.stderr.is_empty(), "{:?}", output);
    let report = json(output);
    assert_eq!(report["format"], 1);
    assert_eq!(report["scope"]["since_ms"], 42);
    assert_eq!(report["scope"]["kind"], "checkout_project");
    assert_eq!(report["scope"]["run_filtered"], true);
    assert_eq!(report["events"], serde_json::json!([]));
    assert_eq!(report["issues"], serde_json::json!([]));
    assert_eq!(fs::read_dir(fixture.0.join("state")).unwrap().count(), 0);
}

#[test]
fn recovery_journal_records_early_and_parse_failures_in_local_scope() {
    let fixture = Fixture::new();
    let run = "0123456789abcdef0123456789abcdef";
    let command = |repo| {
        let mut command = fixture.local_command(repo);
        command.env("TIXOLOGY_RECOVERY_RUN_ID", run);
        command
    };
    let quiet = command("repo").args(["pubkey"]).output().unwrap();
    assert!(quiet.status.success());
    assert!(quiet.stderr.is_empty());
    assert_eq!(fs::read_dir(fixture.0.join("state")).unwrap().count(), 0);

    assert!(
        !command("repo")
            .arg("ready")
            .output()
            .unwrap()
            .status
            .success()
    );
    let invalid = command("repo")
        .args(["status", "--fixture-private-argument"])
        .output()
        .unwrap();
    assert!(!invalid.status.success());
    let report = json(
        command("repo")
            .args(["trace", "recovery-report", "--run-id", run])
            .output()
            .unwrap(),
    );
    assert_eq!(report["scope"]["kind"], "checkout_local");
    let events = report["events"].as_array().unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["command"], serde_json::json!(["ready"]));
    assert_eq!(events[0]["reason"], "action_required");
    assert_eq!(events[0]["exit_status"], 2);
    assert_eq!(events[1]["command"], serde_json::json!(["parse"]));
    assert_eq!(events[1]["reason"], "invalid_arguments");
    assert!(!report.to_string().contains("fixture-private-argument"));
    let other = json(
        command("other")
            .args(["trace", "recovery-report", "--local"])
            .output()
            .unwrap(),
    );
    assert_eq!(other["events"], serde_json::json!([]));
}

#[test]
fn recovery_journal_records_permanent_credentials_failure_in_resolved_project() {
    let fixture = Fixture::new();
    let origin = "https://example.test";
    let failed = fixture
        .command("repo", origin, &["status", "fixture-private-ticket"])
        .env("TIXOLOGY_SECRET_KEY", "fixture-private-key")
        .output()
        .unwrap();
    assert!(!failed.status.success());
    let report = json(fixture.cli("repo", origin, &["trace", "recovery-report"]));
    assert!(!report.to_string().contains("fixture-private"));
    let events = report["events"].as_array().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["command"], serde_json::json!(["status"]));
    assert_eq!(events[0]["operation"], "command");
    assert_eq!(events[0]["outcome"], "permanent");
    assert_eq!(events[0]["exit_status"], 2);
    let local = json(fixture.cli("repo", origin, &["trace", "recovery-report", "--local"]));
    assert_eq!(local["events"], serde_json::json!([]));
    let other = json(fixture.cli("repo", "https://other.test", &["trace", "recovery-report"]));
    assert_eq!(other["events"], serde_json::json!([]));
}

#[test]
fn standalone_local_recovery_journals_are_directory_scoped() {
    let fixture = Fixture::new();
    for path in ["local-a", "local-b"] {
        fs::create_dir(fixture.0.join(path)).unwrap();
    }
    let failed = fixture
        .local_command("local-a")
        .arg("ready")
        .output()
        .unwrap();
    assert!(!failed.status.success());
    let report = |directory| {
        json(
            fixture
                .local_command(directory)
                .args(["trace", "recovery-report", "--local"])
                .output()
                .unwrap(),
        )
    };
    assert_eq!(report("local-a")["scope"]["kind"], "standalone_local");
    assert_eq!(report("local-a")["events"].as_array().unwrap().len(), 1);
    assert_eq!(report("local-b")["events"], serde_json::json!([]));
}

#[test]
fn recovery_report_resolves_federated_profile_origin_without_credentials() {
    let fixture = Fixture::new();
    let profiles = fixture.0.join("tixology/profiles");
    fs::create_dir_all(&profiles).unwrap();
    fs::write(
        profiles.join("oidc-fixture.json"),
        serde_json::json!({
            "kind": "oidc",
            "origin": "https://oidc-project.test",
            "server_profile": "oidc-server",
            "issuer": "https://issuer.test",
            "client_id": "fixture",
            "audience": "fixture",
        })
        .to_string(),
    )
    .unwrap();
    let command = || {
        let mut command = fixture.local_command("repo");
        command.args(["--profile", "oidc-fixture", "--project", "fixture"]);
        command
    };
    // Explicit environment credentials make selection fail without contacting
    // a provider. The profile has already supplied the resolved project origin.
    let failed = command()
        .args(["status", "private-ticket"])
        .output()
        .unwrap();
    assert_eq!(failed.status.code(), Some(2));
    let report = json(
        command()
            .env_remove("TIXOLOGY_SECRET_KEY")
            .args(["trace", "recovery-report"])
            .output()
            .unwrap(),
    );
    assert_eq!(report["scope"]["kind"], "checkout_project");
    assert_eq!(report["events"].as_array().unwrap().len(), 1);
    assert_eq!(
        report["events"][0]["command"],
        serde_json::json!(["status"])
    );
}
