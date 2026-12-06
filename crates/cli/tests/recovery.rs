use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    process::{Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

const OK: &str = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}";

fn exchange(args: &[&str], script: &[(&str, &str)]) -> (Output, Duration) {
    exchange_with_budget(args, script, None)
}

fn exchange_with_budget(
    args: &[&str],
    script: &[(&str, &str)],
    budget: Option<&str>,
) -> (Output, Duration) {
    let workspace = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_tixology"));
    command
        .current_dir(workspace.path())
        .env("XDG_STATE_HOME", workspace.path().join("state"))
        .env("XDG_CONFIG_HOME", workspace.path().join("config"))
        .env_remove("TIXOLOGY_RECOVERY_BUDGET_MS")
        .env_remove("TIXOLOGY_PROFILE")
        .env_remove("TIXOLOGY_IDENTITY_FILE")
        .env_remove("TIXOLOGY_SESSION_SOCKET")
        .env_remove("TIXOLOGY_SESSION_CAPABILITY")
        .env_remove("TIXOLOGY_SITE")
        .env(
            "TIXOLOGY_ORIGIN",
            format!("http://{}", listener.local_addr().unwrap()),
        )
        .env("TIXOLOGY_PROJECT", "sample")
        .env("TIXOLOGY_SECRET_KEY", format!("{:064x}", 3))
        .env_remove("TIXOLOGY_ACCESS_TOKEN")
        .env_remove("TIXOLOGY_DPOP_SECRET_KEY")
        .env_remove("TIXOLOGY_TURN_BINDING")
        .env_remove("TIXOLOGY_LEASE_TOKEN")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(budget) = budget {
        command.env("TIXOLOGY_RECOVERY_BUDGET_MS", budget);
    }
    let start = Instant::now();
    let mut child = command.spawn().unwrap();
    let mut subscriptions = Vec::new();
    for (request, reply) in script {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(
                        child.try_wait().unwrap().is_none(),
                        "CLI exited before {request}"
                    );
                    assert!(Instant::now() < deadline, "CLI did not send {request}");
                    thread::sleep(Duration::from_millis(5));
                }
                Err(err) => panic!("{err}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut reader = BufReader::new(&mut stream);
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .unwrap_or_else(|error| panic!("{args:?} failed to send {request}: {error}"));
        assert_eq!(line.trim_end(), *request);
        let mut length = 0;
        let mut socket_key = None;
        loop {
            line.clear();
            assert_ne!(reader.read_line(&mut line).unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            if let Some((key, value)) = line.split_once(':') {
                if key.eq_ignore_ascii_case("content-length") {
                    length = value.trim().parse().unwrap();
                } else if key.eq_ignore_ascii_case("sec-websocket-key") {
                    socket_key = Some(value.trim().to_string());
                }
            }
        }
        reader.read_exact(&mut vec![0; length]).unwrap();
        if *reply == "upgrade" {
            let accept = tungstenite::handshake::derive_accept_key(socket_key.unwrap().as_bytes());
            write!(stream, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").unwrap();
            subscriptions.push(stream);
        } else {
            stream.write_all(reply.as_bytes()).unwrap();
        }
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while child.try_wait().unwrap().is_none() {
        if listener.accept().is_ok() || Instant::now() >= deadline {
            child.kill().unwrap();
            let output = child.wait_with_output().unwrap();
            panic!("CLI sent an extra request or failed to finish: {output:?}");
        }
        thread::sleep(Duration::from_millis(5));
    }
    let output = child.wait_with_output().unwrap();
    (output, start.elapsed())
}

#[test]
fn read_recovers_quietly_from_retry_after_and_a_truncated_body() {
    const GET: &str = "GET /projects/sample/nodes/doc HTTP/1.1";
    let (output, elapsed) = exchange(
        &["read", "doc"],
        &[
            (
                GET,
                "HTTP/1.1 429 Too Many Requests\r\nConnection: close\r\nRetry-After: 1\r\nContent-Length: 0\r\n\r\n",
            ),
            (
                GET,
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 30\r\n\r\n{\"partial\":",
            ),
            (GET, OK),
        ],
    );
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"{}\n");
    assert!(output.stderr.is_empty());
    assert!(elapsed >= Duration::from_secs(1));
    eprintln!("429, truncated body, then success took {elapsed:?}");
}

#[test]
fn ordinary_conflict_fails_immediately() {
    let (output, elapsed) = exchange(
        &["read", "doc"],
        &[(
            "GET /projects/sample/nodes/doc HTTP/1.1",
            "HTTP/1.1 409 Conflict\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
        )],
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
}

#[test]
fn a_408_mutation_observes_the_ticket_without_replaying_the_write() {
    const CLAIM: &str = "POST /projects/sample/tasks/doc/claim HTTP/1.1";
    let (output, _) = exchange(
        &["claim", "doc"],
        &[
            (
                CLAIM,
                "HTTP/1.1 408 Request Timeout\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            ),
            ("GET /projects/sample/tasks/doc/status HTTP/1.1", OK),
        ],
    );
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert!(output.stdout.is_empty());
}

#[test]
fn zero_budget_permits_first_http_and_queue_reads_but_no_retry() {
    const GET: &str = "GET /projects/sample/nodes/doc HTTP/1.1";
    const LIST: &str = "GET /projects/sample/proposals HTTP/1.1";
    let (success, _) = exchange_with_budget(&["read", "doc"], &[(GET, OK)], Some("0"));
    assert!(success.status.success(), "{success:?}");
    let (denied, _) = exchange_with_budget(
        &["read", "doc"],
        &[(
            GET,
            "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
        )],
        Some("0"),
    );
    assert_eq!(denied.status.code(), Some(1));
    let (unavailable, _) = exchange_with_budget(
        &["read", "doc"],
        &[(
            GET,
            "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
        )],
        Some("0"),
    );
    assert_eq!(unavailable.status.code(), Some(3));
    let (queue, _) = exchange_with_budget(
        &["approvals", "--wait", "list"],
        &[(
            LIST,
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 26\r\n\r\n{\"proposals\":[{\"id\":\"p\"}]}",
        )],
        Some("0"),
    );
    assert!(queue.status.success(), "{queue:?}");
}

#[test]
fn pending_approval_queue_and_retry_after_obey_the_caller_deadline() {
    const LIST: &str = "GET /projects/sample/proposals HTTP/1.1";
    const EMPTY: &str =
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 16\r\n\r\n{\"proposals\":[]}";
    for script in [
        vec![(
            LIST,
            "HTTP/1.1 429 Too Many Requests\r\nConnection: close\r\nRetry-After: 30\r\nContent-Length: 0\r\n\r\n",
        )],
        vec![
            (LIST, EMPTY),
            (
                "GET /projects/sample/watch?queue=approvals HTTP/1.1",
                "upgrade",
            ),
            (LIST, EMPTY),
        ],
    ] {
        let (output, elapsed) =
            exchange_with_budget(&["approvals", "--wait", "list"], &script, Some("400"));
        assert_eq!(output.status.code(), Some(3), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        assert!(elapsed >= Duration::from_millis(350), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(3), "{elapsed:?}");
    }
}

#[test]
fn local_binding_failure_after_a_confirmed_claim_reports_partial_success() {
    let body = r#"{"task":{"id":"ticket"},"claim_id":"invalid reference","token":"private-lease-fixture","expires_at":100}"#;
    let reply = format!(
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let (out, _) = exchange(
        &["claim-next", "--turn-binding", "binding.json"],
        &[("POST /projects/sample/tasks/claim-next HTTP/1.1", &reply)],
    );
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("server accepted"));
    assert!(!String::from_utf8_lossy(&out.stderr).contains("private-lease-fixture"));
}
