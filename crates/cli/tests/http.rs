use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    process::{Command, Output, Stdio},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const SECRET: &str = "0000000000000000000000000000000000000000000000000000000000000003";
const PUBKEY: &str = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";

fn cli() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_tixology"));
    command
        .env("TIXOLOGY_SECRET_KEY", SECRET)
        .env_remove("TIXOLOGY_LEASE_TOKEN")
        .env_remove("TIXOLOGY_ORIGIN")
        .env_remove("TIXOLOGY_PROJECT");
    for key in [
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
    ] {
        command.env_remove(key);
    }
    command
}

fn exchange(
    args: &[&str],
    input: &[u8],
    request_line: &str,
    body: &[u8],
    response: &str,
) -> Output {
    exchange_with(cli(), args, input, request_line, body, response)
}

fn exchange_with(
    mut command: Command,
    args: &[&str],
    input: &[u8],
    request_line: &str,
    body: &[u8],
    response: &str,
) -> Output {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let mut child = command
        .env("TIXOLOGY_ORIGIN", &origin)
        .env("TIXOLOGY_PROJECT", "sample")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if !input.is_empty() {
        let _ = child.stdin.take().unwrap().write_all(input);
    }
    thread::scope(|scope| {
        let worker = scope.spawn(|| {
            listener.set_nonblocking(true).unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            std::time::Instant::now() < deadline,
                            "CLI made no HTTP request"
                        );
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => panic!("{error}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut reader = BufReader::new(&mut stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line.trim_end(), request_line);
            let mut authorization = None;
            let mut length = 0;
            loop {
                line.clear();
                assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
                let (key, value) = line.trim_end().split_once(':').unwrap();
                match key.to_ascii_lowercase().as_str() {
                    "authorization" => authorization = Some(value.trim().to_owned()),
                    "content-length" => length = value.trim().parse().unwrap(),
                    _ => {}
                }
            }
            let mut received = vec![0; length];
            reader.read_exact(&mut received).unwrap();
            assert_eq!(received, body);
            let mut line_parts = request_line.split(' ');
            let method = line_parts.next().unwrap();
            let url = format!("{origin}{}", line_parts.next().unwrap());
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64;
            let signed = tixology_identity::verify(
                authorization.as_deref().unwrap(),
                &url,
                method,
                &received,
                now,
            )
            .unwrap();
            assert_eq!(signed.principal, PUBKEY);
            stream.write_all(response.as_bytes()).unwrap();
        });
        let output = child.wait_with_output().unwrap();
        worker.join().unwrap();
        output
    })
}

const OK: &str = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";

#[test]
fn public_key_needs_no_server() {
    let output = cli().arg("pubkey").output().unwrap();
    assert!(output.status.success());
    assert_eq!(String::from_utf8(output.stdout).unwrap().trim(), PUBKEY);
}

#[test]
fn request_signs_exact_payload_and_query() {
    let body = b"{ \"x\" :1 }\n";
    let output = exchange(
        &[
            "request",
            "post",
            "/nodes?after=%2Ftask%2Fa%2F",
            "--json",
            "-",
        ],
        body,
        "POST /projects/sample/nodes?after=%2Ftask%2Fa%2F HTTP/1.1",
        body,
        OK,
    );
    assert!(output.status.success());
    assert_eq!(output.stdout, b"{\"ok\":true}\n");
    assert!(output.stderr.is_empty());
}

#[test]
fn task_and_node_commands_target_the_api() {
    for (args, input, request, payload) in [
        (
            &["bootstrap"][..],
            &b""[..],
            "POST /projects/sample/bootstrap HTTP/1.1",
            format!(r#"{{"recipient":"{PUBKEY}"}}"#),
        ),
        (
            &["read", "doc"],
            b"",
            "GET /projects/sample/nodes/doc HTTP/1.1",
            String::new(),
        ),
        (
            &["delegate", "-"],
            b"{}\n",
            "POST /projects/sample/grants HTTP/1.1",
            "{}\n".into(),
        ),
        (
            &["handoff", "-"],
            b"{}\n",
            "POST /projects/sample/tasks/handoff HTTP/1.1",
            "{}\n".into(),
        ),
        (
            &["ready", "--after", "/task/a/"],
            b"",
            "GET /projects/sample/tasks/ready?after=/task/a/ HTTP/1.1",
            String::new(),
        ),
        (
            &["claim-next", "--lease-seconds", "20"],
            b"",
            "POST /projects/sample/tasks/claim-next HTTP/1.1",
            r#"{"lease_seconds":20}"#.into(),
        ),
        (
            &["claim", "doc"],
            b"",
            "POST /projects/sample/tasks/doc/claim HTTP/1.1",
            r#"{"lease_seconds":60}"#.into(),
        ),
        (
            &[
                "heartbeat",
                "doc",
                "--token-file",
                "-",
                "--lease-seconds",
                "25",
            ],
            b"token-example\n",
            "POST /projects/sample/tasks/doc/heartbeat HTTP/1.1",
            r#"{"lease_seconds":25,"token":"token-example"}"#.into(),
        ),
        (
            &["complete", "doc", "--token-file", "-"],
            b"token-example\n",
            "POST /projects/sample/tasks/doc/complete HTTP/1.1",
            r#"{"token":"token-example"}"#.into(),
        ),
        (
            &["reassign", "doc", PUBKEY],
            b"",
            "POST /projects/sample/tasks/doc/reassign HTTP/1.1",
            format!(r#"{{"assignee":"{PUBKEY}"}}"#),
        ),
    ] {
        let output = exchange(args, input, request, payload.as_bytes(), OK);
        assert!(output.status.success(), "{args:?}: {output:?}");
        assert!(output.stderr.is_empty());
    }
}

#[test]
fn http_error_has_no_stdout_and_a_distinct_exit_code() {
    let output = exchange(
        &["read", "doc"],
        b"",
        "GET /projects/sample/nodes/doc HTTP/1.1",
        b"",
        "HTTP/1.1 409 Conflict\r\nConnection: close\r\nContent-Length: 20\r\n\r\n{\"error\":\"conflict\"}",
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("HTTP 409"));
    assert!(error.contains(r#"{"error":"conflict"}"#));
}

#[test]
fn route_cannot_escape_the_configured_project() {
    let output = cli()
        .args([
            "--origin",
            "http://127.0.0.1:9",
            "--project",
            "sample",
            "request",
            "GET",
            "/../other/nodes",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8(output.stderr).unwrap().contains("route"));
}

fn local_cli() -> Command {
    let mut command = cli();
    command
        .env("TIXOLOGY_ORIGIN", "http://127.0.0.1:1")
        .env("TIXOLOGY_PROJECT", "sample");
    command
}

fn assert_input_error(output: Output, message: &str) {
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8(output.stderr).unwrap().contains(message));
}

#[test]
fn invalid_signing_key_is_a_local_input_error() {
    let output = local_cli()
        .env("TIXOLOGY_SECRET_KEY", "invalid-private-input")
        .args(["read", "doc"])
        .output()
        .unwrap();
    assert!(!String::from_utf8_lossy(&output.stderr).contains("invalid-private-input"));
    assert_input_error(output, "invalid Nostr secret key");
}

#[test]
fn authority_commands_reject_invalid_public_keys_locally() {
    for key in ["wrong", &PUBKEY.to_uppercase(), &"f".repeat(64)] {
        for args in [vec!["bootstrap", key], vec!["reassign", "review", key]] {
            let output = local_cli().args(args).output().unwrap();
            assert_input_error(output, "public key");
        }
    }
}

#[test]
fn public_origins_require_encrypted_transport() {
    for origin in [
        "http://192.0.2.1",
        "http://public.example",
        "http://local.test",
    ] {
        let output = local_cli()
            .env("TIXOLOGY_ORIGIN", origin)
            .env("ALL_PROXY", "http://127.0.0.1:1")
            .args(["read", "doc"])
            .output()
            .unwrap();
        assert_input_error(output, "HTTPS");
    }
}

#[test]
fn loopback_ignores_proxy_environment() {
    let mut command = cli();
    command.env("ALL_PROXY", "http://127.0.0.1:1");
    let output = exchange_with(
        command,
        &["read", "doc"],
        b"",
        "GET /projects/sample/nodes/doc HTTP/1.1",
        b"",
        OK,
    );
    assert!(output.status.success(), "{output:?}");
}

#[test]
fn transport_failure_reports_an_indeterminate_outcome() {
    let output = exchange(
        &["claim", "review"],
        b"",
        "POST /projects/sample/tasks/review/claim HTTP/1.1",
        br#"{"lease_seconds":60}"#,
        "",
    );
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("unknown")
    );
}

#[test]
fn successful_status_with_incomplete_body_is_indeterminate() {
    let output = exchange(
        &["read", "doc"],
        b"",
        "GET /projects/sample/nodes/doc HTTP/1.1",
        b"",
        "HTTP/1.1 200 OK
Connection: close
Content-Length: 10

{}",
    );
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert!(output.stdout.is_empty());
}

#[test]
fn failed_status_with_incomplete_body_still_reports_http_status() {
    let output = exchange(
        &["read", "doc"],
        b"",
        "GET /projects/sample/nodes/doc HTTP/1.1",
        b"",
        "HTTP/1.1 403 Forbidden
Connection: close
Content-Length: 10

{}",
    );
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("HTTP 403")
    );
}

#[test]
fn redirect_is_reported_without_following_it() {
    let output = exchange(
        &["read", "doc"],
        b"",
        "GET /projects/sample/nodes/doc HTTP/1.1",
        b"",
        "HTTP/1.1 307 Temporary Redirect
Location: http://127.0.0.1:1/other
Connection: close
Content-Length: 0

",
    );
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("HTTP 307")
    );
}

#[test]
fn lease_seconds_must_be_within_server_bounds() {
    for seconds in ["0", "3601"] {
        let output = local_cli()
            .args(["claim-next", "--lease-seconds", seconds])
            .output()
            .unwrap();
        assert_input_error(output, "--lease-seconds");
    }
}

#[test]
fn ready_cursor_must_be_a_canonical_task_path() {
    for path in [
        "/spec/a/",
        "/task/A/",
        "/task/a//",
        "/task/a",
        "/task/a/?x=y",
    ] {
        let output = local_cli()
            .args(["ready", "--after", path])
            .output()
            .unwrap();
        assert_input_error(output, "canonical /task/");
    }
}

#[test]
fn exact_body_limit_is_accepted() {
    let mut body = b"{}".to_vec();
    body.resize(64 * 1024, b' ');
    let output = exchange(
        &["handoff", "-"],
        &body,
        "POST /projects/sample/tasks/handoff HTTP/1.1",
        &body,
        OK,
    );
    assert!(output.status.success(), "{output:?}");
}

#[test]
fn oversized_body_is_rejected_before_submission() {
    // A temporary file avoids blocking on a pipe if the command never reads its input.
    let path = std::env::temp_dir().join(format!("tixology-cli-input-{}", std::process::id()));
    let mut body = b"{}".to_vec();
    body.resize(64 * 1024 + 1, b' ');
    fs::write(&path, body).unwrap();
    let output = local_cli().arg("handoff").arg(&path).output().unwrap();
    fs::remove_file(path).unwrap();
    assert_input_error(output, "input exceeds 64 KiB");
}

#[test]
fn export_streams_large_results_to_stdout() {
    let input = br#"{"mode":"forest"}"#;
    let body = "x".repeat(11 * 1024 * 1024);
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/turtle\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let output = exchange(
        &["export", "turtle", "-"],
        input,
        "POST /projects/sample/exports/turtle HTTP/1.1",
        input,
        &response,
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout.len(), body.len() + 1);
}

fn watch_until_close(
    close_code: Option<tungstenite::protocol::frame::coding::CloseCode>,
) -> Output {
    use tungstenite::{
        Message, accept_hdr,
        handshake::server::{Request, Response},
        protocol::CloseFrame,
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let mut child = cli()
        .env("TIXOLOGY_ORIGIN", &origin)
        .env("TIXOLOGY_PROJECT", "sample")
        .args([
            "watch",
            "--branch",
            "/task/review/",
            "--status",
            "completed",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let (seen, wait) = std::sync::mpsc::channel();
    const PATH: &str = "/projects/sample/watch?branch=/task/review/&status=completed";
    const EVENT: &str = r#"{"id":"review","path":"/task/review/","status":"completed"}"#;
    thread::scope(|scope| {
        let worker = scope.spawn(move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            let stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            std::time::Instant::now() < deadline,
                            "CLI made no WebSocket request"
                        );
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => panic!("{error}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut socket = accept_hdr(stream, |req: &Request, res: Response| {
                assert_eq!(req.uri().to_string(), PATH);
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs() as i64;
                let signed = tixology_identity::verify(
                    req.headers()["authorization"].to_str().unwrap(),
                    &format!("{origin}{PATH}"),
                    "GET",
                    &[],
                    now,
                )
                .unwrap();
                assert_eq!(signed.principal, PUBKEY);
                Ok(res)
            })
            .unwrap();
            socket
                .send(Message::Text(format!("\n {EVENT}\n ").into()))
                .unwrap();
            wait.recv_timeout(Duration::from_secs(3))
                .expect("CLI did not flush its event while connected");
            socket
                .close(close_code.map(|code| CloseFrame {
                    code,
                    reason: "".into(),
                }))
                .unwrap();
            socket.flush().unwrap();
        });
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&line).unwrap(),
            serde_json::from_str::<serde_json::Value>(EVENT).unwrap()
        );
        assert_eq!(line.matches('\n').count(), 1);
        seen.send(()).unwrap();
        worker.join().unwrap();
    });
    child.wait_with_output().unwrap()
}

#[test]
fn watch_signs_the_http_upgrade_and_flushes_each_event_before_close() {
    let output = watch_until_close(None);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn watch_reports_going_away_as_an_interrupted_stream() {
    let output = watch_until_close(Some(tungstenite::protocol::frame::coding::CloseCode::Away));
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("watch closed with code 1001"));
}

#[test]
fn status_refresh_sends_a_signed_get() {
    let output = exchange(
        &["status", "review"],
        b"",
        "GET /projects/sample/tasks/review/status HTTP/1.1",
        b"",
        OK,
    );
    assert!(output.status.success());
}
