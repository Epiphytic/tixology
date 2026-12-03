use std::{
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
    command
}

fn exchange(
    args: &[&str],
    input: &[u8],
    request_line: &str,
    body: &[u8],
    response: &str,
) -> Output {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let mut child = cli()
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
