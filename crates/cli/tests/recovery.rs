use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    process::{Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

const OK: &str = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}";

fn exchange(args: &[&str], script: &[(&str, &str)]) -> (Output, Duration) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_tixology"));
    command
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
    let start = Instant::now();
    let mut child = command.spawn().unwrap();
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
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut reader = BufReader::new(&mut stream);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line.trim_end(), *request);
        let mut length = 0;
        loop {
            line.clear();
            assert_ne!(reader.read_line(&mut line).unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            if let Some((key, value)) = line.split_once(':')
                && key.eq_ignore_ascii_case("content-length")
            {
                length = value.trim().parse().unwrap();
            }
        }
        reader.read_exact(&mut vec![0; length]).unwrap();
        stream.write_all(reply.as_bytes()).unwrap();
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
fn rejected_mutation_retries_but_ambiguous_mutation_observes_the_ticket() {
    const CLAIM: &str = "POST /projects/sample/tasks/doc/claim HTTP/1.1";
    let (output, _) = exchange(
        &["claim", "doc"],
        &[
            (
                CLAIM,
                "HTTP/1.1 408 Request Timeout\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            ),
            (CLAIM, ""),
            ("GET /projects/sample/tasks/doc/status HTTP/1.1", OK),
        ],
    );
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert!(output.stdout.is_empty());
}
