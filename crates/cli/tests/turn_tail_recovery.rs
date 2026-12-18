use std::{
    io::{BufRead, BufReader, ErrorKind, Write},
    net::TcpListener,
    process::{Command, Output},
    thread,
    time::{Duration, Instant},
};

use serde_json::Value;

const NATIVE: &str = "/projects/fixture/tasks/ticket/turns?latest=1&after=0";
const FORWARD: &str = "/projects/fixture/tasks/ticket/turns?after=0";
const LEGACY: &str = r#"{"error":"turns accepts a numeric after cursor"}"#;
const LATEST: &[&str] = &["comments", "ticket", "--latest"];

fn invoke(args: &[&str], replies: Vec<(&'static str, u16, &'static str)>) -> Output {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        for (route, status, body) in replies {
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error)
                        if error.kind() == ErrorKind::WouldBlock && Instant::now() < deadline =>
                    {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("did not receive {route}: {error}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut request = BufReader::new(&mut stream);
            let mut line = String::new();
            request.read_line(&mut line).unwrap();
            assert_eq!(line.trim_end(), format!("GET {route} HTTP/1.1"));
            let mut authorized = false;
            loop {
                line.clear();
                assert_ne!(request.read_line(&mut line).unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
                authorized |= line
                    .to_ascii_lowercase()
                    .starts_with("authorization: nostr ");
            }
            assert!(authorized);
            write!(
                stream,
                "HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len(),
            )
            .unwrap();
        }
    });
    let temp = tempfile::tempdir().unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_tix"))
        .current_dir(temp.path())
        .env_clear()
        .env("HOME", temp.path())
        .env("XDG_STATE_HOME", temp.path().join("state"))
        .env("TIXOLOGY_SECRET_KEY", format!("{:064x}", 1))
        .env("TIXOLOGY_RECOVERY_BUDGET_MS", "0")
        .args([
            "--debug",
            "--origin",
            &format!("http://{address}"),
            "--project",
            "fixture",
        ])
        .args(args)
        .output()
        .unwrap();
    server.join().unwrap();
    result
}

fn permanent_http_events(stderr: &str) -> usize {
    stderr
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|line| {
            line["recovery"]["operation"] == "http" && line["recovery"]["outcome"] == "permanent"
        })
        .count()
}

#[test]
fn legacy_tail_probe_falls_back_without_a_permanent_recovery_event() {
    let result = invoke(
        LATEST,
        vec![
            (NATIVE, 400, LEGACY),
            (
                FORWARD,
                200,
                r#"{"updates":[{"task_id":"ticket","sequence":1}],"cursor":1,"next_cursor":null}"#,
            ),
        ],
    );
    let stderr = String::from_utf8(result.stderr).unwrap();
    assert!(result.status.success(), "{stderr}");
    let stdout: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(stdout["cursor"], 1);
    assert_eq!(permanent_http_events(&stderr), 0, "{stderr}");
}

#[test]
fn unrelated_bad_request_stays_visible_and_does_not_fall_back() {
    let result = invoke(
        LATEST,
        vec![(NATIVE, 400, r#"{"error":"distinct failure"}"#)],
    );
    let stderr = String::from_utf8(result.stderr).unwrap();
    assert_eq!(result.status.code(), Some(1), "{stderr}");
    assert!(result.stdout.is_empty());
    assert!(stderr.contains("distinct failure"), "{stderr}");
    assert_eq!(permanent_http_events(&stderr), 1, "{stderr}");
}

#[test]
fn fallback_denial_remains_a_permanent_error() {
    let result = invoke(
        LATEST,
        vec![
            (NATIVE, 400, LEGACY),
            (FORWARD, 403, r#"{"error":"read denied"}"#),
        ],
    );
    let stderr = String::from_utf8(result.stderr).unwrap();
    assert_eq!(result.status.code(), Some(1), "{stderr}");
    assert!(result.stdout.is_empty());
    assert!(stderr.contains("read denied"), "{stderr}");
    assert_eq!(permanent_http_events(&stderr), 1, "{stderr}");
}

#[test]
fn a_raw_request_without_compatibility_fallback_keeps_the_legacy_error() {
    let result = invoke(
        &["request", "GET", "/tasks/ticket/turns?latest=1&after=0"],
        vec![(NATIVE, 400, LEGACY)],
    );
    let stderr = String::from_utf8(result.stderr).unwrap();
    assert_eq!(result.status.code(), Some(1), "{stderr}");
    assert!(result.stdout.is_empty());
    assert!(stderr.contains(LEGACY), "{stderr}");
    assert_eq!(permanent_http_events(&stderr), 1, "{stderr}");
}
