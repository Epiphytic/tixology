use std::process::Command;

#[test]
fn task_authorization_commands_are_preview_only() {
    let output = Command::new(env!("CARGO_BIN_EXE_tix"))
        .args(["workflow", "task-authorization", "--help"])
        .output()
        .unwrap();
    if cfg!(feature = "workflow-role-preview") {
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let help = String::from_utf8(output.stdout).unwrap();
        for action in ["designate", "request", "decide"] {
            assert!(help.contains(action));
        }
    } else {
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("unrecognized subcommand"));
    }
}

#[cfg(feature = "workflow-role-preview")]
mod preview {
    use super::*;
    use serde_json::{Value, json};
    use std::{
        io::{BufRead, BufReader, Read, Write},
        net::TcpListener,
        thread,
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    };

    const DIGEST: &str = "726214fb63c1e52a4bbe0e010c8349dac6baf5e7e6437ab9f334dece72589e91";
    const PRIOR_REQUEST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const PRIOR_DECISION: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const REQUEST: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    const OFFERS: &str = "/projects/sample/tasks/ticket/workflow/authorization-requests";

    fn exchange(args: &[&str], path: &str, expected: Value) {
        let home = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let url = format!("{origin}{path}");
        let path = path.to_owned();
        let server = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(3);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "missing signed {path}");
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
            assert_eq!(line.trim_end(), format!("POST {path} HTTP/1.1"));
            let mut auth = None;
            let mut length = 0;
            loop {
                line.clear();
                assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
                let (key, value) = line.trim_end().split_once(':').unwrap();
                match key.to_ascii_lowercase().as_str() {
                    "authorization" => auth = Some(value.trim().to_owned()),
                    "content-length" => length = value.trim().parse().unwrap(),
                    _ => {}
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64;
            tixology_identity::verify(&auth.unwrap(), &url, "POST", &body, now).unwrap();
            assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), expected);
            let receipt = r#"{"event_id":"receipt"}"#;
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{receipt}",
                receipt.len()
            )
            .unwrap();
        });
        let output = Command::new(env!("CARGO_BIN_EXE_tix"))
            .env_clear()
            .env("HOME", home.path())
            .env("XDG_CONFIG_HOME", home.path())
            .env("XDG_STATE_HOME", home.path())
            .env(
                "TIXOLOGY_SECRET_KEY",
                "0000000000000000000000000000000000000000000000000000000000000003",
            )
            .env("TIXOLOGY_ORIGIN", origin)
            .env("TIXOLOGY_PROJECT", "sample")
            .args(["workflow", "task-authorization"])
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout).unwrap(),
            json!({"event_id":"receipt"})
        );
        server.join().unwrap();
    }

    #[test]
    fn authorization_actions_sign_exact_routes_and_bodies() {
        exchange(
            &["designate", "--task", "ticket", "--grant", "authorizer"],
            "/projects/sample/workflow/task-authorization-authority",
            json!({"task":"ticket","grant":"authorizer"}),
        );
        exchange(
            &[
                "request",
                "--task",
                "ticket",
                "--grant",
                "owner",
                "--work-revision",
                "9",
                "--expected-generation",
                "0",
                "--key",
                "open",
            ],
            OFFERS,
            json!({"workflow_digest":DIGEST,"expected_revision":9,"owner_grant_id":"owner","expected_generation":0,"idempotency_key":"open","previous_request_event_id":null,"previous_decision_event_id":null}),
        );
        exchange(
            &[
                "request",
                "--task",
                "ticket",
                "--grant",
                "owner",
                "--work-revision",
                "10",
                "--expected-generation",
                "2",
                "--key",
                "replace",
                "--previous-request-event",
                PRIOR_REQUEST,
                "--previous-decision-event",
                PRIOR_DECISION,
            ],
            OFFERS,
            json!({"workflow_digest":DIGEST,"expected_revision":10,"owner_grant_id":"owner","expected_generation":2,"idempotency_key":"replace","previous_request_event_id":PRIOR_REQUEST,"previous_decision_event_id":PRIOR_DECISION}),
        );
        exchange(
            &[
                "decide",
                "--task",
                "ticket",
                "--grant",
                "authorizer",
                "--work-revision",
                "10",
                "--generation",
                "3",
                "--key",
                "approve",
                "--request-event",
                REQUEST,
                "--decision",
                "approve",
            ],
            &format!("{OFFERS}/3/decision"),
            json!({"workflow_digest":DIGEST,"expected_revision":10,"authorization_grant_id":"authorizer","request_event_id":REQUEST,"decision":"approve","idempotency_key":"approve"}),
        );
        exchange(
            &[
                "decide",
                "--task",
                "ticket",
                "--grant",
                "authorizer",
                "--work-revision",
                "10",
                "--generation",
                "3",
                "--key",
                "reject",
                "--request-event",
                REQUEST,
                "--decision",
                "reject",
                "--reason",
                "Need a narrower scope",
            ],
            &format!("{OFFERS}/3/decision"),
            json!({"workflow_digest":DIGEST,"expected_revision":10,"authorization_grant_id":"authorizer","request_event_id":REQUEST,"decision":"reject","idempotency_key":"reject","reason":"Need a narrower scope"}),
        );
    }
}
