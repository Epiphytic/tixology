use std::process::Command;

#[test]
fn build_commands_are_preview_only() {
    let output = Command::new(env!("CARGO_BIN_EXE_tix"))
        .args(["workflow", "build", "--help"])
        .output()
        .unwrap();
    if cfg!(feature = "workflow-role-preview") {
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let help = String::from_utf8(output.stdout).unwrap();
        for action in ["start", "dispatch"] {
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

    const DIGEST: &str = "f13a8068f254b4211d2f8f446e5122593b10bd12a4fc7479f85ffb9476ad0254";
    const LEASE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const ARTIFACT: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const SHA: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    const ATTEMPT: &str = "/projects/sample/tasks/ticket/workflow/attempts/2";
    const READY: &str = "https://tixology.dev/workflows/reviewed-build#artifact-ready";
    const COMMITTED: &str = "https://tixology.dev/workflows/reviewed-build#artifact-committed";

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
            .args(["workflow", "build"])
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
    fn build_start_and_dispatch_sign_exact_routes_and_bodies() {
        const SINGLE_PARENT_DIGEST: &str =
            "c39a11fa3581ee1a93632ad50cbc672e35ff1894e6820a61b28db325765d4e32";
        const CLOSEOUT_DIGEST: &str =
            "e52d857efca1ec1970469311ae0678f754ea8fbb72978b3340aed568792ac311";
        const CHANGED_HEAD_DIGEST: &str =
            "70df4986d40e3e161f4c38266f8837c7b54da0dddc19bb39ed82835f4cb90a0c";
        const PHASE_CHILD_DIGEST: &str =
            "cae5404122cbd5068d9b217a0d1261594109dfeb644721d2029f8211cf94e984";
        for (digest, digest_args) in [
            (DIGEST, &[][..]),
            (
                SINGLE_PARENT_DIGEST,
                &["--workflow-digest", SINGLE_PARENT_DIGEST][..],
            ),
            (CLOSEOUT_DIGEST, &["--workflow-digest", CLOSEOUT_DIGEST][..]),
            (
                CHANGED_HEAD_DIGEST,
                &["--workflow-digest", CHANGED_HEAD_DIGEST][..],
            ),
            (
                PHASE_CHILD_DIGEST,
                &["--workflow-digest", PHASE_CHILD_DIGEST][..],
            ),
        ] {
            let mut start = vec![
                "start",
                "--task",
                "ticket",
                "--attempt",
                "2",
                "--grant",
                "enrollment",
                "--work-revision",
                "9",
                "--lease-generation",
                "3",
                "--lease-event",
                LEASE,
                "--key",
                "start-key",
            ];
            start.extend_from_slice(digest_args);
            let start_route = format!("{ATTEMPT}/start");
            let mut start_body = json!({"workflow_digest":digest,"expected_revision":9,"expected_state":READY,
                    "enrollment_grant_id":"enrollment","lease_generation":3,"lease_event_id":LEASE,
                    "idempotency_key":"start-key"});
            exchange(&start, &start_route, start_body.clone());
            if digest == DIGEST {
                start.push("--expected-sequence=12");
                start_body["expected_sequence"] = json!(12);
                exchange(&start, &start_route, start_body);
                for invalid in [
                    "--expected-sequence=0",
                    "--expected-sequence=-1",
                    "--expected-sequence=9223372036854775808",
                ] {
                    *start.last_mut().unwrap() = invalid;
                    let output = Command::new(env!("CARGO_BIN_EXE_tix"))
                        .args(["workflow", "build"])
                        .args(&start)
                        .output()
                        .unwrap();
                    assert_eq!(output.status.code(), Some(2));
                    assert!(String::from_utf8_lossy(&output.stderr).contains("invalid value"));
                }
            }
            let mut dispatch = vec![
                "dispatch",
                "--task",
                "ticket",
                "--attempt",
                "2",
                "--grant",
                "dispatcher",
                "--work-revision",
                "9",
                "--artifact-event",
                ARTIFACT,
                "--artifact-sha256",
                SHA,
                "--key",
                "dispatch-key",
            ];
            dispatch.extend_from_slice(digest_args);
            exchange(
                &dispatch,
                &format!("{ATTEMPT}/dispatch"),
                json!({"workflow_digest":digest,"expected_revision":9,"expected_state":COMMITTED,
                    "dispatch_grant_id":"dispatcher","artifact_event_id":ARTIFACT,"artifact_sha256":SHA,
                    "idempotency_key":"dispatch-key"}),
            );
        }
    }
}
