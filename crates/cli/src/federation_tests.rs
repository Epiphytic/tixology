use super::*;
use std::{
    io::{Read, Write},
    os::unix::net::{UnixListener, UnixStream},
    process::{Command, Output},
    thread,
    time::Duration,
};

const ORIGIN: &str = "https://example.test";
const ID: &str = "spiffe://example.test/workload";

fn child(mode: &str, root: &std::path::Path, endpoint: &str, budget: Option<&str>) -> Output {
    let mut command = Command::new(env::current_exe().unwrap());
    command
        .env_clear()
        .env("XDG_CONFIG_HOME", root)
        .env("TIXOLOGY_QA_KEYCHAIN_NONINTERACTIVE", "1")
        .env("SPIFFE_ENDPOINT_SOCKET", endpoint)
        .env("TIX_FEDERATION_FIXTURE", mode)
        .args(["--exact", "federation::tests::fixture_child", "--nocapture"]);
    if let Some(budget) = budget {
        command.env("TIXOLOGY_RECOVERY_BUDGET_MS", budget);
    }
    command.output().unwrap()
}

#[test]
fn fixture_child() {
    let Ok(mode) = env::var("TIX_FEDERATION_FIXTURE") else {
        return;
    };
    crate::recovery_budget::initialize();
    let result = match mode.as_str() {
        "lock" => profile_lock("fixture").map(|_| ()),
        "jwt" => Profile::JwtSvid {
            origin: ORIGIN.into(),
            server_profile: "fixture".into(),
            audience: "fixture".into(),
            spiffe_id: ID.into(),
        }
        .credentials("fixture", Some(ORIGIN))
        .map(|cred| assert!(matches!(cred, Credentials::Workload { .. }))),
        "x509" => crate::workload_tls::Transport::fetch(ORIGIN, Some(ORIGIN), ID, None).map(|_| ()),
        _ => panic!("invalid fixture mode"),
    };
    match result {
        Ok(()) => println!("fixture result: success"),
        Err((_, error)) => println!("fixture result: {error}"),
    }
}

fn output(output: Output) -> String {
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn profile_lock_obeys_positive_and_zero_recovery_budgets() {
    for budget in ["35", "0"] {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("tixology/profiles");
        fs::create_dir_all(&directory).unwrap();
        let lock = fs::File::create(directory.join("fixture.json.lock")).unwrap();
        lock.lock().unwrap();
        // A regression to blocking lock() fails after the fixture releases it.
        let release = thread::spawn(move || {
            thread::sleep(Duration::from_millis(400));
            drop(lock);
        });
        let report = output(child("lock", root.path(), "", Some(budget)));
        release.join().unwrap();
        assert!(
            report.contains("credential profile is still in use"),
            "{report}"
        );
        let report = output(child("lock", root.path(), "", Some(budget)));
        assert!(report.contains("fixture result: success"), "{report}");
    }
}

fn frame(stream: &mut UnixStream, kind: u8, flags: u8, id: u32, payload: &[u8]) {
    let size = (payload.len() as u32).to_be_bytes();
    let mut frame = size[1..].to_vec();
    frame.extend([kind, flags]);
    frame.extend(id.to_be_bytes());
    frame.extend(payload);
    stream.write_all(&frame).unwrap();
}

// A fresh HTTP/2 connection per fetch makes it possible to count attempts
// without starting a real workload agent or installing test credentials.
fn reply(stream: &mut UnixStream, status: &[u8], audience: Option<&str>) {
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut preface = [0; 24];
    stream.read_exact(&mut preface).unwrap();
    assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    frame(stream, 4, 0, 0, &[]);
    let id = loop {
        let mut header = [0; 9];
        stream.read_exact(&mut header).unwrap();
        let size = u32::from_be_bytes([0, header[0], header[1], header[2]]);
        let mut body = vec![0; size as usize];
        stream.read_exact(&mut body).unwrap();
        if header[3] == 4 && header[4] == 0 {
            frame(stream, 4, 1, 0, &[]);
        }
        if header[3] == 0 && header[4] & 1 != 0 {
            break u32::from_be_bytes(header[5..9].try_into().unwrap());
        }
    };
    if status.is_empty() {
        return;
    }
    // HPACK :status=200 and content-type=application/grpc.
    let mut headers = b"\x88\x0f\x10\x10application/grpc".to_vec();
    if status == b"0" {
        let mut entry = Vec::new();
        protobuf_bytes(&mut entry, 1, ID.as_bytes());
        if let Some(audience) = audience {
            use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
            let claims = URL_SAFE_NO_PAD.encode(format!(
                r#"{{"sub":"{ID}","aud":["{audience}"],"exp":4102444800}}"#
            ));
            let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","kid":"fixture"}"#);
            let token = format!("{header}.{claims}.c2ln");
            protobuf_bytes(&mut entry, 2, token.as_bytes());
        } else {
            // Supply each required X.509 field with deliberately invalid DER.
            for field in 2..=4 {
                protobuf_bytes(&mut entry, field, b"invalid DER");
            }
        }
        let mut response = Vec::new();
        protobuf_bytes(&mut response, 1, &entry);
        let mut data = vec![0];
        data.extend((response.len() as u32).to_be_bytes());
        data.extend(response);
        frame(stream, 1, 4, id, &headers);
        frame(stream, 0, 0, id, &data);
        headers.clear();
    }
    headers.extend(b"\x00\x0bgrpc-status");
    headers.push(status.len() as u8);
    headers.extend(status);
    frame(stream, 1, 5, id, &headers);
}

fn protobuf_bytes(message: &mut Vec<u8>, field: u8, bytes: &[u8]) {
    message.push(field << 3 | 2);
    let mut length = bytes.len();
    while length >= 128 {
        message.push(length as u8 | 128);
        length >>= 7;
    }
    message.push(length as u8);
    message.extend(bytes);
}

fn workload(
    mode: &str,
    budget: Option<&str>,
    responses: &[(&[u8], Option<&str>)],
) -> (String, usize) {
    let root = tempfile::tempdir().unwrap();
    let socket = root.path().join("s");
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    thread::scope(|scope| {
        let endpoint = format!("unix:{}", socket.display());
        let process = scope.spawn(move || child(mode, root.path(), &endpoint, budget));
        let mut connections = Vec::new();
        while !process.is_finished() {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let (status, audience) = responses[connections.len().min(responses.len() - 1)];
                    reply(&mut stream, status, audience);
                    connections.push(stream);
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(error) => panic!("{error}"),
            }
        }
        (output(process.join().unwrap()), connections.len())
    })
}

#[test]
fn jwt_workload_recovers_with_fresh_credentials() {
    let (report, attempts) = workload(
        "jwt",
        Some("700"),
        &[(b"14", None), (b"0", Some("fixture"))],
    );
    assert!(report.contains("fixture result: success"), "{report}");
    assert_eq!(attempts, 2);

    for budget in [None, Some("0")] {
        let (report, attempts) = workload("jwt", budget, &[(b"0", Some("fixture"))]);
        assert!(report.contains("fixture result: success"), "{report}");
        assert_eq!(attempts, 1);
    }
}

#[test]
fn jwt_workload_rejects_a_mismatched_fresh_audience() {
    let (report, attempts) = workload("jwt", Some("700"), &[(b"14", None), (b"0", Some("other"))]);
    assert!(
        report.contains("different identity or audience"),
        "{report}"
    );
    assert_eq!(attempts, 2);
}

#[test]
fn workload_zero_budget_preserves_unavailability_and_never_retries() {
    for mode in ["jwt", "x509"] {
        let (report, attempts) = workload(mode, Some("0"), &[(b"14", None)]);
        assert!(report.contains("unavailable"), "{report}");
        assert_eq!(attempts, 1);
    }
}

#[test]
fn x509_workload_retries_deadline_and_stops_on_permanent_denial() {
    let (report, attempts) = workload("x509", Some("700"), &[(b"4", None), (b"7", None)]);
    assert!(report.contains("permission denied"), "{report}");
    assert_eq!(attempts, 2);
}

#[test]
fn invalid_workload_endpoint_is_actionable() {
    let root = tempfile::tempdir().unwrap();
    for mode in ["jwt", "x509"] {
        let report = output(child(mode, root.path(), "invalid", Some("700")));
        assert!(report.contains("invalid workload api endpoint"), "{report}");
    }
}

#[test]
fn stalled_workload_fetch_is_bounded_by_the_positive_cli_budget() {
    for mode in ["jwt", "x509"] {
        let started = Instant::now();
        let (report, attempts) = workload(mode, Some("120"), &[(b"", None)]);
        assert!(report.contains("deadline exceeded"), "{report}");
        assert_eq!(attempts, 1);
        assert!(started.elapsed() < Duration::from_secs(2), "{report}");
    }
}

#[test]
fn workload_connection_failure_identifies_the_socket() {
    let root = tempfile::tempdir().unwrap();
    let endpoint = format!("unix:{}", root.path().join("missing").display());
    for mode in ["jwt", "x509"] {
        let report = output(child(mode, root.path(), &endpoint, Some("0")));
        assert!(report.contains("Workload API socket"), "{report}");
    }
}

#[test]
fn x509_workload_rejects_malformed_fresh_material_without_retrying_it() {
    let (report, attempts) = workload("x509", Some("700"), &[(b"14", None), (b"0", None)]);
    assert!(
        report.contains("invalid X.509-SVID or trust bundle"),
        "{report}"
    );
    assert_eq!(attempts, 2);
}
