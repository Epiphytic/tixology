#![cfg(unix)]

use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output},
    thread,
    time::{Duration, Instant},
};

use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
use serde_json::{Value, json};

const TOKEN: &str = "fixture-installation-token";

fn cli() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_tix"));
    command.arg("ci");
    command
}

fn poll(base: &str) -> Command {
    let mut command = cli();
    command.args([
        "event",
        "poll",
        "--repository",
        "Epiphytic/tixology",
        "--repository-id",
        "42",
        "--api-base",
        base,
    ]);
    command
}

fn app<'a>(command: &'a mut Command, key: &Path) -> &'a mut Command {
    command
        .args([
            "--app-id",
            "123",
            "--installation-id",
            "456",
            "--private-key-path",
        ])
        .arg(key)
}

fn key(dir: &Path) -> (PathBuf, DecodingKey) {
    let path = dir.join("app.pem");
    assert!(
        Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
                "-out"
            ])
            .arg(&path)
            .output()
            .unwrap()
            .status
            .success()
    );
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let public = Command::new("openssl")
        .args(["rsa", "-RSAPublicKey_out", "-outform", "DER", "-in"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(public.status.success());
    (path, DecodingKey::from_rsa_der(&public.stdout))
}

fn assert_redacted(output: &Output) {
    for bytes in [&output.stdout, &output.stderr] {
        let text = String::from_utf8_lossy(bytes);
        assert!(!text.contains(TOKEN));
        assert!(!text.contains("PRIVATE KEY"));
        assert!(!text.contains("eyJ"));
    }
}

#[test]
fn app_auth_rejects_partial_mixed_and_insecure_configuration() {
    let dir = tempfile::tempdir().unwrap();
    let (key, _) = key(dir.path());
    let base = "http://127.0.0.1:1";
    let missing = poll(base).output().unwrap();
    assert_eq!(missing.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("--token-file"));
    let partial = poll(base).args(["--app-id", "123"]).output().unwrap();
    assert_eq!(partial.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&partial.stderr).contains("--installation-id"));
    let mixed = cli()
        .args([
            "shadow",
            "publish-gate",
            "/unused",
            "--tix",
            "/unused/tix",
            "--origin",
            "https://example.com",
            "--publish",
            "/unused/token",
            "--app-id",
            "123",
        ])
        .output()
        .unwrap();
    assert_eq!(mixed.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&mixed.stderr).contains("--publish"));
    fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
    let insecure = app(&mut poll(base), &key).output().unwrap();
    assert!(!insecure.status.success());
    assert!(String::from_utf8_lossy(&insecure.stderr).contains("private key"));
    for output in [&missing, &partial, &mixed, &insecure] {
        assert_redacted(output);
    }
}

#[test]
fn app_auth_polls_open_prs_and_redacts_failed_exchange() {
    let dir = tempfile::tempdir().unwrap();
    let (key, public) = key(dir.path());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = thread::spawn(move || {
        for step in 0..3 {
            let mut stream = accept(&listener);
            let (request, headers, _) = read_request(&mut stream);
            let authorization = headers["authorization"].strip_prefix("Bearer ").unwrap();
            let (status, body) = if step == 1 {
                assert_eq!(
                    request.trim(),
                    "GET /repos/Epiphytic/tixology/pulls?state=open&sort=updated&direction=desc&per_page=30 HTTP/1.1"
                );
                assert!(authorization == TOKEN);
                let repo = json!({"id": 42, "full_name": "Epiphytic/tixology"});
                (
                    "200 OK",
                    json!([{
                        "number": 7, "state": "open",
                        "head": {"sha": "a".repeat(40), "repo": repo},
                        "base": {"sha": "b".repeat(40), "ref": "main", "repo": repo},
                    }]),
                )
            } else {
                verify_exchange(&request, &headers, &public);
                if step == 0 {
                    ("201 Created", json!({"token": TOKEN}))
                } else {
                    (
                        "403 Forbidden",
                        json!({"token": TOKEN, "echo": authorization}),
                    )
                }
            };
            respond(&mut stream, status, &body);
        }
    });

    let success = app(&mut poll(&base), &key).output().unwrap();
    assert_redacted(&success);
    assert!(success.status.success());
    let envelopes: Value = serde_json::from_slice(&success.stdout).unwrap();
    assert_eq!(envelopes.as_array().unwrap().len(), 1);
    assert_eq!(envelopes[0]["event_type"], "pull_request_poll");
    assert_eq!(envelopes[0]["source"], "github-events-poll");
    assert_eq!(envelopes[0]["payload"]["repository_id"], 42);

    let failure = app(&mut poll(&base), &key).output().unwrap();
    assert_redacted(&failure);
    assert!(!failure.status.success());
    assert!(String::from_utf8_lossy(&failure.stderr).contains("403"));
    server.join().unwrap();
}

#[test]
fn poll_loop_rejects_invalid_interval_iterations_and_relative_state_file() {
    let dir = tempfile::tempdir().unwrap();
    let token = dir.path().join("token");
    write_fixture(&token, TOKEN, 0o600);
    for (flag, value, message) in [
        (
            "--interval-secs",
            "0",
            "--interval-secs must be between 1 and 86400",
        ),
        (
            "--interval-secs",
            "86401",
            "--interval-secs must be between 1 and 86400",
        ),
        (
            "--max-iterations",
            "0",
            "--max-iterations must be at least 1",
        ),
        (
            "--state-file",
            "relative/poll.json",
            "--state-file must be an absolute path",
        ),
    ] {
        let output = poll("http://127.0.0.1:1")
            .arg("--token-file")
            .arg(&token)
            .args([flag, value])
            .output()
            .unwrap();
        assert_redacted(&output);
        assert_eq!(output.status.code(), Some(2));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(message), "{stderr}");
    }
}

#[test]
fn poll_loop_persists_locked_state_and_deduplicates_across_restart() {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let state = dir.path().join("poll.json");
    let (key, public) = key(dir.path());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = thread::spawn(move || {
        for heads in [&["a", "a"][..], &["a"][..], &["c"][..]] {
            let mut stream = accept(&listener);
            let (request, headers, _) = read_request(&mut stream);
            verify_exchange(&request, &headers, &public);
            respond(&mut stream, "201 Created", &json!({"token": TOKEN}));

            for head in heads {
                let mut stream = accept(&listener);
                let (request, headers, _) = read_request(&mut stream);
                assert_eq!(
                    request.trim(),
                    "GET /repos/Epiphytic/tixology/pulls?state=open&sort=updated&direction=desc&per_page=30 HTTP/1.1"
                );
                assert!(headers["authorization"].strip_prefix("Bearer ") == Some(TOKEN));
                let repo = json!({"id": 42, "full_name": "Epiphytic/tixology"});
                respond(
                    &mut stream,
                    "200 OK",
                    &json!([{
                        "number": 7, "state": "open",
                        "head": {"sha": head.repeat(40), "repo": repo},
                        "base": {"sha": "b".repeat(40), "ref": "main", "repo": repo},
                    }]),
                );
            }
        }
    });

    let run = |args: &[&str]| {
        let output = app(&mut poll(&base), &key)
            .arg("--state-file")
            .arg(&state)
            .args(args)
            .output()
            .unwrap();
        assert_redacted(&output);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };

    let stdout = run(&["--interval-secs", "1", "--max-iterations", "2"]);
    let lines: Vec<_> = stdout.lines().collect();
    assert_eq!(lines.len(), 2);
    let first: Vec<Value> = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(first[0]["sequence"], 1);
    assert_eq!(lines[1], "[]");
    assert_eq!(
        fs::metadata(&state).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let same: Vec<Value> = serde_json::from_str(&run(&[])).unwrap();
    assert!(same.is_empty());

    let updated: Vec<Value> = serde_json::from_str(&run(&[])).unwrap();
    assert_eq!(updated.len(), 1);
    assert_eq!(updated[0]["payload"]["head_sha"], "c".repeat(40));
    assert_eq!(updated[0]["sequence"], 2);
    server.join().unwrap();
}

#[test]
fn poll_does_not_commit_state_when_stdout_is_closed() {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let state = dir.path().join("poll.json");
    let token = dir.path().join("token");
    write_fixture(&token, TOKEN, 0o600);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = thread::spawn(move || {
        for _ in 0..3 {
            let mut stream = accept(&listener);
            let (request, _, _) = read_request(&mut stream);
            assert!(request.starts_with("GET /repos/Epiphytic/tixology/pulls?"));
            let repo = json!({"id": 42, "full_name": "Epiphytic/tixology"});
            respond(
                &mut stream,
                "200 OK",
                &json!([{
                    "number": 7, "state": "open",
                    "head": {"sha": "a".repeat(40), "repo": repo},
                    "base": {"sha": "b".repeat(40), "ref": "main", "repo": repo},
                }]),
            );
        }
    });
    let command = || {
        let mut command = poll(&base);
        command
            .arg("--token-file")
            .arg(&token)
            .arg("--state-file")
            .arg(&state);
        command
    };
    let mut failed_polls = Vec::new();
    for args in [&[][..], &["--max-iterations", "1"][..]] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let output = command().args(args).stdout(writer).output().unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("cannot write JSON to stdout"));
        failed_polls.push(state.exists());
    }
    let output = command().output().unwrap();
    server.join().unwrap();
    assert_eq!(failed_polls, [false, false]);
    assert!(output.status.success());
    let envelopes: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelopes.as_array().unwrap().len(), 1);
    assert_eq!(envelopes[0]["sequence"], 1);
}

fn accept(listener: &TcpListener) -> TcpStream {
    let deadline = Instant::now() + Duration::from_secs(15);
    let stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => panic!("mock GitHub request missing"),
        }
    };
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
}

type Headers = std::collections::BTreeMap<String, String>;

fn read_request(stream: &mut TcpStream) -> (String, Headers, Vec<u8>) {
    let mut reader = BufReader::new(stream);
    let mut request = String::new();
    reader.read_line(&mut request).unwrap();
    let mut headers = Headers::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
            break;
        }
        let (name, value) = line.split_once(':').unwrap();
        headers.insert(name.to_ascii_lowercase(), value.trim().to_owned());
    }
    let length: usize = headers
        .get("content-length")
        .map_or(0, |value| value.parse().unwrap());
    let mut body = vec![0; length];
    reader.read_exact(&mut body).unwrap();
    (request, headers, body)
}

fn verify_exchange(request: &str, headers: &Headers, public: &DecodingKey) {
    assert_eq!(
        request.trim(),
        "POST /app/installations/456/access_tokens HTTP/1.1"
    );
    assert_eq!(headers["accept"], "application/vnd.github+json");
    assert_eq!(headers["user-agent"], "tix-shadow");
    assert_eq!(headers["x-github-api-version"], "2022-11-28");
    let jwt = headers["authorization"].strip_prefix("Bearer ").unwrap();
    let claims = decode::<Value>(jwt, public, &Validation::new(Algorithm::RS256))
        .expect("valid App JWT")
        .claims;
    assert_eq!(claims["iss"], "123");
    assert_eq!(
        claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(),
        600
    );
}

fn respond(stream: &mut TcpStream, status: &str, body: &Value) {
    let body = body.to_string();
    write!(
        stream,
        "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
}

fn write_fixture(path: &Path, data: &str, mode: u32) {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .unwrap()
        .write_all(data.as_bytes())
        .unwrap();
}

#[test]
fn app_auth_publishes_a_verified_neutral_check_run() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path().canonicalize().unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let (key, public) = key(&dir);
    let head = "a".repeat(40);
    let tree = "b".repeat(40);
    let request_id = "c".repeat(64);
    let run_id = "d".repeat(64);
    let pin = json!({
        "repository": "Epiphytic/tixology", "repository_id": 42, "app": 123,
        "target_kind": "main_push", "gate_name": "Tix shadow / fixture", "pr": null,
        "base": "e".repeat(40), "head": head, "tree": tree, "project": "fixture",
        "enforce_head_current": true,
        "pools": [{
            "pool_id": "pool", "project": "fixture", "ticket": "ticket-1", "revision": 1,
            "request_id": request_id, "plan_sha256": "f".repeat(64), "checks": ["unit"]
        }],
        "upstream_dependencies": {}, "protected_contexts": ["live"]
    });
    let request = json!({
        "project": "fixture", "ticket": "ticket-1", "revision": 1, "repository": pin["repository"],
        "head": head, "tree": tree, "request_id": request_id,
        "plan_sha256": pin["pools"][0]["plan_sha256"]
    });
    let run = json!({
        "project": "fixture", "ticket": "ticket-1", "revision": 1, "repository": pin["repository"],
        "head": head, "tree": tree, "request_id": request_id, "run_id": run_id, "attempt": 1,
        "check": {"kind": "command", "check_id": "unit"}, "result_code": "passed", "exit_code": 0,
        "archive": {"complete": true}
    });
    let inspect = json!({"request": request, "dispatch": {"state": "passed", "checks": [{
        "check_id": "unit", "state": "passed", "run_id": run_id, "attempt": 1, "retry_authorized": 0
    }]}});
    let verify = json!({"verification": "signature_and_assignment", "run": run});
    let inspect_run = json!({"run": run, "verified_outcome": "passed", "archive_key_version": 1});
    write_fixture(&dir.join("gate.json"), &pin.to_string(), 0o600);
    write_fixture(
        &dir.join(format!("{run_id}.json")),
        r#"{"admitted_at_ms":1000}"#,
        0o600,
    );
    let tix = dir.join("fake-tix");
    write_fixture(
        &tix,
        &format!(
            "#!/bin/sh\ncase \"$6/${{9:-}}\" in\n  inspect/) echo '{inspect}' ;;\n  inspect/{run_id}) echo '{inspect_run}' ;;\n  verify/{run_id}) echo '{verify}' ;;\n  logs/{run_id}) echo 'fixture logs' ;;\n  *) exit 1 ;;\nesac\n"
        ),
        0o700,
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = thread::spawn(move || {
        let mut stream = accept(&listener);
        let (request, headers, _) = read_request(&mut stream);
        verify_exchange(&request, &headers, &public);
        respond(&mut stream, "201 Created", &json!({"token": TOKEN}));

        for (method, path) in [
            ("GET", format!("git/commits/{head}")),
            ("GET", "git/ref/heads/main".into()),
            (
                "GET",
                format!("commits/{head}/check-runs?filter=all&per_page=100&page=1"),
            ),
            ("GET", format!("git/commits/{head}")),
            ("GET", "git/ref/heads/main".into()),
            ("POST", "check-runs".into()),
        ] {
            let mut stream = accept(&listener);
            let (request, headers, body) = read_request(&mut stream);
            assert_eq!(
                request.trim(),
                format!("{method} /repos/Epiphytic/tixology/{path} HTTP/1.1")
            );
            assert!(headers["authorization"].strip_prefix("Bearer ") == Some(TOKEN));
            if method == "POST" {
                let mut check_run: Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(check_run["name"], "Tix shadow / fixture");
                assert_eq!(check_run["head_sha"], head);
                assert_eq!(check_run["conclusion"], "neutral");
                assert_eq!(check_run["output"]["title"], "Shadow gate passed");
                check_run["app"] = json!({"id": 123});
                check_run["id"] = json!(101);
                respond(&mut stream, "201 Created", &check_run);
            } else {
                let response = if path.starts_with("git/commits/") {
                    json!({"sha": head, "tree": {"sha": tree}})
                } else if path.starts_with("git/ref/") {
                    json!({"object": {"type": "commit", "sha": head}})
                } else {
                    json!({"total_count": 0, "check_runs": []})
                };
                respond(&mut stream, "200 OK", &response);
            }
        }
    });
    let mut command = cli();
    command
        .args(["shadow", "publish-gate"])
        .arg(&dir)
        .arg("--tix")
        .arg(tix)
        .args(["--origin", "https://example.com", "--api-base", &base]);
    let output = app(&mut command, &key).output().unwrap();
    assert_redacted(&output);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap()["check_run_id"],
        101
    );
    server.join().unwrap();
}
