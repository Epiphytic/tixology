use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    process::{Command, Output, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde_json::{Value, json};
use tixology::rdf::packing::pack_v1;

const URL: &str = "/projects/fixture/imports/rdf-stage";
const SECRET: &str = "0000000000000000000000000000000000000000000000000000000000000003";

fn source() -> String {
    // A compact Turtle document can still exceed the legacy statement limit.
    "@prefix ex: <urn:example:> .\nex:s ex:p ".to_owned() + &vec!["ex:o"; 2050].join(",") + " .\n"
}

fn import(listener: &TcpListener, input: &str, stdin: bool) -> Output {
    import_to(listener, input, stdin, "/spec/repository/", &[], None)
}

fn import_to(
    listener: &TcpListener,
    input: &str,
    stdin: bool,
    destination: &str,
    flags: &[&str],
    recovery_budget_ms: Option<&str>,
) -> Output {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("source.ttl");
    if !stdin {
        std::fs::write(&path, input).unwrap();
    }
    let mut command = Command::new(env!("CARGO_BIN_EXE_tixology"));
    command
        .current_dir(temp.path())
        .env_clear()
        .env("TIXOLOGY_SECRET_KEY", SECRET)
        .env(
            "TIXOLOGY_ORIGIN",
            format!("http://{}", listener.local_addr().unwrap()),
        )
        .env("TIXOLOGY_PROJECT", "fixture")
        .args([
            "import",
            "turtle",
            destination,
            "multipart-fixture",
            if stdin { "-" } else { path.to_str().unwrap() },
        ])
        .args(flags);
    if let Some(budget) = recovery_budget_ms {
        command.env("TIXOLOGY_RECOVERY_BUDGET_MS", budget);
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if stdin {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
    }
    child.wait_with_output().unwrap()
}

fn receive(listener: &TcpListener, method: &str, route: &str) -> (TcpStream, Vec<u8>) {
    let deadline = Instant::now() + Duration::from_secs(4);
    let mut stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("expected {method} {route}: {error}"),
        }
    };
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut input = BufReader::new(&mut stream);
    let mut line = String::new();
    input.read_line(&mut line).unwrap();
    assert_eq!(line.trim(), format!("{method} {route} HTTP/1.1"));
    let mut length = 0;
    let mut authorization = None;
    let mut media_type = None;
    loop {
        line.clear();
        input.read_line(&mut line).unwrap();
        if line.trim().is_empty() {
            break;
        }
        let (name, value) = line.split_once(':').unwrap();
        if name.eq_ignore_ascii_case("content-length") {
            length = value.trim().parse().unwrap();
        }
        if name.eq_ignore_ascii_case("authorization") {
            authorization = Some(value.trim().to_owned());
        }
        if name.eq_ignore_ascii_case("content-type") {
            media_type = Some(value.trim().to_owned());
        }
    }
    let mut body = vec![0; length];
    input.read_exact(&mut body).unwrap();
    if route.contains("/parts/") {
        assert_eq!(media_type.as_deref(), Some("application/n-triples"));
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let verification = tixology_identity::verify(
        &authorization.expect("scoped Nostr authorization"),
        &format!("http://{}{route}", listener.local_addr().unwrap()),
        method,
        &body,
        now,
    )
    .unwrap();
    assert_eq!(
        verification.principal,
        "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
    );
    (stream, body)
}

fn respond(mut stream: TcpStream, status: &str, value: Value) {
    let body = value.to_string();
    write!(stream,
        "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()).unwrap();
}

#[test]
fn large_import_authenticates_capability_read_and_refuses_unsupported_server() {
    let json_expands = format!("# {}\n<urn:s> <urn:p> <urn:o> .\n", "\\".repeat(33_000));
    let raw_large = format!("# {}\n<urn:s> <urn:p> <urn:o> .\n", "x".repeat(66_000));
    for (input, status) in [
        (source(), "404 Not Found"),
        (json_expands, "405 Method Not Allowed"),
        (raw_large, "200 OK"),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        thread::scope(|scope| {
            let child = scope.spawn(|| import(&listener, &input, true));
            let (stream, body) = receive(&listener, "GET", URL);
            assert!(body.is_empty());
            respond(stream, status, json!({"error":"no staged protocol"}));
            let output = child.join().unwrap();
            assert!(!output.status.success());
            assert!(output.stdout.is_empty());
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert!(
                stderr.contains("upgrade the service") && stderr.contains("rdf-stage-v1"),
                "{stderr}"
            );
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
        });
    }
}

fn prelude(listener: &TcpListener, version: u64) -> Value {
    prelude_with_validation(listener, version, false)
}

fn prelude_with_validation(listener: &TcpListener, version: u64, validation: bool) -> Value {
    let (socket, _) = receive(listener, "GET", URL);
    let mut capability = json!({
        "protocol":"rdf-stage-v1", "max_parts":64, "max_part_bytes":49152,
        "max_bytes":1048576, "max_statements":8192,
    });
    if validation {
        capability["publication"] = json!({"validation":"generation-v1"});
    }
    respond(socket, "200 OK", capability);
    let (socket, lookup) = receive(listener, "POST", &format!("{URL}/version"));
    assert_eq!(
        serde_json::from_slice::<Value>(&lookup).unwrap(),
        json!({
            "destination":"/spec/repository/", "source":"multipart-fixture",
        })
    );
    respond(socket, "200 OK", json!({ "version":version }));
    json!({"destination":"/spec/repository/","source":"multipart-fixture","expected_version":version})
}

fn stage(id: &str, version: u64, missing: &[usize]) -> Value {
    json!({"id":id,"state":"staged","version":version,"missing":missing})
}

fn lose_response(mut socket: TcpStream) {
    socket.write_all(
        b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{",
    ).unwrap();
}

#[test]
fn stdin_fresh_process_resumes_lost_part_and_committed_response() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let input = source();
    let mut parts = Vec::new();
    let manifest = pack_v1(&input, None, |bytes| {
        parts.push(bytes.to_vec());
        Ok(())
    })
    .unwrap();
    assert_eq!(parts.len(), 9);
    let id = "a".repeat(64);
    let mut expected = prelude_request();

    for invocation in 0..3 {
        thread::scope(|scope| {
            // Disable in-process replay so this fixture exercises fresh-process recovery.
            let child = scope.spawn(|| {
                import_to(
                    &listener,
                    &input,
                    invocation != 0,
                    "/spec/repository/",
                    &[],
                    Some("0"),
                )
            });
            let binding_version = u64::from(invocation == 2);
            expected["expected_version"] =
                prelude(&listener, binding_version)["expected_version"].clone();
            expected["manifest"] = hex::encode(manifest.encode()).into();
            let (socket, body) = receive(&listener, "POST", URL);
            assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), expected);
            let result =
                json!({"destination":"/spec/repository/","source":"multipart-fixture","version":1});
            let committed =
                json!({"id":id,"state":"committed","version":1,"missing":[],"result":result});

            if invocation == 2 {
                respond(socket, "200 OK", committed);
            } else {
                let first = if invocation == 0 { 0 } else { 2 };
                let missing = (first..parts.len()).collect::<Vec<_>>();
                respond(socket, "200 OK", stage(&id, binding_version, &missing));
                for (i, part) in parts.iter().enumerate().skip(first) {
                    let (socket, body) =
                        receive(&listener, "POST", &format!("{URL}/{id}/parts/{i}"));
                    assert_eq!(&body, part);
                    if invocation == 0 && i == 1 {
                        lose_response(socket);
                        break;
                    }
                    let remaining = (i + 1..parts.len()).collect::<Vec<_>>();
                    respond(socket, "200 OK", stage(&id, 0, &remaining));
                }
                if invocation == 1 {
                    let (socket, body) = receive(&listener, "POST", &format!("{URL}/{id}/commit"));
                    assert!(body.is_empty());
                    lose_response(socket);
                }
            }

            let output = child.join().unwrap();
            if invocation < 2 {
                assert_eq!(output.status.code(), Some(3));
                assert!(output.stdout.is_empty());
                assert!(
                    String::from_utf8(output.stderr)
                        .unwrap()
                        .contains("replay standard input")
                );
            } else {
                assert!(
                    output.status.success(),
                    "{}",
                    String::from_utf8_lossy(&output.stderr)
                );
                assert_eq!(
                    serde_json::from_slice::<Value>(&output.stdout).unwrap(),
                    result
                );
            }
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
        });
    }
}

fn prelude_request() -> Value {
    json!({"destination":"/spec/repository/","source":"multipart-fixture"})
}

#[test]
fn server_capability_limit_rejects_before_binding_lookup_or_any_upload() {
    let mut caps = json!({
        "protocol":"rdf-stage-v1", "max_parts":1, "max_part_bytes":49152,
        "max_bytes":1048576, "max_statements":8192,
    });
    for (key, status, message) in [
        ("max_parts", 2, "max_parts limit (9 > 1)"),
        (
            "max_bytes",
            1,
            "invalid rdf-stage-v1 capability limit max_bytes",
        ),
    ] {
        if key == "max_bytes" {
            caps["max_parts"] = 64.into();
            caps.as_object_mut().unwrap().remove(key);
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        thread::scope(|scope| {
            let child = scope.spawn(|| import(&listener, &source(), true));
            let (socket, _) = receive(&listener, "GET", URL);
            respond(socket, "200 OK", caps.clone());
            let output = child.join().unwrap();
            assert_eq!(output.status.code(), Some(status));
            assert!(String::from_utf8(output.stderr).unwrap().contains(message));
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
        });
    }
}

#[test]
fn a_history_operation_explicitly_stages_small_turtle_and_only_changes_begin_identity() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    const DESTINATION: &str = "/history/repository/";
    const INPUT: &str = "<urn:s> <urn:p> <urn:o> .\n";
    thread::scope(|scope| {
        let child = scope.spawn(|| {
            import_to(
                &listener,
                INPUT,
                true,
                DESTINATION,
                &["--operation", "manual-replay"],
                None,
            )
        });
        let (socket, _) = receive(&listener, "GET", URL);
        respond(
            socket,
            "200 OK",
            json!({
                "protocol":"rdf-stage-v1", "max_parts":64, "max_part_bytes":49152,
                "max_bytes":2097152, "max_statements":8192,
            }),
        );
        let expected = json!({"destination":DESTINATION,"source":"multipart-fixture"});
        let (socket, body) = receive(&listener, "POST", &format!("{URL}/version"));
        assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), expected);
        respond(socket, "200 OK", json!({"version":0}));
        let (socket, body) = receive(&listener, "POST", URL);
        let manifest = pack_v1(INPUT, None, |_| Ok(())).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({
                "destination":DESTINATION,"source":"multipart-fixture","expected_version":0,
                "manifest":hex::encode(manifest.encode()),"operation":"manual-replay",
            })
        );
        respond(
            socket,
            "200 OK",
            json!({"id":"a".repeat(64),"state":"committed","version":1,"missing":[]}),
        );
        let output = child.join().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    });
}

#[test]
fn invalid_scope_or_oversized_begin_fails_without_any_request() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let out = import_to(&listener, &source(), true, "/task/not-ontology/", &[], None);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8(out.stderr)
            .unwrap()
            .contains("requires a destination")
    );
    let large_manifest = "@prefix ex: <urn:example:> .\nex:s ex:p ".to_owned()
        + &"ex:o,".repeat(830 * 256 - 1)
        + "ex:o .";
    let out = import(&listener, &large_manifest, true);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8(out.stderr)
            .unwrap()
            .contains("manifest exceeds the 64 KiB request limit")
    );
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn superseded_commit_is_rejected_on_begin_and_part_status() {
    let input = source();
    let id = "a".repeat(64);
    for during_part in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        thread::scope(|scope| {
            let child = scope.spawn(|| import(&listener, &input, true));
            prelude(&listener, 2);
            let (begin, _) = receive(&listener, "POST", URL);
            let committed = if during_part {
                respond(begin, "200 OK", stage(&id, 1, &[0]));
                receive(&listener, "POST", &format!("{URL}/{id}/parts/0")).0
            } else {
                begin
            };
            respond(
                committed,
                "200 OK",
                json!({
                    "id":id,"state":"committed","version":1,"missing":[],
                    "active":false,"active_version":2,"result":{"version":1},
                }),
            );
            let output = child.join().unwrap();
            assert_eq!(output.status.code(), Some(1));
            assert!(output.stdout.is_empty());
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert!(
                stderr.contains("superseded") && stderr.contains("--operation"),
                "{stderr}"
            );
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
        });
    }
}

#[test]
fn staged_publication_drives_validation_before_commit() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let input = source();
    let id = "a".repeat(64);

    thread::scope(|scope| {
        let child = scope.spawn(|| import(&listener, &input, true));
        prelude_with_validation(&listener, 4, true);
        let (socket, _) = receive(&listener, "POST", URL);
        // A previous invocation sent all parts. Resume from server progress.
        respond(socket, "200 OK", stage(&id, 4, &[]));
        for validated in [false, true] {
            let (socket, body) = receive(&listener, "POST", &format!("{URL}/{id}/advance"));
            assert!(body.is_empty());
            let mut progress = stage(&id, 4, &[]);
            progress["validated"] = json!(validated);
            respond(socket, "200 OK", progress);
        }
        let (socket, body) = receive(&listener, "POST", &format!("{URL}/{id}/commit"));
        assert!(body.is_empty());
        let result = json!({"created":0,"updated":1,"skipped":0});
        respond(
            socket,
            "200 OK",
            json!({"id":id,"state":"committed","version":5,"missing":[],"result":result}),
        );
        let output = child.join().unwrap();
        assert!(output.status.success(), "{:?}", output);
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout).unwrap(),
            result
        );
    });
}

#[test]
fn staged_publication_refuses_invalid_validation_progress() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let input = source();
    let id = "a".repeat(64);

    for progress in [
        stage(&id, 4, &[]),
        json!({"id":id,"state":"staged","version":5,"missing":[],"validated":true}),
        json!({"id":id,"state":"staged","version":4,"missing":[0],"validated":true}),
    ] {
        thread::scope(|scope| {
            let child = scope.spawn(|| import(&listener, &input, true));
            prelude_with_validation(&listener, 4, true);
            let (socket, _) = receive(&listener, "POST", URL);
            respond(socket, "200 OK", stage(&id, 4, &[]));
            let (socket, _) = receive(&listener, "POST", &format!("{URL}/{id}/advance"));
            respond(socket, "200 OK", progress);
            let output = child.join().unwrap();
            assert_eq!(output.status.code(), Some(3), "{:?}", output);
            assert!(String::from_utf8_lossy(&output.stderr).contains("Retry with the same"));
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
        });
    }
}

#[test]
fn schema_recheck_only_revalidates_one_matching_commit_with_shared_budget() {
    let conflict = json!({"error":"import conflict","conflicts":[{"id":"multipart-fixture","reason":"schema changed; advance the upload again"}]});
    let mut other = conflict.clone();
    other["conflicts"][0]["id"] = json!("other");
    let mut multiple = conflict.clone();
    multiple["conflicts"]
        .as_array_mut()
        .unwrap()
        .push(conflict["conflicts"][0].clone());
    for (error, validate, steps, exit) in [
        (other, true, 1, 1),
        (multiple, true, 1, 1),
        (conflict.clone(), false, 0, 1),
        (conflict.clone(), true, 1, 0),
        (conflict.clone(), true, 1, 1),
        (conflict.clone(), true, 511, 3),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let input = source();
        let id = "a".repeat(64);
        thread::scope(|scope| {
            let child = scope.spawn(|| import(&listener, &input, true));
            prelude_with_validation(&listener, 4, validate);
            let (socket, _) = receive(&listener, "POST", URL);
            respond(socket, "200 OK", stage(&id, 4, &[]));
            let step = |done: bool| {
                let (socket, _) = receive(&listener, "POST", &format!("{URL}/{id}/advance"));
                let mut reply = stage(&id, 4, &[]);
                reply["validated"] = json!(done);
                respond(socket, "200 OK", reply);
            };
            let commit = || receive(&listener, "POST", &format!("{URL}/{id}/commit")).0;
            for i in 0..steps {
                step(i + 1 == steps);
            }
            respond(commit(), "409 Conflict", error.clone());
            if validate && error == conflict {
                step(false);
                if exit != 3 {
                    step(true);
                    if exit == 0 {
                        respond(
                            commit(),
                            "200 OK",
                            json!({"id":id,"version":5,"state":"committed","missing":[],"result":{"updated":1}}),
                        );
                    } else {
                        respond(commit(), "409 Conflict", conflict.clone());
                    }
                }
            }
            let output = child.join().unwrap();
            assert_eq!(output.status.code(), Some(exit), "{output:?}");
            if exit == 3 {
                assert!(String::from_utf8_lossy(&output.stderr).contains("advance limit"));
            }
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
        });
    }
}
