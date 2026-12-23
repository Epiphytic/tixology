use std::{
    fs,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::Path,
    process::{Command, Output},
};

use serde_json::Value;

fn doctor() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_tix"));
    command.env_clear().args(["doctor", "--json"]);
    command
}

fn report(output: &Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn doctor_keeps_offline_diagnostics_and_redacts_untrusted_values() {
    let dir = tempfile::tempdir().unwrap();
    let sentinel = "SECRET_SENTINEL";
    fs::write(
        dir.path().join("plugin.json"),
        format!("{{\"name\":\"{sentinel}\",\"version\":\"0.1.0\"}}"),
    )
    .unwrap();
    let output = doctor()
        .args(["--offline", "--plugin-dir"])
        .arg(dir.path())
        .env("TIXOLOGY_SESSION_CAPABILITY", sentinel)
        .env("TIXOLOGY_SECRET_KEY", sentinel)
        .env("TIXOLOGY_TURN_BINDING", dir.path().join(sentinel))
        .output()
        .unwrap();
    let data = report(&output);
    assert_eq!(data["version"], 1);
    let codes: Vec<_> = data["checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["code"].as_str())
        .collect();
    assert!(codes.contains(&"plugin_metadata_invalid"));
    assert!(codes.contains(&"session_incomplete"));
    assert!(codes.contains(&"service_offline"));
    assert!(!String::from_utf8_lossy(&output.stdout).contains(sentinel));
    assert!(!String::from_utf8_lossy(&output.stderr).contains(sentinel));
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

fn code(data: &Value, expected: &str) -> bool {
    data["checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["code"] == expected)
}

fn write_codex_config(path: &Path, contents: &str) {
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(contents.as_bytes())
        .unwrap();
}

#[test]
fn offline_doctor_recommends_protection_only_for_canonical_enabled_codex_marketplace() {
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("config.toml");
    let canonical = r#"
        [plugins."agent-turn@tixology"]
        enabled = true
        [marketplaces.tixology]
        source_type = "git"
        source = "https://github.com/Epiphytic/tixology.git"
    "#;
    let check_code = "codex_hook_marketplace_unprotected";
    for (configuration, expected) in [
        (canonical.to_owned(), true),
        (canonical.replace("true", "false"), false),
        (canonical.replace("Epiphytic", "example"), false),
        (canonical.replace("\"git\"", "\"local\""), false),
        (format!("{canonical}\nref = \"stable\""), false),
        (format!("{canonical}\nrev = \"abcdef\""), false),
        ("invalid [".to_owned(), false),
    ] {
        write_codex_config(&path, &configuration);
        let output = doctor()
            .arg("--offline")
            .env("CODEX_HOME", home.path())
            .output()
            .unwrap();
        let data = report(&output);
        assert_eq!(code(&data, check_code), expected, "{configuration}");
        if expected {
            let warning = data["checks"]
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["code"] == check_code)
                .unwrap();
            assert_eq!(warning["severity"], "warning");
            let message = warning["message"].as_str().unwrap();
            assert!(
                message.contains("bash setup.sh --protect-codex-hooks"),
                "{message}"
            );
            assert!(message.contains("verified"), "{message}");
            assert!(message.contains("Close all Codex sessions"), "{message}");
        }
        assert_eq!(fs::read_to_string(&path).unwrap(), configuration);
    }

    write_codex_config(&path, canonical);
    for options in [
        vec!["--plugin-version", "0.1.0"],
        vec!["--plugin-dir", home.path().to_str().unwrap()],
    ] {
        let output = doctor()
            .arg("--offline")
            .args(options)
            .env("CODEX_HOME", home.path())
            .output()
            .unwrap();
        assert!(!code(&report(&output), check_code));
    }
    for variable in [
        "TIXOLOGY_CODEX_RELEASE_PIN",
        "TIXOLOGY_CODEX_RELEASE_HOOK_SOURCE",
        "CLAUDE_PLUGIN_ROOT",
    ] {
        let output = doctor()
            .arg("--offline")
            .env("CODEX_HOME", home.path())
            .env(variable, "fixture")
            .output()
            .unwrap();
        assert!(!code(&report(&output), check_code));
    }

    let fake_home = tempfile::tempdir().unwrap();
    let default_home = fake_home.path().join(".codex");
    fs::create_dir(&default_home).unwrap();
    write_codex_config(&default_home.join("config.toml"), canonical);
    let output = Command::new(env!("CARGO_BIN_EXE_tix"))
        .env_clear()
        .args(["doctor", "--offline"])
        .env("HOME", fake_home.path())
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        text.contains("bash setup.sh --protect-codex-hooks"),
        "{text}"
    );
    assert!(!text.contains("github.com"), "{text}");

    let symlink = fake_home.path().join("linked");
    fs::create_dir(&symlink).unwrap();
    std::os::unix::fs::symlink(&path, symlink.join("config.toml")).unwrap();
    let output = doctor()
        .arg("--offline")
        .env("CODEX_HOME", symlink)
        .output()
        .unwrap();
    assert!(!code(&report(&output), check_code));
}

const BROKER_KEY: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const OTHER_KEY: &str = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";
const TEST_CAPABILITY: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn broker(
    socket: std::os::unix::net::UnixListener,
    replies: Vec<(&'static str, Value)>,
) -> std::thread::JoinHandle<()> {
    use std::{
        io::{BufRead, BufReader, Write},
        time::{Duration, Instant},
    };
    socket.set_nonblocking(true).unwrap();
    std::thread::spawn(move || {
        for (action, reply) in replies {
            let start = Instant::now();
            let (mut client, _) = loop {
                match socket.accept() {
                    Ok(client) => break client,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            start.elapsed() < Duration::from_secs(3),
                            "doctor sent no broker request for {action}"
                        );
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("{error}"),
                }
            };
            client.set_nonblocking(false).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut line = String::new();
            BufReader::new(&client).read_line(&mut line).unwrap();
            let frame: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(frame["capability"], TEST_CAPABILITY);
            assert_eq!(frame["profile"], "fixture");
            assert!(frame["action"] == action || frame["action"].get(action).is_some());
            if action == "Sign" {
                assert_eq!(frame["action"]["Sign"]["method"], "GET");
            }
            writeln!(client, "{reply}").unwrap();
        }
    })
}

fn launched(socket: &std::path::Path, origin: &str, key: &str) -> Command {
    let mut command = doctor();
    command
        .env("TIXOLOGY_SESSION_SOCKET", socket)
        .env("TIXOLOGY_SESSION_CAPABILITY", TEST_CAPABILITY)
        .env("TIXOLOGY_TURN_WORKSPACE", socket.parent().unwrap())
        .env(
            "TIXOLOGY_TURN_WORKSPACE_PIN",
            serde_json::json!(["workspace", origin, "fixture-project", "fixture", key]).to_string(),
        );
    command
}

#[test]
fn inherited_broker_checks_expired_lease_and_mismatched_signer_without_echoing_values() {
    use std::os::unix::{fs::PermissionsExt, net::UnixListener};
    for mismatch in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let socket = dir.path().join("broker");
        let binding = dir.path().join("BINDING_SENTINEL");
        let claim = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        fs::write(
            &binding,
            serde_json::json!({
                "project":"fixture-project","claim":claim,"ticket":"PRIVATE_TICKET"
            })
            .to_string(),
        )
        .unwrap();
        fs::set_permissions(&binding, fs::Permissions::from_mode(0o600)).unwrap();
        let mut replies = vec![("PublicKey", serde_json::json!({"Ok":BROKER_KEY}))];
        if !mismatch {
            replies.push(("Check", serde_json::json!({"Err":"signing session has no live lease for the turn binding. Recover the original claim with the same signing identity before launching"})));
        }
        let worker = broker(UnixListener::bind(&socket).unwrap(), replies);
        let output = launched(
            &socket,
            "http://127.0.0.1:99",
            if mismatch { OTHER_KEY } else { BROKER_KEY },
        )
        .arg("--offline")
        .env("TIXOLOGY_TURN_BINDING", &binding)
        .output()
        .unwrap();
        let data = report(&output);
        worker
            .join()
            .unwrap_or_else(|_| panic!("{data} {}", String::from_utf8_lossy(&output.stderr)));
        let expected = if mismatch {
            "session_signer_mismatch"
        } else {
            "session_lease_missing_or_expired"
        };
        assert!(
            code(&data, expected),
            "{data} {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let bytes = String::from_utf8(output.stdout).unwrap();
        for private in [
            BROKER_KEY,
            OTHER_KEY,
            claim,
            "BINDING_SENTINEL",
            "PRIVATE_TICKET",
            "fixture-project",
        ] {
            assert!(!bytes.contains(private));
        }
        assert!(output.stderr.is_empty());
    }
}

#[test]
fn installed_plugin_pin_selects_one_retained_version_and_never_runs_hook_commands() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("plugins/cache/tixology/agent-turn");
    for version in ["0.20.0", "0.27.0"] {
        let version_root = root.join(version);
        fs::create_dir_all(version_root.join("hooks")).unwrap();
        fs::create_dir_all(version_root.join("scripts")).unwrap();
        fs::write(
            version_root.join("plugin.json"),
            serde_json::json!({"name":"agent-turn","version":version}).to_string(),
        )
        .unwrap();
        fs::write(
            version_root.join("scripts/hook.py"),
            "raise RuntimeError('HOOK_MUST_NOT_RUN')\n",
        )
        .unwrap();
        let hooks: std::collections::BTreeMap<_, _> = ["Stop", "PostToolUse", "SessionStart"]
            .into_iter().map(|event| (event, serde_json::json!([
                {"hooks":[{"type":"command","command":"python3 \"${CLAUDE_PLUGIN_ROOT}/scripts/hook.py\""}]}
            ]))).collect();
        fs::write(
            version_root.join("hooks/hooks.json"),
            serde_json::json!({"hooks":hooks}).to_string(),
        )
        .unwrap();
    }
    let run = |args: &[&str]| {
        doctor()
            .arg("--offline")
            .args(args)
            .env("CODEX_HOME", dir.path())
            .output()
            .unwrap()
    };
    assert!(code(&report(&run(&[])), "plugin_selection_required"));
    let selected = run(&["--plugin-version", "0.20.0"]);
    let data = report(&selected);
    assert_eq!(data["selected_plugin_version"], "0.20.0");
    assert!(code(&data, "plugin_version_drift"));
    assert!(code(&data, "hook_files_present"));
    assert!(code(&data, "hook_trust_unverified"));
    assert!(selected.stderr.is_empty());
    fs::remove_file(root.join("0.20.0/scripts/hook.py")).unwrap();
    assert!(code(
        &report(&run(&["--plugin-version", "0.20.0"])),
        "hook_files_invalid"
    ));
}

#[test]
fn doctor_bounds_service_probes_and_redacts_degraded_responses() {
    use std::{
        io::{BufRead, BufReader, Write},
        net::TcpListener,
        time::{Duration, Instant},
    };
    for timeout in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let stream = accept_service(&listener);
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut stream = BufReader::new(stream);
            let mut line = String::new();
            stream.read_line(&mut line).unwrap();
            assert_eq!(
                line.trim_end(),
                "GET /projects/fixture-project/tasks/intake-capabilities HTTP/1.1"
            );
            if timeout {
                std::thread::sleep(Duration::from_millis(900));
            } else {
                let body = "SERVER_SECRET_SENTINEL";
                write!(
                    stream.get_mut(),
                    "HTTP/1.1 503 Unavailable\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
            listener.set_nonblocking(true).unwrap();
            assert!(listener.accept().is_err(), "doctor retried a service probe");
        });
        let start = Instant::now();
        let output = doctor()
            .args(["--origin", &origin, "--project", "fixture-project"])
            .output()
            .unwrap();
        assert!(start.elapsed() < Duration::from_secs(3));
        server.join().unwrap();
        let data = report(&output);
        assert!(code(
            &data,
            if timeout {
                "service_timeout"
            } else {
                "service_degraded"
            }
        ));
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(!stdout.contains(&origin) && !stdout.contains("SERVER_SECRET_SENTINEL"));
        assert!(output.stderr.is_empty());
    }
}

#[test]
fn doctor_checks_bound_service_protocols_with_the_verified_broker_only() {
    use std::{
        io::{BufRead, BufReader, Write},
        net::TcpListener,
        os::unix::{fs::PermissionsExt, net::UnixListener},
        time::Duration,
    };
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let socket = dir.path().join("broker");
    let turn = dir.path().join("binding");
    fs::write(
        &turn,
        serde_json::json!({
            "project":"fixture-project","ticket":"private-ticket","claim":"fixture-claim"
        })
        .to_string(),
    )
    .unwrap();
    fs::set_permissions(&turn, fs::Permissions::from_mode(0o600)).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let fake_header = "Nostr FIXTURE_AUTHORIZATION";
    let mut replies = vec![
        ("PublicKey", serde_json::json!({"Ok":BROKER_KEY})),
        ("Check", serde_json::json!({"Ok":null})),
    ];
    replies.extend((0..3).map(|_| ("Sign", serde_json::json!({"Ok":fake_header}))));
    let broker = broker(UnixListener::bind(&socket).unwrap(), replies);
    let server = std::thread::spawn(move || {
        for (route, body) in [
            (
                "tasks/intake-capabilities",
                r#"{"linked_intake":"rdf-neighborhood-v1","execution_brief":"execution-brief-v1"}"#,
            ),
            ("nodes/private-ticket", "{}"),
            (
                "tasks/private-ticket/detached-review",
                r#"{"protocol":"detached-review-v1","supported":true}"#,
            ),
        ] {
            let stream = accept_service(&listener);
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut stream = BufReader::new(stream);
            let mut line = String::new();
            stream.read_line(&mut line).unwrap();
            assert_eq!(
                line.trim_end(),
                format!("GET /projects/fixture-project/{route} HTTP/1.1")
            );
            let mut authorized = false;
            loop {
                line.clear();
                assert_ne!(stream.read_line(&mut line).unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
                if let Some((key, value)) = line.split_once(':') {
                    authorized |=
                        key.eq_ignore_ascii_case("authorization") && value.trim() == fake_header;
                }
            }
            assert!(authorized);
            write!(
                stream.get_mut(),
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
    });
    let output = launched(&socket, &origin, BROKER_KEY)
        .env("TIXOLOGY_TURN_BINDING", turn)
        .output()
        .unwrap();
    broker.join().unwrap();
    server.join().unwrap();
    let data = report(&output);
    for expected in [
        "session_valid",
        "binding_live_lease",
        "service_protocol_supported",
        "service_read_permitted",
        "detached_review_supported",
    ] {
        assert!(code(&data, expected), "{data}");
    }
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(!stdout.contains(fake_header));
    assert!(!stdout.contains("private-ticket"));
    assert!(output.stderr.is_empty());
}

fn accept_service(listener: &std::net::TcpListener) -> std::net::TcpStream {
    use std::time::{Duration, Instant};

    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).unwrap();
                return stream;
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "doctor sent no service request");
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("{error}"),
        }
    }
}

#[test]
fn explicit_cache_version_takes_precedence_over_host_root() {
    let home = tempfile::tempdir().unwrap();
    let selected = home.path().join("plugins/cache/tixology/agent-turn/0.1.0");
    fs::create_dir_all(&selected).unwrap();
    fs::write(
        selected.join("plugin.json"),
        r#"{"name":"agent-turn","version":"0.1.0"}"#,
    )
    .unwrap();
    let result = doctor()
        .args(["--offline", "--plugin-version", "0.1.0"])
        .env("CODEX_HOME", home.path())
        .env("CLAUDE_PLUGIN_ROOT", home.path())
        .output()
        .unwrap();
    let data = report(&result);
    assert!(code(&data, "plugin_version_drift"));
    assert!(!code(&data, "plugin_metadata_invalid"));
}
