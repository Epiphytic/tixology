use std::process::Command;

#[test]
fn finding_and_report_help_use_the_canonical_add_usage() {
    let help = |command: Option<&str>| {
        let output = Command::new(env!("CARGO_BIN_EXE_tix"))
            .env_clear()
            .args(command)
            .arg("--help")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{command:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };
    let finding = help(Some("finding"));
    for required in ["Usage: tix add", "--parent", "--stdin"] {
        assert!(finding.contains(required), "{finding}");
    }
    assert_eq!(finding, help(Some("add")));
    assert_eq!(finding, help(Some("report")));
    let root = help(None);
    let listing = root
        .lines()
        .find(|line| line.split_whitespace().next() == Some("add"))
        .expect("top-level help must list add");
    assert!(
        listing.contains("finding") && listing.contains("report"),
        "{listing}"
    );
}

#[test]
fn add_help_advertises_capture_and_input_errors_are_local() {
    let cli = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_tix"));
        command.env_clear().arg("add");
        command
    };
    let help = cli().arg("--help").output().unwrap();
    assert!(
        help.status.success(),
        "{}",
        String::from_utf8_lossy(&help.stderr)
    );
    let help = String::from_utf8(help.stdout).unwrap();
    for flag in [
        "--stdin",
        "--dry-run",
        "--ids-only",
        "--parent",
        "--execution-requirements",
    ] {
        assert!(help.contains(flag), "{flag}");
    }
    let conflict = cli()
        .args(["Finding", "--stdin", "--description", "Both"])
        .output()
        .unwrap();
    assert_eq!(conflict.status.code(), Some(2));
    assert!(conflict.stdout.is_empty());
}

#[test]
fn add_sends_bounded_stdin_to_dry_run_and_prints_only_the_planned_identity() {
    use std::{
        io::{BufRead, BufReader, Read, Write},
        net::TcpListener,
        process::Stdio,
        time::{Duration, Instant},
    };
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    server.set_nonblocking(true).unwrap();
    let origin = format!("http://{}", server.local_addr().unwrap());
    let worker = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut socket = loop {
            match server.accept() {
                Ok((socket, _)) => break socket,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "add did not submit the preview");
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("{error}"),
            }
        };
        socket.set_nonblocking(false).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut reader = BufReader::new(&mut socket);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert_eq!(
            line.trim_end(),
            "POST /projects/fixture/tasks/add/preview HTTP/1.1"
        );
        let mut length = 0;
        let mut signed = false;
        loop {
            line.clear();
            assert_ne!(reader.read_line(&mut line).unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            let (key, value) = line.trim_end().split_once(':').unwrap();
            if key.eq_ignore_ascii_case("content-length") {
                length = value.trim().parse().unwrap();
            }
            if key.eq_ignore_ascii_case("authorization") {
                signed = value.trim_start().starts_with("Nostr ");
            }
        }
        let mut bytes = vec![0; length];
        reader.read_exact(&mut bytes).unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(signed);
        assert_eq!(body["title"], "Observe repeated error");
        assert_eq!(body["kind"], "bug");
        assert_eq!(body["parent"], "root");
        assert_eq!(
            body["execution_requirements"],
            serde_json::json!({"sandbox":"workspace-write","harness":["codex","claude"]})
        );
        assert_eq!(body["idempotency_key"], "preview-one");
        let result = r#"{"version":1,"mode":"suggest","id":"finding-example","preview":true}"#;
        write!(
            socket,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{result}",
            result.len()
        )
        .unwrap();
    });
    let mut child = Command::new(env!("CARGO_BIN_EXE_tix"))
        .env_clear()
        .env("TIXOLOGY_SECRET_KEY", format!("{:064x}", 1))
        .args([
            "--origin",
            &origin,
            "--project",
            "fixture",
            "add",
            "-",
            "--dry-run",
            "--ids-only",
            "--key",
            "preview-one",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(br#"{"title":"Observe repeated error","kind":"bug","parent":"root","execution_requirements":{"sandbox":"workspace-write","harness":["codex","claude"]}}"#)
        .unwrap();
    let output = child.wait_with_output().unwrap();
    worker.join().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"finding-example\n");
}

#[test]
fn add_rejects_conflicting_and_oversized_stdin_without_submitting() {
    use std::{io::Write, process::Stdio};
    let cli = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_tix"));
        command
            .env_clear()
            .env("TIXOLOGY_SECRET_KEY", format!("{:064x}", 1))
            .args([
                "--origin",
                "http://127.0.0.1:9",
                "--project",
                "fixture",
                "add",
            ]);
        command
    };
    let conflict = cli().args(["-", "--parent", "root"]).output().unwrap();
    assert_eq!(conflict.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&conflict.stderr).contains("JSON stdin cannot"));
    let mut child = cli()
        .args(["Finding", "--parent", "root", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&vec![b'x'; 16 * 1024 + 1])
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("description exceeds"));
}
