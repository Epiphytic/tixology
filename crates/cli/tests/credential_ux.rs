use std::process::Command;

fn cli() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_tixology"));
    command.env_clear().env("PATH", "/usr/bin:/bin");
    command
}

#[test]
fn gc_in_signing_session_exits_unsuccessfully_with_an_operator_step() {
    let output = cli()
        .env("TIXOLOGY_SESSION_SOCKET", "/fixture/nonexistent.sock")
        .args(["credentials", "gc"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("separate terminal") && error.contains("tix credentials gc"));
}

#[test]
fn revoke_help_distinguishes_issuer_scope_and_site_scope() {
    for (command, expected) in [
        ("authority", "tix subagent revoke"),
        ("subagent", "tix authority revoke"),
    ] {
        let output = cli().args([command, "revoke", "--help"]).output().unwrap();
        assert!(output.status.success());
        assert!(String::from_utf8(output.stdout).unwrap().contains(expected));
    }
}

#[test]
fn explicit_workspace_lookup_requires_exact_target_before_reaching_git() {
    let output = cli()
        .args([
            "credentials",
            "workspace",
            "--workspace",
            "/fixture/missing",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("--origin and --project"));
}

#[test]
fn authority_status_uses_explicit_origin_without_signer() {
    use std::{
        io::{Read, Write},
        net::TcpListener,
        time::Duration,
    };
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", server.local_addr().unwrap());
    let worker = std::thread::spawn(move || {
        let (mut stream, _) = server.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") && request.len() < 4096 {
            let mut byte = [0; 1];
            stream.read_exact(&mut byte).unwrap();
            request.push(byte[0]);
        }
        let request = String::from_utf8(request).unwrap();
        assert!(request.starts_with("GET "));
        assert!(!request.to_ascii_lowercase().contains("authorization:"));
        let body = r#"{"epoch_initialized":true}"#;
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
    });
    let output = cli()
        .args([
            "authority",
            "status",
            "--origin",
            &origin,
            "--identity-file",
            "/fixture/missing",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    worker.join().unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()["epoch_initialized"],
        true
    );
}
