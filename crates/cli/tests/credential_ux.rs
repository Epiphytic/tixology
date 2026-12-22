use std::process::Command;

fn cli() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_tixology"));
    command.env_clear().env("PATH", "/usr/bin:/bin");
    command
}

#[test]
fn gc_in_signing_session_reports_a_skipped_sweep_without_breaking_hooks() {
    let output = cli()
        .env("TIXOLOGY_SESSION_SOCKET", "/fixture/nonexistent.sock")
        .args(["credentials", "gc"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["removed"], 0);
    assert_eq!(report["skipped"], true);
    assert_eq!(report["reason"], "signing_session");
    let next_action = report["next_action"].as_str().unwrap();
    assert!(
        next_action.contains("separate terminal") && next_action.contains("tix credentials gc")
    );

    let help = cli()
        .args(["credentials", "gc", "--help"])
        .output()
        .unwrap();
    assert!(help.status.success());
    let help = String::from_utf8(help.stdout).unwrap();
    assert!(help.contains("outside tix session run") && help.contains("skipped: true"));
}

#[test]
fn cleanup_status_preserves_pending_counts_and_guides_the_operator_in_place() {
    use sha2::{Digest, Sha256};
    use std::fs;

    let state = tempfile::tempdir().unwrap();
    let directory = state.path().join("tixology/credentials");
    fs::create_dir_all(&directory).unwrap();
    let inventory = directory.join(format!("{}.json", hex::encode(Sha256::digest(b""))));
    let records: Vec<_> = (0..30)
        .map(|id| {
            serde_json::json!({
                "kind": "worker", "reference": format!("old-worker-{id}"),
                "stage": "worker_removal", "reason": "locked_or_denied",
            })
        })
        .collect();
    let original = serde_json::to_vec(&serde_json::json!({
        "last_sweep": 42, "workers": {}, "leases": {}, "cleanup_pending": records,
    }))
    .unwrap();
    fs::write(&inventory, &original).unwrap();

    let output = cli()
        .env("XDG_STATE_HOME", state.path())
        .args(["credentials", "cleanup-status"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["last_sweep"], 42);
    assert_eq!(report["pending"], serde_json::json!(records));
    assert_eq!(report["summary"][0]["count"], 30);
    assert_eq!(report["summary"][0]["reason"], "locked_or_denied");
    let action = report["next_action"].as_str().unwrap();
    assert!(action.contains("tix credentials gc"));
    assert!(!action.contains("separate terminal"), "{action}");
    assert!(!action.contains("cleanup-status"), "{action}");
    assert_eq!(fs::read(&inventory).unwrap(), original);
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
