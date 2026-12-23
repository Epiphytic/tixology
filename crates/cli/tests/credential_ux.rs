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

#[test]
fn gc_dry_run_reports_inventory_without_mutation_or_keychain_access() {
    use sha2::{Digest, Sha256};
    use std::{fs, process::Stdio};

    let state = tempfile::tempdir().unwrap();
    let directory = state.path().join("tixology/credentials");
    fs::create_dir_all(&directory).unwrap();
    let keychain = state.path().join("absent.keychain-db");
    let inventory = directory.join(format!(
        "{}.json",
        hex::encode(Sha256::digest(keychain.as_os_str().as_encoded_bytes()))
    ));
    let child = Command::new("/bin/cat")
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    struct Child(std::process::Child);
    impl Drop for Child {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let child = Child(child);
    let stamp = Command::new("/bin/ps")
        .env("LC_ALL", "C")
        .env("TZ", "UTC")
        .args(["-p", &child.0.id().to_string(), "-o", "uid=,lstart="])
        .output()
        .unwrap();
    assert!(stamp.status.success());
    let stamp = std::str::from_utf8(&stamp.stdout).unwrap().trim();
    let mut workers = serde_json::Map::new();
    for (id, public) in [
        (0, "former"),
        (1, "lease-holder"),
        (2, "live"),
        (3, "conditional"),
    ] {
        workers.insert(
            format!("agent-{id:026x}"),
            serde_json::json!({"public_key":public,"created":1,"processes":{}}),
        );
    }
    workers[&format!("agent-{:026x}", 2)]["processes"] =
        serde_json::json!({child.0.id().to_string():stamp});
    workers.insert(
        "operator".into(),
        serde_json::json!({"public_key":"operator","created":1,"processes":{}}),
    );
    let expired = format!("lease:{}", "a".repeat(64));
    let active = format!("lease:{}", "b".repeat(64));
    let original = serde_json::to_vec_pretty(&serde_json::json!({
        "last_sweep": 42,
        "workers": workers,
        "leases": {
            &expired: {"owner":"conditional","expires":1},
            &active: {"owner":"lease-holder","expires":i64::MAX},
        },
        "cleanup_pending": [{
            "kind":"lease","reference":expired,"stage":"lease_removal","reason":"locked_or_denied"
        }],
    }))
    .unwrap();
    fs::write(&inventory, &original).unwrap();

    let output = cli()
        .env("XDG_STATE_HOME", state.path())
        .env("TIXOLOGY_KEYCHAIN", &keychain)
        .args(["credentials", "gc", "--dry-run"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["dry_run"], true);
    assert_eq!(report["removed"], 0);
    assert_eq!(report["counts"]["eligible"], 2);
    assert_eq!(report["counts"]["conditional"], 1);
    assert_eq!(report["counts"]["protected"], 3);
    assert_eq!(report["counts"]["unknown"], 1);
    assert_eq!(report["cleanup_pending"][0]["reason"], "locked_or_denied");
    let entries = report["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 7);
    let reference = |kind: &str, name: &str| {
        hex::encode(Sha256::digest(format!(
            "tixology/credentials/gc/v1\0{kind}\0{name}"
        )))
    };
    assert!(entries.contains(&serde_json::json!({
        "reference":reference("lease", &expired), "kind":"lease",
        "disposition":"eligible", "reason":"expired_lease"
    })));
    assert!(entries.contains(&serde_json::json!({
        "reference":reference("worker", &format!("agent-{:026x}", 3)), "kind":"worker",
        "disposition":"conditional", "reason":"awaits_expired_lease_removal"
    })));
    let rendered = report.to_string();
    for hidden in [
        "former",
        "lease-holder",
        &expired,
        "agent-00000000000000000000000003",
        "absent.keychain-db",
    ] {
        assert!(!rendered.contains(hidden));
    }
    assert_eq!(fs::read(&inventory).unwrap(), original);
    assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
    assert!(!keychain.exists());
}

#[test]
fn dashboard_registers_its_reader_before_attempting_to_load_the_key() {
    use sha2::{Digest, Sha256};
    use std::fs;

    let state = tempfile::tempdir().unwrap();
    let directory = state.path().join("tixology/credentials");
    fs::create_dir_all(&directory).unwrap();
    let inventory = directory.join(format!("{}.json", hex::encode(Sha256::digest(b""))));
    let identity = state.path().join("viewer.json");
    let profile = "agent-00000000000000000000000001";
    let public = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    fs::write(
        &identity,
        serde_json::json!({"profile":profile,"public_key":public}).to_string(),
    )
    .unwrap();
    let created = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let original = serde_json::json!({
        "workers": {
            profile: {
                "public_key":public,"created":created,"processes":{},
                "origin":"http://127.0.0.1:1","project":"fixture",
                "dashboard_branches":["/task/review/"]
            }
        },
        "leases": {}
    });
    for explicit in [None, Some(created + 1800)] {
        let mut initial = original.clone();
        if let Some(deadline) = explicit {
            initial["workers"][profile]["launch_until"] = deadline.into();
        }
        fs::write(&inventory, initial.to_string()).unwrap();
        let child = cli()
            .current_dir(state.path())
            .env("XDG_STATE_HOME", state.path())
            .args([
                "--origin",
                "http://127.0.0.1:2",
                "dashboard",
                "review",
                "--viewer-identity",
            ])
            .arg(&identity)
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let pid = child.id().to_string();
        let output = child.wait_with_output().unwrap();
        assert!(!output.status.success());
        assert!(
            String::from_utf8(output.stderr)
                .unwrap()
                .contains("dashboard target differs")
        );
        let data: serde_json::Value =
            serde_json::from_slice(&fs::read(&inventory).unwrap()).unwrap();
        assert!(data["workers"][profile]["processes"][&pid].is_string());
        assert_eq!(
            data["workers"][profile]["launch_until"],
            explicit.unwrap_or(created + 86400)
        );
        let dry = cli()
            .current_dir(state.path())
            .env("XDG_STATE_HOME", state.path())
            .args(["credentials", "gc", "--dry-run"])
            .output()
            .unwrap();
        assert!(dry.status.success());
        let plan: serde_json::Value = serde_json::from_slice(&dry.stdout).unwrap();
        assert_eq!(plan["counts"]["protected"], 1);
        assert_eq!(plan["reasons"][0]["reason"], "launch_window");

        // The dashboard uses this attachment after validating its target.
        let attached = cli()
            .current_dir(state.path())
            .env("XDG_STATE_HOME", state.path())
            .args(["--profile", profile, "credentials", "attach", "--pid"])
            .arg(std::process::id().to_string())
            .output()
            .unwrap();
        assert!(attached.status.success(), "{attached:?}");
        let data: serde_json::Value =
            serde_json::from_slice(&fs::read(&inventory).unwrap()).unwrap();
        assert!(data["workers"][profile].get("launch_until").is_none());
    }
}

#[test]
fn interactive_gc_rejects_nonterminal_callers() {
    let output = cli()
        .args(["credentials", "gc", "--interactive"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    #[cfg(target_os = "macos")]
    assert!(
        stderr.contains("requires an interactive terminal"),
        "{stderr}"
    );
    #[cfg(not(target_os = "macos"))]
    assert!(stderr.contains("is available only on macOS"), "{stderr}");
}

#[test]
fn interactive_gc_rejects_signing_sessions() {
    let output = cli()
        .env("TIXOLOGY_SESSION_SOCKET", "/fixture/nonexistent.sock")
        .args(["credentials", "gc", "--interactive"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("outside tix session run"), "{stderr}");
}

#[test]
fn interactive_gc_limit_must_be_positive_and_explicitly_interactive() {
    for (arguments, expected) in [
        (&["--limit", "2"][..], "--interactive"),
        (&["--dry-run", "--limit", "2"][..], "cannot be used"),
        (&["--interactive", "--limit", "0"][..], "non-zero"),
        (
            &["--interactive", "--dry-run", "--limit", "2"][..],
            "cannot be used",
        ),
    ] {
        let output = cli()
            .args(["credentials", "gc"])
            .args(arguments)
            .output()
            .unwrap();
        assert!(!output.status.success());
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains(expected), "{stderr}");
        assert!(!stderr.contains("unexpected argument"), "{stderr}");
    }
}
