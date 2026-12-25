use serde_json::{Value, json};
use std::process::{Command, Stdio};

#[test]
fn turn_capabilities_are_local_without_configuration_or_signing() {
    let root = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_tix"))
        .args(["turn-update", "--capabilities"])
        .current_dir(root.path())
        .env_clear()
        .env("HOME", root.path())
        .env("XDG_CONFIG_HOME", root.path().join("config"))
        .env("XDG_STATE_HOME", root.path().join("state"))
        .env("TIXOLOGY_ORIGIN", "http://127.0.0.1:1")
        .env("TIXOLOGY_IDENTITY_FILE", root.path().join("missing-signer"))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        json!({"protocols": ["detached-review-v1", "attended-detached-recovery-v1"]})
    );
    assert!(output.stderr.is_empty());
    assert!(!root.path().join("state").exists());
    assert!(!root.path().join("config").exists());
}

#[test]
fn turn_update_requires_exactly_one_mode() {
    for args in [
        vec!["turn-update"],
        vec!["turn-update", "--stdin", "--capabilities"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_tix"))
            .args(args)
            .env_clear()
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn turn_global_flag_guard_allows_verify_brief_project_only() {
    use sha2::{Digest, Sha256};

    let dir = tempfile::tempdir().unwrap();
    let generation = "c".repeat(64);
    let payload = json!({
        "format": "execution-brief-v1",
        "project": "p",
        "generation": generation,
        "revision": 1,
        "task": { "id": "t", "document": {} },
        "progress": {},
        "policy": { "ready": true, "requirements": [], "conflicts": [], "missing_permissions": [] },
        "input_revisions": { "pinned": 1 },
        "rules": [],
        "references": [],
        "dependencies": [],
        "pending_changes": [],
        "workflow": {},
        "state": null,
        "review": "pending",
        "blockers": null,
        "verification": null,
    });
    let canonical = tixology_turn_policy::canonical_json_bytes(&payload).unwrap();
    let sha = hex::encode(Sha256::digest(canonical));
    let brief_path = dir.path().join("brief.json");
    std::fs::write(
        &brief_path,
        serde_json::to_string(&json!({ "payload": payload, "sha256": sha })).unwrap(),
    )
    .unwrap();

    // `tix turn verify-brief --project p` must reach local verification and succeed.
    let ok = Command::new(env!("CARGO_BIN_EXE_tix"))
        .env_clear()
        .env("HOME", dir.path())
        .args([
            "turn",
            "verify-brief",
            "--project",
            "p",
            "--ticket",
            "t",
            "--generation",
            &generation,
            "--revision",
            "1",
            "--file",
            brief_path.to_str().unwrap(),
            "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "expected verify-brief --project to succeed: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let parsed: Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(parsed["sha256"], sha);

    // Other global overrides remain refused before and after `verify-brief`.
    let fake_id = dir.path().join("id.json");
    std::fs::write(&fake_id, "{}").unwrap();
    for flag in [
        vec!["--origin", "http://127.0.0.1:1"],
        vec!["--profile", "some-profile"],
        vec!["--site", "some-site"],
        vec!["--identity-file", fake_id.to_str().unwrap()],
    ] {
        for before in [true, false] {
            let mut args = vec!["turn".to_owned()];
            if before {
                args.extend(flag.iter().map(|s| (*s).to_owned()));
            }
            args.push("verify-brief".to_owned());
            if !before {
                args.extend(flag.iter().map(|s| (*s).to_owned()));
            }
            args.extend([
                "--project".to_owned(),
                "p".to_owned(),
                "--ticket".to_owned(),
                "t".to_owned(),
                "--generation".to_owned(),
                generation.clone(),
                "--revision".to_owned(),
                "1".to_owned(),
                "--file".to_owned(),
                brief_path.to_str().unwrap().to_owned(),
            ]);
            let out = Command::new(env!("CARGO_BIN_EXE_tix"))
                .env_clear()
                .env("HOME", dir.path())
                .args(&args)
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert_eq!(out.status.code(), Some(2), "expected refusal for {args:?}");
            assert!(
                String::from_utf8_lossy(&out.stderr).contains("not supported with 'tix turn'"),
                "unexpected stderr for {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    // `role-guidance` still refuses `--project` before and after the subcommand.
    for args in [
        vec![
            "turn",
            "--project",
            "p",
            "role-guidance",
            "reviewer",
            "--task",
            "t",
        ],
        vec![
            "turn",
            "role-guidance",
            "--project",
            "p",
            "reviewer",
            "--task",
            "t",
        ],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_tix"))
            .env_clear()
            .env("HOME", dir.path())
            .args(&args)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "expected refusal for {args:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("not supported with 'tix turn'"),
            "unexpected stderr for {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
