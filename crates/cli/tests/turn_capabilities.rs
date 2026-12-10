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
