use std::{process::Command, str};

#[test]
fn dashboard_requires_an_explicit_viewer_profile() {
    let output = Command::new(env!("CARGO_BIN_EXE_tixology"))
        .env_clear()
        .env("TIXOLOGY_PROFILE", "working-fixture")
        .args(["dashboard", "fixture-phase"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(
        str::from_utf8(&output.stderr)
            .unwrap()
            .contains("--viewer-profile")
    );
    assert!(output.stdout.is_empty());
}

#[test]
fn dashboard_rejects_signing_profiles_before_loading_credentials() {
    let home = tempfile::tempdir().unwrap();
    for profile in ["fixture-cold", "fixture-epoch", "viewer-unconfigured"] {
        let output = Command::new(env!("CARGO_BIN_EXE_tixology"))
            .env_clear()
            .env("XDG_CONFIG_HOME", home.path())
            .current_dir(home.path())
            .args([
                "dashboard",
                "fixture-phase",
                "--viewer-profile",
                profile,
                "--origin",
                "http://127.0.0.1:1",
                "--project",
                "fixture",
            ])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(
            str::from_utf8(&output.stderr)
                .unwrap()
                .contains("OIDC bearer")
        );
    }
}

#[test]
fn dashboard_rejects_dpop_profiles_before_loading_the_session() {
    let home = tempfile::tempdir().unwrap();
    let profiles = home.path().join("tixology/profiles");
    std::fs::create_dir_all(&profiles).unwrap();
    std::fs::write(
        profiles.join("viewer-fixture.json"),
        r#"{
        "kind": "oidc",
        "origin": "http://127.0.0.1:1",
        "server_profile": "fixture",
        "issuer": "https://login.example.invalid",
        "client_id": "viewer",
        "audience": "fixture",
        "dpop": true
    }"#,
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_tixology"))
        .env_clear()
        .env("XDG_CONFIG_HOME", home.path())
        .current_dir(home.path())
        .args([
            "dashboard",
            "fixture-phase",
            "--viewer-profile",
            "viewer-fixture",
            "--origin",
            "http://127.0.0.1:1",
            "--project",
            "fixture",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(
        str::from_utf8(&output.stderr)
            .unwrap()
            .contains("OIDC bearer")
    );
}

#[test]
fn dashboard_rejects_a_writer_or_unregistered_pointer_before_loading_a_signer() {
    let fixture = tempfile::tempdir().unwrap();
    let pointer = fixture.path().join("viewer.json");
    std::fs::write(
        &pointer,
        serde_json::json!({
            "profile":"agent-aaaaaaaaaaaaaaaaaaaaaaaaaa",
            "public_key":"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        })
        .to_string(),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_tixology"))
        .env_clear()
        .env("XDG_STATE_HOME", fixture.path())
        .current_dir(fixture.path())
        .args(["dashboard", "phase", "--viewer-identity"])
        .arg(pointer)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(
        str::from_utf8(&output.stderr)
            .unwrap()
            .contains("provisioned dashboard reader")
    );
}
