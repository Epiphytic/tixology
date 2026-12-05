#![cfg(unix)]

use std::process::Command;

#[test]
fn an_inherited_session_with_a_missing_endpoint_never_falls_back_to_a_key() {
    let output = Command::new(env!("CARGO_BIN_EXE_tix"))
        .args([
            "--origin",
            "http://localhost:8080",
            "--project",
            "fixture",
            "pubkey",
        ])
        .env("TIXOLOGY_SESSION_SOCKET", "/nonexistent-tix-session/sock")
        .env("TIXOLOGY_SESSION_CAPABILITY", "0".repeat(64))
        .env("TIXOLOGY_SECRET_KEY", format!("{:064x}", 1))
        .env_remove("TIXOLOGY_PROFILE")
        .env_remove("TIXOLOGY_ACCESS_TOKEN")
        .env_remove("TIXOLOGY_DPOP_SECRET_KEY")
        .env_remove("TIXOLOGY_IDENTITY_FILE")
        .env_remove("TIXOLOGY_SITE")
        .env("XDG_CONFIG_HOME", "/nonexistent-tix-session")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("signing session"));
}

#[test]
fn checking_without_a_session_fails_without_using_native_storage() {
    let output = Command::new(env!("CARGO_BIN_EXE_tix"))
        .env_clear()
        .args(["session", "check"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("signing session is unavailable"));
}

#[cfg(target_os = "macos")]
#[test]
fn macos_fixture_requires_a_private_keychain_without_falling_back() {
    let output = Command::new(env!("CARGO_BIN_EXE_tix"))
        .env_clear()
        .env("TIXOLOGY_QA_KEYCHAIN_NONINTERACTIVE", "1")
        .args(["--profile", "fixture", "pubkey"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("fixture requires an explicit keychain")
    );
}

#[test]
fn losing_broker_variables_cannot_downgrade_a_session_with_local_bookkeeping() {
    let output = Command::new(env!("CARGO_BIN_EXE_tix"))
        .env_clear()
        .env("TIXOLOGY_SESSION_INVENTORY", "0".repeat(64))
        .env("TIXOLOGY_SECRET_KEY", format!("{:064x}", 1))
        .arg("pubkey")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("signing session is unavailable"));
}

#[test]
fn missing_session_target_fails_before_resolving_the_signing_profile() {
    let output = Command::new(env!("CARGO_BIN_EXE_tix"))
        .env_clear()
        .env("TIXOLOGY_QA_KEYCHAIN_NONINTERACTIVE", "1")
        .args([
            "--profile",
            "fixture",
            "session",
            "run",
            "--",
            "/usr/bin/false",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("requires an origin and project"));
}
