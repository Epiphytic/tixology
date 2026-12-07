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
