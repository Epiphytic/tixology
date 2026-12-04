use std::{
    io::Write,
    process::{Command, Stdio},
};

fn cli() -> Command {
    let mut cli = Command::new(env!("CARGO_BIN_EXE_tixology"));
    cli.env("TIXOLOGY_SECRET_KEY", format!("{:064x}", 3))
        .env_remove("TIXOLOGY_ACCESS_TOKEN")
        .env_remove("TIXOLOGY_DPOP_SECRET_KEY");
    cli
}

#[test]
fn invalid_profile_is_rejected_without_consulting_native_storage() {
    let out = cli()
        .env_remove("TIXOLOGY_SECRET_KEY")
        .args(["pubkey", "--profile", "invalid/profile"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("invalid signing profile"));
}

#[test]
fn import_rejects_oversize_input_without_printing_it() {
    let mut child = cli()
        .args(["key", "import", "--profile", "test"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let input = "secret-material".repeat(10);
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("key import exceeds"));
    assert!(!err.contains("secret-material"));
}

#[test]
fn explicit_profile_with_jwt_is_rejected() {
    let out = cli()
        .env_remove("TIXOLOGY_SECRET_KEY")
        .env("TIXOLOGY_ACCESS_TOKEN", "a.b.c")
        .args(["--profile", "test", "pubkey"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("choose either --profile or JWT"));
}

#[test]
fn explicit_profile_with_environment_signing_key_is_rejected() {
    let out = cli()
        .args(["--profile", "test", "pubkey"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("choose either --profile or TIXOLOGY_SECRET_KEY")
    );
}

#[test]
fn import_rejects_invalid_scalar_before_opening_native_storage() {
    let mut child = cli()
        .args(["key", "import"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let input = format!("{:064x}", 0);
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let error = String::from_utf8_lossy(&out.stderr);
    assert!(error.contains("invalid Nostr secret key"));
    assert!(!error.contains(&input));
}

#[test]
fn inherited_profile_cannot_hide_a_missing_pinned_identity() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_tix"))
        .env("TIXOLOGY_PROFILE", "invalid.profile")
        .env("TIXOLOGY_IDENTITY_FILE", "/nonexistent-tix-pinned-identity")
        .arg("pubkey")
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&output.stderr).contains("No such file"));
}
