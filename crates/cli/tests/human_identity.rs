use std::process::Command;

fn cli() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_tix"));
    command
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap());
    command
}

#[test]
fn signup_requires_an_explicit_profile() {
    let output = cli().arg("signup").output().unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("signup requires an explicit --profile")
    );
}

#[test]
fn signup_rejects_secret_arguments_without_echoing_them() {
    let secret = "nsec1synthetic-secret-must-not-be-echoed";
    let output = cli()
        .args(["--profile", "human", "signup", secret])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains(secret));
    assert!(String::from_utf8_lossy(&output.stderr).contains("signup --help"));
}

#[test]
fn whoami_reports_local_nostr_identity_without_requiring_an_origin() {
    let home = tempfile::tempdir().unwrap();
    let output = cli()
        .current_dir(home.path())
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path())
        .env("XDG_STATE_HOME", home.path())
        .env("TIXOLOGY_SECRET_KEY", format!("{:064x}", 1))
        .arg("whoami")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let identity: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(identity["profile"].is_null());
    assert_eq!(
        identity["public_key"],
        "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    );
    assert!(identity["npub"].as_str().unwrap().starts_with("npub1"));
}

#[test]
fn signup_ticket_id_keeps_status_argument_diagnostics() {
    let output = cli()
        .args(["status", "signup", "--bogus"])
        .output()
        .unwrap();
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(error.contains("--bogus"), "{error}");
    assert!(!error.contains("signup --help"));
}

#[test]
fn whoami_skips_target_defaults_when_the_signer_is_known() {
    let home = tempfile::tempdir().unwrap();
    let config = home.path().join("tixology");
    std::fs::create_dir(&config).unwrap();
    std::fs::write(
        config.join("client.env"),
        "invalid setting without equals\n",
    )
    .unwrap();
    let output = cli()
        .current_dir(home.path())
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path())
        .env("XDG_STATE_HOME", home.path())
        .env("TIXOLOGY_SECRET_KEY", format!("{:064x}", 1))
        .arg("whoami")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
