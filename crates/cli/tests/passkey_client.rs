use std::process::Command;

#[test]
fn passkey_handoff_requires_explicit_origin_and_profile() {
    let output = Command::new(env!("CARGO_BIN_EXE_tix"))
        .env_clear()
        .args(["passkey", "register-finish", "handoff.json"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("explicit --origin and --profile"));
}

#[test]
fn passkey_handoff_rejects_mismatched_origin_and_noninteractive_approval() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use serde_json::json;
    let fixture = tempfile::tempdir().unwrap();
    let file = fixture.path().join("handoff.json");
    let origin = "http://localhost:8765";
    let client_data = URL_SAFE_NO_PAD.encode(
        json!({"type":"webauthn.create","origin":origin,"challenge":"Ag","crossOrigin":false})
            .to_string(),
    );
    std::fs::write(&file, json!({
        "account":"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        "challenge":"Ag",
        "credential":{"id":"AQ","rawId":"AQ","type":"public-key","response":{"clientDataJSON":client_data}}
    }).to_string()).unwrap();
    for (target, reason) in [
        (
            "http://localhost:8766",
            "browser handoff origin does not match",
        ),
        (origin, "requires an interactive terminal"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_tix"))
            .env_clear()
            .args([
                "--profile",
                "fixture",
                "--origin",
                target,
                "passkey",
                "register-finish",
            ])
            .arg(&file)
            .output()
            .unwrap();
        assert!(!output.status.success());
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains(reason), "{error}");
    }
}
