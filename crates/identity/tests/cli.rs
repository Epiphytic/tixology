#![cfg(not(target_arch = "wasm32"))]

use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};
use tixology_identity::verify;

#[test]
fn signs_exact_stdin_with_environment_key() {
    let binary = env!("CARGO_BIN_EXE_tixology-sign");
    let url = "https://example.com/projects/demo/nodes";
    let body = b"{\"title\":\"demo\"}\n";
    let secret = format!("{:064x}", 1);
    let key = Command::new(binary)
        .arg("pubkey")
        .env("TIXOLOGY_SECRET_KEY", &secret)
        .output()
        .unwrap();
    assert!(key.status.success());
    let mut child = Command::new(binary)
        .args(["sign", "POST", url])
        .env("TIXOLOGY_SECRET_KEY", secret)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(body).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let header = std::str::from_utf8(&output.stdout).unwrap().trim_end();
    let verified = verify(header, url, "POST", body, now).unwrap();
    assert_eq!(
        verified.principal,
        std::str::from_utf8(&key.stdout).unwrap().trim_end()
    );
    assert!(verify(header, url, "POST", &body[..body.len() - 1], now).is_err());
}
