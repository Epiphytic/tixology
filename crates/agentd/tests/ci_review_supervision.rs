use std::io::Write;
use std::process::{Command, Stdio};

#[test]
fn review_run_rejects_private_protocol_errors_without_echoing_input() {
    let root = tempfile::tempdir().unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_tix-agentd"))
        .arg("--root")
        .arg(root.path())
        .arg("review-run")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(br#"{"credential":{"oauth_token":"synthetic-private-marker"}}"#)
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("invalid private review input"));
    assert!(!stderr.contains("synthetic-private-marker"));
    assert!(output.stdout.is_empty());
}
