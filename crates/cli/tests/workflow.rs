use std::{
    io::Write,
    process::{Command, Stdio},
};

#[test]
fn validation_reads_turtle_without_project_credentials() {
    let package = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../workflow/packages/predetermined-tree.ttl");
    let output = Command::new(env!("CARGO_BIN_EXE_tix"))
        .env("TIXOLOGY_IDENTITY_FILE", "/nonexistent/identity")
        .args(["workflow", "validate"])
        .arg(package)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let summary: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        summary["id"],
        "https://tixology.dev/workflows/predetermined-tree"
    );
    assert_eq!(summary["version"], "1.0.0");
    assert_eq!(
        summary["digest"],
        "a23e82757619c128e391360eac49c0105d5c7f0a9de81d1e2aafba3b420bba4c"
    );
}

#[test]
fn validation_bounds_stdin_and_returns_an_error() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_tix"))
        .args(["workflow", "validate", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let _result = input.write_all(&vec![b' '; 256 * 1024]);
    drop(input);
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("exceeds a size limit"));
}
