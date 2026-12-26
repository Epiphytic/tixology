use std::{
    env, fs,
    path::PathBuf,
    process::{Command, Output},
};

fn lean_path() -> PathBuf {
    if let Some(binary) = env::var_os("TIX_WORKFLOW_LEAN") {
        return fs::canonicalize(binary).unwrap();
    }
    let output = Command::new("elan")
        .current_dir(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("lean"))
        .args(["which", "lean"])
        .output()
        .expect("install the pinned elan toolchain or set TIX_WORKFLOW_LEAN");
    assert!(output.status.success(), "{output:?}");
    fs::canonicalize(String::from_utf8(output.stdout).unwrap().trim()).unwrap()
}

fn run_bin(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_workflow-lean"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn verify_fleet_separation_rejects_relative_lean_path() {
    let out = run_bin(&["verify-fleet-separation", "--lean", "relative/lean"]);
    assert!(
        !out.status.success(),
        "expected failure for relative lean path, stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn verify_fleet_separation_proves_theorems_and_replays_differential_vectors() {
    let lean = lean_path();
    let out = run_bin(&["verify-fleet-separation", "--lean", lean.to_str().unwrap()]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "verify-fleet-separation failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("10 theorems"),
        "expected theorem count in stdout: {stdout}"
    );
    assert!(
        stdout.contains("verified"),
        "expected verification confirmation in stdout: {stdout}"
    );
}
