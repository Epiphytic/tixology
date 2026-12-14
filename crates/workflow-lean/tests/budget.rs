use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

fn checked(output: Output) -> String {
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

fn lean() -> PathBuf {
    if let Some(binary) = env::var_os("TIX_WORKFLOW_LEAN") {
        return fs::canonicalize(binary).unwrap();
    }
    let output = Command::new("elan")
        .args(["which", "lean"])
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("lean"))
        .output()
        .unwrap();
    fs::canonicalize(checked(output).trim()).unwrap()
}

#[test]
fn root_budget_lean_proofs_and_rust_vectors() {
    let lean = lean();
    let output = Command::new(env!("CARGO_BIN_EXE_workflow-lean"))
        .arg("verify-budget")
        .arg("--lean")
        .arg(lean)
        .output()
        .unwrap();
    assert_eq!(
        checked(output),
        "Budget proofs and Rust/Lean vectors verified.\n"
    );
}
