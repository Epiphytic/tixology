use std::{env, fs, path::Path, process::Command};

#[test]
fn graph_safety_requires_an_absolute_lean_compiler_path() {
    let output = Command::new(env!("CARGO_BIN_EXE_workflow-lean"))
        .args(["verify-graph-safety", "--lean", "relative-lean"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("absolute"),
        "{output:?}"
    );
    assert!(!String::from_utf8_lossy(&output.stderr).contains("usage:"));
}

#[test]
fn graph_safety_proofs_and_shared_vectors_replay() {
    let lean = if let Some(lean) = env::var_os("TIX_WORKFLOW_LEAN") {
        fs::canonicalize(lean).unwrap()
    } else {
        let selected = Command::new("elan")
            .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("lean"))
            .args(["which", "lean"])
            .output()
            .unwrap();
        assert!(selected.status.success(), "{selected:?}");
        fs::canonicalize(String::from_utf8(selected.stdout).unwrap().trim()).unwrap()
    };
    let output = Command::new(env!("CARGO_BIN_EXE_workflow-lean"))
        .args(["verify-graph-safety", "--lean"])
        .arg(lean)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let cases = include_str!("../../../qa/fixtures/graph-safety.tsv")
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .count();
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        format!("Graph safety proofs and {cases} shared vectors verified.\n")
    );
}
