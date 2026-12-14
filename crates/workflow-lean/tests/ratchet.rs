use std::{env, fs, path::Path, process::Command};

#[test]
fn ratchet_proofs_and_rust_differential_vectors_replay() {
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
        .arg("verify-ratchet")
        .arg("--lean")
        .arg(lean)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "Ratchet proofs and 90 Rust/Lean observations verified.\n"
    );
}
