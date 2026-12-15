use std::{env, fs, path::Path, process::Command};

#[test]
fn agent_knowledge_proofs_and_shared_vectors_replay() {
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
        .arg("verify-agent-knowledge")
        .arg("--lean")
        .arg(lean)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let fixture = include_str!("../../../qa/fixtures/agent-knowledge-invariants.tsv");
    let cases = fixture
        .lines()
        .filter(|line| !line.starts_with('#'))
        .count();
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        format!("Agent knowledge proofs and {cases} shared vectors verified.\n")
    );
}
