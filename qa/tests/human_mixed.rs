use std::{path::Path, process::Command};

#[test]
#[ignore = "builds disposable SQLite and workerd preview hosts"]
fn signed_human_decision_gates_autonomous_followup_on_both_hosts() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let status = Command::new("python3")
        .arg(root.join("human_mixed.py"))
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .env("PYTHONPATH", root.join("../crates/native/scripts"))
        .status()
        .expect("start the signed fixture");
    assert!(status.success());
}
