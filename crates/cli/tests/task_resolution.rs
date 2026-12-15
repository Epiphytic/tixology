use std::process::Command;

fn cli() -> Command {
    let mut cli = Command::new(env!("CARGO_BIN_EXE_tix"));
    cli.env_clear();
    cli
}

#[test]
fn resolution_help_explains_explicit_evidence_and_replacement() {
    let output = cli().args(["resolve", "--help"]).output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let help = String::from_utf8(output.stdout).unwrap();
    for arg in [
        "--reason",
        "--evidence",
        "--target",
        "--expected-resolution",
    ] {
        assert!(help.contains(arg), "{arg}");
    }
    assert!(
        cli()
            .args(["resolution", "--help"])
            .output()
            .unwrap()
            .status
            .success()
    );
}
