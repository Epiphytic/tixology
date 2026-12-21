use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Output, Stdio},
};
use tixology_agent_bootstrap::Pins;
use tixology_agent_provider::Fence;

fn run(args: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_tix-agent-bootstrap"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

fn file(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn controller_and_guest_use_independent_keys_and_guest_answers_once() {
    let fixture = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let dir = fixture.path().canonicalize().unwrap();
    let controller = dir.join("controller");
    let guest = dir.join("guest");
    for root in [&controller, &guest] {
        fs::create_dir(root).unwrap();
        fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let controller = controller.to_str().unwrap();
    let guest = guest.to_str().unwrap();
    let keygen = |state: &str| {
        let output = run(&["keygen", "--state", state], b"");
        assert!(output.status.success());
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(value.as_object().unwrap().len(), 1);
        value["public_key"].as_str().unwrap().to_owned()
    };
    let operator = keygen(controller);
    let worker = keygen(guest);
    assert_ne!(operator, worker);
    assert!(!run(&["keygen", "--state", guest], b"").status.success());

    let component = dir.join("binary");
    file(&component, b"known synthetic worker");
    let pins = Pins {
        controller: operator,
        fence: Fence {
            project: "project".into(),
            provider: "vm".into(),
            generation: 1,
            shortage: "shortage".into(),
            token: [1; 32],
            definition: [2; 32],
            host_key: worker,
        },
        resource_id: "instance".into(),
        image_sha256: [3; 32],
        runtime_sha256: [4; 32],
        components: [(
            component.to_str().unwrap().to_owned(),
            Sha256::digest(b"known synthetic worker").into(),
        )]
        .into(),
        capabilities: ["linux".into()].into(),
    };
    let pins_path = dir.join("pins.json");
    file(&pins_path, &serde_json::to_vec(&pins).unwrap());
    let pins_path = pins_path.to_str().unwrap();
    let challenge = run(&["issue", "--state", controller, "--pins", pins_path], b"");
    assert!(challenge.status.success());
    let challenge_path = dir.join("challenge.json");
    file(&challenge_path, &challenge.stdout);

    file(&component, b"drifted worker");
    let answer = || {
        run(
            &["answer", "--state", guest, "--pins", pins_path],
            &challenge.stdout,
        )
    };
    let drifted = answer();
    assert!(!drifted.status.success());
    assert!(drifted.stdout.is_empty());
    file(&component, b"known synthetic worker");
    let response = answer();
    assert!(response.status.success());
    let verified = run(
        &[
            "verify",
            "--pins",
            pins_path,
            "--challenge",
            challenge_path.to_str().unwrap(),
        ],
        &response.stdout,
    );
    assert!(verified.status.success());
    let report: serde_json::Value = serde_json::from_slice(&verified.stdout).unwrap();
    assert_eq!(report["verified"], true);
    assert_eq!(report["project"], "project");
    let replay = answer();
    assert!(!replay.status.success());
    assert!(replay.stdout.is_empty());
}
