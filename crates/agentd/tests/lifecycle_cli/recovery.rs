use super::*;

#[test]
fn restart_with_regressed_clock_is_transient_and_does_not_reserve_an_epoch() {
    let dir = root();
    let root = dir.path();
    let policy = policy();
    write_private(
        root,
        "lifecycle-policy.json",
        &serde_json::to_vec(&policy).unwrap(),
    );
    let later = tixology_agent_host::AgentLedger::new(policy, timestamp() + 60_000)
        .unwrap()
        .checkpoint()
        .unwrap();
    write_private(root, "lifecycle-ledger.json", &later);
    let mut managed = Daemon::run(root, &["run", "--managed-launchd"]);
    assert!(
        !managed.wait().success(),
        "clock regression must allow managed retry"
    );
    assert_eq!(fs::read(root.join("lifecycle-ledger.json")).unwrap(), later);
    assert!(!root.join("control.sock").exists());
}

#[test]
fn a_retired_listener_can_be_removed_without_removing_its_tombstone() {
    use tixology_agent_host::ControlAction;
    let dir = root();
    let root = dir.path();
    write_private(
        root,
        "lifecycle-policy.json",
        &serde_json::to_vec(&policy()).unwrap(),
    );
    response(root, &["lifecycle-init"]);
    let mut daemon = Daemon::run(root, &["run"]);
    daemon.ready(root);
    let epoch = response(root, &["lifecycle-status", "builder"])["epoch"]
        .as_u64()
        .unwrap();
    accepted(
        root,
        "lifecycle-control",
        &signed_control(
            epoch,
            1,
            1,
            ControlAction::Register {
                desired_revision: 1,
                assignment: None,
            },
        ),
    );
    write_private(root, "config.json", br#"{"agents":[]}"#);
    assert!(
        !command(root)
            .arg("reload")
            .output()
            .unwrap()
            .status
            .success()
    );
    accepted(
        root,
        "lifecycle-control",
        &signed_control(epoch, 1, 2, ControlAction::Retire),
    );
    assert_eq!(response(root, &["reload"])["agents"], serde_json::json!([]));
    assert_eq!(
        response(root, &["lifecycle-status", "builder"])["agent"]["desired"],
        "retired"
    );
    drop(daemon);

    let mut restarted = Daemon::run(root, &["run"]);
    restarted.ready(root);
    let status = response(root, &["lifecycle-status", "builder"]);
    assert_eq!(status["agent"]["desired"], "retired");
    assert_eq!(status["control_sequence"], 2);
    write_private(root, "config.json", br#"{"agents":[{"id":"builder"}]}"#);
    response(root, &["reload"]);
    let reused = signed_control(
        epoch + 1,
        1,
        3,
        ControlAction::Register {
            desired_revision: 1,
            assignment: None,
        },
    );
    assert!(!submit(root, "lifecycle-control", &reused).status.success());
}

#[test]
fn failed_control_write_exits_and_restart_reclaims_only_its_pending_file() {
    use tixology_agent_host::ControlAction;
    let dir = root();
    let root = dir.path();
    write_private(
        root,
        "lifecycle-policy.json",
        &serde_json::to_vec(&policy()).unwrap(),
    );
    response(root, &["lifecycle-init"]);
    let mut daemon = Daemon::run(root, &["run"]);
    daemon.ready(root);
    let epoch = response(root, &["lifecycle-status", "builder"])["epoch"]
        .as_u64()
        .unwrap();
    let first = signed_control(
        epoch,
        1,
        1,
        ControlAction::Register {
            desired_revision: 1,
            assignment: None,
        },
    );
    accepted(root, "lifecycle-control", &first);
    let ledger = root.join("lifecycle-ledger.json");
    let before = fs::read(&ledger).unwrap();
    write_private(
        root,
        ".lifecycle-ledger.json.pending",
        b"abandoned partial snapshot",
    );
    write_private(
        root,
        ".other-lifecycle-ledger.json.pending",
        b"leave this alone",
    );
    let hold = signed_control(epoch, 1, 2, ControlAction::Hold);
    assert!(!submit(root, "lifecycle-control", &hold).status.success());
    assert!(!daemon.wait().success());
    assert_eq!(fs::read(&ledger).unwrap(), before);
    assert!(root.join(".lifecycle-ledger.json.pending").exists());

    let mut restarted = Daemon::run(root, &["run"]);
    restarted.ready(root);
    assert!(!root.join(".lifecycle-ledger.json.pending").exists());
    assert_eq!(
        fs::read(root.join(".other-lifecycle-ledger.json.pending")).unwrap(),
        b"leave this alone"
    );
    let status = response(root, &["lifecycle-status", "builder"]);
    assert_eq!(status["control_sequence"], 1);
    assert_eq!(status["agent"]["desired"], "active");
    let hold = signed_control(epoch + 1, 1, 2, ControlAction::Hold);
    assert_eq!(
        accepted(root, "lifecycle-control", &hold)["agent"]["desired"],
        "held"
    );
}
