use super::*;
use clap::Parser;
use std::{fs, io::Read, os::unix::fs::PermissionsExt};

fn cli(args: &[&str]) -> Agent {
    let options =
        crate::Options::try_parse_from(["tix", "agent"].into_iter().chain(args.iter().copied()))
            .unwrap();
    match options.command {
        crate::Command::Agent(agent) => *agent,
        _ => panic!("wrong command"),
    }
}

#[test]
fn dry_run_never_reads_the_signed_control_or_starts_a_helper() {
    let (code, plan) = cli(&[
        "sleep",
        "--root",
        "/unavailable",
        "--signed",
        "/missing",
        "--dry-run",
    ])
    .execute()
    .unwrap();
    assert_eq!(code, 0);
    assert_eq!(
        plan,
        json!({
            "schema":"tix.agent.v1", "action":"sleep", "outcome":"planned", "helper":"tix-agentd",
            "args":["--root","/unavailable","lifecycle-control"], "signed_input":true,
            "exit_code":null, "result":null,
        })
    );
}

#[test]
fn shared_actions_forward_exact_operation_and_cursor_context() {
    let (_, send) = cli(&[
        "--dry-run",
        "send",
        "--policy",
        "/private/issuer",
        "work-1",
        "--payload-file",
        "/private/payload",
        "--expires-at",
        "1000",
    ])
    .execute()
    .unwrap();
    assert_eq!(
        send["args"],
        json!([
            "--policy",
            "/private/issuer",
            "send",
            "work-1",
            "--payload-file",
            "/private/payload",
            "--expires-at",
            "1000"
        ])
    );
    let (_, read) = cli(&[
        "--dry-run",
        "result",
        "--policy",
        "/private/issuer",
        "work-1",
    ])
    .execute()
    .unwrap();
    assert_eq!(
        read["args"],
        json!(["--policy", "/private/issuer", "result", "work-1"])
    );
    let (_, replay) = cli(&[
        "--dry-run",
        "reconcile",
        "--state",
        "/router",
        "--context",
        "/private/context",
    ])
    .execute()
    .unwrap();
    assert_eq!(
        replay["args"],
        json!([
            "--state",
            "/router",
            "poll",
            "--context",
            "/private/context"
        ])
    );
}

#[test]
fn effective_config_reports_only_the_accepted_revision_and_listener_ids() {
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let path = root.path().join("desired.json");
    fs::write(
        &path,
        br#"{"revision":2,"config":{"agents":[{"id":"b"},{"id":"a"}]}}"#,
    )
    .unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        effective_config(root.path()).unwrap(),
        json!({"revision":2,"agents":["a","b"]})
    );
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    assert!(effective_config(root.path()).is_err());
}

#[test]
fn signed_controls_cannot_be_forwarded_under_a_different_action() {
    let root = tempfile::tempdir().unwrap();
    let input = root.path().join("control");
    let expected = br#"{"value":{"action":"hold"},"authorization":{}}"#;
    fs::write(&input, expected).unwrap();
    fs::set_permissions(&input, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(signed_input(&input, "drain").is_err());
    let mut snapshot = signed_input(&input, "hold").unwrap();
    fs::write(&input, "{}").unwrap();
    let mut bytes = Vec::new();
    snapshot.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, expected);
}

#[test]
fn missing_or_malformed_receipts_fail_closed() {
    let send = Plan::helper("send", "tix-agent-command", vec![]);
    let result = Plan::helper("result", "tix-agent-command", vec![]);
    for invalid in [b"".as_slice(), b"not JSON", b"null", b"true", b"{}", b"[]"] {
        let (code, reply) = send.helper_output(0, invalid);
        assert_eq!(code, 4);
        assert_eq!(reply["outcome"], "unconfirmed");
        let (code, reply) = result.helper_output(0, invalid);
        assert_eq!(code, 1);
        assert_eq!(reply["outcome"], "error");
    }
}

#[test]
fn recovery_forwards_the_complete_optional_journal_fence() {
    let (_, plan) = cli(&[
        "--dry-run",
        "reconcile-recovery",
        "--root",
        "/root",
        "--journal",
        "/private/journal",
        "--instance",
        "instance",
        "--generation",
        "2",
        "--watermark",
        "40",
    ])
    .execute()
    .unwrap();
    assert_eq!(
        plan["args"],
        json!([
            "--root",
            "/root",
            "reconcile",
            "--journal",
            "/private/journal",
            "--instance",
            "instance",
            "--generation",
            "2",
            "--watermark",
            "40"
        ])
    );
}

#[test]
fn placement_status_dry_run_is_a_read_only_local_probe() {
    let (code, plan) = cli(&[
        "placement-status",
        "--ledger",
        "/private/environment.sqlite",
        "--provider-policy",
        "/private/provider.json",
        "--dry-run",
    ])
    .execute()
    .unwrap();
    assert_eq!(code, 0);
    assert_eq!(plan["helper"], "tix-agent-status");
    assert_eq!(
        plan["args"],
        json!([
            "placement",
            "--ledger",
            "/private/environment.sqlite",
            "--provider-policy",
            "/private/provider.json"
        ])
    );
    assert_eq!(plan["signed_input"], false);
}

#[test]
fn ci_listener_plan_passes_dotted_id_to_daemon() {
    let action = super::Action::CiListener {
        local: super::Local {
            root: "/daemon".into(),
        },
        id: "linux.arm64".into(),
        input: "/input.json".into(),
    };
    let plan = action.plan().unwrap();
    assert_eq!(
        plan.args,
        ["--root", "/daemon", "ci-listener", "--", "linux.arm64"]
    );
}
