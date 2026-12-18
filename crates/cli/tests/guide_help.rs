use std::process::Command;

fn cli(args: &[&str]) -> std::process::Output {
    let checkout = tempfile::tempdir().unwrap();
    Command::new(env!("CARGO_BIN_EXE_tix"))
        .env_clear()
        .env("HOME", checkout.path())
        .env("NO_COLOR", "1")
        .current_dir(checkout.path())
        .args(args)
        .output()
        .unwrap()
}

fn check_help(args: &[&str], required: &[&str]) {
    let output = cli(args);
    assert!(output.status.success(), "{args:?}: {:?}", output.stderr);
    assert!(output.stderr.is_empty(), "{args:?}: {:?}", output.stderr);
    let help = String::from_utf8(output.stdout).unwrap();
    let help = help.split_whitespace().collect::<Vec<_>>().join(" ");
    for expected in required {
        assert!(help.contains(expected), "{args:?} is missing {expected:?}");
    }
}

#[test]
fn secret_runtime_help_explains_who_runs_each_command() {
    for (command, expected) in [
        (
            "recipient-controller",
            &[
                "Unix socket pair",
                "manager's native Nostr",
                "exact policy file bytes",
            ][..],
        ),
        (
            "session",
            &[
                "signing-only worker session",
                "--managed --revision",
                "shell",
                "stdin",
            ][..],
        ),
        (
            "claim-readiness",
            &[
                "claim owner",
                "pinned work revision",
                "not_required",
                "unavailable",
            ][..],
        ),
        (
            "consume",
            &[
                "pinned consumer",
                "stdin",
                "output is discarded",
                "tix secrets consume registry-read",
            ][..],
        ),
    ] {
        check_help(&["secrets", command, "--help"], expected);
    }
}

#[test]
fn secret_checkout_help_explains_scope_and_generation_inputs() {
    check_help(
        &["secrets", "unblock", "--help"],
        &[
            "scope_kind",
            "scope_path",
            "delegable secrets-manage",
            "inheritance",
        ],
    );
    check_help(
        &["secrets", "renew", "--help"],
        &[
            "checkout_generation",
            "tix authority secrets renew",
            "1 to 3600 seconds",
            "60 seconds",
        ],
    );
    check_help(
        &["secrets", "release", "--help"],
        &[
            "checkout_generation",
            "designated manager",
            "tix authority secrets release",
        ],
    );
    check_help(
        &["secrets", "supervise", "--help"],
        &[
            "64 checkouts",
            "12 to 3600 seconds",
            "tix secrets task-readiness",
        ],
    );
    check_help(
        &["secrets", "task-readiness", "--help"],
        &["provider host", "secrets-manage", "not_required"],
    );
}

#[test]
fn task_template_help_covers_requirements_and_signed_logical_defaults() {
    check_help(
        &["template", "--help"],
        &[
            "tix template task",
            "tix template task --execution-requirements",
            "tix template task --path /task/release/pack/",
            "authorized to write",
            "secret_references.effective",
            "host.os",
            "host.arch",
            "harness",
            "llm",
            "sandbox",
            "network",
            "project.renderer",
        ],
    );
    check_help(
        &["secrets", "authoring-policy", "--help"],
        &[
            "expected_revision",
            "delegable secrets-manage",
            "canonical task paths",
        ],
    );
}

#[test]
fn worker_selection_help_explains_optional_overrides_and_mandatory_limits() {
    check_help(
        &["ready", "--help"],
        &[
            "tix ready --discover-worker-capabilities",
            r#"tix ready --worker-capabilities '{"host.os":"macos"}'"#,
            "tix ready --ignore-worker-requirements",
            "mandatory requirements",
            "trusted session attestation",
        ],
    );
    check_help(
        &["why", "--help"],
        &[
            "tix why TICKET_ID --worker-capabilities",
            "current eligibility-policy revision",
        ],
    );
    for command in ["blocked", "claim", "claim-next"] {
        check_help(
            &[command, "--help"],
            &["mandatory requirements", "trusted session attestation"],
        );
    }
}

#[test]
fn an_unrestricted_template_and_a_constrained_template_remain_local_json() {
    for (args, expected) in [
        (&["template", "task"][..], None),
        (
            &[
                "template",
                "task",
                "--execution-requirements",
                r#"{"host.os":"macos","harness":["codex","claude"],"project.renderer":"metal"}"#,
            ][..],
            Some(serde_json::json!({
                "host.os": "macos", "harness": ["codex", "claude"], "project.renderer": "metal",
            })),
        ),
    ] {
        let output = cli(args);
        assert!(output.status.success(), "{args:?}: {:?}", output.stderr);
        assert!(output.stderr.is_empty(), "{args:?}: {:?}", output.stderr);
        let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(document["draft"], true);
        assert_eq!(document["issue_type"], "task");
        assert_eq!(document.get("execution_requirements"), expected.as_ref());
        assert!(document.get("secret_references").is_none());
    }
}
