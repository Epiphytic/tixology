use std::process::{Command, Output};

const TOPICS: [(&str, &str); 5] = [
    ("agent", include_str!("../src/role_help/agent.txt")),
    (
        "coordinator",
        include_str!("../src/role_help/coordinator.txt"),
    ),
    ("reviewer", include_str!("../src/role_help/reviewer.txt")),
    ("knowledge", include_str!("../src/role_help/knowledge.txt")),
    ("recovery", include_str!("../src/role_help/recovery.txt")),
];

fn help(binary: &str, args: &[&str]) -> Output {
    let checkout = tempfile::tempdir().unwrap();
    Command::new(binary)
        .env_clear()
        .env("HOME", checkout.path())
        .env("COLUMNS", "24")
        .env("NO_COLOR", "1")
        .current_dir(checkout.path())
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn role_help_is_available_offline() {
    for binary in [env!("CARGO_BIN_EXE_tix"), env!("CARGO_BIN_EXE_tixology")] {
        for (topic, snapshot) in TOPICS {
            let output = help(binary, &["help", topic]);
            assert!(
                output.status.success(),
                "{topic}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(output.stderr.is_empty(), "{topic}");
            let text = String::from_utf8(output.stdout).unwrap();
            assert_eq!(text, snapshot, "{topic}");
            assert!(!text.contains('\u{1b}'), "{topic}");
        }
    }
}

#[test]
fn root_help_groups_entry_points_by_purpose() {
    for command in ["help", "--help"] {
        let output = help(env!("CARGO_BIN_EXE_tix"), &[command]);
        assert!(output.status.success());
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.contains("Start by purpose"));
        for (topic, _) in TOPICS {
            assert!(text.contains(&format!("tix help {topic}")), "{topic}");
        }
    }
}

#[test]
fn standard_help_and_errors_keep_their_cli_behavior() {
    let binary = env!("CARGO_BIN_EXE_tix");
    for args in [
        &["help", "workflow", "review"][..],
        &["workflow", "review", "--help"],
    ] {
        let output = help(binary, args);
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        assert!(
            String::from_utf8(output.stdout)
                .unwrap()
                .contains("--operation-key")
        );
    }
    let output = help(binary, &["ready", "--help"]);
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("eligible unfinished"));
    assert!(text.contains("narrower than all unfinished"));
    assert!(!text.contains("--all"));

    let output = help(binary, &["--project", "demo", "help", "agent"]);
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("Usage: tix agent"));
    assert!(text.contains("Manage scoped Tix agents"));

    for args in [
        &["help", "unknown-topic"][..],
        &["help", "agent", "extra"],
        &["--project", "demo", "help", "coordinator"],
    ] {
        let output = help(binary, args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty());
        assert!(!output.stderr.is_empty());
    }
}

#[test]
fn bare_resume_has_only_the_detached_review_hint() {
    let binary = env!("CARGO_BIN_EXE_tix");
    for args in [
        &["resume", "demo-17"][..],
        &["--project", "resume", "resume", "demo-17"],
    ] {
        let output = help(binary, args);
        assert_eq!(output.status.code(), Some(2));
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(error.contains("tix review inspect ID"), "{error}");
        assert!(error.contains("tix review resume"), "{error}");
        assert!(!error.contains("similar subcommand"), "{error}");
    }

    let output = help(binary, &["actions", "resume"]);
    assert_eq!(output.status.code(), Some(2));
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("tix actions list TASK"), "{error}");
    assert!(!error.contains("tix review resume"), "{error}");
}
