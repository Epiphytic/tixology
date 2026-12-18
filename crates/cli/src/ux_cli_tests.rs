use super::*;

#[test]
fn ux_stage_one_accepts_json_flags_and_watch_queue() {
    for args in [
        vec!["tix", "ready", "--json"],
        vec!["tix", "blocked", "--json"],
        vec!["tix", "why", "task", "--json"],
        vec!["tix", "graph", "dependencies", "--task", "task", "--json"],
        vec!["tix", "watch", "--queue", "tasks"],
        vec!["tix", "report", "--help"],
        vec!["tix", "renew", "task"],
    ] {
        let result = Options::try_parse_from(&args);
        assert!(
            result.is_ok()
                || result
                    .as_ref()
                    .is_err_and(|error| error.kind() == clap::error::ErrorKind::DisplayHelp),
            "{args:?}: {:?}",
            result.err()
        );
    }
}

#[test]
fn ux_stage_one_keeps_queue_and_status_on_the_watch_route() {
    let args = Options::try_parse_from(["tix", "watch", "--queue", "tasks"]).unwrap();
    let credentials = Credentials::Nostr(Zeroizing::new(format!("{:064x}", 1)));
    assert_eq!(
        args.command.request(&credentials).unwrap().route,
        "/watch?queue=tasks"
    );
    for selector in ["--task", "--branch"] {
        assert!(
            Options::try_parse_from(["tix", "watch", "--queue", "tasks", selector, "x"]).is_err()
        );
    }
    assert!(Options::try_parse_from(["tix", "watch"]).is_err());
    assert!(validate_watch_queue(Some("tasks"), Some("resolved")).is_err());
    let task =
        Options::try_parse_from(["tix", "watch", "--task", "ticket", "--status", "resolved"])
            .unwrap();
    assert_eq!(
        task.command.request(&credentials).unwrap().route,
        "/watch?task=ticket&status=resolved"
    );
}

#[test]
fn ux_stage_one_recovery_ids_are_exact_lowercase_hex() {
    for (id, valid) in [
        ("1234567890abcdef1234567890abcdef", true),
        ("1234567890ABCDEF1234567890ABCDEF", false),
        ("1234", false),
    ] {
        assert_eq!(
            Options::try_parse_from(["tix", "trace", "recovery-report", "--run-id", id]).is_ok(),
            valid
        );
    }
    let error = Options::try_parse_from(["tix", "trace", "recovery-report", "--help"])
        .err()
        .unwrap();
    assert!(error.to_string().contains("openssl rand -hex 16"));
}

#[test]
fn ux_stage_one_resolution_rejects_out_of_range_versions() {
    let command = Options::try_parse_from([
        "tix",
        "resolve",
        "task",
        "fixed",
        "--expected-version",
        "9007199254740992",
        "--reason",
        "test",
        "--evidence",
        "test",
    ])
    .unwrap()
    .command;
    let Command::Resolve(args) = command else {
        panic!("expected resolve");
    };
    assert!(args.validate().is_err());
}

#[test]
fn ux_stage_two_has_review_and_phase_registration_parsers() {
    for args in [
        vec![
            "tix",
            "review",
            "inspect",
            "task",
            "--operation-id",
            "operation",
        ],
        vec![
            "tix",
            "phase",
            "register",
            "phase-id",
            "--path",
            "/task/phase/",
        ],
    ] {
        assert!(Options::try_parse_from(&args).is_ok(), "{args:?}");
    }
    let error = Options::try_parse_from(["tix", "watch", "--queue", "approvals"])
        .err()
        .unwrap();
    assert!(error.to_string().contains("tix approvals list --wait"));
}

#[test]
fn ux_phase_queue_refuses_every_explicit_status() {
    assert!(validate_watch_queue(Some("tasks"), Some("open")).is_err());
}

#[test]
fn read_help_get_is_a_visible_alias_for_the_same_command() {
    for name in ["read", "show", "get"] {
        let options = Options::try_parse_from(["tix", name, "ticket-1"]).unwrap();
        assert!(matches!(options.command, Command::Read { id } if id == "ticket-1"));
    }
    let help = Options::try_parse_from(["tix", "--help"]).err().unwrap();
    assert!(help.to_string().contains("[aliases: show, get]"));
}

#[test]
fn read_help_list_documents_json_pagination() {
    let help = Options::try_parse_from(["tix", "list", "--help"])
        .err()
        .unwrap()
        .to_string();
    for text in [
        "items",
        "next_cursor",
        "total",
        "before pagination",
        "null on the last page",
        "same filters and signer",
    ] {
        assert!(help.contains(text), "list help is missing {text}");
    }
}
