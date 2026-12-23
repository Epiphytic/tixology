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
fn finding_aliases_keep_the_canonical_add_dispatch() {
    for spelling in ["add", "report", "finding"] {
        let args = ["tix", spelling, "Finding", "--parent", "ticket", "--stdin"]
            .into_iter()
            .map(std::ffi::OsString::from)
            .collect();
        let matches = cli_matches(args).unwrap();
        assert_eq!(matches.subcommand_name(), Some("add"));
        let options = Options::from_arg_matches(&matches).unwrap();
        assert!(matches!(options.command, Command::Add(_)));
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
        assert!(matches!(options.command, Command::Read { id, .. } if id == "ticket-1"));
    }
    let help = Options::try_parse_from(["tix", "--help"]).err().unwrap();
    assert!(help.to_string().contains("[aliases: show, get]"));
}

#[test]
fn read_accepts_explicit_foreground_access_with_redirected_output() {
    assert!(Options::try_parse_from(["tix", "read", "ticket-1", "--record-access"]).is_ok());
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

#[test]
fn ux_ready_limit_accepts_only_supported_positive_page_sizes() {
    for limit in ["1", "100"] {
        Options::try_parse_from(["tix", "ready", "--limit", limit]).unwrap();
    }
    for limit in ["0", "101", "no"] {
        assert!(Options::try_parse_from(["tix", "ready", "--limit", limit]).is_err());
    }
    Options::try_parse_from(["tix", "phase", "list", "--json", "--after", "release"]).unwrap();
}

#[test]
fn ux_ready_limit_keeps_existing_filter_and_cursor_requests() {
    let credentials = Credentials::Nostr(Zeroizing::new(format!("{:064x}", 1)));
    for args in [
        vec![
            "--after",
            "/task/example/",
            "--explain",
            "--worker-capabilities",
            r#"{"host.os":"macos"}"#,
        ],
        vec![
            "--stage",
            "build",
            "--phase",
            "release",
            "--worker-capabilities",
            r#"{"host.os":"macos"}"#,
        ],
        vec![
            "--stage",
            "build",
            "--phase",
            "release",
            "--task",
            "candidate",
            "--explain",
        ],
    ] {
        let args = ["tix", "ready"].into_iter().chain(args).collect::<Vec<_>>();
        let route = |args| {
            Options::try_parse_from(args)
                .unwrap()
                .command
                .request(&credentials)
                .unwrap()
                .route
        };
        let original = route(args.clone());
        let limited = route(args.into_iter().chain(["--limit", "2"]).collect());
        assert_eq!(limited, original);
    }
    assert!(
        Options::try_parse_from([
            "tix",
            "ready",
            "--stage",
            "build",
            "--phase",
            "release",
            "--after",
            "/task/example/",
            "--limit",
            "2"
        ])
        .is_err()
    );
    let phase =
        Options::try_parse_from(["tix", "phase", "list", "--json", "--after", "release"]).unwrap();
    assert_eq!(
        phase.command.request(&credentials).unwrap().route,
        "/phases?after=release"
    );
}

#[test]
fn ux_ready_limit_preserves_order_and_shape_for_all_ready_views() {
    let examples = [
        json!([{"id":"later-path"},{"id":"earlier-path"}]),
        json!({"tasks":[{"task":{"id":"later-path"},"explanation":{}},{"task":{"id":"earlier-path"},"explanation":{}}]}),
        json!({"type":"snapshot","cursor":"same","tasks":[{"task_id":"z"},{"task_id":"a"}],"live":[{"task_id":"live"},{"task_id":"other"}],"expiry_alerts":[{"task_id":"x"},{"task_id":"y"}]}),
        json!({"tasks":[{"task":{"task_id":"z"},"explanation":{}},{"task":{"task_id":"a"},"explanation":{}}],"live":[{"task":{"task_id":"live"},"explanation":{}},{"task":{"task_id":"other"},"explanation":{}}],"expiry_alerts":[{"task_id":"x"},{"task_id":"y"}]}),
    ];
    for input in examples {
        let bytes = serde_json::to_vec(&input).unwrap();
        assert!(limit_ready_body(&bytes, 2).unwrap().is_none());
        let limited: Value =
            serde_json::from_slice(&limit_ready_body(&bytes, 1).unwrap().unwrap()).unwrap();
        if input.is_array() {
            assert_eq!(limited, json!([input[0]]));
        } else {
            let mut expected = input.clone();
            expected["tasks"] = json!([input["tasks"][0]]);
            assert_eq!(limited, expected);
        }
    }
    for body in [b"{}".as_slice(), b"null", b"{\"tasks\":false}"] {
        assert!(limit_ready_body(body, 1).is_err());
    }
}

#[test]
fn ux_ready_why_and_phase_help_describe_distinct_output_and_paging() {
    for (command, expected) in [
        (
            vec!["ready"],
            vec![
                ".tasks[].task.path",
                "same",
                "tix list --json | jq '.items'",
            ],
        ),
        (
            vec!["why"],
            vec![
                ".readable_tasks[]",
                "none of the prerequisites are readable",
            ],
        ),
        (
            vec!["phase", "list"],
            vec![
                ".next_after",
                "tix phase list --json | jq -r '.items[].id'",
                "tix phase list --after release",
            ],
        ),
        (
            vec!["phase", "register"],
            vec![
                "tix phase register release --path /task/release/",
                "tix phase status release",
                "HTTP 409",
            ],
        ),
    ] {
        let args = ["tix"].into_iter().chain(command).chain(["--help"]);
        let help = Options::try_parse_from(args).err().unwrap().to_string();
        for text in expected {
            assert!(help.contains(text), "help is missing {text}: {help}");
        }
    }
}

#[test]
fn phase_status_accepts_explicit_json_output() {
    let with_json =
        Options::try_parse_from(["tix", "phase", "status", "release", "--json"]).unwrap();
    assert!(matches!(
        with_json.command,
        Command::Phase(PhaseCommand::Status { id, json: true }) if id == "release"
    ));
    let help = Options::try_parse_from(["tix", "phase", "status", "--help"])
        .err()
        .unwrap()
        .to_string();
    assert!(help.contains("Print JSON (the default)"), "{help}");
}

#[test]
fn ux_stage_help_explains_preview_requirement_and_standard_phase_reads() {
    let missing = Options::try_parse_from(["tix", "ready", "--stage", "build"])
        .err()
        .unwrap()
        .to_string();
    assert!(missing.contains("--phase"));
    let help = Options::try_parse_from(["tix", "ready", "--help"])
        .err()
        .unwrap()
        .to_string();
    for hint in [
        "workflow-role-preview",
        "tix phase status release",
        "tix list --phase release --json",
    ] {
        assert!(help.contains(hint), "missing {hint}");
    }
}

#[test]
fn node_read_aliases_accept_explicit_json() {
    for alias in ["show", "get", "read"] {
        let parsed = Options::try_parse_from(["tix", alias, "ticket", "--json"]).unwrap();
        assert!(matches!(parsed.command, Command::Read { id, .. } if id == "ticket"));
        let help = Options::try_parse_from(["tix", alias, "--help"])
            .err()
            .unwrap()
            .to_string();
        assert!(help.contains("--json"));
    }
}

#[test]
fn bare_resume_points_to_detached_review() {
    let error = cli_matches(["tix", "resume", "demo-17"].map(Into::into).into()).unwrap_err();
    assert_eq!(error.exit_code(), 2);
    let hint = parse_hint(&error).unwrap();
    assert!(hint.find("tix review inspect ID").unwrap() < hint.find("tix review resume").unwrap());
}

#[test]
fn graph_and_resume_help_describe_eligibility() {
    for (args, expected) in [
        (
            vec!["tix", "review", "resume", "--help"],
            vec!["next_owner", "handoff", "requeues"],
        ),
        (
            vec!["tix", "graph", "suggest", "--help"],
            vec!["unleased", "HTTP 409"],
        ),
        (
            vec!["tix", "graph", "check", "--help"],
            vec!["requires --expected-revision"],
        ),
    ] {
        let error = Options::try_parse_from(args).err().unwrap();
        assert_eq!(error.kind(), clap::error::ErrorKind::DisplayHelp);
        let help = error.to_string();
        for text in expected {
            assert!(help.contains(text), "{help}");
        }
    }
}

#[test]
fn ux_help_names_the_next_authorized_action() {
    for (args, hint) in [
        (
            &["phase", "status"][..],
            "[.visibility, .reason, .stages.build.ready]",
        ),
        (&["phase", "append"][..], "tix accept ID"),
        (&["add"][..], "pending policy"),
        (&["graph", "suggest"][..], "POST /edges with revision"),
        (&["review", "resume"][..], "reassignment"),
        (&["agent", "list"][..], "tix-agentd"),
    ] {
        let help = Options::try_parse_from(
            ["tix"]
                .into_iter()
                .chain(args.iter().copied())
                .chain(["--help"]),
        )
        .err()
        .unwrap()
        .to_string();
        assert!(help.contains(hint), "{args:?}: {help}");
    }
}

#[test]
fn depends_on_is_repeatable_and_specific_to_phase_append() {
    let flags = ["--depends-on", "first", "--depends-on", "second"];
    assert!(
        Options::try_parse_from(
            ["tix", "phase", "append", "release", "task", "Title"]
                .into_iter()
                .chain(flags)
        )
        .is_ok()
    );
    assert!(
        Options::try_parse_from(["tix", "create", "task", "Title"].into_iter().chain(flags))
            .is_err()
    );
}
