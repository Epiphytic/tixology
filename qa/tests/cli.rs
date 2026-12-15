//! Exercise the installed agent interface against the selected disposable runtime.
use serde_json::{Value, json};
use std::{
    cell::Cell,
    io::Write,
    process::{Command, Output, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

#[test]
fn cli_can_claim_renew_and_finish_a_task() {
    let project = format!(
        "client-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let signer = Cell::new(1u8);
    let expected_exit = Cell::new(0);
    let run = |args: &[&str], payload: Option<Value>, token: Option<&str>| {
        let mut command =
            Command::new(std::env::var("TIXOLOGY_TEST_CLI").expect("use python3 qa/run.py"));
        command
            .args(args)
            .env(
                "TIXOLOGY_ORIGIN",
                std::env::var("TIXOLOGY_TEST_URL").unwrap(),
            )
            .env("TIXOLOGY_PROJECT", &project)
            .env("TIXOLOGY_SECRET_KEY", format!("{:064x}", signer.get()))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(token) = token {
            command.env("TIXOLOGY_LEASE_TOKEN", token);
        }
        let mut child = command.spawn().unwrap();
        if let Some(value) = payload {
            child
                .stdin
                .take()
                .unwrap()
                .write_all(value.to_string().as_bytes())
                .unwrap();
        }
        let output = child.wait_with_output().unwrap();
        assert_eq!(
            output.status.code(),
            Some(expected_exit.get()),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        if expected_exit.get() != 0 {
            assert!(output.stdout.is_empty());
            return Value::Null;
        }
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    run(&["bootstrap"], None, None);

    run(
        &["request", "POST", "/nodes", "--json", "-"],
        Some(json!({"id":"cli","path":"/task/cli/","title":"CLI work"})),
        None,
    );
    let ready = run(&["ready"], None, None);
    assert_eq!(ready[0]["id"], "cli");
    let claim = run(&["claim-next", "--lease-seconds", "30"], None, None);
    let token = claim["token"].as_str().unwrap();
    run(
        &["heartbeat", "cli", "--lease-seconds", "30"],
        None,
        Some(token),
    );
    run(&["complete", "cli"], None, Some(token));
    assert_eq!(run(&["ready"], None, None), json!([]));
    let child_key = tixology_identity::public_key(&format!("{:064x}", 2)).unwrap();
    run(
        &["handoff", "-"],
        Some(json!({
            "parent_id":"cli","idempotency_key":"child-work",
            "task":{"id":"child","path":"/task/cli/child/","title":"Child work"},
            "assignee":child_key, "grants":[{"id":"child-grant","parent_id":"root-task",
            "branch":"/task/cli/child/","actions":["read","claim"]}]
        })),
        None,
    );
    signer.set(2);
    let claim = run(&["claim", "child"], None, None);
    let child_token = claim["token"].as_str().unwrap();
    signer.set(1);
    let proposal = run(
        &["revise", "child", "--revision", "1", "--json", "-"],
        Some(json!({"title":"Use the revised CSV format"})),
        None,
    );
    let revision = proposal["pending_revision"]["revision"]
        .as_u64()
        .unwrap()
        .to_string();
    run(
        &["comment", "child", "Updated format available."],
        None,
        None,
    );
    signer.set(2);
    let feed = run(&["comments", "child"], None, None);
    assert_eq!(feed["updates"][0]["comment"], "Updated format available.");
    expected_exit.set(1);
    run(&["complete", "child"], None, Some(child_token));
    expected_exit.set(0);
    run(
        &["ack", "child", "--revision", &revision],
        None,
        Some(child_token),
    );
    let archived = run(&["revision", "child", "1"], None, None);
    assert_eq!(archived["task"]["title"], "Child work");
    run(
        &["complete", "child", "--revision", &revision],
        None,
        Some(child_token),
    );
    expected_exit.set(1);
    run(&["complete", "child"], None, Some(child_token));
    signer.set(1);
    expected_exit.set(0);
    let plan = json!({
        "version":1,"operation_key":"cli-plan","phase":{"id":"planned","path":"/task/planned/"},
        "tasks":[{"local_id":"drafting","title":"Draft the release"}]
    });
    let preview = run(&["phase", "preview", "-"], Some(plan.clone()), None);
    let digest = preview["digest"].as_str().unwrap();
    assert_eq!(
        run(
            &["phase", "apply", "-", "--digest", digest],
            Some(plan),
            None
        ),
        preview,
    );
    let planned = preview["task_ids"]["drafting"].as_str().unwrap();
    assert_eq!(
        run(
            &["request", "GET", &format!("/nodes/{planned}")],
            None,
            None
        )["title"],
        "Draft the release"
    );
    run(
        &["request", "POST", "/nodes", "--json", "-"],
        Some(json!({"id":"suggestion","path":"/task/suggestion/","title":"Suggested work"})),
        None,
    );
    run(
        &["request", "POST", "/edges", "--json", "-"],
        Some(json!({"from_id":"suggestion","to_id":planned,"kind":"depends_on"})),
        None,
    );
    let lease = run(&["claim", planned, "--lease-seconds", "30"], None, None);
    let next = run(
        &["complete", planned, "--suggest-next"],
        None,
        lease["token"].as_str(),
    );
    assert_eq!(next["id"], planned);
    assert_eq!(next["suggestions"][0]["id"], "suggestion");
}

fn rdf_cli(project: &str, args: &[&str], input: &[u8], exit: i32) -> Output {
    let mut child =
        Command::new(std::env::var("TIXOLOGY_TEST_CLI").expect("use python3 qa/run.py"))
            .args(args)
            .env(
                "TIXOLOGY_ORIGIN",
                std::env::var("TIXOLOGY_TEST_URL").unwrap(),
            )
            .env("TIXOLOGY_PROJECT", project)
            .env("TIXOLOGY_SECRET_KEY", format!("{:064x}", 1))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(
        output.status.code(),
        Some(exit),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

#[test]
fn cli_turtle_external_base_preserves_graph_equality_on_replay() {
    let project = format!(
        "cli-rdf-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let run = |args: &[&str], input: &[u8]| rdf_cli(&project, args, input, 0).stdout;
    run(&["bootstrap"], b"");

    let args = ["import", "turtle", "/spec/docs/", "source", "-"];
    let mut with_base = args.to_vec();
    with_base.extend(["--base", "https://example.test/docs/"]);
    let first: Value =
        serde_json::from_slice(&run(&with_base, br#"<s> <p> [ <p> "hello"@EN ] ."#)).unwrap();
    assert_eq!(first["created"], 1);

    let equivalent = br#"
        @base <https://example.test/docs/> .
        _:different <p> "hello"@en .
        <s> <p> _:different .
    "#;
    let replay: Value = serde_json::from_slice(&run(&args, equivalent)).unwrap();
    assert_eq!(replay["skipped"], 1);

    let selection = json!({"mode":"import","destination":"/spec/docs/","source":"source"});
    let export = run(&["export", "turtle", "-"], selection.to_string().as_bytes());
    let parse = |input: &[u8]| {
        oxrdfio::RdfParser::from_format(oxrdfio::RdfFormat::Turtle)
            .for_slice(input)
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    };
    let assertion = parse(&export);
    assert_eq!(assertion.len(), 2);
    let subject = assertion
        .iter()
        .find(|quad| quad.subject.is_named_node())
        .unwrap();
    let blank = assertion
        .iter()
        .find(|quad| quad.subject.is_blank_node())
        .unwrap();
    assert_eq!(subject.subject.to_string(), "<https://example.test/docs/s>");
    assert_eq!(
        subject.predicate.to_string(),
        "<https://example.test/docs/p>"
    );
    assert_eq!(subject.object.to_string(), blank.subject.to_string());
    assert_eq!(blank.object.to_string(), "\"hello\"@en");
}

#[test]
fn cli_turtle_stages_above_legacy_statement_limit_and_preserves_blank_node_limit() {
    let project = format!(
        "cli-rdf-limits-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    rdf_cli(&project, &["bootstrap"], b"", 0);

    let destination = "/spec/docs/";
    for (name, boundary) in [("statements", 2_048), ("blank-nodes", 256)] {
        for count in [boundary, boundary + 1] {
            let source = format!("{name}-{count}");
            let content = if name == "statements" {
                (0..count).fold(String::new(), |mut turtle, index| {
                    use std::fmt::Write;
                    writeln!(turtle, "<urn:s{index}> <urn:p> <urn:o> .").unwrap();
                    turtle
                })
            } else {
                "[] <urn:p> <urn:o> .\n".repeat(count)
            };
            let body = json!({
                "format": "turtle",
                "destination": destination,
                "source": format!("direct-{source}"),
                "content": content,
            });
            let direct = rdf_cli(
                &project,
                &["request", "POST", "/imports", "--json", "-"],
                body.to_string().as_bytes(),
                if count == boundary { 0 } else { 1 },
            );
            if count == boundary {
                let receipt: Value = serde_json::from_slice(&direct.stdout).unwrap();
                assert_eq!(receipt["created"], 1);
            } else {
                let stderr = String::from_utf8(direct.stderr).unwrap();
                assert!(
                    stderr.contains("413")
                        && stderr.contains("RDF graph exceeds processing limits"),
                    "{stderr}"
                );
            }

            let cli_rejects = name == "blank-nodes" && count > boundary;
            let output = rdf_cli(
                &project,
                &["import", "turtle", destination, &source, "-"],
                content.as_bytes(),
                if cli_rejects { 2 } else { 0 },
            );
            if cli_rejects {
                let stderr = String::from_utf8(output.stderr).unwrap();
                assert!(stderr.contains("distinct blank nodes"), "{stderr}");
                continue;
            }
            let receipt: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(receipt["created"], 1);

            if count > boundary {
                let selection = json!({
                    "destination": destination, "source": source, "version": 1, "part": 0,
                });
                let part = rdf_cli(
                    &project,
                    &["request", "POST", "/imports/rdf-stage/read", "--json", "-"],
                    selection.to_string().as_bytes(),
                    0,
                );
                let part: Value = serde_json::from_slice(&part.stdout).unwrap();
                assert_eq!(part["version"], 1);
                assert_eq!(part["next_part"], 1);

                let selection = json!({"mode":"import","destination":destination,"source":source});
                let export = rdf_cli(
                    &project,
                    &["export", "turtle", "-"],
                    selection.to_string().as_bytes(),
                    0,
                );
                let triples = oxrdfio::RdfParser::from_format(oxrdfio::RdfFormat::Turtle)
                    .for_slice(&export.stdout)
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap();
                assert_eq!(triples.len(), count);
            }
        }
    }
}

#[test]
fn cli_preflight_rejects_invalid_tail_before_creating_a_source() {
    let project = format!(
        "cli-rdf-preflight-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    rdf_cli(&project, &["bootstrap"], b"", 0);
    let args = ["import", "turtle", "/spec/docs/", "preflight", "-"];
    let exact = format!("<urn:s> <urn:p> \"{}\" .\n", "x".repeat(49_152 - 21));
    let broken = format!("{exact}{}", "# padding\n".repeat(2_000)) + "<urn:s> <urn:p> ] .\n";
    let output = rdf_cli(&project, &args, broken.as_bytes(), 2);
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("line 2002"), "{stderr}");

    let selection = json!({"mode":"import","destination":"/spec/docs/","source":"preflight"});
    let absent = rdf_cli(
        &project,
        &["export", "turtle", "-"],
        selection.to_string().as_bytes(),
        1,
    );
    let stderr = String::from_utf8(absent.stderr).unwrap();
    assert!(stderr.contains("404"), "{stderr}");
    let published = rdf_cli(&project, &args, exact.as_bytes(), 0);
    let result: Value = serde_json::from_slice(&published.stdout).unwrap();
    assert_eq!(result["created"], 1);
    let replay = rdf_cli(&project, &args, exact.as_bytes(), 0);
    let result: Value = serde_json::from_slice(&replay.stdout).unwrap();
    assert_eq!(result["skipped"], 1);
}

#[test]
fn cli_legacy_turtle_accepts_a_statement_above_the_part_limit() {
    let project = format!(
        "cli-rdf-legacy-part-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    rdf_cli(&project, &["bootstrap"], b"", 0);
    let args = ["import", "turtle", "/spec/docs/", "legacy", "-"];
    let statement = format!("<urn:s> <urn:p> \"{}\" .\n", "x".repeat(55 * 1024));
    let output = rdf_cli(&project, &args, statement.as_bytes(), 0);
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["created"], 1);
}

#[test]
fn cli_external_references_attach_and_list_before_import() {
    let project = format!(
        "cli-refs-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let run = |args: &[&str], input: &[u8]| rdf_cli(&project, args, input, 0).stdout;
    run(&["bootstrap"], b"");
    run(
        &["request", "POST", "/nodes", "--json", "-"],
        br#"{"id":"cli","path":"/task/cli/","title":"CLI work"}"#,
    );
    let references = [
        json!({"relation":"trackedAs", "target":"https://issues.example.invalid/browse/OPS-42","label":"Jira"}),
        json!({"relation":"relatedTo", "target":"https://app.asana.com/0/1/2","label":"Asana"}),
        json!({"relation":"cites", "target":"urn:example:source","label":"Passage",
            "versionUri":"urn:example:source:v1",
            "selector":{"type":"line","rangeConvention":"inclusive","sourceVersion":"urn:example:source:v1","value":"4-7"}}),
        json!({"relation":"references", "target":"javascript:example()", "label":"Literal identifier"}),
    ];
    for (index, reference) in references.iter().enumerate() {
        let version = (index + 1).to_string();
        run(
            &[
                "reference",
                "attach",
                "cli",
                "--expected-version",
                &version,
                "-",
            ],
            reference.to_string().as_bytes(),
        );
    }
    let listed: Value = serde_json::from_slice(&run(&["reference", "list", "cli"], b"")).unwrap();
    assert_eq!(listed["externalReferences"], json!(references));
    assert_eq!(listed["version"], 5);
}
