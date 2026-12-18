use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    process::{Command, Output, Stdio},
    sync::Mutex,
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const SECRET: &str = "0000000000000000000000000000000000000000000000000000000000000003";
const ISSUER: &str = "https://issuer.example";
const AUDIENCE: &str = "https://api.example";
const PUBKEY: &str = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";

fn cli() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_tixology"));
    command
        .env("TIXOLOGY_SECRET_KEY", SECRET)
        .env_remove("HOME")
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("TIXOLOGY_ACCESS_TOKEN")
        .env_remove("TIXOLOGY_DPOP_SECRET_KEY")
        .env_remove("TIXOLOGY_LEASE_TOKEN")
        .env_remove("TIXOLOGY_ORIGIN")
        .env_remove("TIXOLOGY_PROJECT");
    for key in [
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
    ] {
        command.env_remove(key);
    }
    command
}

fn exchange(
    args: &[&str],
    input: &[u8],
    request_line: &str,
    body: &[u8],
    response: &str,
) -> Output {
    exchange_with(cli(), args, input, request_line, body, response)
}

fn exchange_with(
    command: Command,
    args: &[&str],
    input: &[u8],
    request_line: &str,
    body: &[u8],
    response: &str,
) -> Output {
    exchange_with_auth(
        command,
        args,
        input,
        request_line,
        body,
        response,
        &WireAuth::Nostr,
    )
}

fn exchange_with_auth(
    mut command: Command,
    args: &[&str],
    input: &[u8],
    request_line: &str,
    body: &[u8],
    response: &str,
    auth: &WireAuth,
) -> Output {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let mut child = command
        .env("TIXOLOGY_ORIGIN", &origin)
        .env("TIXOLOGY_PROJECT", "sample")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if !input.is_empty() {
        let _ = child.stdin.take().unwrap().write_all(input);
    }
    thread::scope(|scope| {
        let worker = scope.spawn(|| {
            listener.set_nonblocking(true).unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            std::time::Instant::now() < deadline,
                            "CLI made no HTTP request"
                        );
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => panic!("{error}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut reader = BufReader::new(&mut stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line.trim_end(), request_line);
            let mut authorization = None;
            let mut proof = None;
            let mut length = 0;
            loop {
                line.clear();
                assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
                let (key, value) = line.trim_end().split_once(':').unwrap();
                match key.to_ascii_lowercase().as_str() {
                    "authorization" => authorization = Some(value.trim().to_owned()),
                    "dpop" => proof = Some(value.trim().to_owned()),
                    "content-length" => length = value.trim().parse().unwrap(),
                    _ => {}
                }
            }
            let mut received = vec![0; length];
            reader.read_exact(&mut received).unwrap();
            assert_eq!(received, body);
            let mut line_parts = request_line.split(' ');
            let method = line_parts.next().unwrap();
            let url = format!("{origin}{}", line_parts.next().unwrap());
            auth.check(
                authorization.as_deref().unwrap(),
                proof.as_deref(),
                &url,
                method,
                &received,
            );
            stream.write_all(response.as_bytes()).unwrap();
        });
        let output = child.wait_with_output().unwrap();
        worker.join().unwrap();
        if request_line == WORKFLOW_STATUS_GET
            || request_line.starts_with("POST /projects/sample/proposals/p1/")
            || response.is_empty()
                && matches!(
                    request_line,
                    ACTIVATIONS_POST | ADMISSION_POST | MIGRATION_POST
                )
        {
            assert!(
                matches!(
                    listener.accept(),
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
                ),
                "CLI sent an unexpected additional request"
            );
        }
        output
    })
}

const OK: &str = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";

const WORKFLOW_STATUS_GET: &str = "GET /projects/sample/tasks/ticket/workflow HTTP/1.1";

fn workflow_status_response(status: &str, body: &str) -> Output {
    workflow_read_response(&["workflow", "status", "ticket"], status, body)
}

fn workflow_read_response(args: &[&str], status: &str, body: &str) -> Output {
    let response = format!(
        "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    workflow_status_exchange(args, &response)
}

fn workflow_status_exchange(args: &[&str], response: &str) -> Output {
    let mut command = cli();
    command
        .env_remove("TIXOLOGY_IDENTITY_FILE")
        .env_remove("TIXOLOGY_PROFILE")
        .env_remove("TIXOLOGY_SITE")
        .env_remove("TIXOLOGY_RECOVERY_BUDGET_MS");
    exchange_with(command, args, b"", WORKFLOW_STATUS_GET, b"", response)
}

fn check_workflow_status(status: serde_json::Value, expected_stderr: &str) {
    assert_eq!(workflow_status_stderr(status), expected_stderr);
}

fn workflow_status_stderr(status: serde_json::Value) -> String {
    let body = format!(" {}\n", serde_json::to_string_pretty(&status).unwrap());
    let output = workflow_status_response("200 OK", &body);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(output.stdout, body.as_bytes());
    String::from_utf8(output.stderr).unwrap()
}

const REVIEWED_BUILD: &str = "https://tixology.dev/workflows/reviewed-build#";
const STABLE_WORKFLOW_DIGEST: &str =
    "a23e82757619c128e391360eac49c0105d5c7f0a9de81d1e2aafba3b420bba4c";
const WORKING_WORKFLOW_DIGEST: &str =
    "e6956f710f846024a1a2589a88be6bd6deda1c7f92a1be28163b4f3b5e24ab91";
const BUILDER_CLAIM_DIGEST: &str =
    "2641eb047a84c7e355cdfa139c635492cc62755b61d6d8f48c6484f2c5897c63";
const BUILD_DISPATCH_DIGEST: &str =
    "f13a8068f254b4211d2f8f446e5122593b10bd12a4fc7479f85ffb9476ad0254";
const HELD_SUCCESSOR_DIGEST: &str =
    "7ef1b8490f6726a445e257da7fef6a8d12f11d8fb7cea55eb57da4bc824b1805";
const SUGGESTION_SUCCESSOR_DIGEST: &str =
    "36253b37447c9227649a4e3e5aa09b6706da3dc0167cca03aa3e4c0606ec6e73";
const GATED_SUCCESSOR_DIGEST: &str =
    "df48a573935ff13a617407960f2a39fac13ddbdca62e0da957bfe7ec21be3e71";

fn offered_step(name: &str, route: &str) -> serde_json::Value {
    serde_json::json!({
        "transition": format!("{REVIEWED_BUILD}{name}-transition"),
        "event": format!("{REVIEWED_BUILD}{name}"),
        "route": route,
        "unavailable": null,
    })
}

fn routeless_step(transition: &str, event: &str, role: &str) -> serde_json::Value {
    serde_json::json!({
        "transition": format!("{REVIEWED_BUILD}{transition}-transition"),
        "event": format!("{REVIEWED_BUILD}{event}"),
        "role": format!("{REVIEWED_BUILD}{role}"),
        "unavailable": null,
    })
}

fn cli_adapter_warning(transition: &str) -> String {
    format!(
        "This CLI build cannot run workflow transition \"{REVIEWED_BUILD}{transition}-transition\" because an adapter is missing.\n"
    )
}

#[test]
fn workflow_status_reports_known_offers_without_routes() {
    use serde_json::json;
    let cases = [
        (WORKING_WORKFLOW_DIGEST, "enroll", "builder"),
        (HELD_SUCCESSOR_DIGEST, "accept-phase", "phase-reviewer"),
        (BUILDER_CLAIM_DIGEST, "claim-build", "builder"),
        (BUILD_DISPATCH_DIGEST, "submit", "builder"),
    ];
    let actual = cases.map(|(digest, name, role)| {
        workflow_status_stderr(json!({
            "id": "ticket",
            "workflow": {"digest": digest},
            "steps": [routeless_step(name, name, role)],
        }))
    });
    assert_eq!(actual, cases.map(|(_, name, _)| cli_adapter_warning(name)));
}

#[test]
fn workflow_status_reports_offers_from_sealed_working_successors() {
    use serde_json::json;
    use tixology_workflow::{ArchivedPackage, WORKFLOW_VOCABULARY};

    let cases = [
        (
            include_str!(
                "../../workflow/tests/fixtures/suggestion-pool-lifecycle-working-hold-rework-preview.ttl"
            ),
            SUGGESTION_SUCCESSOR_DIGEST,
            "accept-suggestion",
        ),
        (
            include_str!(
                "../../workflow/tests/fixtures/predetermined-tree-lifecycle-approval-enabled-hold-rework-preview.ttl"
            ),
            GATED_SUCCESSOR_DIGEST,
            "accept-phase",
        ),
    ];
    let actual = cases.map(|(source, digest, intake)| {
        let archive = ArchivedPackage::parse_turtle(source).unwrap();
        assert_eq!(hex::encode(archive.digest), digest);
        [intake, "enroll"].map(|name| {
            let id = format!("{REVIEWED_BUILD}{name}-transition");
            let step = archive.steps.iter().find(|step| step.id == id).unwrap();
            workflow_status_stderr(json!({
                "id": "ticket",
                "workflow": {"digest": digest, "state": step.from},
                "steps": [{
                    "transition": step.id,
                    "event": step.event,
                    "role": step.role,
                    "operation": step.operation.as_deref().and_then(|iri| iri.strip_prefix(WORKFLOW_VOCABULARY)),
                    "required_evidence": step.evidence.iter().map(|iri| iri.strip_prefix(WORKFLOW_VOCABULARY).unwrap()).collect::<Vec<_>>(),
                    "unavailable": null,
                }],
            }))
        })
    });
    assert_eq!(
        actual,
        cases.map(|(_, _, intake)| [intake, "enroll"].map(cli_adapter_warning))
    );
}

#[test]
fn workflow_status_keeps_sealed_successor_offers_scoped() {
    use serde_json::json;
    let suggestion = routeless_step("accept-suggestion", "accept-suggestion", "tix-reviewer");
    let phase = routeless_step("accept-phase", "accept-phase", "phase-reviewer");
    for (digest, wrong_intake) in [
        (SUGGESTION_SUCCESSOR_DIGEST, &phase),
        (GATED_SUCCESSOR_DIGEST, &suggestion),
        (BUILD_DISPATCH_DIGEST, &suggestion),
        (
            "7be7a1e562b7ff7bf5b86defe14da2f40a8dbf723a2f57d94f2e4d93915a33f4",
            &suggestion,
        ),
    ] {
        let mut denied = routeless_step("enroll", "enroll", "builder");
        denied["unavailable"] = json!("permission_denied");
        let mut unsigned = routeless_step("enroll", "enroll", "builder");
        unsigned["signed"] = json!(false);
        check_workflow_status(
            json!({
                "id":"ticket",
                "workflow":{"digest":digest},
                "steps":[wrong_intake, denied, unsigned, routeless_step("unknown", "unknown", "builder")],
            }),
            "",
        );
    }
    check_workflow_status(
        json!({
            "id": "ticket",
            "workflow": {"digest": GATED_SUCCESSOR_DIGEST},
            "steps": [
                routeless_step("approve-technical", "approve-technical", "technical-reviewer"),
                routeless_step("request-approval", "request-approval", "phase-reviewer"),
            ],
        }),
        "",
    );
}

#[test]
fn workflow_status_uses_exact_pins_for_routeless_commands() {
    use serde_json::json;
    check_workflow_status(
        json!({
            "id": "ticket",
            "workflow": {"digest": STABLE_WORKFLOW_DIGEST},
            "steps": [
                routeless_step("approve-ontology", "approve-ontology", "ontology-reviewer"),
                routeless_step("approve-tix", "approve-tix", "tix-reviewer"),
            ],
        }),
        "",
    );
    let names = [
        "ontology-in-review-hold-resume-unconfirmed",
        "technical-in-review-hold-resume-unconfirmed",
        "invalidate-integration-head",
    ];
    let expected = names.map(cli_adapter_warning).concat();
    for (digest, message) in [
        (
            WORKING_WORKFLOW_DIGEST,
            if cfg!(feature = "workflow-role-preview") {
                ""
            } else {
                &expected
            },
        ),
        (HELD_SUCCESSOR_DIGEST, &expected),
    ] {
        check_workflow_status(
            json!({
                "id": "ticket",
                "workflow": {"digest": digest},
                "steps": [
                    routeless_step(names[0], "resume-role-hold", "hold-controller"),
                    routeless_step(names[1], "resume-role-hold", "hold-controller"),
                    routeless_step(names[2], "integration-head-changed", "maintainer"),
                ],
            }),
            message,
        );
    }
}

#[test]
fn workflow_status_ignores_unverified_routeless_steps() {
    use serde_json::json;
    let mut steps = vec![
        routeless_step("unknown", "unknown", "builder"),
        routeless_step("claim-build", "claim-build", "builder"),
        routeless_step("enroll", "expire-working-role", "builder"),
        routeless_step("enroll", "enroll", "technical-reviewer"),
        routeless_step("enroll", "unknown", "builder"),
    ];
    for (key, value) in [
        ("unavailable", json!("permission_denied")),
        ("unavailable", json!("enrollment_evidence_required")),
        ("authorized", json!(false)),
        ("signed", json!(false)),
        ("automatic", json!(true)),
        ("role", json!(null)),
        ("route", json!("https://external.invalid/workflow/events")),
    ] {
        let mut step = routeless_step("enroll", "enroll", "builder");
        step[key] = value;
        steps.push(step);
    }
    check_workflow_status(
        json!({"id":"ticket", "workflow":{"digest":STABLE_WORKFLOW_DIGEST}, "steps":steps}),
        "",
    );
    check_workflow_status(
        json!({"id":"ticket", "workflow":{"digest":"bad"}, "steps":[routeless_step("enroll", "enroll", "builder")]}),
        "",
    );
}

#[test]
fn workflow_status_reports_a_missing_service_adapter() {
    use serde_json::json;
    let mut step = routeless_step("integrate", "integrate", "integrator");
    step["unavailable"] = json!("missing_adapter");
    check_workflow_status(
        json!({
            "id":"ticket",
            "workflow":{"digest":"3b587b831a90a6dc37fb26c514d0b796033556ae62d113108e992f961ddb5c79"},
            "steps":[step],
        }),
        "The workflow service cannot run workflow transition \"https://tixology.dev/workflows/reviewed-build#integrate-transition\" because an adapter is missing.\n",
    );
}

#[test]
fn workflow_status_explains_unavailable_adapters_in_readback_order() {
    use serde_json::json;
    let missing = json!({
        "transition": "urn:workflow:host-missing",
        "event": "urn:workflow:manual",
        "unavailable": "missing_adapter",
    });
    let hold = offered_step(
        "integrating-hold-request",
        "/tasks/ticket/workflow/working-integration-hold/request",
    );
    let unsupported = offered_step("submit", "/tasks/ticket/workflow/attempts/1/events");
    let mut escaped = offered_step("unused", "/tasks/ticket/workflow/unmapped/opaque-suffix");
    escaped["transition"] = json!(format!("bad\n\x1b\u{202e}\"{}", "x".repeat(256)));
    escaped["grant_id"] = json!("private-grant");
    check_workflow_status(
        json!({
            "id": "ticket",
            "workflow": {"digest": HELD_SUCCESSOR_DIGEST},
            "steps": [missing, hold, unsupported, hold, escaped],
        }),
        &format!(
            concat!(
                "The workflow service cannot run workflow transition \"urn:workflow:host-missing\" because an adapter is missing.\n",
                "This CLI build cannot run workflow transition \"{}integrating-hold-request-transition\" because an adapter is missing.\n",
                "This CLI build cannot run workflow transition \"{}submit-transition\" because an adapter is missing.\n",
                "This CLI build cannot run workflow transition \"bad\\n\\u{{1b}}\\u{{202e}}\\\"{}...\" because an adapter is missing.\n",
            ),
            REVIEWED_BUILD,
            REVIEWED_BUILD,
            "x".repeat(121)
        ),
    );
}

#[test]
fn workflow_status_checks_the_adapter_in_this_build() {
    use serde_json::json;
    let start = offered_step("start-build", "/tasks/ticket/workflow/attempts/1/start");
    let status = |digest| json!({"id": "ticket", "workflow": {"digest": digest}, "steps": [start]});
    let warning = format!(
        "This CLI build cannot run workflow transition \"{REVIEWED_BUILD}start-build-transition\" because an adapter is missing.\n"
    );
    check_workflow_status(
        status(BUILD_DISPATCH_DIGEST),
        if cfg!(feature = "workflow-role-preview") {
            ""
        } else {
            &warning
        },
    );
    check_workflow_status(status(HELD_SUCCESSOR_DIGEST), &warning);
}

#[test]
fn workflow_status_ignores_denials_automatic_steps_and_invalid_hints() {
    use serde_json::json;
    let mut steps = vec![
        offered_step("approve-ontology", "/tasks/ticket/workflow/events"),
        offered_step(
            "unknown",
            "https://external.invalid/tasks/ticket/workflow/unknown",
        ),
        offered_step(
            "unknown",
            "//external.invalid/tasks/ticket/workflow/unknown",
        ),
        offered_step("unknown", "/tasks/other/workflow/unknown"),
        offered_step("unknown", "/projects/sample/tasks/ticket/workflow/unknown"),
        offered_step("unknown", "/tasks/ticket/workflow//unknown"),
        offered_step("unknown", "/tasks/ticket/workflow/../unknown"),
        offered_step("unknown", "/tasks/ticket/workflow/unknown?token=private"),
        offered_step("unknown", "/tasks/ticket/workflow/unknown#fragment"),
        offered_step("unknown", "/tasks/ticket/workflow/%75nknown"),
        offered_step("unknown", "/tasks/ticket/workflow/attempts/01/start"),
        json!({"transition":"urn:workflow:no-hint", "event":"urn:workflow:manual"}),
        json!({"transition":"urn:workflow:unsigned", "unavailable":"missing_adapter"}),
    ];
    for (key, value) in [
        ("unavailable", json!("not_independent")),
        (
            "unavailable",
            json!("exact_explicit_integration_hold_authority_and_evidence_required"),
        ),
        ("unavailable", json!("prerequisite_or_revision_blocked")),
        ("unavailable", json!(false)),
        ("automatic", json!(true)),
        ("automatic", json!("false")),
        ("signed", json!(false)),
        ("method", json!("GET")),
        ("method", json!("post")),
        ("transition", json!([])),
    ] {
        let mut step = offered_step("unknown", "/tasks/ticket/workflow/unknown");
        step[key] = value;
        steps.push(step);
    }
    steps.push(json!({
        "transition":"urn:workflow:automatic", "event":"urn:workflow:timer",
        "automatic":true, "unavailable":"missing_adapter",
    }));
    steps.push(offered_step(
        "expire-working-role",
        "/tasks/ticket/workflow/working-role-expiry",
    ));
    check_workflow_status(json!({"id":"ticket", "steps":steps}), "");
}

#[test]
fn workflow_status_preserves_opaque_success_and_http_failure() {
    let output = workflow_status_response("200 OK", "unparsed body");
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"unparsed body\n");
    assert!(output.stderr.is_empty());

    let body = "{\"error\":\"permission denied\"}";
    let output = workflow_status_response("403 Forbidden", body);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(
        output.stderr,
        format!("tixology: HTTP 403 Forbidden\n{body}\n").as_bytes()
    );

    let output = workflow_status_exchange(
        &["workflow", "status", "ticket"],
        "HTTP/1.1 abc Broken\r\n\r\n",
    );
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8(output.stderr).unwrap(),
        "tixology: request outcome unknown: protocol: http parse fail: invalid response status\n"
    );
}

#[test]
fn workflow_status_keeps_generic_project_get_output_unchanged() {
    let body = concat!(
        r#"{"steps":[{"transition":"urn:workflow:host-missing","event":"urn:workflow:manual","#,
        r#""unavailable":"missing_adapter"}]}"#,
        "\n",
    );
    let output = workflow_read_response(
        &["request", "GET", "/tasks/ticket/workflow"],
        "200 OK",
        body,
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(output.stdout, body.as_bytes());
    assert_eq!(String::from_utf8(output.stderr).unwrap(), "");
}

fn external_reference_cli(directory: &tempfile::TempDir) -> Command {
    let mut command = cli();
    command.current_dir(directory.path());
    for key in [
        "TIXOLOGY_IDENTITY_FILE",
        "TIXOLOGY_PROFILE",
        "TIXOLOGY_SESSION_CAPABILITY",
        "TIXOLOGY_SESSION_INVENTORY",
        "TIXOLOGY_SESSION_SOCKET",
        "TIXOLOGY_SITE",
        "TIXOLOGY_TURN_BINDING",
    ] {
        command.env_remove(key);
    }
    command
}

#[test]
fn external_references_use_signed_record_routes_and_preserve_metadata() {
    let directory = tempfile::tempdir().unwrap();
    let reference = serde_json::json!({
        "relation": "cites",
        "target": "https://example.invalid/source",
        "label": "Selected passage",
        "versionUri": "urn:source:7",
        "selector": {
            "type": "text",
            "rangeConvention": "zero-based-half-open",
            "sourceVersion": "urn:source:7",
            "value": "10:30"
        },
        "digest": {
            "algorithm": "sha256",
            "covers": "selectedPassage",
            "value": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        }
    });
    let result = serde_json::json!({
        "version": 8,
        "externalReferences": [reference]
    });
    let response_body = result.to_string();
    let response = format!(
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{response_body}",
        response_body.len()
    );
    let input = serde_json::to_vec(&reference).unwrap();
    let attach = serde_json::to_vec(&serde_json::json!({
        "expectedVersion": 7,
        "reference": reference
    }))
    .unwrap();
    let output = exchange_with(
        external_reference_cli(&directory),
        &[
            "reference",
            "attach",
            "task-1",
            "--expected-version",
            "7",
            "-",
        ],
        &input,
        "POST /projects/sample/nodes/task-1/external-references HTTP/1.1",
        &attach,
        &response,
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
        result
    );

    let output = exchange_with(
        external_reference_cli(&directory),
        &["reference", "list", "task-1"],
        b"",
        "GET /projects/sample/nodes/task-1/external-references HTTP/1.1",
        b"",
        &response,
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
        result
    );
}

#[test]
fn external_reference_attach_accepts_the_claim_revision_and_lease() {
    let directory = tempfile::tempdir().unwrap();
    let reference = serde_json::json!({
        "relation": "relatedTo",
        "target": "javascript:alert(1)",
        "label": "Inert identifier"
    });
    let payload = serde_json::to_vec(&serde_json::json!({
        "leaseToken": "current-token",
        "reference": reference,
        "revision": 4
    }))
    .unwrap();
    let mut command = external_reference_cli(&directory);
    command.env("TIXOLOGY_LEASE_TOKEN", "  current-token\n");
    let output = exchange_with(
        command,
        &["reference", "attach", "task-1", "--revision", "4", "-"],
        &serde_json::to_vec(&reference).unwrap(),
        "POST /projects/sample/nodes/task-1/external-references HTTP/1.1",
        &payload,
        OK,
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn public_key_needs_no_server() {
    let output = cli().arg("pubkey").output().unwrap();
    assert!(output.status.success());
    assert_eq!(String::from_utf8(output.stdout).unwrap().trim(), PUBKEY);
}

#[test]
fn mirror_commands_sign_project_requests() {
    let status = exchange(
        &["mirror", "status", "/"],
        b"",
        "POST /projects/sample/imports/rdf-mirror/status HTTP/1.1",
        br#"{"scope":"/"}"#,
        OK,
    );
    assert!(
        status.status.success(),
        "{}",
        String::from_utf8_lossy(&status.stderr)
    );
    assert_eq!(status.stdout, b"{\"ok\":true}\n");

    let generation = "7".repeat(64);
    let retry = exchange(
        &["mirror", "retry", "/spec/repository/", &generation],
        b"",
        "POST /projects/sample/imports/rdf-mirror/retry HTTP/1.1",
        format!(r#"{{"generation":"{generation}","scope":"/spec/repository/"}}"#).as_bytes(),
        OK,
    );
    assert!(
        retry.status.success(),
        "{}",
        String::from_utf8_lossy(&retry.stderr)
    );
    assert_eq!(retry.stdout, b"{\"ok\":true}\n");
}

#[test]
fn request_signs_exact_payload_and_query() {
    let body = b"{ \"x\" :1 }\n";
    let output = exchange(
        &[
            "request",
            "post",
            "/nodes?after=%2Ftask%2Fa%2F",
            "--json",
            "-",
        ],
        body,
        "POST /projects/sample/nodes?after=%2Ftask%2Fa%2F HTTP/1.1",
        body,
        OK,
    );
    assert!(output.status.success());
    assert_eq!(output.stdout, b"{\"ok\":true}\n");
    assert!(output.stderr.is_empty());
}

#[test]
fn task_and_node_commands_target_the_api() {
    for (args, input, request, payload) in [
        (
            &["bootstrap"][..],
            &b""[..],
            "POST /projects/sample/bootstrap HTTP/1.1",
            format!(r#"{{"recipient":"{PUBKEY}"}}"#),
        ),
        (
            &["read", "doc"],
            b"",
            "GET /projects/sample/nodes/doc HTTP/1.1",
            String::new(),
        ),
        (
            &["delegate", "-"],
            b"{}\n",
            "POST /projects/sample/grants HTTP/1.1",
            "{}\n".into(),
        ),
        (
            &["handoff", "-"],
            b"{}\n",
            "POST /projects/sample/tasks/handoff HTTP/1.1",
            "{}\n".into(),
        ),
        (
            &["ready", "--after", "/task/a/"],
            b"",
            "GET /projects/sample/tasks/ready?after=/task/a/ HTTP/1.1",
            String::new(),
        ),
        (
            &["claim-next", "--lease-seconds", "20"],
            b"",
            "POST /projects/sample/tasks/claim-next HTTP/1.1",
            r#"{"lease_seconds":20}"#.into(),
        ),
        (
            &["claim", "doc"],
            b"",
            "POST /projects/sample/tasks/doc/claim HTTP/1.1",
            r#"{"lease_seconds":60}"#.into(),
        ),
        (
            &[
                "heartbeat",
                "doc",
                "--token-file",
                "-",
                "--lease-seconds",
                "25",
            ],
            b"token-example\n",
            "POST /projects/sample/tasks/doc/heartbeat HTTP/1.1",
            r#"{"lease_seconds":25,"token":"token-example"}"#.into(),
        ),
        (
            &["complete", "doc", "--token-file", "-"],
            b"token-example\n",
            "POST /projects/sample/tasks/doc/complete HTTP/1.1",
            r#"{"token":"token-example"}"#.into(),
        ),
        (
            &["reassign", "doc", PUBKEY],
            b"",
            "POST /projects/sample/tasks/doc/reassign HTTP/1.1",
            format!(r#"{{"assignee":"{PUBKEY}"}}"#),
        ),
    ] {
        let output = exchange(args, input, request, payload.as_bytes(), OK);
        assert!(output.status.success(), "{args:?}: {output:?}");
        assert!(output.stderr.is_empty());
    }
}

#[test]
fn http_error_has_no_stdout_and_a_distinct_exit_code() {
    let output = exchange(
        &["read", "doc"],
        b"",
        "GET /projects/sample/nodes/doc HTTP/1.1",
        b"",
        "HTTP/1.1 409 Conflict\r\nConnection: close\r\nContent-Length: 20\r\n\r\n{\"error\":\"conflict\"}",
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("HTTP 409"));
    assert!(error.contains(r#"{"error":"conflict"}"#));
}

#[test]
fn route_cannot_escape_the_configured_project() {
    let output = cli()
        .args([
            "--origin",
            "http://127.0.0.1:9",
            "--project",
            "sample",
            "request",
            "GET",
            "/../other/nodes",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8(output.stderr).unwrap().contains("route"));
}

fn local_cli() -> Command {
    let mut command = cli();
    command
        .env("TIXOLOGY_ORIGIN", "http://127.0.0.1:1")
        .env("TIXOLOGY_PROJECT", "sample");
    command
}

fn assert_input_error(output: Output, message: &str) {
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8(output.stderr).unwrap().contains(message));
}

#[test]
fn invalid_signing_key_is_a_local_input_error() {
    let output = local_cli()
        .env("TIXOLOGY_SECRET_KEY", "invalid-private-input")
        .args(["read", "doc"])
        .output()
        .unwrap();
    assert!(!String::from_utf8_lossy(&output.stderr).contains("invalid-private-input"));
    assert_input_error(output, "invalid Nostr secret key");
}

#[test]
fn authority_commands_reject_invalid_public_keys_locally() {
    for key in ["wrong", &PUBKEY.to_uppercase(), &"f".repeat(64)] {
        for args in [vec!["bootstrap", key], vec!["reassign", "review", key]] {
            let output = local_cli().args(args).output().unwrap();
            assert_input_error(output, "public key");
        }
    }
}

#[test]
fn public_origins_require_encrypted_transport() {
    for origin in [
        "http://192.0.2.1",
        "http://public.example",
        "http://local.test",
    ] {
        let output = local_cli()
            .env("TIXOLOGY_ORIGIN", origin)
            .env("ALL_PROXY", "http://127.0.0.1:1")
            .args(["read", "doc"])
            .output()
            .unwrap();
        assert_input_error(output, "HTTPS");
    }
}

#[test]
fn loopback_ignores_proxy_environment() {
    let mut command = cli();
    command.env("ALL_PROXY", "http://127.0.0.1:1");
    let output = exchange_with(
        command,
        &["read", "doc"],
        b"",
        "GET /projects/sample/nodes/doc HTTP/1.1",
        b"",
        OK,
    );
    assert!(output.status.success(), "{output:?}");
}

#[test]
fn transport_failure_reports_an_indeterminate_outcome() {
    let output = exchange(
        &["claim", "review"],
        b"",
        "POST /projects/sample/tasks/review/claim HTTP/1.1",
        br#"{"lease_seconds":60}"#,
        "",
    );
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("unknown")
    );
}

#[test]
fn successful_status_with_incomplete_body_is_indeterminate() {
    let output = exchange(
        &["read", "doc"],
        b"",
        "GET /projects/sample/nodes/doc HTTP/1.1",
        b"",
        "HTTP/1.1 200 OK
Connection: close
Content-Length: 10

{}",
    );
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert!(output.stdout.is_empty());
}

#[test]
fn failed_status_with_incomplete_body_still_reports_http_status() {
    let output = exchange(
        &["read", "doc"],
        b"",
        "GET /projects/sample/nodes/doc HTTP/1.1",
        b"",
        "HTTP/1.1 403 Forbidden
Connection: close
Content-Length: 10

{}",
    );
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("HTTP 403")
    );
}

#[test]
fn redirect_is_reported_without_following_it() {
    let output = exchange(
        &["read", "doc"],
        b"",
        "GET /projects/sample/nodes/doc HTTP/1.1",
        b"",
        "HTTP/1.1 307 Temporary Redirect
Location: http://127.0.0.1:1/other
Connection: close
Content-Length: 0

",
    );
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("HTTP 307")
    );
}

#[test]
fn lease_seconds_must_be_within_server_bounds() {
    for seconds in ["0", "3601"] {
        let output = local_cli()
            .args(["claim-next", "--lease-seconds", seconds])
            .output()
            .unwrap();
        assert_input_error(output, "--lease-seconds");
    }
}

#[test]
fn ready_cursor_must_be_a_canonical_task_path() {
    for path in [
        "/spec/a/",
        "/task/A/",
        "/task/a//",
        "/task/a",
        "/task/a/?x=y",
    ] {
        let output = local_cli()
            .args(["ready", "--after", path])
            .output()
            .unwrap();
        assert_input_error(output, "canonical /task/");
    }
}

#[test]
fn exact_body_limit_is_accepted() {
    let mut body = b"{}".to_vec();
    body.resize(64 * 1024, b' ');
    let output = exchange(
        &["handoff", "-"],
        &body,
        "POST /projects/sample/tasks/handoff HTTP/1.1",
        &body,
        OK,
    );
    assert!(output.status.success(), "{output:?}");
}

#[test]
fn oversized_body_is_rejected_before_submission() {
    // A temporary file avoids blocking on a pipe if the command never reads its input.
    let path = std::env::temp_dir().join(format!("tixology-cli-input-{}", std::process::id()));
    let mut body = b"{}".to_vec();
    body.resize(64 * 1024 + 1, b' ');
    fs::write(&path, body).unwrap();
    let output = local_cli().arg("handoff").arg(&path).output().unwrap();
    fs::remove_file(path).unwrap();
    assert_input_error(output, "input exceeds 64 KiB");
}

#[test]
fn export_streams_large_results_to_stdout() {
    let input = br#"{"mode":"forest"}"#;
    let body = "x".repeat(11 * 1024 * 1024);
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/turtle\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let output = exchange(
        &["export", "turtle", "-"],
        input,
        "POST /projects/sample/exports/turtle HTTP/1.1",
        input,
        &response,
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout.len(), body.len() + 1);
}

fn watch_exchange(
    mut command: Command,
    auth: &WireAuth,
    close_code: Option<tungstenite::protocol::frame::coding::CloseCode>,
) -> Output {
    use tungstenite::{
        Message, accept_hdr,
        handshake::server::{Request, Response},
        protocol::CloseFrame,
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let mut child = command
        .env("TIXOLOGY_ORIGIN", &origin)
        .env("TIXOLOGY_PROJECT", "sample")
        .args([
            "watch",
            "--branch",
            "/task/review/",
            "--status",
            "completed",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let (seen, wait) = std::sync::mpsc::channel();
    const PATH: &str = "/projects/sample/watch?branch=/task/review/&status=completed";
    const EVENT: &str = r#"{"id":"review","path":"/task/review/","status":"completed"}"#;
    thread::scope(|scope| {
        let worker = scope.spawn(move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            let stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            std::time::Instant::now() < deadline,
                            "CLI made no WebSocket request"
                        );
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => panic!("{error}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut socket = accept_hdr(stream, |req: &Request, res: Response| {
                assert_eq!(req.uri().to_string(), PATH);
                auth.check(
                    req.headers()["authorization"].to_str().unwrap(),
                    req.headers()
                        .get("dpop")
                        .map(|proof| proof.to_str().unwrap()),
                    &format!("{origin}{PATH}"),
                    "GET",
                    &[],
                );
                Ok(res)
            })
            .unwrap();
            socket
                .send(Message::Text(format!("\n {EVENT}\n ").into()))
                .unwrap();
            wait.recv_timeout(Duration::from_secs(3))
                .expect("CLI did not flush its event while connected");
            socket
                .close(close_code.map(|code| CloseFrame {
                    code,
                    reason: "".into(),
                }))
                .unwrap();
            socket.flush().unwrap();
        });
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&line).unwrap(),
            serde_json::from_str::<serde_json::Value>(EVENT).unwrap()
        );
        assert_eq!(line.matches('\n').count(), 1);
        seen.send(()).unwrap();
        worker.join().unwrap();
    });
    child.wait_with_output().unwrap()
}

#[test]
fn watch_signs_the_http_upgrade_and_flushes_each_event_before_close() {
    let output = watch_exchange(cli(), &WireAuth::Nostr, None);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn watch_surfaces_an_unresolved_restart_within_the_recovery_budget() {
    let started = std::time::Instant::now();
    let output = watch_exchange(
        cli(),
        &WireAuth::Nostr,
        Some(tungstenite::protocol::frame::coding::CloseCode::Away),
    );
    assert_eq!(output.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&output.stderr).contains("request outcome unknown"));
    assert!(started.elapsed() < Duration::from_secs(17));
}

#[test]
fn watch_recovers_from_a_stalled_upgrade_and_an_abrupt_disconnect() {
    use std::time::Instant;
    use tungstenite::{Message, accept};

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let child = cli()
        .env(
            "TIXOLOGY_ORIGIN",
            format!("http://{}", listener.local_addr().unwrap()),
        )
        .env("TIXOLOGY_PROJECT", "sample")
        .args(["watch", "--task", "review"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let next = || {
        let stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "expected another upgrade");
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("{error}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream
    };

    // Keep the first TCP connection open without ever answering its
    // upgrade. The client's attempt deadline must permit another upgrade.
    let stalled = next();
    drop(accept(next()).unwrap());
    drop(stalled);
    let mut recovered = accept(next()).unwrap();
    recovered
        .send(Message::Text(r#"{"status":"ready"}"#.into()))
        .unwrap();
    recovered.close(None).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert_eq!(output.stdout, b"{\"status\":\"ready\"}\n");
}

#[test]
fn status_refresh_sends_a_signed_get() {
    let output = exchange(
        &["status", "review"],
        b"",
        "GET /projects/sample/tasks/review/status HTTP/1.1",
        b"",
        OK,
    );
    assert!(output.status.success());
}

#[test]
fn jwt_principal_can_be_derived_without_credentials() {
    let mut command = cli();
    command.env_remove("TIXOLOGY_SECRET_KEY");
    let output = command
        .args([
            "jwt-principal",
            "https://issuer.example",
            "agent@example.com",
            "sample",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let principal = String::from_utf8(output.stdout).unwrap();
    assert_eq!(
        principal.trim(),
        tixology_identity::jwt_principal(ISSUER, "agent@example.com", "sample")
    );
}

#[test]
fn jwt_and_nostr_credentials_are_mutually_exclusive() {
    let output = local_cli()
        .env("TIXOLOGY_ACCESS_TOKEN", "very.sensitive.token")
        .args(["read", "doc"])
        .output()
        .unwrap();
    assert!(!String::from_utf8_lossy(&output.stderr).contains("very.sensitive.token"));
    assert_input_error(output, "choose either");
}

enum WireAuth {
    Nostr,
    Jwt {
        token: String,
        config: tixology_identity::JwtConfig,
        proof_key: Option<String>,
        event_ids: Mutex<Vec<String>>,
    },
}

impl WireAuth {
    fn jwt(bound: bool) -> Self {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
        use p256::ecdsa::{Signature, SigningKey, signature::Signer};
        use serde_json::{Value, json};
        use sha2::{Digest, Sha256};

        let key =
            |scalar: u8| SigningKey::from_slice(&[vec![0; 31], vec![scalar]].concat()).unwrap();
        let jwk = |key: &SigningKey| {
            let point = key.verifying_key().to_encoded_point(false);
            json!({"crv":"P-256","kty":"EC","x":B64.encode(point.x().unwrap()),"y":B64.encode(point.y().unwrap())})
        };
        let issuer_key = key(1);
        let mut issuer_jwk = jwk(&issuer_key);
        issuer_jwk["kid"] = json!("fixture");
        let config = tixology_identity::JwtConfig::from_json(
            &json!({"issuer":ISSUER,"audience":AUDIENCE,"jwks":{"keys":[issuer_jwk]}}).to_string(),
        )
        .unwrap();
        let now = now();
        let mut claims = json!({"iss":ISSUER,"aud":AUDIENCE,"sub":"cli","iat":now,"exp":now + 60});
        let proof_key = bound.then(|| {
            let thumbprint = B64.encode(Sha256::digest(jwk(&key(2)).to_string()));
            claims["cnf"] = json!({"jkt":thumbprint});
            format!("{:064x}", 2)
        });
        let header: Value = json!({"typ":"at+jwt","alg":"ES256","kid":"fixture"});
        let signed = format!(
            "{}.{}",
            B64.encode(header.to_string()),
            B64.encode(claims.to_string())
        );
        let signature: Signature = issuer_key.sign(signed.as_bytes());
        let token = format!("{signed}.{}", B64.encode(signature.to_bytes()));
        Self::Jwt {
            config,
            token,
            proof_key,
            event_ids: Mutex::new(Vec::new()),
        }
    }

    fn cli(&self) -> Command {
        let mut command = cli();
        if let Self::Jwt {
            token, proof_key, ..
        } = self
        {
            command
                .env_remove("TIXOLOGY_SECRET_KEY")
                .env("TIXOLOGY_ACCESS_TOKEN", token);
            if let Some(key) = proof_key {
                command.env("TIXOLOGY_DPOP_SECRET_KEY", key);
            }
        }
        command
    }

    fn check(
        &self,
        authorization: &str,
        proof: Option<&str>,
        url: &str,
        method: &str,
        body: &[u8],
    ) {
        match self {
            Self::Nostr => {
                assert!(proof.is_none());
                let signed =
                    tixology_identity::verify(authorization, url, method, body, now()).unwrap();
                assert_eq!(signed.principal, PUBKEY);
            }
            Self::Jwt {
                config,
                token,
                proof_key,
                event_ids,
            } => {
                let scheme = if proof_key.is_some() {
                    "DPoP"
                } else {
                    "Bearer"
                };
                assert_eq!(authorization, format!("{scheme} {token}"));
                assert_eq!(proof.is_some(), proof_key.is_some());
                let signed = tixology_identity::verify_http(
                    authorization,
                    proof,
                    Some(config),
                    "sample",
                    url,
                    method,
                    body,
                    now(),
                    method == "GET",
                )
                .unwrap();
                assert_eq!(
                    signed.principal,
                    tixology_identity::jwt_principal(ISSUER, "cli", "sample")
                );
                event_ids.lock().unwrap().push(signed.event_id);
            }
        }
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

#[test]
fn jwt_bearer_authenticates_http_and_websocket_reads() {
    let auth = WireAuth::jwt(false);
    let echo_body = if let WireAuth::Jwt { token, .. } = &auth {
        format!("expired access token {token}")
    } else {
        unreachable!()
    };
    let response = format!(
        "HTTP/1.1 401 Unauthorized\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{echo_body}",
        echo_body.len()
    );
    let output = exchange_with_auth(
        auth.cli(),
        &["read", "doc"],
        b"",
        "GET /projects/sample/nodes/doc HTTP/1.1",
        b"",
        &response,
        &auth,
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("expired access token [redacted]"));
    assert!(watch_exchange(auth.cli(), &auth, None).status.success());
}

#[test]
fn jwt_dpop_binds_exact_body_target_and_a_fresh_nonce_for_each_request() {
    let auth = WireAuth::jwt(true);
    let body = b"{ \"x\" :1 }\n";
    for _ in 0..2 {
        let output = exchange_with_auth(
            auth.cli(),
            &["request", "post", "/nodes?q=%2F", "--json", "-"],
            body,
            "POST /projects/sample/nodes?q=%2F HTTP/1.1",
            body,
            OK,
            &auth,
        );
        assert!(output.status.success(), "{output:?}");
    }
    assert!(watch_exchange(auth.cli(), &auth, None).status.success());
    let WireAuth::Jwt { event_ids, .. } = auth else {
        unreachable!()
    };
    let mut event_ids = event_ids.into_inner().unwrap();
    event_ids.sort_unstable();
    event_ids.dedup();
    assert_eq!(
        event_ids.len(),
        3,
        "all three requests should have fresh proofs"
    );
}

#[test]
fn nostr_operator_can_bootstrap_and_reassign_with_a_jwt_principal() {
    let principal = tixology_identity::jwt_principal(ISSUER, "cli", "sample");
    for (args, route, field) in [
        (vec!["bootstrap", &principal], "/bootstrap", "recipient"),
        (
            vec!["reassign", "review", &principal],
            "/tasks/review/reassign",
            "assignee",
        ),
    ] {
        let body = format!(r#"{{"{field}":"{principal}"}}"#);
        let request = format!("POST /projects/sample{route} HTTP/1.1");
        let result = exchange(&args, b"", &request, body.as_bytes(), OK);
        assert!(result.status.success(), "{result:?}");
    }
}

#[test]
fn jwt_errors_are_local_and_do_not_print_credentials() {
    let mut command = local_cli();
    command.env_remove("TIXOLOGY_SECRET_KEY");
    let output = command
        .env("TIXOLOGY_DPOP_SECRET_KEY", "do-not-log-proof-secret")
        .args(["read", "doc"])
        .output()
        .unwrap();
    assert!(!String::from_utf8_lossy(&output.stderr).contains("do-not-log-proof-secret"));
    assert_input_error(output, "set TIXOLOGY_ACCESS_TOKEN");

    let output = command
        .env("TIXOLOGY_ACCESS_TOKEN", "secret.with space")
        .output()
        .unwrap();
    assert!(!String::from_utf8_lossy(&output.stderr).contains("secret.with space"));
    assert_input_error(output, "invalid TIXOLOGY_ACCESS_TOKEN");

    let WireAuth::Jwt { token, .. } = WireAuth::jwt(true) else {
        unreachable!()
    };
    let output = command
        .env("TIXOLOGY_ACCESS_TOKEN", token)
        .output()
        .unwrap();
    assert!(!String::from_utf8_lossy(&output.stderr).contains("do-not-log-proof-secret"));
    assert_input_error(output, "DPoP");

    let output = command
        .env("TIXOLOGY_ORIGIN", "http://public.example")
        .output()
        .unwrap();
    assert_input_error(output, "HTTPS");
}

#[test]
fn import_signs_source_text_and_destination() {
    let output = exchange(
        &["import", "turtle", "/spec/docs/", "handbook", "-"],
        b"<urn:s> <urn:p> <urn:o> .",
        "POST /projects/sample/imports HTTP/1.1",
        br#"{"content":"<urn:s> <urn:p> <urn:o> .","destination":"/spec/docs/","format":"turtle","source":"handbook"}"#,
        OK,
    );
    assert!(output.status.success());
}

#[test]
fn authority_epoch_signs_the_deployment_route_and_exact_body() {
    let output = exchange(
        &[
            "authority",
            "epoch",
            "initial",
            PUBKEY,
            "--expires-at",
            "1920000000",
        ],
        b"",
        "POST /v1/deployment/epochs HTTP/1.1",
        format!(r#"{{"expires_at":1920000000,"id":"initial","recipient":"{PUBKEY}"}}"#).as_bytes(),
        OK,
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn authority_grant_uses_the_deployment_route_and_preserves_document_bytes() {
    let body = format!(r#"{{ "id":"design", "parent_id":"initial", "recipient":"{PUBKEY}" }}"#);
    let output = exchange(
        &["authority", "grant", "-"],
        body.as_bytes(),
        "POST /v1/deployment/grants HTTP/1.1",
        body.as_bytes(),
        OK,
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn authority_revoke_signs_an_empty_request_to_the_key_route() {
    let output = exchange(
        &["authority", "revoke", PUBKEY],
        b"",
        &format!("POST /v1/deployment/keys/{PUBKEY}/revoke HTTP/1.1"),
        b"",
        OK,
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn authority_revoke_accepts_a_jwt_principal_as_the_target() {
    let principal = format!("jwt:{}", "b".repeat(64));
    let output = exchange(
        &["authority", "revoke", &principal],
        b"",
        &format!("POST /v1/deployment/keys/{principal}/revoke HTTP/1.1"),
        b"",
        OK,
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn agent_proposal_commands_use_authenticated_scoped_routes() {
    let body = br#"{"kind":"follow_up","parent_id":"root","expected_version":1,"id":"child","title":"Test follow-up"}"#;
    let response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
    let submitted = exchange(
        &["suggest", "-"],
        body,
        "POST /projects/sample/proposals HTTP/1.1",
        body,
        response,
    );
    assert!(submitted.status.success());
    for (args, route) in [
        (
            vec!["approve", "p1"],
            "POST /projects/sample/proposals/p1/approve HTTP/1.1",
        ),
        (
            vec!["reject", "p1"],
            "POST /projects/sample/proposals/p1/reject HTTP/1.1",
        ),
        (
            vec!["approvals", "show", "p1"],
            "GET /projects/sample/proposals/p1 HTTP/1.1",
        ),
    ] {
        let result = exchange(&args, b"", route, b"", response);
        assert!(result.status.success());
    }
}

#[test]
fn one_shot_next_task_exits_cleanly_on_empty_queue() {
    let result = exchange(
        &["next-task"],
        b"",
        "POST /projects/sample/tasks/claim-next HTTP/1.1",
        br#"{"lease_seconds":60}"#,
        "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nnull",
    );
    assert!(result.status.success());
    assert_eq!(result.stdout, b"null\n");
}

#[test]
fn wait_leaves_a_claim_unresolved_after_an_ambiguous_server_failure() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut child = cli()
        .env(
            "TIXOLOGY_ORIGIN",
            format!("http://{}", listener.local_addr().unwrap()),
        )
        .env("TIXOLOGY_PROJECT", "sample")
        .args(["next-task", "--wait"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        const RESPONSE: &str =
            "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
        let deadline = std::time::Instant::now() + Duration::from_secs(6);
        let mut stream = loop {
            match listener.accept() {
                Ok((s, _)) => break s,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(
                        child.try_wait().unwrap().is_none(),
                        "worker exited before its first claim"
                    );
                    assert!(std::time::Instant::now() < deadline);
                    thread::sleep(Duration::from_millis(20));
                }
                Err(e) => panic!("{e}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut reader = BufReader::new(&mut stream);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert_eq!(
            line.trim_end(),
            "POST /projects/sample/tasks/claim-next HTTP/1.1"
        );
        let mut length = 0;
        loop {
            line.clear();
            assert!(reader.read_line(&mut line).unwrap() > 0);
            if line == "\r\n" {
                break;
            }
            if let Some((key, value)) = line.split_once(':')
                && key.eq_ignore_ascii_case("content-length")
            {
                length = value.trim().parse().unwrap();
            }
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        stream.write_all(RESPONSE.as_bytes()).unwrap();
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while child.try_wait().unwrap().is_none() {
        if listener.accept().is_ok() || std::time::Instant::now() >= deadline {
            child.kill().unwrap();
            panic!("an ambiguous claim was replayed or the caller did not stop");
        }
        thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("HTTP 503"));
}

#[test]
fn spiffe_principal_is_local_project_scoped_and_validated() {
    let derive = |id, project| {
        cli()
            .env_remove("TIXOLOGY_SECRET_KEY")
            .args(["spiffe-principal", id, project])
            .output()
            .unwrap()
    };
    let alpha = derive("spiffe://example.org/worker/17", "alpha");
    assert!(alpha.status.success(), "{alpha:?}");
    let text = std::str::from_utf8(&alpha.stdout).unwrap().trim();
    assert!(text.starts_with("spiffe:") && text.len() == 71);
    assert_ne!(
        alpha.stdout,
        derive("spiffe://example.org/worker/17", "beta").stdout
    );
    assert!(
        !derive("spiffe://example.org/../17", "alpha")
            .status
            .success()
    );
}

#[test]
fn named_workload_profile_fails_closed_before_fetching_for_a_different_api() {
    let dir = std::env::temp_dir().join(format!("tix-fed-profile-{}", std::process::id()));
    let profiles = dir.join("tixology/profiles");
    std::fs::create_dir_all(&profiles).unwrap();
    std::fs::write(profiles.join("runner.json"), br#"{"kind":"jwt-svid","origin":"https://tix.example","server_profile":"workloads","audience":"tix-workers","spiffe_id":"spiffe://example.org/worker/17"}"#).unwrap();
    let result = cli()
        .env_remove("TIXOLOGY_SECRET_KEY")
        .env("XDG_CONFIG_HOME", &dir)
        .args([
            "--profile",
            "runner",
            "--origin",
            "http://127.0.0.1:9876",
            "--project",
            "alpha",
            "read",
            "doc",
        ])
        .output()
        .unwrap();
    std::fs::remove_dir_all(dir).unwrap();
    assert_input_error(result, "credential profile origin");
}

#[test]
fn login_requires_an_explicit_oidc_profile() {
    let output = cli().args(["login"]).output().unwrap();
    assert_input_error(output, "login requires a named OIDC profile");
}

#[test]
fn x509_profile_requires_tls_before_opening_workload_socket() {
    let dir = std::env::temp_dir().join(format!("tix-x509-{}", std::process::id()));
    let profiles = dir.join("tixology/profiles");
    std::fs::create_dir_all(&profiles).unwrap();
    std::fs::write(profiles.join("xworker.json"),br#"{"kind":"x509-svid","origin":"http://127.0.0.1:9876","spiffe_id":"spiffe://example.org/agents/w17"}"#).unwrap();
    let result = cli()
        .env_remove("TIXOLOGY_SECRET_KEY")
        .env("XDG_CONFIG_HOME", &dir)
        .args([
            "--profile",
            "xworker",
            "--origin",
            "http://127.0.0.1:9876",
            "--project",
            "alpha",
            "claim-next",
        ])
        .output()
        .unwrap();
    std::fs::remove_dir_all(dir).unwrap();
    assert_input_error(result, "X.509-SVID requires HTTPS");
}

#[test]
fn workflow_status_requests_scoped_server_readback() {
    let output = exchange(
        &["workflow", "status", "managed"],
        b"",
        "GET /projects/sample/tasks/managed/workflow HTTP/1.1",
        b"",
        OK,
    );
    assert!(output.status.success());
    assert_eq!(output.stdout, b"{\"ok\":true}\n");
}

const ACCEPT_POST: &str = "POST /projects/sample/tasks/managed/accept HTTP/1.1";

#[test]
fn workflow_accept_without_new_flags_preserves_legacy_body_bytes() {
    for with_issuer in [false, true] {
        let mut args = vec![
            "workflow",
            "accept",
            "managed",
            "--digest",
            ACTIVATION_DIGEST,
        ];
        let issuer = if with_issuer {
            args.extend(["--enrollment-issuer", PUBKEY]);
            format!(r#","enrollment_issuer":"{PUBKEY}""#)
        } else {
            String::new()
        };
        let body = format!(r#"{{"workflow_digest":"{ACTIVATION_DIGEST}"{issuer}}}"#);
        let output = exchange(&args, b"", ACCEPT_POST, body.as_bytes(), OK);
        assert!(output.status.success(), "{output:?}");
    }
}

#[cfg(feature = "workflow-role-preview")]
const PHASE_CHILD_DIGEST: &str = "cae5404122cbd5068d9b217a0d1261594109dfeb644721d2029f8211cf94e984";

#[test]
fn workflow_accept_exposes_phase_child_flags_only_in_preview() {
    let output = cli()
        .args(["workflow", "accept", "--help"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let help = String::from_utf8(output.stdout).unwrap();
    for flag in [
        "--github-repository",
        "--github-repository-id",
        "--target-ref",
        "--owning-phase",
    ] {
        assert_eq!(
            help.contains(flag),
            cfg!(feature = "workflow-role-preview"),
            "{flag}"
        );
    }
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn workflow_accept_signs_exact_preview_target_and_optional_owner() {
    for phase in [None, Some("release-phase")] {
        let mut args = vec![
            "workflow",
            "accept",
            "managed",
            "--digest",
            PHASE_CHILD_DIGEST,
            "--enrollment-issuer",
            PUBKEY,
            "--github-repository",
            "example/project",
            "--github-repository-id",
            "9007199254740993",
            "--target-ref",
            "refs/heads/topic/final",
        ];
        let opener = match phase {
            Some(phase) => {
                args.extend(["--owning-phase", phase]);
                format!(r#","owning_phase_id":"{phase}""#)
            }
            None => String::new(),
        };
        let body = format!(
            concat!(
                r#"{{"workflow_digest":"{}","enrollment_issuer":"{}","integration_target":{{"#,
                r#""provider":"github","host":"github.com","owner":"example","repository":"project","#,
                r#""repository_id":"9007199254740993","ref":"refs/heads/topic/final"}}{}}}"#,
            ),
            PHASE_CHILD_DIGEST, PUBKEY, opener
        );
        let receipt = match phase {
            Some(phase) => serde_json::json!({"workflow":{"owning_phase":{
                "id":phase,"path":"/release-phase/","accepted_at":1,"accepted_by":PUBKEY,
            }}}),
            None => serde_json::json!({"workflow":{"digest":PHASE_CHILD_DIGEST}}),
        };
        let response_body = receipt.to_string();
        let response = format!(
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{response_body}",
            response_body.len()
        );
        let mut command = cli();
        command.env_remove("PATH");
        let output = exchange_with(command, &args, b"", ACCEPT_POST, body.as_bytes(), &response);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
            receipt
        );
    }
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn workflow_accept_rejects_mixed_partial_or_invalid_target_before_signing() {
    let complete = [
        "workflow",
        "accept",
        "managed",
        "--digest",
        PHASE_CHILD_DIGEST,
        "--enrollment-issuer",
        PUBKEY,
        "--github-repository",
        "example/project",
        "--github-repository-id",
        "9007199254740993",
        "--target-ref",
        "refs/heads/topic/final",
        "--owning-phase",
        "release-phase",
    ];
    for (flag, value, error) in [
        (
            "--digest",
            Some(ACTIVATION_DIGEST),
            "exact preview.11 workflow digest",
        ),
        ("--target-ref", None, "requires --github-repository"),
        ("--enrollment-issuer", None, "requires --enrollment-issuer"),
        (
            "--github-repository",
            Some("https://github.com/example/project"),
            "invalid immutable GitHub integration target",
        ),
        (
            "--github-repository-id",
            Some("09007199254740993"),
            "canonical positive decimal GitHub ID",
        ),
        (
            "--target-ref",
            Some("refs/tags/v1"),
            "invalid immutable GitHub integration target",
        ),
        (
            "--github-repository",
            Some("Example/Project"),
            "invalid immutable GitHub integration target",
        ),
        (
            "--github-repository",
            Some("example/ProJect"),
            "invalid immutable GitHub integration target",
        ),
        (
            "--github-repository",
            Some("-example/project"),
            "invalid immutable GitHub integration target",
        ),
        (
            "--github-repository",
            Some("example-/project"),
            "invalid immutable GitHub integration target",
        ),
        (
            "--github-repository",
            Some("owner_name/project"),
            "invalid immutable GitHub integration target",
        ),
        (
            "--target-ref",
            Some("refs/heads/topic+final"),
            "invalid immutable GitHub integration target",
        ),
        ("--owning-phase", Some("../invalid"), "id must contain"),
    ] {
        let mut args = complete.to_vec();
        let index = args.iter().position(|arg| *arg == flag).unwrap();
        let joined;
        if let Some(value) = value {
            if value.starts_with('-') {
                joined = format!("{flag}={value}");
                args.splice(index..index + 2, [joined.as_str()]);
            } else {
                args[index + 1] = value;
            }
        } else {
            args.drain(index..index + 2);
        }
        let output = cli()
            .env("TIXOLOGY_ORIGIN", "http://127.0.0.1:9")
            .env("TIXOLOGY_PROJECT", "sample")
            .env("TIXOLOGY_RECOVERY_BUDGET_MS", "0")
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{flag}: {output:?}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains(error), "{flag}: {stderr}");
    }
}

const ACTIVATION_WORKFLOW: &str = "https://tixology.dev/workflows/predetermined-tree";
const ACTIVATION_DIGEST: &str = "a23e82757619c128e391360eac49c0105d5c7f0a9de81d1e2aafba3b420bba4c";
const ACTIVATIONS_POST: &str = "POST /projects/sample/workflow/activations HTTP/1.1";

#[test]
fn workflow_activation_commands_sign_exact_requests() {
    let workflow = ACTIVATION_WORKFLOW;
    let digest = ACTIVATION_DIGEST;
    for (args, route, body, reply) in [
        (
            &["workflow", "activations"][..],
            "GET /projects/sample/workflow/activations HTTP/1.1",
            String::new(),
            "[]".to_owned(),
        ),
        (
            &[
                "workflow",
                "activate",
                workflow,
                "--digest",
                digest,
                "--expected-generation",
                "0",
                "--operation-key",
                "enable",
            ],
            ACTIVATIONS_POST,
            format!(
                r#"{{"workflow":"{workflow}","digest":"{digest}","expected_generation":0,"idempotency_key":"enable"}}"#
            ),
            format!(
                r#"{{"workflow":"{workflow}","digest":"{digest}","generation":1,"actor":"{PUBKEY}","recorded_at":1,"event_id":"{digest}"}}"#
            ),
        ),
        (
            &[
                "workflow",
                "deactivate",
                workflow,
                "--expected-generation",
                "1",
                "--operation-key",
                "disable",
            ],
            ACTIVATIONS_POST,
            format!(
                r#"{{"workflow":"{workflow}","digest":null,"expected_generation":1,"idempotency_key":"disable"}}"#
            ),
            format!(
                r#"{{"workflow":"{workflow}","digest":null,"generation":2,"actor":"{PUBKEY}","recorded_at":2,"event_id":"{digest}"}}"#
            ),
        ),
        (
            &["workflow", "accept", "managed", "--digest", digest],
            "POST /projects/sample/tasks/managed/accept HTTP/1.1",
            format!(r#"{{"workflow_digest":"{digest}"}}"#),
            format!(r#"{{"workflow":{{"digest":"{digest}"}}}}"#),
        ),
        (
            &[
                "workflow",
                "accept",
                "managed",
                "--digest",
                digest,
                "--enrollment-issuer",
                PUBKEY,
            ],
            "POST /projects/sample/tasks/managed/accept HTTP/1.1",
            format!(r#"{{"workflow_digest":"{digest}","enrollment_issuer":"{PUBKEY}"}}"#),
            format!(r#"{{"workflow":{{"digest":"{digest}","enrollment_issuer":"{PUBKEY}"}}}}"#),
        ),
    ] {
        let response = format!(
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{reply}",
            reply.len()
        );
        let output = exchange(args, b"", route, body.as_bytes(), &response);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
            serde_json::from_str::<serde_json::Value>(&reply).unwrap(),
        );
    }
}

#[test]
fn workflow_activation_lost_reply_requires_explicit_replay() {
    let workflow = ACTIVATION_WORKFLOW;
    let digest = ACTIVATION_DIGEST;
    let args = [
        "workflow",
        "activate",
        workflow,
        "--digest",
        digest,
        "--expected-generation",
        "0",
        "--operation-key",
        "enable",
    ];
    let body = format!(
        r#"{{"workflow":"{workflow}","digest":"{digest}","expected_generation":0,"idempotency_key":"enable"}}"#
    );
    let auth = WireAuth::jwt(true);
    let output = exchange_with_auth(
        auth.cli(),
        &args,
        b"",
        ACTIVATIONS_POST,
        body.as_bytes(),
        "",
        &auth,
    );
    assert_eq!(output.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&output.stderr).contains("request outcome unknown"));

    let output = exchange_with_auth(
        auth.cli(),
        &args,
        b"",
        ACTIVATIONS_POST,
        body.as_bytes(),
        OK,
        &auth,
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let WireAuth::Jwt { event_ids, .. } = auth else {
        unreachable!()
    };
    let event_ids = event_ids.into_inner().unwrap();
    assert_eq!(event_ids.len(), 2);
    assert_ne!(event_ids[0], event_ids[1]);
}

const MIGRATION_POST: &str = "POST /projects/sample/tasks/ticket/workflow/migrate HTTP/1.1";
const MIGRATION_TARGET: &str = "b23e82757619c128e391360eac49c0105d5c7f0a9de81d1e2aafba3b420bba4c";
const MIGRATION_ARGS: [&str; 17] = [
    "workflow",
    "migrate",
    "ticket",
    "--from-digest",
    ACTIVATION_DIGEST,
    "--to-digest",
    MIGRATION_TARGET,
    "--work-revision",
    "7",
    "--state",
    "urn:workflow:initial",
    "--migration-generation",
    "0",
    "--activation-generation",
    "3",
    "--operation-key",
    "relabel",
];

fn migration_body() -> String {
    format!(
        concat!(
            r#"{{"expected_workflow_digest":"{}","expected_work_revision":7,"#,
            r#""expected_state":"urn:workflow:initial","expected_migration_generation":0,"#,
            r#""expected_activation_generation":3,"target_workflow_digest":"{}","#,
            r#""target_state":"urn:workflow:initial","idempotency_key":"relabel"}}"#,
        ),
        ACTIVATION_DIGEST, MIGRATION_TARGET,
    )
}

fn migration_receipt() -> String {
    format!(
        concat!(
            r#"{{"task_id":"ticket","workflow_id":"{}","old_digest":"{}","new_digest":"{}","#,
            r#""state":"urn:workflow:initial","work_revision":7,"activation_generation":3,"#,
            r#""generation":1,"actor":"{}","event_id":"{}","recorded_at":1}}"#,
        ),
        ACTIVATION_WORKFLOW,
        ACTIVATION_DIGEST,
        MIGRATION_TARGET,
        PUBKEY,
        "f".repeat(64),
    )
}

#[test]
fn workflow_migration_signs_exact_nostr_request_and_prints_receipt() {
    let receipt = migration_receipt();
    let response = format!(
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{receipt}",
        receipt.len()
    );
    let output = exchange(
        &MIGRATION_ARGS,
        b"",
        MIGRATION_POST,
        migration_body().as_bytes(),
        &response,
    );
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, format!("{receipt}\n").as_bytes());
}

#[test]
fn workflow_migration_surfaces_http_conflict() {
    let error = r#"{"error":"workflow pin or work revision is stale"}"#;
    let response = format!(
        "HTTP/1.1 409 Conflict\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{error}",
        error.len()
    );
    let output = exchange(
        &MIGRATION_ARGS,
        b"",
        MIGRATION_POST,
        migration_body().as_bytes(),
        &response,
    );
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("HTTP 409 Conflict"), "{stderr}");
    assert!(stderr.contains(error), "{stderr}");
}

#[test]
fn workflow_migration_lost_reply_requires_explicit_dpop_replay() {
    let auth = WireAuth::jwt(true);
    let body = migration_body();
    let output = exchange_with_auth(
        auth.cli(),
        &MIGRATION_ARGS,
        b"",
        MIGRATION_POST,
        body.as_bytes(),
        "",
        &auth,
    );
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("request outcome unknown"));

    let receipt = migration_receipt();
    let response = format!(
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{receipt}",
        receipt.len()
    );
    let output = exchange_with_auth(
        auth.cli(),
        &MIGRATION_ARGS,
        b"",
        MIGRATION_POST,
        body.as_bytes(),
        &response,
        &auth,
    );
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, format!("{receipt}\n").as_bytes());

    let WireAuth::Jwt { event_ids, .. } = auth else {
        unreachable!()
    };
    let event_ids = event_ids.into_inner().unwrap();
    assert_eq!(event_ids.len(), 2);
    assert_ne!(event_ids[0], event_ids[1]);
}

const ADMISSION_POST: &str = "POST /projects/sample/workflow/packages HTTP/1.1";
const ADMISSION_SOURCE: &str = include_str!("../../workflow/packages/predetermined-tree.ttl");

fn admission_envelope(source: &str) -> String {
    format!(
        r#"{{"digest":"{ACTIVATION_DIGEST}","turtle":{}}}"#,
        serde_json::to_string(source).unwrap()
    )
}

#[test]
fn workflow_admission_signs_exact_file_and_stdin_requests() {
    let file = tempfile::NamedTempFile::new().unwrap();
    fs::write(file.path(), ADMISSION_SOURCE).unwrap();
    let boundary = format!(
        "{ADMISSION_SOURCE}{}",
        " ".repeat(65536 - admission_envelope(ADMISSION_SOURCE).len())
    );
    for (path, input, source) in [
        (file.path().to_str().unwrap(), "", ADMISSION_SOURCE),
        ("-", boundary.as_str(), boundary.as_str()),
    ] {
        let output = exchange(
            &["workflow", "packages", "admit", path],
            input.as_bytes(),
            ADMISSION_POST,
            admission_envelope(source).as_bytes(),
            OK,
        );
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout, b"{\"ok\":true}\n");
        assert!(output.stderr.is_empty(), "{output:?}");
    }
}

#[test]
fn workflow_admission_surfaces_http_errors_and_leaves_lost_reply_unresolved() {
    let args = ["workflow", "packages", "admit", "-"];
    let body = admission_envelope(ADMISSION_SOURCE);
    for (status, message) in [
        (
            "400 Bad Request",
            "workflow package contract is not approved",
        ),
        ("401 Unauthorized", "unauthorized"),
        ("403 Forbidden", "forbidden"),
        (
            "409 Conflict",
            "workflow package identity conflicts with an immutable package",
        ),
        ("413 Payload Too Large", "request body too large"),
    ] {
        let error = format!(r#"{{"error":"{message}"}}"#);
        let response = format!(
            "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{error}",
            error.len()
        );
        let output = exchange(
            &args,
            ADMISSION_SOURCE.as_bytes(),
            ADMISSION_POST,
            body.as_bytes(),
            &response,
        );
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains(&format!("HTTP {status}")), "{stderr}");
        assert!(stderr.contains(&error), "{stderr}");
    }

    let output = exchange(
        &args,
        ADMISSION_SOURCE.as_bytes(),
        ADMISSION_POST,
        body.as_bytes(),
        "",
    );
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("request outcome unknown"));
}

#[test]
fn workflow_admission_rejects_malformed_stdin_locally() {
    for (source, message) in [(&b"\xff"[..], "invalid utf-8"), (&b"@prefix"[..], "Turtle")] {
        let mut child = local_cli()
            .args(["workflow", "packages", "admit", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(source).unwrap();
        assert_input_error(child.wait_with_output().unwrap(), message);
    }
}

#[test]
fn turtle_import_resolves_external_base_before_sending_to_legacy_route() {
    let body = serde_json::json!({
        "format": "turtle",
        "destination": "/spec/repository/",
        "source": "sample",
        "content": "_:b0 <https://example.org/base/p> _:b1 .\n_:b1 <https://example.org/new/p> \"café\"@en-us .\n",
    });
    let temp = tempfile::tempdir().unwrap();
    let mut command = cli();
    command.env("TMPDIR", temp.path().join("missing"));
    let output = exchange_with(
        command,
        &[
            "import",
            "turtle",
            "/spec/repository/",
            "sample",
            "-",
            "--base",
            "https://example.org/base/",
        ],
        b"_:z <p> _:a .\n@base <../new/> .\n_:a <p> \"caf\\u00E9\"@EN-US .\n",
        "POST /projects/sample/imports HTTP/1.1",
        &serde_json::to_vec(&body).unwrap(),
        OK,
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn turtle_import_reports_relative_iri_without_a_base_before_sending() {
    let mut child = cli()
        .env("TIXOLOGY_ORIGIN", "http://127.0.0.1:1")
        .env("TIXOLOGY_PROJECT", "sample")
        .args(["import", "turtle", "/spec/repository/", "sample", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"<s> <p> <o> .\n")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    let diagnostic = String::from_utf8(output.stderr).unwrap();
    assert!(!output.status.success());
    assert!(diagnostic.contains("invalid Turtle"), "{diagnostic}");
    assert!(diagnostic.contains("line 1"), "{diagnostic}");
}

#[test]
fn turtle_import_rejects_non_utf8_comments_with_external_base() {
    let mut child = cli()
        .env("TIXOLOGY_ORIGIN", "http://127.0.0.1:1")
        .env("TIXOLOGY_PROJECT", "sample")
        .args([
            "import",
            "turtle",
            "/spec/repository/",
            "sample",
            "-",
            "--base",
            "https://example.org/base/",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"# invalid UTF-8: \xff\n<s> <p> <o> .\n")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert_input_error(output, "utf-8");
}

#[test]
fn workflow_phase_coverage_is_preview_only() {
    let output = cli()
        .args(["workflow", "phase-coverage", "--help"])
        .output()
        .unwrap();
    if cfg!(feature = "workflow-role-preview") {
        assert!(output.status.success(), "{output:?}");
        let help = String::from_utf8(output.stdout).unwrap();
        for command in ["designate", "scope", "attest", "receipt"] {
            assert!(help.contains(command));
        }
    } else {
        assert!(!output.status.success());
        assert!(
            String::from_utf8(output.stderr)
                .unwrap()
                .contains("unrecognized subcommand")
        );
    }
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn workflow_phase_coverage_signs_the_exact_scope_designation_attestation_and_receipt_requests() {
    const REVISION: &str = "1111111111111111111111111111111111111111";
    const INTEGRATION_EVENT: &str =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const CLOSEOUT_EVENT: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let manifest = tempfile::NamedTempFile::new().unwrap();
    let child = |task, attempt, work_revision| {
        format!(
            r#"{{"task_id":"{task}","attempt":{attempt},"work_revision":{work_revision},"integration_event_id":"{INTEGRATION_EVENT}","closeout_event_id":"{CLOSEOUT_EVENT}"}}"#
        )
    };
    let first = child("alpha", 2, 9);
    let second = child("beta", 1, 8);
    fs::write(manifest.path(), format!("[ {second}, {first} ]")).unwrap();
    let body = format!(
        r#"{{"phase_revision":"{REVISION}","phase_epoch":7,"grant_id":"reviewer","idempotency_key":"coverage-key","children":[{first},{second}]}}"#
    );

    let requests = [
        (
            vec![
                "workflow",
                "phase-coverage",
                "designate",
                "phase-one",
                "--grant",
                "reviewer",
            ],
            "POST /projects/sample/phases/phase-one/coverage-authority HTTP/1.1",
            r#"{"grant_id":"reviewer"}"#,
            serde_json::json!({"phase":"phase-one","grant_id":"reviewer"}),
        ),
        (
            vec!["workflow", "phase-coverage", "scope", "phase-one"],
            "GET /projects/sample/phases/phase-one/coverage-scope HTTP/1.1",
            "",
            serde_json::json!({"phase":"phase-one","phase_epoch":7,"phase_revision":REVISION,"stage":"review_approved","max_children":32}),
        ),
        (
            vec![
                "workflow",
                "phase-coverage",
                "attest",
                "phase-one",
                "--revision",
                REVISION,
                "--epoch",
                "7",
                "--grant",
                "reviewer",
                "--key",
                "coverage-key",
                "--manifest",
                manifest.path().to_str().unwrap(),
            ],
            "POST /projects/sample/phases/phase-one/coverage HTTP/1.1",
            &body,
            serde_json::json!({"phase":"phase-one","phase_epoch":7,"event_id":CLOSEOUT_EVENT}),
        ),
        (
            vec![
                "workflow",
                "phase-coverage",
                "receipt",
                "phase-one",
                "--grant",
                "reviewer",
                "--key",
                "coverage-key",
            ],
            "GET /projects/sample/phases/phase-one/coverage-receipts/reviewer/coverage-key HTTP/1.1",
            "",
            serde_json::json!({"phase":"phase-one","phase_epoch":7,"event_id":CLOSEOUT_EVENT}),
        ),
    ];
    for (args, route, expected, receipt) in requests {
        let reply = receipt.to_string();
        let response = format!(
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{reply}",
            reply.len()
        );
        let mut command = cli();
        command.env_remove("PATH");
        let output = exchange_with(command, &args, b"", route, expected.as_bytes(), &response);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
            receipt
        );
    }
}

#[test]
fn schema_recheck_approval_hint_requires_exact_signal_and_explicit_decision() {
    for (status, error, hint) in [
        (428, "schema recheck required; advance the proposal", true),
        (428, "schema recheck required", false),
        (422, "schema recheck required; advance the proposal", false),
    ] {
        let body = serde_json::json!({"error":error}).to_string();
        let output = exchange(
            &["approve", "p1"],
            b"",
            "POST /projects/sample/proposals/p1/approve HTTP/1.1",
            b"",
            &format!(
                "HTTP/1.1 {status} Error\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        );
        assert_eq!(output.status.code(), Some(1));
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(
            stderr.contains("tix approvals advance p1"),
            hint,
            "{stderr}"
        );
    }
}

#[test]
fn schema_recheck_advance_sends_one_empty_signed_post() {
    for complete in [false, true] {
        let body = serde_json::json!({"validated":complete}).to_string();
        let output = exchange(
            &["approvals", "advance", "p1"],
            b"",
            "POST /projects/sample/proposals/p1/advance HTTP/1.1",
            b"",
            &format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        );
        assert!(output.status.success());
        assert_eq!(String::from_utf8(output.stdout).unwrap().trim(), body);
    }
}

fn signed_context_pages(
    binding: Option<serde_json::Value>,
    script: &[(&str, &str, serde_json::Value)],
) -> Output {
    let dir = tempfile::tempdir().unwrap();
    let mut command = cli();
    command.env_remove("TIXOLOGY_TURN_BINDING");
    if let Some(binding) = binding {
        let path = dir.path().join("binding.json");
        fs::write(&path, binding.to_string()).unwrap();
        command.env("TIXOLOGY_TURN_BINDING", path);
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    listener.set_nonblocking(true).unwrap();
    let child = command
        .env("TIXOLOGY_ORIGIN", &origin)
        .env("TIXOLOGY_PROJECT", "sample")
        .args(["claim-next", "--lease-seconds", "20"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    for &(method, path, ref response) in script {
        let deadline = std::time::Instant::now() + Duration::from_secs(4);
        let mut socket = loop {
            match listener.accept() {
                Ok((socket, _)) => break socket,
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        && std::time::Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(5))
                }
                Err(e) => panic!("expected {path}: {e}"),
            }
        };
        socket.set_nonblocking(false).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let route = format!("/projects/sample/{path}");
        let mut input = BufReader::new(&mut socket);
        let mut headers = String::new();
        while !headers.ends_with("\r\n\r\n") {
            assert_ne!(input.read_line(&mut headers).unwrap(), 0);
        }
        assert_eq!(
            headers.lines().next().unwrap(),
            format!("{method} {route} HTTP/1.1")
        );
        let auth = headers
            .lines()
            .filter_map(|s| s.split_once(':'))
            .find(|(key, _)| key.eq_ignore_ascii_case("authorization"))
            .unwrap()
            .1
            .trim();
        let body = if method == "POST" {
            br#"{"lease_seconds":20}"#.as_slice()
        } else {
            b""
        };
        let mut received = vec![0; body.len()];
        input.read_exact(&mut received).unwrap();
        assert_eq!(received, body);
        WireAuth::Nostr.check(auth, None, &format!("{origin}{route}"), method, body);
        let data = response.to_string();
        socket
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{data}",
                    data.len()
                )
                .as_bytes(),
            )
            .unwrap();
    }
    child.wait_with_output().unwrap()
}

#[test]
fn context_pages_resume_checks_identity_before_merging() {
    use serde_json::json;
    let claim = "a".repeat(64);
    let binding = json!({"project":"sample","ticket":"job","claim":claim});
    let status = json!({"id":"job","status":"claimed","claimant":PUBKEY,"generation":"b".repeat(64),"expires_at":900});
    let first = json!({"project":"sample","revision":2,"scope_digest":"scope","next_cursor":"a"});
    let intake = json!({"project":"sample","revision":2,"scope_digest":"scope","ticket":"job","claim_id":claim,"next_cursor":null});
    for changed in [
        None,
        Some("revision"),
        Some("scope_digest"),
        Some("project"),
    ] {
        let mut last = json!({"project":"sample","revision":2,"scope_digest":"scope","next_cursor":null,"external_references":[1],"schema":[2]});
        let mut script = vec![
            ("GET", "tasks/job/status", status.clone()),
            ("GET", "tasks/job/context", first.clone()),
            ("GET", "tasks/job/intake", intake.clone()),
            ("GET", "nodes/job", json!({"id":"job"})),
        ];
        if let Some(field) = changed {
            last[field] = json!("changed");
        }
        script.push(("GET", "tasks/job/context?cursor=a", last));
        if changed.is_none() {
            script.push(("GET", "tasks/job/intake", intake.clone()));
            script.push(("GET", "tasks/job/status", status.clone()));
        }
        let output = signed_context_pages(Some(binding.clone()), &script);
        if changed.is_some() {
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("claim or scope changed"),
                "{output:?}"
            );
            assert!(output.stdout.is_empty());
        } else {
            assert!(output.status.success(), "{output:?}");
            let view: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(view["context"]["external_references"], json!([1]));
            assert_eq!(view["context"]["schema"], json!([2]));
            assert_eq!(view["view"], "bound");
        }
    }
}

#[test]
fn context_pages_claim_next_assembles_signed_pages() {
    use serde_json::json;
    let output = signed_context_pages(
        None,
        &[
            (
                "POST",
                "tasks/claim-next",
                json!({"task":{"id":"job"},"context":{"external_references":[1],"next_cursor":"a"}}),
            ),
            (
                "GET",
                "tasks/job/context?cursor=a",
                json!({"schema":[2],"next_cursor":"b"}),
            ),
            (
                "GET",
                "tasks/job/context?cursor=b",
                json!({"external_references":[3],"schema":[4],"next_cursor":null}),
            ),
        ],
    );
    assert!(output.status.success(), "{output:?}");
    let claim: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        claim["context"],
        json!({"external_references":[1,3],"schema":[2,4],"next_cursor":null})
    );
}

#[test]
fn context_pages_reject_single_page_null_group() {
    let body = r#"{"task":{"id":"job"},"context":{"next_cursor":null,"schema":null}}"#;
    let response = format!(
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let mut command = cli();
    command.env_remove("TIXOLOGY_TURN_BINDING");
    let result = exchange_with(
        command,
        &["claim-next", "--lease-seconds", "20"],
        b"",
        "POST /projects/sample/tasks/claim-next HTTP/1.1",
        br#"{"lease_seconds":20}"#,
        &response,
    );
    assert_eq!(result.status.code(), Some(1), "{result:?}");
    assert!(result.stdout.is_empty());
}

#[test]
fn graph_check_uses_one_signed_request_and_reports_distinct_ci_outcomes() {
    for (outcome, expected_exit) in [("conditional", 0), ("unknown", 4), ("infeasible", 5)] {
        let report = serde_json::json!({
            "version":1, "current":{"outcome":"feasible","visibility":"complete","findings":[]},
            "proposed":{"outcome":outcome,"visibility":"complete","findings":[]}
        });
        let input = br#"{"changes":[]}"#;
        let body = report.to_string();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let output = exchange(
            &["graph", "check", "--json", "--proposed", "-"],
            input,
            "POST /projects/sample/graph/check HTTP/1.1",
            input,
            &response,
        );
        assert_eq!(
            output.status.code(),
            Some(expected_exit),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
            report
        );
    }
}

#[test]
fn graph_check_redirected_default_stays_brief() {
    let body = r#"{"version":1,"current":{"outcome":"conditional","visibility":"complete","findings":[]}}"#;
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    for args in [&["graph", "check"][..], &["graph", "check", "--brief"]] {
        let output = exchange(
            args,
            b"",
            "POST /projects/sample/graph/check HTTP/1.1",
            b"{}",
            &response,
        );
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            "Current graph is conditional (complete visibility)\n"
        );
    }
}

#[test]
fn graph_check_offset_rejects_non_object_input() {
    for input in [b"[]".as_slice(), br#""string""#, b"null"] {
        let mut child = cli()
            .env("TIXOLOGY_ORIGIN", "http://127.0.0.1:1")
            .env("TIXOLOGY_PROJECT", "sample")
            .args([
                "graph",
                "check",
                "--proposed",
                "-",
                "--findings-offset",
                "64",
                "--expected-revision",
                &"a".repeat(64),
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        let output = child.wait_with_output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("changes array"),
            "{output:?}"
        );
    }
}

#[test]
fn graph_check_help_and_output_options_follow_cli_contract() {
    let output = cli().args(["graph", "check", "--help"]).output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("--proposed"));
    let output = cli()
        .args(["graph", "check", "--brief", "--json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
}

#[test]
fn graph_dependencies_dispatches_one_signed_bounded_read() {
    let report = r#"{"version":1,"target":{"kind":"task","id":"job","completed":false},"rows":[],"next_cursor":null}"#;
    let response = format!(
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{report}",
        report.len()
    );
    let input = br#"{"cursor":null,"depth":3,"direction":"downstream","include_completed":true,"limit":5,"phase":null,"task":"job"}"#;
    let output = exchange(
        &[
            "graph",
            "dependencies",
            "--task",
            "job",
            "--direction",
            "downstream",
            "--depth",
            "3",
            "--limit",
            "5",
            "--include-completed",
        ],
        b"",
        "POST /projects/sample/graph/dependencies HTTP/1.1",
        input,
        &response,
    );
    assert!(output.status.success(), "{output:?}");
    assert_eq!(String::from_utf8(output.stdout).unwrap().trim(), report);
}

#[test]
fn graph_dependencies_requires_one_target_and_bounded_options() {
    for args in [
        &["graph", "dependencies"][..],
        &["graph", "dependencies", "--task", "job", "--phase", "phase"],
        &["graph", "dependencies", "--task", "job", "--depth", "9"],
        &["graph", "dependencies", "--task", "job", "--limit", "101"],
    ] {
        let result = cli().args(args).output().unwrap();
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
    }
}

#[test]
fn task_resolution_submits_evidence_and_reads_scoped_history() {
    let body = r#"{"evidence":["urn:fixture:test"],"expected_resolution":null,"expected_version":3,"outcome":"duplicate","reason":"Same defect","revision":null,"target":"canonical","token":null}"#;
    let receipt = r#"{"version":1,"task_id":"child","history":[{"outcome":"duplicate"}]}"#;
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{receipt}",
        receipt.len()
    );
    let stored = exchange(
        &[
            "resolve",
            "child",
            "duplicate",
            "--target",
            "canonical",
            "--expected-version",
            "3",
            "--reason",
            "Same defect",
            "--evidence",
            "urn:fixture:test",
        ],
        b"",
        "POST /projects/sample/tasks/child/resolve HTTP/1.1",
        body.as_bytes(),
        &response,
    );
    assert!(
        stored.status.success(),
        "{}",
        String::from_utf8_lossy(&stored.stderr)
    );
    let read = exchange(
        &["resolution", "child"],
        b"",
        "GET /projects/sample/tasks/child/resolution HTTP/1.1",
        b"",
        &response,
    );
    assert!(
        read.status.success(),
        "{}",
        String::from_utf8_lossy(&read.stderr)
    );
}
