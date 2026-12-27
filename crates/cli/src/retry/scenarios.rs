use std::{collections::VecDeque, io::Read};

use serde_json::json;

use super::*;

const WINDOW: Duration = Duration::from_secs(15);

fn credentials() -> Credentials {
    Credentials::Nostr(Zeroizing::new(format!("{:064x}", 3)))
}

fn response(status: u16, body: impl Into<Vec<u8>>) -> HttpResponse {
    http::Response::builder()
        .status(status)
        .body(ureq::Body::builder().data(body))
        .unwrap()
}

type ScriptStep<'a> = (&'a str, &'a str, Result<HttpResponse, AttemptFailure>);

fn run_script(
    request: Request,
    credentials: &Credentials,
    steps: Vec<ScriptStep<'_>>,
) -> Result<Vec<u8>, CliError> {
    let url = request.url("http://127.0.0.1:1", "sample").unwrap();
    let mut steps = VecDeque::from(steps);
    let mut recovery_deadline = None;
    let mut attempts = 0;
    let result = recover_http(
        &request,
        &url,
        credentials,
        http_bytes,
        &mut |outgoing, outgoing_url, deadline, retrying| {
            let (method, route, result) = steps.pop_front().expect("unexpected HTTP attempt");
            assert_eq!(outgoing.method, method);
            assert_eq!(outgoing.route, route);
            assert_eq!(
                outgoing_url.as_str(),
                format!("http://127.0.0.1:1/projects/sample{route}")
            );
            if attempts == 0 {
                assert!(deadline.is_none());
                assert!(!retrying);
            } else {
                assert!(deadline.is_some_and(|deadline| deadline > Instant::now()));
                assert_eq!(*recovery_deadline.get_or_insert(deadline), deadline);
                assert!(retrying);
            }
            attempts += 1;
            result
        },
    );
    assert!(steps.is_empty(), "missing {} HTTP attempts", steps.len());
    result
}

struct TruncatedBody;

#[test]
fn final_unavailable_reply_preserves_only_its_numeric_revision() {
    let credentials = credentials();
    let route = "/eligibility-policy";
    let reply = |revision, delay: &str| {
        let mut response = response(
            503,
            json!({"error":"private body marker", "current_revision":revision})
                .to_string()
                .into_bytes(),
        );
        response.headers_mut().insert(
            http::header::CONTENT_TYPE,
            "application/json".parse().unwrap(),
        );
        response
            .headers_mut()
            .insert(RETRY_AFTER, delay.parse().unwrap());
        response
    };
    let error =
        recovery_budget::with_attempt(Some(Instant::now() + Duration::from_millis(250)), |_| {
            run_script(
                Request::new(Method::GET, route, None),
                &credentials,
                vec![
                    ("GET", route, Ok(reply(41, "0"))),
                    ("GET", route, Ok(reply(720, "30"))),
                ],
            )
            .unwrap_err()
        });
    assert_eq!(error.0, 3);
    let message = error.1.to_string();
    assert!(message.contains("HTTP 503"));
    assert!(
        message.ends_with(r#"{"current_revision":720}"#),
        "{message}"
    );
    assert!(!message.contains("private body marker"));
}

#[test]
fn unavailable_revision_rejects_unsafe_unstructured_and_oversized_fields() {
    for body in [
        r#"{"current_revision":"72"}"#,
        r#"{"current_revision":7,"current_revision":2}"#,
        r#"{"current_revision":-1}"#,
        r#"{"current_revision":9007199254740992}"#,
        r#"{"current_revision":1.5}"#,
        "current_revision: 720",
    ] {
        let mut response = response(503, body);
        response.headers_mut().insert(
            http::header::CONTENT_TYPE,
            "application/json".parse().unwrap(),
        );
        assert!(unavailable_revision(&mut response).is_none(), "{body}");
    }
    let mut non_json = response(503, r#"{"current_revision":720}"#);
    assert!(unavailable_revision(&mut non_json).is_none());
    let mut oversized = response(
        503,
        format!(r#"{{"current_revision":720,"data":"{}"}}"#, "x".repeat(512)).into_bytes(),
    );
    oversized.headers_mut().insert(
        http::header::CONTENT_TYPE,
        "application/json".parse().unwrap(),
    );
    assert!(unavailable_revision(&mut oversized).is_none());
}

#[test]
fn expired_signer_during_recovery_preserves_unknown_outcome_and_receipt_guidance() {
    let credentials = credentials();
    let route = "/tasks/doc/turn";
    let error = run_script(
        Request::post(route, json!({})),
        &credentials,
        vec![
            ("POST", route, Ok(response(503, []))),
            ("POST", route, Err(crate::session::unavailable().into())),
        ],
    )
    .unwrap_err();
    assert_eq!(error.0, 3);
    let message = error.1.to_string();
    assert!(message.contains("HTTP 503"));
    assert!(message.contains("same enrolled signer"));
    assert!(message.contains("receipt before retrying"));
}

impl io::Read for TruncatedBody {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::ErrorKind::UnexpectedEof.into())
    }
}

#[test]
fn read_command_recovers_from_throttling_and_a_truncated_body() {
    let credentials = credentials();
    let request = crate::Command::Read {
        id: "doc".into(),
        record_access: false,
        json: false,
    }
    .request(&credentials)
    .unwrap();
    let mut throttled = response(429, []);
    throttled
        .headers_mut()
        .insert(RETRY_AFTER, "1".parse().unwrap());
    let truncated = http::Response::new(ureq::Body::builder().reader(TruncatedBody));
    let start = Instant::now();
    let body = run_script(
        request,
        &credentials,
        vec![
            ("GET", "/nodes/doc", Ok(throttled)),
            ("GET", "/nodes/doc", Ok(truncated)),
            ("GET", "/nodes/doc", Ok(response(200, "{}"))),
        ],
    )
    .unwrap();
    assert_eq!(body, b"{}");
    assert!(start.elapsed() >= Duration::from_secs(1));
    eprintln!(
        "three attempts with Retry-After: 1 took {:?}",
        start.elapsed()
    );
}

#[test]
fn failed_mutation_http_statuses_never_guarantee_noncommit() {
    let credentials = credentials();
    for status in [408, 429, 503] {
        let request = crate::Command::Claim(Box::new(crate::ClaimArgs {
            id: "doc".into(),
            lease_seconds: 60,
            force: false,
            execution_brief: false,
            turn_binding: None,
            worker: Default::default(),
        }))
        .request(&credentials)
        .unwrap();
        let result = run_script(
            request,
            &credentials,
            vec![
                ("POST", "/tasks/doc/claim", Ok(response(status, []))),
                (
                    "GET",
                    "/tasks/doc/status",
                    Ok(response(200, r#"{"status":"claimed"}"#)),
                ),
            ],
        );
        let error = result.unwrap_err();
        assert_eq!(error.0, 3);
        assert!(error.1.to_string().contains(&status.to_string()));
    }
}

#[test]
fn a_definite_pre_send_failure_can_retry_a_write() {
    let credentials = credentials();
    let route = "/tasks/claim-next";
    let result = run_script(
        Request::lease(route, None, Some(60)).unwrap(),
        &credentials,
        vec![
            (
                "POST",
                route,
                Err(http_transport_error(ureq::Error::ConnectionFailed, false)),
            ),
            ("POST", route, Ok(response(200, "null"))),
        ],
    );
    assert_eq!(result.unwrap(), b"null");
}

#[test]
fn heartbeat_is_time_relative_and_not_replayed_after_ambiguity() {
    let credentials = credentials();
    let route = "/tasks/doc/heartbeat";
    let result = run_script(
        Request::lease(route, Some("lease"), Some(60)).unwrap(),
        &credentials,
        vec![("POST", route, Ok(response(503, [])))],
    );
    assert_eq!(result.unwrap_err().0, 3);
}

#[test]
fn replayable_handoff_preserves_ambiguity_if_later_denied() {
    let credentials = credentials();
    let route = "/tasks/handoff";
    let result = run_script(
        Request::post(route, json!({"idempotency_key":"fixture"})),
        &credentials,
        vec![
            ("POST", route, Ok(response(503, []))),
            ("POST", route, Ok(response(403, []))),
        ],
    );
    let error = result.unwrap_err();
    assert_eq!(error.0, 3);
    assert!(error.1.to_string().contains("503"));
}

#[test]
fn claim_next_is_not_replayed_after_ambiguity_at_any_requested_lease() {
    let credentials = credentials();
    let route = "/tasks/claim-next";
    for lease in [1, 60, 900] {
        let result = run_script(
            Request::lease(route, None, Some(lease)).unwrap(),
            &credentials,
            vec![("POST", route, Ok(response(503, [])))],
        );
        assert_eq!(result.unwrap_err().0, 3);
    }
}

#[test]
fn ordinary_conflict_and_permanent_transport_errors_end_the_command() {
    let credentials = credentials();
    let route = "/nodes/doc";
    let conflict = run_script(
        Request::new(Method::GET, route, None),
        &credentials,
        vec![(
            "GET",
            route,
            Ok(response(
                409,
                r#"{"error":"ordinary conflict","revision":5}"#,
            )),
        )],
    );
    assert_eq!(conflict.unwrap_err().0, 1);
    let permanent = run_script(
        Request::new(Method::GET, route, None),
        &credentials,
        vec![(
            "GET",
            route,
            Err(http_transport_error(
                ureq::Error::Tls("invalid certificate"),
                false,
            )),
        )],
    );
    assert_eq!(permanent.unwrap_err().0, 1);
}

#[test]
fn first_retained_work_conflict_is_never_reconciled_as_a_prior_write() {
    let request = Request::new(
        Method::PUT,
        "/nodes/doc",
        Some(br#"{"expected_version":3,"title":"Edited","document":{"value":1}}"#.to_vec()),
    );
    let error = run_script(
        request,
        &credentials(),
        vec![(
            "PUT",
            "/nodes/doc",
            Ok(response(
                409,
                r#"{"error":"task has retained work; use an explicit ticket revision","revision":5}"#,
            )),
        )],
    )
    .unwrap_err();
    assert_eq!(error.0, 1);
    assert!(error.1.to_string().contains("retained work"));
}

#[test]
fn retry_after_beyond_the_window_waits_without_issuing_a_request() {
    let mut recovery = Recovery::start();
    let start = Instant::now();
    recovery.deadline = start + Duration::from_millis(120);
    let mut delayed = response(503, []);
    delayed
        .headers_mut()
        .insert(RETRY_AFTER, "30".parse().unwrap());
    let error = Transient::status(delayed.status(), delayed.headers()).unwrap();
    assert!(!recovery.pause(&error));
    assert!(
        start.elapsed() >= Duration::from_millis(120),
        "{:?}",
        start.elapsed()
    );
}

#[test]
fn repeated_failures_last_one_window_from_first_failure() {
    let credentials = credentials();
    let request = Request::new(Method::GET, "/nodes/doc", None);
    let url = request.url("http://127.0.0.1:1", "sample").unwrap();
    let mut attempts = 0;
    let mut first_failure = None;
    let result = recover_http(
        &request,
        &url,
        &credentials,
        http_bytes,
        &mut |_, _, deadline, _| {
            attempts += 1;
            if let Some(first_failure) = first_failure {
                let window = deadline.unwrap().duration_since(first_failure);
                assert!((WINDOW..WINDOW + Duration::from_millis(100)).contains(&window));
            } else {
                assert!(deadline.is_none());
                first_failure = Some(Instant::now());
            }
            Ok(response(503, []))
        },
    );
    let elapsed = first_failure.unwrap().elapsed();
    assert_eq!(result.unwrap_err().0, 3);
    assert!(attempts > 5);
    assert!(
        (Duration::from_millis(14_700)..=WINDOW + Duration::from_millis(100)).contains(&elapsed)
    );
    eprintln!("{attempts} unavailable responses over {elapsed:?}");
}

#[test]
fn export_discards_an_interrupted_prefix_before_replaying() {
    let credentials = credentials();
    let request = Request::post("/exports/turtle", json!({"mode":"forest"}));
    let url = request.url("http://127.0.0.1:1", "sample").unwrap();
    let mut attempts = 0;
    let size = 11 * 1024 * 1024;
    let start = Instant::now();
    let mut export = recover_http(
        &request,
        &url,
        &credentials,
        crate::spool_export,
        &mut |_, _, _, _| {
            attempts += 1;
            if attempts == 1 {
                let prefix = io::Cursor::new(b"partial export");
                Ok(http::Response::new(
                    ureq::Body::builder().reader(prefix.chain(TruncatedBody)),
                ))
            } else {
                Ok(response(200, vec![b'x'; size]))
            }
        },
    )
    .unwrap();
    let mut bytes = Vec::new();
    export.read_to_end(&mut bytes).unwrap();
    assert_eq!(attempts, 2);
    assert_eq!(bytes.len(), size + 1);
    assert!(bytes[..size].iter().all(|byte| *byte == b'x'));
    assert_eq!(bytes[size], b'\n');
    eprintln!("recovered an {size}-byte export in {:?}", start.elapsed());
}

#[test]
fn initial_success_can_run_longer_than_the_recovery_window() {
    let credentials = credentials();
    let request = Request::new(Method::GET, "/nodes/doc", None);
    let url = request.url("http://127.0.0.1:1", "sample").unwrap();
    let start = Instant::now();
    let result = recover_http(
        &request,
        &url,
        &credentials,
        http_bytes,
        &mut |_, _, deadline, retrying| {
            assert!(deadline.is_none());
            assert!(!retrying);
            thread::sleep(WINDOW + Duration::from_millis(100));
            Ok(response(200, "{}"))
        },
    );
    assert_eq!(result.unwrap(), b"{}");
    eprintln!("initial success after {:?}", start.elapsed());
}

#[test]
fn staged_rdf_recovers_an_interrupted_response_at_each_transition() {
    let id = "a".repeat(64);
    for route in [
        "/imports/rdf-stage/version".to_owned(),
        "/imports/rdf-stage/read".to_owned(),
        "/imports/rdf-stage".to_owned(),
        format!("/imports/rdf-stage/{id}/parts/0"),
        format!("/imports/rdf-stage/{id}/advance"),
        format!("/imports/rdf-stage/{id}/commit"),
    ] {
        let truncated = http::Response::new(ureq::Body::builder().reader(TruncatedBody));
        let body = run_script(
            Request::post(&route, json!({"fixture": true})),
            &credentials(),
            vec![
                ("POST", &route, Ok(truncated)),
                ("POST", &route, Ok(response(200, "{}"))),
            ],
        )
        .unwrap();
        assert_eq!(body, b"{}");
    }
}

#[test]
fn staged_rdf_recovery_stops_on_denial_and_keeps_the_uncertain_outcome() {
    let route = format!("/imports/rdf-stage/{}/commit", "a".repeat(64));
    let error = run_script(
        Request::new(Method::POST, &route, None),
        &credentials(),
        vec![
            ("POST", &route, Ok(response(503, []))),
            ("POST", &route, Ok(response(401, []))),
        ],
    )
    .unwrap_err();
    assert_eq!(error.0, 3);
    assert!(error.1.to_string().contains("503"));

    let route = format!("/imports/rdf-stage/{}/abort", "a".repeat(64));
    let error = run_script(
        Request::new(Method::POST, &route, None),
        &credentials(),
        vec![("POST", &route, Ok(response(503, [])))],
    )
    .unwrap_err();
    assert_eq!(error.0, 3);
}

#[test]
fn schema_recheck_retained_work_retry_stops_on_428() {
    let route = "/proposals/proposal/approve";
    let pending = json!({"id":"proposal","proposer":"other","proposed_at":100,
        "change":{"kind":"ticket_edit","target_id":"task","expected_version":1,"title":"reviewed"},
        "before":{"title":"original"},"outcome":"pending"})
    .to_string();
    let read = || {
        (
            "GET",
            "/proposals/proposal",
            Ok(response(200, pending.clone())),
        )
    };
    let retained =
        r#"{"error":"task has retained work; use an explicit ticket revision","revision":2}"#;
    for (reply, code) in [
        (
            r#"{"error":"schema recheck required; advance the proposal"}"#,
            1,
        ),
        (r#"{"error":"another reason"}"#, 3),
        ("not JSON", 3),
    ] {
        let err = run_script(
            Request::new(Method::POST, route, None),
            &credentials(),
            vec![
                ("POST", route, Ok(response(409, retained))),
                read(),
                (
                    "GET",
                    "/tasks/task/status",
                    Ok(response(200, r#"{"id":"task","status":"completed"}"#)),
                ),
                (
                    "GET",
                    "/nodes/task",
                    Ok(response(200, r#"{"id":"task","version":1}"#)),
                ),
                read(),
                ("POST", route, Ok(response(428, reply))),
                read(),
            ],
        )
        .unwrap_err();
        assert_eq!(err.0, code);
        assert_eq!(
            err.1.to_string().contains("tix approvals advance proposal"),
            code == 1
        );
    }
}

#[test]
fn rdf_retry_surfaces_only_allowlisted_service_quota_diagnostics() {
    struct UnreadBody;

    impl io::Read for UnreadBody {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("first response body must not be read");
        }
    }

    let credentials = credentials();
    let valid = r#"{"error":"RDF staging quota exhausted"}"#;
    let query = Request::post("/imports/rdf-stage?probe=1", json!({}));
    let mut unread = http::Response::builder()
        .status(429)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(ureq::Body::builder().reader(UnreadBody))
        .unwrap();
    assert!(rdf_quota_diagnostic(&query, &mut unread).is_none());

    let oversized = format!("{valid}{}", " ".repeat(256));
    for (route, detail, mime, chunked, expected) in [
        ("/imports/rdf-stage", valid, "application/json", false, true),
        ("/imports/rdf-stage", valid, "application/json", true, true),
        ("/imports/rdf-stage", valid, "text/plain", false, false),
        (
            "/imports/rdf-stage",
            &oversized,
            "application/json",
            false,
            false,
        ),
        (
            "/imports/rdf-stage",
            &oversized,
            "application/json",
            true,
            false,
        ),
        (
            "/imports/rdf-stage",
            r#"{"error":"RDF staging quota exhausted","detail":"fixture-secret"}"#,
            "application/json",
            false,
            false,
        ),
        (
            "/imports/rdf-stage",
            r#"{"error":"fixture-secret","error":"RDF staging quota exhausted"}"#,
            "application/json",
            false,
            false,
        ),
        (
            "/imports/rdf-stage",
            r#"{"error":"fixture-secret"}"#,
            "application/json",
            false,
            false,
        ),
        (
            "/imports/rdf-stage/id/advance",
            valid,
            "application/json",
            false,
            true,
        ),
        (
            "/imports/rdf-stage/read",
            valid,
            "application/json",
            false,
            false,
        ),
        ("/tasks/add", valid, "application/json", false, false),
    ] {
        let first = http::Response::builder()
            .status(429)
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(ureq::Body::builder().reader(UnreadBody))
            .unwrap();
        let body = if chunked {
            ureq::Body::builder().reader(io::Cursor::new(detail.as_bytes().to_vec()))
        } else {
            ureq::Body::builder().data(detail.as_bytes().to_vec())
        };
        let quota = http::Response::builder()
            .status(429)
            .header(http::header::CONTENT_TYPE, mime)
            .header(RETRY_AFTER, "3")
            .body(body)
            .unwrap();

        let error = recovery_budget::with_attempt(
            Some(Instant::now() + Duration::from_millis(350)),
            |_| {
                run_script(
                    Request::post(route, json!({})),
                    &credentials,
                    vec![("POST", route, Ok(first)), ("POST", route, Ok(quota))],
                )
            },
        )
        .unwrap_err();
        assert_eq!(error.0, 3);
        assert_eq!(
            error.1.to_string().contains("rdf_staging_quota"),
            expected,
            "{route}"
        );
        assert!(!error.1.to_string().contains("fixture-secret"));
    }
}

#[test]
fn rdf_quota_does_not_replace_a_prior_ambiguity_or_survive_a_later_status() {
    let credentials = credentials();
    let route = "/imports/rdf-stage";
    for (first, last, expected) in [
        (503, None, "HTTP 503"),
        (429, Some(403), "HTTP 429"),
        (429, Some(503), "HTTP 429"),
    ] {
        let mut quota = response(429, r#"{"error":"RDF staging quota exhausted"}"#);
        quota.headers_mut().insert(
            http::header::CONTENT_TYPE,
            "application/json".parse().unwrap(),
        );
        if last.is_none() {
            quota
                .headers_mut()
                .insert(RETRY_AFTER, "3".parse().unwrap());
        }
        let mut steps = vec![
            ("POST", route, Ok(response(first, []))),
            ("POST", route, Ok(quota)),
        ];
        if let Some(status) = last {
            let mut response = response(status, "{}");
            response
                .headers_mut()
                .insert(RETRY_AFTER, "3".parse().unwrap());
            steps.push(("POST", route, Ok(response)));
        }
        let error = recovery_budget::with_attempt(
            Some(Instant::now() + Duration::from_millis(450)),
            |_| run_script(Request::post(route, json!({})), &credentials, steps),
        )
        .unwrap_err();
        let diagnostic = error.1.to_string();
        assert_eq!(error.0, 3);
        assert!(diagnostic.contains(expected), "{diagnostic}");
        assert!(!diagnostic.contains("rdf_staging_quota"), "{diagnostic}");
    }
}

#[test]
fn rdf_quota_accepts_only_known_subtypes_with_the_legacy_error() {
    let request = Request::post("/imports/rdf-stage", json!({}));
    for (message, code, accepted) in [
        (
            "RDF staging quota exhausted",
            "rdf_staging_receipt_capacity",
            true,
        ),
        (
            "RDF staging quota exhausted",
            "rdf_staging_project_open_capacity",
            true,
        ),
        (
            "RDF staging quota exhausted",
            "rdf_staging_principal_open_capacity",
            true,
        ),
        (
            "RDF staging quota exhausted",
            "rdf_staging_reserved_byte_capacity",
            true,
        ),
        (
            "RDF revision storage quota exhausted",
            "rdf_staging_receipt_capacity",
            false,
        ),
        ("RDF staging quota exhausted", "fixture-secret", false),
    ] {
        let mut reply = response(429, json!({"error":message,"code":code}).to_string());
        reply.headers_mut().insert(
            http::header::CONTENT_TYPE,
            "application/json".parse().unwrap(),
        );
        let diagnostic = rdf_quota_diagnostic(&request, &mut reply);
        assert_eq!(diagnostic.is_some(), accepted, "{code}");
        if let Some((_, error)) = diagnostic {
            assert!(error.to_string().contains(code));
        }
    }
}
