use std::{collections::VecDeque, io::Read};

use serde_json::json;

use super::*;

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

impl io::Read for TruncatedBody {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::ErrorKind::UnexpectedEof.into())
    }
}

#[test]
fn read_command_recovers_from_throttling_and_a_truncated_body() {
    let credentials = credentials();
    let request = crate::Command::Read { id: "doc".into() }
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
fn rejected_claim_can_retry_and_ambiguous_claim_only_observes_status() {
    let credentials = credentials();
    let request = crate::Command::Claim {
        id: "doc".into(),
        lease_seconds: 60,
        force: false,
    }
    .request(&credentials)
    .unwrap();
    let result = run_script(
        request,
        &credentials,
        vec![
            ("POST", "/tasks/doc/claim", Ok(response(408, []))),
            ("POST", "/tasks/doc/claim", Ok(response(503, []))),
            (
                "GET",
                "/tasks/doc/status",
                Ok(response(200, r#"{"status":"claimed"}"#)),
            ),
        ],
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
    assert_eq!(result.unwrap_err().0, 3);
}

#[test]
fn a_short_claim_next_lease_rules_out_replay_after_ambiguity() {
    let credentials = credentials();
    let route = "/tasks/claim-next";
    let result = run_script(
        Request::lease(route, None, Some(1)).unwrap(),
        &credentials,
        vec![("POST", route, Ok(response(503, [])))],
    );
    assert_eq!(result.unwrap_err().0, 3);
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
fn retained_work_requires_the_same_author_live_version_and_content() {
    let credentials = credentials();
    let principal = credentials.public_key().unwrap();
    let route = "/nodes/doc";
    let archive_route = "/tasks/doc/revision/5";
    let node = json!({
        "id":"doc","path":"/task/doc/","version":4,"title":"Edited","document":{"value":1}
    });
    for (author, live_version, live_value, accepted) in [
        (principal.as_str(), 4, 1, true),
        ("different-author", 4, 1, false),
        (principal.as_str(), 5, 1, false),
        (principal.as_str(), 4, 2, false),
    ] {
        let request = Request::new(
            Method::PUT,
            route,
            Some(
                json!({
                    "expected_version":3,"title":"Edited","document":{"value":1}
                })
                .to_string()
                .into_bytes(),
            ),
        );
        let mut script = vec![
            (
                "PUT",
                route,
                Ok(response(
                    409,
                    r#"{"error":"task has retained work; use an explicit ticket revision","revision":5}"#,
                )),
            ),
            (
                "GET",
                archive_route,
                Ok(response(
                    200,
                    json!({
                        "revision":5,"author":author,"task":node
                    })
                    .to_string(),
                )),
            ),
        ];
        if author == principal {
            let mut live = node.clone();
            live["version"] = json!(live_version);
            live["document"]["value"] = json!(live_value);
            script.push(("GET", route, Ok(response(200, live.to_string()))));
        }
        let result = run_script(request, &credentials, script);
        if accepted {
            assert_eq!(
                serde_json::from_slice::<Value>(&result.unwrap()).unwrap(),
                node
            );
        } else {
            assert_eq!(result.unwrap_err().0, 1);
        }
    }
}

#[test]
fn retry_after_beyond_the_window_leaves_the_original_error() {
    let credentials = credentials();
    let route = "/nodes/doc";
    let mut delayed = response(503, []);
    delayed
        .headers_mut()
        .insert(RETRY_AFTER, "30".parse().unwrap());
    let start = Instant::now();
    let result = run_script(
        Request::new(Method::GET, route, None),
        &credentials,
        vec![("GET", route, Ok(delayed))],
    );
    let (code, error) = result.unwrap_err();
    assert_eq!(code, 3);
    assert!(error.to_string().contains("HTTP 503"));
    assert!(start.elapsed() < Duration::from_secs(1));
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
