use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

use serde_json::json;
use ureq::http::{self, Method};
use zeroize::Zeroizing;

use super::*;

const PROPOSAL_ROUTE: &str = "/proposals/proposal";
const APPROVE_ROUTE: &str = "/proposals/proposal/approve";
const STATUS_ROUTE: &str = "/tasks/task/status";
const TARGET_ROUTE: &str = "/nodes/task";

fn pending() -> Value {
    json!({
        "id":"proposal", "proposer":"different-signer", "proposed_at":100,
        "change":{"kind":"ticket_edit","target_id":"task","expected_version":1,"title":"reviewed"},
        "before":{"title":"original"}, "outcome":"pending", "reviewer":null,
        "reviewed_at":null, "resulting_revisions":null
    })
}

fn approved(reviewer: &str) -> Value {
    let mut proposal = pending();
    proposal["outcome"] = json!("approved");
    proposal["reviewer"] = json!(reviewer);
    proposal["resulting_revisions"] = json!([{"id":"task","version":2}]);
    proposal
}

fn fixture() -> (Request, Url, Credentials, String) {
    let request = Request::new(Method::POST, APPROVE_ROUTE, None);
    let url = request.url("http://127.0.0.1", "test").unwrap();
    let credentials = Credentials::Nostr(Zeroizing::new(format!("{:064x}", 2)));
    let principal = credentials.public_key().unwrap();
    (request, url, credentials, principal)
}

fn exercise(
    cause: Cause,
    limit: Duration,
    request: &Request,
    url: &Url,
    credentials: &Credentials,
    exchanges: impl IntoIterator<Item = (Method, &'static str, Value)>,
) -> Option<Result<Value, CliError>> {
    let mut expected: VecDeque<_> = exchanges.into_iter().collect();
    let mut recovery = Recovery::start();
    recovery.deadline = Instant::now() + limit;
    let result = recover(
        request,
        url,
        credentials,
        &mut recovery,
        &mut |query, _, deadline, _| {
            let (method, route, response) = expected.pop_front().expect("unexpected request");
            assert_eq!(query.method, method);
            assert_eq!(query.route, route);
            assert!(deadline.is_some());
            Ok(http::Response::new(
                ureq::Body::builder().data(response.to_string()),
            ))
        },
        cause,
    );
    assert!(expected.is_empty(), "unused exchanges: {expected:?}");
    result
}

#[test]
fn retained_work_waits_for_completion_and_returns_exact_approved_receipt() {
    let (request, url, credentials, principal) = fixture();
    let receipt = approved(&principal);
    let result = exercise(
        Cause::RetainedWork,
        Duration::from_secs(3),
        &request,
        &url,
        &credentials,
        [
            (Method::GET, PROPOSAL_ROUTE, pending()),
            (
                Method::GET,
                STATUS_ROUTE,
                json!({"id":"task","status":"claimed"}),
            ),
            (Method::GET, TARGET_ROUTE, json!({"id":"task","version":1})),
            (Method::GET, PROPOSAL_ROUTE, pending()),
            (
                Method::GET,
                STATUS_ROUTE,
                json!({"id":"task","status":"completed"}),
            ),
            (Method::GET, TARGET_ROUTE, json!({"id":"task","version":1})),
            (Method::GET, PROPOSAL_ROUTE, pending()),
            (Method::POST, APPROVE_ROUTE, receipt.clone()),
            (Method::GET, PROPOSAL_ROUTE, receipt.clone()),
        ],
    );
    assert_eq!(result.unwrap().unwrap(), receipt);
}

#[test]
fn lost_reply_only_reconciles_an_exact_same_reviewer_receipt() {
    let (request, url, credentials, principal) = fixture();
    for reviewer in [&principal[..], "another-reviewer"] {
        let receipt = approved(reviewer);
        let result = exercise(
            Cause::LostReply("disconnect"),
            Duration::from_secs(3),
            &request,
            &url,
            &credentials,
            [(Method::GET, PROPOSAL_ROUTE, receipt.clone())],
        )
        .unwrap();
        if reviewer == principal {
            assert_eq!(result.unwrap(), receipt);
        } else {
            assert_eq!(result.unwrap_err().0, 3);
        }
    }
}

#[test]
fn changed_target_version_never_retries_the_approval() {
    let (request, url, credentials, _) = fixture();
    let result = exercise(
        Cause::RetainedWork,
        Duration::from_secs(3),
        &request,
        &url,
        &credentials,
        [
            (Method::GET, PROPOSAL_ROUTE, pending()),
            (
                Method::GET,
                STATUS_ROUTE,
                json!({"id":"task","status":"completed"}),
            ),
            (Method::GET, TARGET_ROUTE, json!({"id":"task","version":2})),
        ],
    );
    assert_eq!(result.unwrap().unwrap_err().0, 3);
}

#[test]
fn edited_intent_cannot_be_applied_after_the_wait() {
    let (request, url, credentials, _) = fixture();
    let mut changed = pending();
    changed["change"]["title"] = json!("a different edit");
    let result = exercise(
        Cause::RetainedWork,
        Duration::from_secs(3),
        &request,
        &url,
        &credentials,
        [
            (Method::GET, PROPOSAL_ROUTE, pending()),
            (
                Method::GET,
                STATUS_ROUTE,
                json!({"id":"task","status":"completed"}),
            ),
            (Method::GET, TARGET_ROUTE, json!({"id":"task","version":1})),
            (Method::GET, PROPOSAL_ROUTE, changed),
        ],
    );
    assert_eq!(result.unwrap().unwrap_err().0, 3);
}

#[test]
fn open_retained_work_times_out_without_another_write() {
    let (request, url, credentials, _) = fixture();
    let result = exercise(
        Cause::RetainedWork,
        Duration::from_millis(35),
        &request,
        &url,
        &credentials,
        [
            (Method::GET, PROPOSAL_ROUTE, pending()),
            (
                Method::GET,
                STATUS_ROUTE,
                json!({"id":"task","status":"open"}),
            ),
            (Method::GET, TARGET_ROUTE, json!({"id":"task","version":1})),
        ],
    );
    let (code, error) = result.unwrap().unwrap_err();
    assert_eq!(code, 3);
    assert!(error.to_string().contains("last observed pending"));
    assert!(error.to_string().contains("tix approvals show proposal"));
}

#[test]
fn expired_recovery_budget_returns_control_without_probing() {
    let (request, url, credentials, _) = fixture();
    let result = exercise(
        Cause::RetainedWork,
        Duration::ZERO,
        &request,
        &url,
        &credentials,
        [],
    );
    assert!(result.is_none());
}

#[test]
fn approval_journal_keeps_transport_causes_and_one_terminal_event_per_episode() {
    const CHILD: &str = "TIX_APPROVAL_JOURNAL_FIXTURE";
    const TEST: &str = "retry::approval::tests::approval_journal_keeps_transport_causes_and_one_terminal_event_per_episode";
    if std::env::var_os(CHILD).is_some() {
        let (request, url, credentials, principal) = fixture();
        for reason in ["disconnect", "http_503"] {
            crate::execution_trace::begin_recovery(vec!["approve".into()], true);
            let receipt = approved(&principal);
            let result = exercise(
                Cause::LostReply(reason),
                Duration::from_secs(3),
                &request,
                &url,
                &credentials,
                [(Method::GET, PROPOSAL_ROUTE, receipt.clone())],
            );
            assert_eq!(result.unwrap().unwrap(), receipt);
        }

        crate::execution_trace::begin_recovery(vec!["approve".into()], true);
        let mut recovery = Recovery::start();
        recovery.deadline = Instant::now();
        assert!(!recovery.pause(&Transient {
            reason: "retained_work",
            retry_after: Duration::ZERO,
            not_sent: true,
            error: unknown_outcome("fixture"),
        }));
        recovery.event("retained_work", "unresolved");
        return;
    }

    let directory = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .env_clear()
        .env("HOME", directory.path())
        .env("XDG_STATE_HOME", directory.path())
        .env(CHILD, "1")
        .current_dir(directory.path())
        .args(["--exact", TEST, "--nocapture"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let events: Vec<_> = String::from_utf8(output.stderr)
        .unwrap()
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .map(|event| event["recovery"].clone())
        .collect();
    let fields: Vec<_> = events
        .iter()
        .map(|record| {
            (
                record["reason"].as_str().unwrap(),
                record["outcome"].as_str().unwrap(),
                record["episode"].as_u64().unwrap(),
                record["attempt"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        fields,
        [
            ("disconnect", "retry", 1, 1),
            ("disconnect", "recovered", 1, 2),
            ("server_unavailable", "retry", 1, 1),
            ("server_unavailable", "recovered", 1, 2),
            ("retained_work", "unresolved", 1, 1),
        ]
    );
}
