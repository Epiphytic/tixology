mod common;

use common::{Project, pubkey};
use serde_json::{Value, json};

const ISSUE: &str = "/dashboard/invitations/issue";
const PAIR: &str = "/dashboard/invitations/pair";
const APPROVE: &str = "/dashboard/invitations/approve";
const CANCEL: &str = "/dashboard/invitations/cancel";
const RECEIPT: &str = "/dashboard/invitations/receipt";

fn node(p: &Project, id: &str, path: &str) {
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":id,"path":path,"title":id})),
        201,
    );
}

fn issue(p: &Project, actor: u8, scope: &str) -> Value {
    p.check(actor, "POST", ISSUE, Some(json!({"scope":scope})), 201)
}

fn pair_body(invite: &Value) -> Value {
    json!({"invitation_id":invite["invitation_id"],"secret":invite["secret"]})
}

fn lookup(invite: &Value) -> Value {
    json!({"invitation_id":invite["invitation_id"]})
}

fn approve_body(invite: &Value, browser: u8) -> Value {
    json!({"invitation_id":invite["invitation_id"],"browser_key":pubkey(browser)})
}

#[test]
fn preview_pair_race_and_read_only_approval() {
    let p = Project::new();
    p.bootstrap();
    node(&p, "selected", "/task/selected/");
    node(&p, "sibling", "/task/sibling/");
    let invite = issue(&p, 1, "/task/selected/");
    assert_eq!(invite["invitation_id"].as_str().unwrap().len(), 32);
    assert_eq!(invite["secret"].as_str().unwrap().len(), 64);
    for method in ["GET", "HEAD"] {
        let mut curl = std::process::Command::new("curl");
        curl.args([
            "--silent",
            "--show-error",
            "--max-time",
            "10",
            "--dump-header",
            "-",
            "--output",
            "/dev/null",
        ]);
        if method == "HEAD" {
            curl.arg("--head");
        }
        let headers = curl.arg(format!("{}{PAIR}", p.0)).output().unwrap();
        assert!(headers.status.success());
        let headers = String::from_utf8(headers.stdout)
            .unwrap()
            .to_ascii_lowercase();
        assert!(headers.lines().next().unwrap().contains(" 404"));
        assert!(
            headers
                .lines()
                .any(|line| line == "cache-control: no-store")
        );
        assert!(
            headers
                .lines()
                .any(|line| line == "referrer-policy: no-referrer")
        );
    }
    let original = pair_body(&invite).to_string();
    let signature = p.signed(2, "POST", PAIR, original.as_bytes());
    assert_eq!(p.send("POST", PAIR, b"{}", Some(&signature)).0, 401);
    assert_eq!(p.send("POST", PAIR, original.as_bytes(), None).0, 401);
    let secret = invite["secret"].as_str().unwrap();
    let invalid = p.check(
        1,
        "POST",
        ISSUE,
        Some(json!({"scope":"/task/selected/","grant_seconds":secret})),
        400,
    );
    assert!(!invalid.to_string().contains(secret));
    let other = Project::new();
    other.bootstrap();
    other.check(2, "POST", PAIR, Some(pair_body(&invite)), 403);
    p.check(2, "GET", "/nodes/selected", None, 404);
    p.check(1, "POST", APPROVE, Some(approve_body(&invite, 2)), 403);

    let barrier = std::sync::Barrier::new(2);
    let run = |actor| {
        let body = pair_body(&invite).to_string();
        let signature = p.signed(actor, "POST", PAIR, body.as_bytes());
        let (status, result) = p.send("POST", PAIR, body.as_bytes(), Some(&signature));
        (status, actor, result)
    };
    let mut attempts = std::thread::scope(|threads| {
        let one = threads.spawn(|| {
            barrier.wait();
            run(2)
        });
        barrier.wait();
        [run(3), one.join().unwrap()]
    });
    attempts.sort_by_key(|attempt| attempt.0);
    let [(200, winner, result), (403, loser, _)] = attempts else {
        panic!("expected one successful pairing")
    };
    let pair: Value = serde_json::from_str(&result).unwrap();
    assert_eq!(pair["browser_key"], pubkey(winner));
    assert_eq!(pair["invitation_id"], invite["invitation_id"]);
    assert_eq!(pair["expires_at"], invite["expires_at"]);
    assert!(pair.get("secret").is_none());
    p.check(winner, "GET", "/nodes/selected", None, 404);
    p.check(1, "POST", APPROVE, Some(approve_body(&invite, loser)), 403);
    let approved = p.check(1, "POST", APPROVE, Some(approve_body(&invite, winner)), 200);
    assert_eq!(approved["browser_key"], pubkey(winner));
    assert!(approved["grant_id"].is_string());
    assert_eq!(
        p.check(1, "POST", APPROVE, Some(approve_body(&invite, winner)), 200),
        approved
    );
    assert_eq!(
        p.check(winner, "POST", RECEIPT, Some(lookup(&invite)), 200),
        approved
    );
    let body = lookup(&invite).to_string();
    let signature = p.signed(winner, "POST", RECEIPT, body.as_bytes());
    assert_eq!(
        p.send("POST", RECEIPT, body.as_bytes(), Some(&signature)).0,
        200
    );
    assert_eq!(
        p.send("POST", RECEIPT, body.as_bytes(), Some(&signature)).0,
        409
    );
    let fresh = p.signed(winner, "POST", RECEIPT, body.as_bytes());
    assert_eq!(
        p.send("POST", RECEIPT, body.as_bytes(), Some(&fresh)).0,
        200
    );
    p.check(loser, "POST", RECEIPT, Some(lookup(&invite)), 403);
    p.check(loser, "POST", PAIR, Some(pair_body(&invite)), 403);
    p.check(winner, "GET", "/nodes/selected", None, 200);
    p.check(winner, "GET", "/nodes/sibling", None, 404);
    p.check(
        winner,
        "POST",
        "/tasks/selected/claim",
        Some(json!({"lease_seconds":60})),
        403,
    );
    p.check(
        winner,
        "POST",
        ISSUE,
        Some(json!({"scope":"/task/selected/"})),
        403,
    );
}

#[test]
fn cancellation_revocation_and_scope_validation() {
    let p = Project::new();
    p.bootstrap();
    node(&p, "selected", "/spec/selected/");
    node(&p, "sibling", "/spec/sibling/");
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id":"issuer","parent_id":"root-spec","recipient":pubkey(2),
            "branch":"/spec/selected/","actions":["read"],"delegable":true
        })),
        201,
    );
    p.check(
        2,
        "POST",
        ISSUE,
        Some(json!({"scope":"/spec/sibling/"})),
        403,
    );
    p.check(2, "POST", ISSUE, Some(json!({"scope":"/spec/"})), 400);
    p.check(
        2,
        "POST",
        ISSUE,
        Some(json!({"scope":"/spec/selected/","actions":["write"]})),
        400,
    );
    let cancelled = issue(&p, 2, "/spec/selected/");
    p.check(3, "POST", PAIR, Some(pair_body(&cancelled)), 200);
    p.check(3, "POST", CANCEL, Some(lookup(&cancelled)), 403);
    p.check(2, "POST", CANCEL, Some(lookup(&cancelled)), 200);
    p.check(2, "POST", APPROVE, Some(approve_body(&cancelled, 3)), 403);
    p.check(3, "POST", PAIR, Some(pair_body(&cancelled)), 403);

    let revoked = issue(&p, 2, "/spec/selected/");
    p.check(3, "POST", PAIR, Some(pair_body(&revoked)), 200);
    p.check(1, "POST", "/grants/issuer/revoke", None, 200);
    p.check(2, "POST", APPROVE, Some(approve_body(&revoked, 3)), 403);
    p.check(3, "GET", "/nodes/selected", None, 404);

    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id":"other-issuer","parent_id":"root-spec","recipient":pubkey(4),
            "branch":"/spec/selected/","actions":["read"],"delegable":true
        })),
        201,
    );
    let revoked_key = issue(&p, 4, "/spec/selected/");
    let approved = issue(&p, 4, "/spec/selected/");
    p.check(3, "POST", PAIR, Some(pair_body(&approved)), 200);
    p.check(4, "POST", APPROVE, Some(approve_body(&approved, 3)), 200);
    p.check(3, "GET", "/nodes/selected", None, 200);
    p.check(1, "POST", &format!("/keys/{}/revoke", pubkey(4)), None, 200);
    p.check(5, "POST", PAIR, Some(pair_body(&revoked_key)), 403);
    p.check(3, "POST", RECEIPT, Some(lookup(&approved)), 403);
    p.check(3, "GET", "/nodes/selected", None, 404);
}
