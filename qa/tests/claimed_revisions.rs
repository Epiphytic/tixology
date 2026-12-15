mod common;

use std::{sync::Barrier, thread};

use common::{Project, pubkey};
use serde_json::{Value, json};

fn invoke(p: &Project, key: u8, method: &str, path: &str, body: Value) -> (u16, Value) {
    let body = body.to_string();
    let header = p.signed(key, method, path, body.as_bytes());
    let (status, result) = p.send(method, path, body.as_bytes(), Some(&header));
    (status, serde_json::from_str(&result).unwrap())
}

#[test]
fn concurrent_claim_edit_and_completion_observe_committed_revisions() {
    let p = Project::new();
    p.bootstrap();
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":"race","path":"/task/race/","title":"Before claim"})),
        201,
    );
    for key in [2, 3] {
        p.check(
            1,
            "POST",
            "/grants",
            Some(json!({
                "id":format!("worker-{key}"),"parent_id":"root-task","recipient":pubkey(key),
                "branch":"/task/race/","actions":["read","write","claim"]
            })),
            201,
        );
    }
    let barrier = Barrier::new(3);
    let (a, b, edit) = thread::scope(|scope| {
        let claim = |key| {
            barrier.wait();
            invoke(
                &p,
                key,
                "POST",
                "/tasks/race/claim",
                json!({"lease_seconds":60}),
            )
        };
        let a = scope.spawn(move || claim(2));
        let b = scope.spawn(move || claim(3));
        let edit = scope.spawn(|| {
            barrier.wait();
            invoke(
                &p,
                1,
                "PATCH",
                "/nodes/race",
                json!({"expected_version":1,"title":"Edited"}),
            )
        });
        (a.join().unwrap(), b.join().unwrap(), edit.join().unwrap())
    });
    let (owner, lease) = match (a, b) {
        ((200, lease), (409, _)) => (2, lease),
        ((409, _), (200, lease)) => (3, lease),
        results => panic!("expected exactly one claim: {results:?}"),
    };
    assert_eq!(
        lease["task"]["title"],
        if edit.0 == 200 {
            "Edited"
        } else {
            "Before claim"
        }
    );
    let initial = p.check(owner, "GET", "/tasks/race/why", None, 200);
    assert_eq!(initial["work_revision"], lease["revision"]);
    assert_eq!(initial["resumable"], true);
    let barrier = Barrier::new(2);
    let (completed, proposal) = thread::scope(|scope| {
        let completed = scope.spawn(|| {
            barrier.wait();
            invoke(
                &p,
                owner,
                "POST",
                "/tasks/race/complete",
                json!({"token":lease["token"], "revision":lease["revision"]}),
            )
        });
        let proposal = scope.spawn(|| {
            barrier.wait();
            invoke(
                &p,
                1,
                "PATCH",
                "/nodes/race",
                json!({"revision":lease["revision"],"title":"Proposed"}),
            )
        });
        (completed.join().unwrap(), proposal.join().unwrap())
    });
    let effective = if completed.0 == 200 {
        assert_eq!(proposal.0, 409);
        lease["revision"].clone()
    } else {
        assert_eq!((completed.0, proposal.0), (409, 200));
        let revision = &proposal.1["pending_revision"]["revision"];
        let pending = p.check(owner, "GET", "/tasks/race/why", None, 200);
        assert_eq!(pending["work_revision"], lease["revision"]);
        p.check(
            owner,
            "POST",
            "/tasks/race/ack",
            Some(json!({"revision":revision,"token":lease["token"]})),
            200,
        );
        let revised = p.check(owner, "GET", "/tasks/race/why", None, 200);
        assert_eq!(revised["work_revision"], *revision);
        p.check(
            owner,
            "POST",
            "/tasks/race/complete",
            Some(json!({"revision":revision,"token":lease["token"]})),
            200,
        );
        revision.clone()
    };
    let recorded = p.check(
        1,
        "GET",
        &format!("/tasks/race/revision/{effective}"),
        None,
        200,
    );
    assert_eq!(recorded["completion"]["generation"], lease["generation"]);
    assert_eq!(recorded["completion"]["owner"], pubkey(owner));
}

#[test]
fn a_revoked_proposal_write_grant_no_longer_blocks_completion() {
    let p = Project::new();
    p.bootstrap();
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":"provenance","path":"/task/provenance/","title":"Current work"})),
        201,
    );
    for (issuer, id, parent, recipient, actions) in [
        (1, "parent", "root-task", 2, vec!["read", "write", "claim"]),
        (1, "a-write", "root-task", 2, vec!["write"]),
        (
            1,
            "worker-independent",
            "root-task",
            3,
            vec!["read", "claim"],
        ),
        (2, "a-worker-parent", "parent", 3, vec!["claim"]),
    ] {
        p.check(
            issuer,
            "POST",
            "/grants",
            Some(json!({
                "id":id,"parent_id":parent,"recipient":pubkey(recipient),
                "branch":"/task/provenance/","actions":actions
            })),
            201,
        );
    }
    let lease = p.check(
        3,
        "POST",
        "/tasks/claim-next",
        Some(json!({"lease_seconds":60})),
        200,
    );
    assert_eq!(lease["claim_grant_id"], "a-worker-parent");
    p.check(
        2,
        "PATCH",
        "/nodes/provenance",
        Some(json!({"revision":1,"title":"Pending instructions"})),
        200,
    );
    p.check(1, "POST", "/grants/a-write/revoke", None, 200);
    // The parent still holds an alternative write grant, but it cannot
    // retroactively supply the provenance of the earlier proposal.
    p.check(
        3,
        "POST",
        "/tasks/provenance/ack",
        Some(json!({"token":lease["token"],"revision":2})),
        409,
    );
    let completed = p.check(
        3,
        "POST",
        "/tasks/provenance/complete",
        Some(json!({"token":lease["token"],"revision":1})),
        200,
    );
    assert_eq!(completed["title"], "Current work");
}

#[test]
fn claim_enrollment_returns_only_the_bound_grant_to_its_holder_or_issuer() {
    let p = Project::new();
    p.bootstrap();
    for id in ["enrollment", "other"] {
        p.check(
            1,
            "POST",
            "/nodes",
            Some(json!({"id":id,"path":format!("/task/{id}/"),"title":"Claim enrollment"})),
            201,
        );
    }

    let mut bound = Value::Null;
    for (issuer, id, parent, recipient, branch, actions) in [
        (
            1,
            "parent",
            "root-task",
            2,
            "/task/enrollment/",
            vec!["read", "claim"],
        ),
        (
            1,
            "alternative",
            "root-task",
            3,
            "/task/",
            vec!["read", "claim"],
        ),
        (1, "reader", "root-task", 4, "/task/", vec!["read"]),
        (
            2,
            "bound",
            "parent",
            3,
            "/task/enrollment/",
            vec!["read", "claim"],
        ),
    ] {
        let grant = p.check(
            issuer,
            "POST",
            "/grants",
            Some(json!({
                "id":id,"parent_id":parent,"recipient":pubkey(recipient),
                "branch":branch,"actions":actions
            })),
            201,
        );
        if id == "bound" {
            bound = grant;
        }
    }
    let lease = p.check(
        3,
        "POST",
        "/tasks/enrollment/claim",
        Some(json!({"lease_seconds":60})),
        200,
    );
    let generation = lease["generation"].as_str().unwrap();
    let claim_id = lease["claim_id"].as_str().unwrap();
    assert_eq!(lease["claim_grant_id"], "bound");
    let exact = format!(
        "/tasks/enrollment/claim-enrollment?grant=bound&generation={generation}&claim_id={claim_id}"
    );
    let expected =
        json!({"task_id":"enrollment","generation":generation,"claim_id":claim_id,"grant":bound});
    for principal in [2, 3] {
        assert_eq!(p.check(principal, "GET", &exact, None, 200), expected);
    }
    let reordered = format!(
        "/tasks/enrollment/claim-enrollment?claim_id={claim_id}&generation={generation}&grant=bound"
    );
    assert_eq!(p.check(3, "GET", &reordered, None, 200), expected);
    let signature = p.signed(3, "GET", &exact, b"");
    assert_eq!(p.send("GET", &reordered, b"", Some(&signature)).0, 401);
    assert_eq!(p.send("GET", &exact, b"", None).0, 401);
    let hidden = p.check(4, "GET", &exact, None, 404);
    for (principal, route) in [
        (1, exact.clone()),
        (
            3,
            format!(
                "/tasks/other/claim-enrollment?grant=bound&generation={generation}&claim_id={claim_id}"
            ),
        ),
        (
            3,
            format!(
                "/tasks/enrollment/claim-enrollment?grant=alternative&generation={generation}&claim_id={claim_id}"
            ),
        ),
        (
            3,
            format!(
                "/tasks/enrollment/claim-enrollment?grant=bound&generation=wrong&claim_id={claim_id}"
            ),
        ),
        (
            3,
            format!(
                "/tasks/enrollment/claim-enrollment?grant=bound&generation={generation}&claim_id=wrong"
            ),
        ),
        (3, format!("{exact}&grant=alternative")),
        (3, "/tasks/enrollment/claim-enrollment?grant=bound".into()),
    ] {
        assert_eq!(p.check(principal, "GET", &route, None, 404), hidden);
    }
    p.check(1, "POST", "/grants/parent/revoke", None, 200);
    assert_eq!(p.check(3, "GET", &exact, None, 404), hidden);
}
