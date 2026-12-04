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
        p.check(
            owner,
            "POST",
            "/tasks/race/ack",
            Some(json!({"revision":revision,"token":lease["token"]})),
            200,
        );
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
