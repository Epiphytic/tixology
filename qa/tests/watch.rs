mod common;
#[path = "common/socket.rs"]
mod socket;
use common::Project;
use common::pubkey;
use serde_json::json;
use socket::Watch;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn task(p: &Project, id: &str) {
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":id,"path":format!("/task/{id}/"),"title":id})),
        201,
    );
}

fn claim(p: &Project, id: &str, seconds: u32) -> serde_json::Value {
    p.check(
        1,
        "POST",
        &format!("/tasks/{id}/claim"),
        Some(json!({"lease_seconds":seconds})),
        200,
    )["token"]
        .clone()
}

fn complete(p: &Project, id: &str) {
    let token = claim(p, id, 30);
    p.check(
        1,
        "POST",
        &format!("/tasks/{id}/complete"),
        Some(json!({"token":token})),
        200,
    );
}

#[test]
fn filtered_watch_survives_irrelevant_and_failed_mutations_and_refreshes() {
    let p = Project::new();
    p.bootstrap();
    task(&p, "parser");
    task(&p, "sibling");
    let mut ws = Watch::connect(&p, 1, "/watch?branch=/task/parser/&status=completed");
    complete(&p, "sibling");
    let token = claim(&p, "parser", 30);
    p.check(
        1,
        "POST",
        "/tasks/parser/complete",
        Some(json!({"token":"wrong"})),
        409,
    );
    p.check(
        1,
        "POST",
        "/tasks/parser/complete",
        Some(json!({"token":token})),
        200,
    );
    let event = ws.event();
    assert_eq!(
        event,
        json!({"id":"parser","path":"/task/parser/","status":"completed"})
    );
    drop(ws);
    let _again = Watch::connect(&p, 1, "/watch?task=parser");
    let mut status = p.check(1, "GET", "/tasks/parser/status", None, 200);
    assert_eq!(
        status.as_object_mut().unwrap().remove("dependency_blocked"),
        Some(json!(false))
    );
    assert_eq!(status, event);
}

#[test]
fn watch_reports_background_lease_expiry() {
    let p = Project::new();
    p.bootstrap();
    task(&p, "parser");
    let mut ws = Watch::connect(&p, 1, "/watch?task=parser");
    claim(&p, "parser", 1);
    assert_eq!(ws.event()["status"], "claimed");
    assert_eq!(ws.event()["status"], "open");
}

#[test]
fn delivery_rechecks_ancestor_revocation_and_expiry() {
    let p = Project::new();
    p.bootstrap();
    task(&p, "parser");
    for (key, id, parent) in [(2, "parent", "root-task"), (3, "child", "parent")] {
        p.check(if key==3 {2} else {1},"POST","/grants",Some(json!({"id":id,"recipient":pubkey(key),"parent_id":parent,"branch":"/task/parser/","actions":["read"],"expires_at":null})),201);
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let expiry = now + 10;
    p.check(1,"POST","/grants",Some(json!({"id":"short","recipient":pubkey(4),"parent_id":"root-task","branch":"/task/parser/","actions":["read"],"expires_at":expiry})),201);
    let mut expired = Watch::connect(&p, 4, "/watch?branch=/task/parser/");
    let mut control = Watch::connect(&p, 1, "/watch?task=parser");
    let mut revoked = Watch::connect(&p, 3, "/watch?task=parser");
    p.check(1, "POST", "/grants/parent/revoke", None, 200);
    let deadline = UNIX_EPOCH + Duration::from_secs(expiry + 1);
    if let Ok(remaining) = deadline.duration_since(SystemTime::now()) {
        std::thread::sleep(remaining);
    }
    claim(&p, "parser", 30);
    assert_eq!(control.event()["status"], "claimed");
    revoked.expect_access_ended();
    expired.expect_access_ended();
}

#[test]
#[ignore = "run with python3 qa/profile.py --watches"]
fn watch_delivery_profile() {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Instant;

    let p = Project::new();
    p.bootstrap();
    let mut clients: Vec<_> = (0..16)
        .map(|_| Watch::connect(&p, 1, "/watch?branch=/task/&status=open"))
        .collect();
    let url = p.0.strip_prefix("http://").unwrap();
    let (host, project) = url.split_once('/').unwrap();
    let mut samples = Vec::new();
    for i in 0..101 {
        let id = format!("sample-{i}");
        let body = json!({"id":id,"title":id,"path":format!("/task/{id}/")}).to_string();
        let auth = p.signed(1, "POST", "/nodes", body.as_bytes());
        let request = format!(
            "POST /{project}/nodes HTTP/1.1\r\nHost: {host}\r\nAuthorization: {auth}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let mut stream = TcpStream::connect(host).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let start = Instant::now();
        stream.write_all(request.as_bytes()).unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 201"), "{response}");
        for client in &mut clients {
            assert_eq!(client.event()["id"], id);
        }
        if i > 0 {
            samples.push(start.elapsed().as_micros());
        }
    }
    samples.sort_unstable();
    println!(
        "commit and deliver to 16 sockets, 100 samples: p50={} us p95={} us",
        samples[49], samples[94]
    );
}

#[test]
fn failed_handoff_publishes_no_transient_child() {
    let p = Project::new();
    p.bootstrap();
    task(&p, "parent");
    let mut ws = Watch::connect(&p, 1, "/watch?branch=/task/parent/&status=open");
    let handoff = json!({
        "idempotency_key":"bad-handoff","parent_id":"parent","assignee":pubkey(2),
        "task":{"id":"phantom","path":"/task/parent/phantom/","title":"Rollback"},
        "grants":[{"id":"too-broad","parent_id":"root-task","branch":"/task/","actions":["claim"]}]
    });
    p.check(1, "POST", "/tasks/handoff", Some(handoff), 403);
    p.check(1, "GET", "/nodes/phantom", None, 404);
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":"kept","path":"/task/parent/kept/","title":"Committed"})),
        201,
    );
    assert_eq!(ws.event()["id"], "kept");
}

#[test]
fn scoped_queue_watch_wakes_when_an_unreadable_dependency_completes() {
    let p = Project::new();
    p.bootstrap();
    task(&p, "queued");
    task(&p, "private-dependency");
    p.check(
        1,
        "POST",
        "/edges",
        Some(json!({
            "from_id":"queued", "to_id":"private-dependency", "kind":"depends_on"
        })),
        201,
    );
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id":"scoped-queue", "recipient":pubkey(2), "parent_id":"root-task",
            "branch":"/task/queued/", "actions":["read","claim"]
        })),
        201,
    );
    let mut queue = Watch::connect(&p, 2, "/watch?queue=tasks");
    assert!(
        p.check(
            2,
            "POST",
            "/tasks/claim-next",
            Some(json!({"lease_seconds":30})),
            200
        )
        .is_null()
    );
    complete(&p, "private-dependency");
    assert_eq!(
        queue.event(),
        json!({"id":"queued","path":"/task/queued/","status":"ready"})
    );
    assert_eq!(
        p.check(
            2,
            "POST",
            "/tasks/claim-next",
            Some(json!({"lease_seconds":30})),
            200
        )["task"]["id"],
        "queued"
    );
}

#[test]
fn queue_watch_closes_when_its_only_grant_is_revoked_without_a_lease() {
    let p = Project::new();
    p.bootstrap();
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id":"revocable", "recipient":pubkey(2), "parent_id":"root-task",
            "branch":"/task/scoped/", "actions":["read","claim"]
        })),
        201,
    );
    let mut watch = Watch::connect(&p, 2, "/watch?queue=tasks");
    p.check(1, "POST", "/grants/revocable/revoke", None, 200);
    watch.expect_access_ended();
}

#[test]
fn scoped_task_status_tracks_claimant_reassignment_and_expiry() {
    let p = Project::new();
    p.bootstrap();
    task(&p, "parser");
    task(&p, "sibling");
    for (id, key, actions) in [
        ("claimant", 2, json!(["claim", "read"])),
        ("viewer", 3, json!(["read"])),
    ] {
        p.check(
            1,
            "POST",
            "/grants",
            Some(json!({
                "id":id,"parent_id":"root-task","recipient":pubkey(key),
                "branch":"/task/parser/","actions":actions
            })),
            201,
        );
    }
    let read = || p.check(3, "GET", "/tasks/parser/status", None, 200);
    let open =
        json!({"id":"parser","path":"/task/parser/","status":"open","dependency_blocked":false});
    assert_eq!(read(), open);
    let first = p.check(
        1,
        "POST",
        "/tasks/parser/claim",
        Some(json!({"lease_seconds":30})),
        200,
    );
    assert_eq!(
        read(),
        json!({
            "id":"parser","path":"/task/parser/","status":"claimed","dependency_blocked":false,
            "claimant":pubkey(1),"generation":first["generation"],"expires_at":first["expires_at"]
        })
    );
    p.check(3, "GET", "/tasks/sibling/status", None, 404);
    p.check(
        1,
        "POST",
        "/tasks/parser/reassign",
        Some(json!({"assignee":pubkey(2),"revision":1,"token":first["token"]})),
        200,
    );
    assert_eq!(read(), open);
    let next = p.check(
        2,
        "POST",
        "/tasks/parser/claim",
        Some(json!({"lease_seconds":3})),
        200,
    );
    assert_ne!(first["generation"], next["generation"]);
    assert_eq!(
        read(),
        json!({
            "id":"parser","path":"/task/parser/","status":"claimed","dependency_blocked":false,
            "claimant":pubkey(2),"generation":next["generation"],"expires_at":next["expires_at"]
        })
    );
    let until = std::time::Instant::now() + Duration::from_secs(7);
    while read() != open {
        assert!(
            std::time::Instant::now() < until,
            "status retained an expired lease"
        );
        std::thread::sleep(Duration::from_millis(40));
    }
    p.check(1, "POST", "/grants/viewer/revoke", Some(json!({})), 200);
    p.check(3, "GET", "/tasks/parser/status", None, 404);
}

#[test]
fn owner_release_is_replayable_and_cannot_remove_a_reclaimed_lease() {
    let p = Project::new();
    p.bootstrap();
    task(&p, "release");
    let path = "/tasks/release/release";
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id":"releaser-peer","parent_id":"root-task","recipient":pubkey(2),
            "branch":"/task/release/","actions":["read","claim"]
        })),
        201,
    );
    let mut watch = Watch::connect(&p, 1, "/watch?task=release");
    let lease = p.check(
        1,
        "POST",
        "/tasks/release/claim",
        Some(json!({"lease_seconds":60})),
        200,
    );
    assert_eq!(watch.event()["status"], "claimed");
    let input = json!({"token":lease["token"],"claim_id":lease["claim_id"],"generation":lease["generation"],
        "revision":lease["revision"],"operation_id":"release-fixture"});
    p.check(2, "POST", path, Some(input.clone()), 409);
    let mut stale = input.clone();
    stale["revision"] = json!(999);
    p.check(1, "POST", path, Some(stale), 409);
    let mut stale = input.clone();
    stale["token"] = json!("bad");
    p.check(1, "POST", path, Some(stale), 409);
    let wire = input.to_string();
    let signed = p.signed(1, "POST", path, wire.as_bytes());
    let (code, response) = p.send("POST", path, wire.as_bytes(), Some(&signed));
    assert_eq!(code, 200, "{response}");
    let receipt: serde_json::Value = serde_json::from_str(&response).unwrap();
    assert!(receipt.get("token").is_none());
    assert_eq!(receipt["status"], "released");
    assert_eq!(watch.event()["status"], "open");
    let next = p.check(
        2,
        "POST",
        "/tasks/release/claim",
        Some(json!({"lease_seconds":30})),
        200,
    );
    assert_ne!(next["generation"], lease["generation"]);
    assert_eq!(watch.event()["status"], "claimed");
    assert_eq!(
        p.check(
            1,
            "GET",
            "/tasks/release/release/release-fixture",
            None,
            200
        ),
        receipt
    );
    p.check(
        2,
        "GET",
        "/tasks/release/release/release-fixture",
        None,
        404,
    );
    let (code, response) = p.send("POST", path, wire.as_bytes(), Some(&signed));
    assert_eq!(code, 200, "{response}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&response).unwrap(),
        receipt
    );
    assert_eq!(
        p.check(2, "GET", "/tasks/release/status", None, 200)["generation"],
        next["generation"]
    );
}

#[test]
fn owner_release_preserves_assignment_and_pending_revision() {
    let p = Project::new();
    p.bootstrap();
    task(&p, "assigned");
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id":"assigned-worker","parent_id":"root-task","recipient":pubkey(2),
            "branch":"/task/assigned/","actions":["read","claim"]
        })),
        201,
    );
    p.check(
        1,
        "POST",
        "/tasks/assigned/reassign",
        Some(json!({"assignee":pubkey(2)})),
        200,
    );
    let lease = p.check(
        2,
        "POST",
        "/tasks/assigned/claim",
        Some(json!({"lease_seconds":60})),
        200,
    );
    let renewal = p.check(
        2,
        "POST",
        "/tasks/assigned/heartbeat",
        Some(json!({
            "token":lease["token"],"lease_seconds":1
        })),
        200,
    );
    assert_eq!(renewal["expires_at"], lease["expires_at"]);
    let proposal = p.check(
        1,
        "PATCH",
        "/nodes/assigned",
        Some(json!({
            "revision":lease["revision"],"title":"Pending revision"
        })),
        200,
    );
    assert!(!proposal["pending_revision"]["revision"].is_null());
    let before = p.check(1, "GET", "/tasks/assigned/why", None, 200);
    p.check(
        2,
        "POST",
        "/tasks/assigned/release",
        Some(json!({
            "token":lease["token"],"claim_id":lease["claim_id"],"generation":lease["generation"],
            "revision":lease["revision"],"operation_id":"assigned-release"
        })),
        200,
    );
    let after = p.check(1, "GET", "/tasks/assigned/why", None, 200);
    assert_eq!(after["work_revision"], before["work_revision"]);
    assert_eq!(after["pending_revision"], before["pending_revision"]);
    let status = p.check(1, "GET", "/tasks/assigned/status", None, 200);
    p.check(
        1,
        "POST",
        "/tasks/assigned/claim",
        Some(json!({"lease_seconds":30})),
        409,
    );
    let reclaimed = p.check(
        2,
        "POST",
        "/tasks/assigned/claim",
        Some(json!({"lease_seconds":30})),
        200,
    );
    assert_eq!(reclaimed["task"]["assignee"], pubkey(2));
    assert_eq!(status["status"], "open");
}

#[test]
fn owner_release_rejects_an_expired_claim_and_races_a_reclaim() {
    let p = Project::new();
    p.bootstrap();
    task(&p, "expiring");
    let mut watch = Watch::connect(&p, 1, "/watch?task=expiring");
    let expired = p.check(
        1,
        "POST",
        "/tasks/expiring/claim",
        Some(json!({"lease_seconds":1})),
        200,
    );
    assert_eq!(watch.event()["status"], "claimed");
    assert_eq!(watch.event()["status"], "open");
    p.check(1, "POST", "/tasks/expiring/release", Some(json!({
        "token":expired["token"],"claim_id":expired["claim_id"],"generation":expired["generation"],
        "revision":expired["revision"],"operation_id":"expired"
    })), 409);
    p.check(1, "GET", "/tasks/expiring/release/expired", None, 404);

    task(&p, "race-release");
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id":"race-peer","parent_id":"root-task","recipient":pubkey(2),
            "branch":"/task/race-release/","actions":["read","claim"]
        })),
        201,
    );
    let lease = p.check(
        1,
        "POST",
        "/tasks/race-release/claim",
        Some(json!({"lease_seconds":60})),
        200,
    );
    let input = json!({"token":lease["token"],"claim_id":lease["claim_id"],"generation":lease["generation"],
        "revision":lease["revision"],"operation_id":"race"});
    let barrier = std::sync::Barrier::new(2);
    let (receipt, contender) = std::thread::scope(|scope| {
        let release = scope.spawn(|| {
            barrier.wait();
            p.check(
                1,
                "POST",
                "/tasks/race-release/release",
                Some(input.clone()),
                200,
            )
        });
        let contender = scope.spawn(|| {
            let path = "/tasks/race-release/claim";
            let payload = br#"{"lease_seconds":60}"#;
            let signature = p.signed(2, "POST", path, payload);
            barrier.wait();
            p.send("POST", path, payload, Some(&signature))
        });
        (release.join().unwrap(), contender.join().unwrap())
    });
    let new_lease: serde_json::Value = match contender.0 {
        200 => serde_json::from_str(&contender.1).unwrap(),
        409 => p.check(
            2,
            "POST",
            "/tasks/race-release/claim",
            Some(json!({"lease_seconds":60})),
            200,
        ),
        status => panic!("unexpected contender response {status}: {}", contender.1),
    };
    assert_eq!(
        p.check(1, "POST", "/tasks/race-release/release", Some(input), 200),
        receipt
    );
    assert_eq!(
        p.check(2, "GET", "/tasks/race-release/status", None, 200)["generation"],
        new_lease["generation"]
    );
}
