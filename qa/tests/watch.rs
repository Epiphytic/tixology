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
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    for (key, id, parent, expiry) in [
        (2, "parent", "root-task", None),
        (3, "child", "parent", None),
        (4, "short", "root-task", Some(now + 3)),
    ] {
        p.check(if key==3 {2} else {1},"POST","/grants",Some(json!({"id":id,"recipient":pubkey(key),"parent_id":parent,"branch":"/task/parser/","actions":["read"],"expires_at":expiry})),201);
    }
    let mut control = Watch::connect(&p, 1, "/watch?task=parser");
    let mut revoked = Watch::connect(&p, 3, "/watch?task=parser");
    let mut expired = Watch::connect(&p, 4, "/watch?branch=/task/parser/");
    p.check(1, "POST", "/grants/parent/revoke", None, 200);
    std::thread::sleep(Duration::from_secs(3));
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
