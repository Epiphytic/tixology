mod common;
#[path = "common/socket.rs"]
mod socket;
pub use common::Project;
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
    assert_eq!(p.check(1, "GET", "/tasks/parser/status", None, 200), event);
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
    let mut revoked = Watch::connect(&p, 3, "/watch?task=parser");
    let mut expired = Watch::connect(&p, 4, "/watch?branch=/task/parser/");
    p.check(1, "POST", "/grants/parent/revoke", None, 200);
    std::thread::sleep(Duration::from_secs(3));
    claim(&p, "parser", 30);
    revoked.expect_quiet_or_closed();
    expired.expect_quiet_or_closed();
}
