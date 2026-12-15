use std::sync::atomic::{AtomicU64, Ordering};

use rusqlite::Connection;
use serde_json::{Value, json};

use crate::{Failure, MIGRATIONS, Reply, Request, authority::rdf_validation_tests::Sqlite};

const PR: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

fn call(db: &Sqlite, method: &str, route: &str, body: Value) -> Result<Reply, Failure> {
    static EVENT: AtomicU64 = AtomicU64::new(1);
    crate::dispatch_bound_project(
        db,
        &Request {
            method: method.into(),
            route: route.into(),
            body: body.to_string().into_bytes(),
            principal: PR.into(),
            event_id: format!("{:064x}", EVENT.fetch_add(1, Ordering::Relaxed)),
            valid_until: 160,
            now: 100,
            operator: PR.into(),
        },
        "fixture",
        100_000_000,
        None,
    )
}

fn check(report: &Value, name: &str) -> Value {
    report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["check"] == name)
        .unwrap()["status"]
        .clone()
}

#[test]
fn signed_preflight_reuses_builder_gates_without_mutating_task() {
    let db = Sqlite(Connection::open_in_memory().unwrap());
    for migration in MIGRATIONS {
        db.0.execute_batch(migration).unwrap();
    }
    call(&db, "POST", "/bootstrap", json!({"recipient":PR})).unwrap();
    call(
        &db,
        "POST",
        "/nodes",
        json!({"id":"job","path":"/task/job/","title":"Job"}),
    )
    .unwrap();
    call(&db, "POST", "/tasks/job/accept", json!({})).unwrap();
    let route = "/tasks/job/preflight?role=builder&revision=1";
    let changes = db.0.total_changes();
    let response = call(&db, "GET", route, Value::Null).unwrap().body;
    assert_eq!(response["format"], "role-preflight-v1");
    assert_eq!(check(&response, "authority"), "pass");
    assert_eq!(check(&response, "revision"), "pass");
    assert_eq!(check(&response, "prerequisites"), "pass");
    assert_eq!(db.0.total_changes(), changes);
    let stale = call(
        &db,
        "GET",
        "/tasks/job/preflight?role=builder&revision=2",
        Value::Null,
    )
    .unwrap()
    .body;
    assert_eq!(check(&stale, "revision"), "failed");
    assert_eq!(check(&stale, "authority"), "unavailable");
}
