use std::sync::atomic::{AtomicU64, Ordering};

use rusqlite::Connection;
use serde_json::{Value, json};

use crate::{Failure, MIGRATIONS, Reply, Request, authority::rdf_validation_tests::Sqlite};

const ACCOUNT: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

fn call(db: &Sqlite, now: i64, method: &str, route: &str, body: Value) -> Result<Reply, Failure> {
    static EVENT: AtomicU64 = AtomicU64::new(1);
    crate::dispatch_bound_project(
        db,
        &Request {
            method: method.into(),
            route: route.into(),
            body: body.to_string().into_bytes(),
            principal: ACCOUNT.into(),
            event_id: format!("{:064x}", EVENT.fetch_add(1, Ordering::Relaxed)),
            valid_until: now + 60,
            now,
            operator: ACCOUNT.into(),
        },
        "fixture",
        now * 1_000_000,
        None,
    )
}

fn fixture(schema: usize) -> Sqlite {
    let db = Sqlite(Connection::open_in_memory().unwrap());
    for migration in &MIGRATIONS[..schema] {
        db.0.execute_batch(migration).unwrap();
    }
    call(&db, 100, "POST", "/bootstrap", json!({"recipient":ACCOUNT})).unwrap();
    db
}

fn task(db: &Sqlite, id: &str, priority: u8) {
    call(
        db,
        100,
        "POST",
        "/nodes",
        json!({
            "id": id, "path": format!("/task/{id}/"), "title": id, "priority": priority,
            "document": {"due_date": "2099-01-01"}
        }),
    )
    .unwrap();
    call(db, 100, "POST", &format!("/tasks/{id}/accept"), json!({})).unwrap();
}

fn ids(db: &Sqlite, now: i64) -> Vec<String> {
    call(db, now, "GET", "/tasks/ready", Value::Null)
        .unwrap()
        .body
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn deferral_uses_server_time_and_restores_priority_and_watch() {
    let db = fixture(MIGRATIONS.len());
    task(&db, "high", 240);
    task(&db, "low", 1);
    crate::drain_watch_events(&db).unwrap();
    let input = json!({"until":110,"reason":"Waiting on confirmation","expected_sequence":0,"operation_key":"first"});
    let route = "/tasks/high/defer";
    assert_eq!(
        call(&db, 100, "POST", route, input.clone()).unwrap().body["sequence"],
        1
    );
    assert_eq!(crate::next_deadline(&db).unwrap(), Some(110));
    assert!(
        crate::drain_watch_events(&db)
            .unwrap()
            .iter()
            .any(|event| event.id == "high" && event.status == "deferred")
    );
    assert_eq!(ids(&db, 109), ["low"]);
    assert_eq!(
        call(
            &db,
            109,
            "POST",
            "/tasks/high/claim",
            json!({"lease_seconds":2})
        )
        .unwrap_err()
        .status,
        409
    );
    assert_eq!(ids(&db, 110), ["high", "low"]);
    assert_eq!(
        call(&db, 110, "GET", "/tasks/high/status", Value::Null)
            .unwrap()
            .body["status"],
        "open"
    );
    crate::reap_expired(&db, 110).unwrap();
    let events = crate::drain_watch_events(&db).unwrap();
    assert!(
        events
            .iter()
            .any(|event| event.id == "high" && event.status == "open")
    );
    assert!(
        events
            .iter()
            .any(|event| event.id == "high" && event.status == "ready")
    );
    assert_eq!(
        call(&db, 111, "POST", route, input).unwrap().body["sequence"],
        1
    );
    assert_eq!(ids(&db, 111), ["high", "low"]);
    assert_eq!(
        call(&db, 111, "GET", "/nodes/high", Value::Null)
            .unwrap()
            .body["document"]["due_date"],
        "2099-01-01"
    );
}
