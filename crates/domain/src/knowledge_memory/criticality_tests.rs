use rusqlite::Connection;

use super::*;
use crate::{MIGRATIONS, Request, authority::rdf_validation_tests::Sqlite};

const ACCOUNT: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const PROJECT: &str = "fixture";

fn memory_request(db: &Sqlite, now: i64, method: &str, path: &str, body: Value) -> Value {
    try_memory_request(db, now, method, path, body)
        .unwrap()
        .body
}

fn try_memory_request(
    db: &Sqlite,
    now: i64,
    method: &str,
    path: &str,
    body: Value,
) -> Result<crate::Reply, Failure> {
    let req = Request {
        method: method.into(),
        route: path.into(),
        body: body.to_string().into_bytes(),
        principal: ACCOUNT.into(),
        event_id: format!("{now:032x}"),
        valid_until: now + 60,
        now,
        operator: ACCOUNT.into(),
    };
    crate::dispatch_bound_project(db, &req, PROJECT, now * 1_000_000, None)
}

#[test]
fn publication_and_new_boundary_are_independent_of_meaningful_edits() {
    let db = Sqlite(Connection::open_in_memory().unwrap());
    for migration in MIGRATIONS {
        db.0.execute_batch(migration).unwrap();
    }
    memory_request(&db, 90, "POST", "/bootstrap", json!({"recipient": ACCOUNT}));
    let record = memory_request(
        &db,
        100,
        "POST",
        "/memory/example",
        json!({"body":"fixture","confidence":"observation","criticality":"critical","new_for":10}),
    );
    assert_eq!(record["new_until"], 110);
    assert_eq!(record["published_at"], 100);
    assert_eq!(record["meaningful_at"], 100);
    assert_eq!(record["meaningful_revision"], 1);

    memory_request(
        &db,
        103,
        "POST",
        "/memory/example/confirm",
        json!({"expected_sequence":0,"criticality":"low"}),
    );
    memory_request(
        &db,
        104,
        "POST",
        "/memory/example/confirm",
        json!({"expected_sequence":1,"lifetime":{"kind":"ttl","seconds":100}}),
    );
    let fresh = memory_request(&db, 109, "GET", "/memory/example", Value::Null);
    assert_eq!(fresh["new"], true);
    assert_eq!(fresh["criticality"], "low");
    assert_eq!(fresh["meaningful_at"], 103);

    memory_request(
        &db,
        110,
        "POST",
        "/memory/example/confirm",
        json!({"expected_sequence":2,"criticality":"high"}),
    );
    let aged = memory_request(&db, 110, "GET", "/memory/example", Value::Null);
    assert_eq!(aged["new"], false);
    assert_eq!(aged["published_at"], 100);
    assert_eq!(aged["meaningful_at"], 110);
    assert_eq!(aged["meaningful_revision"], 3);
    assert_eq!(aged["expires_at"], 204);
}

#[test]
fn schema_117_memory_backfills_existing_publication_without_attributing_a_session() {
    let db = Sqlite(Connection::open_in_memory().unwrap());
    let (upgrade, previous) = MIGRATIONS.split_last().unwrap();
    for migration in previous {
        db.0.execute_batch(migration).unwrap();
    }
    memory_request(&db, 90, "POST", "/bootstrap", json!({"recipient": ACCOUNT}));
    db.0.execute_batch(
        "INSERT INTO knowledge_memory
        (id,scope,body,confidence,evidence,lifetime,author,event_id,created_at,expires_at,
         disposition,reviewer,review_event,reviewed_at)
        VALUES ('legacy','{\"project\":\"fixture\"}','stored','observation','[]',
                '{\"kind\":\"ttl\",\"seconds\":100}', 'author','stored-event',100,200,
                'published','reviewer','review-event',120);",
    )
    .unwrap();
    db.0.execute_batch(upgrade).unwrap();
    let read = memory_request(&db, 130, "GET", "/memory/legacy", Value::Null);
    assert_eq!(read["body"], "stored");
    assert_eq!(read["criticality"], "medium");
    assert_eq!(read["published_at"], 120);
    assert_eq!(read["meaningful_at"], 120);
    assert_eq!(read["meaningful_revision"], 1);
    assert_eq!(read["new"], false);
    assert!(read["origin_session"].is_null());
    assert!(read["revision_session"].is_null());
    assert!(read["review"]["origin_session"].is_null());
    assert_eq!(read["expires_at"], 200);
}

#[test]
fn replacement_inherits_criticality_and_only_opens_an_explicit_new_window() {
    let db = Sqlite(Connection::open_in_memory().unwrap());
    for migration in MIGRATIONS {
        db.0.execute_batch(migration).unwrap();
    }
    memory_request(&db, 90, "POST", "/bootstrap", json!({"recipient": ACCOUNT}));
    memory_request(
        &db,
        100,
        "POST",
        "/memory/example",
        json!({"body":"fixture","confidence":"observation","criticality":"critical","new_for":10}),
    );
    memory_request(
        &db,
        103,
        "POST",
        "/memory/example/replace",
        json!({"expected_sequence":0,"replacement_id":"successor",
               "replacement":{"body":"replacement","confidence":"observation"}}),
    );
    let inherited = memory_request(&db, 104, "GET", "/memory/successor", Value::Null);
    assert_eq!(inherited["criticality"], "critical");
    assert_eq!(inherited["published_at"], 103);
    assert_eq!(inherited["new"], false);
    assert!(inherited["new_until"].is_null());
    memory_request(
        &db,
        105,
        "POST",
        "/memory/successor/replace",
        json!({"expected_sequence":0,"replacement_id":"override",
               "replacement":{"body":"replacement","confidence":"observation",
                              "criticality":"low","new_for":5}}),
    );
    let overridden = memory_request(&db, 106, "GET", "/memory/override", Value::Null);
    assert_eq!(overridden["criticality"], "low");
    assert_eq!(overridden["new_until"], 110);
    assert_eq!(overridden["new"], true);
}

#[test]
fn stale_session_proof_fails_closed_and_fresh_retry_cannot_republish() {
    let db = Sqlite(Connection::open_in_memory().unwrap());
    for migration in MIGRATIONS {
        db.0.execute_batch(migration).unwrap();
    }
    memory_request(&db, 90, "POST", "/bootstrap", json!({"recipient": ACCOUNT}));
    let route = "/memory/expiry";
    let body = json!({"body":"fixture","confidence":"observation","criticality":"critical"});
    let (audience, bytes) =
        tixology_identity::memory_session::statement(PROJECT, route, ACCOUNT, &body);
    let fixture_key = format!("{:064x}", 21);
    let signed = |at| {
        let mut body = body.clone();
        body["origin_proof"] = json!(
            tixology_identity::sign(&fixture_key, &audience, "POST", &bytes, at, "fixture")
                .unwrap()
        );
        body
    };
    let rejected = try_memory_request(&db, 161, "POST", route, signed(100)).unwrap_err();
    assert_eq!(rejected.status, 400);
    assert_eq!(
        try_memory_request(&db, 161, "GET", route, Value::Null)
            .unwrap_err()
            .status,
        404
    );

    let published = memory_request(&db, 162, "POST", route, signed(102));
    assert_eq!(published["published_at"], 162);
    assert_eq!(
        published["origin_session"],
        tixology_identity::public_key(&fixture_key).unwrap()
    );
    let duplicate = try_memory_request(&db, 164, "POST", route, signed(164)).unwrap_err();
    assert_eq!(duplicate.status, 409);
    assert_eq!(
        memory_request(&db, 165, "GET", route, Value::Null),
        published
    );
}
