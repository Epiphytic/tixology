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
    let (previous, upgrades) = MIGRATIONS.split_at(117);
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
    for migration in upgrades {
        db.0.execute_batch(migration).unwrap();
    }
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

#[test]
fn delivery_eligibility_filters_before_rank_and_keeps_memory_searchable() {
    let db = Sqlite(Connection::open_in_memory().unwrap());
    for migration in MIGRATIONS {
        db.0.execute_batch(migration).unwrap();
    }
    memory_request(&db, 90, "POST", "/bootstrap", json!({"recipient": ACCOUNT}));
    let context = json!({"files":["src/fixture.rs"]});
    let different = json!({"files":["src/other.rs"]});
    for (index, (id, criticality, scope, session, new_for)) in [
        ("critical", "critical", &context, Some(22), None),
        ("self", "critical", &context, Some(21), None),
        ("irrelevant", "critical", &different, Some(22), None),
        ("old-low", "low", &context, Some(22), None),
        ("explicit-new", "low", &context, Some(22), Some(86_400)),
        ("unknown", "critical", &context, None, None),
    ]
    .into_iter()
    .enumerate()
    {
        let route = format!("/memory/{id}");
        let now = 100 + index as i64;
        let mut body = json!({"body":"fixture evidence","confidence":"observation",
            "criticality":criticality,"scope":scope,"new_for":new_for});
        if let Some(session) = session {
            session_proof(&mut body, &route, session, now);
        }
        memory_request(&db, now, "POST", &route, body);
    }
    let changed = "/memory/self-edit";
    let mut created = json!({"body":"fixture","confidence":"observation","criticality":"critical",
        "scope":context,"new_for":86400});
    session_proof(&mut created, changed, 22, 200);
    memory_request(&db, 200, "POST", changed, created);
    let change = "/memory/self-edit/confirm";
    let mut edited = json!({"expected_sequence":0,"evidence":["new-evidence"]});
    session_proof(&mut edited, change, 21, 201);
    memory_request(&db, 201, "POST", change, edited);
    let route = "/memory-eligibility";
    let mut input = json!({"scope":context,"policy":{"threshold":100,"brand_new_seconds":0}});
    session_proof(&mut input, route, 21, 5000);
    let reply = memory_request(&db, 5000, "POST", route, input);
    let rows = reply["candidates"].as_array().unwrap();
    assert_eq!(
        rows.iter()
            .map(|row| row["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["critical", "explicit-new"]
    );
    assert_eq!(rows[0]["reason"], "critical");
    assert_eq!(rows[1]["reason"], "explicit_new");
    assert!(rows.iter().all(|row| row.get("body").is_none()));
    assert_eq!(
        memory_request(&db, 5001, "GET", "/memory/old-low", Value::Null)["body"],
        "fixture evidence"
    );
}

fn session_proof(body: &mut Value, route: &str, session: u8, now: i64) {
    let (target, payload) =
        tixology_identity::memory_session::statement(PROJECT, route, ACCOUNT, body);
    body["origin_proof"] = json!(
        tixology_identity::sign(
            &format!("{session:064x}"),
            &target,
            "POST",
            &payload,
            now,
            "fixture",
        )
        .unwrap()
    );
}

#[test]
fn discovery_cursor_survives_earlier_expiry_and_reaches_sparse_eligible_records() {
    let db = Sqlite(Connection::open_in_memory().unwrap());
    for migration in MIGRATIONS {
        db.0.execute_batch(migration).unwrap();
    }
    memory_request(&db, 90, "POST", "/bootstrap", json!({"recipient": ACCOUNT}));
    let origin = tixology_identity::public_key(&format!("{:064x}", 22)).unwrap();
    db.0.execute(
        r#"WITH RECURSIVE seq(n) AS (SELECT 0 UNION ALL SELECT n+1 FROM seq WHERE n < 255)
         INSERT INTO knowledge_memory
            (id, scope, body, confidence, evidence, lifetime, author, event_id, created_at, expires_at,
             disposition, criticality, published_at, meaningful_revision, meaningful_at, origin_session, revision_session)
         SELECT printf('a%03d', n), '{"project":"fixture","files":["src/fixture.rs"]}',
            'fixture', 'observation', '[]', '{"kind":"ttl","seconds":10000}', 'actor',
            printf('event-%03d', n), 100, 10000, 'published', 'low', 100, 1, 100, ?1, ?1 FROM seq"#,
        [&origin],
    ).unwrap();
    let late = "/memory/z-final";
    let mut draft = json!({"body":"newly discovered","confidence":"observation",
        "criticality":"critical","scope":{"files":["src/fixture.rs"]}});
    session_proof(&mut draft, late, 22, 110);
    memory_request(&db, 110, "POST", late, draft);

    let route = "/memory-eligibility";
    let mut tied = json!({"scope":{"files":["src/fixture.rs"]},"ids":["a002","a001"]});
    session_proof(&mut tied, route, 21, 4999);
    let ties = memory_request(&db, 4999, "POST", route, tied);
    assert_eq!(ties["candidates"][0]["id"], "a001");
    assert_eq!(ties["candidates"][1]["id"], "a002");
    assert_eq!(ties["candidates"][0]["rank"], ties["candidates"][1]["rank"]);
    let options = json!({"scope":{"files":["src/fixture.rs"]},"page_size":256,"policy":{"threshold":100,"brand_new_seconds":0}});
    let mut request = options.clone();
    session_proof(&mut request, route, 21, 5000);
    let first = memory_request(&db, 5000, "POST", route, request);
    assert_eq!(first["candidates"], json!([]));
    assert_eq!(first["next_cursor"], "a255");
    db.0.execute(
        "UPDATE knowledge_memory SET expires_at=5001 WHERE id='a000'",
        [],
    )
    .unwrap();
    let mut request = options;
    request["after"] = first["next_cursor"].clone();
    session_proof(&mut request, route, 21, 5001);
    let next = memory_request(&db, 5001, "POST", route, request);
    assert_eq!(next["candidates"][0]["id"], "z-final");
    assert!(next["next_cursor"].is_null());
}
