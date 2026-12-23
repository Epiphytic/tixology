use rusqlite::Connection;
use serde_json::{Value, json};

use crate::{Request, authority::rdf_validation_tests::Sqlite, deployment::dispatch_deployment};

#[test]
fn device_needs_owner_approval_and_revocation_fences_the_child() {
    let db = Sqlite(Connection::open_in_memory().unwrap());
    db.0.execute_batch(crate::deployment::DEPLOYMENT_MIGRATION)
        .unwrap();
    let keys: Vec<_> = (1..=4)
        .map(|n| tixology_identity::public_key(&format!("{n:064x}")).unwrap())
        .collect();
    let (cold, owner, device, sibling) = (&keys[0], &keys[1], &keys[2], &keys[3]);
    let mut sequence = 0;
    let mut call = |principal: &str, method: &str, route: &str, body: Value, status| {
        sequence += 1;
        let result = dispatch_deployment(
            &db,
            &Request {
                method: method.into(),
                route: route.into(),
                principal: principal.into(),
                event_id: format!("{sequence:064x}"),
                now: 100,
                valid_until: 160,
                operator: cold.clone(),
                body: if body.is_null() {
                    vec![]
                } else {
                    body.to_string().into_bytes()
                },
            },
            cold,
        );
        match result {
            Ok(reply) => {
                assert_eq!(reply.status, status, "{route}");
                reply.body
            }
            Err(error) => {
                assert_eq!(error.status, status, "{route}: {}", error.body);
                error.body
            }
        }
    };
    call(
        cold,
        "POST",
        "/epochs",
        json!({"id":"human","recipient":owner}),
        201,
    );
    let enroll = format!("/devices/{device}/enroll");
    let revoke = format!("/devices/{device}/revoke");
    let grant = json!({"id":"device","parent_id":"human","recipient":device,
        "project":"fixture","branch":"/task/","actions":["read"]});
    call(owner, "POST", &enroll, grant.clone(), 404);
    call(
        device,
        "POST",
        "/devices/prove",
        json!({"owner":owner}),
        404,
    );
    db.0.execute_batch(
        "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<40)
         INSERT INTO deployment_device_proofs(device,owner,generation,expires_at)
         SELECT 'expired-'||i,'unrelated',1,10 FROM n;",
    )
    .unwrap();
    db.0.execute(
        "INSERT INTO deployment_device_proofs(device,owner,generation,expires_at)
         VALUES (?1,?2,1,90)",
        [device, owner],
    )
    .unwrap();
    let prepared = call(
        owner,
        "POST",
        "/devices/prepare",
        json!({"device":device}),
        201,
    );
    assert_eq!(prepared["expires_at"], 400);
    call(owner, "POST", &enroll, grant.clone(), 404);
    call(
        device,
        "POST",
        "/devices/prove",
        json!({"owner":owner}),
        200,
    );
    call(sibling, "POST", &enroll, grant.clone(), 404);
    let enrolled = call(owner, "POST", &enroll, grant, 201);
    assert_eq!(enrolled["owner"], *owner);
    assert_eq!(enrolled["device"], *device);
    assert_eq!(enrolled["enrolled_by"], *owner);
    call(
        device,
        "POST",
        "/devices/prove",
        json!({"owner":owner}),
        403,
    );
    assert_eq!(
        call(owner, "GET", "/devices", Value::Null, 200)["devices"][0]["live"],
        true
    );
    call(sibling, "POST", &revoke, json!({}), 404);
    call(owner, "POST", &revoke, json!({}), 200);
    assert_eq!(
        call(owner, "GET", "/devices", Value::Null, 200)["devices"][0]["revoked_by"],
        *owner
    );
    call(device, "GET", "/devices", Value::Null, 403);
}
