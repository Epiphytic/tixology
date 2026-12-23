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

#[test]
fn legacy_passkey_sessions_invalidate_only_within_the_revoked_account_and_origin() {
    use crate::passkeys::{PASSKEY_MIGRATION, PasskeyRequest, dispatch_passkey};
    let db = Sqlite(Connection::open_in_memory().unwrap());
    db.0.execute_batch("PRAGMA foreign_keys=ON;").unwrap();
    let old = PASSKEY_MIGRATION
        .split_once("-- Existing sessions")
        .unwrap()
        .0;
    db.0.execute_batch(old).unwrap();
    let account = tixology_identity::public_key(&format!("{:064x}", 1)).unwrap();
    let origin = "https://fixture.example";
    db.0.execute_batch(&format!(
        "INSERT INTO passkey_credentials VALUES
            ('AQ','{origin}','{account}','fixture'),
            ('Ag','{origin}','{account}','fixture');
         INSERT INTO passkey_sessions VALUES
            ('legacy','{origin}','{account}',200),
            ('separate-origin','https://elsewhere.example','{account}',200),
            ('separate-account','{origin}','unrelated',200);"
    ))
    .unwrap();
    db.0.execute_batch(PASSKEY_MIGRATION).unwrap();
    db.0.execute_batch(&format!(
        "INSERT INTO passkey_sessions VALUES
            ('selected','{origin}','{account}',200),
            ('other-credential','{origin}','{account}',200);
         INSERT INTO passkey_session_credentials VALUES
            ('selected','AQ'),('other-credential','Ag');"
    ))
    .unwrap();
    let req = PasskeyRequest {
        method: "POST".into(),
        route: "/revoke".into(),
        body: json!({"account":account,"credential_id":"AQ"})
            .to_string()
            .into_bytes(),
        origin: origin.into(),
        now: 100,
        signed_account: Some(account.clone()),
        session_authorization: None,
        session: None,
        client: None,
    };
    assert_eq!(
        dispatch_passkey(&db, &req, |_| Ok(())).unwrap().body["revoked"],
        true
    );
    let mut query =
        db.0.prepare("SELECT token_digest FROM passkey_sessions ORDER BY token_digest")
            .unwrap();
    let remaining = query
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(
        remaining,
        ["other-credential", "separate-account", "separate-origin"]
    );
}
