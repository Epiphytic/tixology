use std::sync::atomic::{AtomicU64, Ordering};

use rusqlite::Connection;
use tixology_identity::public_key;

use super::*;
use crate::{MIGRATIONS, Reply, Request, authority::rdf_validation_tests::Sqlite};

const DEPLOYMENT: &str = "http://127.0.0.1:1/projects/fixture";
const NOW: i64 = 1_000;
const REGISTER: &str = "/secrets/authorize-recipient";
const REVOKE: &str = "/secrets/revoke-recipient";

fn actor(index: u8) -> String {
    public_key(&format!("{index:064x}")).unwrap()
}

fn dispatch(
    db: &Sqlite,
    index: u8,
    now: i64,
    method: &str,
    route: &str,
    body: Value,
    transport: SecretTransport<'_>,
) -> Result<Reply, Failure> {
    static EVENT: AtomicU64 = AtomicU64::new(1);
    crate::dispatch_authenticated_project(
        db,
        &Request {
            method: method.into(),
            route: route.into(),
            body: body.to_string().into_bytes(),
            principal: actor(index),
            event_id: format!("{:064x}", EVENT.fetch_add(1, Ordering::Relaxed)),
            valid_until: now + 60,
            now,
            operator: actor(1),
        },
        "fixture",
        now * 1_000_000,
        Some(transport),
        None,
        "nostr",
        None,
    )
}

fn http(db: &Sqlite, index: u8, route: &str, body: Value) -> Result<Reply, Failure> {
    let method = if route == "/secrets/authoring-policy" {
        "PUT"
    } else {
        "POST"
    };
    dispatch(
        db,
        index,
        NOW,
        method,
        route,
        body,
        SecretTransport::Http {
            deployment: DEPLOYMENT,
        },
    )
}

fn relay(db: &Sqlite, index: u8, now: i64, binding: &Value) -> Result<Reply, Failure> {
    dispatch(
        db,
        index,
        now,
        "POST",
        "",
        Value::Null,
        SecretTransport::Relay {
            deployment: DEPLOYMENT,
            binding: binding.to_string().as_bytes(),
            recipe: None,
            event_id: "fixture",
        },
    )
}

fn setup() -> (Sqlite, Value) {
    let db = Sqlite(Connection::open_in_memory().unwrap());
    for migration in MIGRATIONS {
        db.0.execute_batch(migration).unwrap();
    }
    http(&db, 1, "/bootstrap", json!({"recipient":actor(1)})).unwrap();
    http(
        &db,
        1,
        "/secrets/authoring-policy",
        json!({
            "expected_revision":0, "enabled":true,
            "references":{"fixture":"Required secret"},
            "defaults":{"/task/ticket/":["fixture"]}
        }),
    )
    .unwrap();
    http(
        &db,
        1,
        "/nodes",
        json!({"id":"ticket","path":"/task/ticket/","title":"ticket"}),
    )
    .unwrap();
    http(
        &db,
        1,
        "/grants",
        json!({
            "id":"worker", "parent_id":"root-task", "recipient":actor(3),
            "branch":"/task/ticket/", "actions":["read","claim"]
        }),
    )
    .unwrap();
    let claim = http(&db, 3, "/tasks/ticket/claim", json!({"lease_seconds":120}))
        .unwrap()
        .body;
    http(
        &db,
        1,
        "/secrets/designate",
        json!({
            "scope_kind":"project", "scope_path":"", "reference":"fixture",
            "manager":actor(2), "max_ttl":60, "purpose":"Deploy fixture", "recipients":[actor(3)]
        }),
    )
    .unwrap();
    let checkout = http(
        &db,
        2,
        "/secrets/checkout",
        json!({
            "scope_kind":"project", "scope_path":"", "reference":"fixture", "ttl":120
        }),
    )
    .unwrap()
    .body;
    let binding = json!({
        "deployment":DEPLOYMENT, "ticket":"ticket", "worker":actor(3),
        "lease_generation":claim["generation"], "reference":"fixture", "manager":actor(2),
        "checkout_generation":checkout["checkout_generation"], "request_id":actor(4),
        "expires_at":NOW + 30,
        "recipient":{"key":actor(4),"revision":claim["revision"],"policy_digest":"a".repeat(64)}
    });
    (db, binding)
}

fn register(
    db: &Sqlite,
    actor: u8,
    binding: &Value,
    previous: Option<&str>,
) -> Result<Reply, Failure> {
    http(
        db,
        actor,
        REGISTER,
        json!({"binding":binding,"previous":previous}),
    )
}

fn denied(reply: Result<Reply, Failure>, expected: u16) {
    assert_eq!(reply.err().map(|error| error.status), Some(expected));
}

#[test]
fn independently_authorized_recipient_fences_substitution_revocation_and_downgrade() {
    let (db, admission) = setup();
    let mut delivery = admission.clone();
    delivery["request_id"] = json!("issuance");
    denied(relay(&db, 3, NOW, &delivery), 403);
    denied(register(&db, 3, &admission, None), 403);
    register(&db, 2, &admission, None).unwrap();
    register(&db, 2, &admission, None).unwrap();
    assert!(
        http(
            &db,
            3,
            "/secrets/recipient-check",
            json!({"binding":admission})
        )
        .is_ok()
    );
    denied(
        http(
            &db,
            5,
            "/secrets/recipient-check",
            json!({"binding":admission}),
        ),
        403,
    );
    assert_eq!(
        relay(&db, 3, NOW, &delivery).unwrap().body["recipient"],
        actor(2)
    );

    let mut alternate = delivery.clone();
    alternate["recipient"]["key"] = json!(actor(5));
    denied(relay(&db, 3, NOW, &alternate), 403);
    alternate = delivery.clone();
    alternate["recipient"]["policy_digest"] = json!("b".repeat(64));
    denied(relay(&db, 3, NOW, &alternate), 403);
    let mut legacy = delivery.clone();
    legacy.as_object_mut().unwrap().remove("recipient");
    denied(relay(&db, 3, NOW, &legacy), 403);

    let mut next = admission.clone();
    next["recipient"]["key"] = json!(actor(5));
    next["request_id"] = json!(actor(5));
    denied(register(&db, 2, &next, None), 409);
    register(&db, 2, &next, Some(&actor(4))).unwrap();
    denied(register(&db, 2, &admission, Some(&actor(5))), 409);
    denied(relay(&db, 3, NOW, &delivery), 403);
    denied(
        http(
            &db,
            2,
            "/secrets/begin",
            json!({"binding":delivery,"recipe_version":"fixture-v1"}),
        ),
        403,
    );

    let mut newest = next.clone();
    newest["request_id"] = json!("new-issuance");
    assert!(relay(&db, 3, NOW, &newest).is_ok());
    denied(http(&db, 3, REVOKE, json!({"binding":next})), 403);
    http(&db, 2, REVOKE, json!({"binding":next})).unwrap();
    denied(relay(&db, 3, NOW, &newest), 403);
    denied(relay(&db, 3, NOW, &legacy), 403);
}

#[test]
fn managed_recipient_rechecks_effective_revision_live_claim_and_expiry() {
    let (db, admission) = setup();
    register(&db, 2, &admission, None).unwrap();
    let mut delivery = admission.clone();
    delivery["request_id"] = json!("valid");
    assert!(relay(&db, 3, NOW, &delivery).is_ok());
    denied(relay(&db, 3, NOW + 30, &delivery), 403);

    let mut bad = admission.clone();
    bad["recipient"]["revision"] = json!(admission["recipient"]["revision"].as_i64().unwrap() + 1);
    denied(register(&db, 2, &bad, Some(&actor(4))), 403);

    db.0.execute(
        "UPDATE task_leases SET generation=?1 WHERE task_id='ticket'",
        ["f".repeat(64)],
    )
    .unwrap();
    denied(relay(&db, 3, NOW, &delivery), 403);
    denied(register(&db, 2, &admission, None), 403);
}
