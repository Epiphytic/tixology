use super::{CHILD, GRANDCHILD, Host, ROOT, Sql};
use serde_json::{Value, json};
use tixology_domain::{WatchEvent, WatchFilter, authorize_watch, drain_watch_events, reap_expired};

#[test]
fn filters_require_one_canonical_scope_and_match_status() {
    for route in [
        "/watch",
        "/watch?",
        "/watch?task=/task/a/",
        "/watch?branch=/spec/a/",
        "/watch?branch=/task/a",
        "/watch?branch=%2Ftask%2Fa%2F",
        "/watch?task=a&branch=/task/a/",
        "/watch?task=a&task=a",
        "/watch?task=a&status=ready",
        "/watch?task=a&extra=yes",
        "/watch?task=a&status=open&status=claimed",
    ] {
        assert_eq!(
            WatchFilter::parse(route).unwrap_err().status,
            400,
            "{route}"
        );
    }
    let event = WatchEvent {
        id: "A".into(),
        path: "/task/a/child/".into(),
        status: "completed".into(),
    };
    for (route, matches) in [
        ("/watch?task=A", true),
        ("/watch?task=a", false),
        ("/watch?branch=/task/a/", true),
        ("/watch?branch=/task/a-child/", false),
        ("/watch?branch=/task/&status=completed", true),
        ("/watch?status=open&branch=/task/", false),
    ] {
        let filter = WatchFilter::parse(route).unwrap();
        let filter: WatchFilter = serde_json::from_value(json!(filter)).unwrap();
        assert_eq!(filter.matches(&event), matches, "{route}");
    }
}

#[test]
fn authorization_requires_live_read_on_the_entire_subscription() {
    let host = Host::new();
    host.conn.execute_batch(&format!(
        "INSERT INTO grants (id, parent_id, issuer, recipient, tree, branch, actions, expires_at, delegable, depth)
         VALUES ('root', NULL, '{ROOT}', '{ROOT}', 'task', '/task/', 7, 20, 1, 1),
                ('child', 'root', '{ROOT}', '{CHILD}', 'task', '/task/legacy/', 1, NULL, 1, 2),
                ('grandchild', 'child', '{CHILD}', '{GRANDCHILD}', 'task', '/task/legacy/', 1, NULL, 0, 3)"
    )).unwrap();
    let exact = WatchFilter::parse("/watch?task=legacy").unwrap();
    let branch = WatchFilter::parse("/watch?branch=/task/legacy/").unwrap();
    let broad = WatchFilter::parse("/watch?branch=/task/").unwrap();
    let db = Sql(&host.conn, None);
    authorize_watch(&db, GRANDCHILD, &exact, 19).unwrap();
    authorize_watch(&db, GRANDCHILD, &branch, 19).unwrap();
    assert_eq!(
        authorize_watch(&db, GRANDCHILD, &broad, 19)
            .unwrap_err()
            .status,
        403
    );
    assert_eq!(
        authorize_watch(&db, GRANDCHILD, &exact, 20)
            .unwrap_err()
            .status,
        403
    );
    host.conn
        .execute("UPDATE grants SET revoked_at = 19 WHERE id = 'child'", [])
        .unwrap();
    assert_eq!(
        authorize_watch(&db, GRANDCHILD, &exact, 19)
            .unwrap_err()
            .status,
        403
    );
    host.conn
        .execute("UPDATE grants SET revoked_at = NULL WHERE id = 'child'", [])
        .unwrap();
    host.conn
        .execute("INSERT INTO revoked_keys VALUES (?1, 19)", [GRANDCHILD])
        .unwrap();
    assert_eq!(
        authorize_watch(&db, GRANDCHILD, &branch, 19)
            .unwrap_err()
            .status,
        403
    );
}

#[test]
fn drain_coalesces_transitions_and_respects_transactions() {
    let mut host = Host::new();
    let tx = host.conn.transaction().unwrap();
    let db = Sql(&tx, None);
    assert!(
        drain_watch_events(&db).unwrap().is_empty(),
        "migration never emits legacy tasks"
    );
    tx.execute_batch(
        "
        INSERT INTO nodes (id, path, title) VALUES ('new', '/task/new/', 'New');
        INSERT INTO task_leases (task_id, owner, token, expires_at) VALUES ('new', 'owner', 'token', 20)
    ",
    )
    .unwrap();
    assert_eq!(
        drain_watch_events(&db).unwrap(),
        [WatchEvent {
            id: "new".into(),
            path: "/task/new/".into(),
            status: "claimed".into()
        }]
    );
    tx.commit().unwrap();

    let tx = host.conn.transaction().unwrap();
    tx.execute("UPDATE task_leases SET expires_at = 30", [])
        .unwrap();
    tx.execute("UPDATE nodes SET title = 'Edited' WHERE id = 'new'", [])
        .unwrap();
    assert!(drain_watch_events(&Sql(&tx, None)).unwrap().is_empty());
    tx.commit().unwrap();

    let tx = host.conn.transaction().unwrap();
    let db = Sql(&tx, None);
    reap_expired(&db, 30).unwrap();
    assert_eq!(drain_watch_events(&db).unwrap()[0].status, "open");
    tx.rollback().unwrap();
    assert!(
        drain_watch_events(&Sql(&host.conn, None))
            .unwrap()
            .is_empty()
    );

    let tx = host.conn.transaction().unwrap();
    let db = Sql(&tx, None);
    tx.execute_batch(
        "
        INSERT INTO task_state (task_id, completed_at) VALUES ('new', 29);
        DELETE FROM task_leases WHERE task_id = 'new';
        INSERT INTO task_leases (task_id, owner, token, expires_at) VALUES ('legacy', 'owner', 'token', 20);
        DELETE FROM task_leases WHERE task_id = 'legacy';
    ",
    )
    .unwrap();
    assert_eq!(
        drain_watch_events(&db).unwrap(),
        [WatchEvent {
            id: "new".into(),
            path: "/task/new/".into(),
            status: "completed".into()
        }]
    );
    assert!(drain_watch_events(&db).unwrap().is_empty());
    tx.commit().unwrap();
}

#[test]
fn status_refresh_checks_read_access_and_lease_expiry() {
    let mut host = Host::new();
    host.invoke(
        super::OP,
        "POST",
        "/bootstrap",
        json!({"recipient": ROOT}),
        201,
    );
    let route = "/tasks/legacy/status";
    host.invoke(CHILD, "GET", route, Value::Null, 404);
    assert_eq!(
        host.invoke(ROOT, "GET", route, Value::Null, 200),
        json!({"id": "legacy", "path": "/task/legacy/", "status": "open", "dependency_blocked": false})
    );
    host.conn
        .execute(
            "INSERT INTO task_leases (task_id, owner, token, expires_at) VALUES ('legacy', ?1, 'private', 11)",
            [ROOT],
        )
        .unwrap();
    assert_eq!(
        host.invoke(ROOT, "GET", route, Value::Null, 200),
        json!({"id": "legacy", "path": "/task/legacy/", "status": "claimed", "dependency_blocked": false})
    );
    host.now = 11;
    assert_eq!(
        host.invoke(ROOT, "GET", route, Value::Null, 200)["status"],
        "open"
    );
}

#[test]
fn claiming_an_expired_lease_emits_claimed_with_or_without_reaping_first() {
    for reap_first in [false, true] {
        let mut host = Host::new();
        host.invoke(
            super::OP,
            "POST",
            "/bootstrap",
            json!({"recipient": ROOT}),
            201,
        );
        host.conn
            .execute(
                "INSERT INTO task_leases (task_id, owner, token, expires_at) VALUES ('legacy', ?1, 'old', 11)",
                [ROOT],
            )
            .unwrap();
        drain_watch_events(&Sql(&host.conn, None)).unwrap();

        let tx = host.conn.transaction().unwrap();
        let db = Sql(&tx, None);
        if reap_first {
            reap_expired(&db, 11).unwrap();
        }
        let req = tixology_domain::Request {
            method: "POST".into(),
            route: "/tasks/legacy/claim".into(),
            body: br#"{"lease_seconds":10}"#.to_vec(),
            principal: ROOT.into(),
            operator: super::OP.into(),
            event_id: "new-claim".into(),
            now: 11,
            valid_until: 11,
        };
        tixology_domain::dispatch(&db, &req).unwrap();
        assert_eq!(
            drain_watch_events(&db).unwrap(),
            [WatchEvent {
                id: "legacy".into(),
                path: "/task/legacy/".into(),
                status: "claimed".into()
            }],
            "reap_first = {reap_first}",
        );
        tx.commit().unwrap();
    }
}
