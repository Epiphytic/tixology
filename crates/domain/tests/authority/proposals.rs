use super::{CHILD, GRANDCHILD, OP, ROOT, Sql};
use rusqlite::Connection;
use serde_json::{Value, json};
use tixology_domain::{
    DEPLOYMENT_MIGRATION, Db, MIGRATION_PROPOSALS, MIGRATION_SECRETS, MIGRATIONS, Request,
    applied_deployment_version, deployment_snapshot, deployment_snapshot_since,
    dispatch_deployment, reconcile_deployment,
};

#[test]
fn grants_upgrade_preserves_explicit_permissions_and_handoff_lineage() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
    for migration in &MIGRATIONS[..8] {
        conn.execute_batch(migration).unwrap();
    }
    conn.execute_batch(&format!(
        "INSERT INTO nodes (id, path, title) VALUES ('child', '/task/parent/child/', 'Child');
         INSERT INTO grants (id, parent_id, issuer, recipient, tree, branch, actions, expires_at, delegable, depth)
         VALUES ('root-task', NULL, '{OP}', '{ROOT}', 'task', '/task/', 7, NULL, 1, 1),
                ('delegated', 'root-task', '{ROOT}', '{CHILD}', 'task', '/task/parent/', 3, 11, 1, 2),
                ('handoff', 'delegated', '{CHILD}', '{GRANDCHILD}', 'task', '/task/parent/child/', 1, 10, 0, 3);
         INSERT INTO task_handoff_grants VALUES ('child', 'handoff');"
    ))
    .unwrap();
    conn.execute_batch(&format!("BEGIN IMMEDIATE;{MIGRATION_PROPOSALS}COMMIT;"))
        .unwrap();
    let db = Sql(&conn, None);
    assert_eq!(
        db.query("PRAGMA foreign_key_check", &[]).unwrap(),
        Vec::<Value>::new()
    );
    let grants = db
        .query(
            "SELECT id, parent_id, actions, expires_at FROM grants ORDER BY depth",
            &[],
        )
        .unwrap();
    assert_eq!(
        grants,
        vec![
            json!({"id":"root-task","parent_id":null,"actions":55,"expires_at":null}),
            json!({"id":"delegated","parent_id":"root-task","actions":3,"expires_at":11}),
            json!({"id":"handoff","parent_id":"delegated","actions":1,"expires_at":10}),
        ]
    );
    assert_eq!(
        db.query("SELECT * FROM task_handoff_grants", &[]).unwrap(),
        vec![json!({"task_id":"child","grant_id":"handoff"})],
    );
    for migration in &MIGRATIONS[9..11] {
        conn.execute_batch(migration).unwrap();
    }
    conn.execute(
        "INSERT INTO provisioned_grants VALUES (?1, ?2, 'delegated')",
        [ROOT, CHILD],
    )
    .unwrap();
    conn.execute_batch(&format!("BEGIN IMMEDIATE;{MIGRATION_SECRETS}COMMIT;"))
        .unwrap();
    assert_eq!(
        db.query("PRAGMA foreign_key_check", &[]).unwrap(),
        Vec::<Value>::new()
    );
    let actions = db
        .query("SELECT id, actions FROM grants ORDER BY depth", &[])
        .unwrap();
    assert_eq!(
        actions,
        vec![
            json!({"id":"root-task","actions":119}),
            json!({"id":"delegated","actions":3}),
            json!({"id":"handoff","actions":1}),
        ]
    );
    assert_eq!(
        db.query("SELECT * FROM task_handoff_grants", &[]).unwrap(),
        vec![json!({"task_id":"child","grant_id":"handoff"})],
    );
    assert_eq!(
        db.query("SELECT * FROM provisioned_grants", &[]).unwrap(),
        vec![json!({"issuer":ROOT,"assignee":CHILD,"grant_id":"delegated"})],
    );
}

#[test]
fn deployment_upgrade_widens_implicit_grants_without_widening_explicit_grants() {
    let mut ledger = Connection::open_in_memory().unwrap();
    ledger.execute_batch(DEPLOYMENT_MIGRATION).unwrap();
    let mut command = |principal: &str, route: &str, body: Value, event: &str| {
        let tx = ledger.transaction().unwrap();
        let response = dispatch_deployment(
            &Sql(&tx, None),
            &Request {
                method: "POST".into(),
                route: route.into(),
                body: serde_json::to_vec(&body).unwrap(),
                principal: principal.into(),
                event_id: event.into(),
                valid_until: 100,
                now: 10,
                operator: OP.into(),
            },
            OP,
        )
        .unwrap();
        tx.commit().unwrap();
        response.body
    };
    let epoch = command(
        OP,
        "/epochs",
        json!({"id":"epoch","recipient":ROOT}),
        "epoch",
    );
    let explicit = command(
        ROOT,
        "/grants",
        json!({
            "id":"explicit","parent_id":"epoch","recipient":CHILD,"project":"red",
            "branch":"/task/","actions":["read","write","claim"]
        }),
        "explicit",
    );
    let epoch_id = epoch["roots"]["task"].as_str().unwrap();
    let explicit_id = explicit["roots"]["task"].as_str().unwrap();

    let project = Connection::open_in_memory().unwrap();
    for migration in MIGRATIONS {
        project.execute_batch(migration).unwrap();
    }
    let project_db = Sql(&project, None);
    let ledger_db = Sql(&ledger, None);
    let snapshot = deployment_snapshot(&ledger_db, OP, "red", 10).unwrap();
    reconcile_deployment(&project_db, &snapshot, 10).unwrap();
    project
        .execute("UPDATE grants SET actions = actions & 15", [])
        .unwrap();
    ledger.execute("DELETE FROM deployment_schema", []).unwrap();
    ledger.execute_batch(DEPLOYMENT_MIGRATION).unwrap();
    let previous = applied_deployment_version(&project_db).unwrap();
    let snapshot = deployment_snapshot_since(&ledger_db, OP, "red", 10, previous).unwrap();
    reconcile_deployment(&project_db, &snapshot, 10).unwrap();
    for (id, action) in [(epoch_id, 119), (explicit_id, 7)] {
        assert_eq!(
            project
                .query_row("SELECT actions FROM grants WHERE id = ?1", [id], |row| row
                    .get::<_, i64>(
                    0
                ))
                .unwrap(),
            action,
        );
    }
}

#[test]
fn follow_up_inspection_survives_an_unreadable_live_parent() {
    let mut host = super::Host::new();
    host.bootstrap();
    for (id, path, title) in [
        ("parent", "/task/visible/parent/", "Parent"),
        (
            "candidate",
            "/task/visible/candidate/",
            "Decoder drops encrypted data",
        ),
    ] {
        host.invoke(
            ROOT,
            "POST",
            "/nodes",
            json!({"id":id,"path":path,"title":title}),
            201,
        );
    }
    for (id, recipient, role) in [
        ("suggest", CHILD, "suggest"),
        ("review", GRANDCHILD, "approve"),
    ] {
        host.invoke(
            ROOT,
            "POST",
            "/grants",
            json!({"id":id,"parent_id":"root-task","recipient":recipient,
            "branch":"/task/visible/","actions":["read",role]}),
            201,
        );
    }
    let proposal = host.invoke(
        CHILD,
        "POST",
        "/proposals",
        json!({
            "kind":"follow_up","parent_id":"parent","expected_version":1,
            "id":"proposed","title":"Decoder drops encrypted data"
        }),
        201,
    );
    let route = format!("/proposals/{}", proposal["id"].as_str().unwrap());
    let before = host.invoke(GRANDCHILD, "GET", &route, Value::Null, 200);
    assert_eq!(before["duplicates"]["matches"][0]["id"], "candidate");

    // Model a storage repair that moves the ticket while the proposal keeps
    // its original reviewed scope.
    host.conn
        .execute(
            "UPDATE nodes SET path = '/task/private/parent/' WHERE id = 'parent'",
            [],
        )
        .unwrap();
    host.invoke(GRANDCHILD, "GET", "/nodes/parent", Value::Null, 404);
    for viewer in [CHILD, GRANDCHILD] {
        let inspected = host.invoke(viewer, "GET", &route, Value::Null, 200);
        assert_eq!(inspected["id"], proposal["id"]);
        assert_eq!(inspected["outcome"], "pending");
        assert!(inspected.get("duplicates").is_none());
    }
    host.invoke(ROOT, "POST", "/grants/review/revoke", Value::Null, 200);
    host.invoke(GRANDCHILD, "GET", &route, Value::Null, 404);
}
