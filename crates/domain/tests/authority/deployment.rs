use super::*;
use tixology_domain::{
    DEPLOYMENT_MIGRATION, applied_deployment_version, apply_deployment_page,
    deployment_projection_pending, deployment_snapshot, deployment_snapshot_page,
    deployment_snapshot_since, deployment_version, dispatch_deployment, dispatch_project,
    reconcile_deployment,
};

fn deployment_req(principal: &str, route: &str, body: Value, id: u8) -> Request {
    Request {
        method: "POST".into(),
        route: route.into(),
        body: serde_json::to_vec(&body).unwrap(),
        principal: principal.into(),
        event_id: format!("{id:064x}"),
        valid_until: 40,
        now: 10,
        operator: OP.into(),
    }
}

fn command(ledger: &mut Connection, cold: &str, req: &Request, expected: u16) -> Value {
    let tx = ledger.transaction().unwrap();
    match dispatch_deployment(&Sql(&tx, None), req, cold) {
        Ok(reply) => {
            assert_eq!(reply.status, expected, "{}", reply.body);
            tx.commit().unwrap();
            reply.body
        }
        Err(error) => {
            assert_eq!(error.status, expected, "{}", error.body);
            error.body
        }
    }
}

#[test]
fn epochs_revoke_across_projects_keep_independent_chains_and_cold_never_revives() {
    let mut ledger = Connection::open_in_memory().unwrap();
    ledger.execute_batch(DEPLOYMENT_MIGRATION).unwrap();
    let cold = OP;
    let cold2 = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    command(
        &mut ledger,
        cold,
        &deployment_req(cold, "/epochs", json!({"id":"e1","recipient":ROOT}), 1),
        201,
    );
    command(
        &mut ledger,
        cold,
        &deployment_req(cold, "/epochs", json!({"id":"e2","recipient":CHILD}), 2),
        201,
    );
    command(
        &mut ledger,
        cold,
        &deployment_req(ROOT, "/epochs", json!({"id":"forgery","recipient":ROOT}), 3),
        403,
    );
    command(
        &mut ledger,
        cold,
        &deployment_req(
            ROOT,
            "/grants",
            json!({"id":"g1","parent_id":"e1","recipient":GRANDCHILD}),
            4,
        ),
        201,
    );
    let mut red = Host::new();
    let mut blue = Host::new();
    for (project, host) in [("red", &mut red), ("blue", &mut blue)] {
        let snapshot = deployment_snapshot(&Sql(&ledger, None), cold, project, 10).unwrap();
        let tx = host.conn.transaction().unwrap();
        let db = Sql(&tx, None);
        reconcile_deployment(&db, &snapshot, 10).unwrap();
        let create = deployment_req(
            GRANDCHILD,
            "/nodes",
            json!({"id":"kept","path":"/task/kept/","title":"Kept"}),
            30,
        );
        assert_eq!(
            dispatch_project(&db, &create, project, 10_000_000)
                .unwrap()
                .status,
            201
        );
        tx.commit().unwrap();
    }
    command(
        &mut ledger,
        cold,
        &deployment_req(CHILD, &format!("/keys/{ROOT}/revoke"), json!({}), 5),
        403,
    );
    command(
        &mut ledger,
        cold,
        &deployment_req(cold, &format!("/keys/{ROOT}/revoke"), json!({}), 6),
        200,
    );
    for (project, host) in [("red", &mut red), ("blue", &mut blue)] {
        let previous = applied_deployment_version(&Sql(&host.conn, None)).unwrap();
        let snapshot =
            deployment_snapshot_since(&Sql(&ledger, None), cold, project, 10, previous).unwrap();
        let tx = host.conn.transaction().unwrap();
        let db = Sql(&tx, None);
        reconcile_deployment(&db, &snapshot, 10).unwrap();
        let mut get = deployment_req(GRANDCHILD, "/nodes/kept", Value::Null, 31);
        get.method = "GET".into();
        assert_eq!(
            dispatch_project(&db, &get, project, 10_000_000)
                .unwrap_err()
                .status,
            404
        );
        get.principal = CHILD.into();
        assert_eq!(
            dispatch_project(&db, &get, project, 10_000_000)
                .unwrap()
                .status,
            200
        );
        tx.commit().unwrap();
    }
    command(
        &mut ledger,
        cold,
        &deployment_req(cold, &format!("/keys/{cold}/revoke"), json!({}), 7),
        200,
    );
    command(
        &mut ledger,
        cold,
        &deployment_req(cold, "/epochs", json!({"id":"e3","recipient":ROOT}), 8),
        403,
    );
    command(
        &mut ledger,
        cold2,
        &deployment_req(cold2, "/epochs", json!({"id":"e3","recipient":CHILD}), 9),
        201,
    );
    command(
        &mut ledger,
        cold,
        &deployment_req(cold, "/epochs", json!({"id":"e4","recipient":CHILD}), 10),
        403,
    );
}

#[test]
fn projection_enforces_total_depth_scope_and_replay() {
    let mut ledger = Connection::open_in_memory().unwrap();
    ledger.execute_batch(DEPLOYMENT_MIGRATION).unwrap();
    let epoch = deployment_req(OP, "/epochs", json!({"id":"epoch","recipient":ROOT}), 1);
    command(&mut ledger, OP, &epoch, 201);
    command(&mut ledger, OP, &epoch, 409);
    let mut parents = Vec::new();
    for level in 2..=32 {
        let parent_id = if level == 2 {
            "epoch".into()
        } else {
            format!("g{}", level - 1)
        };
        let input = json!({
            "id": format!("g{level}"), "parent_id": parent_id, "recipient": ROOT,
            "project": "red", "branch": "/task/team/", "actions": ["read", "write"]
        });
        let grant = command(
            &mut ledger,
            OP,
            &deployment_req(ROOT, "/grants", input, level),
            201,
        );
        parents.push(grant["roots"]["task"].clone());
    }
    command(
        &mut ledger,
        OP,
        &deployment_req(
            ROOT,
            "/grants",
            json!({
                "id": "too-deep", "parent_id": "g32", "recipient": CHILD,
                "project": "red", "branch": "/task/team/", "actions": ["read"]
            }),
            34,
        ),
        403,
    );
    command(
        &mut ledger,
        OP,
        &deployment_req(
            ROOT,
            "/grants",
            json!({
                "id": "wider", "parent_id": "g2", "recipient": CHILD
            }),
            35,
        ),
        403,
    );
    command(
        &mut ledger,
        OP,
        &deployment_req(
            ROOT,
            "/grants",
            json!({
                "id": "other", "parent_id": "g2", "recipient": CHILD,
                "project": "blue", "branch": "/task/team/", "actions": ["read"]
            }),
            36,
        ),
        403,
    );

    let mut red = Host::new();
    let snapshot = deployment_snapshot(&Sql(&ledger, None), OP, "red", 10).unwrap();
    let tx = red.conn.transaction().unwrap();
    let db = Sql(&tx, None);
    reconcile_deployment(&db, &snapshot, 10).unwrap();
    let mut local = deployment_req(
        ROOT,
        "/grants",
        json!({
            "id": "local-too-deep", "parent_id": parents[30], "recipient": CHILD,
            "branch": "/task/team/", "actions": ["read"]
        }),
        37,
    );
    assert_eq!(
        dispatch_project(&db, &local, "red", 10_000_000)
            .unwrap_err()
            .status,
        403
    );
    local.body = serde_json::to_vec(&json!({
        "id": "local-scoped", "parent_id": parents[29], "recipient": CHILD,
        "branch": "/task/team/", "actions": ["read"]
    }))
    .unwrap();
    local.event_id = format!("{:064x}", 39);
    let grant = dispatch_project(&db, &local, "red", 10_000_000).unwrap();
    assert_eq!(grant.status, 201);
    local.event_id = format!("{:064x}", 38);
    local.principal = CHILD.into();
    local.body = serde_json::to_vec(&json!({
        "id": "local-disallowed", "parent_id": "local-scoped", "recipient": GRANDCHILD,
        "branch": "/task/team/", "actions": ["read"]
    }))
    .unwrap();
    assert_eq!(
        dispatch_project(&db, &local, "red", 10_000_000)
            .unwrap_err()
            .status,
        403
    );
    tx.commit().unwrap();
}

#[test]
fn revocation_delta_invalidates_locally_issued_grants_and_denies_legacy_fallback() {
    use tixology_domain::require_legacy_authority;

    let mut ledger = Connection::open_in_memory().unwrap();
    ledger.execute_batch(DEPLOYMENT_MIGRATION).unwrap();
    let epoch = command(
        &mut ledger,
        OP,
        &deployment_req(OP, "/epochs", json!({"id":"epoch","recipient":ROOT}), 1),
        201,
    );

    let mut host = Host::new();
    host.invoke(OP, "POST", "/bootstrap", json!({"recipient":CHILD}), 201);
    let full = deployment_snapshot(&Sql(&ledger, None), OP, "red", 10).unwrap();
    let tx = host.conn.transaction().unwrap();
    let db = Sql(&tx, None);
    reconcile_deployment(&db, &full, 10).unwrap();
    assert_eq!(require_legacy_authority(&db).unwrap_err().status, 403);
    let previous = applied_deployment_version(&db).unwrap();
    let mut get = deployment_req(CHILD, "/nodes/legacy", Value::Null, 2);
    get.method = "GET".into();
    assert_eq!(
        dispatch_project(&db, &get, "red", 10_000_000)
            .unwrap_err()
            .status,
        404
    );
    let delegate = deployment_req(
        ROOT,
        "/grants",
        json!({
            "id":"local", "parent_id":epoch["roots"]["task"],"branch":"/task/","actions":["read"],"recipient":CHILD
        }),
        3,
    );
    assert_eq!(
        dispatch_project(&db, &delegate, "red", 10_000_000)
            .unwrap()
            .status,
        201
    );
    assert_eq!(
        dispatch_project(&db, &get, "red", 10_000_000)
            .unwrap()
            .status,
        200
    );
    tx.commit().unwrap();

    command(
        &mut ledger,
        OP,
        &deployment_req(ROOT, &format!("/keys/{CHILD}/revoke"), json!({}), 4),
        200,
    );
    let delta = deployment_snapshot_since(&Sql(&ledger, None), OP, "red", 11, previous).unwrap();
    let tx = host.conn.transaction().unwrap();
    let db = Sql(&tx, None);
    reconcile_deployment(&db, &delta, 11).unwrap();
    assert_eq!(
        reconcile_deployment(&db, &full, 11).unwrap_err().status,
        409
    );
    assert_eq!(
        dispatch_project(&db, &get, "red", 11_000_000)
            .unwrap_err()
            .status,
        403
    );
    let local_recover = deployment_req(OP, "/roots/recover", json!({"recipient":CHILD}), 5);
    assert_eq!(
        dispatch_project(&db, &local_recover, "red", 11_000_000)
            .unwrap_err()
            .status,
        403
    );
    let bypass_key = deployment_req(OP, &format!("/keys/{ROOT}/revoke"), json!({}), 6);
    assert_eq!(
        dispatch_project(&db, &bypass_key, "red", 11_000_000)
            .unwrap_err()
            .status,
        403
    );
    tx.commit().unwrap();
}

#[test]
fn paged_projection_resumes_a_moving_tip_and_releases_earlier_revoked_leases() {
    let mut ledger = Connection::open_in_memory().unwrap();
    ledger.execute_batch(DEPLOYMENT_MIGRATION).unwrap();
    let epoch = command(
        &mut ledger,
        OP,
        &deployment_req(OP, "/epochs", json!({"id":"epoch","recipient":ROOT}), 1),
        201,
    );
    let mut host = Host::new();
    let project = Sql(&host.conn, None);
    let initial = deployment_snapshot(&Sql(&ledger, None), OP, "red", 10).unwrap();
    reconcile_deployment(&project, &initial, 10).unwrap();
    let previous = applied_deployment_version(&project).unwrap();
    for request in [
        deployment_req(
            ROOT,
            "/grants",
            json!({
                "id":"local", "parent_id":epoch["roots"]["task"],"branch":"/task/",
                "actions":["read","claim"],"recipient":CHILD
            }),
            2,
        ),
        deployment_req(
            ROOT,
            "/nodes",
            json!({
                "id":"task","path":"/task/paged/","title":"Paged reconciliation"
            }),
            3,
        ),
        deployment_req(CHILD, "/tasks/task/claim", json!({"lease_seconds":60}), 4),
    ] {
        dispatch_project(&project, &request, "red", 10_000_000).unwrap();
    }
    command(
        &mut ledger,
        OP,
        &deployment_req(OP, &format!("/keys/{CHILD}/revoke"), json!({}), 5),
        200,
    );
    ledger
        .execute_batch(
            "BEGIN;
         WITH RECURSIVE numbers(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM numbers WHERE n < 512)
         INSERT INTO deployment_revisions
         SELECT version+n, lower(hex(randomblob(32))) FROM deployment_version, numbers;
         INSERT INTO deployment_revocations
         SELECT printf('%064x', version+10000), 10, version FROM deployment_revisions
         WHERE version > (SELECT version FROM deployment_version);
         UPDATE deployment_version SET version=version+512;
         COMMIT;",
        )
        .unwrap();
    let first =
        deployment_snapshot_page(&Sql(&ledger, None), OP, "red", 10, previous.clone(), None)
            .unwrap();
    assert!(!first.is_complete());
    assert!(
        serde_json::to_value(&first).unwrap()["grants"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let tx = host.conn.transaction().unwrap();
    assert!(!apply_deployment_page(&Sql(&tx, None), &first, 10).unwrap());
    assert_eq!(
        tx.query_row("SELECT count(*) FROM task_leases", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        1
    );
    tx.commit().unwrap();

    let project = Sql(&host.conn, None);
    let saved = deployment_projection_pending(&project).unwrap();
    assert_eq!(
        apply_deployment_page(&project, &first, 10)
            .unwrap_err()
            .status,
        409
    );
    assert_eq!(deployment_projection_pending(&project).unwrap(), saved);
    assert_eq!(applied_deployment_version(&project).unwrap(), previous);

    command(
        &mut ledger,
        OP,
        &deployment_req(OP, &format!("/keys/{GRANDCHILD}/revoke"), json!({}), 6),
        200,
    );
    let current = deployment_version(&Sql(&ledger, None), OP, 11).unwrap();
    let last =
        deployment_snapshot_page(&Sql(&ledger, None), OP, "red", 11, previous, saved).unwrap();
    assert!(last.is_complete());
    let tx = host.conn.transaction().unwrap();
    let db = Sql(&tx, None);
    assert!(apply_deployment_page(&db, &last, 11).unwrap());
    assert_eq!(applied_deployment_version(&db).unwrap(), Some(current));
    assert!(deployment_projection_pending(&db).unwrap().is_none());
    assert_eq!(
        tx.query_row("SELECT count(*) FROM task_leases", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert_eq!(
        tx.query_row(
            "SELECT count(*) FROM revoked_keys WHERE principal = ?1",
            [GRANDCHILD],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        1
    );
    tx.commit().unwrap();
}

#[test]
#[ignore = "run explicitly in release mode to measure wall time"]
fn deployment_projection_wall_time() {
    use std::time::Instant;

    for (size, revocation_count) in [(128, 128), (2048, 2048), (2048, 100_000)] {
        let mut ledger = Connection::open_in_memory().unwrap();
        ledger.execute_batch(DEPLOYMENT_MIGRATION).unwrap();
        command(
            &mut ledger,
            OP,
            &deployment_req(OP, "/epochs", json!({"id":"epoch","recipient":ROOT}), 1),
            201,
        );
        let tx = ledger.transaction().unwrap();
        tx.execute(
            "WITH RECURSIVE counts(n) AS (VALUES (2) UNION ALL SELECT n + 1 FROM counts WHERE n < ?1)
            INSERT INTO deployment_grants (
                generation, id, token, parent_id, issuer, recipient, delegable, depth
            ) SELECT 1, printf('g%d', n), lower(hex(randomblob(32))), 'epoch', ?2, printf('%064x', n), 1, 2 FROM counts",
            rusqlite::params![size, ROOT],
        ).unwrap();
        tx.execute(
            "WITH RECURSIVE counts(n) AS (VALUES (1) UNION ALL SELECT n + 1 FROM counts WHERE n < ?1)
             INSERT INTO deployment_revocations (principal, revoked_at, version)
             SELECT printf('%064x', n + 100000), 10, 2 + n FROM counts",
            [revocation_count],
        ).unwrap();
        tx.execute(
            "UPDATE deployment_version SET version = ?1",
            [2 + revocation_count],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO deployment_revisions VALUES (?1, lower(hex(randomblob(32))))",
            [2 + revocation_count],
        )
        .unwrap();
        tx.commit().unwrap();
        let central_profile = Cell::new((0, 0));
        let mut project = Host::new();
        let project_profile = Cell::new((0, 0));
        let mut pages = 0;
        let mut maximum_wire_bytes = 0;
        let mut maximum_revocations = 0;
        let mut snapshot_us = 0;
        let mut projection_us = 0;
        loop {
            let cursor = deployment_projection_pending(&Sql(&project.conn, None)).unwrap();
            let started = Instant::now();
            let snapshot = deployment_snapshot_page(
                &Sql(&ledger, Some(&central_profile)),
                OP,
                "red",
                10,
                None,
                cursor,
            )
            .unwrap();
            snapshot_us += started.elapsed().as_micros();
            let serialized = serde_json::to_value(&snapshot).unwrap();
            maximum_revocations =
                maximum_revocations.max(serialized["revocations"].as_array().unwrap().len());
            maximum_wire_bytes =
                maximum_wire_bytes.max(serde_json::to_vec(&snapshot).unwrap().len());
            let started = Instant::now();
            let tx = project.conn.transaction().unwrap();
            let complete =
                apply_deployment_page(&Sql(&tx, Some(&project_profile)), &snapshot, 10).unwrap();
            tx.commit().unwrap();
            projection_us += started.elapsed().as_micros();
            pages += 1;
            if complete {
                break;
            }
        }
        assert!(maximum_revocations <= 512);
        let started = Instant::now();
        for _ in 0..1000 {
            let current = deployment_version(&Sql(&ledger, None), OP, 10).unwrap();
            let applied = applied_deployment_version(&Sql(&project.conn, None)).unwrap();
            assert_eq!(Some(current), applied);
            assert!(
                deployment_projection_pending(&Sql(&project.conn, None))
                    .unwrap()
                    .is_none()
            );
        }
        let cached_ns = started.elapsed().as_nanos() / 1000;
        eprintln!(
            "{size} grants and {revocation_count} revocations: {pages} pages, at most {maximum_revocations} revocations and {maximum_wire_bytes} wire bytes per page, total snapshot {snapshot_us} µs {:?} SQL statements/VM steps, projection {projection_us} µs {:?} SQL statements/VM steps, ledger + project version check {cached_ns} ns average",
            central_profile.get(),
            project_profile.get()
        );
    }
}

#[test]
fn rejects_ledger_reset_and_divergence_at_same_version() {
    let dir = std::env::temp_dir();
    let nonce = uuid_like().unwrap();
    let original_path = dir.join(format!("tixology-ledger-a-{nonce}.sqlite"));
    let clone_path = dir.join(format!("tixology-ledger-b-{nonce}.sqlite"));
    let mut original = Connection::open(&original_path).unwrap();
    original.execute_batch(DEPLOYMENT_MIGRATION).unwrap();
    command(
        &mut original,
        OP,
        &deployment_req(OP, "/epochs", json!({"id":"epoch","recipient":ROOT}), 1),
        201,
    );
    std::fs::copy(&original_path, &clone_path).unwrap();
    let mut clone = Connection::open(&clone_path).unwrap();
    let same_grant = deployment_req(
        ROOT,
        "/grants",
        json!({"id":"grant","parent_id":"epoch","recipient":CHILD}),
        2,
    );
    let original_grant = command(&mut original, OP, &same_grant, 201);
    let clone_grant = command(&mut clone, OP, &same_grant, 201);
    assert_ne!(
        original_grant["roots"]["task"],
        clone_grant["roots"]["task"]
    );

    let project = Host::new();
    let db = Sql(&project.conn, None);
    let snapshot = deployment_snapshot(&Sql(&original, None), OP, "red", 10).unwrap();
    reconcile_deployment(&db, &snapshot, 10).unwrap();
    let previous = applied_deployment_version(&db).unwrap().unwrap();
    let diverged = deployment_version(&Sql(&clone, None), OP, 10).unwrap();
    assert_eq!(previous.ledger, diverged.ledger);
    assert_eq!(previous.version, diverged.version);
    assert_ne!(previous.revision, diverged.revision);
    assert_eq!(
        deployment_snapshot_since(&Sql(&clone, None), OP, "red", 10, Some(previous.clone()))
            .unwrap_err()
            .status,
        409
    );
    let recreated = Connection::open_in_memory().unwrap();
    recreated.execute_batch(DEPLOYMENT_MIGRATION).unwrap();
    let new_snapshot = deployment_snapshot(&Sql(&recreated, None), OP, "red", 10).unwrap();
    assert_eq!(
        reconcile_deployment(&db, &new_snapshot, 10)
            .unwrap_err()
            .status,
        409
    );

    drop(original);
    drop(clone);
    std::fs::remove_file(original_path).unwrap();
    std::fs::remove_file(clone_path).unwrap();
}

fn uuid_like() -> rusqlite::Result<String> {
    Connection::open_in_memory()?
        .query_row("SELECT lower(hex(randomblob(16)))", [], |row| row.get(0))
}

#[test]
fn status_reports_latest_active_epoch_and_exact_expiry() {
    let mut ledger = Connection::open_in_memory().unwrap();
    ledger.execute_batch(DEPLOYMENT_MIGRATION).unwrap();
    let mut status = deployment_req("", "/", Value::Null, 0);
    status.method = "GET".into();
    let uninitialized = command(&mut ledger, OP, &status, 200);
    assert_eq!(uninitialized["epoch_initialized"], false);
    assert_eq!(uninitialized["epoch"], Value::Null);

    command(
        &mut ledger,
        OP,
        &deployment_req(OP, "/epochs", json!({"id":"first","recipient":ROOT}), 1),
        201,
    );
    let first = command(&mut ledger, OP, &status, 200);
    assert_eq!(
        first["epoch"],
        json!({"id":"first","recipient":ROOT,"expires_at":null})
    );
    command(
        &mut ledger,
        OP,
        &deployment_req(
            OP,
            "/epochs",
            json!({"id":"second","recipient":CHILD,"expires_at":15}),
            2,
        ),
        201,
    );
    let second = command(&mut ledger, OP, &status, 200);
    assert_eq!(
        second["epoch"],
        json!({"id":"second","recipient":CHILD,"expires_at":15})
    );
    status.now = 15;
    let after_expiry = command(&mut ledger, OP, &status, 200);
    assert_eq!(after_expiry["epoch"], first["epoch"]);
    assert_eq!(after_expiry["epoch_initialized"], true);
}

#[test]
fn retiring_a_full_epoch_frees_deployment_grant_capacity() {
    let mut ledger = Connection::open_in_memory().unwrap();
    ledger.execute_batch(DEPLOYMENT_MIGRATION).unwrap();
    command(
        &mut ledger,
        OP,
        &deployment_req(OP, "/epochs", json!({"id":"old","recipient":ROOT}), 1),
        201,
    );
    ledger.execute(
        "WITH RECURSIVE n(i) AS (VALUES (2) UNION ALL SELECT i+1 FROM n WHERE i < 2048)
         INSERT INTO deployment_grants (generation,id,token,parent_id,issuer,recipient,delegable,depth)
         SELECT 1, printf('g%d',i), lower(hex(randomblob(32))), 'old', ?1, ?2, 1, 2 FROM n",
        rusqlite::params![ROOT, CHILD],
    ).unwrap();
    let replacement = deployment_req(OP, "/epochs", json!({"id":"new","recipient":CHILD}), 2);
    command(&mut ledger, OP, &replacement, 409);
    command(
        &mut ledger,
        OP,
        &deployment_req(OP, &format!("/keys/{ROOT}/revoke"), json!({}), 3),
        200,
    );
    command(&mut ledger, OP, &replacement, 201);
}

#[test]
fn a_deployment_delegate_cannot_revoke_keys_deployment_wide() {
    let mut ledger = Connection::open_in_memory().unwrap();
    ledger.execute_batch(DEPLOYMENT_MIGRATION).unwrap();
    command(
        &mut ledger,
        OP,
        &deployment_req(OP, "/epochs", json!({"id":"epoch","recipient":ROOT}), 1),
        201,
    );
    command(
        &mut ledger,
        OP,
        &deployment_req(
            ROOT,
            "/grants",
            json!({"id":"agent","parent_id":"epoch","recipient":CHILD}),
            2,
        ),
        201,
    );
    let revoke = format!("/keys/{GRANDCHILD}/revoke");
    command(
        &mut ledger,
        OP,
        &deployment_req(CHILD, &revoke, json!({}), 3),
        403,
    );
    command(
        &mut ledger,
        OP,
        &deployment_req(ROOT, &revoke, json!({}), 4),
        200,
    );
}

#[test]
fn project_local_disable_cascades_through_projected_grants_and_releases_leases() {
    let mut ledger = Connection::open_in_memory().unwrap();
    ledger.execute_batch(DEPLOYMENT_MIGRATION).unwrap();
    command(
        &mut ledger,
        OP,
        &deployment_req(OP, "/epochs", json!({"id":"epoch","recipient":ROOT}), 1),
        201,
    );
    command(
        &mut ledger,
        OP,
        &deployment_req(
            ROOT,
            "/grants",
            json!({
                "id":"child", "parent_id":"epoch", "recipient":CHILD
            }),
            2,
        ),
        201,
    );
    command(
        &mut ledger,
        OP,
        &deployment_req(
            CHILD,
            "/grants",
            json!({
                "id":"grandchild", "parent_id":"child", "recipient":GRANDCHILD
            }),
            3,
        ),
        201,
    );

    let mut red = Host::new();
    let mut blue = Host::new();
    for (project, host) in [("red", &mut red), ("blue", &mut blue)] {
        let snapshot = deployment_snapshot(&Sql(&ledger, None), OP, project, 10).unwrap();
        reconcile_deployment(&Sql(&host.conn, None), &snapshot, 10).unwrap();
        host.invoke(
            GRANDCHILD,
            "POST",
            "/tasks/legacy/claim",
            json!({"lease_seconds":30}),
            200,
        );
    }

    red.invoke(
        CHILD,
        "POST",
        &format!("/principals/{ROOT}/disable"),
        Value::Null,
        403,
    );
    red.invoke(
        ROOT,
        "POST",
        &format!("/principals/{CHILD}/disable"),
        Value::Null,
        200,
    );
    red.invoke(GRANDCHILD, "GET", "/nodes/legacy", Value::Null, 404);
    red.invoke(
        ROOT,
        "POST",
        "/tasks/legacy/claim",
        json!({"lease_seconds":30}),
        200,
    );
    blue.invoke(GRANDCHILD, "GET", "/nodes/legacy", Value::Null, 200);

    command(
        &mut ledger,
        OP,
        &deployment_req(
            ROOT,
            "/grants",
            json!({
                "id":"next", "parent_id":"epoch", "recipient":CHILD,
                "project":"red", "branch":"/spec/", "actions":["read"]
            }),
            4,
        ),
        201,
    );
    let previous = applied_deployment_version(&Sql(&red.conn, None)).unwrap();
    let updated = deployment_snapshot_since(&Sql(&ledger, None), OP, "red", 10, previous).unwrap();
    reconcile_deployment(&Sql(&red.conn, None), &updated, 10).unwrap();
    red.invoke(CHILD, "GET", "/nodes/legacy", Value::Null, 403);
    red.invoke(GRANDCHILD, "GET", "/nodes/legacy", Value::Null, 404);
}

#[test]
fn ledger_secret_designation_uses_live_deployment_ancestry() {
    let mut ledger = Connection::open_in_memory().unwrap();
    ledger.execute_batch(DEPLOYMENT_MIGRATION).unwrap();
    command(
        &mut ledger,
        OP,
        &deployment_req(OP, "/epochs", json!({"id":"epoch","recipient":ROOT}), 1),
        201,
    );
    command(
        &mut ledger,
        OP,
        &deployment_req(
            ROOT,
            "/secrets/designate",
            json!({
                "scope_kind":"root","scope_path":"","reference":"registry-read",
                "manager":CHILD,"purpose":"Pull the project image","max_ttl":120,"recipients":[ROOT],
            }),
            2,
        ),
        200,
    );
}

#[test]
fn deployment_roles_follow_scope_and_keep_a_recoverable_superuser() {
    let mut ledger = Connection::open_in_memory().unwrap();
    ledger.execute_batch(DEPLOYMENT_MIGRATION).unwrap();
    let mut send = |actor, route, body, id, status| {
        command(
            &mut ledger,
            OP,
            &deployment_req(actor, route, body, id),
            status,
        )
    };
    send(
        OP,
        "/roles",
        json!({"id":"primary","role":"deployment-superuser","recipient":ROOT}),
        101,
        201,
    );
    send(
        ROOT,
        "/roles",
        json!({"id":"secondary","role":"deployment-superuser","recipient":CHILD,"parent_id":"primary"}),
        102,
        201,
    );
    send(
        ROOT,
        "/roles",
        json!({"id":"project-admin","role":"project-administrator","recipient":GRANDCHILD,"parent_id":"primary","project":"red","expires_at":20}),
        103,
        201,
    );
    send(
        GRANDCHILD,
        "/roles",
        json!({"id":"cross-project","role":"viewer","recipient":ROOT,"parent_id":"project-admin","project":"blue"}),
        104,
        403,
    );
    send(
        GRANDCHILD,
        "/roles",
        json!({"id":"self-escalation","role":"deployment-superuser","recipient":GRANDCHILD,"parent_id":"project-admin"}),
        105,
        403,
    );
    send(
        GRANDCHILD,
        "/roles",
        json!({"id":"overlong","role":"viewer","recipient":ROOT,"parent_id":"project-admin","project":"red","expires_at":21}),
        106,
        403,
    );
    send(OP, "/grants/primary/revoke", json!({}), 107, 409);
    send(
        OP,
        "/roles",
        json!({"id":"recovery","role":"deployment-superuser","recipient":CHILD}),
        108,
        201,
    );
    send(CHILD, "/grants/primary/revoke", json!({}), 109, 200);
    send(
        GRANDCHILD,
        "/roles",
        json!({"id":"revoked-parent","role":"viewer","recipient":ROOT,"parent_id":"project-admin","project":"red"}),
        110,
        403,
    );
    send(OP, &format!("/keys/{CHILD}/revoke"), json!({}), 111, 409);
    let action: String = ledger
        .query_row(
            "SELECT action FROM deployment_role_audit WHERE grant_id='recovery'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(action, "recover");
}

#[test]
fn deployment_status_keeps_named_superusers_out_of_working_epochs() {
    let mut ledger = Connection::open_in_memory().unwrap();
    ledger.execute_batch(DEPLOYMENT_MIGRATION).unwrap();
    let mut status = deployment_req(OP, "/", Value::Null, 100);
    status.method = "GET".into();
    command(
        &mut ledger,
        OP,
        &deployment_req(
            OP,
            "/roles",
            json!({"id":"primary","role":"deployment-superuser","recipient": ROOT}),
            101,
        ),
        201,
    );
    let body = command(&mut ledger, OP, &status, 200);
    assert_eq!(body["epoch_initialized"], false);
    assert!(body["epoch"].is_null());
    command(
        &mut ledger,
        OP,
        &deployment_req(
            OP,
            "/epochs",
            json!({"id":"working","recipient": CHILD}),
            102,
        ),
        201,
    );
    command(
        &mut ledger,
        OP,
        &deployment_req(
            OP,
            "/roles",
            json!({"id":"recovery","role":"deployment-superuser","recipient": GRANDCHILD}),
            103,
        ),
        201,
    );
    let body = command(&mut ledger, OP, &status, 200);
    assert_eq!(body["epoch_initialized"], true);
    assert_eq!(body["epoch"]["id"], "working");
}

#[test]
fn cold_root_retains_its_kill_switch_after_superuser_bootstrap() {
    let mut ledger = Connection::open_in_memory().unwrap();
    ledger.execute_batch(DEPLOYMENT_MIGRATION).unwrap();
    command(
        &mut ledger,
        OP,
        &deployment_req(
            OP,
            "/roles",
            json!({"id":"primary","role":"deployment-superuser","recipient": ROOT}),
            101,
        ),
        201,
    );
    command(
        &mut ledger,
        OP,
        &deployment_req(OP, &format!("/keys/{OP}/revoke"), json!({}), 102),
        200,
    );
    command(
        &mut ledger,
        OP,
        &deployment_req(
            ROOT,
            "/roles",
            json!({"id":"peer","role":"deployment-superuser","recipient": CHILD,"parent_id":"primary"}),
            103,
        ),
        403,
    );
}

#[test]
fn legacy_working_epoch_cannot_revoke_a_parented_superuser_key() {
    let mut ledger = Connection::open_in_memory().unwrap();
    ledger.execute_batch(DEPLOYMENT_MIGRATION).unwrap();
    command(
        &mut ledger,
        OP,
        &deployment_req(
            OP,
            "/roles",
            json!({"id":"primary","role":"deployment-superuser","recipient": ROOT}),
            101,
        ),
        201,
    );
    command(
        &mut ledger,
        OP,
        &deployment_req(
            ROOT,
            "/roles",
            json!({"id":"peer","role":"deployment-superuser","recipient": CHILD,"parent_id":"primary"}),
            102,
        ),
        201,
    );
    command(
        &mut ledger,
        OP,
        &deployment_req(
            OP,
            "/epochs",
            json!({"id":"working","recipient": GRANDCHILD}),
            103,
        ),
        201,
    );
    let route = format!("/keys/{CHILD}/revoke");
    command(
        &mut ledger,
        OP,
        &deployment_req(GRANDCHILD, &route, json!({}), 104),
        403,
    );
    command(
        &mut ledger,
        OP,
        &deployment_req(ROOT, &route, json!({}), 105),
        200,
    );
}

#[test]
fn passkey_admission_tracks_live_deployment_grant_and_current_root() {
    use tixology_domain::require_passkey_signer;
    let mut ledger = Connection::open_in_memory().unwrap();
    ledger.execute_batch(DEPLOYMENT_MIGRATION).unwrap();
    let admit = |ledger: &Connection, cold: &str, principal: &str, time| {
        require_passkey_signer(&Sql(ledger, None), cold, principal, time).is_ok()
    };
    assert!(admit(&ledger, OP, OP, 10));
    assert!(!admit(&ledger, OP, ROOT, 10));
    command(
        &mut ledger,
        OP,
        &deployment_req(
            OP,
            "/epochs",
            json!({"id":"working","recipient":ROOT,"expires_at":20}),
            101,
        ),
        201,
    );
    command(
        &mut ledger,
        OP,
        &deployment_req(
            ROOT,
            "/grants",
            json!({"id":"scoped","parent_id":"working","project":"red","branch":"/task/","actions":["read"],"recipient":CHILD}),
            102,
        ),
        201,
    );
    assert!(admit(&ledger, OP, ROOT, 19));
    assert!(admit(&ledger, OP, CHILD, 19));
    assert!(!admit(&ledger, OP, CHILD, 20));
    command(
        &mut ledger,
        OP,
        &deployment_req(OP, "/grants/scoped/revoke", json!({}), 103),
        200,
    );
    assert!(!admit(&ledger, OP, CHILD, 11));
    assert!(admit(&ledger, GRANDCHILD, GRANDCHILD, 12));
    assert!(!admit(&ledger, GRANDCHILD, ROOT, 12));
    assert!(!admit(&ledger, GRANDCHILD, OP, 12));
}
