use rusqlite::Connection;
use tixology_domain::MIGRATIONS;

#[test]
fn schedule_capacity_is_bound_to_the_clock_and_every_enclosing_phase() {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
    for sql in MIGRATIONS {
        db.execute_batch(sql).unwrap();
    }
    db.execute_batch("
        INSERT INTO workflow_phases (id, path, accepted_at, accepted_by)
        VALUES ('parent', '/task/order/', 1, 'operator'),
               ('nested', '/task/order/a/', 2, 'operator'),
               ('sibling', '/task/order/b/', 2, 'operator');
        INSERT INTO nodes (id, path, title, version, accepted_at, accepted_by)
        VALUES ('busy', '/task/order/a/busy/', 'Busy', 1, 2, 'operator'),
               ('queued', '/task/order/b/queued/', 'Queued', 1, 2, 'operator');
        INSERT INTO workflow_phase_schedule_policy VALUES
            ('parent', 1, 1, 1, 1, 60, 3),
            ('nested', 1, 1, 1, 1, 60, 3),
            ('sibling', 1, 1, 1, 1, 60, 3);
        INSERT INTO task_leases(task_id, owner, token, expires_at) VALUES ('busy', 'worker', 'token', 10);
    ").unwrap();
    let occupancy = |now| {
        db.query_row(
            "SELECT count(*) FROM workflow_schedule_phase_leases
         WHERE phase_id = 'parent' AND expires_at > ?1",
            [now],
            |row| row.get::<_, i64>(0),
        )
        .unwrap()
    };
    assert_eq!(occupancy(9_999_999), 1);
    assert_eq!(occupancy(10_000_000), 0);
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM workflow_schedule_phase_leases
         WHERE phase_id = 'sibling'",
            [],
            |row| row.get::<_, i64>(0),
        )
        .unwrap(),
        0
    );
}

#[test]
fn adaptive_build_limit_guards_ordinary_claims_in_the_enclosing_phase() {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
    for sql in MIGRATIONS {
        db.execute_batch(sql).unwrap();
    }
    db.execute_batch(
        r#"
        INSERT INTO workflow_phases (id, path, accepted_at, accepted_by)
        VALUES ('parent', '/task/parent/', 1, 'operator'),
               ('child', '/task/parent/child/', 1, 'operator');
        INSERT INTO workflow_phase_schedule_policy VALUES ('parent', 4, 4, 1, 1, 60, 3);
        INSERT INTO nodes (id, path, title, version, accepted_at, accepted_by, document)
        VALUES ('one', '/task/parent/one/', 'One', 1, 1, 'operator', '{"scaling_scope":{}}'),
               ('two', '/task/parent/child/two/', 'Two', 1, 1, 'operator', 'null');
        INSERT INTO task_leases (task_id, owner, token, expires_at, claimed_at)
        VALUES ('one', 'worker', 'first', 10, 1000000);
    "#,
    )
    .unwrap();
    let claim = "INSERT INTO task_leases (task_id, owner, token, expires_at, claimed_at)
                 VALUES ('two', 'worker', 'second', 20, ?1)";
    let error = db.execute(claim, [9_999_999]).unwrap_err();
    assert!(
        error.to_string().contains("adaptive build capacity"),
        "{error}"
    );
    db.execute(claim, [10_000_000]).unwrap();
}
