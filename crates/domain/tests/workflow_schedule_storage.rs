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
