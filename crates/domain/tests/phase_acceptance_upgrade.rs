use rusqlite::Connection;

#[test]
fn existing_open_tasks_share_an_upgrade_acceptance_timestamp() {
    let conn = Connection::open_in_memory().unwrap();
    for sql in &tixology_domain::MIGRATIONS[..13] {
        conn.execute_batch(sql).unwrap();
    }
    conn.execute_batch(
        "INSERT INTO nodes (id,path,title,task_open) VALUES
         ('old-first','/task/old-first/','First task',1),
         ('old-second','/task/old-second/','Second task',1),
         ('closed','/task/closed/','Closed task',0),
         ('spec','/spec/design/','Specification',1);",
    )
    .unwrap();
    for sql in &tixology_domain::MIGRATIONS[13..] {
        conn.execute_batch(sql).unwrap();
    }
    let state: (i64, i64, Option<String>) = conn
        .query_row(
            "SELECT count(*), count(DISTINCT accepted_at), max(accepted_by) FROM nodes
             WHERE accepted_at > 0",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(state, (2, 1, None));
}

#[test]
fn workflow_storage_upgrade_preserves_legacy_leases_and_immutable_package_identity() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch("PRAGMA foreign_keys=ON;").unwrap();
    for sql in &tixology_domain::MIGRATIONS[..15] {
        conn.execute_batch(sql).unwrap();
    }
    conn.execute_batch(
        "INSERT INTO nodes (id,path,title,task_open,accepted_at)
         VALUES ('leased','/task/leased/','Existing lease',1,1),('new','/task/new/','New task',1,NULL);
         INSERT INTO task_leases (task_id,owner,token,expires_at,claimed_at)
         VALUES ('leased','owner','fixture-token',100,1);",
    )
    .unwrap();
    for sql in &tixology_domain::MIGRATIONS[15..] {
        conn.execute_batch(sql).unwrap();
    }
    let state: (i64, i64, u8) = conn
        .query_row(
            "SELECT (SELECT count(*) FROM task_leases WHERE task_id='leased' AND expires_at=100),
                    (SELECT count(*) FROM task_workflow_pins),
                    (SELECT priority FROM nodes WHERE id='leased')",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(state, (1, 0, 100));
    conn.execute_batch(
        "INSERT INTO workflow_packages (digest, workflow_id, version, turtle)
         VALUES ('digest', 'urn:workflow', '1', 'fixture'), ('other', 'urn:workflow', '2', 'fixture');
         INSERT INTO task_workflow_pins (task_id, digest, state)
         VALUES ('new', 'digest', 'urn:state:ready');",
    )
    .unwrap();
    assert!(
        conn.execute("UPDATE workflow_packages SET turtle = 'replacement'", [])
            .is_err()
    );
    assert!(
        conn.execute("UPDATE task_workflow_pins SET digest = 'other'", [])
            .is_err()
    );
    assert!(
        conn.execute("DELETE FROM workflow_packages WHERE digest = 'other'", [])
            .is_err()
    );
    assert!(conn.execute("DELETE FROM task_workflow_pins", []).is_err());
}

#[test]
fn transition_storage_upgrade_preserves_existing_pins_and_makes_receipts_immutable() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch("PRAGMA foreign_keys=ON;").unwrap();
    for sql in &tixology_domain::MIGRATIONS[..17] {
        conn.execute_batch(sql).unwrap();
    }
    conn.execute_batch(
        "INSERT INTO nodes (id,path,title,task_open,accepted_at)
         VALUES ('task','/task/task/','Task',1,1);
         INSERT INTO workflow_packages (digest,workflow_id,version,turtle)
         VALUES ('digest','urn:w','1','fixture');
         INSERT INTO task_workflow_pins (task_id,digest,state)
         VALUES ('task','digest','urn:initial');",
    )
    .unwrap();
    for sql in &tixology_domain::MIGRATIONS[17..18] {
        conn.execute_batch(sql).unwrap();
    }
    assert_eq!(
        conn.query_row("SELECT state FROM task_workflow_pins", [], |row| row
            .get::<_, String>(0))
            .unwrap(),
        "urn:initial",
    );
    conn.execute_batch(
        "INSERT INTO workflow_transition_receipts
         (task_id,transition,digest,from_state,to_state,actor,event_id,idempotency_key,request_digest,
          work_revision,acceptance_actor,authority_grant,authority_lineage,evidence,evidence_digest,recorded_at)
         VALUES ('task','urn:transition','digest','urn:initial','urn:next','reviewer','event','key','request',
                 1,'acceptor','grant','[]','{}','evidence',2);",
    )
    .unwrap();
    for sql in &tixology_domain::MIGRATIONS[18..] {
        conn.execute_batch(sql).unwrap();
    }
    assert_eq!(
        conn.query_row(
            "SELECT state, enrollment_issuer FROM task_workflow_pins",
            [],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)),
        )
        .unwrap(),
        ("urn:initial".to_owned(), None),
    );
    assert_eq!(
        conn.query_row(
            "SELECT actor FROM workflow_transition_receipts",
            [],
            |row| row.get::<_, String>(0)
        )
        .unwrap(),
        "reviewer",
    );
    conn.execute(
        "UPDATE task_workflow_pins SET enrollment_issuer = 'issuer'",
        [],
    )
    .unwrap();
    assert!(
        conn.execute(
            "UPDATE task_workflow_pins SET enrollment_issuer = 'replacement'",
            []
        )
        .is_err()
    );
    assert!(
        conn.execute(
            "UPDATE workflow_transition_receipts SET actor = 'different'",
            []
        )
        .is_err()
    );
    assert!(
        conn.execute("DELETE FROM workflow_transition_receipts", [])
            .is_err()
    );
}

#[test]
fn workflow_upgrade_from_priority_schema_preserves_ranked_tasks() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch("PRAGMA foreign_keys=ON;").unwrap();
    for sql in &tixology_domain::MIGRATIONS[..15] {
        conn.execute_batch(sql).unwrap();
    }
    conn.execute_batch(include_str!("../../../migrations/0016_task_priority.sql"))
        .unwrap();
    conn.execute_batch(
        "INSERT INTO nodes (id,path,title,task_open,priority) VALUES
         ('urgent','/task/z/','Urgent task',1,222),('ordinary','/task/a/','Ordinary task',1,100);",
    )
    .unwrap();
    for sql in &tixology_domain::MIGRATIONS[16..] {
        conn.execute_batch(sql).unwrap();
    }
    let priorities = conn
        .prepare("SELECT id, priority FROM nodes ORDER BY priority DESC, path")
        .unwrap()
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(
        priorities,
        [("urgent".into(), 222), ("ordinary".into(), 100)]
    );
    assert_eq!(
        conn.query_row(
            "SELECT count(*) FROM workflow_enrollment_grants",
            [],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        0,
    );
}
