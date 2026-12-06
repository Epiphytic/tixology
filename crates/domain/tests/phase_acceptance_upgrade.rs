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
