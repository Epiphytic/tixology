use rusqlite::{Connection, params};
use tixology_domain::MIGRATIONS;

const CANDIDATES: &str = "
    SELECT id FROM grants
    WHERE recipient = ?1 AND id > ?2
      AND tree = 'task' AND actions = 4 AND delegable = 0
      AND parent_id IS NOT NULL AND revoked_at IS NULL
    ORDER BY id
    LIMIT ?3";

#[test]
fn builder_candidates_seek_the_actors_exact_grant_ids_without_sorting() {
    let conn = Connection::open_in_memory().unwrap();
    conn.pragma_update(None, "foreign_keys", true).unwrap();
    for migration in MIGRATIONS {
        conn.execute_batch(migration).unwrap();
    }
    conn.execute_batch(
        "INSERT INTO grants (id,issuer,recipient,tree,branch,actions,delegable,depth)
         VALUES ('root','operator','issuer','task','/task/',5,1,1);
         INSERT INTO grants (id,parent_id,issuer,recipient,tree,branch,actions,delegable,depth,expires_at,revoked_at)
         VALUES ('a','root','issuer','builder','task','/task/a/',4,0,2,NULL,NULL),
                ('b','root','issuer','builder','task','/task/b/',4,0,2,NULL,1),
                ('c','root','issuer','unrelated','task','/task/c/',4,0,2,NULL,NULL),
                ('d','root','issuer','builder','task','/task/d/',5,0,2,NULL,NULL),
                ('e','root','issuer','builder','task','/task/e/',4,1,2,NULL,NULL),
                ('f','root','issuer','builder','task','/task/f/',4,0,2,1,NULL),
                ('g','root','issuer','builder','task','/task/g/',4,0,2,NULL,NULL);",
    )
    .unwrap();

    let mut candidates = conn.prepare(CANDIDATES).unwrap();
    let selected = candidates
        .query_map(params!["builder", "a", 2], |row| row.get::<_, String>(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    // Expiry is evaluated within the examination budget by the shared claim check.
    assert_eq!(selected, ["f", "g"]);

    let mut statement = conn
        .prepare(&format!("EXPLAIN QUERY PLAN {CANDIDATES}"))
        .unwrap();
    let plan = statement
        .query_map(params!["builder", "a", 2], |row| row.get::<_, String>(3))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert!(
        plan.iter().any(|step| {
            step.contains("grants_builder_ready_seek") && step.contains("recipient=? AND id>?")
        }),
        "expected an actor/grant keyset seek, got {plan:?}"
    );
    assert!(
        plan.iter().all(|step| !step.contains("TEMP B-TREE")),
        "unexpected sort in bounded candidate scan: {plan:?}"
    );
}
