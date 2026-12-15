use rusqlite::Connection;
use tixology_domain::MIGRATIONS;

#[test]
fn upgrade_backfills_duplicate_signals_and_the_projection_tracks_mutations() {
    let db = Connection::open_in_memory().unwrap();
    db.pragma_update(None, "foreign_keys", true).unwrap();
    for migration in &MIGRATIONS[..118] {
        db.execute_batch(migration).unwrap();
    }
    db.execute_batch(
        r#"INSERT INTO nodes(id,path,title,document,task_open) VALUES
           ('legacy','/task/private/legacy/','Legacy',
            '{"external_ref":"urn:fixture:legacy","error_signature":"E731","files":["src/cache.rs"]}',1),
           ('unsupported','/task/private/unsupported/','Unsupported',
            '{"ticket_schema_version":2,"error_signature":"E731"}',1),
           ('spec','/spec/project/doc/','Specification','{"error_signature":"E731"}',0);"#,
    ).unwrap();
    db.execute_batch(MIGRATIONS[118]).unwrap();
    let rows = |sql: &str| db.query_row(sql, [], |row| row.get::<_, i64>(0)).unwrap();
    assert_eq!(rows("SELECT count(*) FROM ticket_duplicate_signals"), 3);
    assert_eq!(
        rows(
            "SELECT count(*) FROM ticket_duplicate_signals WHERE value='urn:fixture:legacy' AND kind=1"
        ),
        1
    );
    db.execute_batch(
        r#"UPDATE nodes SET document='{"error_signature":null,"externalReferences":[null,"bad",{"relation":"trackedAs","target":"urn:test:replacement"}]}'
           WHERE id='legacy';
           UPDATE nodes SET task_open=0 WHERE id='legacy';"#,
    ).unwrap();
    assert_eq!(
        rows(
            "SELECT count(*) FROM ticket_duplicate_signals WHERE task_open=0 AND value='urn:test:replacement'"
        ),
        1
    );
    assert_eq!(rows("SELECT count(*) FROM ticket_duplicate_signals"), 1);
    db.execute(
        "UPDATE nodes SET path='/spec/legacy/' WHERE id='legacy'",
        [],
    )
    .unwrap();
    assert_eq!(rows("SELECT count(*) FROM ticket_duplicate_signals"), 0);
}
