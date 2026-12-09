use rusqlite::Connection;
use tixology_domain::MIGRATIONS;

fn generation(connection: &Connection) -> i64 {
    connection
        .query_row(
            "SELECT generation FROM rdf_validation_generation WHERE id=1",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

#[test]
fn generation_tracks_authority_nodes_and_active_sources_transactionally() {
    let connection = Connection::open_in_memory().unwrap();
    connection
        .pragma_update(None, "foreign_keys", true)
        .unwrap();
    for migration in MIGRATIONS {
        connection.execute_batch(migration).unwrap();
    }
    let mut current = generation(&connection);
    for mutation in [
        "INSERT INTO grants(id,issuer,recipient,tree,branch,actions,delegable,depth) VALUES ('grant','root','worker','spec','/spec/',3,0,1)",
        "UPDATE grants SET expires_at=10 WHERE id='grant'",
        "UPDATE grants SET revoked_at=2 WHERE id='grant'",
        "INSERT INTO revoked_keys VALUES ('worker', 2)",
        "INSERT INTO pool_bindings(id,recipient,kind,issuer,audience,claim,value) VALUES ('binding','worker','oidc','issuer','audience','claim','member')",
        "UPDATE pool_bindings SET removed_at=3 WHERE id='binding'",
        "INSERT INTO deployment_projection VALUES (1,1,'ledger','rev1')",
        "UPDATE deployment_projection SET version=2,revision='rev2'",
        "INSERT INTO nodes(id,path,title) VALUES ('node','/spec/node/','Node')",
        "UPDATE nodes SET path='/spec/moved/' WHERE id='node'",
        "DELETE FROM nodes WHERE id='node'",
        "INSERT INTO import_graphs(destination,source,document) VALUES ('/spec/','source','')",
        "UPDATE import_graphs SET version=version+1",
        "DELETE FROM import_graphs",
    ] {
        connection.execute_batch(mutation).unwrap();
        let updated = generation(&connection);
        assert!(updated > current, "{mutation}");
        current = updated;
    }
    connection
        .execute_batch(
            "UPDATE grants SET revoked_at=2 WHERE id='grant';
         UPDATE deployment_projection SET version=2,revision='rev2';
         INSERT INTO nodes(id,path,title) VALUES ('node','/spec/node/','Node');",
        )
        .unwrap();
    assert_eq!(generation(&connection), current + 1);
    current += 1;

    connection.execute_batch(
        "UPDATE nodes SET title='New title' WHERE id='node';
         INSERT INTO rdf_stages(id,owner,intent,automatic,destination,source,expected_version,manifest,policy,bytes,expires_at)
         VALUES ('stage','writer','intent',1,'/spec/','source',0,'manifest','conflict',0,100);
         INSERT INTO rdf_stage_validation VALUES ('stage','{}');
         INSERT INTO rdf_validation_named(stage_id,statement,slice,sides) VALUES ('stage','statement',0,1);
         DELETE FROM rdf_stages WHERE id='stage';",
    ).unwrap();
    assert_eq!(generation(&connection), current);
    assert_eq!(
        connection
            .query_row::<i64, _, _>("SELECT (SELECT count(*) FROM rdf_stage_validation) + (SELECT count(*) FROM rdf_validation_named)", [], |row| row
                .get(0))
            .unwrap(),
        0
    );

    connection
        .execute_batch("BEGIN; DELETE FROM grants WHERE id='grant';")
        .unwrap();
    assert!(generation(&connection) > current);
    connection.execute_batch("ROLLBACK;").unwrap();
    assert_eq!(generation(&connection), current);
}

#[test]
fn generation_upgrade_preserves_open_uploads_and_existing_heads() {
    assert_eq!(
        MIGRATIONS[54],
        include_str!("../../../migrations/0055_rdf_validation_generation.sql"),
        "use the reserved RDF migration slot",
    );
    for previous in [50, 54] {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .pragma_update(None, "foreign_keys", true)
            .unwrap();
        for sql in &MIGRATIONS[..previous] {
            connection.execute_batch(sql).unwrap();
        }
        connection.execute_batch(
            "INSERT INTO import_graphs(destination,source,document) VALUES ('/spec/','source','');
             INSERT INTO rdf_stages(id,owner,intent,automatic,destination,source,expected_version,manifest,policy,bytes,expires_at)
             VALUES ('stage','writer','intent',1,'/spec/','source',1,'manifest','conflict',0,100);",
        ).unwrap();
        for sql in &MIGRATIONS[previous..55] {
            connection.execute_batch(sql).unwrap();
        }
        assert_eq!(generation(&connection), 0);
        let open_uploads: i64 = connection
            .query_row(
                "SELECT count(*) FROM rdf_stages JOIN import_graphs USING(destination, source)
             WHERE rdf_stages.expected_version=import_graphs.version",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(open_uploads, 1);
    }
}
