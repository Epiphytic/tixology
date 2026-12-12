use super::*;

const ROUTE: &str = "/imports/rdf-neighborhood";
const ROOT_ENTITY: &str = "urn:fixture:root";
const RELATION: &str = "urn:fixture:link";
const DESTINATION: &str = "/spec/repository/";

fn import(host: &mut Host, source: &str, text: &str) {
    host.invoke(
        ROOT,
        "POST",
        "/imports",
        json!({
            "destination": DESTINATION,
            "source": source,
            "format": "turtle",
            "content": text,
        }),
        200,
    );
}

fn query(host: &mut Host, depth: usize) -> Value {
    host.invoke(
        ROOT,
        "POST",
        ROUTE,
        json!({
            "root": ROOT_ENTITY,
            "predicates": [RELATION],
            "direction": "outgoing",
            "depth": depth,
            "page_size": 16,
        }),
        200,
    )
}

#[test]
fn signed_rdf_neighborhood_is_breadth_first_across_sources() {
    let mut host = Host::new();
    host.bootstrap();
    import(
        &mut host,
        "module-b",
        "<urn:fixture:b> <urn:fixture:link> <urn:fixture:c> .\n\
         <urn:fixture:a> <urn:fixture:link> <urn:fixture:c> .\n\
         <urn:fixture:c> <urn:fixture:link> <urn:fixture:root> .\n\
         <urn:fixture:c> <urn:fixture:label> \"leaf\" .\n",
    );
    import(
        &mut host,
        "module-a",
        "<urn:fixture:root> <urn:fixture:link> <urn:fixture:b> .\n\
         <urn:fixture:root> <urn:fixture:link> <urn:fixture:a> .\n\
         <urn:fixture:root> <urn:fixture:label> \"root\" .\n\
         <urn:fixture:root> <urn:fixture:link> <https://reference.invalid/page> .\n",
    );

    let expectations = [
        vec!["urn:fixture:root"],
        vec!["urn:fixture:root", "urn:fixture:a", "urn:fixture:b"],
        vec![
            "urn:fixture:root",
            "urn:fixture:a",
            "urn:fixture:b",
            "urn:fixture:c",
        ],
    ];
    for (depth, expected) in expectations.iter().enumerate() {
        let response = query(&mut host, depth);
        let entities = response["entities"].as_array().unwrap();
        assert_eq!(
            entities
                .iter()
                .map(|value| value["iri"].as_str().unwrap())
                .collect::<Vec<_>>(),
            *expected,
        );
        assert_eq!(entities[0]["depth"], 0);
        assert!(
            entities[0]["statements"]
                .as_array()
                .unwrap()
                .iter()
                .any(|statement| {
                    statement["predicate"] == "urn:fixture:label"
                        && statement["object"]["value"] == "root"
                })
        );
        assert!(
            entities[0]["statements"]
                .as_array()
                .unwrap()
                .iter()
                .any(|statement| {
                    statement["object"]["value"] == "https://reference.invalid/page"
                })
        );
        assert!(response["cursor"].is_null());
    }
    assert_eq!(query(&mut host, 2)["sha256"], query(&mut host, 2)["sha256"]);
}

#[test]
fn signed_rdf_neighborhood_digest_excludes_hidden_references_in_readable_source() {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant("linked-reader", "root-spec", CHILD, DESTINATION, &["read"]),
        201,
    );
    host.invoke(
        ROOT,
        "POST",
        "/nodes",
        json!({"id":"hidden","path":"/task/hidden/","title":"Hidden"}),
        201,
    );
    import(
        &mut host,
        "module-a",
        "<urn:fixture:root> <urn:fixture:label> \"root\" .\n\
         <urn:fixture:root> <urn:fixture:link> <urn:fixture:a> .\n\
         <urn:fixture:a> <urn:fixture:label> \"visible child\" .\n",
    );
    let input = json!({
        "root": ROOT_ENTITY,
        "predicates": [RELATION],
        "direction": "outgoing",
        "depth": 1,
        "page_size": 16,
    });
    let visible = host.invoke(CHILD, "POST", ROUTE, input.clone(), 200);
    assert_eq!(visible["entities"].as_array().unwrap().len(), 2);

    import(
        &mut host,
        "module-private-ref",
        "<urn:fixture:root> <urn:fixture:link> <urn:tixology:node:alpha:hidden> .\n",
    );
    let with_hidden = host.invoke(CHILD, "POST", ROUTE, input.clone(), 200);
    assert_eq!(with_hidden["entities"], visible["entities"]);
    assert_eq!(with_hidden["sha256"], visible["sha256"]);
    assert_eq!(with_hidden["cursor"], visible["cursor"]);

    let mut missing = input.clone();
    missing["root"] = json!("urn:tixology:node:alpha:unknown");
    let mut unreadable = input;
    unreadable["root"] = json!("urn:tixology:node:alpha:hidden");
    assert_eq!(
        host.invoke(CHILD, "POST", ROUTE, missing, 404),
        host.invoke(CHILD, "POST", ROUTE, unreadable, 404),
    );
}

fn schema58_import(source: &str, graph: &str) -> Host {
    let mut host = Host::version_three();
    for migration in &MIGRATIONS[3..58] {
        host.conn.execute_batch(migration).unwrap();
    }
    host.bootstrap();
    // Today's import handler also checks pins and local ownership. Remove the
    // empty registry again before exercising the actual 58 to 59 upgrade.
    host.conn.execute_batch(MIGRATIONS[95]).unwrap();
    host.conn.execute_batch(MIGRATIONS[101]).unwrap();
    import(&mut host, source, graph);
    host.conn
        .execute_batch("DROP TABLE rdf_local_sources")
        .unwrap();
    host.conn
        .execute_batch("DROP TABLE schema_heads; DROP TABLE schema_activations;")
        .unwrap();
    host
}

#[test]
fn adjacency_sidecar_keeps_predecessor_revisions_unqualified_until_rebuilt() {
    let host = schema58_import(
        "legacy-neighborhood",
        "<urn:fixture:root> <urn:fixture:link> <urn:fixture:a> .\n",
    );

    host.conn.execute_batch(MIGRATIONS[58]).unwrap();
    let ready: i64 = host
        .conn
        .query_row(
            "SELECT adjacency_ready FROM rdf_index_revisions
         WHERE destination=?1 AND source='legacy-neighborhood' AND version=1",
            [DESTINATION],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(ready, 0);
    // Exercise the pre-D1 assertion insertion shape after the upgrade.
    host.conn
        .execute(
            "INSERT INTO rdf_assertions(revision,subject,predicate,object)
             SELECT id,'<urn:fixture:root>','urn:fixture:link','<urn:fixture:b>'
             FROM rdf_index_revisions WHERE source='legacy-neighborhood' AND version=1",
            [],
        )
        .unwrap();
    let outstanding: i64 = host
        .conn
        .query_row(
            "SELECT count(*) FROM rdf_assertions a JOIN rdf_index_revisions r ON r.id=a.revision
         WHERE r.source='legacy-neighborhood'
           AND a.neighborhood_partition IS NULL AND r.adjacency_ready=0",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(outstanding, 2);
}

#[test]
fn signed_inline_index_writer_groups_complete_local_reference_sets() {
    let mut host = Host::new();
    host.bootstrap();
    for id in ["local-owner", "local-relation", "local-datatype"] {
        host.invoke(
            ROOT,
            "POST",
            "/nodes",
            json!({"id":id,"title":id,"path":format!("{DESTINATION}{id}/")}),
            201,
        );
    }
    import(
        &mut host,
        "indexed-neighborhood",
        "@prefix local: <urn:tixology:node:alpha:> .
         local:local-owner local:local-relation \"first\"^^local:local-datatype .
         local:local-owner local:local-relation \"second\"^^local:local-datatype .
         <urn:external:subject> <urn:external:relation> <urn:external:object> .
",
    );
    let indexed: (i64, i64, i64) = host
        .conn
        .query_row(
            "SELECT r.adjacency_ready,count(DISTINCT a.neighborhood_partition),
                    count(a.neighborhood_partition)
             FROM rdf_index_revisions r JOIN rdf_assertions a ON a.revision=r.id
             WHERE r.source='indexed-neighborhood' AND r.version=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(indexed, (1, 2, 3));
    let requirements = host
        .conn
        .prepare(
            "SELECT req.node_id FROM rdf_neighborhood_requirements req
         JOIN rdf_neighborhood_partitions p ON p.id=req.partition
         JOIN rdf_index_revisions r ON r.id=p.revision
         WHERE r.source='indexed-neighborhood' ORDER BY req.node_id",
        )
        .unwrap()
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(
        requirements,
        ["local-datatype", "local-owner", "local-relation"]
    );
    host.conn
        .execute(
            "INSERT INTO rdf_assertions(revision,subject,predicate,object)
         SELECT id,'<urn:legacy:subject>','urn:legacy:predicate','<urn:legacy:object>'
         FROM rdf_index_revisions WHERE source='indexed-neighborhood' AND version=1",
            [],
        )
        .unwrap();
    let readiness_after_unqualified_write: i64 = host
        .conn
        .query_row(
            "SELECT adjacency_ready FROM rdf_index_revisions
         WHERE source='indexed-neighborhood' AND version=1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(readiness_after_unqualified_write, 0);
}

#[test]
fn adjacency_sidecar_charges_distinct_assertions_to_each_source_partition() {
    let mut host = Host::new();
    host.bootstrap();
    host.conn
        .execute_batch(
            "INSERT INTO rdf_index_revisions(id,destination,source) VALUES
             ('left','/spec/repository/','left'), ('right','/spec/repository/','right');
         INSERT INTO rdf_neighborhood_partitions(id,revision,fingerprint,required_count) VALUES
             (1,'left','none',0), (2,'right','none',0);
         WITH RECURSIVE terms(n) AS (
             VALUES(1) UNION ALL SELECT n+1 FROM terms WHERE n<4096
         )
         INSERT INTO rdf_assertions(revision,subject,predicate,object)
         SELECT 'left','<urn:root>','urn:link',printf('<urn:neighbor:%04d>',n) FROM terms;
         UPDATE rdf_assertions SET neighborhood_partition=1 WHERE revision='left';",
        )
        .unwrap();

    let degree: i64 = host
        .conn
        .query_row(
            "SELECT degree FROM rdf_neighborhood_degree
         WHERE partition=1 AND direction=0 AND entity='<urn:root>'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(degree, 4096);

    host.conn
        .execute_batch(
            "INSERT INTO rdf_assertions(revision,subject,predicate,object) VALUES
           ('left','<urn:root>','urn:link','<urn:overflow>'),
           ('right','<urn:root>','urn:link','<urn:independent>');
         UPDATE rdf_assertions SET neighborhood_partition=2 WHERE revision='right';",
        )
        .unwrap();
    let overflow = host.conn.execute(
        "UPDATE rdf_assertions SET neighborhood_partition=1
         WHERE revision='left' AND object='<urn:overflow>'",
        [],
    );
    assert!(overflow.is_err());
    let degree: i64 = host
        .conn
        .query_row(
            "SELECT degree FROM rdf_neighborhood_degree
         WHERE partition=2 AND direction=0 AND entity='<urn:root>'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(degree, 1);

    host.conn
        .execute_batch(
            "DELETE FROM rdf_assertions
         WHERE revision='left' AND object='<urn:neighbor:0001>';
         UPDATE rdf_assertions SET neighborhood_partition=1
         WHERE revision='left' AND object='<urn:overflow>';",
        )
        .unwrap();
    let degree: i64 = host
        .conn
        .query_row(
            "SELECT degree FROM rdf_neighborhood_degree
         WHERE partition=1 AND direction=0 AND entity='<urn:root>'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(degree, 4096);

    host.conn
        .execute_batch(
            "DELETE FROM rdf_assertions WHERE revision='right';
             DELETE FROM rdf_index_revisions WHERE id='right';",
        )
        .unwrap();
    let exists: bool = host
        .conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM rdf_neighborhood_partitions WHERE id=2)",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(!exists);
}

#[test]
fn rdf_adjacent_retirement_batches_do_not_scan_the_rest_of_a_partition() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let mut host = Host::new();
    host.bootstrap();
    host.conn
        .execute_batch(
            "INSERT INTO rdf_index_revisions(id,destination,source)
         VALUES('retired','/spec/repository/','retired');
         INSERT INTO rdf_neighborhood_partitions(id,revision,fingerprint,required_count)
         VALUES(1,'retired','[]',0);
         WITH RECURSIVE terms(n) AS (
             VALUES(1) UNION ALL SELECT n+1 FROM terms WHERE n<4096
         )
         INSERT INTO rdf_assertions(revision,subject,predicate,object)
         SELECT 'retired',printf('<urn:subject:%04d>',n),'urn:link',printf('<urn:object:%04d>',n)
         FROM terms;
         UPDATE rdf_assertions SET neighborhood_partition=1 WHERE revision='retired';",
        )
        .unwrap();
    let steps = Arc::new(AtomicUsize::new(0));
    host.conn
        .progress_handler(
            1000,
            Some({
                let steps = Arc::clone(&steps);
                move || steps.fetch_add(1, Ordering::Relaxed) >= 35
            }),
        )
        .unwrap();
    let count = host.conn.execute(
        "DELETE FROM rdf_assertions WHERE revision='retired' AND (subject,predicate,object) IN (
            SELECT subject,predicate,object FROM rdf_assertions WHERE revision='retired'
            ORDER BY subject,predicate,object LIMIT 24
         )",
        [],
    ).unwrap();
    assert_eq!(count, 24);
    eprintln!(
        "24-row retirement from 4,096-row partition, {} SQLite VM steps maximum",
        (steps.load(Ordering::Relaxed) + 1) * 1000
    );
}

#[test]
fn adjacency_sidecar_never_charges_hidden_partition_count_to_an_authorized_write() {
    let mut host = Host::new();
    host.bootstrap();
    host.conn
        .execute_batch(
            "INSERT INTO rdf_index_revisions(id,destination,source)
             VALUES('source','/spec/repository/','module');
             WITH RECURSIVE n(id) AS (VALUES(1) UNION ALL SELECT id+1 FROM n WHERE id<1025)
             INSERT INTO rdf_neighborhood_partitions(id,revision,fingerprint,required_count)
             SELECT id,'source',printf('hidden-%d',id),1 FROM n;
             INSERT INTO rdf_neighborhood_requirements
             SELECT id,'hidden' FROM rdf_neighborhood_partitions;
             INSERT INTO rdf_assertions(revision,subject,predicate,object)
             SELECT 'source','<urn:root>','urn:link',printf('<urn:neighbor:%04d>',id)
             FROM rdf_neighborhood_partitions WHERE id<1025;
             UPDATE rdf_assertions
             SET neighborhood_partition=CAST(substr(object,15,4) AS INTEGER);
             INSERT INTO rdf_neighborhood_partitions(id,revision,fingerprint,required_count)
             VALUES(1026,'source','public',0);
             INSERT INTO rdf_assertions(revision,subject,predicate,object)
             VALUES('source','<urn:root>','urn:link','<urn:visible>');
             UPDATE rdf_assertions SET neighborhood_partition=1026 WHERE object='<urn:visible>';",
        )
        .unwrap();
    let count: i64 = host
        .conn
        .query_row(
            "SELECT degree FROM rdf_neighborhood_degree
             WHERE revision='source' AND direction=0 AND entity='<urn:root>' AND partition=1026",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 1);
}

#[test]
fn neighborhood_partition_page_excludes_hidden_metadata_without_reading_assertions() {
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let mut host = Host::new();
    host.bootstrap();
    for (id, path) in [
        ("readable-a", "/task/readable/a/"),
        ("readable-b", "/task/readable/b/"),
        ("hidden", "/task/readable-sibling/"),
    ] {
        host.invoke(
            ROOT,
            "POST",
            "/nodes",
            json!({"id":id,"path":path,"title":id}),
            201,
        );
    }
    host.conn
        .execute_batch(
            "INSERT INTO rdf_index_revisions(id,destination,source)
            VALUES('visible-source','/spec/repository/','module');
         INSERT INTO rdf_neighborhood_partitions(id,revision,fingerprint,required_count)
            VALUES(1,'visible-source','mixed',2),(2,'visible-source','allowed',2),
                  (3,'visible-source','zero',0);
         INSERT INTO rdf_neighborhood_requirements VALUES
            (1,'readable-a'),(1,'hidden'),(2,'readable-a'),(2,'readable-b');
         WITH RECURSIVE n(id) AS (VALUES(4) UNION ALL SELECT id+1 FROM n WHERE id<504)
         INSERT INTO rdf_neighborhood_partitions
            SELECT id,'visible-source',printf('hidden-%d',id),1 FROM n;
         INSERT INTO rdf_neighborhood_requirements
            SELECT id,'hidden' FROM rdf_neighborhood_partitions WHERE id>3;
         INSERT INTO rdf_neighborhood_degree
            SELECT 'visible-source',0,'<urn:root>',id,1 FROM rdf_neighborhood_partitions;
         WITH RECURSIVE n(id) AS (VALUES(1) UNION ALL SELECT id+1 FROM n WHERE id<20000)
         INSERT INTO nodes(id,path,title)
         SELECT printf('unrelated-%d',id),printf('/task/readable/unrelated-%d/',id),'Unrelated'
         FROM n;",
        )
        .unwrap();
    host.conn
        .authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
            AuthAction::Read {
                table_name: "rdf_assertions",
                ..
            } => Authorization::Deny,
            _ => Authorization::Allow,
        }))
        .unwrap();
    let steps = Arc::new(AtomicUsize::new(0));
    host.conn
        .progress_handler(
            1000,
            Some({
                let steps = Arc::clone(&steps);
                move || steps.fetch_add(1, Ordering::Relaxed) >= 100
            }),
        )
        .unwrap();
    let page = |after: i64, bound: i64| {
        steps.store(0, Ordering::Relaxed);
        host.conn
            .prepare(include_str!(
                "../../src/imports/rdf_neighborhood_partitions.sql"
            ))
            .unwrap()
            .query_map(
                rusqlite::params![
                    r#"["visible-source"]"#,
                    0,
                    "<urn:root>",
                    "visible-source",
                    after,
                    r#"[["/task/readable/","/task/readable0"]]"#,
                    bound,
                ],
                |row| row.get::<_, i64>(1),
            )
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    };
    assert_eq!(page(0, 1), [2]);
    assert_eq!(page(2, 1), [3]);
    assert!(page(3, 1).is_empty());
    assert_eq!(page(0, 257), [2, 3]);
    let cost = steps.load(Ordering::Relaxed);
    eprintln!(
        "504 partitions, 20,000 unrelated readable nodes, {} SQLite VM steps maximum",
        (cost + 1) * 1000,
    );
    host.conn
        .execute(
            "UPDATE nodes SET path='/task/outside/b/' WHERE id='readable-b'",
            [],
        )
        .unwrap();
    assert_eq!(page(0, 257), [3]);
}

#[test]
fn signed_neighborhood_rechecks_scope_on_pages_and_validates_hash_without_payload() {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        json!({"id":"page-read","parent_id":"root-spec","branch":DESTINATION,
               "recipient":CHILD,"actions":["read"],"delegable":false}),
        201,
    );
    import(
        &mut host,
        "paged-source",
        "<urn:fixture:root> <urn:fixture:link> <urn:fixture:a> .\n\
         <urn:fixture:a> <urn:fixture:label> \"child\" .\n",
    );
    let mut input = json!({
        "root": ROOT_ENTITY, "predicates": [RELATION], "direction": "outgoing", "depth": 1,
        "page_size": 2,
    });
    let full = host.invoke(CHILD, "POST", ROUTE, input.clone(), 200);
    let mut hash_query = input.clone();
    hash_query["hash_only"] = json!(true);
    hash_query["expected_sha256"] = full["sha256"].clone();
    assert_eq!(
        host.invoke(CHILD, "POST", ROUTE, hash_query, 200),
        json!({"sha256":full["sha256"],"matches":true}),
    );
    input["page_size"] = json!(1);
    let first = host.invoke(CHILD, "POST", ROUTE, input.clone(), 200);
    assert_eq!(first["entities"], json!([full["entities"][0]]));
    assert!(first["sha256"].is_null());
    let cursor = first["cursor"].as_str().unwrap().to_owned();
    input["cursor"] = json!(cursor);
    let last = host.invoke(CHILD, "POST", ROUTE, input.clone(), 200);
    assert_eq!(last["entities"], json!([full["entities"][1]]));
    assert_eq!(last["sha256"], full["sha256"]);
    assert!(last["cursor"].is_null());
    assert_eq!(host.invoke(CHILD, "POST", ROUTE, input.clone(), 200), last);
    let mut wrong_query = input.clone();
    wrong_query["depth"] = json!(0);
    let restart = host.invoke(CHILD, "POST", ROUTE, wrong_query, 409);
    assert_eq!(
        host.invoke(ROOT, "POST", ROUTE, input.clone(), 409),
        restart
    );
    let mut wrong_cursor = input.clone();
    wrong_cursor["cursor"] = json!("0".repeat(64));
    assert_eq!(
        host.invoke(CHILD, "POST", ROUTE, wrong_cursor, 409),
        restart
    );
    host.invoke(ROOT, "POST", "/grants/page-read/revoke", json!({}), 200);
    assert_eq!(host.invoke(CHILD, "POST", ROUTE, input, 409), restart);
}

#[test]
fn signed_rdf_neighborhood_keeps_blank_nodes_local_to_their_source_revisions() {
    let mut host = Host::new();
    host.bootstrap();
    for (source, label) in [("left", "first"), ("right", "second")] {
        import(
            &mut host,
            source,
            &format!(
                "<{ROOT_ENTITY}> <{RELATION}> _:b0 .\n\
                      _:b0 <urn:fixture:label> \"{label}\" .\n\
                      _:b0 <{RELATION}> <{ROOT_ENTITY}> ."
            ),
        );
    }
    let result = query(&mut host, 2);
    let entities = result["entities"].as_array().unwrap();
    assert_eq!(entities.len(), 3);
    assert_eq!(entities[0]["iri"], ROOT_ENTITY);
    assert_eq!(entities[1]["blank"], "b0");
    assert_eq!(entities[2]["blank"], "b1");
    let labels = entities[1..]
        .iter()
        .map(|entity| {
            entity["statements"]
                .as_array()
                .unwrap()
                .iter()
                .find(|statement| statement["predicate"] == "urn:fixture:label")
                .unwrap()["object"]["value"]
                .as_str()
                .unwrap()
        })
        .collect::<Vec<_>>();
    assert_eq!(labels, ["first", "second"]);
    assert_eq!(result["sha256"], query(&mut host, 2)["sha256"]);
}

#[test]
fn signed_schema58_neighborhood_backfill_advances_one_current_readable_source() {
    let graph = (0..50)
        .map(|i| format!("<{ROOT_ENTITY}> <{RELATION}> <urn:fixture:item:{i:02}> .\n"))
        .collect::<String>();
    let mut host = schema58_import("old-source", &graph);
    host.conn.execute_batch(MIGRATIONS[58]).unwrap();

    let route = "/imports/rdf-neighborhood/backfill";
    let input = json!({"destination":DESTINATION,"source":"old-source","version":1});
    assert_eq!(
        host.invoke(CHILD, "POST", route, input.clone(), 404)["error"],
        "node not found"
    );
    let query = json!({"root":ROOT_ENTITY, "predicates":[RELATION], "direction":"outgoing",
                       "depth":0, "page_size":1, "hash_only":true});
    host.invoke(ROOT, "POST", ROUTE, query.clone(), 503);
    for (expected, rest) in [("pending", 26), ("pending", 2), ("ready", 0)] {
        assert_eq!(
            host.invoke(ROOT, "POST", route, input.clone(), 200)["state"],
            expected
        );
        let remaining: i64 = host
            .conn
            .query_row(
                "SELECT count(*) FROM rdf_assertions WHERE neighborhood_partition IS NULL",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(remaining, rest);
    }
    let digest = host.invoke(ROOT, "POST", ROUTE, query.clone(), 200);
    assert!(digest["sha256"].as_str().is_some_and(|sha| sha.len() == 64));
    assert_eq!(digest, host.invoke(ROOT, "POST", ROUTE, query, 200));
    let mut stale = input;
    stale["version"] = json!(2);
    host.invoke(ROOT, "POST", route, stale, 409);
}

#[test]
fn signed_rdf_neighborhood_cursor_expires_and_never_switches_source_version() {
    let mut host = Host::new();
    host.bootstrap();
    import(
        &mut host,
        "moving",
        "<urn:fixture:root> <urn:fixture:link> <urn:fixture:a> .\n\
         <urn:fixture:a> <urn:fixture:label> \"original\" .",
    );
    let input = json!({
        "root": ROOT_ENTITY, "predicates":[RELATION], "direction":"outgoing", "depth":1,
        "page_size":1,
    });
    let cursor = host.invoke(ROOT, "POST", ROUTE, input.clone(), 200)["cursor"].clone();
    let mut continuation = input.clone();
    continuation["cursor"] = cursor;
    host.conn
        .execute(
            "UPDATE rdf_neighborhood_sessions SET expires_at=?1",
            [host.now],
        )
        .unwrap();
    let expired = host.invoke(ROOT, "POST", ROUTE, continuation.clone(), 409);
    continuation["cursor"] = host.invoke(ROOT, "POST", ROUTE, input.clone(), 200)["cursor"].clone();
    host.invoke(
        ROOT, "POST", "/imports",
        json!({"destination":DESTINATION,"source":"moving","format":"turtle","policy":"trust_import",
               "content":"<urn:fixture:root> <urn:fixture:link> <urn:fixture:b> .\n<urn:fixture:b> <urn:fixture:label> \"replacement\" ."}),
        200,
    );
    assert_eq!(host.invoke(ROOT, "POST", ROUTE, continuation, 409), expired);
    let fresh = host.invoke(ROOT, "POST", ROUTE, input, 200);
    assert_eq!(
        fresh["entities"][0]["statements"][0]["object"]["value"],
        "urn:fixture:b"
    );
}

#[test]
fn signed_rdf_neighborhood_serves_ready_sources_without_claiming_complete_coverage() {
    let mut host = Host::new();
    host.bootstrap();
    import(
        &mut host,
        "healthy",
        "<urn:fixture:root> <urn:fixture:label> \"ready\" .",
    );
    import(
        &mut host,
        "blocked",
        "<urn:fixture:missing> <urn:fixture:label> \"incompatible old source\" .",
    );
    host.conn.execute(
        "UPDATE rdf_index_revisions SET adjacency_ready=0,adjacency_blocked=1 WHERE source='blocked'",
        [],
    ).unwrap();
    let mut input = json!({
        "root":ROOT_ENTITY,"predicates":[RELATION],"direction":"outgoing","depth":0,"page_size":16,
    });
    let result = host.invoke(ROOT, "POST", ROUTE, input.clone(), 200);
    assert_eq!(result["complete"], false);
    assert!(result["sha256"].is_null());
    assert_eq!(result["entities"][0]["iri"], ROOT_ENTITY);
    let mut unavailable = input.clone();
    unavailable["root"] = json!("urn:fixture:missing");
    assert_eq!(
        host.invoke(ROOT, "POST", ROUTE, unavailable, 503)["error"],
        "RDF neighborhood index unavailable; qualify pending sources"
    );
    input["hash_only"] = json!(true);
    host.invoke(ROOT, "POST", ROUTE, input, 409);
}

#[test]
fn signed_rdf_neighborhood_batches_partition_lookups_across_readable_sources() {
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let mut host = Host::new();
    host.bootstrap();
    for module in 0..32 {
        import(
            &mut host,
            &format!("module-{module:02}"),
            &format!("<urn:fixture:unrelated:{module:02}> <urn:fixture:label> \"unrelated\" ."),
        );
    }
    import(
        &mut host,
        "root",
        "<urn:fixture:root> <urn:fixture:label> \"found\" .",
    );
    let reads = Arc::new(AtomicUsize::new(0));
    host.conn
        .authorizer(Some({
            let reads = Arc::clone(&reads);
            move |ctx: AuthContext<'_>| {
                if let AuthAction::Read {
                    table_name: "rdf_neighborhood_degree",
                    ..
                } = ctx.action
                {
                    reads.fetch_add(1, Ordering::Relaxed);
                }
                Authorization::Allow
            }
        }))
        .unwrap();
    let result = query(&mut host, 0);
    assert_eq!(result["entities"].as_array().unwrap().len(), 1);
    let reads = reads.load(Ordering::Relaxed);
    eprintln!("33 authorized sources, {reads} degree-column authorization checks");
    assert!(
        reads <= 32,
        "the path must not prepare separately for each source"
    );
}

#[test]
fn signed_rdf_neighborhood_rechecks_pool_membership_and_grant_expiry() {
    let mut host = Host::new();
    host.bootstrap();
    add_oidc_workers(&mut host);
    let principal = format!("jwt:{CHILD}");
    let evidence = oidc_workers("https://issuer.example", "api", "alpha-workers");
    let wrong_evidence = oidc_workers("https://issuer.example", "api", "outside");
    let mut grant = grant(
        "pool-neighborhood",
        "root-spec",
        "pool:workers",
        DESTINATION,
        &["read"],
    );
    grant["expires_at"] = json!(13);
    grant["delegable"] = json!(false);
    host.invoke(ROOT, "POST", "/grants", grant, 201);
    grant_pool_read(&mut host, "task-unrelated", "task");
    import(
        &mut host,
        "pool-readable",
        "<urn:fixture:root> <urn:fixture:link> <urn:fixture:a> .\n\
         <urn:fixture:a> <urn:fixture:label> \"pool child\" .",
    );
    let mut input = json!({
        "root":ROOT_ENTITY,"predicates":[RELATION],"direction":"outgoing","depth":1,"page_size":1,
    });
    let first = host.invoke_with_evidence(
        &principal,
        "POST",
        ROUTE,
        input.clone(),
        200,
        Some(&evidence),
    );
    input["cursor"] = first["cursor"].clone();
    let expected = host.invoke_with_evidence(
        &principal,
        "POST",
        ROUTE,
        input.clone(),
        200,
        Some(&evidence),
    );
    let rejected = host.invoke_with_evidence(
        &principal,
        "POST",
        ROUTE,
        input.clone(),
        409,
        Some(&wrong_evidence),
    );
    host.invoke(
        ROOT,
        "POST",
        "/grants/task-unrelated/revoke",
        json!({}),
        200,
    );
    assert_eq!(
        host.invoke_with_evidence(
            &principal,
            "POST",
            ROUTE,
            input.clone(),
            200,
            Some(&evidence)
        ),
        expected
    );
    host.now = 13;
    assert_eq!(
        host.invoke_with_evidence(&principal, "POST", ROUTE, input, 409, Some(&evidence)),
        rejected
    );
}

#[test]
fn signed_rdf_neighborhood_counts_visible_partitions_across_internal_page_boundaries() {
    let mut host = Host::new();
    host.bootstrap();
    for (id, parent_id, branch) in [
        ("partition-spec", "root-spec", DESTINATION),
        ("partition-task", "root-task", "/task/readable/"),
    ] {
        host.invoke(
            ROOT,
            "POST",
            "/grants",
            json!({"id":id,"parent_id":parent_id,"branch":branch,"recipient":CHILD,
                   "actions":["read"],"delegable":false}),
            201,
        );
    }
    for (scope, prefix, count) in [
        ("readable", "a", 17),
        ("readable", "b", 17),
        ("hidden", "c", 16),
        ("hidden", "d", 16),
    ] {
        for index in 0..count {
            let id = format!("{prefix}{index:02}");
            host.invoke(
                ROOT,
                "POST",
                "/nodes",
                json!({"id":id,"path":format!("/task/{scope}/{id}/"),"title":id}),
                201,
            );
        }
    }
    // Qualify a real 256-statement write with one distinct visibility
    // group per statement before probing synthetic reader boundaries.
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let steps = Arc::new(AtomicUsize::new(0));
    host.conn
        .progress_handler(
            1_000,
            Some({
                let steps = Arc::clone(&steps);
                move || steps.fetch_add(1, Ordering::Relaxed) >= 400
            }),
        )
        .unwrap();
    let mut graph = String::from(
        "@prefix n: <urn:tixology:node:alpha:> .
",
    );
    for i in 0..16 {
        for j in 0..16 {
            graph.push_str(&format!(
                "<urn:fixture:write> n:a{i:02} \"visible\"^^n:b{j:02} .
"
            ));
        }
    }
    import(&mut host, "writer-boundary", &graph);
    host.conn.progress_handler(0, None::<fn() -> bool>).unwrap();
    eprintln!(
        "Signed 256-partition write, {} SQLite VM steps maximum",
        (steps.load(Ordering::Relaxed) + 1) * 1_000
    );
    import(
        &mut host,
        "bound",
        "<urn:fixture:unrelated> <urn:fixture:label> \"known source\" .",
    );
    let revision: String = host
        .conn
        .query_row(
            "SELECT id FROM rdf_index_revisions WHERE source='bound' AND version=1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    for i in 0..16 {
        for j in 0..16 {
            synthetic_neighborhood_partition(
                &host.conn,
                &revision,
                format!("c{i:02}"),
                format!("d{j:02}"),
            );
        }
    }
    let mut populated = 0;
    for count in [32, 33, 256, 257] {
        for index in populated..count {
            synthetic_neighborhood_partition(
                &host.conn,
                &revision,
                format!("a{:02}", index / 17),
                format!("b{:02}", index % 17),
            );
        }
        populated = count;
        host.conn
            .execute(
                "UPDATE rdf_index_revisions SET adjacency_ready=1 WHERE id=?1",
                [&revision],
            )
            .unwrap();
        let response = host.invoke(
            CHILD,"POST",ROUTE,
            json!({"root":ROOT_ENTITY,"predicates":[],"direction":"outgoing","depth":0,"page_size":1}),
            if count == 257 {429} else {200},
        );
        if count < 257 {
            assert_eq!(
                response["entities"][0]["statements"]
                    .as_array()
                    .unwrap()
                    .len(),
                count
            );
        } else {
            assert_eq!(
                response["error"],
                "RDF neighborhood has too many visible partitions"
            );
        }
    }
}

fn synthetic_neighborhood_partition(
    conn: &Connection,
    revision: &str,
    first: String,
    second: String,
) {
    let statement = format!(r#""{first}-{second}""#);
    let fingerprint = json!([first, second]).to_string();
    let partition: i64 = conn
        .query_row(
            "INSERT INTO rdf_neighborhood_partitions(revision,fingerprint,required_count)
             VALUES(?1,?2,2) RETURNING id",
            rusqlite::params![revision, fingerprint],
            |row| row.get(0),
        )
        .unwrap();
    conn.execute(
        "INSERT INTO rdf_neighborhood_requirements VALUES (?1,?2),(?1,?3)",
        rusqlite::params![partition, first, second],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO rdf_assertions(revision,subject,predicate,object)
             VALUES(?1,'<urn:fixture:root>','urn:fixture:label',?2)",
        rusqlite::params![revision, statement],
    )
    .unwrap();
    conn.execute(
        "UPDATE rdf_assertions SET neighborhood_partition=?3
             WHERE revision=?1 AND subject='<urn:fixture:root>' AND object=?2",
        rusqlite::params![revision, statement, partition],
    )
    .unwrap();
}

#[test]
fn signed_rdf_neighborhood_probes_the_same_hidden_candidate_once_across_parents() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/nodes",
        json!({"id":"hidden","path":"/task/private/hidden/","title":"Private"}),
        201,
    );
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        json!({"id":"candidate-scope","parent_id":"root-spec","branch":DESTINATION,
               "recipient":CHILD,"actions":["read"],"delegable":false}),
        201,
    );
    let mut graph = String::new();
    for i in 0..16 {
        graph.push_str(&format!(
            "<{ROOT_ENTITY}> <{RELATION}> <urn:parent:{i:02}> .\n\
             <urn:parent:{i:02}> <{RELATION}> <urn:candidate:private> .\n"
        ));
    }
    import(&mut host, "many-parents", &graph);
    host.conn
        .execute_batch(
            "WITH RECURSIVE n(i) AS (VALUES(1000) UNION ALL SELECT i+1 FROM n WHERE i<8999)
         INSERT INTO rdf_neighborhood_partitions(id,revision,fingerprint,required_count)
         SELECT n.i,revision.id,printf('seeded-private-%d',n.i),1
         FROM n CROSS JOIN rdf_index_revisions AS revision WHERE source='many-parents';
         INSERT INTO rdf_neighborhood_requirements
         SELECT id,'hidden' FROM rdf_neighborhood_partitions WHERE id>=1000;
         INSERT INTO rdf_neighborhood_degree
         SELECT revision,0,'<urn:candidate:private>',id,1
         FROM rdf_neighborhood_partitions WHERE id>=1000;",
        )
        .unwrap();
    let steps = Arc::new(AtomicUsize::new(0));
    host.conn
        .progress_handler(
            1000,
            Some({
                let steps = Arc::clone(&steps);
                move || steps.fetch_add(1, Ordering::Relaxed) >= 800
            }),
        )
        .unwrap();
    let result = host.invoke(
        CHILD, "POST", ROUTE,
        json!({"root":ROOT_ENTITY,"predicates":[RELATION],"direction":"outgoing","depth":2,"page_size":32}),
        200,
    );
    assert_eq!(result["entities"].as_array().unwrap().len(), 17);
    eprintln!(
        "16 parents, 8,000 hidden candidate partitions, <= {} SQLite VM steps",
        (steps.load(Ordering::Relaxed) + 1) * 1000
    );
}

#[test]
fn signed_rdf_retrieval_filters_private_citations_before_paging() {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant(
            "retrieval-reader",
            "root-spec",
            CHILD,
            DESTINATION,
            &["read"],
        ),
        201,
    );
    let decision = "<urn:decision> <urn:status> \"Approved\" .";
    import(
        &mut host,
        "engineering",
        &format!(
            "{decision}\n<urn:decision> <urn:cites> <urn:engineering:citation> .\n\
         <urn:engineering:citation> <urn:label> \"Engineering approval memo\" ."
        ),
    );
    let find = host.invoke(
        CHILD,
        "POST",
        "/imports/rdf-retrieval/find",
        json!({"query":"approval memo","page_size":1}),
        200,
    );
    assert_eq!(find["items"][0]["iri"], "urn:engineering:citation");
    let follow =
        json!({"iri":"urn:decision","direction":"outgoing","predicate":"urn:cites","page_size":1});
    let neighbors = host.invoke(
        CHILD,
        "POST",
        "/imports/rdf-retrieval/follow",
        follow.clone(),
        200,
    );
    assert_eq!(
        neighbors["items"][0]["object"],
        "<urn:engineering:citation>"
    );
    assert_eq!(neighbors["items"][0]["target"], "urn:engineering:citation");
    let incoming = host.invoke(
        CHILD,
        "POST",
        "/imports/rdf-retrieval/follow",
        json!({"iri":"urn:engineering:citation","direction":"incoming","page_size":1}),
        200,
    );
    assert_eq!(incoming["items"][0]["target"], "urn:decision");
    let explain = json!({"subject":"urn:decision","predicate":"urn:status",
        "object":"\"Approved\"","citation_predicates":["urn:cites"],"page_size":1});
    let first = host.invoke(
        CHILD,
        "POST",
        "/imports/rdf-retrieval/explain",
        explain.clone(),
        200,
    );
    assert_eq!(first["items"][0]["kind"], "assertion");
    assert_eq!(first["items"][0]["source"], "engineering");
    assert_eq!(first["items"][0]["version"], 1);
    assert_eq!(first["truncated"], false);
    let mut next = explain;
    next["cursor"] = first["cursor"].clone();
    assert!(next["cursor"].is_string());
    let last = host.invoke(
        CHILD,
        "POST",
        "/imports/rdf-retrieval/explain",
        next.clone(),
        200,
    );
    assert_eq!(last["items"][0]["kind"], "citation");
    assert_eq!(last["items"][0]["object"], "<urn:engineering:citation>");
    assert_eq!(last["items"][0]["target"], "urn:engineering:citation");
    assert!(last["cursor"].is_null());

    host.invoke(
        ROOT,
        "POST",
        "/imports",
        json!({
            "destination":"/spec/legal/","source":"legal","format":"turtle",
            "content": format!("{decision}\n<urn:decision> <urn:cites> <urn:legal:citation> .\n\
                              <urn:legal:citation> <urn:label> \"Legal approval memo\" .")
        }),
        200,
    );
    assert_eq!(
        host.invoke(
            CHILD,
            "POST",
            "/imports/rdf-retrieval/find",
            json!({"query":"approval memo","page_size":1}),
            200
        ),
        find
    );
    assert_eq!(
        host.invoke(CHILD, "POST", "/imports/rdf-retrieval/follow", follow, 200),
        neighbors
    );
    assert_eq!(
        host.invoke(
            CHILD,
            "POST",
            "/imports/rdf-retrieval/explain",
            next.clone(),
            200
        ),
        last
    );
    host.invoke(
        ROOT,
        "POST",
        "/grants/retrieval-reader/revoke",
        json!({}),
        200,
    );
    host.invoke(CHILD, "POST", "/imports/rdf-retrieval/explain", next, 409);
}

#[test]
fn signed_rdf_retrieval_explains_the_term_returned_by_follow() {
    let mut host = Host::new();
    host.bootstrap();
    import(
        &mut host,
        "lexical",
        r#"<urn:decision> <urn:label> "Memo\u0085\"approved\""@en ."#,
    );
    let found = host.invoke(
        ROOT,
        "POST",
        "/imports/rdf-retrieval/find",
        json!({"query":"\"APPROVED\"","page_size":1}),
        200,
    );
    assert_eq!(found["items"][0]["iri"], "urn:decision");
    let follow = host.invoke(
        ROOT,
        "POST",
        "/imports/rdf-retrieval/follow",
        json!({"iri":"urn:decision","direction":"outgoing","page_size":1}),
        200,
    );
    let object = &follow["items"][0]["object"];
    let explained = host.invoke(
        ROOT,
        "POST",
        "/imports/rdf-retrieval/explain",
        json!({"subject":"urn:decision","predicate":"urn:label","object":object,"page_size":1}),
        200,
    );
    assert_eq!(explained["items"], follow["items"]);
}
