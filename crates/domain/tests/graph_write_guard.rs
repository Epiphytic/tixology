use rusqlite::{Connection, TransactionBehavior, params_from_iter, types::ValueRef};
use serde_json::{Value, json};
use tixology_domain::{Db, Failure, MIGRATIONS, Request, guard_graph_mutation};

struct Sqlite<'a>(&'a Connection);

impl Db for Sqlite<'_> {
    fn query(&self, sql: &str, args: &[Value]) -> Result<Vec<Value>, String> {
        let args = args.iter().map(|value| match value {
            Value::String(value) => rusqlite::types::Value::Text(value.clone()),
            Value::Number(value) => rusqlite::types::Value::Integer(value.as_i64().unwrap()),
            Value::Null => rusqlite::types::Value::Null,
            _ => panic!("unexpected SQL argument {value}"),
        });
        let mut stmt = self.0.prepare(sql).map_err(|err| err.to_string())?;
        let names: Vec<_> = stmt
            .column_names()
            .iter()
            .map(|name| name.to_string())
            .collect();
        let rows = stmt
            .query_map(params_from_iter(args), |row| {
                let mut data = serde_json::Map::new();
                for (index, name) in names.iter().enumerate() {
                    let value = match row.get_ref(index)? {
                        ValueRef::Null => Value::Null,
                        ValueRef::Integer(number) => json!(number),
                        ValueRef::Text(text) => json!(std::str::from_utf8(text).unwrap()),
                        other => panic!("unexpected SQL result {other:?}"),
                    };
                    data.insert(name.clone(), value);
                }
                Ok(Value::Object(data))
            })
            .map_err(|err| err.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|err| err.to_string())
    }
}

fn migrated() -> Connection {
    let connection = Connection::open_in_memory().unwrap();
    connection
        .pragma_update(None, "foreign_keys", true)
        .unwrap();
    for migration in MIGRATIONS {
        connection.execute_batch(migration).unwrap();
    }
    connection
}

fn modify(connection: &mut Connection, statements: &str) -> Result<(), Failure> {
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    let req = Request {
        method: "POST".into(),
        route: "/fixture".into(),
        body: vec![],
        principal: "fixture".into(),
        event_id: "fixture".into(),
        valid_until: 10,
        now: 1,
        operator: "fixture".into(),
    };
    let result = guard_graph_mutation(
        &Sqlite(&transaction),
        &req,
        "graph-fixture",
        1_000_000,
        || {
            transaction.execute_batch(statements).unwrap();
            Ok(())
        },
    );
    if result.is_ok() {
        transaction.commit().unwrap();
    } else {
        transaction.rollback().unwrap();
    }
    result
}

#[test]
fn a_legacy_infeasible_component_does_not_block_repairs_or_unrelated_work() {
    let mut conn = migrated();
    // Simulate a legacy noncompletion resolution that was legal before the guard.
    conn.execute_batch(
        "INSERT INTO nodes (id,path,title,task_open,accepted_at) VALUES
             ('a','/task/a/','Active',1,1), ('b','/task/b/','Resolved',0,1),
             ('independent','/task/independent/','Independent',1,1);
         INSERT INTO edges (from_id,to_id,kind) VALUES ('a','b','depends_on');
         INSERT INTO task_resolution_events VALUES
             ('b',1,'old-event','fixture','obsolete',NULL,'Historical outcome','[]',1,'fixture',1);",
    ).unwrap();

    modify(
        &mut conn,
        "UPDATE nodes SET title = 'Other work' WHERE id = 'independent'",
    )
    .unwrap();
    let failure = modify(
        &mut conn,
        "INSERT INTO edges (from_id,to_id,kind) VALUES ('independent','a','depends_on');",
    )
    .unwrap_err();
    assert_eq!(failure.status, 409);
    assert_eq!(
        conn.query_row("SELECT count(*) FROM edges", [], |row| row.get::<_, i64>(0))
            .unwrap(),
        1
    );

    modify(
        &mut conn,
        "INSERT INTO task_resolution_events VALUES
             ('b',2,'repair-event','fixture','reopened',NULL,'Restore work','[]',1,'fixture',2);
         UPDATE nodes SET task_open = 1 WHERE id = 'b';",
    )
    .unwrap();
    modify(
        &mut conn,
        "INSERT INTO edges (from_id,to_id,kind) VALUES ('independent','a','depends_on');",
    )
    .unwrap();
}

#[test]
fn an_edit_that_exceeds_the_guard_bound_rolls_back() {
    let mut conn = migrated();
    conn.execute_batch(
        "WITH RECURSIVE seq(i) AS (VALUES (1) UNION ALL SELECT i+1 FROM seq WHERE i<4096)
         INSERT INTO nodes(id,path,title,task_open,accepted_at)
         SELECT 'a-' || i, '/task/a-' || i || '/', 'Fixture', 1, 1 FROM seq;",
    )
    .unwrap();
    let begin = std::time::Instant::now();
    modify(
        &mut conn,
        "UPDATE nodes SET title='Changed' WHERE id='a-1';",
    )
    .unwrap();
    println!(
        "authoritative task limit: 4096 tasks, zero edges, complete validation {:?}",
        begin.elapsed()
    );
    let begin = std::time::Instant::now();
    let failure = modify(&mut conn,
        "INSERT INTO nodes(id,path,title,task_open) VALUES ('overflow','/task/overflow/','Overflow',1);"
    ).unwrap_err();
    println!(
        "authoritative task limit: 4096 to 4097 tasks, rolled back {:?}",
        begin.elapsed()
    );
    assert_eq!(failure.status, 409);
    assert_eq!(
        conn.query_row("SELECT count(*) FROM nodes", [], |row| row.get::<_, i64>(0))
            .unwrap(),
        4096
    );
}

fn request(
    connection: &mut Connection,
    event: &str,
    path: &str,
    body: Value,
) -> Result<Value, Failure> {
    request_as(connection, event, path, body, "a")
}

fn request_as(
    connection: &mut Connection,
    event: &str,
    path: &str,
    body: Value,
    key: &str,
) -> Result<Value, Failure> {
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    let principal = key.repeat(64);
    let req = Request {
        method: "POST".into(),
        route: path.into(),
        body: serde_json::to_vec(&body).unwrap(),
        principal: principal.clone(),
        event_id: event.into(),
        valid_until: 1000,
        now: 100,
        operator: "a".repeat(64),
    };
    let outcome =
        tixology_domain::dispatch_project(&Sqlite(&transaction), &req, "large", 100_000_000);
    match outcome {
        Ok(reply) => {
            transaction.commit().unwrap();
            Ok(reply.body)
        }
        Err(error) => {
            transaction.rollback().unwrap();
            Err(error)
        }
    }
}

#[test]
fn verified_completion_can_reduce_a_legacy_graph_in_steps_while_over_limit() {
    let mut conn = migrated();
    request(
        &mut conn,
        "bootstrap",
        "/bootstrap",
        json!({"recipient":"a".repeat(64)}),
    )
    .unwrap();
    conn.execute_batch(
        "WITH RECURSIVE seq(i) AS (VALUES (1) UNION ALL SELECT i+1 FROM seq WHERE i<4099)
         INSERT INTO nodes(id,path,title,task_open,accepted_at)
         SELECT 'large-' || i, '/task/large-' || i || '/', 'Fixture', 1, 1 FROM seq;
         INSERT INTO edges (from_id,to_id,kind) VALUES ('large-2','large-1','depends_on');",
    )
    .unwrap();
    let overflow = request(
        &mut conn,
        "unsafe-add",
        "/nodes",
        json!({"id":"extra","path":"/task/extra/","title":"Extra"}),
    )
    .unwrap_err();
    assert_eq!(overflow.status, 409);
    let unsafe_resolution = request(&mut conn, "unsafe-resolve", "/tasks/large-1/resolve",
        json!({"outcome":"obsolete","expected_version":1,"reason":"Fixture","evidence":["urn:fixture:legacy"]})).unwrap_err();
    assert_eq!(unsafe_resolution.status, 409);
    assert_eq!(
        conn.query_row("SELECT count(*) FROM task_resolution_events", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
    let open = |conn: &Connection| {
        conn.query_row("SELECT count(*) FROM nodes WHERE task_open=1", [], |row| {
            row.get::<_, i64>(0)
        })
        .unwrap()
    };
    assert_eq!(open(&conn), 4099);
    for (task, expected) in [
        ("large-1", 4098),
        ("large-2", 4097),
        ("large-3", 4096),
        ("large-4", 4095),
    ] {
        let lease = request(
            &mut conn,
            &format!("claim-{task}"),
            &format!("/tasks/{task}/claim"),
            json!({"lease_seconds":60}),
        )
        .unwrap();
        let completion = request(
            &mut conn,
            &format!("complete-{task}"),
            &format!("/tasks/{task}/complete"),
            json!({"token":lease["token"],"revision":lease["revision"]}),
        );
        assert!(completion.is_ok(), "completion of {task}: {completion:?}");
        assert_eq!(open(&conn), expected);
    }
    assert_eq!(
        conn.query_row("SELECT count(*) FROM nodes", [], |row| row.get::<_, i64>(0))
            .unwrap(),
        4099
    );
    request(
        &mut conn,
        "safe-add",
        "/nodes",
        json!({"id":"extra","path":"/task/extra/","title":"Extra"}),
    )
    .unwrap();
    assert_eq!(open(&conn), 4096);
    assert_eq!(
        request(
            &mut conn,
            "safe-metadata",
            "/edges",
            json!({"kind":"references","from_id":"large-1","to_id":"large-2"})
        )
        .unwrap()["kind"],
        "references"
    );
}

#[test]
fn withdrawing_a_pending_revision_cannot_restore_an_impossible_coverage_edge() {
    let mut conn = migrated();
    request(
        &mut conn,
        "bootstrap",
        "/bootstrap",
        json!({"recipient":"a".repeat(64)}),
    )
    .unwrap();
    for id in ["covered", "covering"] {
        request(
            &mut conn,
            id,
            "/nodes",
            json!({"id":id,"path":format!("/task/{id}/"),"title":id}),
        )
        .unwrap();
    }
    request(
        &mut conn,
        "lease-covered",
        "/tasks/covered/claim",
        json!({"lease_seconds":60}),
    )
    .unwrap();

    // Seed coverage-eligible legacy records without exercising the separate
    // managed-workflow approval ceremony. The current and active coverage
    // views and the withdrawal handler remain the production ones.
    conn.execute_batch(
        "INSERT INTO edges(from_id,to_id,kind) VALUES ('covering','covered','depends_on');
         DROP VIEW workflow_task_coverage_scope;
         CREATE VIEW workflow_task_coverage_scope AS
             SELECT n.id AS task_id, n.task_open, 1 AS revision,
                    work.pending_revision, 'fixture' AS phase_id, 'fixture' AS digest,
                    1 AS coverage_ready, '[\"test\"]' AS requirements, 0 AS staged
             FROM nodes n LEFT JOIN task_work_state work ON work.task_id = n.id;
         DROP VIEW workflow_task_coverage_latest;
         CREATE VIEW workflow_task_coverage_latest AS
             SELECT 'covered' AS covered_task_id, 'covering' AS covering_task_id,
                    1 AS covered_revision, 1 AS covering_revision, 'approve' AS decision,
                    '[\"test\"]' AS requirements, NULL AS workflow_digest, NULL AS owning_phase_id;
         INSERT INTO task_work_revisions
              (task_id,revision,author,recorded_at,content,proposal_generation,proposal_write_grant_id)
             SELECT l.task_id,2,l.owner,100,r.content,l.generation,'root-task'
             FROM task_leases l JOIN task_work_revisions r ON r.task_id = l.task_id AND r.revision = 1
             WHERE l.task_id = 'covered';
         UPDATE task_work_state SET pending_revision = 2 WHERE task_id = 'covered';",
    ).unwrap();
    let active = |conn: &Connection| {
        conn.query_row(
            "SELECT count(*) FROM workflow_task_coverage_active",
            [],
            |row| row.get::<_, i64>(0),
        )
        .unwrap()
    };
    assert_eq!(active(&conn), 0);
    let before = request(&mut conn, "before", "/graph/check", json!({})).unwrap();
    assert_eq!(before["current"]["outcome"], "unknown");
    let withdraw = "/tasks/covered/withdraw";
    let denied = request(&mut conn, "withdraw", withdraw, json!({"revision":2})).unwrap_err();
    assert_eq!(denied.status, 409);
    assert_eq!(
        denied.body["error"],
        "cannot establish graph solvability for this change"
    );
    assert_eq!(active(&conn), 0);
    assert_eq!(
        conn.query_row(
            "SELECT pending_revision FROM task_work_state WHERE task_id='covered'",
            [],
            |row| row.get::<_, i64>(0)
        )
        .unwrap(),
        2
    );
    conn.execute("DELETE FROM edges WHERE from_id='covering'", [])
        .unwrap();
    request(&mut conn, "withdraw", withdraw, json!({"revision":2})).unwrap();
    assert_eq!(active(&conn), 1);
}

#[test]
fn project_diagnosis_preserves_a_legacy_dangling_phase_prerequisite() {
    let mut conn = migrated();
    request(
        &mut conn,
        "bootstrap",
        "/bootstrap",
        json!({"recipient":"a".repeat(64)}),
    )
    .unwrap();
    request(
        &mut conn,
        "phase",
        "/phases",
        json!({"id":"consumer","path":"/task/consumer/"}),
    )
    .unwrap();
    request(
        &mut conn,
        "member",
        "/nodes",
        json!({"id":"member","path":"/task/consumer/member/","title":"member"}),
    )
    .unwrap();
    conn.execute_batch(
        "PRAGMA foreign_keys = OFF;
         INSERT INTO workflow_phase_prerequisites(consumer_id,producer_id) VALUES ('consumer','missing');
         PRAGMA foreign_keys = ON;",
    ).unwrap();
    let report = request(&mut conn, "check", "/graph/check", json!({})).unwrap();
    assert_eq!(report["current"]["outcome"], "infeasible");
    assert!(report.to_string().contains("phase/missing/verified"));
}

#[path = "graph_write_guard/dependency.rs"]
mod dependency;
