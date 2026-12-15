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
