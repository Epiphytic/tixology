use rusqlite::{Connection, params_from_iter, types::ValueRef};
use serde_json::{Map, Value, json};
use tixology::MIGRATION_V1;
use tixology_domain::{Db, MIGRATION_V2, Reply, Request, dispatch};

const OP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ROOT: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const CHILD: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const GRANDCHILD: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

struct Sql<'a>(&'a Connection);

impl Db for Sql<'_> {
    fn query(&self, sql: &str, args: &[Value]) -> Result<Vec<Value>, String> {
        let args = args.iter().map(|arg| match arg {
            Value::String(text) => rusqlite::types::Value::Text(text.clone()),
            Value::Number(number) => rusqlite::types::Value::Integer(number.as_i64().unwrap()),
            Value::Null => rusqlite::types::Value::Null,
            _ => panic!("unsupported SQL argument {arg}"),
        });
        let mut statement = self.0.prepare(sql).map_err(|error| error.to_string())?;
        let columns: Vec<_> = statement
            .column_names()
            .iter()
            .map(ToString::to_string)
            .collect();
        let rows = statement
            .query_map(params_from_iter(args), |row| {
                let mut object = Map::new();
                for (index, name) in columns.iter().enumerate() {
                    let value = match row.get_ref(index)? {
                        ValueRef::Null => Value::Null,
                        ValueRef::Integer(number) => json!(number),
                        ValueRef::Text(text) => json!(std::str::from_utf8(text).unwrap()),
                        _ => panic!("unsupported cell"),
                    };
                    object.insert(name.clone(), value);
                }
                Ok(Value::Object(object))
            })
            .map_err(|error| error.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())
    }
}

struct Host {
    conn: Connection,
    now: i64,
    operator: String,
    event: u32,
}

impl Host {
    fn new() -> Self {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        conn.execute_batch(MIGRATION_V1).unwrap();
        conn.execute_batch("INSERT INTO nodes VALUES ('legacy','/task/legacy/','Legacy');")
            .unwrap();
        conn.execute_batch(MIGRATION_V2).unwrap();
        Self {
            conn,
            now: 10,
            operator: OP.into(),
            event: 0,
        }
    }

    fn invoke(
        &mut self,
        principal: &str,
        method: &str,
        route: &str,
        body: Value,
        status: u16,
    ) -> Value {
        let req = Request {
            method: method.into(),
            route: route.into(),
            body: if body.is_null() {
                vec![]
            } else {
                serde_json::to_vec(&body).unwrap()
            },
            principal: principal.into(),
            operator: self.operator.clone(),
            event_id: format!("{:064x}", self.event),
            valid_until: 20,
            now: self.now,
        };
        self.event += 1;
        let tx = self.conn.transaction().unwrap();
        let reply = match dispatch(&Sql(&tx), &req) {
            Ok(reply) => {
                tx.commit().unwrap();
                reply
            }
            Err(failure) => {
                tx.rollback().unwrap();
                Reply {
                    status: failure.status,
                    body: failure.body,
                }
            }
        };
        assert_eq!(reply.status, status, "{method} {route}: {}", reply.body);
        reply.body
    }

    fn bootstrap(&mut self) {
        self.invoke(OP, "POST", "/bootstrap", json!({"recipient": ROOT}), 201);
    }
}

fn grant(id: &str, parent_id: &str, recipient: &str, branch: &str, actions: &[&str]) -> Value {
    json!({ "id": id, "parent_id": parent_id, "recipient": recipient, "branch": branch, "actions": actions })
}

#[test]
fn bootstraps_only_once_and_migrates_legacy_nodes() {
    let mut host = Host::new();
    host.invoke(
        CHILD,
        "POST",
        "/bootstrap",
        json!({"recipient": CHILD}),
        403,
    );
    host.bootstrap();
    host.invoke(OP, "POST", "/bootstrap", json!({"recipient": CHILD}), 409);
    let node = host.invoke(ROOT, "GET", "/nodes/legacy", Value::Null, 200);
    assert_eq!(
        node,
        json!({"id":"legacy","path":"/task/legacy/","tree":"task","title":"Legacy","version":1,"document":null})
    );
    host.invoke(CHILD, "GET", "/nodes/legacy", Value::Null, 404);
}

#[test]
fn attenuates_grants_checks_boundaries_and_revokes_only_the_ancestor_chain() {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant(
            "child",
            "root-task",
            CHILD,
            "/task/parser/",
            &["read", "write"],
        ),
        201,
    );
    host.invoke(
        CHILD,
        "POST",
        "/grants",
        grant(
            "grand",
            "child",
            GRANDCHILD,
            "/task/parser/",
            &["read", "write"],
        ),
        201,
    );
    host.invoke(
        CHILD,
        "POST",
        "/grants",
        grant("sibling", "child", GRANDCHILD, "/task/parsers/", &["read"]),
        403,
    );
    host.invoke(
        CHILD,
        "POST",
        "/grants",
        grant(
            "excess",
            "child",
            GRANDCHILD,
            "/task/parser/csv/",
            &["claim"],
        ),
        403,
    );
    host.invoke(
        GRANDCHILD,
        "POST",
        "/nodes",
        json!({"id":"csv","path":"/task/parser/csv/","title":"CSV"}),
        201,
    );
    host.invoke(
        GRANDCHILD,
        "POST",
        "/nodes",
        json!({"id":"sibling","path":"/task/parsers/","title":"Sibling"}),
        403,
    );
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant(
            "independent",
            "root-task",
            GRANDCHILD,
            "/task/parser/csv/",
            &["read"],
        ),
        201,
    );
    host.invoke(GRANDCHILD, "POST", "/grants/child/revoke", Value::Null, 403);
    host.invoke(ROOT, "POST", "/grants/child/revoke", Value::Null, 200);
    host.invoke(GRANDCHILD, "GET", "/nodes/csv", Value::Null, 200);
    host.invoke(
        GRANDCHILD,
        "PATCH",
        "/nodes/csv",
        json!({"expected_version":1,"title":"Changed"}),
        403,
    );
    host.invoke(
        OP,
        "POST",
        &format!("/keys/{GRANDCHILD}/revoke"),
        Value::Null,
        200,
    );
    host.invoke(GRANDCHILD, "GET", "/nodes/csv", Value::Null, 403);
}

#[test]
fn enforces_duration_and_opt_out_with_an_explicit_clock() {
    let mut host = Host::new();
    host.bootstrap();
    let mut parent = grant("child", "root-task", CHILD, "/task/", &["read"]);
    parent["expires_at"] = json!(12);
    host.invoke(ROOT, "POST", "/grants", parent, 201);
    let mut child = grant("grand", "child", GRANDCHILD, "/task/", &["read"]);
    child["expires_at"] = json!(13);
    host.invoke(CHILD, "POST", "/grants", child.clone(), 403);
    child["expires_at"] = Value::Null;
    child["delegable"] = json!(false);
    let body = host.invoke(CHILD, "POST", "/grants", child, 201);
    assert_eq!(body["expires_at"], 12);
    host.invoke(
        GRANDCHILD,
        "POST",
        "/grants",
        grant("extra", "grand", ROOT, "/task/", &["read"]),
        403,
    );
    host.now = 11;
    host.invoke(GRANDCHILD, "GET", "/nodes/legacy", Value::Null, 200);
    host.now = 12;
    host.invoke(GRANDCHILD, "GET", "/nodes/legacy", Value::Null, 404);
}

#[test]
fn versions_and_replay_protect_mutations_and_require_edge_authority_at_both_ends() {
    let mut host = Host::new();
    host.bootstrap();
    let create = json!({"id":"spec","path":"/spec/format/","title":"Format"});
    host.invoke(ROOT, "POST", "/nodes", create.clone(), 201);
    host.event -= 1;
    host.now = 20;
    let replay = host.invoke(ROOT, "POST", "/nodes", create, 409);
    assert_eq!(replay["error"], "mutation event already consumed");
    let update = host.invoke(
        ROOT,
        "PATCH",
        "/nodes/spec",
        json!({"expected_version":1,"document":{"key": "value"}}),
        200,
    );
    assert_eq!(update["version"], 2);
    assert_eq!(update["document"], json!({"key": "value"}));
    host.invoke(
        ROOT,
        "PATCH",
        "/nodes/spec",
        json!({"expected_version":1,"title":"Stale"}),
        409,
    );
    host.invoke(
        ROOT,
        "PATCH",
        "/nodes/spec",
        json!({"expected_version":2,"path":"/spec/renamed/"}),
        400,
    );
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant("child", "root-task", CHILD, "/task/", &["read", "write"]),
        201,
    );
    let edge = json!({"from_id":"legacy","to_id":"spec","kind":"references"});
    host.invoke(CHILD, "POST", "/edges", edge.clone(), 404);
    host.invoke(ROOT, "POST", "/edges", edge, 201);
    host.invoke(CHILD, "GET", "/nodes/spec", Value::Null, 404);
}

#[test]
fn limits_delegation_to_32_levels_including_the_root() {
    let mut host = Host::new();
    host.bootstrap();
    let mut parent = "root-task".to_owned();
    for depth in 2..=32 {
        let id = format!("grant-{depth}");
        let body = host.invoke(
            ROOT,
            "POST",
            "/grants",
            grant(&id, &parent, ROOT, "/task/", &["read"]),
            201,
        );
        assert_eq!(body["depth"], depth);
        parent = id;
    }
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant("too-deep", &parent, CHILD, "/task/", &["read"]),
        403,
    );
}

#[test]
fn disabling_an_intermediate_key_invalidates_its_descendants() {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant("child", "root-task", CHILD, "/task/", &["read"]),
        201,
    );
    host.invoke(
        CHILD,
        "POST",
        "/grants",
        grant("grand", "child", GRANDCHILD, "/task/", &["read"]),
        201,
    );
    host.invoke(GRANDCHILD, "GET", "/nodes/legacy", Value::Null, 200);
    let target = format!("/keys/{CHILD}/revoke");
    host.invoke(ROOT, "POST", &target, Value::Null, 403);
    host.invoke(OP, "POST", &target, Value::Null, 200);
    host.invoke(GRANDCHILD, "GET", "/nodes/legacy", Value::Null, 404);
    host.invoke(ROOT, "GET", "/nodes/legacy", Value::Null, 200);
}

#[test]
fn history_is_append_only_and_edges_keep_independent_types() {
    let mut host = Host::new();
    host.bootstrap();
    let node = host.invoke(
        ROOT,
        "POST",
        "/nodes",
        json!({"id":"decision","path":"/history/decisions/","title":"Decision"}),
        201,
    );
    assert_eq!(node["tree"], "history");
    host.invoke(
        ROOT,
        "PATCH",
        "/nodes/decision",
        json!({"expected_version":1,"title":"Revised"}),
        403,
    );
    host.invoke(
        ROOT,
        "POST",
        "/edges",
        json!({"from_id":"decision","to_id":"legacy","kind":"records"}),
        201,
    );
    host.invoke(
        ROOT,
        "POST",
        "/edges",
        json!({"from_id":"decision","to_id":"legacy","kind":"records"}),
        409,
    );
    host.invoke(
        ROOT,
        "POST",
        "/edges",
        json!({"from_id":"decision","to_id":"legacy","kind":"references"}),
        201,
    );
    host.invoke(
        ROOT,
        "POST",
        "/edges",
        json!({"from_id":"decision","to_id":"legacy","kind":"typo"}),
        400,
    );
}

#[test]
fn write_only_updates_do_not_disclose_existing_content() {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(ROOT, "POST", "/nodes", json!({"id":"secret","path":"/spec/secret/","title":"private title","document":{"secret":"private body"}}), 201);
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant("writer", "root-spec", CHILD, "/spec/secret/", &["write"]),
        201,
    );
    let result = host.invoke(
        CHILD,
        "PATCH",
        "/nodes/secret",
        json!({"expected_version":1,"title":"new title"}),
        200,
    );
    assert_eq!(result, json!({"id":"secret","version":2}));
}

#[test]
fn operator_recovery_rotates_all_roots_and_keeps_compromised_descendants_invalid() {
    let mut host = Host::new();
    let recover = json!({"recipient": GRANDCHILD});
    host.invoke(OP, "POST", "/roots/recover", recover.clone(), 409);
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant("child", "root-task", CHILD, "/task/", &["read"]),
        201,
    );
    host.invoke(ROOT, "POST", "/roots/recover", recover.clone(), 403);
    host.invoke(
        OP,
        "POST",
        &format!("/keys/{ROOT}/revoke"),
        Value::Null,
        200,
    );
    host.invoke(
        OP,
        "POST",
        "/roots/recover",
        json!({"recipient": ROOT}),
        403,
    );
    let replacement = host.invoke(OP, "POST", "/roots/recover", recover, 201);
    let task_root = replacement["grants"][0]["id"].as_str().unwrap();
    assert_ne!(task_root, "root-task");
    assert!(task_root.starts_with("root-task-"));
    host.invoke(GRANDCHILD, "GET", "/nodes/legacy", Value::Null, 200);
    host.invoke(CHILD, "GET", "/nodes/legacy", Value::Null, 404);
    host.invoke(
        GRANDCHILD,
        "POST",
        "/grants",
        grant("root-task-reserved", task_root, CHILD, "/task/", &["read"]),
        400,
    );
    host.invoke(
        GRANDCHILD,
        "POST",
        "/grants",
        grant("new-child", task_root, CHILD, "/task/", &["read"]),
        201,
    );
    host.invoke(CHILD, "GET", "/nodes/legacy", Value::Null, 200);

    let next = host.invoke(
        OP,
        "POST",
        "/roots/recover",
        json!({"recipient": GRANDCHILD}),
        201,
    );
    assert_ne!(next["grants"][0]["id"], task_root);
    host.invoke(GRANDCHILD, "GET", "/nodes/legacy", Value::Null, 200);
    host.invoke(CHILD, "GET", "/nodes/legacy", Value::Null, 404);
}

#[test]
fn former_operator_cannot_revoke_grants_it_only_issued_as_operator() {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant("child", "root-task", CHILD, "/task/", &["read"]),
        201,
    );
    host.operator = GRANDCHILD.into();
    host.invoke(OP, "POST", "/grants/root-task/revoke", Value::Null, 403);
    host.invoke(OP, "POST", "/grants/child/revoke", Value::Null, 403);
    host.invoke(CHILD, "GET", "/nodes/legacy", Value::Null, 200);
    host.invoke(GRANDCHILD, "POST", "/grants/child/revoke", Value::Null, 200);
}

#[test]
fn invisible_node_mutations_use_the_same_response_as_missing_nodes() {
    let mut host = Host::new();
    host.bootstrap();
    let patch = json!({"expected_version":1,"title":"Changed"});
    let hidden = host.invoke(CHILD, "PATCH", "/nodes/legacy", patch.clone(), 404);
    let missing = host.invoke(CHILD, "PATCH", "/nodes/missing", patch, 404);
    assert_eq!(hidden, missing);
    let from_hidden = json!({"from_id":"legacy","to_id":"legacy","kind":"references"});
    let from_missing = json!({"from_id":"missing","to_id":"legacy","kind":"references"});
    let hidden = host.invoke(CHILD, "POST", "/edges", from_hidden, 404);
    let missing = host.invoke(CHILD, "POST", "/edges", from_missing, 404);
    assert_eq!(hidden, missing);
}

#[test]
fn edges_require_mutable_source_and_readable_target_and_check_types() {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/nodes",
        json!({"id":"spec","path":"/spec/format/","title":"Format"}),
        201,
    );
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant(
            "child-task",
            "root-task",
            CHILD,
            "/task/",
            &["read", "write"],
        ),
        201,
    );
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant("child-spec", "root-spec", CHILD, "/spec/", &["read"]),
        201,
    );
    for (from, to, kind, status) in [
        ("legacy", "spec", "references", 201),
        ("spec", "legacy", "references", 403),
        ("legacy", "legacy", "depends_on", 400),
        ("legacy", "spec", "depends_on", 400),
        ("legacy", "spec", "records", 400),
    ] {
        host.invoke(
            CHILD,
            "POST",
            "/edges",
            json!({"from_id":from,"to_id":to,"kind":kind}),
            status,
        );
    }
    host.invoke(
        ROOT,
        "POST",
        "/edges",
        json!({"from_id":"spec","to_id":"legacy","kind":"references"}),
        201,
    );
}

#[test]
fn rejects_oversized_bodies_at_the_shared_domain_boundary() {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(ROOT, "POST", "/nodes", json!({"id":"oversize","path":"/task/big/","title":"Big","document":"x".repeat(tixology_domain::MAX_BODY_BYTES)}), 413);
}
