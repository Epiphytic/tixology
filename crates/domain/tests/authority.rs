use std::cell::Cell;

use rusqlite::{Connection, StatementStatus, params_from_iter, types::ValueRef};
use serde_json::{Map, Value, json};
use tixology::MIGRATION_V1;
use tixology_domain::{Db, MIGRATION_V2, MIGRATION_V3, MIGRATIONS, Reply, Request, dispatch};

const OP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ROOT: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const CHILD: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const GRANDCHILD: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

struct Sql<'a>(&'a Connection, Option<&'a Cell<(usize, i32)>>);

impl Db for Sql<'_> {
    fn query(&self, sql: &str, args: &[Value]) -> Result<Vec<Value>, String> {
        let args = args.iter().map(|arg| match arg {
            Value::String(text) => rusqlite::types::Value::Text(text.clone()),
            Value::Number(number) => rusqlite::types::Value::Integer(number.as_i64().unwrap()),
            Value::Bool(value) => rusqlite::types::Value::Integer(i64::from(*value)),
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
        let result = rows
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string());
        if let Some(profile) = self.1 {
            let (count, steps) = profile.get();
            profile.set((
                count + 1,
                steps + statement.get_status(StatementStatus::VmStep),
            ));
        }
        result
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
        let host = Self::version_three();
        host.migrate_from_three();
        host
    }

    // Claim-dependent intake and import tests supply their own target task.
    // The migrated fixture retains priority 100 and would win against default 10.
    fn new_without_legacy_task() -> Self {
        let host = Self::version_three_with_legacy_task(false);
        host.migrate_from_three();
        host
    }

    fn migrate_from_three(&self) {
        for migration in &MIGRATIONS[3..] {
            self.conn.execute_batch(migration).unwrap();
        }
    }

    fn version_three() -> Self {
        Self::version_three_with_legacy_task(true)
    }

    fn version_three_with_legacy_task(include_legacy_task: bool) -> Self {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        conn.execute_batch(MIGRATION_V1).unwrap();
        if include_legacy_task {
            conn.execute_batch("INSERT INTO nodes VALUES ('legacy','/task/legacy/','Legacy');")
                .unwrap();
        }
        conn.execute_batch(MIGRATION_V2).unwrap();
        conn.execute_batch(MIGRATION_V3).unwrap();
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
        self.invoke_with_evidence(principal, method, route, body, status, None)
    }

    #[allow(clippy::too_many_arguments)]
    fn invoke_with_evidence(
        &mut self,
        principal: &str,
        method: &str,
        route: &str,
        body: Value,
        status: u16,
        evidence: Option<&tixology_domain::PoolEvidence>,
    ) -> Value {
        self.invoke_with_credential(principal, method, route, body, status, evidence, None)
    }

    #[allow(clippy::too_many_arguments)]
    fn invoke_with_credential(
        &mut self,
        principal: &str,
        method: &str,
        route: &str,
        body: Value,
        status: u16,
        evidence: Option<&tixology_domain::PoolEvidence>,
        mechanism: Option<&'static str>,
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
        let db = Sql(&tx, None);
        let result = if let Some(mechanism) = mechanism {
            tixology_domain::dispatch_authenticated_project(
                &db,
                &req,
                "alpha",
                req.now * 1_000_000,
                None,
                evidence,
                mechanism,
                None,
            )
        } else {
            tixology_domain::dispatch_federated_project(
                &db,
                &req,
                "alpha",
                req.now * 1_000_000,
                None,
                evidence,
            )
        };
        let reply = match result {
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
        json!({"id":"legacy","path":"/task/legacy/","tree":"task","title":"Legacy","version":1,"document":null,"priority":100})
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

#[test]
fn assigned_task_loop_and_exact_deadline() {
    let mut host = Host::new();
    host.bootstrap();
    let handoff = json!({
        "idempotency_key":"handoff-parser",
        "parent_id":"legacy",
        "task":{"id":"parser","path":"/task/legacy/parser/","title":"Parser"},
        "assignee":CHILD,
        "grants":[{"id":"child-task","parent_id":"root-task","branch":"/task/legacy/parser/","actions":["read","write","claim"]}]
    });
    let result = host.invoke(ROOT, "POST", "/tasks/handoff", handoff.clone(), 201);
    assert_eq!(result["task"]["assignee"], CHILD);
    assert_eq!(
        host.invoke(ROOT, "POST", "/tasks/handoff", handoff.clone(), 201),
        result
    );
    host.invoke(
        ROOT,
        "POST",
        "/tasks/parser/claim",
        json!({"lease_seconds":1}),
        409,
    );
    let lease = host.invoke(
        CHILD,
        "POST",
        "/tasks/claim-next",
        json!({"lease_seconds":1}),
        200,
    );
    assert_eq!(lease["task"]["id"], "parser");
    assert_eq!(lease["expires_at"], 11);
    host.now = 11;
    host.invoke(
        CHILD,
        "POST",
        "/tasks/parser/complete",
        json!({"token":lease["token"]}),
        409,
    );
    let second = host.invoke(
        CHILD,
        "POST",
        "/tasks/parser/claim",
        json!({"lease_seconds":2}),
        200,
    );
    assert_ne!(lease["token"], second["token"]);
    host.invoke(
        CHILD,
        "POST",
        "/tasks/parser/complete",
        json!({"token":lease["token"]}),
        409,
    );
    let complete = host.invoke(
        CHILD,
        "POST",
        "/tasks/parser/complete",
        json!({"token":second["token"]}),
        200,
    );
    assert_eq!(complete["status"], "completed");
    host.invoke(CHILD, "GET", "/nodes/parser", Value::Null, 200);
}

#[test]
fn three_key_handoff_rolls_back_and_fences_attributed_mutations() {
    let mut host = Host::new();
    host.bootstrap();
    for (id, path) in [
        ("spec", "/spec/formats/csv/"),
        ("other", "/spec/formats/json/"),
    ] {
        host.invoke(
            ROOT,
            "POST",
            "/nodes",
            json!({"id":id,"path":path,"title":"Format"}),
            201,
        );
    }
    let parent = json!({
        "idempotency_key":"handoff-parser",
        "parent_id":"legacy",
        "task":{"id":"parser","path":"/task/legacy/parser/","title":"Parser"},
        "assignee":CHILD,
        "grants":[
            {"id":"child-task","parent_id":"root-task","branch":"/task/legacy/parser/","actions":["read","write","claim"]},
            {"id":"child-spec","parent_id":"root-spec","branch":"/spec/formats/csv/","actions":["read","write"]},
            {"id":"child-history","parent_id":"root-history","branch":"/history/parser/","actions":["append"]}
        ]
    });
    host.invoke(ROOT, "POST", "/tasks/handoff", parent, 201);
    let mut nested = json!({
        "idempotency_key":"handoff-quoting",
        "parent_id":"parser",
        "task":{"id":"quoting","path":"/task/legacy/parser/quoting/","title":"Quoting"},
        "assignee":GRANDCHILD,
        "grants":[
            {"id":"grand-task","parent_id":"child-task","branch":"/task/legacy/parser/quoting/","actions":["read","claim"]},
            {"id":"grand-spec","parent_id":"child-spec","branch":"/spec/formats/","actions":["read","write"]},
            {"id":"grand-history","parent_id":"child-history","branch":"/history/parser/","actions":["append"]}
        ]
    });
    host.invoke(CHILD, "POST", "/tasks/handoff", nested.clone(), 403);
    host.invoke(ROOT, "GET", "/nodes/quoting", Value::Null, 404);
    assert_eq!(
        host.invoke(GRANDCHILD, "GET", "/tasks/ready", Value::Null, 200),
        json!([])
    );
    nested["grants"][1]["branch"] = json!("/spec/formats/csv/");
    let result = host.invoke(CHILD, "POST", "/tasks/handoff", nested.clone(), 201);
    assert_eq!(result["grants"].as_array().unwrap().len(), 3);
    assert_eq!(
        host.invoke(CHILD, "POST", "/tasks/handoff", nested.clone(), 201),
        result
    );
    nested["task"]["title"] = json!("Different");
    host.invoke(CHILD, "POST", "/tasks/handoff", nested, 409);
    host.invoke(GRANDCHILD, "GET", "/nodes/other", Value::Null, 404);
    let lease = host.invoke(
        GRANDCHILD,
        "POST",
        "/tasks/quoting/claim",
        json!({"lease_seconds":3}),
        200,
    );
    host.now = 11;
    let heartbeat = host.invoke(
        GRANDCHILD,
        "POST",
        "/tasks/quoting/heartbeat",
        json!({"token":lease["token"],"lease_seconds":4}),
        200,
    );
    assert_eq!(heartbeat["expires_at"], 15);
    let update = json!({"task_id":"quoting","lease_token":lease["token"],"expected_version":1,"document":{"decision":"Double the quote"}});
    host.invoke(GRANDCHILD, "PATCH", "/nodes/spec", update.clone(), 200);
    let append = json!({"task_id":"quoting","lease_token":lease["token"],"id":"decision","path":"/history/parser/decision/","title":"Decision"});
    host.invoke(GRANDCHILD, "POST", "/nodes", append.clone(), 201);
    let count: i64 = host
        .conn
        .query_row(
            "SELECT count(*) FROM task_attributions WHERE task_id = 'quoting' AND recorded_at = 11",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 2);
    host.invoke(ROOT, "POST", "/grants/grand-task/revoke", Value::Null, 200);
    let mut update_after = update;
    update_after["expected_version"] = json!(2);
    host.invoke(GRANDCHILD, "PATCH", "/nodes/spec", update_after, 404);
    let mut append_after = append;
    append_after["id"] = json!("decision-2");
    append_after["path"] = json!("/history/parser/decision-2/");
    host.invoke(GRANDCHILD, "POST", "/nodes", append_after, 404);
    host.invoke(
        GRANDCHILD,
        "POST",
        "/tasks/quoting/complete",
        json!({"token":lease["token"]}),
        404,
    );
}

#[test]
fn ready_respects_dependency_completion_scope_order_and_overlapping_grants() {
    let mut host = Host::new();
    host.bootstrap();
    for (id, path) in [
        ("a", "/task/visible/a/"),
        ("z", "/task/visible/z/"),
        ("hidden", "/task/visible-no/hidden/"),
    ] {
        host.invoke(
            ROOT,
            "POST",
            "/nodes",
            json!({"id":id,"path":path,"title":id}),
            201,
        );
    }
    host.invoke(
        ROOT,
        "POST",
        "/edges",
        json!({"from_id":"a","to_id":"hidden","kind":"depends_on"}),
        201,
    );
    for (id, path, actions) in [
        ("claim-all", "/task/visible/", vec!["claim"]),
        ("read-all", "/task/visible/", vec!["read"]),
        ("read-z", "/task/visible/z/", vec!["read", "claim"]),
    ] {
        host.invoke(
            ROOT,
            "POST",
            "/grants",
            grant(id, "root-task", CHILD, path, &actions),
            201,
        );
    }
    let ready = host.invoke(CHILD, "GET", "/tasks/ready", Value::Null, 200);
    assert_eq!(ready.as_array().unwrap().len(), 1);
    assert_eq!(ready[0]["id"], "z");
    host.invoke(
        CHILD,
        "POST",
        "/tasks/a/claim",
        json!({"lease_seconds":1}),
        409,
    );
    host.invoke(
        CHILD,
        "POST",
        "/tasks/hidden/claim",
        json!({"lease_seconds":1}),
        404,
    );
    let dependency = host.invoke(
        ROOT,
        "POST",
        "/tasks/hidden/claim",
        json!({"lease_seconds":1}),
        200,
    );
    host.invoke(
        ROOT,
        "POST",
        "/tasks/hidden/complete",
        json!({"token":dependency["token"]}),
        200,
    );
    let ready = host.invoke(CHILD, "GET", "/tasks/ready", Value::Null, 200);
    assert_eq!(
        ready
            .as_array()
            .unwrap()
            .iter()
            .map(|node| node["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["a", "z"]
    );
    let ready = host.invoke(
        CHILD,
        "GET",
        "/tasks/ready?after=/task/visible/a/",
        Value::Null,
        200,
    );
    assert_eq!(ready.as_array().unwrap().len(), 1);
    assert_eq!(ready[0]["id"], "z");
    let winner = host.invoke(
        CHILD,
        "POST",
        "/tasks/claim-next",
        json!({"lease_seconds":1}),
        200,
    );
    assert_eq!(winner["task"]["id"], "a");
    host.invoke(
        ROOT,
        "POST",
        "/tasks/a/claim",
        json!({"lease_seconds":1}),
        409,
    );
    host.invoke(ROOT, "POST", "/grants/claim-all/revoke", Value::Null, 200);
    let ready = host.invoke(CHILD, "GET", "/tasks/ready", Value::Null, 200);
    assert_eq!(ready.as_array().unwrap().len(), 1);
    assert_eq!(ready[0]["id"], "z");
}

#[test]
fn acknowledged_reassignment_releases_the_lease_without_copying_grants() {
    let mut host = Host::new();
    host.bootstrap();
    let handoff = json!({
        "idempotency_key":"handoff-parser",
        "parent_id":"legacy",
        "task":{"id":"parser","path":"/task/legacy/parser/","title":"Parser"},
        "assignee":CHILD,
        "grants":[{"id":"child-task","parent_id":"root-task","branch":"/task/legacy/parser/","actions":["read","write","claim"]}]
    });
    host.invoke(ROOT, "POST", "/tasks/handoff", handoff, 201);
    let lease = host.invoke(
        CHILD,
        "POST",
        "/tasks/parser/claim",
        json!({"lease_seconds":5}),
        200,
    );
    host.invoke(
        CHILD,
        "POST",
        "/tasks/parser/reassign",
        json!({"assignee":GRANDCHILD}),
        403,
    );
    host.invoke(
        ROOT,
        "POST",
        "/tasks/parser/reassign",
        json!({"assignee":GRANDCHILD,"revision":lease["revision"]}),
        200,
    );
    host.invoke(
        CHILD,
        "POST",
        "/tasks/parser/ack",
        json!({"revision":2,"token":lease["token"]}),
        200,
    );
    host.invoke(
        CHILD,
        "POST",
        "/tasks/parser/complete",
        json!({"token":lease["token"]}),
        404,
    );
    host.invoke(
        GRANDCHILD,
        "POST",
        "/tasks/parser/claim",
        json!({"lease_seconds":1}),
        404,
    );
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant(
            "new-assignee",
            "root-task",
            GRANDCHILD,
            "/task/legacy/parser/",
            &["claim"],
        ),
        201,
    );
    let new_lease = host.invoke(
        GRANDCHILD,
        "POST",
        "/tasks/parser/claim",
        json!({"lease_seconds":1}),
        200,
    );
    assert_eq!(
        new_lease["task"],
        json!({"id":"parser","assignee":GRANDCHILD,"status":"leased"})
    );
    assert_eq!(
        tixology_domain::next_deadline(&Sql(&host.conn, None)).unwrap(),
        Some(11)
    );
    tixology_domain::reap_expired(&Sql(&host.conn, None), 10).unwrap();
    assert_eq!(
        tixology_domain::next_deadline(&Sql(&host.conn, None)).unwrap(),
        Some(11)
    );
    tixology_domain::reap_expired(&Sql(&host.conn, None), 11).unwrap();
    assert_eq!(
        tixology_domain::next_deadline(&Sql(&host.conn, None)).unwrap(),
        None
    );
}

#[test]
fn exports_layered_neighborhoods_with_directed_readable_facts() {
    let mut host = Host::new();
    host.bootstrap();
    for (id, path) in [
        ("root", "/task/work/"),
        ("mid", "/task/work/mid/"),
        ("leaf", "/task/work/mid/leaf/"),
        ("omitted", "/task/work/mid/leaf/omitted/"),
        ("gap", "/task/work/absent/gap/"),
        ("sibling", "/task/work-other/"),
        ("spec", "/spec/blueprint/"),
        ("secret", "/spec/secret/"),
    ] {
        host.invoke(
            ROOT,
            "POST",
            "/nodes",
            json!({"id":id,"path":path,"title":id}),
            201,
        );
    }
    for (from, to, kind) in [
        ("spec", "mid", "references"),
        ("leaf", "root", "depends_on"),
        ("mid", "secret", "references"),
    ] {
        host.invoke(
            ROOT,
            "POST",
            "/edges",
            json!({"from_id":from,"to_id":to,"kind":kind}),
            201,
        );
    }
    for (id, parent, scope) in [
        ("read-work", "root-task", "/task/work/"),
        ("read-mid", "root-task", "/task/work/mid/"),
        ("read-project", "root-spec", "/spec/blueprint/"),
    ] {
        host.invoke(
            ROOT,
            "POST",
            "/grants",
            grant(id, parent, CHILD, scope, &["read"]),
            201,
        );
    }

    let graph = host.invoke(CHILD, "POST", "/exports/jsonld", json!({
        "mode":"neighborhood","roots":[{"id":"mid","depth":0,"layer":"task"},{"id":"spec","depth":2,"layer":"project"}]
    }), 200);
    assert_eq!(
        graph["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|node| node["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["leaf", "mid", "root", "spec"]
    );
    assert_eq!(
        graph["edges"],
        json!([
            {"from_id":"leaf","to_id":"root","kind":"depends_on"},
            {"from_id":"mid","to_id":"leaf","kind":"contains"},
            {"from_id":"root","to_id":"mid","kind":"contains"},
            {"from_id":"spec","to_id":"mid","kind":"references"}
        ])
    );
    assert_eq!(
        graph["boundaries"],
        json!([{"id":"omitted","from_id":"leaf","kind":"contains","direction":"outgoing"}])
    );

    assert_eq!(
        graph["roots"],
        json!([
            {"id":"mid","depth":0,"layer":"task"},
            {"id":"spec","depth":2,"layer":"project"}
        ])
    );
    let continuation = host.invoke(CHILD, "GET", "/nodes/omitted", Value::Null, 200);
    assert_eq!(continuation["id"], graph["boundaries"][0]["id"]);

    let graph = host.invoke(
        CHILD,
        "POST",
        "/exports/yaml",
        json!({"mode":"subtree","id":"root"}),
        200,
    );
    assert_eq!(
        graph["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|node| node["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["gap", "leaf", "mid", "omitted", "root"]
    );
    assert_eq!(
        graph["boundaries"],
        json!([
            {"id":"spec","from_id":"mid","kind":"references","direction":"incoming"}
        ])
    );
    let graph = host.invoke(
        CHILD,
        "POST",
        "/exports/turtle",
        json!({"mode":"forest"}),
        200,
    );
    assert_eq!(graph["nodes"].as_array().unwrap().len(), 6);
    assert!(graph["boundaries"].as_array().unwrap().is_empty());

    for roots in [
        json!([]),
        json!([{"id":"mid","depth":33}]),
        json!([{"id":"mid","depth":-1}]),
    ] {
        host.invoke(
            CHILD,
            "POST",
            "/exports/jsonld",
            json!({"mode":"neighborhood","roots":roots}),
            400,
        );
    }
    for id in ["secret", "missing"] {
        host.invoke(
            CHILD,
            "POST",
            "/exports/jsonld",
            json!({"mode":"neighborhood","roots":[{"id":id,"depth":0}]}),
            404,
        );
    }
}

#[test]
fn shallow_exports_do_not_scan_unrelated_or_deep_descendant_branches() {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant("child", "root-task", CHILD, "/task/scope/", &["read"]),
        201,
    );
    host.conn
        .execute_batch(
            "
        INSERT INTO nodes (id, path, title) VALUES
            ('root', '/task/scope/', 'Root'),
            ('branch', '/task/scope/branch/', 'Branch');
    ",
        )
        .unwrap();

    let export = |mode: Value| {
        let profile = Cell::new((0, 0));
        let reply = dispatch(
            &Sql(&host.conn, Some(&profile)),
            &Request {
                method: "POST".into(),
                route: "/exports/jsonld".into(),
                body: mode.to_string().into_bytes(),
                principal: CHILD.into(),
                operator: OP.into(),
                event_id: "unused".into(),
                valid_until: 20,
                now: 10,
            },
        )
        .unwrap();
        (reply.body, profile.get())
    };

    let zero = json!({"mode":"neighborhood","roots":[{"id":"root","depth":0}]});
    let (before, profile_before) = export(zero.clone());
    host.conn
        .execute_batch(
            "
        WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n + 1 FROM ids WHERE n < 5000)
        INSERT INTO nodes (id, path, title)
        SELECT 'deep-' || n, '/task/scope/branch/n-' || n || '/', 'Deep' FROM ids
        UNION ALL
        SELECT 'outside-' || n, '/task/scope-other/n-' || n || '/', 'Outside' FROM ids;
    ",
        )
        .unwrap();
    let (after, profile_after) = export(zero);
    assert_eq!(before, after);
    assert!(profile_after.0 <= 5, "{profile_after:?}");
    assert!(
        profile_after.1 <= profile_before.1 + 400,
        "VM steps grew from {profile_before:?} to {profile_after:?}"
    );

    let (forest, profile) = export(json!({"mode":"forest"}));
    assert_eq!(forest["nodes"].as_array().unwrap().len(), 5002);
    assert!(
        forest["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .all(|node| node["path"].as_str().unwrap().starts_with("/task/scope/"))
    );
    assert!(profile.0 < 50, "{profile:?}");
}

#[test]
fn exports_directional_boundaries_and_preserves_repeated_root_metadata() {
    let mut host = Host::new();
    host.bootstrap();
    for (id, path) in [
        ("hidden", "/task/work/"),
        ("root", "/task/work/root/"),
        ("child", "/task/work/root/child/"),
        ("leaf", "/task/work/root/child/leaf/"),
    ] {
        host.invoke(
            ROOT,
            "POST",
            "/nodes",
            json!({"id":id,"path":path,"title":id}),
            201,
        );
    }
    for (from, to) in [("root", "child"), ("child", "root")] {
        host.invoke(
            ROOT,
            "POST",
            "/edges",
            json!({"from_id":from,"to_id":to,"kind":"references"}),
            201,
        );
    }
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant(
            "read-root",
            "root-task",
            CHILD,
            "/task/work/root/",
            &["read"],
        ),
        201,
    );
    let graph = host.invoke(
        CHILD,
        "POST",
        "/exports/jsonld",
        json!({
            "mode":"neighborhood","roots":[{"id":"root","depth":0}]
        }),
        200,
    );
    assert_eq!(graph["roots"], json!([{"id":"root","depth":0}]));
    assert_eq!(graph["nodes"].as_array().unwrap().len(), 1);
    assert_eq!(graph["edges"], json!([]));
    assert_eq!(
        graph["boundaries"],
        json!([
            {"id":"child","from_id":"root","kind":"contains","direction":"outgoing"},
            {"id":"child","from_id":"root","kind":"references","direction":"incoming"},
            {"id":"child","from_id":"root","kind":"references","direction":"outgoing"}
        ])
    );

    let roots =
        json!([{"id":"root","depth":0,"layer":"task"},{"id":"root","depth":2,"layer":"role"}]);
    let graph = host.invoke(
        CHILD,
        "POST",
        "/exports/jsonld",
        json!({
            "mode":"neighborhood","roots":roots
        }),
        200,
    );
    assert_eq!(graph["roots"], roots);
    assert_eq!(graph["nodes"].as_array().unwrap().len(), 3);
    assert_eq!(graph["boundaries"], json!([]));

    let graph = host.invoke(
        CHILD,
        "POST",
        "/exports/jsonld",
        json!({"mode":"subtree","id":"child"}),
        200,
    );
    assert_eq!(
        graph["boundaries"],
        json!([
            {"id":"root","from_id":"child","kind":"contains","direction":"incoming"},
            {"id":"root","from_id":"child","kind":"references","direction":"incoming"},
            {"id":"root","from_id":"child","kind":"references","direction":"outgoing"}
        ])
    );
    let graph = host.invoke(
        CHILD,
        "POST",
        "/exports/jsonld",
        json!({"mode":"subtree","id":"root"}),
        200,
    );
    assert_eq!(graph["boundaries"], json!([]));
}

#[test]
fn revocation_releases_a_descendant_lease_when_its_last_claim_grant_is_lost() {
    let mut host = Host::new();
    host.bootstrap();
    for (id, issuer, parent, recipient) in [
        ("child", ROOT, "root-task", CHILD),
        ("grandchild", CHILD, "child", GRANDCHILD),
        ("independent", ROOT, "root-task", GRANDCHILD),
    ] {
        host.invoke(
            issuer,
            "POST",
            "/grants",
            grant(id, parent, recipient, "/task/legacy/", &["read", "claim"]),
            201,
        );
    }
    let lease = host.invoke(
        GRANDCHILD,
        "POST",
        "/tasks/legacy/claim",
        json!({"lease_seconds":10}),
        200,
    );
    host.invoke(ROOT, "POST", "/grants/independent/revoke", Value::Null, 200);
    host.invoke(
        GRANDCHILD,
        "POST",
        "/tasks/legacy/heartbeat",
        json!({"lease_seconds":10,"token":lease["token"]}),
        200,
    );
    host.invoke(ROOT, "POST", "/grants/child/revoke", Value::Null, 200);
    let replacement = host.invoke(
        ROOT,
        "POST",
        "/tasks/legacy/claim",
        json!({"lease_seconds":10}),
        200,
    );
    assert_ne!(replacement["token"], lease["token"]);
}

#[test]
fn revoking_an_intermediate_key_releases_the_descendant_lease() {
    let mut host = Host::new();
    host.bootstrap();
    for (id, issuer, parent, recipient) in [
        ("child", ROOT, "root-task", CHILD),
        ("grandchild", CHILD, "child", GRANDCHILD),
    ] {
        host.invoke(
            issuer,
            "POST",
            "/grants",
            grant(id, parent, recipient, "/task/legacy/", &["claim"]),
            201,
        );
    }
    host.invoke(
        GRANDCHILD,
        "POST",
        "/tasks/legacy/claim",
        json!({"lease_seconds":10}),
        200,
    );
    host.invoke(
        OP,
        "POST",
        &format!("/keys/{CHILD}/revoke"),
        Value::Null,
        200,
    );
    host.invoke(
        ROOT,
        "POST",
        "/tasks/legacy/claim",
        json!({"lease_seconds":10}),
        200,
    );
}

#[test]
fn root_recovery_releases_a_lease_backed_by_retired_roots() {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/tasks/legacy/claim",
        json!({"lease_seconds":10}),
        200,
    );
    host.invoke(
        OP,
        "POST",
        "/roots/recover",
        json!({"recipient":CHILD}),
        201,
    );
    host.invoke(
        CHILD,
        "POST",
        "/tasks/legacy/claim",
        json!({"lease_seconds":10}),
        200,
    );
}

#[test]
fn reassignment_revokes_handoff_grant_lineages_and_preserves_independent_authority() {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/nodes",
        json!({"id":"context","path":"/spec/context/","title":"Context"}),
        201,
    );
    host.invoke(ROOT, "POST", "/tasks/handoff", json!({
        "idempotency_key":"handoff-work",
        "parent_id":"legacy",
        "task":{"id":"work","path":"/task/legacy/work/","title":"Work"},
        "assignee":CHILD,
        "grants":[
            {"id":"work-task","parent_id":"root-task","branch":"/task/legacy/work/","actions":["claim"]},
            {"id":"work-spec","parent_id":"root-spec","branch":"/spec/context/","actions":["read"]},
            {"id":"work-history","parent_id":"root-history","branch":"/history/work/","actions":["append"]}
        ]
    }), 201);
    host.invoke(
        CHILD,
        "POST",
        "/grants",
        grant(
            "descendant-spec",
            "work-spec",
            GRANDCHILD,
            "/spec/context/",
            &["read"],
        ),
        201,
    );
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant(
            "independent",
            "root-task",
            CHILD,
            "/task/legacy/work/",
            &["read"],
        ),
        201,
    );
    host.invoke(GRANDCHILD, "GET", "/nodes/context", Value::Null, 200);
    host.invoke(
        ROOT,
        "POST",
        "/tasks/work/reassign",
        json!({"assignee":GRANDCHILD}),
        200,
    );
    host.invoke(GRANDCHILD, "GET", "/nodes/context", Value::Null, 404);
    host.invoke(CHILD, "GET", "/nodes/work", Value::Null, 200);
    host.invoke(
        CHILD,
        "POST",
        "/nodes",
        json!({"id":"note","path":"/history/work/note/","title":"Note"}),
        403,
    );
}

#[test]
fn dependencies_cannot_form_transitive_cycles() {
    let mut host = Host::new();
    host.bootstrap();
    for id in ["second", "third"] {
        host.invoke(
            ROOT,
            "POST",
            "/nodes",
            json!({"id":id,"path":format!("/task/{id}/"),"title":id}),
            201,
        );
    }
    for (from, to, status) in [
        ("legacy", "second", 201),
        ("second", "third", 201),
        ("third", "legacy", 409),
    ] {
        host.invoke(
            ROOT,
            "POST",
            "/edges",
            json!({"kind":"depends_on","from_id":from,"to_id":to}),
            status,
        );
    }
}

#[test]
fn a_leased_or_completed_task_cannot_gain_an_unfinished_dependency() {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/nodes",
        json!({"id":"other","path":"/task/other/","title":"Other"}),
        201,
    );
    let edge = json!({"kind":"depends_on","from_id":"legacy","to_id":"other"});
    let lease = host.invoke(
        ROOT,
        "POST",
        "/tasks/legacy/claim",
        json!({"lease_seconds":10}),
        200,
    );
    host.invoke(ROOT, "POST", "/edges", edge.clone(), 409);
    host.invoke(
        ROOT,
        "POST",
        "/tasks/legacy/complete",
        json!({"token":lease["token"]}),
        200,
    );
    host.invoke(ROOT, "POST", "/edges", edge.clone(), 409);
    let dependency = host.invoke(
        ROOT,
        "POST",
        "/tasks/other/claim",
        json!({"lease_seconds":10}),
        200,
    );
    host.invoke(
        ROOT,
        "POST",
        "/tasks/other/complete",
        json!({"token":dependency["token"]}),
        200,
    );
    host.invoke(ROOT, "POST", "/edges", edge, 201);
}

#[test]
fn project_search_indexes_edits_backfills_and_rebuilds() {
    let mut host = Host::version_three();
    host.conn.execute_batch(
            "INSERT INTO nodes (id, path, title, document)
             VALUES ('search-legacy', '/spec/search-legacy/', 'V3 document', '{\"summary\":\"Search backfill\"}')",
        )
        .unwrap();
    host.migrate_from_three();
    host.bootstrap();

    host.invoke(ROOT, "POST", "/nodes", json!({
        "id":"recipe","path":"/spec/recipe/","title":"Café recipe",
        "document":{"summary":"A fermented starter", "aliases":["levain","sourdough"],"private":"internal"}
    }), 201);
    for query in ["cafe rec", "fermen", "levai", "sourd"] {
        let hits = host.invoke(ROOT, "POST", "/search", json!({"query":query}), 200);
        assert_eq!(hits[0]["id"], "recipe");
    }
    for query in ["internal", "legacy"] {
        assert_eq!(
            host.invoke(ROOT, "POST", "/search", json!({"query":query}), 200),
            json!([])
        );
    }
    host.invoke(ROOT, "POST", "/search", json!({"query":"\"*:("}), 400);
    host.invoke(
        ROOT,
        "POST",
        "/search",
        json!({"query":"cafe","limit":0}),
        400,
    );

    host.invoke(
        ROOT,
        "PATCH",
        "/nodes/recipe",
        json!({
            "expected_version":1, "document":{"aliases":["rye"]}
        }),
        200,
    );
    assert_eq!(
        host.invoke(ROOT, "POST", "/search", json!({"query":"levain"}), 200),
        json!([])
    );
    assert_eq!(
        host.invoke(ROOT, "POST", "/search", json!({"query":"rye"}), 200)[0]["version"],
        2
    );
    host.invoke(
        ROOT,
        "PATCH",
        "/nodes/recipe",
        json!({
            "expected_version":2, "document":null
        }),
        200,
    );
    assert_eq!(
        host.invoke(ROOT, "POST", "/search", json!({"query":"rye"}), 200),
        json!([])
    );
    assert_eq!(
        host.invoke(ROOT, "POST", "/search", json!({"query":"backfill"}), 200)[0]["id"],
        "search-legacy"
    );

    host.conn.execute("DELETE FROM node_fts", []).unwrap();
    assert_eq!(
        host.invoke(ROOT, "POST", "/search", json!({"query":"backfill"}), 200),
        json!([])
    );
    host.invoke(ROOT, "POST", "/search/rebuild", Value::Null, 403);
    host.invoke(OP, "POST", "/search/rebuild", Value::Null, 200);
    assert_eq!(
        host.invoke(ROOT, "POST", "/search", json!({"query":"backfill"}), 200)[0]["id"],
        "search-legacy"
    );
}

#[test]
fn project_search_authorizes_before_scoring_and_limit() {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant(
            "search-child",
            "root-spec",
            CHILD,
            "/spec/visible/",
            &["read"],
        ),
        201,
    );
    host.conn
        .execute_batch(
            "
        INSERT INTO nodes (id, path, title, document) VALUES
            ('visible', '/spec/visible/low/', 'Visible', '{\"aliases\":[\"quasar\"]}'),
            ('old', '/history/older/', 'Quasar decision', 'null'),
            ('task-fts', '/task/visible/', 'Quasar task', 'null');
    ",
        )
        .unwrap();

    let query = json!({"query":"quas","limit":1});
    let baseline = host.invoke(CHILD, "POST", "/search", query.clone(), 200);
    assert_eq!(baseline.as_array().unwrap().len(), 1);
    assert_eq!(baseline[0]["id"], "visible");
    host.conn
        .execute_batch(
            "
        WITH RECURSIVE seq(i) AS (
            VALUES (1) UNION ALL SELECT i + 1 FROM seq WHERE i < 5000
        )
        INSERT INTO nodes (id, path, title, document)
        SELECT 'hidden-' || i, '/spec/visible-sibling/' || i || '/', 'Quasar Quasar Quasar',
               '{\"summary\":\"Quasar\",\"aliases\":[\"Quasar\"]}'
        FROM seq;
    ",
        )
        .unwrap();
    let after_hits = host.invoke(CHILD, "POST", "/search", query, 200);
    assert_eq!(baseline, after_hits);

    let hits = host.invoke(
        ROOT,
        "POST",
        "/search",
        json!({"query":"quas", "limit": 100}),
        200,
    );
    assert!(
        hits.as_array()
            .unwrap()
            .iter()
            .all(|node| node["tree"] == "spec")
    );
    let hits = host.invoke(
        ROOT,
        "POST",
        "/search",
        json!({"query":"quasar decision", "include_history": true}),
        200,
    );
    assert_eq!(hits.as_array().unwrap().len(), 1);
    assert_eq!(hits[0]["id"], "old");
    host.invoke(
        ROOT,
        "POST",
        "/grants/search-child/revoke",
        Value::Null,
        200,
    );
    assert_eq!(
        host.invoke(
            CHILD,
            "POST",
            "/search",
            json!({"query":"quas","include_history":true}),
            200
        ),
        json!([])
    );
}

fn history(id: &str, affected: &[&str]) -> Value {
    json!({
        "id": id, "path": format!("/history/{id}/"), "kind": "adr",
        "title": format!("Decision {id}"), "commit": "a".repeat(40), "affected": affected,
        "document": {"summary": "Retry policy", "aliases": ["backoff"]},
    })
}

#[test]
fn history_timeline_paginates_ties_and_preserves_superseded_decisions() {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(ROOT, "POST", "/history", history("first", &["legacy"]), 201);
    let mut replacement = history("second", &["legacy"]);
    replacement["supersedes"] = json!("first");
    host.invoke(ROOT, "POST", "/history", replacement, 201);
    host.now += 1;
    host.invoke(
        ROOT,
        "POST",
        "/history",
        history("newest", &["legacy"]),
        201,
    );
    let page = host.invoke(
        ROOT,
        "POST",
        "/history/query",
        json!({"affected": "legacy", "limit": 2}),
        200,
    );
    assert_eq!(page["entries"][0]["id"], "newest");
    assert_eq!(page["entries"][1]["id"], "second");
    assert_eq!(page["entries"][1]["supersedes"], "first");
    let next = host.invoke(
        ROOT,
        "POST",
        "/history/query",
        json!({"affected": "legacy", "limit": 2, "cursor": page["next_cursor"]}),
        200,
    );
    assert_eq!(next["entries"].as_array().unwrap().len(), 1);
    assert_eq!(next["entries"][0]["id"], "first");
    assert!(next["next_cursor"].is_null());
    let first = host.invoke(ROOT, "GET", "/history/first", Value::Null, 200);
    assert_eq!(first["recorded_at"], 10);
    assert_eq!(first["kind"], "adr");
    assert_eq!(first["affected"], json!(["legacy"]));
    assert_eq!(first["document"]["summary"], "Retry policy");
    host.invoke(
        ROOT,
        "PATCH",
        "/nodes/first",
        json!({"expected_version": 1, "title": "Edited"}),
        403,
    );
    host.invoke(
        ROOT,
        "POST",
        "/edges",
        json!({"from_id": "first", "to_id": "second", "kind": "records"}),
        403,
    );
}

#[test]
fn history_checks_link_scopes_atomically_and_hides_unreadable_relations() {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/history",
        history("hidden", &["legacy"]),
        201,
    );
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant(
            "history-child",
            "root-history",
            CHILD,
            "/history/visible/",
            &["read", "append"],
        ),
        201,
    );
    let mut decision = history("visible", &["legacy"]);
    host.invoke(CHILD, "POST", "/history", decision.clone(), 404);
    host.invoke(ROOT, "GET", "/nodes/visible", Value::Null, 404);
    decision["supersedes"] = json!("hidden");
    host.invoke(ROOT, "POST", "/history", decision, 201);
    let read = host.invoke(CHILD, "GET", "/history/visible", Value::Null, 200);
    assert_eq!(read["affected"], json!([]));
    assert!(read["supersedes"].is_null());
    let raw = host.invoke(CHILD, "GET", "/nodes/visible", Value::Null, 200);
    assert_eq!(raw["document"]["summary"], "Retry policy");
    assert_eq!(raw["document"]["aliases"], json!(["backoff"]));
    assert_eq!(raw["document"]["kind"], "adr");
    assert!(!raw.to_string().contains("legacy"));
    assert!(!raw.to_string().contains("hidden"));
    host.invoke(
        CHILD,
        "POST",
        "/history/query",
        json!({"affected": "legacy"}),
        404,
    );
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant(
            "legacy-read",
            "root-task",
            CHILD,
            "/task/legacy/",
            &["read"],
        ),
        201,
    );
    host.now += 1;
    host.invoke(
        ROOT,
        "POST",
        "/history",
        history("latest-hidden", &["legacy"]),
        201,
    );
    let page = host.invoke(
        CHILD,
        "POST",
        "/history/query",
        json!({"affected": "legacy", "limit": 1}),
        200,
    );
    assert_eq!(page["entries"][0]["id"], "visible");
    assert!(page["next_cursor"].is_null());
}

#[test]
fn attributed_history_requires_a_current_lease() {
    let mut host = Host::new();
    host.bootstrap();
    let claim = host.invoke(
        ROOT,
        "POST",
        "/tasks/legacy/claim",
        json!({"lease_seconds": 2}),
        200,
    );
    let mut decision = history("approval", &["legacy"]);
    decision["kind"] = json!("approval");
    decision["task_id"] = json!("legacy");
    decision["lease_token"] = json!("wrong-token");
    host.invoke(ROOT, "POST", "/history", decision.clone(), 409);

    decision["lease_token"] = claim["token"].clone();
    let recorded = host.invoke(ROOT, "POST", "/history", decision.clone(), 201);
    assert_eq!(recorded["task_id"], "legacy");
    assert!(recorded.get("lease_token").is_none());

    host.now += 2;
    decision["id"] = json!("expired");
    decision["path"] = json!("/history/expired/");
    host.invoke(ROOT, "POST", "/history", decision, 409);
    host.invoke(ROOT, "GET", "/nodes/expired", Value::Null, 404);
}

#[test]
fn history_timeline_seeks_to_deep_cursor_within_timestamp_ties() {
    let mut host = Host::new();
    host.bootstrap();
    host.conn
        .execute_batch(
            "
             WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n < 5000)
             INSERT INTO nodes (id, path, title)
             SELECT printf('entry-%04d', n), printf('/history/entry-%04d/', n), 'Decision' FROM ids;
             INSERT INTO history_entries (id, kind, commit_hash, recorded_at)
             SELECT id, 'pr', 'abc123', 10 FROM nodes WHERE id != 'legacy';
             INSERT INTO edges (from_id, to_id, kind, history_recorded_at)
             SELECT id, 'legacy', 'records', 10 FROM history_entries;",
        )
        .unwrap();

    let profile = Cell::new((0, 0));
    let reply = dispatch(
        &Sql(&host.conn, Some(&profile)),
        &Request {
            method: "POST".into(),
            route: "/history/query".into(),
            body: json!({
                "affected": "legacy", "limit": 1, "cursor": {"recorded_at": 10, "id": "entry-0010"}
            })
            .to_string()
            .into_bytes(),
            principal: ROOT.into(),
            operator: OP.into(),
            event_id: "unused".into(),
            valid_until: 20,
            now: 10,
        },
    )
    .unwrap();
    assert_eq!(reply.body["entries"][0]["id"], "entry-0009");
    assert_eq!(
        reply.body["next_cursor"],
        json!({"recorded_at": 10, "id": "entry-0009"}),
    );
    assert!(profile.get().1 < 2_000, "VM steps: {:?}", profile.get());
}

#[path = "authority/export_history.rs"]
mod export_history;

#[test]
fn project_search_rejects_stale_rowid_mapping() {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant(
            "search-child",
            "root-spec",
            CHILD,
            "/spec/visible/",
            &["read"],
        ),
        201,
    );
    host.conn
        .execute_batch(
            "
        INSERT INTO nodes (rowid, id, path, title) VALUES
            (100, 'visible', '/spec/visible/a/', 'Quasar'),
            (101, 'hidden', '/spec/visible-sibling/a/', 'Private');
        UPDATE nodes SET rowid = 102 WHERE id = 'visible';
        UPDATE nodes SET rowid = 100 WHERE id = 'hidden';
    ",
        )
        .unwrap();
    assert_eq!(
        host.invoke(CHILD, "POST", "/search", json!({"query":"quas"}), 200),
        json!([])
    );
    host.invoke(OP, "POST", "/search/rebuild", Value::Null, 200);
    assert_eq!(
        host.invoke(CHILD, "POST", "/search", json!({"query":"quas"}), 200)[0]["id"],
        "visible"
    );
}

#[test]
#[ignore = "run explicitly in release mode to measure wall time"]
fn project_search_wall_time() {
    use std::time::Instant;

    for (label, path, title) in [
        (
            "visible nonmatches",
            "/spec/visible/padding/",
            "Unaffiliated",
        ),
        ("hidden matches", "/spec/visible-sibling/", "Quasar"),
    ] {
        for size in [10_000, 100_000] {
            let mut host = Host::new();
            host.bootstrap();
            host.invoke(
                ROOT,
                "POST",
                "/grants",
                grant(
                    "search-child",
                    "root-spec",
                    CHILD,
                    "/spec/visible/",
                    &["read"],
                ),
                201,
            );
            let seed = |conn: &Connection, from, to| {
                conn.execute(
                    "WITH RECURSIVE seq(i) AS (
                         VALUES (?1) UNION ALL SELECT i + 1 FROM seq WHERE i < ?2
                     )
                     INSERT INTO nodes (id, path, title)
                     SELECT 'padding-' || i, ?3 || i || '/', ?4 FROM seq",
                    rusqlite::params![from, to, path, title],
                )
                .unwrap();
            };
            seed(&host.conn, 1, size / 2);
            host.conn.execute(
                "INSERT INTO nodes (id, path, title) VALUES ('target', '/spec/visible/nested/target/', 'Quasar')",
                [],
            ).unwrap();
            seed(&host.conn, size / 2 + 1, size);
            host.conn
                .execute("INSERT INTO node_fts(node_fts) VALUES ('optimize')", [])
                .unwrap();

            let request = Request {
                method: "POST".into(),
                route: "/search".into(),
                body: br#"{"query":"quas","limit":1}"#.to_vec(),
                principal: CHILD.into(),
                operator: OP.into(),
                now: 10,
                valid_until: 20,
                event_id: String::new(),
            };
            let mut samples = Vec::new();
            for sample in 0..210 {
                let start = Instant::now();
                let result = dispatch(&Sql(&host.conn, None), &request).unwrap();
                let elapsed = start.elapsed();
                assert_eq!(result.body.as_array().unwrap().len(), 1);
                assert_eq!(result.body[0]["id"], "target");
                if sample >= 10 {
                    samples.push(elapsed);
                }
            }
            samples.sort_unstable();
            eprintln!(
                "{size:>6} {label}: p50 {:?}, p95 {:?}",
                samples[99], samples[189]
            );
        }
    }
}
#[path = "authority/watch.rs"]
mod watch;

#[test]
fn accepts_namespaced_jwt_principals_in_delegation_reassignment_and_revocation() {
    let mut host = Host::new();
    host.bootstrap();
    let jwt = format!("jwt:{CHILD}");
    let task = json!({"id":"jwt-task","path":"/task/jwt-task/","title":"JWT task"});
    host.invoke(ROOT, "POST", "/nodes", task, 201);
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant(
            "jwt-task-access",
            "root-task",
            &jwt,
            "/task/jwt-task/",
            &["read", "claim"],
        ),
        201,
    );
    host.invoke(
        ROOT,
        "POST",
        "/tasks/jwt-task/reassign",
        json!({"assignee":jwt}),
        200,
    );
    host.invoke(
        &jwt,
        "POST",
        "/tasks/jwt-task/claim",
        json!({"lease_seconds":10}),
        200,
    );
    host.invoke(OP, "POST", &format!("/keys/{jwt}/revoke"), Value::Null, 200);
    host.invoke(&jwt, "GET", "/tasks/jwt-task/status", Value::Null, 403);
}

#[test]
fn eligibility_policy_admin_can_replace_an_unavailable_revision() {
    let mut host = Host::new();
    let route = "/eligibility-policy";
    host.invoke(OP, "POST", "/bootstrap", json!({"recipient":ROOT}), 201);
    host.conn
        .execute_batch(
            "INSERT INTO project_eligibility_policy_revisions
         VALUES (1, 2, '{}', 'fixture', 'fixture-event', 1)",
        )
        .unwrap();
    let reply = host.invoke(ROOT, "GET", route, Value::Null, 503);
    assert_eq!(reply["current_revision"], 1);
    host.invoke(
        ROOT,
        "POST",
        "/eligibility-policy/validate",
        json!({"kind":"requirements","labels":{"llm":"fixture"}}),
        503,
    );
    host.invoke(
        CHILD,
        "PUT",
        route,
        json!({"version":1,"expected_revision":1,"fields":{}}),
        403,
    );
    let conflict = host.invoke(
        ROOT,
        "PUT",
        route,
        json!({"version":1,"expected_revision":0,"fields":{}}),
        409,
    );
    assert_eq!(conflict["current_revision"], 1);
    let restored = host.invoke(
        ROOT,
        "PUT",
        route,
        json!({"version":1,"expected_revision":1,"fields":{}}),
        200,
    );
    assert_eq!(restored["revision"], 2);
    assert_eq!(host.invoke(ROOT, "GET", route, Value::Null, 200), restored);
}

#[test]
fn classifies_only_supported_post_query_routes_as_read_only() {
    use tixology_domain::is_read_only;
    for route in [
        "/exports/jsonld",
        "/exports/yaml",
        "/exports/turtle",
        "/history/query",
        "/search?q=x",
        "/secrets/authoring-preview",
        "/imports/rdf-neighborhood",
        "/imports/rdf-retrieval/find",
        "/imports/rdf-retrieval/follow",
        "/imports/rdf-retrieval/explain",
    ] {
        assert!(is_read_only("POST", route), "{route}");
    }
    for route in [
        "/exports/nonexistent",
        "/imports/rdf-neighborhood/backfill",
        "/imports/rdf-retrieval/unknown",
        "/imports/rdf-retrieval/find/other",
        "/exports/jsonld/other",
        "/search/rebuild",
        "/tasks/claim-next",
        "/secrets/authoring-preview?read=true",
        "/secrets/authoring-policy",
        "/history",
        "/bootstrap",
    ] {
        assert!(!is_read_only("POST", route), "{route}");
    }
}

#[test]
fn imported_dependency_metadata_and_count_follow_current_read_grants() {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/nodes",
        json!({"id":"outside", "path":"/task/outside/", "title":"Outside"}),
        201,
    );
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        json!({
            "id":"import-reader", "parent_id":"root-task", "recipient":CHILD,
            "branch":"/task/imported/", "actions":["read"]
        }),
        201,
    );
    let issue = json!({
        "id":"issue", "title":"Imported", "status":"open", "dependency_count":1,
        "dependencies":[{"depends_on_id":"outside", "type":"blocks", "metadata":{"secret":"value"}}]
    });
    host.invoke(
        ROOT,
        "POST",
        "/imports",
        json!({
            "destination":"/task/imported/", "source":"beads", "format":"beads",
            "content":issue.to_string()
        }),
        200,
    );
    let id: String = host
        .conn
        .query_row(
            "SELECT task_id FROM import_tasks WHERE external_id = 'issue'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let route = format!("/nodes/{id}");
    let full = host.invoke(ROOT, "GET", &route, Value::Null, 200);
    assert_eq!(full["document"], issue);

    let filtered = host.invoke(CHILD, "GET", &route, Value::Null, 200);
    assert_eq!(filtered["document"]["dependencies"], json!([]));
    assert_eq!(filtered["document"]["dependency_count"], 0);
    assert!(!filtered.to_string().contains("secret"));
}

#[test]
fn migrated_priority_precedes_an_earlier_task_with_the_new_default() {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/nodes",
        json!({"id":"aaa-priority","path":"/task/aaa-priority/","title":"New task"}),
        201,
    );
    let mut query = host
        .conn
        .prepare(
            "SELECT id, priority FROM nodes WHERE id IN ('aaa-priority', 'legacy') ORDER BY path",
        )
        .unwrap();
    let priorities = query
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, u8>(1)?))
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(
        priorities,
        vec![("aaa-priority".into(), 10), ("legacy".into(), 100)]
    );
    drop(query);
    let claim = host.invoke(
        ROOT,
        "POST",
        "/tasks/claim-next",
        json!({"lease_seconds":10}),
        200,
    );
    assert_eq!(claim["task"]["id"], "legacy");
}

#[test]
fn native_completion_survives_source_revisions_and_rejects_reopen() {
    let mut host = Host::new_without_legacy_task();
    host.bootstrap();
    let envelope = |issue: Value, policy| {
        json!({
            "destination":"/task/imported/", "source":"beads", "format":"beads",
            "content":issue.to_string(), "policy":policy
        })
    };
    let mut issue = json!({
        "id":"issue", "title":"Imported", "status":"open",
        "updated_at":"1970-01-01T00:00:01Z"
    });
    host.invoke(
        ROOT,
        "POST",
        "/imports",
        envelope(issue.clone(), "conflict_on_change"),
        200,
    );
    let lease = host.invoke(
        ROOT,
        "POST",
        "/tasks/claim-next",
        json!({"lease_seconds":10}),
        200,
    );
    let id: String = host
        .conn
        .query_row("SELECT task_id FROM import_tasks", [], |row| row.get(0))
        .unwrap();
    assert_eq!(lease["task"]["id"], id);
    host.invoke(
        ROOT,
        "POST",
        &format!("/tasks/{id}/complete"),
        json!({"token":lease["token"]}),
        200,
    );
    let skip = host.invoke(
        ROOT,
        "POST",
        "/imports",
        envelope(issue.clone(), "last_updated"),
        200,
    );
    assert_eq!(skip["skipped"], 1);

    issue["status"] = "closed".into();
    issue["closed_at"] = "1970-01-01T00:00:11Z".into();
    issue["updated_at"] = "1970-01-01T00:00:12Z".into();
    issue["description"] = "Imported after native completion".into();
    let new_issue = json!({"id":"new", "title":"New", "status":"open"});
    let batch = json!([issue.clone(), new_issue]);
    let update = host.invoke(
        ROOT,
        "POST",
        "/imports",
        envelope(batch.clone(), "last_updated"),
        200,
    );
    assert_eq!(update, json!({"created":1,"updated":1,"skipped":0}));
    let replay = host.invoke(
        ROOT,
        "POST",
        "/imports",
        envelope(batch, "conflict_on_change"),
        200,
    );
    assert_eq!(replay, json!({"created":0,"updated":0,"skipped":2}));

    issue["closed_at"] = "1970-01-01T01:00:11+01:00".into();
    let equivalent = host.invoke(
        ROOT,
        "POST",
        "/imports",
        envelope(json!([issue.clone(), new_issue]), "conflict_on_change"),
        200,
    );
    assert_eq!(equivalent["skipped"], 2);
    let node = host.invoke(ROOT, "GET", &format!("/nodes/{id}"), Value::Null, 200);
    assert_eq!(node["document"]["closed_at"], "1970-01-01T00:00:11Z");
    let completed_at: i64 = host
        .conn
        .query_row(
            "SELECT completed_at FROM task_state WHERE task_id = ?1",
            [&id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(completed_at, 10);

    issue["status"] = "open".into();
    issue.as_object_mut().unwrap().remove("closed_at");
    host.invoke(
        ROOT,
        "POST",
        "/imports",
        envelope(issue, "trust_import"),
        409,
    );
    let status = host.invoke(
        ROOT,
        "GET",
        &format!("/tasks/{id}/status"),
        Value::Null,
        200,
    );
    assert_eq!(status["status"], "completed");
}

#[test]
fn native_title_is_the_authoritative_import_projection() {
    let mut host = Host::new();
    host.bootstrap();
    let mut issue = json!({
        "id":"issue", "title":"Original", "status":"open",
        "updated_at":"1970-01-01T00:00:01Z"
    });
    let envelope = |issue: &Value| {
        json!({
            "destination":"/task/imported/", "source":"beads", "format":"beads",
            "content":issue.to_string()
        })
    };
    host.invoke(ROOT, "POST", "/imports", envelope(&issue), 200);
    let id: String = host
        .conn
        .query_row("SELECT task_id FROM import_tasks", [], |row| row.get(0))
        .unwrap();
    let route = format!("/nodes/{id}");
    let updated = host.invoke(
        ROOT,
        "PATCH",
        &route,
        json!({"expected_version":1,"title":"Native edit"}),
        200,
    );
    assert_eq!(updated["document"]["title"], "Original");
    issue["title"] = "Native edit".into();
    assert_eq!(
        host.invoke(ROOT, "POST", "/imports", envelope(&issue), 200)["skipped"],
        1
    );
}

#[test]
fn updating_source_revision_metadata_locally_does_not_advance_the_import_clock() {
    let mut host = Host::new();
    host.bootstrap();
    let mut issue = json!({
        "id":"issue", "title":"Original", "status":"open",
        "updated_at":"1970-01-01T00:00:01Z"
    });
    let envelope = |issue: &Value| {
        json!({
            "destination":"/task/imported/", "source":"beads", "format":"beads",
            "content":issue.to_string(), "policy":"last_updated"
        })
    };
    host.invoke(ROOT, "POST", "/imports", envelope(&issue), 200);
    let id: String = host
        .conn
        .query_row("SELECT task_id FROM import_tasks", [], |row| row.get(0))
        .unwrap();
    let route = format!("/nodes/{id}");
    issue["updated_at"] = "1970-01-01T00:00:02Z".into();
    host.invoke(
        ROOT,
        "PATCH",
        &route,
        json!({"expected_version":1,"document":issue}),
        200,
    );
    issue["title"] = "Fresh source".into();
    assert_eq!(
        host.invoke(ROOT, "POST", "/imports", envelope(&issue), 200)["updated"],
        1
    );
}

#[path = "authority/deployment.rs"]
mod deployment;

#[path = "authority/proposals.rs"]
mod proposals;

#[path = "authority/claimed_revisions.rs"]
mod claimed_revisions;

#[test]
fn pool_grants_require_explicit_non_delegable_read() {
    let mut host = Host::new();
    host.bootstrap();
    let baseline = |actions: &[&str]| {
        let mut body = grant("baseline", "root-spec", "pool:workers", "/spec/", actions);
        body["delegable"] = json!(false);
        body
    };
    host.invoke(ROOT, "POST", "/grants", baseline(&["read", "write"]), 400);
    host.invoke(ROOT, "POST", "/grants", baseline(&["read"]), 201);
}

#[test]
fn managing_pool_bindings_requires_project_administration() {
    let mut host = Host::new();
    host.bootstrap();
    let body = json!({
        "id":"workers",
        "pool":"workers",
        "membership":{"kind":"oidc","issuer":"https://issuer.example", "audience":"api",
                      "claim":"groups","value":"alpha-workers"}
    });
    host.invoke(CHILD, "POST", "/pool-bindings", body.clone(), 403);
    host.invoke(ROOT, "POST", "/pool-bindings", body, 201);
    host.invoke(
        ROOT,
        "POST",
        "/pool-bindings/workers/remove",
        Value::Null,
        200,
    );
}

#[test]
fn project_administrator_can_disable_an_individual_principal() {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant("reader", "root-task", CHILD, "/task/", &["read"]),
        201,
    );
    host.invoke(CHILD, "GET", "/nodes/legacy", Value::Null, 200);
    host.invoke(
        ROOT,
        "POST",
        &format!("/principals/{CHILD}/disable"),
        Value::Null,
        200,
    );
    host.invoke(CHILD, "GET", "/nodes/legacy", Value::Null, 403);
}

fn oidc_workers(issuer: &str, audience: &str, value: &str) -> tixology_domain::PoolEvidence {
    tixology_domain::PoolEvidence::Oidc {
        issuer: issuer.into(),
        audience: audience.into(),
        groups: [("groups".into(), vec![value.into()])].into(),
    }
}

fn add_oidc_workers(host: &mut Host) {
    host.invoke(
        ROOT,
        "POST",
        "/pool-bindings",
        json!({
            "id": "oidc-workers",
            "pool": "workers",
            "membership": {"kind":"oidc", "issuer":"https://issuer.example",
                           "audience":"api", "claim":"groups", "value":"alpha-workers"}
        }),
        201,
    );
}

fn grant_pool_read(host: &mut Host, id: &str, tree: &str) {
    let mut body = grant(
        id,
        &format!("root-{tree}"),
        "pool:workers",
        &format!("/{tree}/"),
        &["read"],
    );
    body["delegable"] = json!(false);
    host.invoke(ROOT, "POST", "/grants", body, 201);
}

#[test]
fn pool_baseline_and_individual_lease_authority_are_independent() {
    let mut host = Host::new();
    host.bootstrap();
    add_oidc_workers(&mut host);
    let w17 = format!("jwt:{CHILD}");
    let w18 = format!("jwt:{GRANDCHILD}");
    let evidence = oidc_workers("https://issuer.example", "api", "alpha-workers");

    host.invoke(
        ROOT,
        "POST",
        "/nodes",
        json!({"id":"spec","path":"/spec/spec/","title":"Specification"}),
        201,
    );
    host.invoke(
        ROOT,
        "POST",
        "/nodes",
        json!({"id":"sibling","path":"/task/sibling/","title":"Sibling"}),
        201,
    );
    grant_pool_read(&mut host, "pool-spec", "spec");
    grant_pool_read(&mut host, "pool-task", "task");

    for principal in [&w17, &w18] {
        host.invoke_with_evidence(
            principal,
            "GET",
            "/nodes/spec",
            Value::Null,
            200,
            Some(&evidence),
        );
    }
    host.invoke_with_evidence(
        &w17,
        "POST",
        "/tasks/legacy/claim",
        json!({"lease_seconds":30}),
        403,
        Some(&evidence),
    );
    host.invoke_with_evidence(
        &w17,
        "POST",
        "/grants",
        grant("no-delegate", "pool-spec", CHILD, "/spec/spec/", &["read"]),
        403,
        Some(&evidence),
    );

    for (id, worker, path) in [
        ("w17", &w17, "/task/legacy/"),
        ("w18", &w18, "/task/sibling/"),
    ] {
        host.invoke(
            ROOT,
            "POST",
            "/grants",
            grant(id, "root-task", worker, path, &["read", "claim", "write"]),
            201,
        );
    }
    host.invoke(
        &w17,
        "POST",
        "/grants",
        grant("dependent", "w17", GRANDCHILD, "/task/legacy/", &["read"]),
        201,
    );
    let first = host.invoke_with_evidence(
        &w17,
        "POST",
        "/tasks/legacy/claim",
        json!({"lease_seconds":30}),
        200,
        Some(&evidence),
    );
    let second = host.invoke_with_evidence(
        &w18,
        "POST",
        "/tasks/sibling/claim",
        json!({"lease_seconds":30}),
        200,
        Some(&evidence),
    );
    host.invoke_with_evidence(
        &w18,
        "POST",
        "/tasks/legacy/heartbeat",
        json!({"lease_seconds":30, "token":first["token"]}),
        403,
        Some(&evidence),
    );

    let rotated_evidence = oidc_workers("https://issuer.example", "api", "alpha-workers");
    host.invoke_with_evidence(
        &w17,
        "POST",
        "/tasks/legacy/heartbeat",
        json!({"lease_seconds":30, "token":first["token"]}),
        200,
        Some(&rotated_evidence),
    );
    host.now += 1;
    host.invoke_with_evidence(
        &w17,
        "GET",
        "/nodes/spec",
        Value::Null,
        200,
        Some(&evidence),
    );
    let audit = Sql(&host.conn, None).query(
        "SELECT actor, grant_id, binding_id, mechanism, at FROM pool_audit WHERE action = 'read' AND actor = ?1 AND grant_id = 'pool-spec'",
        &[json!(w17)],
    ).unwrap();
    assert_eq!(
        audit,
        vec![
            json!({"actor": w17, "grant_id":"pool-spec", "binding_id":"oidc-workers", "mechanism":"oidc", "at":11})
        ]
    );

    host.invoke(ROOT, "POST", "/grants/pool-spec/revoke", Value::Null, 200);
    for principal in [&w17, &w18] {
        host.invoke_with_evidence(
            principal,
            "GET",
            "/nodes/spec",
            Value::Null,
            404,
            Some(&evidence),
        );
    }
    host.invoke_with_evidence(
        &w17,
        "GET",
        "/nodes/legacy",
        Value::Null,
        200,
        Some(&evidence),
    );
    host.invoke(GRANDCHILD, "GET", "/nodes/legacy", Value::Null, 200);
    host.invoke(
        ROOT,
        "POST",
        &format!("/principals/{w17}/disable"),
        Value::Null,
        200,
    );
    host.invoke_with_evidence(
        &w17,
        "GET",
        "/nodes/sibling",
        Value::Null,
        403,
        Some(&rotated_evidence),
    );
    host.invoke_with_evidence(
        &w17,
        "POST",
        "/tasks/legacy/heartbeat",
        json!({"lease_seconds":30, "token":first["token"]}),
        403,
        Some(&rotated_evidence),
    );
    host.invoke(GRANDCHILD, "GET", "/nodes/legacy", Value::Null, 404);
    host.invoke(
        ROOT,
        "POST",
        "/tasks/legacy/claim",
        json!({"lease_seconds":30}),
        200,
    );
    host.invoke_with_evidence(
        &w18,
        "POST",
        "/tasks/sibling/heartbeat",
        json!({"lease_seconds":30, "token":second["token"]}),
        200,
        Some(&evidence),
    );
}

#[test]
fn pool_watches_revalidate_after_binding_removal() {
    use tixology_domain::{
        WatchFilter, authorize_federated_watch, authorize_federated_watch_event, drain_watch_events,
    };
    let mut host = Host::new();
    host.bootstrap();
    add_oidc_workers(&mut host);
    grant_pool_read(&mut host, "pool-task", "task");
    let principal = format!("jwt:{CHILD}");
    let evidence = oidc_workers("https://issuer.example", "api", "alpha-workers");
    let filter = WatchFilter::parse("/watch?task=legacy&status=claimed").unwrap();
    let db = Sql(&host.conn, None);
    authorize_federated_watch(&db, &principal, &filter, host.now, Some(&evidence)).unwrap();
    drain_watch_events(&db).unwrap();
    host.invoke(
        ROOT,
        "POST",
        "/pool-bindings/oidc-workers/remove",
        Value::Null,
        200,
    );
    let db = Sql(&host.conn, None);
    let events = drain_watch_events(&db).unwrap();
    let event = events
        .iter()
        .find(|event| filter.matches(event))
        .expect("authority should wake the live subscription");
    assert_eq!(
        authorize_federated_watch_event(&db, &principal, &filter, event, host.now, Some(&evidence))
            .unwrap_err()
            .status,
        403
    );
}

#[test]
fn pool_membership_is_exact_bounded_and_project_local() {
    let mut alpha = Host::new();
    alpha.bootstrap();
    add_oidc_workers(&mut alpha);
    grant_pool_read(&mut alpha, "pool-task", "task");
    let principal = format!("jwt:{CHILD}");
    let matched = oidc_workers("https://issuer.example", "api", "alpha-workers");
    let profile = Cell::new((0, 0));
    let watch = tixology_domain::WatchFilter::parse("/watch?task=legacy").unwrap();
    let authorize = || {
        tixology_domain::authorize_federated_watch(
            &Sql(&alpha.conn, Some(&profile)),
            &principal,
            &watch,
            alpha.now,
            Some(&matched),
        )
        .unwrap();
        profile.replace((0, 0))
    };
    let baseline = authorize();
    alpha.conn.execute_batch(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 10000)
         INSERT INTO pool_bindings(id,recipient,kind,issuer,audience,claim,value)
         SELECT 'noise-'||i,'pool:noise','oidc','https://issuer.example','api','groups','noise-'||i FROM n",
    ).unwrap();
    let loaded = authorize();
    eprintln!(
        "pool watch lookup for 1 exact group with 0/10000 unrelated bindings: {baseline:?}/{loaded:?} (SQL statements, SQLite VM steps)"
    );
    assert_eq!(loaded.0, baseline.0);
    assert!(loaded.1 <= baseline.1 + 20);
    grant_pool_read(&mut alpha, "pool-spec", "spec");
    alpha.invoke(
        ROOT,
        "POST",
        "/nodes",
        json!({"id":"spec","path":"/spec/spec/","title":"Specification"}),
        201,
    );
    let search = alpha.invoke_with_evidence(
        &principal,
        "POST",
        "/search",
        json!({"query":"Specification"}),
        200,
        Some(&matched),
    );
    assert_eq!(search[0]["id"], "spec");
    for evidence in [
        oidc_workers("https://other.example", "api", "alpha-workers"),
        oidc_workers("https://issuer.example", "other", "alpha-workers"),
        oidc_workers("https://issuer.example", "api", "alpha-workers-sibling"),
        tixology_domain::PoolEvidence::Oidc {
            issuer: "https://issuer.example".into(),
            audience: "api".into(),
            groups: [("groups".into(), vec!["alpha-workers".into(); 257])].into(),
        },
    ] {
        alpha.invoke_with_evidence(
            &principal,
            "GET",
            "/nodes/legacy",
            Value::Null,
            404,
            Some(&evidence),
        );
    }
    alpha.invoke(&principal, "GET", "/nodes/legacy", Value::Null, 404);
    alpha.conn.execute_batch(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 64)
         INSERT INTO pool_bindings(id,recipient,kind,issuer,audience,claim,value)
         SELECT 'match-'||i,'pool:workers','oidc','https://issuer.example','api','groups','alpha-workers' FROM n",
    ).unwrap();
    alpha.invoke_with_evidence(
        &principal,
        "GET",
        "/nodes/legacy",
        Value::Null,
        404,
        Some(&matched),
    );
    alpha.invoke(
        ROOT,
        "POST",
        "/grants",
        grant(
            "direct",
            "root-task",
            &principal,
            "/task/legacy/",
            &["read"],
        ),
        201,
    );
    alpha.invoke_with_evidence(
        &principal,
        "GET",
        "/nodes/legacy",
        Value::Null,
        200,
        Some(&matched),
    );
    let mut beta = Host::new();
    beta.bootstrap();
    grant_pool_read(&mut beta, "pool-task", "task");
    beta.invoke_with_evidence(
        &principal,
        "GET",
        "/nodes/legacy",
        Value::Null,
        404,
        Some(&matched),
    );
}

#[test]
fn exact_spiffe_binding_supplies_read_for_a_directly_claimable_task() {
    use tixology_domain::PoolEvidence;
    let mut host = Host::new();
    host.bootstrap();
    let principal = format!("spiffe:{CHILD}");
    let evidence = PoolEvidence::Spiffe {
        id: "spiffe://example.org/agent/w17".into(),
    };
    host.invoke(
        ROOT,
        "POST",
        "/pool-bindings",
        json!({
            "id": "spiffe-w17",
            "pool": "workers",
            "membership": {"kind": "spiffe", "id": "spiffe://example.org/agent/w17"}
        }),
        201,
    );
    grant_pool_read(&mut host, "pool-task", "task");
    host.invoke_with_evidence(
        &principal,
        "GET",
        "/nodes/legacy",
        Value::Null,
        200,
        Some(&evidence),
    );
    host.invoke_with_evidence(
        &principal,
        "GET",
        "/nodes/legacy",
        Value::Null,
        404,
        Some(&PoolEvidence::Spiffe {
            id: "spiffe://example.org/agent/w170".into(),
        }),
    );
    host.invoke_with_evidence(
        &principal,
        "GET",
        "/nodes/legacy",
        Value::Null,
        404,
        Some(&PoolEvidence::Spiffe {
            id: "spiffe://other.example/agent/w17".into(),
        }),
    );
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant(
            "claim-only",
            "root-task",
            &principal,
            "/task/legacy/",
            &["claim"],
        ),
        201,
    );
    let lease = host.invoke_with_evidence(
        &principal,
        "POST",
        "/tasks/claim-next",
        json!({"lease_seconds":30}),
        200,
        Some(&evidence),
    );
    assert_eq!(lease["task"]["id"], "legacy");
    host.invoke_with_evidence(
        &principal,
        "POST",
        "/tasks/legacy/heartbeat",
        json!({"lease_seconds":30,"token":lease["token"]}),
        200,
        Some(&evidence),
    );
}

#[test]
fn successful_agent_mutations_record_the_selected_grant() {
    let mut host = Host::new();
    host.bootstrap();
    let agent = format!("jwt:{CHILD}");
    let scopes = &["read", "claim", "write"];
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant("agent-grant", "root-task", &agent, "/task/", scopes),
        201,
    );
    let evidence = oidc_workers("https://issuer.example", "api", "workers");
    host.invoke_with_credential(
        &agent,
        "POST",
        "/grants",
        grant(
            "child-grant",
            "agent-grant",
            GRANDCHILD,
            "/task/legacy/",
            &["read"],
        ),
        201,
        Some(&evidence),
        Some("oidc_dpop"),
    );
    host.invoke_with_credential(
        &agent,
        "POST",
        "/nodes",
        json!({"id":"mine","path":"/task/mine/","title":"Mine"}),
        201,
        Some(&evidence),
        Some("oidc_dpop"),
    );
    host.invoke_with_credential(
        &agent,
        "POST",
        "/tasks/mine/claim",
        json!({"lease_seconds":30}),
        200,
        Some(&evidence),
        Some("oidc_dpop"),
    );
    host.invoke_with_credential(
        &agent,
        "POST",
        "/nodes",
        json!({"id":"mine","path":"/task/mine/","title":"Duplicate"}),
        409,
        Some(&evidence),
        Some("oidc_dpop"),
    );
    let audit = Sql(&host.conn, None).query(
        "SELECT action, target, grant_id, mechanism FROM pool_audit WHERE actor = ?1 ORDER BY sequence",
        &[json!(agent)],
    ).unwrap();
    assert_eq!(
        audit,
        vec![
            json!({"action":"delegate","target":"child-grant","grant_id":"agent-grant","mechanism":"oidc_dpop"}),
            json!({"action":"write","target":"/task/mine/","grant_id":"agent-grant","mechanism":"oidc_dpop"}),
            json!({"action":"claim","target":"/task/mine/","grant_id":"agent-grant","mechanism":"oidc_dpop"}),
        ]
    );
}

#[test]
fn legacy_writes_preserve_storage_without_suppressing_pool_management_audit() {
    let mut host = Host::new();
    host.bootstrap();
    for i in 1..=32 {
        host.invoke_with_credential(ROOT, "POST", "/nodes",
            json!({"id":format!("legacy-{i}"), "path":format!("/task/legacy-{i}/"), "title":"Legacy"}),
            201, None, Some("nostr"));
    }
    let jwt = format!("jwt:{CHILD}");
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant("static-writer", "root-task", &jwt, "/task/", &["write"]),
        201,
    );
    host.invoke_with_credential(
        &jwt,
        "POST",
        "/nodes",
        json!({"id":"static","path":"/task/static/","title":"Legacy static JWT"}),
        201,
        None,
        Some("jwt_dpop"),
    );
    add_oidc_workers(&mut host);
    let audit = Sql(&host.conn, None)
        .query(
            "SELECT action, mechanism FROM pool_audit ORDER BY sequence",
            &[],
        )
        .unwrap();
    assert_eq!(audit, vec![json!({"action":"bind","mechanism":"nostr"})]);
}

#[test]
fn one_federated_mutation_records_each_grant_check_once() {
    let mut host = Host::new();
    host.bootstrap();
    let agent = format!("jwt:{CHILD}");
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant(
            "agent-grant",
            "root-task",
            &agent,
            "/task/",
            &["read", "claim", "write"],
        ),
        201,
    );
    host.invoke(
        ROOT,
        "POST",
        "/tasks/legacy/reassign",
        json!({"assignee":GRANDCHILD}),
        200,
    );
    host.invoke_with_credential(
        &agent,
        "POST",
        "/tasks/legacy/force",
        json!({"lease_seconds":30}),
        200,
        None,
        Some("oidc_dpop"),
    );
    let audit = Sql(&host.conn, None).query(
        "SELECT action, target, grant_id, mechanism FROM pool_audit WHERE actor = ?1 ORDER BY sequence",
        &[json!(agent)],
    ).unwrap();
    assert_eq!(
        audit,
        vec![
            json!({"action":"write","target":"/task/legacy/","grant_id":"agent-grant","mechanism":"oidc_dpop"}),
            json!({"action":"write","target":"/task/","grant_id":"agent-grant","mechanism":"oidc_dpop"}),
            json!({"action":"claim","target":"/task/legacy/","grant_id":"agent-grant","mechanism":"oidc_dpop"}),
        ]
    );
    host.invoke_with_credential(
        &agent,
        "POST",
        "/tasks/legacy/force",
        json!({"lease_seconds":30}),
        200,
        None,
        Some("oidc_dpop"),
    );
    let repeated = Sql(&host.conn, None)
        .query(
            "SELECT count(*) AS count FROM pool_audit WHERE actor = ?1 AND action = 'claim'
         AND target = '/task/legacy/' AND grant_id = 'agent-grant'",
            &[json!(agent)],
        )
        .unwrap();
    assert_eq!(repeated, vec![json!({"count":2})]);
}

#[path = "authority/phase_acceptance.rs"]
mod phase_acceptance;

#[path = "authority/managed_stream.rs"]
mod managed_stream;
#[path = "authority/rdf_linked_intake.rs"]
mod rdf_linked_intake;
#[path = "authority/rdf_neighborhood.rs"]
mod rdf_neighborhood;
#[path = "authority/rdf_search.rs"]
mod rdf_search;
#[path = "authority/rdf_stage.rs"]
mod rdf_stage;

#[path = "authority/knowledge_policy.rs"]
mod knowledge_policy;

#[test]
fn ticket_list_and_search_scope_before_count_and_page() {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant("list-child", "root-task", CHILD, "/task/public/", &["read"]),
        201,
    );
    host.conn.execute_batch(r#"
        INSERT INTO nodes (id, path, title, priority, document, accepted_at, task_open) VALUES
            ('a-done','/task/public/a/','Quartz complete',1,'{"issue_type":"bug","files":["src/lib.rs"],"discovery":"incident"}',1000000,0),
            ('b-open','/task/public/b/','Quartz open',1,'{"issue_type":"bug","files":["src/lib.rs"],"discovery":["incident"]}',1000000,1),
            ('c-lease','/task/public/c/','Quartz leased',1,'{"issue_type":"bug","files":["src/lib.rs"],"discovery":"incident"}',1000000,1),
            ('d-blocked','/task/public/d/','Quartz blocked',1,'{"issue_type":"bug","files":["src/lib.rs"],"discovery":"incident"}',1000000,1),
            ('e-future','/task/public/e/','Quartz future schema',1,'{"ticket_schema_version":2,"issue_type":"bug","files":["src/lib.rs"],"discovery":"incident"}',1000000,1),
            ('hidden','/task/publicity/a/','Quartz hidden',1,'{"issue_type":"bug","files":["src/lib.rs"],"discovery":"incident"}',1000000,1);
        INSERT INTO task_state (task_id, completed_at) VALUES ('a-done', 2);
        INSERT INTO task_leases (task_id, owner, token, expires_at, claimed_at) VALUES ('c-lease','owner','tixtest',30,5);
        INSERT INTO edges (from_id, to_id, kind) VALUES ('d-blocked','b-open','depends_on');
    "#).unwrap();

    let query = json!({"type":"bug","file":"src/lib.rs","discovery":"incident",
                       "older_than_seconds":5,"priority":1,"text":"quartz","limit":1});
    let first = host.invoke(CHILD, "POST", "/tasks/list", query.clone(), 200);
    assert_eq!(first["total"], 3);
    assert_eq!(first["items"][0]["id"], "b-open");
    let mut next = query.clone();
    next["cursor"] = first["next_cursor"].clone();
    let second = host.invoke(CHILD, "POST", "/tasks/list", next.clone(), 200);
    assert_eq!(second["items"][0]["id"], "c-lease");
    assert_eq!(second["items"][0]["status"], "claimed");
    assert_eq!(second["total"], 3);
    host.invoke(ROOT, "POST", "/tasks/list", next.clone(), 400);
    next["file"] = json!("different.rs");
    host.invoke(CHILD, "POST", "/tasks/list", next, 400);

    let blocked = host.invoke(
        CHILD,
        "POST",
        "/tasks/list",
        json!({"status":"blocked","blocker":"b-open","text":"quartz"}),
        200,
    );
    assert_eq!(blocked["total"], 1);
    assert_eq!(blocked["items"][0]["id"], "d-blocked");

    for (mode, count, id) in [
        (None, 4, "b-open"),
        (Some("all"), 5, "a-done"),
        (Some("completed"), 1, "a-done"),
    ] {
        let mut list = json!({"text":"quartz","limit":1});
        let mut search = json!({"query":"quartz","mode":"unified","limit":1});
        if let Some(mode) = mode {
            list["completion"] = json!(mode);
            search["completion"] = json!(mode);
        }
        let listed = host.invoke(CHILD, "POST", "/tasks/list", list, 200);
        let searched = host.invoke(CHILD, "POST", "/search", search, 200);
        assert_eq!(listed["total"], count);
        assert_eq!(searched["total"], count);
        assert_eq!(listed["items"][0]["id"], id);
        assert_eq!(searched["hits"][0]["id"], id);
    }
}

#[test]
fn unfinished_list_skips_completed_and_inaccessible_path_ranges() {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant("list-scope", "root-task", CHILD, "/task/public/", &["read"]),
        201,
    );
    host.conn.execute(
        "INSERT INTO nodes (id, path, title) VALUES ('target','/task/public/target/','List target')",
        [],
    ).unwrap();
    let counter = Cell::new((0, 0));
    let request = Request {
        method: "POST".into(),
        route: "/tasks/list".into(),
        body: br#"{"limit":100}"#.to_vec(),
        principal: CHILD.into(),
        operator: OP.into(),
        now: 10,
        valid_until: 20,
        event_id: String::new(),
    };
    let measure = || {
        counter.set((0, 0));
        let response = dispatch(&Sql(&host.conn, Some(&counter)), &request).unwrap();
        assert_eq!(response.body["total"], 1);
        assert_eq!(response.body["items"][0]["id"], "target");
        counter.get()
    };
    let before = measure();
    host.conn
        .execute_batch(
            "
        WITH RECURSIVE seq(i) AS (VALUES (1) UNION ALL SELECT i + 1 FROM seq WHERE i < 2048)
        INSERT INTO nodes (id, path, title, task_open)
        SELECT 'closed-' || i, '/task/public/padding/' || i || '/', 'Completed', 0 FROM seq
        UNION ALL
        SELECT 'hidden-' || i, '/task/publicity/padding/' || i || '/', 'Inaccessible', 1 FROM seq;
    ",
        )
        .unwrap();
    let after = measure();
    eprintln!(
        "list limit=100, 1 match, +2048 completed and +2048 hidden: {before:?} -> {after:?} (queries, VM steps)"
    );
    assert_eq!(before.0, after.0);
    assert!(after.1 <= before.1 + 32);
}

#[test]
fn unified_search_omits_completed_ticket_comments_and_exclusive_history() {
    let mut host = Host::new();
    host.bootstrap();
    for (id, path) in [
        ("closed", "/task/public/closed/"),
        ("working", "/task/public/working/"),
    ] {
        host.invoke(
            ROOT,
            "POST",
            "/nodes",
            json!({"id":id,"path":path,"title":"Daylight fixture"}),
            201,
        );
        host.invoke(
            ROOT,
            "POST",
            &format!("/tasks/{id}/comment"),
            json!({"comment":"Daylight comment"}),
            200,
        );
    }
    for (id, affected) in [
        ("closed-history", vec!["closed"]),
        ("joint-history", vec!["closed", "working"]),
    ] {
        host.invoke(
            ROOT,
            "POST",
            "/history",
            json!({
                "id":id, "path":format!("/history/public/{id}/"), "title":"Daylight history",
                "kind":"adr","commit":"a".repeat(40),"affected":affected,
            }),
            201,
        );
    }
    let lease = host.invoke(
        ROOT,
        "POST",
        "/tasks/closed/claim",
        json!({"lease_seconds":120}),
        200,
    );
    host.invoke(
        ROOT,
        "POST",
        "/tasks/closed/complete",
        json!({"token":lease["token"]}),
        200,
    );
    let route = "/search";
    let query = json!({"mode":"unified","query":"daylight","limit":2});
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant(
            "history-reader",
            "root-history",
            CHILD,
            "/history/public/",
            &["read"],
        ),
        201,
    );
    let independent_history = host.invoke(CHILD, "POST", route, query.clone(), 200);
    assert_eq!(independent_history["total"], 2);
    assert_eq!(independent_history["hits"][0]["id"], "closed-history");
    let first = host.invoke(ROOT, "POST", route, query.clone(), 200);
    assert_eq!(first["total"], 3);
    assert_eq!(first["next_offset"], 2);
    assert_eq!(first["hits"][0]["id"], "joint-history");
    assert_eq!(first["hits"][1]["id"], "working");
    let last = host.invoke(
        ROOT,
        "POST",
        route,
        json!({"offset":2, "limit":2,
        "mode":"unified","query":"daylight"}),
        200,
    );
    assert_eq!(last["total"], 3);
    assert_eq!(last["next_offset"], Value::Null);
    assert_eq!(last["hits"][0]["ticket_id"], "working");

    let audit = host.invoke(
        ROOT,
        "POST",
        route,
        json!({"mode":"unified","query":"daylight","completion":"all"}),
        200,
    );
    assert_eq!(audit["total"], 6);
    assert!(
        audit["hits"]
            .as_array()
            .unwrap()
            .iter()
            .any(|hit| hit["id"] == "closed-history")
    );
    assert!(
        audit["hits"]
            .as_array()
            .unwrap()
            .iter()
            .any(|hit| hit["ticket_id"] == "closed")
    );
    let completed = host.invoke(
        ROOT,
        "POST",
        route,
        json!({"mode":"unified","query":"daylight","completion":"completed"}),
        200,
    );
    assert_eq!(completed["total"], 1);
    assert_eq!(completed["hits"][0]["id"], "closed");
}

#[test]
fn dispatch_explanation_keeps_policy_blocker_after_exact_deferral_expiry() {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/rules/dispatch/promote",
        json!({
            "expected_revision":0, "selector":{"ticket":"target"},
            "lifecycle":{"required_skills":["build"]}
        }),
        201,
    );
    host.invoke(
        ROOT,
        "POST",
        "/nodes",
        json!({
            "id":"target","path":"/task/target/","title":"Target"
        }),
        201,
    );
    host.invoke(ROOT, "POST", "/tasks/target/defer", json!({
        "until":15,"reason":"Wait for maintenance","operation_key":"target-defer","expected_sequence":0
    }),200);
    let why = "/tasks/target/why";
    let before = host.invoke(ROOT, "GET", why, Value::Null, 200);
    assert_eq!(before["eligible"], false);
    let codes = |reply: Value| {
        reply["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|blocker| blocker["code"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(codes(before), ["deferred", "lifecycle_policy"]);
    host.now = 15;
    assert_eq!(
        codes(host.invoke(ROOT, "GET", why, Value::Null, 200)),
        ["lifecycle_policy"]
    );
    assert!(
        !host
            .invoke(ROOT, "GET", "/tasks/ready", Value::Null, 200)
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["id"] == "target")
    );
    host.invoke(
        ROOT,
        "POST",
        "/tasks/target/claim",
        json!({"lease_seconds":60}),
        409,
    );
}

fn protected_claim_fixture() -> (Host, Value) {
    let mut host = Host::new();
    host.bootstrap();
    host.conn
        .execute(
            "UPDATE grants SET expires_at = 15 WHERE id = 'root-spec'",
            [],
        )
        .unwrap();
    for (id, actor) in [("claim-worker", CHILD), ("claim-session", GRANDCHILD)] {
        host.invoke(
            ROOT,
            "POST",
            "/grants",
            grant(
                id,
                "root-task",
                actor,
                "/task/",
                &["read", "write", "claim"],
            ),
            201,
        );
    }
    let document = json!({"execution_requirements":{"project.renderer":"metal"}});
    host.invoke(
        ROOT,
        "PUT",
        "/eligibility-policy",
        json!({"version":1,"expected_revision":0,"fields":{"project.renderer":{
            "type":"label","matching":"any","mode":"mandatory","allowed_values":["metal"]
        }}}),
        200,
    );
    host.invoke(
        ROOT,
        "POST",
        "/nodes",
        json!({"id":"protected","path":"/task/protected/","title":"Protected fixture","document":document}),
        201,
    );
    host.invoke_with_credential(
        ROOT,
        "PUT",
        &format!("/eligibility-policy/sessions/{GRANDCHILD}"),
        json!({"worker":CHILD,"branch":"/task/","policy_revision":1,
               "capabilities":{"project.renderer":"metal"},"ttl_seconds":45}),
        200,
        None,
        Some("nostr"),
    );
    (host, document)
}

#[test]
fn protected_claim_expires_with_issuer_root_and_actions_require_session_signing() {
    let (mut host, _) = protected_claim_fixture();
    let claim = host.invoke_with_credential(
        GRANDCHILD,
        "POST",
        "/tasks/protected/claim",
        json!({"lease_seconds":60}),
        200,
        None,
        Some("nostr"),
    );
    assert_eq!(claim["expires_at"], 15);
    let action = json!({"project":"alpha","task":"protected","generation":claim["generation"],
        "run_id":"0000000027107aac8ccddeeff0123456",
        "worktree_id":"335e563d22634e43ac41813ef7ef8a72","host":"codex"
    });
    let refused = host.invoke_with_credential(
        GRANDCHILD,
        "POST",
        "/tasks/protected/actions/runs",
        action.clone(),
        409,
        None,
        Some("jwt_bearer"),
    );
    assert_eq!(refused["code"], "action_stale_claim");
    host.invoke_with_credential(
        GRANDCHILD,
        "POST",
        "/tasks/protected/actions/runs",
        action,
        200,
        None,
        Some("nostr"),
    );
    host.now = 14;
    let heartbeat = json!({"token":claim["token"],"lease_seconds":60});
    let renewed = host.invoke_with_credential(
        GRANDCHILD,
        "POST",
        "/tasks/protected/heartbeat",
        heartbeat.clone(),
        200,
        None,
        Some("nostr"),
    );
    assert_eq!(renewed["expires_at"], 15);
    host.now = 15;
    host.invoke_with_credential(
        GRANDCHILD,
        "POST",
        "/tasks/protected/heartbeat",
        heartbeat,
        409,
        None,
        Some("nostr"),
    );
    host.invoke_with_credential(
        GRANDCHILD,
        "POST",
        "/tasks/protected/claim",
        json!({"lease_seconds":60}),
        409,
        None,
        Some("nostr"),
    );
}

#[test]
fn protected_claim_policy_refuses_edits_during_retained_or_legacy_review() {
    let (mut host, document) = protected_claim_fixture();
    for id in ["legacy-review", "detached-review"] {
        host.invoke(
            ROOT,
            "POST",
            "/nodes",
            json!({"id": id, "path":format!("/task/{id}/"), "title":"Ordinary fixture"}),
            201,
        );
        let lease = host.invoke(
            CHILD,
            "POST",
            &format!("/tasks/{id}/claim"),
            json!({"lease_seconds":60}),
            200,
        );
        let claim = lease["claim_id"].as_str().unwrap();
        let generation = lease["generation"].as_str().unwrap();
        let revision = lease["revision"].as_i64().unwrap();
        if id == "detached-review" {
            host.conn
                .execute(
                    "INSERT INTO task_detached_review
                    (task_id,path,operation_id,owner,claim_id,generation,revision,evidence,state)
                 VALUES (?1,'/task/detached-review/','fixture',?2,?3,?4,?5,'fixture','held')",
                    rusqlite::params![id, CHILD, claim, generation, revision],
                )
                .unwrap();
        } else {
            host.conn
                .execute(
                    "INSERT INTO task_turn_updates
                    (task_id,owner,claim_id,turn_id,request_digest,comment,state,recorded_at)
                 VALUES (?1,?2,?3,'fixture','fixture','fixture','in_progress',10)",
                    rusqlite::params![id, CHILD, claim],
                )
                .unwrap();
            host.conn.execute(
                "INSERT INTO task_claim_review_acquisitions
                    (task_id,owner,claim_id,turn_id,reviewer,operation_id,review_generation,lease_seconds,
                     acquired_at,expires_at)
                 VALUES (?1,?2,?3,'fixture',?4,'fixture','fixture',20,10,30)",
                rusqlite::params![id, CHILD, claim, ROOT],
            ).unwrap();
        }
        let denied = host.invoke(
            CHILD,
            "PUT",
            &format!("/nodes/{id}"),
            json!({"revision":revision, "lease_token":lease["token"], "document":document}),
            409,
        );
        assert_eq!(
            denied["error"],
            "workflow does not support protected claim eligibility"
        );
    }
}

#[path = "authority/managed_commands.rs"]
mod managed_commands;

#[path = "authority/managed_status.rs"]
mod managed_status;

#[path = "authority/planning_maturity.rs"]
mod planning_maturity;

#[test]
fn passkey_challenges_are_bound_to_exact_account_origin_and_ceremony() {
    use tixology_domain::{PASSKEY_MIGRATION, PasskeyRequest, dispatch_passkey};
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(PASSKEY_MIGRATION).unwrap();
    let db = Sql(&conn, None);
    let mut req = PasskeyRequest {
        method: "POST".into(),
        route: "/register/begin".into(),
        body: serde_json::to_vec(&json!({"account": ROOT})).unwrap(),
        origin: "https://tix.test".into(),
        now: 100,
        signed_account: None,
        session_authorization: None,
        session: None,
        client: None,
    };
    let response = dispatch_passkey(&db, &req, |_| Ok(())).ok().unwrap();
    let challenge = response.body["challenge"].clone();
    assert_eq!(
        response.body["public_key"]["authenticatorSelection"]["userVerification"],
        "required"
    );
    req.route = "/register/finish".into();
    req.body =
        serde_json::to_vec(&json!({"account":ROOT,"challenge":challenge,"credential":{}})).unwrap();
    assert_eq!(
        dispatch_passkey(&db, &req, |_| Ok(()))
            .err()
            .unwrap()
            .status,
        403
    );
    req.signed_account = Some(ROOT.into());
    req.origin = "https://other.test".into();
    assert_eq!(
        dispatch_passkey(&db, &req, |_| Ok(()))
            .err()
            .unwrap()
            .status,
        403
    );
    req.origin = "https://tix.test".into();
    req.route = "/login/finish".into();
    assert_eq!(
        dispatch_passkey(&db, &req, |_| Ok(()))
            .err()
            .unwrap()
            .status,
        403
    );
    req.route = "/register/finish".into();
    req.now = 400;
    assert_eq!(
        dispatch_passkey(&db, &req, |_| Ok(()))
            .err()
            .unwrap()
            .status,
        403
    );
}

#[test]
fn passkey_nostr_proof_binds_the_exact_registration_body_and_route() {
    use tixology_domain::PasskeyRequest;
    let key = format!("{:064x}", 2);
    let account = tixology_identity::public_key(&key).unwrap();
    let mut request = PasskeyRequest {
        method: "POST".into(),
        route: "/register/finish".into(),
        body: serde_json::to_vec(&json!({"account":account,"challenge":"fixture","credential":{}}))
            .unwrap(),
        origin: "https://tix.test".into(),
        now: 100,
        signed_account: None,
        session_authorization: None,
        session: None,
        client: None,
    };
    let proof = tixology_identity::sign(
        &key,
        "https://tix.test/v1/passkeys/register/finish",
        "POST",
        &request.body,
        request.now,
        "passkey-test",
    )
    .unwrap();
    request.verified_account(Some(&proof));
    assert_eq!(request.signed_account.as_deref(), Some(account.as_str()));
    request.body.push(b' ');
    request.verified_account(Some(&proof));
    assert!(request.signed_account.is_none());
    request.body.pop();
    request.origin = "https://other.test".into();
    request.verified_account(Some(&proof));
    assert!(request.signed_account.is_none());
}

#[test]
fn passkey_ceremony_capacity_reserves_login_and_limits_single_clients() {
    use tixology_domain::{PASSKEY_MIGRATION, PasskeyRequest, dispatch_passkey};
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(PASSKEY_MIGRATION).unwrap();
    let db = Sql(&conn, None);
    let req = |route: &str| PasskeyRequest {
        method: "POST".into(),
        route: route.into(),
        body: serde_json::to_vec(&json!({"account":ROOT})).unwrap(),
        origin: "https://tix.test".into(),
        now: 100,
        signed_account: None,
        session_authorization: None,
        session: None,
        client: None,
    };
    for _ in 0..32 {
        dispatch_passkey(&db, &req("/register/begin"), |_| Ok(()))
            .unwrap_or_else(|_| panic!("quota reached early"));
    }
    assert_eq!(
        dispatch_passkey(&db, &req("/register/begin"), |_| Ok(()))
            .err()
            .unwrap()
            .status,
        429
    );
    let mut another_client = req("/register/begin");
    another_client.client = Some("socket:192.0.2.20".into());
    assert!(dispatch_passkey(&db, &another_client, |_| Ok(())).is_ok());

    conn.execute_batch(
        "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<2048)
         INSERT INTO passkey_challenges SELECT printf('padding-%d',i), 'https://tix.test',
         printf('%064x',i), 'register', 200 FROM n",
    )
    .unwrap();
    another_client.client = Some("socket:192.0.2.21".into());
    assert_eq!(
        dispatch_passkey(&db, &another_client, |_| Ok(()))
            .err()
            .unwrap()
            .status,
        429
    );
    dispatch_passkey(&db, &req("/login/begin"), |_| Ok(()))
        .unwrap_or_else(|_| panic!("login capacity unavailable"));
}

#[test]
fn passkey_credential_limits_reject_growth_for_one_account_and_globally() {
    use tixology_domain::{PASSKEY_MIGRATION, PasskeyRequest, dispatch_passkey};
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(PASSKEY_MIGRATION).unwrap();
    let db = Sql(&conn, None);
    let origin = "https://tix.test";
    conn.execute_batch(
        "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<16383)
        INSERT INTO passkey_credentials SELECT printf('fixture-%d', i), 'https://tix.test',
        CASE WHEN i<=16 THEN printf('%064x', 8) WHEN i<=48 THEN printf('%064x', 9) ELSE printf('%064x', i+8) END,
        CASE WHEN i BETWEEN 17 AND 48 THEN '' ELSE '{}' END FROM n",
    )
    .unwrap();
    for account in [
        format!("{:064x}", 8),
        format!("{:064x}", 9),
        ROOT.to_owned(),
    ] {
        let mut req = PasskeyRequest {
            method: "POST".into(),
            route: "/register/begin".into(),
            body: serde_json::to_vec(&json!({"account":account})).unwrap(),
            origin: origin.into(),
            now: 100,
            signed_account: Some(account.clone()),
            session_authorization: None,
            session: None,
            client: None,
        };
        let started = dispatch_passkey(&db, &req, |_| Ok(())).ok().unwrap();
        req.route = "/register/finish".into();
        req.body = serde_json::to_vec(
            &json!({"account":account,"challenge":started.body["challenge"],"credential":{}}),
        )
        .unwrap();
        assert_eq!(
            dispatch_passkey(&db, &req, |_| Ok(()))
                .err()
                .unwrap()
                .status,
            429
        );
        if account == format!("{:064x}", 9) {
            conn.execute(
                "INSERT INTO passkey_credentials VALUES ('global-filler', ?1, ?2, '{}')",
                rusqlite::params![origin, CHILD],
            )
            .unwrap();
        }
    }
}

#[test]
fn passkey_revocation_removes_only_the_owned_credential_and_its_account_sessions() {
    use tixology_domain::{PASSKEY_MIGRATION, PasskeyRequest, dispatch_passkey};
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(PASSKEY_MIGRATION).unwrap();
    let origin = "https://tix.test";
    for (id, account) in [("YQ", ROOT), ("Yg", ROOT), ("Yw", CHILD)] {
        conn.execute(
            "INSERT INTO passkey_credentials VALUES (?1,?2,?3,'{}')",
            rusqlite::params![id, origin, account],
        )
        .unwrap();
    }
    for account in [ROOT, CHILD] {
        conn.execute(
            "INSERT INTO passkey_sessions VALUES (?1,?2,?1,200)",
            rusqlite::params![account, origin],
        )
        .unwrap();
    }
    let mut req = PasskeyRequest {
        method: "POST".into(),
        route: "/revoke".into(),
        body: serde_json::to_vec(&json!({"account":ROOT,"credential_id":"YQ"})).unwrap(),
        origin: origin.into(),
        now: 100,
        signed_account: Some(CHILD.into()),
        session_authorization: None,
        session: None,
        client: None,
    };
    assert_eq!(
        dispatch_passkey(&Sql(&conn, None), &req, |_| Ok(()))
            .err()
            .unwrap()
            .status,
        403
    );
    req.signed_account = Some(ROOT.into());
    assert!(dispatch_passkey(&Sql(&conn, None), &req, |_| Ok(())).is_ok());
    let check = |sql| conn.query_row(sql, [], |row| row.get::<_, i64>(0)).unwrap();
    assert_eq!(
        check("SELECT count(*) FROM passkey_credentials WHERE credential<>''"),
        2
    );
    assert_eq!(check("SELECT count(*) FROM passkey_sessions"), 1);
}
