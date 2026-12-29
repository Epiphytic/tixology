use rusqlite::{Connection, params_from_iter, types::ValueRef};
use serde_json::{Value, json};
use tixology_domain::{
    Db, MIGRATIONS, Request, dispatch_project, next_action_deadline, reap_action_evidence,
};

const OPERATOR: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const PROJECT: &str = "actions";
const NOW: i64 = 1_800_000_000;
const DAY: i64 = 86_400;
const REGISTER: &str = "/tasks/task/actions/runs";
const ACTIONS: &str = "/tasks/task/actions";
const PURGE: &str = "/tasks/task/actions/purge";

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

struct Host {
    conn: Connection,
    now: i64,
    nonce: u64,
}

impl Host {
    fn new() -> (Self, Value) {
        Self::with_migrations(MIGRATIONS)
    }

    fn with_migrations(migrations: &[&str]) -> (Self, Value) {
        let mut host = Self {
            conn: Connection::open_in_memory().unwrap(),
            now: NOW,
            nonce: 0,
        };
        host.conn
            .execute_batch("PRAGMA foreign_keys = ON;")
            .unwrap();
        for migration in migrations {
            host.conn.execute_batch(migration).unwrap();
        }
        host.call("POST", "/bootstrap", json!({"recipient":OPERATOR}), 201);
        host.call(
            "POST",
            "/nodes",
            json!({"id":"task","path":"/task/task/","title":"Fixture"}),
            201,
        );
        let lease = host.call(
            "POST",
            "/tasks/task/claim",
            json!({"lease_seconds":3600}),
            200,
        );
        let binding = json!({
            "project":PROJECT,"task":"task","run_id":format!("{:012x}7aac8ccddeeff0123456", NOW * 1000),
            "worktree_id":"335e563d22634e43ac41813ef7ef8a72","generation":lease["generation"],"host":"codex"
        });
        (host, binding)
    }

    fn call(&mut self, method: &str, route: &str, body: Value, status: u16) -> Value {
        self.raw(
            method,
            route,
            if body.is_null() {
                String::new()
            } else {
                body.to_string()
            },
            status,
        )
    }

    fn raw(&mut self, method: &str, route: &str, body: String, status: u16) -> Value {
        self.nonce += 1;
        let request = Request {
            method: method.into(),
            route: route.into(),
            principal: OPERATOR.into(),
            body: body.into_bytes(),
            event_id: format!("{:064x}", self.nonce),
            valid_until: self.now + 60,
            now: self.now,
            operator: OPERATOR.into(),
        };
        let transaction = self.conn.transaction().unwrap();
        let (actual, body) = match dispatch_project(
            &Sqlite(&transaction),
            &request,
            PROJECT,
            self.now * 1_000_000,
        ) {
            Ok(reply) => {
                transaction.commit().unwrap();
                (reply.status, reply.body)
            }
            Err(failure) => (failure.status, failure.body),
        };
        assert_eq!(actual, status, "{method} {route}: {body}");
        body
    }

    fn register(&mut self, binding: &Value) {
        self.call("POST", REGISTER, binding.clone(), 200);
    }

    fn append(&mut self, binding: &Value, events: Value, status: u16) -> Value {
        self.call(
            "POST",
            ACTIONS,
            json!({"run_id":binding["run_id"],"events":events}),
            status,
        )
    }
}

fn event(id: u64) -> Value {
    json!({"event_id":format!("{id:032x}"),"observed_at":NOW,"type":"run_start","version":1,"payload":{}})
}

#[test]
fn purge_removes_receipts_retires_run_and_requires_cursor_resync() {
    let (mut host, binding) = Host::new();
    host.register(&binding);
    let accepted = host.append(&binding, json!([event(1)]), 200);
    let cursor = accepted["receipts"][0]["cursor"].as_str().unwrap();
    host.call("POST", PURGE, json!({}), 200);
    host.append(&binding, json!([event(1)]), 410);
    host.call("POST", REGISTER, binding.clone(), 410);
    host.call(
        "GET",
        &format!("{ACTIONS}?after={cursor}"),
        Value::Null,
        410,
    );
    assert_eq!(
        host.call("GET", ACTIONS, Value::Null, 200)["actions"],
        json!([])
    );

    host.now += 91 * DAY;
    host.call("POST", REGISTER, binding, 410);
}

#[test]
fn canonical_duplicates_and_unknown_stored_payload_are_handled_safely() {
    let (mut host, binding) = Host::new();
    host.register(&binding);
    let run_id = binding["run_id"].as_str().unwrap();
    let first = host.raw("POST", ACTIONS, format!(
        r#"{{"run_id":"{run_id}","events":[{{"event_id":"1","type":"coverage_gap","version":1,"observed_at":{NOW},"payload":{{"reason":"overflow","count":4,"from":{NOW},"to":{NOW}}}}}]}}"#), 200);
    let duplicate = host.raw("POST", ACTIONS, format!(
        r#"{{"events":[{{"version":1,"payload":{{"to":{NOW},"from":{NOW},"count":4,"reason":"overflow"}},"observed_at":{NOW},"type":"coverage_gap","event_id":"1"}}],"run_id":"{run_id}"}}"#), 200);
    assert_eq!(duplicate, first);

    let malformed = format!(
        r#"{{"run_id":"{run_id}","events":[{{"event_id":"2","type":"coverage_gap","version":1,"observed_at":{NOW},"payload":{{"reason":"overflow","count":4,"count":5,"from":{NOW},"to":{NOW}}}}}]}}"#
    );
    host.raw("POST", ACTIONS, malformed, 400);

    host.conn
        .execute(
            "UPDATE task_actions SET version=99, payload='invalid JSON; private contents'",
            [],
        )
        .unwrap();
    let page = host.call("GET", ACTIONS, Value::Null, 200);
    assert_eq!(page["actions"][0]["version"], 99);
    assert_eq!(page["actions"][0]["unknown"], true);
    assert!(page["actions"][0].get("payload").is_none());
}

#[test]
fn expired_evidence_is_hidden_and_cannot_reenter_by_retry() {
    let (mut host, binding) = Host::new();
    host.register(&binding);
    let accepted = host.append(&binding, json!([event(1)]), 200);
    let cursor = accepted["receipts"][0]["cursor"].as_str().unwrap();
    host.now += 90 * DAY;
    assert_eq!(
        host.call("GET", ACTIONS, Value::Null, 200)["actions"],
        json!([])
    );
    host.call(
        "GET",
        &format!("{ACTIONS}?after={cursor}"),
        Value::Null,
        410,
    );
    host.append(&binding, json!([event(1)]), 410);
}

#[test]
fn action_quota_charges_only_unique_new_rows_and_rolls_back() {
    let (mut host, binding) = Host::new();
    host.register(&binding);
    let receipt = host.append(&binding, json!([event(1)]), 200);
    // Set the project and task accounting to one smallest-new-record away
    // from capacity, without having to bulk-load 25 MiB for this unit check.
    let event_bytes: i64 = host
        .conn
        .query_row("SELECT bytes FROM task_actions", [], |row| row.get(0))
        .unwrap();
    host.conn
        .execute(
            "UPDATE task_action_usage SET bytes = 25 * 1024 * 1024 - ?1 WHERE scope = 'task'",
            [event_bytes],
        )
        .unwrap();

    let rejected = host.append(&binding, json!([event(1), event(2), event(3)]), 429);
    assert_eq!(rejected["code"], "action_capacity");
    let retried = host.append(&binding, json!([event(1)]), 200);
    assert_eq!(retried, receipt);
    let accepted = host.append(&binding, json!([event(2), event(2)]), 200);
    assert_eq!(accepted["receipts"][0], accepted["receipts"][1]);
    host.append(&binding, json!([event(3)]), 429);
    assert_eq!(
        host.call("GET", ACTIONS, Value::Null, 200)["actions"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn cursor_has_no_reusable_unfiltered_component() {
    let (mut host, binding) = Host::new();
    host.register(&binding);
    let accepted = host.append(&binding, json!([event(1)]), 200);
    let cursor = accepted["receipts"][0]["cursor"].as_str().unwrap();
    let run_id = binding["run_id"].as_str().unwrap();
    let filtered = host.call(
        "GET",
        &format!("{ACTIONS}?run_id={run_id}"),
        Value::Null,
        200,
    );
    let filtered_cursor = filtered["next_cursor"].as_str().unwrap();
    assert_ne!(cursor, filtered_cursor);
    assert_ne!(
        &cursor[cursor.len() - 32..],
        &filtered_cursor[filtered_cursor.len() - 32..]
    );
    host.call(
        "GET",
        &format!("{ACTIONS}?run_id={run_id}&after={cursor}"),
        Value::Null,
        410,
    );
    host.call(
        "GET",
        &format!("{ACTIONS}?after={filtered_cursor}"),
        Value::Null,
        410,
    );
}

#[test]
fn already_accepted_action_answers_an_exact_signed_retry() {
    let (mut host, binding) = Host::new();
    host.register(&binding);
    let receipt = host.append(&binding, json!([event(1)]), 200);
    // Simulate retransmitting the same still-valid signed HTTP event.
    host.nonce -= 1;
    assert_eq!(host.append(&binding, json!([event(1)]), 200), receipt);
    assert_eq!(
        host.call("GET", ACTIONS, Value::Null, 200)["actions"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn pages_one_thousand_equal_timestamps_at_seven_entries() {
    let (mut host, binding) = Host::new();
    host.register(&binding);
    let start = std::time::Instant::now();
    for batch in (1..=1000).collect::<Vec<_>>().chunks(100) {
        host.append(
            &binding,
            json!(batch.iter().copied().map(event).collect::<Vec<_>>()),
            200,
        );
    }
    let append_elapsed = start.elapsed();
    let start = std::time::Instant::now();
    let mut after = None;
    let mut count = 0;
    loop {
        let query = after.map_or_else(
            || "?limit=7".to_owned(),
            |cursor| format!("?limit=7&after={cursor}"),
        );
        let page = host.call("GET", &format!("{ACTIONS}{query}"), Value::Null, 200);
        for action in page["actions"].as_array().unwrap() {
            count += 1;
            assert_eq!(action["event_id"], event(count)["event_id"]);
            assert_eq!(action["observed_at"], NOW);
        }
        if page["has_more"] == false {
            break;
        }
        after = Some(page["next_cursor"].as_str().unwrap().to_owned());
    }
    assert_eq!(count, 1000);
    eprintln!(
        "1000 SQLite inserts, 10 batches: {append_elapsed:?}; 143 pages at 7: {:?}",
        start.elapsed()
    );
}

#[test]
fn configured_quota_accounts_for_a_full_workload() {
    let (mut host, binding) = Host::new();
    host.register(&binding);
    let paths = (0..15)
        .map(|index| json!({"operation":"modify","path":format!("src/{index:02}-{}", "a".repeat(4000))}))
        .collect::<Vec<_>>();
    let start = std::time::Instant::now();
    let mut next = 1;
    loop {
        let action = json!({
            "event_id":format!("{next:032x}"),"observed_at":NOW,
            "type":"file_batch","version":1,"payload":{"changes":paths}
        });
        let (used, charge): (i64, i64) = host
            .conn
            .query_row(
                "SELECT u.bytes, coalesce((SELECT bytes FROM task_actions LIMIT 1), 0)
             FROM task_action_usage u WHERE u.scope = 'task'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        if used + charge > 25 * 1024 * 1024 {
            assert_eq!(
                host.append(&binding, json!([action]), 429)["code"],
                "action_capacity"
            );
            let count: i64 = host
                .conn
                .query_row("SELECT count(*) FROM task_actions", [], |row| row.get(0))
                .unwrap();
            assert_eq!(count, next - 1);
            assert!(used <= 25 * 1024 * 1024);
            eprintln!(
                "{count} SQLite file batches of {charge} bytes, {used} bytes charged: {:?}",
                start.elapsed()
            );
            break;
        }
        assert!(next < 600, "workload must hit the configured cap");
        host.append(&binding, json!([action]), 200);
        next += 1;
    }
}

#[test]
fn force_claim_preserves_accepted_receipts_but_fences_new_actions() {
    let (mut host, binding) = Host::new();
    host.register(&binding);
    let status = host.call("GET", "/tasks/task/status", Value::Null, 200);
    let receipt = host.append(&binding, json!([event(1)]), 200);
    assert_eq!(
        host.call("GET", "/tasks/task/status", Value::Null, 200),
        status
    );
    let forced = host.call(
        "POST",
        "/tasks/task/force",
        json!({"lease_seconds":3600}),
        200,
    );
    assert_ne!(forced["generation"], binding["generation"]);
    host.append(&binding, json!([event(1), event(2)]), 409);
    assert_eq!(host.append(&binding, json!([event(1)]), 200), receipt);
    assert_eq!(
        host.call("GET", ACTIONS, Value::Null, 200)["actions"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn registration_tolerates_small_clock_skew() {
    let (mut host, mut binding) = Host::new();
    binding["run_id"] = json!(format!("{:012x}7aac8ccddeeff0123456", (NOW + 300) * 1000));
    host.register(&binding);
    binding["run_id"] = json!(format!("{:012x}7aac8ccddeeff0123456", (NOW + 301) * 1000));
    host.call("POST", REGISTER, binding, 400);
}

#[test]
fn expiry_work_is_bounded_and_does_not_rearm_blocked_runs() {
    let (mut host, binding) = Host::new();
    host.register(&binding);
    host.append(
        &binding,
        json!((1..=128).map(event).collect::<Vec<_>>()),
        200,
    );
    host.now += 1;
    host.append(&binding, json!([event(129), event(130)]), 200);
    let first_expiry = NOW + 90 * DAY;
    let db = Sqlite(&host.conn);
    assert_eq!(next_action_deadline(&db).unwrap(), Some(first_expiry));
    reap_action_evidence(&db, first_expiry + 1).unwrap();
    assert_eq!(
        host.conn
            .query_row("SELECT count(*) FROM task_actions", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        2
    );
    assert_eq!(next_action_deadline(&db).unwrap(), Some(first_expiry + 1));
    reap_action_evidence(&db, first_expiry + 1).unwrap();
    assert_eq!(next_action_deadline(&db).unwrap(), None);
    assert_eq!(
        host.conn
            .query_row("SELECT count(*) FROM task_action_usage", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[test]
fn project_quota_applies_across_task_scopes() {
    let (mut host, binding) = Host::new();
    host.register(&binding);
    let current = host.append(&binding, json!([event(1)]), 200);
    host.conn
        .execute(
            "UPDATE task_action_usage SET bytes = 256 * 1024 * 1024 WHERE scope = ''",
            [],
        )
        .unwrap();
    assert_eq!(
        host.append(&binding, json!([event(2)]), 429)["code"],
        "action_capacity"
    );
    assert_eq!(host.append(&binding, json!([event(1)]), 200), current);
}

#[test]
fn task_status_projects_only_the_unexpired_active_claim() {
    let (mut host, binding) = Host::new();
    let status = host.call("GET", "/tasks/task/status", Value::Null, 200);
    assert_eq!(
        status,
        json!({
            "id":"task", "path":"/task/task/", "status":"claimed", "dependency_blocked":false,
            "claimant":OPERATOR, "generation":binding["generation"], "expires_at":NOW+3600
        })
    );
    host.now = NOW + 3600;
    assert_eq!(
        host.call("GET", "/tasks/task/status", Value::Null, 200),
        json!({"id":"task","path":"/task/task/","status":"open","dependency_blocked":false})
    );
}

#[test]
fn ci_request_freezes_approved_checks_and_replays() {
    let index = MIGRATIONS
        .iter()
        .position(|sql| sql.contains("CREATE TABLE ticket_ci_plan_delegations"))
        .expect("0167 delegated CI plan approvers migration");
    let migration = MIGRATIONS[index];
    let previous: Vec<&str> = MIGRATIONS
        .iter()
        .enumerate()
        .filter_map(|(i, &sql)| (i != index).then_some(sql))
        .collect();
    let (mut host, _) = Host::with_migrations(&previous);
    let revision_route = "/tasks/task/revision/1";
    let revision = host.call("GET", revision_route, Value::Null, 200);
    host.conn.execute_batch(migration).unwrap();
    let hash = "a".repeat(40);
    let plan = json!({
        "repository":"synthetic/repository", "head":hash, "tree":hash,
        "policy_sha256":"b".repeat(64), "execution_sha256":"c".repeat(64),
        "checks":[{"check_id":"test","version":"1","kind":"command","argv":["test"]}]
    });
    let approved = host.call("POST", "/ci/plans", plan, 200);
    let input = json!({"revision":1,"plan_sha256":approved["plan_sha256"],"check_ids":["test"]});
    let route = "/tasks/task/ci/requests";
    let mut invalid = input.clone();
    for checks in [json!([]), json!(["test", "test"]), json!(["unknown"])] {
        invalid["check_ids"] = checks;
        host.call("POST", route, invalid.clone(), 400);
    }
    let request = host.call("POST", route, input.clone(), 200);
    assert_eq!(request["checks"][0]["check_id"], "test");
    assert_eq!(request["state"], "ready_for_ci");
    assert_eq!(host.call("POST", route, input, 200), request);
    assert_eq!(
        host.call("GET", route, Value::Null, 200)["requests"][0],
        request
    );
    let detail = format!("{route}/{}", request["request_id"].as_str().unwrap());
    assert_eq!(host.call("GET", &detail, Value::Null, 200), request);
    host.call("POST", &format!("{detail}/runs"), json!({}), 503);
    assert_eq!(host.call("GET", revision_route, Value::Null, 200), revision);
}

#[test]
fn ci_attempts_replay_and_fence_stale_transitions() {
    let (mut host, _) = Host::new();
    let approved = host.call(
        "POST",
        "/ci/plans",
        json!({
            "repository":"synthetic/repository","head":"a".repeat(40),"tree":"b".repeat(40),
            "policy_sha256":"c".repeat(64), "execution_sha256":"d".repeat(64),
            "checks":[{"check_id":"test","version":"1","kind":"command","argv":["test"]}]
        }),
        200,
    );
    let route = "/tasks/task/ci/requests";
    let request = host.call(
        "POST",
        route,
        json!({"revision":1,"plan_sha256":approved["plan_sha256"],"check_ids":["test"]}),
        200,
    );
    let attempts = format!(
        "{route}/{}/attempts",
        request["request_id"].as_str().unwrap()
    );
    let first = json!({"run_id":"first","check_id":"test","attempt":1});
    let second = json!({"run_id":"second","check_id":"test","attempt":2});
    assert_eq!(
        host.call("POST", &attempts, first.clone(), 200)["state"],
        "queued"
    );
    host.call("POST", &attempts, second.clone(), 409);
    let transition = format!("{attempts}/first");
    host.call(
        "POST",
        &transition,
        json!({"state":"running","generation":1}),
        409,
    );
    let leased = json!({"state":"leased","generation":1});
    let receipt = host.call("POST", &transition, leased.clone(), 200);
    assert_eq!(host.call("POST", &transition, leased, 200), receipt);
    host.call(
        "POST",
        &transition,
        json!({"state":"running","generation":2}),
        409,
    );
    host.call(
        "POST",
        &transition,
        json!({"state":"running","generation":1}),
        200,
    );
    host.call(
        "POST",
        &transition,
        json!({"state":"timeout","generation":1}),
        200,
    );
    host.call("POST", &attempts, second, 200);
    assert_eq!(host.call("POST", &attempts, first, 200)["state"], "queued");
    let page = host.call("GET", &format!("{attempts}?limit=1"), Value::Null, 200);
    assert_eq!(page["attempts"][0]["state"], "timeout");
    let cursor = page["next_cursor"].as_i64().unwrap();
    let page = host.call(
        "GET",
        &format!("{attempts}?after={cursor}&limit=1"),
        Value::Null,
        200,
    );
    assert_eq!(page["attempts"][0]["run_id"], "second");
    assert!(page["next_cursor"].is_null());
    let completed_run = format!(
        "{route}/{}/runs/first",
        request["request_id"].as_str().unwrap()
    );
    host.call("GET", &completed_run, Value::Null, 404);
    let examples: Value =
        serde_json::from_str(include_str!("../../../docs/checks/examples.json")).unwrap();
    let envelope = &examples["envelopes"][0];
    assert!(envelope.is_object());
    host.conn
        .execute(
            "INSERT INTO ticket_ci_receipts(
                run_id,envelope,archive_name,archive_sha256,verified_outcome,archive_key_version
             ) VALUES
                ('first',?1,'fixture.json',?2,'timeout',1),
                ('second',?1,'legacy.json',?2,NULL,NULL)",
            [envelope.to_string(), "a".repeat(64)],
        )
        .unwrap();
    assert_eq!(
        host.call("GET", &completed_run, Value::Null, 200)["envelope"],
        *envelope
    );
    let runs = format!("{route}/{}/runs", request["request_id"].as_str().unwrap());
    host.call("GET", &format!("{runs}/second"), Value::Null, 404);
    let page = host.call("GET", &runs, Value::Null, 200);
    assert_eq!(page["runs"].as_array().unwrap().len(), 1);
    assert_eq!(page["runs"][0]["run_id"], "first");

    assert!(
        host.conn
            .execute("UPDATE ticket_ci_receipts SET archive_name='altered'", [])
            .is_err()
    );
    assert!(
        host.conn
            .execute("DELETE FROM ticket_ci_receipts", [])
            .is_err()
    );
}

fn ci_selection(host: &mut Host, execution: &str, revision: i32, key: &str) -> Value {
    let plan = host.call(
        "POST",
        "/ci/plans",
        json!({
            "repository":"synthetic/repository","head":"a".repeat(40),"tree":"b".repeat(40),
            "policy_sha256":"c".repeat(64),"execution_sha256":execution.repeat(64),
            "checks":[{"check_id":"test","version":"1","kind":"command","argv":["test"]}]
        }),
        200,
    );
    json!({"revision":revision,"plan_sha256":plan["plan_sha256"],"check_ids":["test"],"operation_key":key})
}

#[test]
fn ci_rejects_stale_revision_on_unclaimed_ticket() {
    let (mut host, _) = Host::new();
    host.call(
        "POST",
        "/nodes",
        json!({"id":"unclaimed","path":"/task/unclaimed/","title":"Original"}),
        201,
    );
    host.call(
        "PATCH",
        "/nodes/unclaimed",
        json!({"expected_version":1,"title":"Edited"}),
        200,
    );
    let route = "/tasks/unclaimed/ci/requests";
    let stale = ci_selection(&mut host, "d", 1, "stale");
    host.call("POST", route, stale, 409);
    let current = ci_selection(&mut host, "d", 2, "current");
    host.call("POST", route, current, 200);
}

#[test]
fn ci_allows_stale_attempt_to_end_with_current_generation() {
    let (mut host, _) = Host::new();
    let route = "/tasks/task/ci/requests";
    let first = ci_selection(&mut host, "d", 1, "first");
    let request = host.call("POST", route, first, 200);
    let attempts = format!(
        "{route}/{}/attempts",
        request["request_id"].as_str().unwrap()
    );
    let run = format!("{attempts}/superseded");
    host.call(
        "POST",
        &attempts,
        json!({"run_id":"superseded","check_id":"test","attempt":1}),
        200,
    );
    host.call("POST", &run, json!({"state":"leased","generation":1}), 200);
    let second = ci_selection(&mut host, "e", 1, "second");
    host.call("POST", route, second, 200);
    host.call("POST", &run, json!({"state":"running","generation":1}), 409);
    host.call(
        "POST",
        &run,
        json!({"state":"cancelled","generation":2}),
        409,
    );
    let end = json!({"state":"cancelled","generation":1});
    let cancelled = host.call("POST", &run, end.clone(), 200);
    assert_eq!(host.call("POST", &run, end, 200), cancelled);
}

#[test]
fn ci_rejects_superseded_binding_with_new_key() {
    let (mut host, _) = Host::new();
    let route = "/tasks/task/ci/requests";
    let mut first = ci_selection(&mut host, "d", 1, "first");
    let request = host.call("POST", route, first.clone(), 200);
    let second = ci_selection(&mut host, "e", 1, "second");
    host.call("POST", route, second, 200);
    assert_eq!(host.call("POST", route, first.clone(), 200), request);
    first["operation_key"] = json!("new-key");
    host.call("POST", route, first, 409);
}

#[test]
fn ci_rejects_new_requests_for_completed_tickets() {
    let (mut host, _) = Host::new();
    let route = "/tasks/closed/ci/requests";
    host.call(
        "POST",
        "/nodes",
        json!({"id":"closed","path":"/task/closed/","title":"Original"}),
        201,
    );
    let lease = host.call(
        "POST",
        "/tasks/closed/claim",
        json!({"lease_seconds":120}),
        200,
    );
    host.call(
        "POST",
        "/tasks/closed/complete",
        json!({"token":lease["token"]}),
        200,
    );
    let node = host.call("GET", "/nodes/closed", Value::Null, 200);
    host.call(
        "PATCH",
        "/nodes/closed",
        json!({"expected_version":node["version"],"title":"Edited"}),
        200,
    );
    let selection = ci_selection(&mut host, "d", 1, "closed");
    host.call("POST", route, selection, 409);
    assert_eq!(
        host.call("GET", route, Value::Null, 200)["requests"],
        json!([])
    );
}

#[test]
fn ci_preserves_historical_reads_after_ticket_completion() {
    let (mut host, _) = Host::new();
    let route = "/tasks/closing/ci/requests";
    host.call(
        "POST",
        "/nodes",
        json!({"id":"closing","path":"/task/closing/","title":"Fixture"}),
        201,
    );
    let lease = host.call(
        "POST",
        "/tasks/closing/claim",
        json!({"lease_seconds":120}),
        200,
    );
    let selection = ci_selection(&mut host, "d", 1, "closing");
    let request = host.call("POST", route, selection.clone(), 200);
    let detail = format!("{route}/{}", request["request_id"].as_str().unwrap());
    let attempts = format!("{detail}/attempts");
    let queued = json!({"run_id":"queued","check_id":"test","attempt":1});
    host.call("POST", &attempts, queued, 200);
    host.call(
        "POST",
        "/tasks/closing/complete",
        json!({"token":lease["token"]}),
        200,
    );
    let transition = format!("{attempts}/queued");
    host.call(
        "POST",
        &transition,
        json!({"state":"leased","generation":1}),
        409,
    );
    host.call(
        "POST",
        &transition,
        json!({"state":"cancelled","generation":0}),
        200,
    );
    assert_eq!(host.call("GET", &detail, Value::Null, 200), request);
    assert_eq!(host.call("POST", route, selection, 200), request);
}

#[test]
fn required_ci_blocks_completion_but_allows_recorded_unsuccessful_resolution() {
    let (mut host, _) = Host::new();
    host.call(
        "POST",
        "/nodes",
        json!({"id":"ci","path":"/task/ci/","title":"CI fixture"}),
        201,
    );
    let plan = host.call("POST", "/ci/plans", json!({
        "repository":"example/code","head":"a".repeat(40),"tree":"b".repeat(40),
        "policy_sha256":"c".repeat(64),"execution_sha256":"d".repeat(64),
        "execution":{
            "approval":"e".repeat(64),"image":format!("sha256:{}", "f".repeat(64)),
            "devcontainer":{"repository":"example/image","commit":"a".repeat(40),"version":"1","platform":"linux/arm64"},
            "error_tail_limit":10
        },
        "checks":[{"check_id":"build","kind":"command","version":"1","argv":["build"]}]
    }), 200);
    host.call(
        "POST",
        "/tasks/ci/ci/requests",
        json!({
            "revision":1, "plan_sha256":plan["plan_sha256"], "check_ids":["build"]
        }),
        200,
    );
    let close = "UPDATE nodes SET task_open=0 WHERE id='ci'";
    assert!(
        host.conn
            .execute(close, [])
            .unwrap_err()
            .to_string()
            .contains("required CI checks")
    );
    host.call("POST", "/tasks/ci/resolve", json!({
        "expected_version":1,"outcome":"obsolete","reason":"No longer needed","evidence":["fixture"]
    }), 200);
    let (open, resolution): (i64, String) = host.conn.query_row(
        "SELECT n.task_open,e.event_id FROM nodes n JOIN task_resolution_current e ON e.task_id=n.id
         WHERE n.id='ci' AND e.outcome='obsolete'", [], |row| Ok((row.get(0)?,row.get(1)?))
    ).unwrap();
    assert_eq!(open, 0);
    host.call("POST", "/tasks/ci/resolve", json!({
        "expected_version":1,"expected_resolution":resolution,"outcome":"reopened","reason":"Needed again","evidence":["fixture"]
    }), 200);
    assert!(
        host.conn
            .execute(close, [])
            .unwrap_err()
            .to_string()
            .contains("required CI checks")
    );
}

#[test]
fn ci_latest_request_does_not_depend_on_history_page_size() {
    let (mut host, _) = Host::new();
    let route = "/tasks/task/ci/requests";
    assert!(
        host.call("GET", &format!("{route}/latest"), Value::Null, 200)
            .is_null()
    );
    let mut latest = Value::Null;
    for index in 0..21 {
        let plan = host.call(
            "POST",
            "/ci/plans",
            json!({
                "repository":"synthetic/repository", "head":"a".repeat(40), "tree":"b".repeat(40),
                "policy_sha256":"c".repeat(64), "execution_sha256":format!("{index:064x}"),
                "checks":[{"check_id":"test","version":"1","kind":"command","argv":["test"]}]
            }),
            200,
        );
        let selection =
            json!({"revision":1,"plan_sha256":plan["plan_sha256"],"check_ids":["test"]});
        latest = host.call("POST", route, selection, 200);
    }
    let first = host.call("GET", &format!("{route}?limit=20"), Value::Null, 200);
    assert_eq!(first["requests"].as_array().unwrap().len(), 20);
    assert!(
        first["requests"]
            .as_array()
            .unwrap()
            .iter()
            .all(|request| request != &latest)
    );
    assert_eq!(
        host.call("GET", &format!("{route}/latest"), Value::Null, 200),
        latest
    );
}

#[test]
fn iam_handoffs_bind_reviewed_digest_and_consume_both_codes_without_grants() {
    use tixology_domain::{DEPLOYMENT_MIGRATION, iam_requests as iam};

    let connection = Connection::open_in_memory().unwrap();
    connection.execute_batch(DEPLOYMENT_MIGRATION).unwrap();
    let db = Sqlite(&connection);
    let origin = "https://fixture.example";
    for (ordinal, decision, terminal) in [
        (1, iam::Decision::Approved, "approved"),
        (2, iam::Decision::Denied, "denied"),
        (3, iam::Decision::Approved, "expired"),
    ] {
        let create = Request {
            method: "POST".into(),
            route: "/requests".into(),
            body: json!({
                "operation_id": format!("new-{ordinal}"), "kind":"enrollment",
                "origin":origin,"project":"example","principal":OPERATOR,"scope":"/task/fixture/",
                "permissions":["read"],"duration_seconds":600,"delegable":false,"reason":"Fixture",
                "request_ttl_seconds":5,
            })
            .to_string()
            .into_bytes(),
            principal: OPERATOR.into(),
            event_id: format!("{ordinal:064x}"),
            now: NOW,
            valid_until: NOW + 60,
            operator: String::new(),
        };
        let created = iam::dispatch(&db, &create, origin).unwrap().body;
        let digest = created["request_sha256"].as_str().unwrap();
        let token = created["handoff"]["link"]
            .as_str()
            .unwrap()
            .split_once("#access=")
            .unwrap()
            .1;
        let code = created["handoff"]["code"].as_str().unwrap();
        assert_eq!(
            iam::pending_handoff(&db, origin, iam::Handoff::Code(code), NOW).unwrap()["request_sha256"],
            digest
        );
        let reviewer = "b".repeat(64);
        assert!(
            iam::record_decision(
                &db,
                origin,
                iam::Handoff::Link(token),
                OPERATOR,
                digest,
                decision,
                NOW
            )
            .is_err()
        );
        assert!(
            iam::record_decision(
                &db,
                origin,
                iam::Handoff::Link(token),
                &reviewer,
                &"0".repeat(64),
                decision,
                NOW
            )
            .is_err()
        );
        let decide_at = if terminal == "expired" {
            NOW + 5
        } else {
            NOW + 1
        };
        let verdict = iam::record_decision(
            &db,
            origin,
            iam::Handoff::Link(token),
            &reviewer,
            digest,
            decision,
            decide_at,
        );
        if terminal == "expired" {
            assert!(verdict.is_err());
        } else {
            assert_eq!(verdict.unwrap()["state"], terminal);
        }
        assert!(iam::pending_handoff(&db, origin, iam::Handoff::Link(token), decide_at).is_err());
        assert!(
            iam::record_decision(
                &db,
                origin,
                iam::Handoff::Code(code),
                &reviewer,
                digest,
                decision,
                decide_at
            )
            .is_err()
        );
        let get = Request {
            method: "GET".into(),
            route: format!("/requests/{}", created["request_id"].as_str().unwrap()),
            body: vec![],
            now: decide_at,
            ..create
        };
        let status = iam::dispatch(&db, &get, origin).unwrap().body;
        assert_eq!(status["state"], terminal);
        assert!(status.get("handoff").is_none());
    }
    let grants = connection
        .query_row("SELECT count(*) FROM deployment_grants", [], |r| {
            r.get::<_, i64>(0)
        })
        .unwrap();
    assert_eq!(grants, 0);
}

#[test]
fn signed_status_identifies_dependencies_without_replacing_open() {
    let (mut host, _) = Host::new();
    host.call(
        "POST",
        "/nodes",
        json!({"id":"consumer","path":"/task/consumer/","title":"Consumer"}),
        201,
    );
    let route = "/tasks/consumer/status";
    assert_eq!(
        host.call("GET", route, Value::Null, 200)["dependency_blocked"],
        false
    );
    host.call(
        "POST",
        "/nodes",
        json!({"id":"dep","path":"/task/dep/","title":"Prerequisite"}),
        201,
    );
    host.call(
        "POST",
        "/edges",
        json!({"from_id":"consumer","to_id":"dep","kind":"depends_on"}),
        201,
    );
    let status = host.call("GET", route, Value::Null, 200);
    assert_eq!(status["dependency_blocked"], true);
    assert_ne!(status["status"], "blocked");
    assert!(!status.to_string().contains("Prerequisite"));
    // Model the view after the retained review's replacement has completed.
    host.conn
        .execute_batch(
            "DROP VIEW task_retained_review_satisfied;
             CREATE VIEW task_retained_review_satisfied AS SELECT 'dep' AS task_id;",
        )
        .unwrap();
    assert_eq!(
        host.call("GET", route, Value::Null, 200)["dependency_blocked"],
        false
    );
    host.conn
        .execute_batch(
            "INSERT INTO workflow_packages(digest,workflow_id,version,turtle)
             VALUES ('dependency-fixture','urn:fixture:workflow','1','');
             INSERT INTO task_workflow_pins(task_id,digest,state)
             VALUES ('consumer','dependency-fixture','fixture');",
        )
        .unwrap();
    assert_eq!(
        host.call("GET", route, Value::Null, 200)["dependency_blocked"],
        true
    );
}

#[test]
fn workflow_pinned_ticket_cannot_use_ordinary_lease_release() {
    let (mut host, binding) = Host::new();
    let token: String = host
        .conn
        .query_row(
            "SELECT token FROM task_leases WHERE task_id='task'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    use sha2::{Digest, Sha256};
    let claim = hex::encode(Sha256::digest(token.as_bytes()));
    host.conn
        .execute_batch(
            "INSERT INTO workflow_packages(digest,workflow_id,version,turtle)
         VALUES ('release-fixture','urn:fixture:workflow','1','');
         INSERT INTO task_workflow_pins(task_id,digest,state)
         VALUES ('task','release-fixture','fixture');",
        )
        .unwrap();
    let response = host.call(
        "POST",
        "/tasks/task/release",
        json!({
            "token":token, "claim_id":claim, "generation":binding["generation"], "revision":1,
            "operation_id":"workflow-release",
        }),
        409,
    );
    assert_eq!(response["error"], "workflow controls lease release");
    assert_eq!(
        host.conn
            .query_row(
                "SELECT token FROM task_leases WHERE task_id='task'",
                [],
                |row| row.get::<_, String>(0),
            )
            .unwrap(),
        token
    );
}

#[test]
fn iam_revoked_anchor_cannot_request_or_participate_in_a_decision() {
    use tixology_domain::{DEPLOYMENT_MIGRATION, iam_requests as iam};

    let connection = Connection::open_in_memory().unwrap();
    connection.execute_batch(DEPLOYMENT_MIGRATION).unwrap();
    let db = Sqlite(&connection);
    let origin = "https://fixture.example";
    let alternate = "b".repeat(64);
    let create =
        |principal: &str, ordinal: u64| {
            let request = Request {
            method: "POST".into(),
            route: "/requests".into(),
            body: json!({
                "operation_id":format!("replace-{ordinal}"),"kind":"enrollment",
                "origin":origin,"project":"example","principal":principal,"scope":"/task/fixture/",
                "permissions":["read"],"duration_seconds":600,"delegable":false,"reason":"Fixture",
            }).to_string().into_bytes(),
            principal: principal.into(),
            event_id: format!("{ordinal:064x}"),
            now: NOW,
            valid_until: NOW + 60,
            operator: String::new(),
        };
            iam::dispatch(&db, &request, origin)
        };
    let old_request = create(OPERATOR, 1).unwrap().body;
    let current_request = create(&alternate, 2).unwrap().body;
    connection
        .execute(
            "INSERT INTO deployment_anchors VALUES (1,?1,0,?2), (2,?3,1,NULL)",
            (OPERATOR, NOW, &alternate),
        )
        .unwrap();

    let new_request = create(OPERATOR, 3);
    let decide = |request: &Value, actor: &str| {
        let token = request["handoff"]["link"]
            .as_str()
            .unwrap()
            .split_once("#access=")
            .unwrap()
            .1;
        iam::record_decision(
            &db,
            origin,
            iam::Handoff::Link(token),
            actor,
            request["request_sha256"].as_str().unwrap(),
            iam::Decision::Approved,
            NOW,
        )
    };
    let revoked_actor = decide(&current_request, OPERATOR);
    let revoked_requester = decide(&old_request, &alternate);

    assert_eq!(
        [
            new_request.err().map(|e| e.status),
            revoked_actor.err().map(|e| e.status),
            revoked_requester.err().map(|e| e.status)
        ],
        [Some(403), Some(403), Some(403)]
    );
    for (result, owner) in [(&old_request, OPERATOR), (&current_request, &alternate)] {
        let state: String = connection
            .query_row(
                "SELECT state FROM deployment_iam_requests WHERE request_id=?1 AND principal=?2",
                (result["request_id"].as_str().unwrap(), owner),
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(state, "pending");
    }
}

#[test]
fn iam_source_quota_groups_ipv6_prefixes_and_mapped_ipv4() {
    use tixology_domain::{DEPLOYMENT_MIGRATION, iam_requests as iam};

    for (first, same, different) in [
        ("2001:db8:1:2::1", "2001:db8:1:2::2", "2001:db8:1:3::1"),
        ("192.0.2.1", "::ffff:192.0.2.1", "192.0.2.2"),
    ] {
        let connection = Connection::open_in_memory().unwrap();
        connection.execute_batch(DEPLOYMENT_MIGRATION).unwrap();
        let db = Sqlite(&connection);
        let origin = "https://fixture.example";
        let create = |ordinal: i64, peer: &str| {
            let now = NOW.div_euclid(3600) * 3600 + ordinal * 2;
            let request = Request {
                method: "POST".into(),
                route: "/requests".into(),
                body: json!({
                    "operation_id": format!("source-{ordinal}"), "kind": "enrollment",
                    "origin": origin, "project": "example", "principal": OPERATOR,
                    "scope": "/task/fixture/", "permissions": ["read"], "duration_seconds": 600,
                    "delegable": false, "reason": "Fixture", "request_ttl_seconds": 1,
                })
                .to_string()
                .into_bytes(),
                principal: OPERATOR.into(),
                event_id: format!("{ordinal:064x}"),
                now,
                valid_until: now + 60,
                operator: String::new(),
            };
            iam::dispatch_from(
                &db,
                &request,
                origin,
                Some(iam::Source::Peer(peer.parse().unwrap())),
            )
        };
        for ordinal in 1..=16 {
            assert_eq!(create(ordinal, first).unwrap().status, 201);
        }
        assert_eq!(create(17, same).err().map(|error| error.status), Some(429));
        assert_eq!(create(18, different).unwrap().status, 201);
    }
}
