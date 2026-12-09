mod common;

use common::{Project, pubkey};
use serde_json::{Value, json};

const TASK: &str = "/tasks/command-fixture";
const RUNS: &str = "/tasks/command-fixture/actions/runs";
const ACTIONS: &str = "/tasks/command-fixture/actions";
const HISTORY: &str = "/tasks/command-fixture/command-executions";
const LATEST: &str = "/tasks/command-fixture/command-executions/latest";
const OTHER: &str = "/tasks/other/command-executions";

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn setup() -> Project {
    let p = Project::new();
    p.bootstrap();
    for task in ["command-fixture", "other"] {
        p.check(
            1,
            "POST",
            "/nodes",
            Some(json!({"id":task,"path":format!("/task/{task}/"),"title":task})),
            201,
        );
    }
    for (key, actions) in [(2, vec!["read", "claim"]), (3, vec!["read"])] {
        p.check(
            1,
            "POST",
            "/grants",
            Some(
                json!({"id":format!("command-{key}"),"parent_id":"root-task",
                "recipient":pubkey(key),"branch":"/task/command-fixture/","actions":actions}),
            ),
            201,
        );
    }
    p
}

fn register(p: &Project, key: u8, suffix: &str) -> Value {
    let lease = p.check(
        key,
        "POST",
        &format!("{TASK}/claim"),
        Some(json!({"lease_seconds":900})),
        200,
    );
    let binding = json!({
        "project": p.0.rsplit('/').next().unwrap(), "task":"command-fixture",
        "generation":lease["generation"], "run_id":format!("{:012x}{suffix}",now()*1000),
        "worktree_id":"335e563d22634e43ac41813ef7ef8a72", "host":"codex"
    });
    p.check(key, "POST", RUNS, Some(binding.clone()), 200);
    binding
}

fn event(id: &str, completed_at_ms: u64, outcome: Value) -> Value {
    let mut payload = outcome.as_object().unwrap().clone();
    payload.insert("command".into(), json!("cargo test"));
    payload.insert("completed_at_ms".into(), json!(completed_at_ms));
    json!({"event_id":id,"observed_at":now(),"type":"command_execution",
           "version":1,"payload":payload})
}

fn append(p: &Project, key: u8, binding: &Value, events: &[Value], code: u16) -> Value {
    p.check(
        key,
        "POST",
        ACTIONS,
        Some(json!({"run_id":binding["run_id"],"events":events})),
        code,
    )
}

fn records(value: &Value) -> &[Value] {
    value["graph"]["@graph"].as_array().unwrap()
}

#[test]
fn signed_command_history_orders_completed_executions_and_scopes_cursors() {
    let p = setup();
    let binding = register(&p, 2, "7aac8ccddeeff0123456");
    let timestamp = now() * 1000;
    assert!(records(&p.check(3, "GET", LATEST, None, 200)).is_empty());
    let success = event("first", timestamp, json!({"exit_code":0,"duration_ms":0}));
    let repeat = event("repeat", timestamp, json!({"exit_code":0,"duration_ms":0}));
    let older = event("older", timestamp - 1, json!({"signal":15}));
    let failure = event(
        "failure",
        timestamp + 1,
        json!({"exit_code":1,"duration_ms":32}),
    );
    let events = [failure, success, repeat.clone(), older, repeat];
    let receipt = append(&p, 2, &binding, &events, 200);
    assert_eq!(receipt["receipts"][2], receipt["receipts"][4]);
    assert_eq!(append(&p, 2, &binding, &events, 200), receipt);
    let run_start = json!({"event_id":"start","observed_at":now(),"type":"run_start",
                          "version":1,"payload":{}});
    let noncommand = append(&p, 2, &binding, &[run_start], 200);
    let foreign_cursor = noncommand["receipts"][0]["cursor"].as_str().unwrap();
    p.check(
        3,
        "GET",
        &format!("{HISTORY}?after={foreign_cursor}"),
        None,
        410,
    );

    let latest = p.check(3, "GET", LATEST, None, 200);
    let graph_id = format!(
        "urn:tixology:command-executions:{}:command-fixture",
        binding["project"].as_str().unwrap()
    );
    assert_eq!(latest["graph"]["@id"], graph_id);
    assert_eq!(
        latest["graph"]["@context"]["CommandExecution"],
        "urn:tixology:command-execution:CommandExecution"
    );
    assert_eq!(records(&latest).len(), 1);
    let record = &records(&latest)[0];
    assert_eq!(
        record["@id"],
        format!("{graph_id}:{}:failure", binding["run_id"].as_str().unwrap())
    );
    assert_eq!(record["@type"], "CommandExecution");
    assert_eq!(record["command"], "cargo test");
    assert_eq!(record["generation"], binding["generation"]);
    assert_eq!(record["run_id"], binding["run_id"]);
    assert_eq!(record["completed_at_ms"], timestamp + 1);
    assert_eq!(record["exit_code"], 1);
    assert_eq!(record["duration_ms"], 32);
    assert!(record.get("signal").is_none());
    assert!(latest["next_cursor"].is_null());

    let first = p.check(3, "GET", &format!("{HISTORY}?limit=2"), None, 200);
    assert_eq!(
        records(&first)
            .iter()
            .map(|r| r["event_id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["failure", "repeat"]
    );
    let cursor = first["next_cursor"].as_str().unwrap();
    let second = p.check(
        3,
        "GET",
        &format!("{HISTORY}?limit=2&after={cursor}"),
        None,
        200,
    );
    assert_eq!(
        records(&second)
            .iter()
            .map(|r| r["event_id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["first", "older"]
    );
    assert_eq!(records(&second)[1]["signal"], 15);
    assert!(records(&second)[1].get("duration_ms").is_none());
    assert!(second["next_cursor"].is_null());
    p.check(3, "GET", &format!("{HISTORY}?limit=21"), None, 400);
    p.check(1, "GET", &format!("{OTHER}?after={cursor}"), None, 410);
    p.check(3, "GET", OTHER, None, 404);
    p.check(4, "GET", HISTORY, None, 404);
    assert_eq!(p.send("GET", HISTORY, b"", None).0, 401);
}

#[test]
fn command_writes_validate_payload_and_preserve_the_original_claim() {
    let p = setup();
    let binding = register(&p, 2, "7aac8ccddeeff0123456");
    let timestamp = now() * 1000;
    let valid = event("accepted", timestamp, json!({"exit_code":0}));
    let mut unsafe_text = valid.clone();
    unsafe_text["payload"]["command"] = json!("cargo test\u{1b}[31m");
    let mut raw = valid.clone();
    raw["payload"]["stdout"] = json!("private");
    let mut unsafe_bidi = valid.clone();
    unsafe_bidi["payload"]["command"] = json!("cargo \u{202e}test");
    for invalid in [
        unsafe_text,
        unsafe_bidi,
        raw,
        event("both", timestamp, json!({"exit_code":0,"signal":15})),
        event("neither", timestamp, json!({})),
        event("zero-signal", timestamp, json!({"signal":0})),
        event(
            "negative-duration",
            timestamp,
            json!({"exit_code":0,"duration_ms":-1}),
        ),
    ] {
        append(&p, 2, &binding, &[valid.clone(), invalid], 400);
    }
    assert!(records(&p.check(2, "GET", HISTORY, None, 200)).is_empty());
    let body = json!({"run_id":binding["run_id"],"events":[valid]});
    assert_eq!(
        p.send("POST", ACTIONS, body.to_string().as_bytes(), None).0,
        401
    );
    p.check(3, "POST", ACTIONS, Some(body.clone()), 409);
    p.check(1, "POST", "/tasks/other/actions", Some(body.clone()), 409);
    let receipt = p.check(2, "POST", ACTIONS, Some(body.clone()), 200);
    append(
        &p,
        2,
        &binding,
        &[event("accepted", timestamp, json!({"exit_code":9}))],
        409,
    );

    let next = p.check(
        1,
        "POST",
        &format!("{TASK}/force"),
        Some(json!({"lease_seconds":900})),
        200,
    );
    assert_ne!(next["generation"], binding["generation"]);
    assert_eq!(p.check(2, "POST", ACTIONS, Some(body), 200), receipt);
    let late = event("late", timestamp + 1, json!({"exit_code":1}));
    append(&p, 2, &binding, std::slice::from_ref(&late), 409);
    append(&p, 1, &binding, &[late], 409);
    let latest = p.check(3, "GET", LATEST, None, 200);
    assert_eq!(records(&latest)[0]["generation"], binding["generation"]);
    assert_eq!(records(&latest)[0]["event_id"], "accepted");

    let mut successor_run = binding.clone();
    successor_run["generation"] = next["generation"].clone();
    successor_run["run_id"] = json!(format!("{:012x}7aac8ccddeeff0123457", now() * 1000));
    p.check(1, "POST", RUNS, Some(successor_run.clone()), 200);
    append(
        &p,
        1,
        &successor_run,
        &[event("accepted", timestamp + 2, json!({"exit_code":0}))],
        200,
    );
    let history = p.check(3, "GET", HISTORY, None, 200);
    let rows = records(&history);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["generation"], next["generation"]);
    assert_eq!(rows[1]["generation"], binding["generation"]);
    assert_ne!(rows[0]["@id"], rows[1]["@id"]);
}
