use super::*;

const STATUS: &str = "/tasks/legacy/managed-status";
const A: &str = "10000000000000000000000000000000";
const B: &str = "20000000000000000000000000000000";

fn setup() -> Host {
    let mut host = Host::new();
    host.bootstrap();
    for (id, actor, actions) in [
        ("status-reporter", CHILD, &["read", "claim"][..]),
        ("status-reader", GRANDCHILD, &["read"][..]),
    ] {
        host.invoke(
            ROOT,
            "POST",
            "/grants",
            grant(id, "root-task", actor, "/task/legacy/", actions),
            201,
        );
    }
    host.now = 1;
    host
}

fn binding() -> Value {
    json!({"host":"alpha","reporter":CHILD,"reader":GRANDCHILD,"expires_at":60_000})
}

fn snapshot(observed_at: i64, nonces: &[&str], version: &str) -> Value {
    json!({"host":"alpha","observed_at":observed_at,"version":version,"paused":false,"truncated":0,
           "agents":[{"id":"a","state":"active","progress":2,"reported_at":observed_at,"version":null}],
           "nonces":nonces})
}

fn post(host: &mut Host, key: &str, suffix: &str, body: Value, expected: u16) -> Value {
    host.invoke(key, "POST", &format!("{STATUS}{suffix}"), body, expected)
}

fn get(host: &mut Host, key: &str, suffix: &str, expected: u16) -> Value {
    host.invoke(
        key,
        "GET",
        &format!("{STATUS}{suffix}"),
        Value::Null,
        expected,
    )
}

#[test]
fn managed_status_refreshes_distinct_nonces_without_overwriting_a_response() {
    let mut host = setup();
    post(&mut host, ROOT, "/grants", binding(), 403);
    post(&mut host, OP, "/grants", binding(), 201);
    assert_eq!(
        get(&mut host, GRANDCHILD, "/alpha", 200),
        json!({
            "host":"alpha","reporter":CHILD,"reader":GRANDCHILD,
            "status":"unknown","received_at":null,"snapshot":null,"pending_commands":0
        })
    );
    get(&mut host, CHILD, "/alpha", 404);
    get(&mut host, ROOT, "/alpha", 404);
    post(
        &mut host,
        GRANDCHILD,
        "/alpha/refresh",
        json!({"nonce":A}),
        200,
    );
    post(
        &mut host,
        GRANDCHILD,
        "/alpha/refresh",
        json!({"nonce":B}),
        200,
    );
    post(
        &mut host,
        GRANDCHILD,
        "/alpha/refresh",
        json!({"nonce":A}),
        409,
    );
    assert_eq!(
        get(&mut host, CHILD, "/alpha/requests", 200),
        json!({"nonces":[A,B]})
    );
    get(&mut host, GRANDCHILD, "/alpha/requests", 404);

    let first = snapshot(1_000, &[A], "v1");
    post(&mut host, CHILD, "/alpha/snapshot", first.clone(), 200);
    host.now = 2;
    let second = snapshot(2_000, &[B], "v2");
    post(&mut host, CHILD, "/alpha/snapshot", second.clone(), 200);
    let latest = get(&mut host, GRANDCHILD, "/alpha", 200);
    assert_eq!(latest["status"], "cached");
    assert_eq!(latest["snapshot"], second);
    let answer = get(&mut host, GRANDCHILD, &format!("/alpha/follow/{A}"), 200);
    assert_eq!(answer["status"], "current");
    assert_eq!(answer["snapshot"], first);
    assert_eq!(answer["received_at"], 1_000);
    assert_eq!(
        get(&mut host, GRANDCHILD, "", 200),
        json!({"items":[latest]})
    );
    post(
        &mut host,
        CHILD,
        "/alpha/snapshot",
        snapshot(2_001, &[A], "v3"),
        409,
    );
    host.now = 18;
    let stale = get(&mut host, GRANDCHILD, &format!("/alpha/follow/{A}"), 200);
    assert_eq!(stale["status"], "disconnected");
    assert_eq!(stale["snapshot"], second);
    assert_eq!(stale["received_at"], 2_000);
}

#[test]
fn managed_status_revocation_remains_available_after_reader_loses_access() {
    let mut host = setup();
    post(&mut host, OP, "/grants", binding(), 201);
    post(
        &mut host,
        CHILD,
        "/alpha/snapshot",
        snapshot(1_000, &[], "v1"),
        200,
    );
    host.invoke(
        ROOT,
        "POST",
        "/grants/status-reader/revoke",
        Value::Null,
        200,
    );
    get(&mut host, GRANDCHILD, "/alpha", 404);
    get(&mut host, CHILD, "/alpha/requests", 404);
    post(&mut host, OP, "/grants/alpha/revoke", json!({}), 200);
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant(
            "regrant",
            "root-task",
            GRANDCHILD,
            "/task/legacy/",
            &["read"],
        ),
        201,
    );
    get(&mut host, GRANDCHILD, "/alpha", 404);
    assert_eq!(get(&mut host, GRANDCHILD, "", 200), json!({"items":[]}));
    post(&mut host, OP, "/grants", binding(), 409);
}
