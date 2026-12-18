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

fn submit_pending(host: &mut Host, task: &str, audience: &str, lease: &Value) {
    use sha2::{Digest, Sha256};
    let route = format!("/tasks/{task}/managed-commands");
    let operation = format!("op-{task}-{audience}");
    let mut command = json!({
        "grant":format!("g-{task}-{audience}"),"issuer":ROOT,"target":CHILD,
        "audience":audience,"command":"ping","generation":lease["generation"],"expires_at":20_000
    });
    host.invoke(OP, "POST", &format!("{route}/grants"), command.clone(), 201);
    command["operation"] = json!(operation);
    command["payload"] = json!("do not disclose");
    command["digest"] = json!(format!("{:x}", Sha256::digest("do not disclose")));
    host.invoke(ROOT, "POST", &route, command, 201);
}

#[test]
fn managed_status_pending_count_matches_task_target_and_audience() {
    let mut host = setup();
    post(&mut host, OP, "/grants", binding(), 201);
    let mut divergent_reporter = binding();
    divergent_reporter["host"] = json!("beta");
    divergent_reporter["reporter"] = json!(ROOT);
    post(&mut host, OP, "/grants", divergent_reporter, 201);
    let mut other_audience = binding();
    other_audience["host"] = json!("gamma");
    post(&mut host, OP, "/grants", other_audience, 201);
    let lease = host.invoke(
        CHILD,
        "POST",
        "/tasks/legacy/claim",
        json!({"lease_seconds":5}),
        200,
    );
    submit_pending(&mut host, "legacy", "alpha", &lease);
    submit_pending(&mut host, "legacy", "beta", &lease);
    submit_pending(&mut host, "legacy", "unbound", &lease);

    host.invoke(
        ROOT,
        "POST",
        "/nodes",
        json!({"id":"other","path":"/task/other/","title":"Other"}),
        201,
    );
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant(
            "other-reader",
            "root-task",
            CHILD,
            "/task/other/",
            &["read", "claim"],
        ),
        201,
    );
    let other = host.invoke(
        CHILD,
        "POST",
        "/tasks/other/claim",
        json!({"lease_seconds":5}),
        200,
    );
    submit_pending(&mut host, "other", "alpha", &other);

    for (name, count) in [("alpha", 1), ("beta", 0), ("gamma", 0)] {
        let report = get(&mut host, GRANDCHILD, &format!("/{name}"), 200);
        assert_eq!(report["pending_commands"], count);
        assert!(!report.to_string().contains("do not disclose"));
    }
    let list = get(&mut host, GRANDCHILD, "", 200);
    assert_eq!(list["items"].as_array().unwrap().len(), 3);
    assert_eq!(list["items"][0]["pending_commands"], 1);
    host.now = 6;
    assert_eq!(
        get(&mut host, GRANDCHILD, "/alpha", 200)["pending_commands"],
        0
    );
}

#[test]
fn managed_status_accepts_batched_refreshes_and_bounds_the_queue() {
    let mut host = setup();
    post(&mut host, OP, "/grants", binding(), 201);
    let fresh: Vec<_> = (0..8).map(|index| format!("{index:032x}")).collect();
    for nonce in &fresh {
        post(
            &mut host,
            GRANDCHILD,
            "/alpha/refresh",
            json!({"nonce":nonce}),
            200,
        );
    }
    post(
        &mut host,
        GRANDCHILD,
        "/alpha/refresh",
        json!({"nonce":B}),
        429,
    );
    let names: Vec<_> = fresh.iter().map(String::as_str).collect();
    let mut sample = snapshot(1_000, &names, "v2.1+preview");
    sample["agents"][0]["id"] = json!("builder.linux");
    let mut invalid = sample.clone();
    invalid["agents"][0]
        .as_object_mut()
        .unwrap()
        .remove("progress");
    post(&mut host, CHILD, "/alpha/snapshot", invalid, 400);
    let mut invalid = sample.clone();
    invalid["agents"]
        .as_array_mut()
        .unwrap()
        .extend(sample["agents"].as_array().unwrap().iter().cloned());
    post(&mut host, CHILD, "/alpha/snapshot", invalid, 400);
    post(&mut host, CHILD, "/alpha/snapshot", sample.clone(), 200);
    assert_eq!(
        get(&mut host, CHILD, "/alpha/requests", 200),
        json!({"nonces":[]})
    );
    for nonce in &fresh {
        let follow = get(
            &mut host,
            GRANDCHILD,
            &format!("/alpha/follow/{nonce}"),
            200,
        );
        assert_eq!(follow["status"], "current");
        assert_eq!(follow["snapshot"], sample);
    }
    host.now = 16;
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
        json!({"nonce":fresh[0]}),
        409,
    );
    let retained: i64 = host
        .conn
        .query_row(
            "SELECT count(*) FROM managed_status_refreshes WHERE snapshot IS NOT NULL",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(retained, 0);
}

#[test]
fn managed_status_fence_capacity_is_independent_for_each_host() {
    let mut host = setup();
    post(&mut host, OP, "/grants", binding(), 201);
    let mut beta = binding();
    beta["host"] = json!("beta");
    post(&mut host, OP, "/grants", beta, 201);

    // Seed the permanent fence at its actual limit without generating 65,536
    // signed requests. All seeded nonces are expired and consume no live slot.
    host.conn
        .execute_batch(
            "WITH RECURSIVE numbers(serial) AS (
            SELECT 1 UNION ALL SELECT serial+1 FROM numbers WHERE serial<65536
         )
         INSERT INTO managed_status_refreshes(serial,nonce,host,requested_at,expires_at)
         SELECT serial,printf('%032x',serial),'alpha',1,2 FROM numbers",
        )
        .unwrap();
    post(
        &mut host,
        GRANDCHILD,
        "/alpha/refresh",
        json!({"nonce":A}),
        429,
    );
    post(
        &mut host,
        GRANDCHILD,
        "/beta/refresh",
        json!({"nonce":B}),
        200,
    );

    let used_on_alpha = format!("{:032x}", 1);
    post(
        &mut host,
        GRANDCHILD,
        "/beta/refresh",
        json!({"nonce":used_on_alpha}),
        200,
    );
    post(
        &mut host,
        GRANDCHILD,
        "/beta/refresh",
        json!({"nonce":used_on_alpha}),
        409,
    );
    post(
        &mut host,
        GRANDCHILD,
        "/alpha/refresh",
        json!({"nonce":used_on_alpha}),
        409,
    );
}

#[test]
fn managed_status_same_nonce_answers_are_isolated_by_host() {
    let mut host = setup();
    post(&mut host, OP, "/grants", binding(), 201);
    let mut beta = binding();
    beta["host"] = json!("beta");
    post(&mut host, OP, "/grants", beta, 201);
    for name in ["alpha", "beta"] {
        post(
            &mut host,
            GRANDCHILD,
            &format!("/{name}/refresh"),
            json!({"nonce":A}),
            200,
        );
    }

    let first = snapshot(1000, &[A], "v1");
    post(&mut host, CHILD, "/alpha/snapshot", first.clone(), 200);
    assert_eq!(
        get(&mut host, CHILD, "/alpha/requests", 200),
        json!({"nonces":[]})
    );
    assert_eq!(
        get(&mut host, CHILD, "/beta/requests", 200),
        json!({"nonces":[A]})
    );
    let waiting = get(&mut host, GRANDCHILD, &format!("/beta/follow/{A}"), 200);
    assert_eq!(waiting["status"], "unknown");

    let mut second = snapshot(1000, &[A], "v2");
    second["host"] = json!("beta");
    post(&mut host, CHILD, "/beta/snapshot", second.clone(), 200);
    let alpha = get(&mut host, GRANDCHILD, &format!("/alpha/follow/{A}"), 200);
    let beta = get(&mut host, GRANDCHILD, &format!("/beta/follow/{A}"), 200);
    assert_eq!(alpha["status"], "current");
    assert_eq!(beta["status"], "current");
    assert_eq!(alpha["snapshot"], first);
    assert_eq!(beta["snapshot"], second);

    host.now = 16;
    post(
        &mut host,
        GRANDCHILD,
        "/alpha/refresh",
        json!({"nonce":B}),
        200,
    );
    let answer_present = |name: &str| {
        host.conn.query_row(
            "SELECT snapshot IS NOT NULL FROM managed_status_refreshes WHERE host=?1 AND nonce=?2",
            [name,A], |row| row.get::<_, bool>(0),
        ).unwrap()
    };
    assert!(!answer_present("alpha"));
    assert!(answer_present("beta"));
}
