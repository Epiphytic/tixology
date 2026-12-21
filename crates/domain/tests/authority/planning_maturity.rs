use super::*;

fn plan(maturity: &str, kind: &str) -> Value {
    json!({"version":1,"maturity":maturity,"kind":kind})
}
fn add(host: &mut Host, id: &str, path: &str, planning: Value, status: u16) {
    host.invoke(ROOT,"POST","/nodes",json!({"id":id,"title":"Draft","priority":255,"path":path,"document":{"planning_maturity":planning}}),status);
}
fn ready(host: &mut Host, id: &str) -> bool {
    host.invoke(ROOT, "GET", "/tasks/ready", Value::Null, 200)
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["id"] == id)
}

#[test]
fn planning_maturity_capture_and_scoping_action_are_independent() {
    let mut host = Host::new();
    host.bootstrap();
    let captured = plan("captured", "outcome");
    add(&mut host, "goal", "/task/goal/", captured.clone(), 201);
    let node = host.invoke(ROOT, "GET", "/nodes/goal", Value::Null, 200);
    assert_eq!(node["document"]["planning_maturity"], captured);
    assert!(ready(&mut host, "legacy"));
    assert!(!ready(&mut host, "goal"));
    let why = host.invoke(ROOT, "GET", "/tasks/goal/why", Value::Null, 200);
    assert_eq!(why["eligible"], false);
    assert_eq!(why["blockers"][0]["code"], "planning_required");
    host.invoke(ROOT,"POST","/tasks/goal/claim",json!({"lease_seconds":60,"exact":{"operation_id":"a".repeat(64),"version":1,"previous_generation":null,"path":"/task/goal/","signer":ROOT,"grant":"root-task"}}),409);
    for route in ["claim", "force"] {
        host.invoke(
            ROOT,
            "POST",
            &format!("/tasks/goal/{route}"),
            json!({"lease_seconds":60}),
            409,
        );
    }
    add(
        &mut host,
        "scope",
        "/task/goal/scope/",
        plan("executable", "action"),
        201,
    );
    let lease = host.invoke(
        ROOT,
        "POST",
        "/tasks/claim-next",
        json!({"lease_seconds":60}),
        200,
    );
    assert_eq!(lease["task"]["id"], "scope");
}

#[test]
fn planning_maturity_transitions_require_explicit_action() {
    let mut host = Host::new();
    host.bootstrap();
    for bad in [
        plan("executable", "outcome"),
        plan("unknown", "action"),
        json!(null),
        json!({"version":2,"kind":"action","maturity":"executable"}),
    ] {
        add(&mut host, "goal", "/task/goal/", bad, 400);
    }
    add(
        &mut host,
        "goal",
        "/task/goal/",
        plan("captured", "outcome"),
        201,
    );
    host.invoke(
        ROOT,
        "PATCH",
        "/nodes/goal",
        json!({"expected_version":1,"document":{}}),
        400,
    );
    for (i, state) in ["unscoped", "scoping", "scoped", "executable"]
        .iter()
        .enumerate()
    {
        host.invoke(
            ROOT,
            "PATCH",
            "/nodes/goal",
            json!({"expected_version":i+1,"document":{"planning_maturity":plan(state,"action")}}),
            200,
        );
        assert_eq!(ready(&mut host, "goal"), *state == "executable");
    }
    host.invoke(
        ROOT,
        "POST",
        "/tasks/goal/claim",
        json!({"lease_seconds":60}),
        200,
    );
}

#[test]
fn planning_maturity_beads_resync_keeps_local_plan() {
    let mut host = Host::new();
    host.bootstrap();
    let envelope = |title: &str, second: i32| json!({"destination":"/task/imported/","source":"beads","format":"beads","policy":"last_updated","content":json!({"id":"issue","title":title,"status":"open","updated_at":format!("1970-01-01T00:00:{second:02}Z")}).to_string()});
    host.invoke(ROOT, "POST", "/imports", envelope("before", 1), 200);
    let id: String = host
        .conn
        .query_row(
            "SELECT task_id FROM import_tasks WHERE external_id='issue'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let route = format!("/nodes/{id}");
    let mut task = host.invoke(ROOT, "GET", &route, Value::Null, 200);
    task["document"]["planning_maturity"] = plan("scoping", "outcome");
    host.invoke(
        ROOT,
        "PATCH",
        &route,
        json!({"expected_version":task["version"],"document":task["document"]}),
        200,
    );
    assert_eq!(
        host.invoke(ROOT, "POST", "/imports", envelope("before", 1), 200)["skipped"],
        1
    );
    assert_eq!(
        host.invoke(ROOT, "POST", "/imports", envelope("after", 12), 200)["updated"],
        1
    );
    let refreshed = host.invoke(ROOT, "GET", &route, Value::Null, 200);
    assert_eq!(
        refreshed["document"]["planning_maturity"],
        plan("scoping", "outcome")
    );
    assert!(!ready(&mut host, &id));
}

#[test]
fn planning_maturity_cannot_demote_an_active_lease() {
    let mut host = Host::new();
    host.bootstrap();
    add(
        &mut host,
        "goal",
        "/task/goal/",
        plan("executable", "action"),
        201,
    );
    let lease = host.invoke(
        ROOT,
        "POST",
        "/tasks/goal/claim",
        json!({"lease_seconds":60}),
        200,
    );
    let denied=host.invoke(ROOT,"PATCH","/nodes/goal",json!({"revision":1,"lease_token":lease["token"],"document":{"planning_maturity":plan("scoping","action")}}),409);
    assert!(denied["error"].as_str().unwrap().contains("planning"));
    let resume = host.invoke(
        ROOT,
        "POST",
        "/tasks/claim-next",
        json!({"lease_seconds":60}),
        200,
    );
    assert_eq!(resume["token"], lease["token"]);
}

#[test]
fn planning_maturity_reserves_only_the_versioned_field() {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "PATCH",
        "/nodes/legacy",
        json!({"expected_version":1,"document":{"planning":"legacy notes"}}),
        200,
    );
    assert!(ready(&mut host, "legacy"));
    host.invoke(ROOT,"PATCH","/nodes/legacy",json!({"expected_version":2,"document":{"ticket_schema_version":2,"planning_maturity":plan("captured","outcome")}}),400);
}

#[test]
fn planning_maturity_watchers_wake_on_promotion_only() {
    let mut host = Host::new();
    host.bootstrap();
    let notified = |host: &Host| {
        tixology_domain::drain_watch_events(&Sql(&host.conn, None))
            .unwrap()
            .iter()
            .any(|event| event.id == "goal" && event.status == "ready")
    };
    add(
        &mut host,
        "goal",
        "/task/goal/",
        plan("scoping", "action"),
        201,
    );
    assert!(!notified(&host));
    host.invoke(
        ROOT,
        "PATCH",
        "/nodes/goal",
        json!({"expected_version":1,"document":{"planning_maturity":plan("executable","action")}}),
        200,
    );
    assert!(notified(&host));
}
