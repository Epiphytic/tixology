use super::*;

const TASK: &str = "/tasks/output/policy";
const CAPABILITY: &str = "https://example.test/ontology#Output";

fn setup() -> Host {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/nodes",
        json!({"id":"output","path":"/task/build/output/","title":"Fix output",
            "document":{"description":"Edit src/out.rs and `Cargo.toml`.",
                        "criteria":["Check `tests/outputs/nested/case.txt`."],
                        "affected":{"files":["./migrations/0001_add.sql"],
                                    "components":["output"], "capabilities":[CAPABILITY]}}}),
        201,
    );
    host
}

fn promote(host: &mut Host, id: &str, selector: Value, requirements: Value) -> Value {
    host.invoke(
        ROOT,
        "POST",
        &format!("/rules/{id}/promote"),
        json!({"expected_revision":0,"selector":selector,"requirements":requirements}),
        201,
    )
}

fn read(host: &mut Host, actor: &str) -> Value {
    host.invoke(actor, "GET", TASK, Value::Null, 200)
}

#[test]
fn knowledge_policy_matches_explicit_selectors_and_combines_requirements_before_claim() {
    let mut host = setup();
    host.conn
        .execute_batch(
            "INSERT INTO workflow_phases (id,path) VALUES ('build','/task/build/');
         INSERT INTO workflow_phase_members (phase_id,task_id) VALUES ('build','output');",
        )
        .unwrap();
    let paired = json!({"kind":"paired_file_edit","file":"docs/out.md"});
    for (id, selector, requirement) in [
        (
            "project",
            json!({"project":"alpha"}),
            json!({"kind":"approval","approval":"release"}),
        ),
        (
            "phase",
            json!({"phase":"build"}),
            json!({"kind":"follow_up_ticket","ticket":"release"}),
        ),
        (
            "ticket",
            json!({"ticket":"output"}),
            json!({"kind":"permission","action":"write","path":"/task/build/"}),
        ),
        (
            "capability",
            json!({"capability":CAPABILITY}),
            paired.clone(),
        ),
        ("component", json!({"component":"output"}), paired.clone()),
        ("file", json!({"file":"src/out.rs"}), paired.clone()),
        ("root-file", json!({"file":"Cargo.toml"}), paired.clone()),
        (
            "glob",
            json!({"path_pattern":"tests/**/*.txt"}),
            json!({"kind":"test","test":"cargo test --test output"}),
        ),
        (
            "migration",
            json!({"file":"migrations/0001_add.sql"}),
            json!({"kind":"migration","migration":"apply to both hosts"}),
        ),
        (
            "conjunction",
            json!({"ticket":"other","file":"src/out.rs"}),
            json!({"kind":"test","test":"wrong ticket"}),
        ),
        (
            "other-component",
            json!({"component":"other"}),
            json!({"kind":"test","test":"wrong component"}),
        ),
        (
            "other-capability",
            json!({"capability":"urn:capability:other"}),
            json!({"kind":"test","test":"wrong capability"}),
        ),
        (
            "one-segment",
            json!({"path_pattern":"tests/*.txt"}),
            json!({"kind":"test","test":"wrong path"}),
        ),
        (
            "file-and-glob",
            json!({"file":"src/out.rs","path_pattern":"tests/**"}),
            json!({"kind":"test","test":"wrong second path"}),
        ),
    ] {
        promote(&mut host, id, selector, json!([requirement]));
    }
    let reply = read(&mut host, ROOT);
    assert_eq!(
        reply["paths"],
        json!([
            "Cargo.toml",
            "migrations/0001_add.sql",
            "src/out.rs",
            "tests/outputs/nested/case.txt"
        ])
    );
    assert_eq!(reply["rules"].as_array().unwrap().len(), 9, "{reply}");
    let requirements = reply["requirements"].as_array().unwrap();
    assert_eq!(requirements.len(), 6, "{reply}");
    let pair = requirements
        .iter()
        .find(|row| row["kind"] == "paired_file_edit")
        .unwrap();
    assert_eq!(
        pair["sources"],
        json!([
            {"id":"capability","revision":1}, {"id":"component","revision":1},
            {"id":"file","revision":1}, {"id":"root-file","revision":1}
        ])
    );
    assert_eq!(reply["ready"], true);
}

#[test]
fn knowledge_policy_requires_deliberate_promotion_and_reports_conflicting_or_unavailable_requirements()
 {
    let mut host = setup();
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant(
            "task-writer",
            "root-task",
            CHILD,
            "/task/build/",
            &["read", "write", "claim"],
        ),
        201,
    );
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant(
            "one-rule",
            "root-spec",
            CHILD,
            "/spec/rules/narrow/",
            &["read", "write"],
        ),
        201,
    );
    let input = json!({"expected_revision":0,"selector":{"ticket":"output"},"requirements":[{"kind":"test","test":"command"}]});
    host.invoke(CHILD, "POST", "/rules/narrow/promote", input.clone(), 403);
    host.invoke(CHILD, "POST", "/nodes", json!({"id":"narrow","path":"/spec/rules/narrow/","title":"Informal rule","document":{"format":"policy-v1","kind":"rule","votes":100,"selector":input["selector"],"requirements":input["requirements"]}}), 201);
    host.invoke(ROOT, "POST", "/nodes", json!({"id":"memory","path":"/history/memory/","title":"Observation","document":{"format":"memory-v1","votes":100,"requirements":input["requirements"]}}), 201);
    assert_eq!(read(&mut host, CHILD)["rules"], json!([]));
    promote(
        &mut host,
        "narrow",
        json!({"ticket":"output"}),
        json!([
            {"kind":"test","test":"command"},
            {"kind":"permission","action":"write","path":"/spec/repository/"}
        ]),
    );
    let missing_permission = read(&mut host, CHILD);
    assert_eq!(missing_permission["ready"], false);
    assert_eq!(
        missing_permission["missing_permissions"][0]["path"],
        "/spec/repository/"
    );
    promote(
        &mut host,
        "private",
        json!({"ticket":"output"}),
        json!([
            {"kind":"test","test":"command","effect":"forbid"}
        ]),
    );
    let root = read(&mut host, ROOT);
    assert_eq!(root["ready"], false);
    assert_eq!(root["conflicts"][0]["kind"], "test");
    let denied = host.invoke(CHILD, "GET", TASK, Value::Null, 403);
    assert!(!denied.to_string().contains("private"), "{denied}");
    host.invoke(GRANDCHILD, "GET", TASK, Value::Null, 404);
}

#[test]
fn knowledge_policy_resolves_effective_revisions_expiry_and_revocation() {
    let mut host = setup();
    let revision = |expected, start, expiry, test| {
        json!({
            "expected_revision":expected,"effective_at":start,"expires_at":expiry,
            "selector":{"ticket":"output"},"requirements":[{"kind":"test","test":test}]
        })
    };
    let route = "/rules/lifecycle/promote";
    host.invoke(
        ROOT,
        "POST",
        route,
        revision(0, 10, None::<i64>, "one"),
        201,
    );
    host.invoke(ROOT, "POST", route, revision(1, 12, Some(14), "two"), 201);
    host.invoke(ROOT, "POST", route, revision(1, 12, Some(15), "stale"), 409);
    assert_eq!(read(&mut host, ROOT)["requirements"][0]["test"], "one");
    host.now = 12;
    assert_eq!(read(&mut host, ROOT)["rules"][0]["revision"], 2);
    assert_eq!(read(&mut host, ROOT)["requirements"][0]["test"], "two");
    host.now = 14;
    assert_eq!(read(&mut host, ROOT)["rules"], json!([]));
    host.invoke(ROOT, "POST", route, revision(2, 15, None, "three"), 201);
    host.invoke(
        ROOT,
        "POST",
        "/rules/lifecycle/revoke",
        json!({"expected_revision":3}),
        201,
    );
    host.now = 15;
    assert_eq!(read(&mut host, ROOT)["rules"], json!([]));
    host.invoke(
        ROOT,
        "POST",
        route,
        revision(4, 15, None, "reinstated"),
        201,
    );
    assert_eq!(read(&mut host, ROOT)["rules"][0]["revision"], 5);
}

#[test]
fn knowledge_policy_checks_only_the_effective_ticket_revision() {
    let mut host = setup();
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant(
            "output-work",
            "root-task",
            CHILD,
            "/task/build/",
            &["read", "claim"],
        ),
        201,
    );
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant("policy-read", "root-spec", CHILD, "/spec/rules/", &["read"]),
        201,
    );
    for (id, file) in [
        ("original", "src/out.rs"),
        ("changed", "src/replacement.rs"),
    ] {
        promote(
            &mut host,
            id,
            json!({"file":file}),
            json!([{"kind":"test","test":id}]),
        );
    }
    let lease = host.invoke(
        CHILD,
        "POST",
        "/tasks/output/claim",
        json!({"lease_seconds":10}),
        200,
    );
    host.invoke(ROOT, "PATCH", "/nodes/output", json!({"revision":lease["revision"],"document":{"affected":{"files":["src/replacement.rs"]}}}), 200);
    let old = read(&mut host, CHILD);
    assert_eq!(old["revision"], 1);
    assert_eq!(old["rules"][0]["id"], "original");
    host.invoke(
        CHILD,
        "POST",
        "/tasks/output/ack",
        json!({"revision":2,"token":lease["token"]}),
        200,
    );
    let new = read(&mut host, CHILD);
    assert_eq!(new["revision"], 2);
    assert_eq!(new["rules"].as_array().unwrap().len(), 1);
    assert_eq!(new["rules"][0]["id"], "changed");
    host.invoke(ROOT, "POST", "/grants/policy-read/revoke", Value::Null, 200);
    host.invoke(CHILD, "GET", TASK, Value::Null, 403);
}

#[test]
fn knowledge_policy_resolves_file_locations_and_declared_affected_paths() {
    let mut host = setup();
    host.invoke(ROOT, "PATCH", "/nodes/output", json!({"expected_version":1,"document":{
        "description":"Fix src/line.rs:25:3 and `src/with spaces.rs`, using `cargo test`. See https://example.test/elsewhere.rs.",
        "affected":{"paths":["./scripts/build"]}
    }}), 200);
    promote(
        &mut host,
        "paths",
        json!({"path_pattern":"**"}),
        json!([{"kind":"test","test":"tests"}]),
    );
    assert_eq!(
        read(&mut host, ROOT)["paths"],
        json!(["scripts/build", "src/line.rs", "src/with spaces.rs"])
    );
    host.invoke(
        ROOT,
        "PATCH",
        "/nodes/output",
        json!({"expected_version":2,"document":{
            "affected":{"paths":["../outside.rs"]}
        }}),
        200,
    );
    host.invoke(ROOT, "GET", TASK, Value::Null, 409);
}
