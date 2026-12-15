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

#[test]
fn knowledge_policy_skips_unmatched_globs_before_counting_applicable_rules() {
    let mut host = setup();
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant("output-read", "root-task", CHILD, "/task/build/", &["read"]),
        201,
    );
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant(
            "winner-read",
            "root-spec",
            CHILD,
            "/spec/rules/z-winner/",
            &["read"],
        ),
        201,
    );
    for index in 0..257 {
        promote(
            &mut host,
            &format!("irrelevant-{index:03}"),
            json!({"path_pattern":format!("unrelated-{index}/**")}),
            json!([{"kind":"test","test":"irrelevant"}]),
        );
    }
    promote(
        &mut host,
        "z-winner",
        json!({"path_pattern":"src/*.rs"}),
        json!([{"kind":"test","test":"winner"}]),
    );
    let response = read(&mut host, CHILD);
    assert_eq!(response["rules"].as_array().unwrap().len(), 1);
    assert_eq!(response["rules"][0]["id"], "z-winner");
}

#[test]
fn knowledge_policy_excludes_prose_versions_and_abbreviations_from_path_limits() {
    let mut host = setup();
    let versions = (0..257)
        .map(|index| format!("v1.{index}.2"))
        .collect::<Vec<_>>()
        .join(" ");
    host.invoke(ROOT, "PATCH", "/nodes/output", json!({"expected_version":1,"document":{
        "description": format!("Earlier versions, e.g. {versions}. Update patch.rs, `v1.2`, `renderer`, ./e.g, 1.2-config/entry.rs, config-1.2.ini, v1.2-config.rs and `trailing.`."),
        "affected":{"files":["settings"]}
    }}), 200);
    for (rule, file) in [
        ("path", "patch.rs"),
        ("version-file", "v1.2"),
        ("extensionless", "renderer"),
        ("abbr-file", "e.g"),
        ("declared", "settings"),
    ] {
        promote(
            &mut host,
            rule,
            json!({"file":file}),
            json!([{"kind":"test","test":rule}]),
        );
    }
    let response = read(&mut host, ROOT);
    assert_eq!(
        response["paths"],
        json!([
            "1.2-config/entry.rs",
            "config-1.2.ini",
            "e.g",
            "patch.rs",
            "renderer",
            "settings",
            "trailing.",
            "v1.2",
            "v1.2-config.rs"
        ])
    );
    assert_eq!(response["requirements"].as_array().unwrap().len(), 5);
    let named_paths = (0..257)
        .map(|index| format!("src/{index}.rs"))
        .collect::<Vec<_>>()
        .join(" ");
    host.invoke(
        ROOT,
        "PATCH",
        "/nodes/output",
        json!({"expected_version":2,"document":{
            "description": format!("Review {named_paths}.")
        }}),
        200,
    );
    host.invoke(ROOT, "GET", TASK, Value::Null, 409);
}

#[test]
fn knowledge_policy_keeps_forbid_only_requirements_without_a_conflict() {
    let mut host = setup();
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant("output-read", "root-task", CHILD, "/task/build/", &["read"]),
        201,
    );
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant("policy-read", "root-spec", CHILD, "/spec/rules/", &["read"]),
        201,
    );
    promote(
        &mut host,
        "restriction",
        json!({"ticket":"output"}),
        json!([
            {"kind":"permission","action":"write","path":"/spec/repository/","effect":"forbid"},
            {"kind":"permission","action":"write","path":"/spec/repository/","effect":"forbid"}
        ]),
    );
    let response = read(&mut host, CHILD);
    assert_eq!(response["ready"], true);
    assert_eq!(response["conflicts"], json!([]));
    assert_eq!(response["missing_permissions"], json!([]));
    assert_eq!(
        response["requirements"],
        json!([
            {"kind":"permission","action":"write","path":"/spec/repository/","effect":"forbid",
             "sources":[{"id":"restriction","revision":1}]}
        ])
    );
}

#[test]
fn knowledge_policy_revokes_a_scheduled_revision_and_does_not_restore_its_predecessor() {
    let mut host = setup();
    promote(
        &mut host,
        "scheduled",
        json!({"ticket":"output"}),
        json!([{"kind":"test","test":"original"}]),
    );
    host.invoke(
        ROOT,
        "POST",
        "/rules/scheduled/promote",
        json!({
            "expected_revision":1,"effective_at":15,"selector":{"ticket":"output"},
            "requirements":[{"kind":"test","test":"future"}]
        }),
        201,
    );
    assert_eq!(read(&mut host, ROOT)["requirements"][0]["test"], "original");
    host.invoke(
        ROOT,
        "POST",
        "/rules/scheduled/revoke",
        json!({"expected_revision":2}),
        201,
    );
    assert_eq!(read(&mut host, ROOT)["rules"], json!([]));
    host.now = 15;
    assert_eq!(read(&mut host, ROOT)["rules"], json!([]));
}

#[test]
fn knowledge_policy_fails_closed_when_the_candidate_scan_exceeds_its_limit() {
    let mut host = setup();
    host.conn.execute_batch(
        "WITH RECURSIVE seq(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM seq WHERE n<2048)
         INSERT INTO knowledge_policy_revisions (id, revision, effective_at, policy, actor, event_id, recorded_at)
         SELECT printf('candidate-%04d', n), 1, 10,
                '{\"selector\":{\"path_pattern\":\"unrelated/**\"},\"requirements\":[{\"kind\":\"test\",\"test\":\"irrelevant\"}]}',
                'fixture', printf('fixture-%04d', n), 10 FROM seq;",
    ).unwrap();
    assert_eq!(read(&mut host, ROOT)["rules"], json!([]));
    promote(
        &mut host,
        "last-candidate",
        json!({"path_pattern":"unrelated/**"}),
        json!([{"kind":"test","test":"irrelevant"}]),
    );
    let error = host.invoke(ROOT, "GET", TASK, Value::Null, 409);
    assert_eq!(error["error"], "policy candidate scan exceeds limits");
}
