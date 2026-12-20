mod common;

use common::Project;
use serde_json::json;

#[test]
fn preview_rolls_back_and_commit_replays_forward_references() {
    let p = Project::new();
    p.bootstrap();
    let mut body = json!({
        "version": 1, "operation_key": "release-1",
        "phase": {"id":"release","path":"/task/release/"},
        "tasks": [
            {"local_id":"ship","title":"Ship"},
            {"local_id":"build","title":"Build","priority":0}
        ],
        "relationships": [{"from":"ship","kind":"depends_on","to":{"local":"build"}}]
    });
    let preview = p.check(1, "POST", "/phases/plan/preview", Some(body.clone()), 200);
    let ship = preview["task_ids"]["ship"].as_str().unwrap();
    let build = preview["task_ids"]["build"].as_str().unwrap();
    p.check(1, "GET", &format!("/nodes/{ship}"), None, 404);
    body["expected_digest"] = preview["digest"].clone();
    let committed = p.check(1, "POST", "/phases/plan", Some(body.clone()), 201);
    assert_eq!(committed, preview);
    assert_eq!(
        p.check(1, "POST", "/phases/plan", Some(body), 201),
        committed
    );
    let ship = p.check(1, "GET", &format!("/nodes/{ship}"), None, 200);
    assert_eq!(ship["title"], "Ship");
    assert_eq!(ship["priority"], 10);
    assert_eq!(
        p.check(1, "GET", &format!("/nodes/{build}"), None, 200)["priority"],
        0
    );
}

fn plan(id: &str) -> serde_json::Value {
    json!({
        "version":1,"operation_key":id,"phase":{"id":id,"path":format!("/task/{id}/")},
        "tasks":[{"local_id":"one","title":"First"},{"local_id":"two","title":"Second"}]
    })
}

fn list(p: &Project, path: &str) -> serde_json::Value {
    p.check(1, "POST", "/tasks/list", Some(json!({"path":path})), 200)["items"].clone()
}

#[test]
fn late_graph_rejection_rolls_back_all_plan_writes() {
    let p = Project::new();
    p.bootstrap();
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":"withdrawn","path":"/task/withdrawn/","title":"Withdrawn"})),
        201,
    );
    let mut body = plan("new");
    body["relationships"] = json!([
        {"from":"one","kind":"references","to":{"local":"two"}},
        {"from":"two","kind":"depends_on","to":{"ticket":"withdrawn","expected_version":1}}
    ]);
    let preview = p.check(1, "POST", "/phases/plan/preview", Some(body.clone()), 200);
    body["expected_digest"] = preview["digest"].clone();
    p.check(1, "POST", "/tasks/withdrawn/resolve", Some(json!({
        "expected_version":1,"outcome":"obsolete","reason":"Withdrawn","evidence":["urn:fixture:withdrawn"]
    })), 200);
    let bytes = serde_json::to_vec(&body).unwrap();
    let auth = p.signed(1, "POST", "/phases/plan", &bytes);
    let rejected = p.send("POST", "/phases/plan", &bytes, Some(&auth));
    assert_eq!(rejected.0, 409, "{rejected:?}");
    assert!(
        rejected
            .1
            .contains("cannot establish graph solvability for this change")
    );
    assert_eq!(
        p.send("POST", "/phases/plan", &bytes, Some(&auth)),
        rejected
    );
    body.as_object_mut().unwrap().remove("expected_digest");
    let error = p.check(1, "POST", "/phases/plan/preview", Some(body.clone()), 409);
    assert_eq!(
        error["error"],
        "cannot establish graph solvability for this change"
    );
    assert_eq!(list(&p, "/task/new/"), json!([]));
    p.check(1, "GET", "/phases/new", None, 404);
    body.as_object_mut().unwrap().remove("relationships");
    let preview = p.check(1, "POST", "/phases/plan/preview", Some(body.clone()), 200);
    body["expected_digest"] = preview["digest"].clone();
    p.check(1, "POST", "/phases/plan", Some(body), 201);
    assert_eq!(list(&p, "/task/new/").as_array().unwrap().len(), 2);
}

#[test]
fn stale_ticket_version_and_stale_applicable_policy_leave_no_phase() {
    let p = Project::new();
    p.bootstrap();
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":"external","path":"/task/external/","title":"External"})),
        201,
    );
    let mut body = plan("new");
    body["relationships"] =
        json!([{"from":"one","kind":"depends_on","to":{"ticket":"external","expected_version":1}}]);
    let preview = p.check(1, "POST", "/phases/plan/preview", Some(body.clone()), 200);
    body["expected_digest"] = preview["digest"].clone();
    p.check(
        1,
        "PUT",
        "/nodes/external",
        Some(json!({"expected_version":1,"title":"Updated"})),
        200,
    );
    let error = p.check(1, "POST", "/phases/plan", Some(body.clone()), 409);
    assert_eq!(error["error"], "external ticket version changed");
    body["relationships"][0]["to"]["expected_version"] = json!(2);
    body.as_object_mut().unwrap().remove("expected_digest");
    let preview = p.check(1, "POST", "/phases/plan/preview", Some(body.clone()), 200);
    body["expected_digest"] = preview["digest"].clone();
    p.check(
        1,
        "POST",
        "/rules/require-document/promote",
        Some(json!({
            "expected_revision":0, "selector":{"ticket":preview["task_ids"]["two"]},
            "lifecycle":{"admission_fields":["description"]}
        })),
        201,
    );
    let error = p.check(1, "POST", "/phases/plan", Some(body.clone()), 409);
    assert_eq!(error["policy_findings"], json!(["missing_description"]));
    assert_eq!(error["local_id"], "two");
    assert_eq!(list(&p, "/task/new/"), json!([]));
    body["tasks"][1]["document"] = json!({"description":"We can now execute this."});
    body.as_object_mut().unwrap().remove("expected_digest");
    let current = p.check(1, "POST", "/phases/plan/preview", Some(body.clone()), 200);
    assert_ne!(current["digest"], preview["digest"]);
    body["expected_digest"] = current["digest"].clone();
    assert_eq!(p.check(1, "POST", "/phases/plan", Some(body), 201), current);
}

#[test]
fn concurrent_same_key_replays_and_competing_phase_stays_atomic() {
    use std::sync::Barrier;
    let p = Project::new();
    p.bootstrap();
    let mut same = plan("race");
    let preview = p.check(1, "POST", "/phases/plan/preview", Some(same.clone()), 200);
    same["expected_digest"] = preview["digest"].clone();
    let mut other = plan("race");
    other["operation_key"] = json!("competing-plan");
    other["tasks"][0]["title"] = json!("Competing first task");
    let proposal = p.check(1, "POST", "/phases/plan/preview", Some(other.clone()), 200);
    other["expected_digest"] = proposal["digest"].clone();
    let barrier = Barrier::new(3);
    let submit = |body: &serde_json::Value| {
        let bytes = serde_json::to_vec(body).unwrap();
        let auth = p.signed(1, "POST", "/phases/plan", &bytes);
        barrier.wait();
        let reply = p.send("POST", "/phases/plan", &bytes, Some(&auth));
        (
            reply.0,
            serde_json::from_str::<serde_json::Value>(&reply.1).unwrap(),
        )
    };
    let (a, b, c) = std::thread::scope(|scope| {
        let a = scope.spawn(|| submit(&same));
        let b = scope.spawn(|| submit(&same));
        let c = scope.spawn(|| submit(&other));
        (a.join().unwrap(), b.join().unwrap(), c.join().unwrap())
    });
    assert_eq!(a, b);
    match (a.0, c.0) {
        (201, 409) => assert_eq!(a.1, preview),
        (409, 201) => assert_eq!(c.1, proposal),
        _ => panic!("{a:?} {c:?}"),
    }
    assert_eq!(list(&p, "/task/race/").as_array().unwrap().len(), 2);
}

#[test]
fn milestones_reuse_phase_prerequisites_and_typed_lint() {
    let p = Project::new();
    p.bootstrap();
    p.check(
        1,
        "POST",
        "/phases",
        Some(json!({"id":"producer","path":"/task/producer/"})),
        201,
    );
    p.check(
        1,
        "POST",
        "/phases",
        Some(json!({"id":"another","path":"/task/another/"})),
        201,
    );
    let mut body = plan("new");
    body["milestones"] = json!([
        {"local_id":"producer-verified","producer_phase":"producer","expected_revision":null},
        {"local_id":"another-verified","producer_phase":"another","expected_revision":null}
    ]);
    body["tasks"][1]["document"] = json!({"issue_type":"bug","draft":false});
    let invalid = p.check(1, "POST", "/phases/plan/preview", Some(body.clone()), 422);
    assert_eq!(invalid["findings"].as_array().unwrap().len(), 3);
    body["tasks"][1]["document"] = json!({
        "issue_type":"bug", "reproduction":["Make a request."],
        "actual_behavior":"Wrong response.", "expected_behavior":"Correct response."
    });
    let preview = p.check(1, "POST", "/phases/plan/preview", Some(body.clone()), 200);
    body["expected_digest"] = preview["digest"].clone();
    assert_eq!(p.check(1, "POST", "/phases/plan", Some(body), 201), preview);
    let id = preview["task_ids"]["one"].as_str().unwrap();
    p.check(
        1,
        "POST",
        &format!("/tasks/{id}/claim"),
        Some(json!({"lease_seconds":300})),
        409,
    );
    assert_eq!(
        preview["milestones"]["producer-verified"]["producer_id"],
        "producer"
    );
}

#[test]
fn solvable_admission_uses_the_final_workflow_package() {
    let p = Project::new();
    p.bootstrap();
    let body = plan("managed");
    let current = p.check(1, "POST", "/phases/plan/preview", Some(body.clone()), 200);
    let digest = "a23e82757619c128e391360eac49c0105d5c7f0a9de81d1e2aafba3b420bba4c";
    let mut managed = body.clone();
    managed["tasks"][1]["workflow_digest"] = json!(digest);
    let data = serde_json::to_vec(&managed).unwrap();
    let route = "/phases/plan/preview";
    let auth = p.signed(1, "POST", route, &data);
    let (status, reply) = p.send("POST", route, &data, Some(&auth));
    let reply = serde_json::from_str::<serde_json::Value>(&reply).unwrap();
    let preview_host = match status {
        200 => {
            assert_eq!(reply["admissions"]["two"]["workflow"]["digest"], digest);
            true
        }
        409 => {
            assert_eq!(
                reply["error"],
                "new workflow pins require a workflow-role-preview host"
            );
            false
        }
        _ => panic!("{status}: {reply}"),
    };
    p.check(
        1,
        "POST",
        "/rules/managed-solvability/promote",
        Some(json!({
            "expected_revision":0, "selector":{"ticket":current["task_ids"]["two"]},
            "lifecycle":{"require_solvability":true}
        })),
        201,
    );
    p.check(1, "POST", "/phases/plan/preview", Some(body.clone()), 200);
    let error = p.check(1, "POST", "/phases/plan/preview", Some(managed), 409);
    if preview_host {
        assert_eq!(
            error["policy_findings"],
            json!(["task_solvability_unconfirmed"]),
            "{error}"
        );
    } else {
        assert_eq!(
            error["error"],
            "new workflow pins require a workflow-role-preview host"
        );
    }
    assert_eq!(list(&p, "/task/managed/"), json!([]));
}

#[test]
fn replay_requires_current_read_authority_and_never_exposes_hidden_targets() {
    let p = Project::new();
    p.bootstrap();
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":"private","path":"/task/private/","title":"Private"})),
        201,
    );
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id":"manager","parent_id":"root-task","recipient":common::pubkey(2),
            "branch":"/task/new/","actions":["read","write","approve"]
        })),
        201,
    );
    p.check(
        1,
        "POST",
        "/phases/authority",
        Some(json!({"grant":"manager"})),
        201,
    );
    let mut body = plan("new");
    body["relationships"] =
        json!([{"from":"one","kind":"references","to":{"ticket":"private","expected_version":1}}]);
    let hidden = p.check(2, "POST", "/phases/plan/preview", Some(body.clone()), 404);
    body["relationships"][0]["to"]["ticket"] = json!("missing");
    let missing = p.check(2, "POST", "/phases/plan/preview", Some(body.clone()), 404);
    assert_eq!(hidden, missing);
    body["relationships"][0]["to"]["ticket"] = json!("private");
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id":"temporary-read","parent_id":"root-task","recipient":common::pubkey(2),
            "branch":"/task/private/","actions":["read"]
        })),
        201,
    );
    let preview = p.check(2, "POST", "/phases/plan/preview", Some(body.clone()), 200);
    body["expected_digest"] = preview["digest"].clone();
    let data = serde_json::to_vec(&body).unwrap();
    let auth = p.signed(2, "POST", "/phases/plan", &data);
    let first = p.send("POST", "/phases/plan", &data, Some(&auth));
    assert_eq!(first.0, 201, "{first:?}");
    assert_eq!(p.send("POST", "/phases/plan", &data, Some(&auth)), first);
    let mut changed = body.clone();
    changed["tasks"][0]["title"] = json!("Different work");
    let changed = p.check(2, "POST", "/phases/plan", Some(changed), 409);
    assert_eq!(
        changed["error"],
        "operation key was used for a different phase plan"
    );
    p.check(1, "POST", "/grants/temporary-read/revoke", None, 200);
    assert_eq!(p.check(2, "POST", "/phases/plan", Some(body), 404), hidden);
    assert_eq!(p.send("POST", "/phases/plan", &data, Some(&auth)).0, 404);
    assert_eq!(list(&p, "/task/new/").as_array().unwrap().len(), 2);
}

#[test]
#[ignore = "timed signed workload for the native and workerd test hosts"]
fn profile_phase_plan() {
    use std::time::Instant;
    let p = Project::new();
    p.bootstrap();
    for (task_count, edge_count, milestone_count) in [(8, 24, 4), (64, 256, 32)] {
        for offset in 0..milestone_count {
            let id = format!("producer-{task_count}-{offset}");
            p.check(
                1,
                "POST",
                "/phases",
                Some(json!({"id":id,"path":format!("/task/{id}/")})),
                201,
            );
        }
        let name = format!("measure-{task_count}");
        let mut body = plan(&name);
        body["tasks"] = json!(
            (0..task_count)
                .map(|id| json!({
                    "local_id":format!("t-{id}"),"title":format!("Work item {id}")
                }))
                .collect::<Vec<_>>()
        );
        let relationships: Vec<_> = (1..task_count)
            .flat_map(|from| {
                (0..from).rev().take(8).map(move |to| json!({
                "from":format!("t-{from}"),"kind":"depends_on","to":{"local":format!("t-{to}")}
            }))
            })
            .take(edge_count)
            .collect();
        assert_eq!(relationships.len(), edge_count);
        body["relationships"] = json!(relationships);
        body["milestones"] = json!((0..milestone_count).map(|offset| json!({
            "local_id":format!("g-{offset}"),"producer_phase":format!("producer-{task_count}-{offset}"),
            "expected_revision":null
        })).collect::<Vec<_>>());
        let start = Instant::now();
        let preview = p.check(1, "POST", "/phases/plan/preview", Some(body.clone()), 200);
        let preview_ms = start.elapsed().as_millis();
        let bytes = serde_json::to_vec(&preview).unwrap().len();
        body["expected_digest"] = preview["digest"].clone();
        let start = Instant::now();
        let applied = p.check(1, "POST", "/phases/plan", Some(body), 201);
        let apply_ms = start.elapsed().as_millis();
        assert_eq!(applied, preview);
        println!(
            "tasks={task_count} edges={edge_count} milestones={milestone_count} preview_ms={preview_ms} apply_ms={apply_ms} response_bytes={bytes}"
        );
    }
    let mut excess = plan("too-many");
    excess["tasks"] = json!(vec![json!({"local_id":"t","title":"Work"}); 65]);
    p.check(1, "POST", "/phases/plan/preview", Some(excess), 413);
}

#[test]
fn preview_and_apply_reject_unknown_top_level_fields() {
    let p = Project::new();
    p.bootstrap();
    let mut body = plan("unknown-field");
    let preview = p.check(1, "POST", "/phases/plan/preview", Some(body.clone()), 200);
    body["milestone"] = json!([{"local_id":"gate","producer_phase":"external"}]);
    p.check(1, "POST", "/phases/plan/preview", Some(body.clone()), 400);
    body["expected_digest"] = preview["digest"].clone();
    p.check(1, "POST", "/phases/plan", Some(body.clone()), 400);
    p.check(1, "GET", "/phases/unknown-field", None, 404);
    body.as_object_mut().unwrap().remove("milestone");
    assert_eq!(p.check(1, "POST", "/phases/plan", Some(body), 201), preview);
}
