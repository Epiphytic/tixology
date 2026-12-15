mod common;

use common::Project;
use serde_json::{Value, json};

fn task(p: &Project, id: &str, path: &str) {
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":id,"path":path,"title":id})),
        201,
    );
}

fn edge(from: &str, to: &str) -> Value {
    json!({"kind":"depends_on","from_id":from,"to_id":to})
}

fn resolution(outcome: &str, target: Option<&str>) -> Value {
    json!({"expected_version":1,"outcome":outcome,"target":target,
        "reason":"Reviewed evidence","evidence":["urn:fixture:guard"]})
}

fn post(p: &Project, path: &str, data: &Value) -> (u16, Value) {
    let data = serde_json::to_vec(data).unwrap();
    let auth = p.signed(1, "POST", path, &data);
    let (status, body) = p.send("POST", path, &data, Some(&auth));
    (
        status,
        serde_json::from_str(&body).unwrap_or_else(|_| panic!("{status}: {body}")),
    )
}

#[test]
fn denied_resolution_rolls_back_event_and_does_not_replace_work() {
    let p = Project::new();
    p.bootstrap();
    for id in ["consumer", "original", "replacement"] {
        task(&p, id, &format!("/task/{id}/"));
    }
    p.check(1, "POST", "/edges", Some(edge("consumer", "original")), 201);
    let before = p.check(1, "GET", "/tasks/original/status", None, 200);
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id":"scoped-writer","parent_id":"root-task","recipient":common::pubkey(2),
            "branch":"/task/original/","actions":["read","write"]
        })),
        201,
    );
    let scoped = p.check(
        2,
        "POST",
        "/tasks/original/resolve",
        Some(resolution("obsolete", None)),
        409,
    );
    assert_eq!(
        scoped,
        json!({"error":"cannot establish graph solvability for this change"})
    );

    let data = serde_json::to_vec(&resolution("duplicate", Some("replacement"))).unwrap();
    let route = "/tasks/original/resolve";
    let auth = p.signed(1, "POST", route, &data);
    let denied = p.send("POST", route, &data, Some(&auth));
    assert_eq!(denied.0, 409, "{denied:?}");
    assert_eq!(p.send("POST", route, &data, Some(&auth)), denied);
    assert_eq!(
        p.check(1, "GET", "/tasks/original/status", None, 200),
        before
    );
    assert_eq!(
        p.check(1, "GET", "/tasks/original/resolution", None, 200)["history"],
        json!([])
    );
    assert_eq!(
        p.check(1, "GET", "/tasks/replacement/resolution", None, 200)["reverse"],
        json!([])
    );
}

#[test]
fn concurrent_resolution_and_dependency_cannot_both_commit() {
    let p = Project::new();
    p.bootstrap();
    task(&p, "consumer", "/task/consumer/");
    task(&p, "producer", "/task/producer/");
    let start = std::sync::Barrier::new(2);
    let (dependency, resolution) = std::thread::scope(|scope| {
        let dependency = scope.spawn(|| {
            start.wait();
            post(&p, "/edges", &edge("consumer", "producer"))
        });
        let resolution = scope.spawn(|| {
            start.wait();
            post(&p, "/tasks/producer/resolve", &resolution("obsolete", None))
        });
        (dependency.join().unwrap(), resolution.join().unwrap())
    });
    assert!(
        matches!((dependency.0, resolution.0), (201, 409) | (409, 200)),
        "{dependency:?} {resolution:?}"
    );
    assert_ne!(
        p.check(1, "POST", "/graph/check", Some(json!({})), 200)["current"]["outcome"],
        "infeasible"
    );
}

fn import(destination: &str, records: Value) -> Value {
    json!({"format":"beads","source":"guard-fixture","destination":destination,
        "policy":"trust_import","content":records.to_string()})
}

fn only_task(p: &Project, path: &str) -> String {
    p.check(1, "POST", "/tasks/list", Some(json!({"path":path})), 200)["items"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn import_checks_mixed_edges_after_materializing_the_entire_batch() {
    let p = Project::new();
    p.bootstrap();
    for (phase, title) in [("left", "Left fixture"), ("right", "Right fixture")] {
        let path = format!("/task/{phase}/");
        p.check(
            1,
            "POST",
            "/phases",
            Some(json!({"id":phase,"path":path})),
            201,
        );
        p.check(
            1,
            "POST",
            "/imports",
            Some(import(
                &path,
                json!({
                    "id":phase,"title":title,"status":"open"
                }),
            )),
            200,
        );
        p.check(
            1,
            "POST",
            &format!("/phases/{phase}/accept"),
            Some(json!({"tasks":[only_task(&p, &path)]})),
            200,
        );
    }
    let left = only_task(&p, "/task/left/");
    let right = only_task(&p, "/task/right/");
    p.check(
        1,
        "POST",
        "/phases/left/prerequisites",
        Some(json!({"phase":"right"})),
        201,
    );
    // Beads only checks the task-edge cycle. This back edge closes a cycle
    // through accepted membership and the cross-phase prerequisite.
    let candidate = import(
        "/task/right/",
        json!([
            {"id":"right","title":"Changed fixture","status":"open",
             "dependencies":[{"issue_id":"right","depends_on_id":left,"type":"blocks"}]},
            {"id":"sibling","title":"Must roll back","status":"open"}
        ]),
    );
    let before = p.check(1, "GET", &format!("/nodes/{right}"), None, 200);
    let (status, error) = post(&p, "/imports", &candidate);
    assert_eq!(status, 409, "{error}");
    assert_eq!(
        error["error"],
        "cannot establish graph solvability for this change"
    );
    assert_eq!(
        p.check(1, "GET", &format!("/nodes/{right}"), None, 200),
        before
    );
    assert_eq!(
        p.check(
            1,
            "POST",
            "/tasks/list",
            Some(json!({"path":"/task/right/"})),
            200
        )["total"],
        1
    );

    let forward = import(
        "/task/imported/",
        json!([
            {"id":"consumer","title":"Consumer fixture","status":"open",
             "dependencies":[{"issue_id":"consumer","depends_on_id":"producer","type":"blocks"}]},
            {"id":"producer","title":"Producer fixture","status":"open"}
        ]),
    );
    p.check(1, "POST", "/imports", Some(forward), 200);
    assert_eq!(
        p.check(
            1,
            "POST",
            "/tasks/list",
            Some(json!({"path":"/task/imported/"})),
            200
        )["total"],
        2
    );
}

#[test]
#[ignore = "profile the signed write guard separately"]
fn signed_graph_write_profile() {
    use std::time::Instant;

    let p = Project::new();
    p.bootstrap();
    for start in [0, 250] {
        let records = (start..start + 250)
            .map(|i| {
                let mut row = json!({"id":format!("task-{i:03}"),"title":"Profile task","status":"open"});
                if i % 5 == 1 {
                    row["dependencies"] = json!([
                        {"issue_id":format!("task-{i:03}"),"depends_on_id":format!("task-{:03}", i - 1),"type":"blocks"}
                    ]);
                }
                row
            })
            .collect::<Vec<_>>();
        p.check(
            1,
            "POST",
            "/imports",
            Some(import("/task/profile/", json!(records))),
            200,
        );
    }
    let mut micros = Vec::new();
    for i in 0..15 {
        let id = format!("profile-{i}");
        let begin = Instant::now();
        task(&p, &id, &format!("/task/profile-other/{id}/"));
        micros.push(begin.elapsed().as_micros());
    }
    micros.sort_unstable();
    println!(
        "signed guard: 500 existing tasks, 100 edges, 15 node writes, median={} us, max={} us",
        micros[micros.len() / 2],
        micros[micros.len() - 1]
    );
}

#[test]
fn phase_creation_cannot_enroll_a_stranded_accepted_task() {
    let p = Project::new();
    p.bootstrap();
    task(&p, "required", "/task/proposed/required/");
    let previous = p.check(
        1,
        "POST",
        "/tasks/required/resolve",
        Some(resolution("obsolete", None)),
        200,
    );
    let phase = json!({"id":"proposed","path":"/task/proposed/"});
    let (status, error) = post(&p, "/phases", &phase);
    assert_eq!(status, 409, "{error}");
    assert_eq!(
        error["error"],
        "cannot establish graph solvability for this change"
    );
    p.check(1, "GET", "/phases/proposed", None, 404);

    let mut reopened = resolution("reopened", None);
    reopened["expected_resolution"] = previous["current"]["event_id"].clone();
    p.check(1, "POST", "/tasks/required/resolve", Some(reopened), 200);
    p.check(1, "POST", "/phases", Some(phase), 201);
    p.check(
        1,
        "POST",
        "/phases/proposed/accept",
        Some(json!({"tasks":["required"]})),
        200,
    );
}

#[test]
fn withdrawing_an_ordinary_revision_preserves_the_effective_work_and_lease() {
    let p = Project::new();
    p.bootstrap();
    task(&p, "withdraw", "/task/withdraw/");
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id":"worker", "parent_id":"root-task", "recipient":common::pubkey(2),
            "branch":"/task/withdraw/", "actions":["read","claim"]
        })),
        201,
    );
    let lease = p.check(
        2,
        "POST",
        "/tasks/withdraw/claim",
        Some(json!({"lease_seconds":60})),
        200,
    );
    p.check(
        1,
        "PATCH",
        "/nodes/withdraw",
        Some(json!({"revision":lease["revision"],"title":"Pending proposal"})),
        200,
    );
    let withdrawn = p.check(
        1,
        "POST",
        "/tasks/withdraw/withdraw",
        Some(json!({"revision":2})),
        200,
    );
    assert_eq!(withdrawn["revision"], lease["revision"]);
    assert!(withdrawn["pending_revision"].is_null());
    let completed = p.check(
        2,
        "POST",
        "/tasks/withdraw/complete",
        Some(json!({"token":lease["token"],"revision":lease["revision"]})),
        200,
    );
    assert_eq!(completed["title"], "withdraw");
}
