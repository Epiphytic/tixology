mod common;
#[allow(dead_code)]
#[path = "common/socket.rs"]
mod socket;

use common::{Project, pubkey};
use serde_json::{Value, json};

fn post(p: &Project, key: u8, route: &str, body: Value, status: u16) -> Value {
    p.check(key, "POST", route, Some(body), status)
}

fn phase(p: &Project, id: &str, path: &str) {
    post(p, 1, "/phases", json!({"id":id,"path":path}), 201);
}

fn task(p: &Project, id: &str, path: &str) {
    post(p, 1, "/nodes", json!({"id":id,"path":path,"title":id}), 201);
}

fn ready(p: &Project, id: &str) -> bool {
    p.check(1, "GET", "/tasks/ready", None, 200)
        .as_array()
        .unwrap()
        .iter()
        .any(|task| task["id"] == id)
}

fn progress(
    p: &Project,
    phase: &str,
    expected: Option<&str>,
    revision: &str,
    stage: &str,
) -> Value {
    post(
        p,
        1,
        &format!("/phases/{phase}/progress"),
        json!({"expected_revision":expected,"revision":revision,"stage":stage,"evidence":"evidence"}),
        200,
    )
}

#[test]
fn accepted_phase_requires_explicit_acceptance_for_each_new_member() {
    let p = Project::new();
    p.bootstrap();
    phase(&p, "release", "/task/release/");
    task(&p, "first", "/task/release/first/");
    task(&p, "other", "/task/release/other/");
    assert!(!ready(&p, "first"));
    post(
        &p,
        1,
        "/tasks/first/claim",
        json!({"lease_seconds":60}),
        409,
    );
    post(
        &p,
        1,
        "/grants",
        json!({"id":"build","parent_id":"root-task","recipient":pubkey(2),
               "branch":"/task/release/","actions":["read","write","claim"]}),
        201,
    );
    post(
        &p,
        2,
        "/phases/release/accept",
        json!({"tasks":["first"]}),
        403,
    );
    post(&p, 2, "/tasks/first/accept", json!({}), 403);
    let accepted = post(
        &p,
        1,
        "/phases/release/accept",
        json!({"tasks":["first"]}),
        200,
    );
    let first = &accepted["tasks"][0];
    assert!(first["accepted_at"].as_i64().unwrap() > 0);
    assert_eq!(first["accepted_by"], pubkey(1));
    assert_eq!(post(&p, 1, "/tasks/first/accept", json!({}), 200), *first);
    assert!(ready(&p, "first"));
    assert!(!ready(&p, "other"));
    task(&p, "later", "/task/release/later/");
    assert!(!ready(&p, "later"));
    let claim = post(&p, 2, "/tasks/claim-next", json!({"lease_seconds":60}), 200);
    assert_eq!(claim["task"]["id"], "first");
    task(&p, "outside", "/task/outside/");
    post(
        &p,
        1,
        "/phases/release/accept",
        json!({"tasks":["later","outside"]}),
        409,
    );
    assert!(!ready(&p, "later"), "invalid batch must roll back");
    post(&p, 1, "/tasks/later/accept", json!({}), 200);
    assert!(ready(&p, "later"));
}

#[test]
fn inherited_review_release_is_edge_scoped_and_stales_on_revision_change() {
    let p = Project::new();
    p.bootstrap();
    for (id, path) in [
        ("producer", "/task/producer/"),
        ("consumer", "/task/consumer/"),
        ("nested", "/task/consumer/nested/"),
        ("sibling", "/task/sibling/"),
    ] {
        phase(&p, id, path);
    }
    for id in ["consumer", "sibling"] {
        post(
            &p,
            1,
            &format!("/phases/{id}/prerequisites"),
            json!({"phase":"producer"}),
            201,
        );
    }
    post(
        &p,
        1,
        "/phases/producer/prerequisites",
        json!({"phase":"consumer"}),
        409,
    );
    task(&p, "explicit", "/task/explicit/");
    task(&p, "dependent", "/task/consumer/nested/dependent/");
    task(&p, "waiting", "/task/consumer/nested/waiting/");
    task(&p, "neighbor", "/task/sibling/neighbor/");
    post(
        &p,
        1,
        "/phases/consumer/accept",
        json!({"tasks":["dependent","waiting"]}),
        200,
    );
    post(
        &p,
        1,
        "/phases/sibling/accept",
        json!({"tasks":["neighbor"]}),
        200,
    );
    post(
        &p,
        1,
        "/edges",
        json!({"from_id":"dependent","to_id":"explicit","kind":"depends_on"}),
        201,
    );
    let first = "1".repeat(40);
    let second = "2".repeat(40);
    progress(&p, "producer", None, &first, "review_approved");
    assert!(!ready(&p, "dependent"));
    assert!(!ready(&p, "waiting"));
    assert!(!ready(&p, "neighbor"));
    post(
        &p,
        1,
        "/phases/consumer/prerequisites/producer/override",
        json!({"revision":second,"reason":"wrong revision"}),
        409,
    );
    post(
        &p,
        1,
        "/phases/consumer/prerequisites/producer/override",
        json!({"revision":first,"reason":"Additive producer change"}),
        200,
    );
    assert!(
        !ready(&p, "dependent"),
        "explicit dependency is still outstanding"
    );
    post(
        &p,
        1,
        "/tasks/dependent/claim",
        json!({"lease_seconds":60}),
        409,
    );
    assert!(ready(&p, "waiting"));
    assert!(!ready(&p, "neighbor"), "override applies only to its edge");
    let lease = post(
        &p,
        1,
        "/tasks/explicit/claim",
        json!({"lease_seconds":60}),
        200,
    );
    post(
        &p,
        1,
        "/tasks/explicit/complete",
        json!({"token":lease["token"]}),
        200,
    );
    let claim = post(&p, 1, "/tasks/claim-next", json!({"lease_seconds":60}), 200);
    assert_eq!(claim["task"]["id"], "dependent");
    progress(&p, "producer", Some(&first), &second, "building");
    assert!(!ready(&p, "waiting"));
    post(
        &p,
        1,
        "/tasks/waiting/claim",
        json!({"lease_seconds":60}),
        409,
    );
    let comments = p.check(1, "GET", "/tasks/dependent/turns", None, 200);
    assert!(
        comments["updates"]
            .as_array()
            .unwrap()
            .iter()
            .any(|update| {
                update["comment"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("Phase prerequisite approval became stale")
            })
    );
    post(
        &p,
        1,
        "/tasks/dependent/heartbeat",
        json!({"token":claim["token"],"lease_seconds":60}),
        200,
    );
    post(
        &p,
        1,
        "/phases/producer/progress",
        json!({"expected_revision":first,"revision":first,
               "stage":"verified_integration","evidence":"outdated merge"}),
        409,
    );
    post(
        &p,
        1,
        "/phases/producer/progress",
        json!({"expected_revision":second,"revision":second,
               "stage":"verified_integration","evidence":"untrusted integration assertion"}),
        403,
    );
    progress(&p, "producer", Some(&second), &second, "review_approved");
    assert!(!ready(&p, "waiting"));
    post(
        &p,
        1,
        "/phases/consumer/prerequisites/producer/override",
        json!({"revision":second,"reason":"renewed review for changed producer"}),
        200,
    );
    assert!(ready(&p, "waiting"));
    assert!(!ready(&p, "neighbor"));
}

#[test]
fn scoped_worker_approval_requires_explicit_workflow_designation() {
    let p = Project::new();
    p.bootstrap();
    phase(&p, "release", "/task/release/");
    phase(&p, "other", "/task/other/");
    task(&p, "first", "/task/release/first/");
    for (key, id) in [(2, "build"), (3, "manager")] {
        post(
            &p,
            1,
            "/grants",
            json!({"id":id,"parent_id":"root-task","recipient":pubkey(key),
                   "branch":"/task/release/","actions":["read","write","claim","approve"]}),
            201,
        );
    }
    post(&p, 2, "/tasks/first/accept", json!({}), 403);
    post(&p, 2, "/phases/authority", json!({"grant":"build"}), 403);
    post(&p, 1, "/phases/authority", json!({"grant":"manager"}), 201);
    post(&p, 3, "/tasks/first/accept", json!({}), 200);
    post(&p, 3, "/phases/other/accept", json!({"tasks":[]}), 404);
    task(&p, "next", "/task/release/next/");
    p.check(1, "POST", "/grants/manager/revoke", None, 200);
    post(&p, 3, "/tasks/next/accept", json!({}), 404);
}

#[test]
fn inherited_and_explicit_edges_cannot_form_a_mixed_cycle() {
    let p = Project::new();
    p.bootstrap();
    phase(&p, "input", "/task/input/");
    phase(&p, "output", "/task/output/");
    phase(&p, "inner", "/task/input/inner/");
    task(&p, "origin", "/task/input/inner/origin/");
    task(&p, "target", "/task/output/target/");
    post(
        &p,
        1,
        "/phases/inner/prerequisites",
        json!({"phase":"input"}),
        409,
    );
    post(
        &p,
        1,
        "/phases/output/prerequisites",
        json!({"phase":"input"}),
        201,
    );
    post(
        &p,
        1,
        "/edges",
        json!({"from_id":"origin","to_id":"target","kind":"depends_on"}),
        409,
    );
    post(
        &p,
        1,
        "/phases/input/prerequisites",
        json!({"phase":"inner"}),
        409,
    );
    phase(&p, "early", "/task/early/");
    phase(&p, "late", "/task/late/");
    task(&p, "first", "/task/early/first/");
    task(&p, "last", "/task/late/last/");
    post(
        &p,
        1,
        "/edges",
        json!({"from_id":"first","to_id":"last","kind":"depends_on"}),
        201,
    );
    post(
        &p,
        1,
        "/phases/late/prerequisites",
        json!({"phase":"early"}),
        409,
    );
}

#[test]
fn scoped_task_watch_wakes_only_after_phase_release() {
    let p = Project::new();
    p.bootstrap();
    phase(&p, "producer", "/task/producer/");
    phase(&p, "consumer", "/task/consumer/");
    post(
        &p,
        1,
        "/phases/consumer/prerequisites",
        json!({"phase":"producer"}),
        201,
    );
    task(&p, "marker", "/task/marker/");
    post(
        &p,
        1,
        "/grants",
        json!({"id":"observe","parent_id":"root-task","recipient":pubkey(2),
               "branch":"/task/","actions":["read","claim"]}),
        201,
    );
    let mut watch = socket::Watch::connect(&p, 2, "/watch?queue=tasks");
    task(&p, "consumer-task", "/task/consumer/task/");
    post(&p, 1, "/tasks/consumer-task/accept", json!({}), 200);
    assert!(!ready(&p, "consumer-task"));
    post(
        &p,
        1,
        "/tasks/marker/reassign",
        json!({"assignee":pubkey(2)}),
        200,
    );
    assert_eq!(
        watch.event()["id"],
        "marker",
        "a blocked task must not emit a ready event"
    );
    let revision = "a".repeat(40);
    progress(&p, "producer", None, &revision, "review_approved");
    post(
        &p,
        1,
        "/phases/consumer/prerequisites/producer/override",
        json!({"revision":revision,"reason":"review approval"}),
        200,
    );
    assert_eq!(watch.event()["id"], "consumer-task");
    let claim = post(&p, 2, "/tasks/claim-next", json!({"lease_seconds":60}), 200);
    assert_eq!(claim["task"]["id"], "consumer-task");
}

#[test]
fn an_empty_nested_phase_inherits_ancestral_cycle_constraints() {
    let p = Project::new();
    p.bootstrap();
    for (id, path) in [
        ("outer", "/task/outer/"),
        ("inner", "/task/outer/inner/"),
        ("peer", "/task/peer/"),
        ("parent", "/task/parent/"),
        ("child", "/task/parent/child/"),
        ("sibling", "/task/sibling/"),
    ] {
        phase(&p, id, path);
    }
    for (consumer, producer, status) in [
        ("outer", "peer", 201),
        ("peer", "inner", 409),
        ("sibling", "child", 201),
        ("parent", "sibling", 409),
    ] {
        post(
            &p,
            1,
            &format!("/phases/{consumer}/prerequisites"),
            json!({"phase":producer}),
            status,
        );
    }
}

#[test]
fn a_parent_phase_waits_on_its_empty_inner_phases_for_cycle_checks() {
    let p = Project::new();
    p.bootstrap();
    for (id, path) in [
        ("outer", "/task/outer/"),
        ("inner", "/task/outer/inner/"),
        ("peer", "/task/peer/"),
    ] {
        phase(&p, id, path);
    }
    post(
        &p,
        1,
        "/phases/peer/prerequisites",
        json!({"phase":"outer"}),
        201,
    );
    post(
        &p,
        1,
        "/phases/inner/prerequisites",
        json!({"phase":"peer"}),
        409,
    );
}

#[test]
fn phase_registration_scopes_implicit_unleased_work_and_keeps_active_claims() {
    let p = Project::new();
    p.bootstrap();
    task(&p, "active", "/task/new-phase/active/");
    task(&p, "unleased", "/task/new-phase/unleased/");
    assert!(ready(&p, "unleased"));
    let active = post(
        &p,
        1,
        "/tasks/active/claim",
        json!({"lease_seconds":60}),
        200,
    );
    phase(&p, "new-phase", "/task/new-phase/");
    assert!(
        !ready(&p, "unleased"),
        "standalone creation does not authorize acceptance into a phase"
    );
    post(
        &p,
        1,
        "/tasks/unleased/claim",
        json!({"lease_seconds":60}),
        409,
    );
    let resumed = post(&p, 1, "/tasks/claim-next", json!({"lease_seconds":60}), 200);
    assert_eq!(resumed["claim_id"], active["claim_id"]);
    post(&p, 1, "/tasks/unleased/accept", json!({}), 200);
    assert!(ready(&p, "unleased"));
}
