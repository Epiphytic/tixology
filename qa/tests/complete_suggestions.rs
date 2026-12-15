mod common;

use common::Project;
use serde_json::{Value, json};

fn task(p: &Project, id: &str, priority: u8) {
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({
            "id":id,"path":format!("/task/{id}/"),"title":id,"priority":priority
        })),
        201,
    );
}

fn depends(p: &Project, from: &str, to: &str) {
    p.check(
        1,
        "POST",
        "/edges",
        Some(json!({
            "from_id":from,"to_id":to,"kind":"depends_on"
        })),
        201,
    );
}

fn claim(p: &Project, id: &str) -> Value {
    p.check(
        1,
        "POST",
        &format!("/tasks/{id}/claim"),
        Some(json!({"lease_seconds":300})),
        200,
    )
}

#[test]
fn suggests_only_newly_ready_direct_dependents_and_replays_snapshot() {
    let p = Project::new();
    p.bootstrap();
    for (id, priority) in [
        ("first", 100),
        ("last", 100),
        ("z-first", 200),
        ("a-second", 100),
        ("unrelated", 240),
        ("deferred", 255),
    ] {
        task(&p, id, priority);
    }
    for id in ["z-first", "a-second", "deferred"] {
        depends(&p, id, "first");
        depends(&p, id, "last");
    }
    p.check(1, "POST", "/tasks/deferred/defer", Some(json!({
        "until":2_100_000_000_i64, "operation_key":"wait","expected_sequence":0,"reason":"Waiting"
    })), 200);
    let first = claim(&p, "first");
    let last = claim(&p, "last");
    let route = "/tasks/last/complete";
    let input = json!({"token":last["token"],"suggest_next":true});
    let empty = p.check(
        1,
        "POST",
        "/tasks/first/complete",
        Some(json!({"token":first["token"],"suggest_next":true})),
        200,
    );
    assert_eq!(empty["suggestions"], json!([]));
    let receipt = p.check(1, "POST", route, Some(input.clone()), 200);
    assert_eq!(
        receipt,
        json!({
            "id":"last","status":"completed","suggestions":[
                {"id":"z-first","path":"/task/z-first/","priority":200},
                {"id":"a-second","path":"/task/a-second/","priority":100}
            ],"suggestions_truncated":false
        })
    );
    p.check(
        1,
        "POST",
        "/tasks/deferred/undefer",
        Some(json!({
            "operation_key":"resume","expected_sequence":1,"reason":"Ready now"
        })),
        200,
    );
    assert_eq!(p.check(1, "POST", route, Some(input), 200), receipt);
    assert_eq!(
        p.check(1, "GET", "/tasks/z-first/status", None, 200)["status"],
        "open"
    );
}

#[test]
fn concurrent_completions_emit_a_shared_dependent_only_once() {
    use std::sync::Barrier;
    let p = Project::new();
    p.bootstrap();
    for id in ["a", "b", "dependent"] {
        task(&p, id, 100);
    }
    depends(&p, "dependent", "a");
    depends(&p, "dependent", "b");
    let first = claim(&p, "a");
    let second = claim(&p, "b");
    let barrier = Barrier::new(2);
    let finish = |id, lease: Value| {
        let route = format!("/tasks/{id}/complete");
        let bytes =
            serde_json::to_vec(&json!({"token":lease["token"],"suggest_next":true})).unwrap();
        let signature = p.signed(1, "POST", &route, &bytes);
        barrier.wait();
        let (code, response) = p.send("POST", &route, &bytes, Some(&signature));
        assert_eq!(code, 200, "{response}");
        assert_eq!(
            p.send("POST", &route, &bytes, Some(&signature)),
            (code, response.clone())
        );
        serde_json::from_str::<Value>(&response).unwrap()
    };
    let (a, b) = std::thread::scope(|scope| {
        let a = scope.spawn(|| finish("a", first));
        let b = scope.spawn(|| finish("b", second));
        (a.join().unwrap(), b.join().unwrap())
    });
    let suggestions: Vec<_> = [&a, &b]
        .into_iter()
        .flat_map(|receipt| receipt["suggestions"].as_array().unwrap())
        .collect();
    assert_eq!(
        suggestions,
        vec![&json!({"id":"dependent","path":"/task/dependent/","priority":100})]
    );
}

#[test]
fn suggestions_observe_scoped_visibility_and_dispatch_gates_on_replay() {
    let p = Project::new();
    p.bootstrap();
    for id in ["parent", "readable", "private", "policy"] {
        task(&p, id, 100);
    }
    p.check(
        1,
        "POST",
        "/phases",
        Some(json!({"id":"gates","path":"/task/gates/"})),
        201,
    );
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":"awaiting","path":"/task/gates/awaiting/","title":"Awaiting"})),
        201,
    );
    p.check(
        1,
        "POST",
        "/rules/skill/promote",
        Some(json!({
            "expected_revision":0,"selector":{"ticket":"policy"},
            "lifecycle":{"required_skills":["release"]}
        })),
        201,
    );
    for id in ["readable", "private", "awaiting", "policy"] {
        depends(&p, id, "parent");
    }
    for (grant, path) in [
        ("producer", "/task/parent/"),
        ("temporary", "/task/readable/"),
        ("phase", "/task/gates/"),
        ("policy-read", "/task/policy/"),
    ] {
        p.check(
            1,
            "POST",
            "/grants",
            Some(json!({
                "id":grant, "parent_id":"root-task", "recipient":common::pubkey(2),
                "branch":path, "actions":["read","claim"]
            })),
            201,
        );
    }
    let lease = p.check(
        2,
        "POST",
        "/tasks/parent/claim",
        Some(json!({"lease_seconds":60})),
        200,
    );
    let route = "/tasks/parent/complete";
    let body = json!({"token":lease["token"],"suggest_next":true});
    let completed = p.check(2, "POST", route, Some(body.clone()), 200);
    assert_eq!(
        completed["suggestions"],
        json!([
            {"id":"readable","path":"/task/readable/","priority":100}
        ])
    );
    assert!(!completed["suggestions_truncated"].as_bool().unwrap());
    let mut changed = body.clone();
    changed["revision"] = json!(1);
    p.check(2, "POST", route, Some(changed), 409);
    p.check(1, "POST", "/grants/temporary/revoke", None, 200);
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id":"new-grant","parent_id":"root-task","recipient":common::pubkey(2),
            "branch":"/task/private/","actions":["read","claim"]
        })),
        201,
    );
    assert_eq!(
        p.check(2, "POST", route, Some(body.clone()), 200)["suggestions"],
        json!([])
    );
    p.check(1, "POST", "/grants/producer/revoke", None, 200);
    p.check(2, "POST", route, Some(body), 404);
}

#[test]
fn suggestions_cap_the_response_in_dispatch_order() {
    let p = Project::new();
    p.bootstrap();
    task(&p, "root", 100);
    for id in (0..9).rev() {
        let id = format!("child-{id}");
        task(&p, &id, 100);
        depends(&p, &id, "root");
    }
    let lease = claim(&p, "root");
    let result = p.check(
        1,
        "POST",
        "/tasks/root/complete",
        Some(json!({
            "token":lease["token"],"suggest_next":true
        })),
        200,
    );
    assert_eq!(result["suggestions_truncated"], true);
    assert_eq!(
        result["suggestions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|task| task["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["child-0", "child-1", "child-2", "child-3", "child-4"]
    );
}

#[test]
#[ignore = "timed signed workloads for native and local workerd"]
fn profile_completion_suggestions() {
    use std::time::Instant;
    let p = Project::new();
    p.bootstrap();
    for count in [8, 130] {
        let root = format!("root-{count}");
        task(&p, &root, 100);
        let phase = format!("gated-{count}");
        p.check(
            1,
            "POST",
            "/phases",
            Some(json!({"id":phase,"path":format!("/task/{phase}/")})),
            201,
        );
        for offset in 0..count {
            let id = format!("child-{count}-{offset:03}");
            p.check(
                1,
                "POST",
                "/nodes",
                Some(json!({
                    "id":id,"path":format!("/task/{phase}/{id}/"),"title":id,"priority":100
                })),
                201,
            );
            depends(&p, &id, &root);
        }
        let lease = claim(&p, &root);
        let start = Instant::now();
        let completed = p.check(
            1,
            "POST",
            &format!("/tasks/{root}/complete"),
            Some(json!({
                "token":lease["token"],"suggest_next":true
            })),
            200,
        );
        let elapsed = start.elapsed().as_millis();
        assert_eq!(completed["suggestions"], json!([]));
        assert_eq!(completed["suggestions_truncated"], count > 128);
        println!(
            "gated_dependents={count} completion_ms={elapsed} response_bytes={}",
            serde_json::to_vec(&completed).unwrap().len()
        );
    }
}
