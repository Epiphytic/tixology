mod common;

use common::{Project, pubkey};
use serde_json::{Value, json};

fn setup() -> Project {
    let p = Project::new();
    p.bootstrap();
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({
            "id":"parent","path":"/task/parent/","title":"Parent","priority":35
        })),
        201,
    );
    p
}

fn capture(p: &Project, actor: u8, route: &str, body: &Value, status: u16) -> Value {
    p.check(actor, "POST", route, Some(body.clone()), status)
}

#[test]
fn previews_and_retries_use_one_server_authorized_capture() {
    let p = setup();
    let body = json!({"title":"Found an issue","parent":"parent","expected_version":1,"idempotency_key":"same"});
    let preview = capture(&p, 1, "/tasks/add/preview", &body, 200);
    assert_eq!(preview["mode"], "create");
    assert_eq!(preview["priority"], 35);
    let id = preview["id"].as_str().unwrap();
    let route = format!("/nodes/{id}");
    p.check(1, "GET", &route, None, 404);
    let created = capture(&p, 1, "/tasks/add", &body, 201);
    assert_eq!(created["id"], id);
    assert_eq!(capture(&p, 1, "/tasks/add", &body, 201), created);
    assert_eq!(p.check(1, "GET", &route, None, 200)["priority"], 35);
    let mut changed = body;
    changed["title"] = json!("Different");
    capture(&p, 1, "/tasks/add", &changed, 409);
    capture(
        &p,
        1,
        "/tasks/add",
        &json!({"title":"Stale","parent":"parent","expected_version":2}),
        409,
    );
    capture(&p, 1, "/tasks/add", &json!({"title":"No destination"}), 400);
}

#[test]
fn suggestion_only_authority_captures_a_follow_up() {
    let p = setup();
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id":"suggest","parent_id":"root-task","recipient":pubkey(2),
            "branch":"/task/parent/","actions":["read","suggest"]
        })),
        201,
    );
    let input =
        json!({"title":"Follow up","parent":"parent","kind":"bug","idempotency_key":"suggest-one"});
    let preview = capture(&p, 2, "/tasks/add/preview", &input, 200);
    assert_eq!(preview["mode"], "suggest");
    let result = capture(&p, 2, "/tasks/add", &input, 201);
    assert_eq!(result["mode"], "suggest");
    assert_eq!(capture(&p, 2, "/tasks/add", &input, 201), result);
    let approval = format!(
        "/proposals/{}/approve",
        result["proposal_id"].as_str().unwrap()
    );
    p.check(1, "POST", &approval, None, 200);
    let path = format!("/nodes/{}", result["id"].as_str().unwrap());
    let task = p.check(1, "GET", &path, None, 200);
    assert_eq!(task["priority"], 35);
    assert_eq!(task["document"]["issue_type"], "bug");
    capture(&p, 3, "/tasks/add/preview", &input, 404);
    p.check(1, "POST", "/grants/suggest/revoke", None, 200);
    capture(&p, 2, "/tasks/add", &input, 404);
}

#[test]
fn capture_infers_binding_provenance_phase_and_owner_without_a_blocking_edge() {
    let p = Project::new();
    p.bootstrap();
    p.check(
        1,
        "POST",
        "/phases",
        Some(json!({"id":"build","path":"/task/build/"})),
        201,
    );
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({
            "id":"source","path":"/task/build/source/","title":"Source work","priority":12
        })),
        201,
    );
    p.check(
        1,
        "POST",
        "/phases/build/accept",
        Some(json!({"tasks":["source"]})),
        200,
    );
    let lease = p.check(
        1,
        "POST",
        "/tasks/source/claim",
        Some(json!({"lease_seconds":60})),
        200,
    );
    let mut body = json!({
        "title":"Follow-up discovery",
        "description":"Observed during work",
        "binding":{"ticket":"source","claim":lease["claim_id"],"generation":lease["generation"]}
    });
    let receipt = capture(&p, 1, "/tasks/add", &body, 201);
    assert_eq!(receipt["parent"], "source");
    assert_eq!(receipt["phase"], "build");
    assert_eq!(receipt["owner"], pubkey(1));
    assert_eq!(receipt["priority"], 12);
    assert_eq!(receipt["discovered_from"], "source");

    let id = receipt["id"].as_str().unwrap();
    let finding = p.check(1, "GET", &format!("/nodes/{id}"), None, 200);
    assert_eq!(finding["document"]["discovered_from"], "source");
    assert_eq!(finding["document"]["description"], "Observed during work");
    assert!(finding["document"].get("dependencies").is_none());
    p.check(
        1,
        "POST",
        "/phases/build/accept",
        Some(json!({"tasks":[id]})),
        200,
    );
    let next = p.check(
        1,
        "POST",
        &format!("/tasks/{id}/claim"),
        Some(json!({"lease_seconds":60})),
        200,
    );
    assert_eq!(
        next["task"]["id"], id,
        "source remains open but does not block its finding"
    );

    assert_eq!(next["task"]["assignee"], pubkey(1));
    body["title"] = json!("A different finding");
    body["binding"]["generation"] = json!("stale");
    capture(&p, 1, "/tasks/add/preview", &body, 409);
    capture(&p, 1, "/tasks/add", &body, 409);
}

#[test]
fn signed_dry_run_event_does_not_create_a_receipt_or_consume_the_event() {
    let p = setup();
    let path = "/tasks/add/preview";
    let body = br#"{"title":"Preview","parent":"parent","idempotency_key":"preview-only"}"#;
    let auth = p.signed(1, "POST", path, body);
    let first = p.send("POST", path, body, Some(&auth));
    assert_eq!(first.0, 200, "{}", first.1);
    assert_eq!(p.send("POST", path, body, Some(&auth)), first);
    let changed =
        json!({"title":"Capture after edit","parent":"parent","idempotency_key":"preview-only"});
    let write_path = "/tasks/add";
    let changed = changed.to_string();
    let auth = p.signed(1, "POST", write_path, changed.as_bytes());
    let write = p.send("POST", write_path, changed.as_bytes(), Some(&auth));
    assert_eq!(write.0, 201, "{}", write.1);
    assert_eq!(
        p.send("POST", write_path, changed.as_bytes(), Some(&auth)),
        write
    );
}

#[test]
fn a_reviewer_cannot_read_a_cross_scope_finding_without_its_source_scope() {
    let p = setup();
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({
            "id":"source","path":"/task/source/","title":"Source"
        })),
        201,
    );
    for (id, key, scope, actions) in [
        (
            "source-holder",
            2,
            "/task/source/",
            json!(["read", "claim"]),
        ),
        (
            "destination-suggest",
            2,
            "/task/parent/",
            json!(["read", "suggest"]),
        ),
        (
            "destination-review",
            3,
            "/task/parent/",
            json!(["read", "approve"]),
        ),
    ] {
        p.check(1, "POST", "/grants", Some(json!({
            "id":id,"parent_id":"root-task","recipient":pubkey(key),"branch":scope,"actions":actions
        })), 201);
    }
    let lease = p.check(
        2,
        "POST",
        "/tasks/source/claim",
        Some(json!({"lease_seconds":60})),
        200,
    );
    let body = json!({
        "title":"Cross-scope finding","parent":"parent",
        "binding":{"ticket":"source","claim":lease["claim_id"],"generation":lease["generation"]}
    });
    let receipt = capture(&p, 2, "/tasks/add", &body, 201);
    let proposal = format!("/proposals/{}", receipt["proposal_id"].as_str().unwrap());
    p.check(3, "GET", &proposal, None, 404);
    p.check(3, "POST", &format!("{proposal}/approve"), None, 404);
    p.check(1, "POST", &format!("{proposal}/approve"), None, 200);
    let finding = format!("/nodes/{}", receipt["id"].as_str().unwrap());
    assert_eq!(
        p.check(1, "GET", &finding, None, 200)["document"]["discovered_from"],
        "source"
    );
}

#[test]
fn capture_reports_likely_duplicates_inline_and_allows_warning_only_creation() {
    let p = setup();
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({
            "id":"existing","path":"/task/parent/existing/","title":"Corrupt index on reopen"
        })),
        201,
    );
    let input =
        json!({"title":"Corrupt index on reopen","parent":"parent","idempotency_key":"inline"});
    let draft = capture(&p, 1, "/tasks/add/preview", &input, 200);
    assert_eq!(draft["duplicates"]["matches"][0]["id"], "existing");
    let receipt = capture(&p, 1, "/tasks/add", &input, 201);
    assert_eq!(receipt["duplicates"], draft["duplicates"]);
    assert_eq!(capture(&p, 1, "/tasks/add", &input, 201), receipt);
}

#[test]
fn policy_blocks_direct_and_suggested_repeats_but_allows_explicit_evidence() {
    let p = setup();
    let mut node =
        json!({"id":"existing","path":"/task/parent/existing/","title":"Corrupt index on reopen"});
    p.check(1, "POST", "/nodes", Some(node.clone()), 201);
    p.check(1,"POST","/grants",Some(json!({
        "id":"suggest","parent_id":"root-task","recipient":pubkey(2),"branch":"/task/parent/","actions":["read","suggest"]
    })),201);
    let change = json!({"kind":"follow_up","parent_id":"parent","expected_version":1,
        "id":"proposal-child","title":"Corrupt index on reopen"});
    let pending = p.check(2, "POST", "/proposals", Some(change.clone()), 201);
    assert_eq!(pending["duplicates"]["matches"][0]["id"], "existing");
    p.check(
        1,
        "POST",
        "/rules/guard/promote",
        Some(json!({
            "expected_revision":0,"selector":{"project":p.0.rsplit_once("/").unwrap().1},
            "lifecycle":{"block_duplicate_submission":true}
        })),
        201,
    );
    let capture_input =
        json!({"title":"Corrupt index on reopen","parent":"parent","idempotency_key":"enforced"});
    assert_eq!(
        capture(&p, 1, "/tasks/add/preview", &capture_input, 200)["duplicates"]["blocked_by_policy"],
        true
    );
    capture(&p, 1, "/tasks/add", &capture_input, 409);
    capture(&p, 2, "/tasks/add", &capture_input, 409);
    p.check(2, "POST", "/proposals", Some(change), 409);
    let approve = format!("/proposals/{}/approve", pending["id"].as_str().unwrap());
    p.check(1, "POST", &approve, None, 409);
    node["id"] = json!("blocked");
    node["path"] = json!("/task/parent/blocked/");
    p.check(1, "POST", "/nodes", Some(node), 409);
    p.check(1, "GET", "/nodes/blocked", None, 404);

    let attach = json!({"title":"Reproduced on a newer revision","description":"Exact fixture still fails",
        "attach_to":"existing","idempotency_key":"attach"});
    capture(&p, 2, "/tasks/add", &attach, 403);
    assert_eq!(
        capture(&p, 1, "/tasks/add/preview", &attach, 200)["mode"],
        "attach"
    );
    let attached = capture(&p, 1, "/tasks/add", &attach, 201);
    assert_eq!(attached["id"], "existing");
    assert_eq!(capture(&p, 1, "/tasks/add", &attach, 201), attached);
    let comments = p.check(1, "GET", "/tasks/existing/turns", None, 200);
    assert_eq!(comments["updates"].as_array().unwrap().len(), 1);
    assert_eq!(
        comments["updates"][0]["comment"],
        "Reproduced on a newer revision\n\nExact fixture still fails"
    );
}

#[test]
fn capture_replays_drop_candidates_after_read_scope_changes() {
    let p = setup();
    for (id, scope, actions) in [
        ("capture", "/task/parent/", json!(["read", "write"])),
        ("read-elsewhere", "/task/elsewhere/", json!(["read"])),
    ] {
        p.check(
            1,
            "POST",
            "/grants",
            Some(json!({"id":id,"parent_id":"root-task",
            "recipient":pubkey(2),"branch":scope,"actions":actions})),
            201,
        );
    }
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":"elsewhere","path":"/task/elsewhere/","title":"Corrupt index on reopen"})),
        201,
    );
    let input =
        json!({"title":"Corrupt index on reopen","parent":"parent","idempotency_key":"revoke"});
    let result = capture(&p, 2, "/tasks/add", &input, 201);
    assert_eq!(result["duplicates"]["matches"][0]["id"], "elsewhere");
    p.check(1, "POST", "/grants/read-elsewhere/revoke", None, 200);
    let retry = capture(&p, 2, "/tasks/add", &input, 201);
    assert_eq!(retry["id"], result["id"]);
    assert!(retry.get("duplicates").is_none());
    assert!(retry.get("duplicate_scope").is_none());
}

#[test]
fn concurrent_strict_captures_admit_one_ticket() {
    let p = setup();
    p.check(
        1,
        "POST",
        "/rules/guard/promote",
        Some(json!({
            "expected_revision":0,"selector":{"project":p.0.rsplit_once("/").unwrap().1},
            "lifecycle":{"block_duplicate_submission":true}
        })),
        201,
    );
    let start = std::sync::Barrier::new(2);
    let mut responses = std::thread::scope(|scope| {
        [
            scope.spawn(|| concurrent_capture(&p, &start, "one")),
            scope.spawn(|| concurrent_capture(&p, &start, "two")),
        ]
        .map(|thread| thread.join().unwrap())
    });
    responses.sort_by_key(|response| response.0);
    assert_eq!([responses[0].0, responses[1].0], [201, 409]);
    assert_eq!(
        responses[1].1["duplicates"]["matches"][0]["id"],
        responses[0].1["id"]
    );
}

fn concurrent_capture(p: &Project, start: &std::sync::Barrier, key: &str) -> (u16, Value) {
    let route = "/tasks/add";
    let body = json!({"title":"Same concurrent finding","parent":"parent","idempotency_key":key})
        .to_string();
    let auth = p.signed(1, "POST", route, body.as_bytes());
    start.wait();
    let (status, body) = p.send("POST", route, body.as_bytes(), Some(&auth));
    (status, serde_json::from_str(&body).unwrap())
}

#[test]
fn strict_policy_requires_read_scope_for_direct_creation() {
    let p = setup();
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({"id":"write","parent_id":"root-task",
        "recipient":pubkey(2),"branch":"/task/writes/","actions":["write"]})),
        201,
    );
    let node =
        json!({"id":"example","path":"/task/writes/example/","title":"Writable without reading"});
    p.check(
        1,
        "POST",
        "/rules/guard/promote",
        Some(json!({
            "expected_revision":0,"selector":{"project":p.0.rsplit_once("/").unwrap().1},
            "lifecycle":{"block_duplicate_submission":true}
        })),
        201,
    );
    let blocked = p.check(2, "POST", "/nodes", Some(node.clone()), 409);
    assert_eq!(
        blocked["error"],
        "signed duplicate policy requires task read scope"
    );
    assert!(blocked.get("duplicates").is_none());
    p.check(
        1,
        "POST",
        "/rules/guard/revoke",
        Some(json!({"expected_revision":1})),
        201,
    );
    p.check(2, "POST", "/nodes", Some(node), 201);
}

#[test]
#[ignore = "measures signed inline duplicate capture on a disposable host"]
fn profile_capture_duplicate_lanes() {
    use std::time::Instant;
    let p = setup();
    for (id, branch, actions) in [
        ("profile-parent", "/task/parent/", json!(["read", "write"])),
        ("profile-candidates", "/task/candidates/", json!(["read"])),
    ] {
        p.check(
            1,
            "POST",
            "/grants",
            Some(json!({"id":id,"parent_id":"root-task",
            "recipient":pubkey(2),"branch":branch,"actions":actions})),
            201,
        );
    }
    let body = json!({"title":"Recurring decoder failure","parent":"parent"});
    for target in [0, 16, 129] {
        let start = if target == 129 { 16 } else { 0 };
        for i in start..target {
            p.check(
                1,
                "POST",
                "/nodes",
                Some(json!({"id":format!("candidate-{i:03}"),
                "path":format!("/task/candidates/candidate-{i:03}/"),"title":body["title"]})),
                201,
            );
        }
        let mut samples = Vec::new();
        for _ in 0..7 {
            let began = Instant::now();
            let report = capture(&p, 2, "/tasks/add/preview", &body, 200);
            samples.push(began.elapsed());
            if target > 0 {
                assert_eq!(report["duplicates"]["matches"].as_array().unwrap().len(), 5);
                assert_eq!(report["duplicates"]["truncated"], true);
            } else {
                assert!(report.get("duplicates").is_none());
            }
        }
        samples.sort_unstable();
        println!(
            "visible_candidates={target} preview_median_ms={:.2} max_ms={:.2}",
            samples[3].as_secs_f64() * 1000.0,
            samples[6].as_secs_f64() * 1000.0
        );
    }

    let report_without_matches = json!({
        "title":"Recurring decoder failure with saturated rails",
        "parent":"parent", "idempotency_key":"empty-truncation"
    });
    let created = capture(&p, 2, "/tasks/add", &report_without_matches, 201);
    assert_eq!(created["duplicates"]["truncated"], true);
    assert_eq!(created["duplicates"]["matches"], json!([]));
    p.check(1, "POST", "/grants/profile-candidates/revoke", None, 200);
    let replay = capture(&p, 2, "/tasks/add", &report_without_matches, 201);
    assert_eq!(created["id"], replay["id"]);
    assert!(replay.get("duplicates").is_none());
}

#[test]
fn concurrent_proposal_reviews_recheck_the_current_duplicate_policy() {
    let p = setup();
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({"id":"suggest","parent_id":"root-task",
        "recipient":pubkey(2),"branch":"/task/parent/","actions":["read","suggest"]})),
        201,
    );
    let start = std::sync::Barrier::new(2);
    let submissions = std::thread::scope(|scope| {
        let submit = |key| {
            let route = "/tasks/add";
            let body =
                json!({"title":"Same proposal failure","parent":"parent","idempotency_key":key});
            let bytes = body.to_string();
            let auth = p.signed(2, "POST", route, bytes.as_bytes());
            start.wait();
            let (status, reply) = p.send("POST", route, bytes.as_bytes(), Some(&auth));
            assert_eq!(status, 201, "{reply}");
            let proposal: Value = serde_json::from_str(&reply).unwrap();
            assert_eq!(proposal["mode"], "suggest");
            assert!(proposal.get("duplicates").is_none());
            (body, proposal)
        };
        [
            scope.spawn(move || submit("first-review")),
            scope.spawn(move || submit("second-review")),
        ]
        .map(|thread| thread.join().unwrap())
    });
    let routes = submissions.each_ref().map(|(_, proposal)| {
        format!(
            "/proposals/{}/approve",
            proposal["proposal_id"].as_str().unwrap()
        )
    });
    p.check(
        1,
        "POST",
        "/rules/guard/promote",
        Some(json!({
            "expected_revision":0,"selector":{"project":p.0.rsplit_once("/").unwrap().1},
            "lifecycle":{"block_duplicate_submission":true}
        })),
        201,
    );
    let start = std::sync::Barrier::new(2);
    let mut decisions = std::thread::scope(|scope| {
        let review = |index: usize| {
            let route = &routes[index];
            let auth = p.signed(1, "POST", route, b"");
            start.wait();
            let (status, body) = p.send("POST", route, b"", Some(&auth));
            (status, index, serde_json::from_str::<Value>(&body).unwrap())
        };
        [
            scope.spawn(move || review(0)),
            scope.spawn(move || review(1)),
        ]
        .map(|thread| thread.join().unwrap())
    });
    decisions.sort_by_key(|decision| decision.0);
    let [(200, winner, approved), (409, loser, blocked)] = decisions else {
        panic!("{decisions:?}")
    };
    assert_eq!(approved["outcome"], "approved");
    assert_eq!(
        blocked["duplicates"]["matches"][0]["id"],
        approved["resulting_revisions"][0]["id"]
    );
    assert_eq!(p.check(1, "POST", &routes[winner], None, 200), approved);
    for (body, proposal) in &submissions {
        assert_eq!(capture(&p, 2, "/tasks/add", body, 201), *proposal);
    }
    p.check(
        1,
        "POST",
        "/rules/guard/revoke",
        Some(json!({"expected_revision":1})),
        201,
    );
    assert_eq!(
        p.check(1, "POST", &routes[loser], None, 200)["outcome"],
        "approved"
    );
}

#[test]
fn attachment_byte_limit_applies_to_preview_and_commit() {
    let p = setup();
    let title = "New evidence";
    let exact = json!({"title":title, "description":"x".repeat(16_384-title.len()-2),
        "attach_to":"parent","idempotency_key":"limit"});
    let mut overflow = exact.clone();
    overflow["description"] = json!(format!("{}x", exact["description"].as_str().unwrap()));
    for route in ["/tasks/add/preview", "/tasks/add"] {
        capture(&p, 1, route, &overflow, 413);
    }
    assert_eq!(
        capture(&p, 1, "/tasks/add/preview", &exact, 200)["mode"],
        "attach"
    );
    let receipt = capture(&p, 1, "/tasks/add", &exact, 201);
    assert_eq!(
        receipt["comment"]["comment"].as_str().unwrap().len(),
        16_384
    );
}
