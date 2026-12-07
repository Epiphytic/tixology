mod common;

use common::{Project, pubkey};
use serde_json::{Value, json};

fn create(p: &Project, id: &str, path: &str) {
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":id, "path":path, "title":id})),
        201,
    );
}

fn edge(p: &Project, from: &str, to: &str) {
    p.check(
        1,
        "POST",
        "/edges",
        Some(json!({"from_id":from, "to_id":to, "kind":"references"})),
        201,
    );
}

#[test]
fn assigned_provisioning_retries_and_limits_onward_grants() {
    let p = Project::new();
    p.bootstrap();
    create(&p, "parent", "/task/parent/");
    let request = json!({
        "idempotency_key":"child-operation", "assignee":pubkey(2), "parent_id":"parent",
        "task":{"id":"child","path":"/task/parent/child/","title":"Child"}, "nogrants":true
    });
    let first = p.check(1, "POST", "/tasks/provision", Some(request.clone()), 201);
    let retry = p.check(1, "POST", "/tasks/provision", Some(request.clone()), 201);
    assert_eq!(first, retry);
    assert!(
        first["grants"]
            .as_array()
            .unwrap()
            .iter()
            .all(|grant| grant["delegable"] == false)
    );
    let mut changed = request;
    changed["nogrants"] = json!(false);
    p.check(1, "POST", "/tasks/provision", Some(changed), 409);
    let child = p.check(
        2,
        "POST",
        "/tasks/claim-next",
        Some(json!({"lease_seconds":30})),
        200,
    );
    assert_eq!(child["task"]["id"], "child");
    assert_eq!(child["context"]["can_delegate"], false);
}

#[test]
fn scoped_provisioning_and_context_ignore_unreadable_reference_chain() {
    let p = Project::new();
    p.bootstrap();
    create(&p, "opening", "/task/opening/");
    create(&p, "visible", "/spec/public/visible/");
    create(&p, "second", "/spec/public/second/");
    create(&p, "secret", "/spec/private/secret/");
    create(&p, "hidden-hop", "/spec/public/hidden-hop/");
    edge(&p, "opening", "visible");
    edge(&p, "visible", "second");
    edge(&p, "second", "visible");
    edge(&p, "visible", "secret");
    edge(&p, "secret", "hidden-hop");

    let provisioned = p.check(
        1,
        "POST",
        "/tasks/provision",
        Some(json!({
            "idempotency_key":"worker", "assignee":pubkey(2), "grants":[
                {"action":"read","branch":"/task/opening/"},
                {"action":"claim","branch":"/task/opening/"},
                {"action":"read","branch":"/spec/public/"}
            ]
        })),
        201,
    );
    assert_eq!(provisioned["task"], Value::Null);
    let lease = p.check(
        2,
        "POST",
        "/tasks/claim-next",
        Some(json!({"lease_seconds":30})),
        200,
    );
    let specs = lease["context"]["specifications"].as_array().unwrap();
    let mut ids: Vec<_> = specs
        .iter()
        .map(|spec| spec["id"].as_str().unwrap())
        .collect();
    ids.sort_unstable();
    assert_eq!(ids, ["second", "visible"]);
    assert_eq!(lease["context"]["can_delegate"], false);
    assert_eq!(lease["context"]["can_grant"], true);
    assert!(
        lease["context"]["effective_grants"]
            .as_array()
            .unwrap()
            .iter()
            .any(|grant| grant["branch"] == "/task/opening/"
                && grant["actions"] == json!(["claim"])
                && grant["delegable"] == true)
    );
}

#[test]
fn turn_updates_deduplicate_completed_delivery_and_bind_to_the_lease() {
    let p = Project::new();
    p.bootstrap();
    create(&p, "turn-task", "/task/turn-task/");
    let lease = p.check(
        1,
        "POST",
        "/tasks/claim-next",
        Some(json!({"lease_seconds":30})),
        200,
    );
    let active = json!({
        "claim":lease["claim_id"], "token":lease["token"],
        "turn_id":"session/1", "comment":"Context verified"
    });
    let update = p.check(
        1,
        "POST",
        "/tasks/turn-task/turn",
        Some(active.clone()),
        200,
    );
    assert_eq!(update["state"], Value::Null);
    let mut completion = active;
    completion["state"] = json!("completed");
    p.check(
        1,
        "POST",
        "/tasks/turn-task/turn",
        Some(completion.clone()),
        409,
    );
    completion["turn_id"] = json!("session/2");
    let finished = p.check(
        1,
        "POST",
        "/tasks/turn-task/turn",
        Some(completion.clone()),
        200,
    );
    let duplicate = p.check(
        1,
        "POST",
        "/tasks/turn-task/turn",
        Some(completion.clone()),
        200,
    );
    assert_eq!(finished, duplicate);
    let mut tokenless = completion.clone();
    tokenless.as_object_mut().unwrap().remove("token");
    assert_eq!(
        p.check(
            1,
            "POST",
            "/tasks/turn-task/turn",
            Some(tokenless.clone()),
            200
        ),
        finished
    );
    p.check(
        2,
        "POST",
        "/tasks/turn-task/turn",
        Some(tokenless.clone()),
        404,
    );
    tokenless["turn_id"] = json!("session/3");
    p.check(1, "POST", "/tasks/turn-task/turn", Some(tokenless), 409);
    let notes = p.check(1, "GET", "/tasks/turn-task/turns", None, 200);
    assert_eq!(notes["updates"].as_array().unwrap().len(), 2);
    assert_eq!(notes["updates"][0]["comment"], "Context verified");
    assert_eq!(notes["updates"][1]["state"], "completed");
    p.check(2, "GET", "/tasks/turn-task/turns", None, 404);
    completion["turn_id"] = json!("session/3");
    p.check(1, "POST", "/tasks/turn-task/turn", Some(completion), 409);
}

#[test]
fn review_readiness_requires_current_generation_and_effective_revision() {
    let p = Project::new();
    p.bootstrap();
    create(&p, "review", "/task/review/");
    let lease = p.check(
        1,
        "POST",
        "/tasks/review/claim",
        Some(json!({"lease_seconds":60})),
        200,
    );
    let turn = "/tasks/review/turn";
    let mut readiness = json!({
        "claim":lease["claim_id"], "token":lease["token"],
        "turn_id":"review-ready:1", "comment":"Verification passed",
        "state":"in_progress", "revision":lease["revision"],
        "review_ready":{"generation":lease["generation"], "artifact_head":"a".repeat(40)}
    });

    let edited = p.check(
        1,
        "PATCH",
        "/nodes/review",
        Some(json!({
            "revision":lease["revision"], "title":"New revision", "lease_token":lease["token"]
        })),
        200,
    );
    let revision = &edited["revision"];
    p.check(1, "POST", turn, Some(readiness.clone()), 409);

    readiness["revision"] = revision.clone();
    let mut wrong_generation = readiness.clone();
    wrong_generation["review_ready"]["generation"] = json!("0".repeat(64));
    p.check(1, "POST", turn, Some(wrong_generation), 409);
    let barrier = std::sync::Barrier::new(2);
    let receipt = std::thread::scope(|scope| {
        let deliver = || {
            barrier.wait();
            p.check(1, "POST", turn, Some(readiness.clone()), 200)
        };
        let first = scope.spawn(deliver);
        let second = scope.spawn(deliver);
        let receipt = first.join().unwrap();
        assert_eq!(receipt, second.join().unwrap());
        receipt
    });
    let replacement = p.check(
        1,
        "POST",
        "/tasks/review/force",
        Some(json!({"lease_seconds":60})),
        200,
    );
    assert_ne!(replacement["generation"], lease["generation"]);
    assert_eq!(
        p.check(1, "POST", turn, Some(readiness.clone()), 200),
        receipt
    );
    let mut changed = readiness.clone();
    changed["review_ready"]["artifact_head"] = json!("b".repeat(40));
    p.check(1, "POST", turn, Some(changed), 409);
    readiness["turn_id"] = json!("review-ready:2");
    p.check(1, "POST", turn, Some(readiness), 409);
    let updates = p.check(1, "GET", "/tasks/review/turns", None, 200);
    assert_eq!(updates["updates"].as_array().unwrap().len(), 1);
    assert_eq!(
        updates["updates"][0]["review_ready"]["generation"],
        lease["generation"]
    );
    assert_eq!(
        updates["updates"][0]["review_ready"]["artifact_head"],
        "a".repeat(40)
    );
    assert_eq!(updates["updates"][0]["revision"], *revision);
}

#[test]
fn context_pages_are_bound_to_the_claim_and_graph_snapshot() {
    let p = Project::new();
    p.bootstrap();
    create(&p, "pages", "/task/pages/");
    for index in 0..24 {
        create(
            &p,
            &format!("spec-{index:02}"),
            &format!("/spec/project/spec-{index:02}/"),
        );
    }
    let first = p.check(
        1,
        "POST",
        "/tasks/claim-next",
        Some(json!({"lease_seconds":60})),
        200,
    );
    assert_eq!(
        first["context"]["specifications"].as_array().unwrap().len(),
        17
    );
    let cursor = first["context"]["next_cursor"].as_str().unwrap();
    let page = format!("/tasks/pages/context?cursor={cursor}");
    let second = p.check(1, "GET", &page, None, 200);
    assert_eq!(second["specifications"].as_array().unwrap().len(), 7);
    assert!(second["next_cursor"].is_null());
    p.check(2, "GET", &page, None, 404);
    create(&p, "unrelated", "/task/unrelated/");
    p.check(1, "GET", &page, None, 200);
    create(&p, "spec-new", "/spec/project/spec-new/");
    assert_eq!(p.check(1, "GET", &page, None, 200), second);
    let historical = p.check(1, "GET", "/tasks/pages/revision/1", None, 200);
    assert_eq!(
        historical["context"]["specifications"]
            .as_array()
            .unwrap()
            .len(),
        20
    );
    let cursor = historical["context"]["next_cursor"].as_str().unwrap();
    let remaining = p.check(
        1,
        "GET",
        &format!("/tasks/pages/revision/1?cursor={cursor}"),
        None,
        200,
    );
    assert_eq!(
        remaining["context"]["specifications"]
            .as_array()
            .unwrap()
            .len(),
        4
    );
    assert!(remaining["context"]["next_cursor"].is_null());
}

#[test]
fn issuer_revokes_own_subagent_grants_and_descendant_leases() {
    let p = Project::new();
    p.bootstrap();
    create(&p, "revoked", "/task/revoked/");
    let provisioned = p.check(
        1,
        "POST",
        "/tasks/provision",
        Some(json!({
            "idempotency_key":"worker", "assignee":pubkey(2), "grants":[
                {"action":"read","branch":"/task/revoked/"},
                {"action":"claim","branch":"/task/revoked/"}
            ]
        })),
        201,
    );
    let grants = provisioned["grants"].as_array().unwrap();
    for (index, grant) in grants.iter().enumerate() {
        p.check(
            2,
            "POST",
            "/grants",
            Some(json!({
                "id":format!("descendant-{index}"), "recipient":pubkey(3), "parent_id":grant["id"],
                "branch":"/task/revoked/", "actions":grant["actions"]
            })),
            201,
        );
    }
    let lease = p.check(
        3,
        "POST",
        "/tasks/claim-next",
        Some(json!({"lease_seconds":60})),
        200,
    );
    let revoke = format!("/tasks/provision/{}/revoke", pubkey(2));
    p.check(4, "POST", &revoke, None, 403);
    assert_eq!(p.check(1, "POST", &revoke, None, 200)["revoked"], 2);
    p.check(3, "GET", "/nodes/revoked", None, 404);
    p.check(
        3,
        "POST",
        "/tasks/revoked/complete",
        Some(json!({"token":lease["token"]})),
        404,
    );
    assert_eq!(
        p.check(1, "GET", "/tasks/revoked/status", None, 200)["status"],
        "open"
    );
}

#[test]
fn context_exports_readable_project_rdf_and_resolves_typed_local_spec_links() {
    let p = Project::new();
    p.bootstrap();
    create(&p, "rdf-task", "/task/rdf-task/");
    create(&p, "rdf-seed", "/spec/repository/rdf-seed/");
    create(&p, "rdf-linked", "/spec/outside/rdf-linked/");
    create(&p, "rdf-secret", "/spec/secret/rdf-secret/");
    let project = p.0.rsplit('/').next().unwrap();
    let content = format!(
        "<urn:tixology:node:{project}:rdf-seed> <urn:tixology:relation:references> <urn:tixology:node:{project}:rdf-linked> .\n\
         <urn:tixology:node:{project}:rdf-seed> <urn:tixology:relation:references> <urn:tixology:node:{project}:rdf-secret> ."
    );
    p.check(1, "POST", "/imports", Some(json!({
        "format":"turtle", "destination":"/spec/repository/", "source":"specification", "content":content
    })), 200);
    for (index, (branch, actions)) in [
        ("/task/rdf-task/", vec!["read", "claim"]),
        ("/spec/repository/", vec!["read"]),
        ("/spec/outside/", vec!["read"]),
    ]
    .into_iter()
    .enumerate()
    {
        let parent = if index == 0 { "root-task" } else { "root-spec" };
        p.check(
            1,
            "POST",
            "/grants",
            Some(json!({
                "id":format!("rdf-reader-{index}"), "recipient":pubkey(2),
                "parent_id":parent, "branch":branch, "actions":actions
            })),
            201,
        );
    }
    let lease = p.check(
        2,
        "POST",
        "/tasks/claim-next",
        Some(json!({"lease_seconds":60})),
        200,
    );
    let context = &lease["context"];
    let ontologies = context["project_ontologies"].as_array().unwrap();
    assert_eq!(ontologies.len(), 1);
    let turtle = ontologies[0]["turtle"].as_str().unwrap();
    assert!(turtle.contains("rdf-linked"));
    assert!(!turtle.contains("rdf-secret"));
    assert!(
        context["specifications"]
            .as_array()
            .unwrap()
            .iter()
            .any(|spec| spec["id"] == "rdf-linked")
    );
    p.check(1, "POST", "/grants/rdf-reader-2/revoke", None, 200);
    let resumed = p.check(2, "GET", "/tasks/rdf-task/context", None, 200);
    assert!(
        !resumed["project_ontologies"][0]["turtle"]
            .as_str()
            .unwrap()
            .contains("rdf-linked")
    );
    assert!(
        resumed["specifications"]
            .as_array()
            .unwrap()
            .iter()
            .all(|spec| spec["id"] != "rdf-linked")
    );
    let archived = p.check(2, "GET", "/tasks/rdf-task/revision/1", None, 200);
    assert!(
        !archived["context"]["project_ontologies"][0]["turtle"]
            .as_str()
            .unwrap()
            .contains("rdf-linked")
    );
}

#[test]
fn simultaneous_same_signer_claim_next_resumes_one_claim() {
    let p = Project::new();
    p.bootstrap();
    create(&p, "first", "/task/a-first/");
    create(&p, "second", "/task/b-second/");
    let replies = concurrent_claims(&p, &[1, 1, 1, 1]);
    assert_eq!(
        replies
            .iter()
            .filter(|reply| reply["resumed"] == false)
            .count(),
        1
    );
    assert!(replies.iter().all(|reply| reply["task"]["id"] == "first"));
    assert!(
        replies
            .iter()
            .all(|reply| reply["token"] == replies[0]["token"])
    );
}

#[test]
fn four_independent_queue_workers_contend_for_one_ticket() {
    let p = Project::new();
    p.bootstrap();
    create(&p, "race", "/task/race/");
    for key in 2..=5 {
        p.check(1, "POST", "/tasks/provision", Some(json!({
            "idempotency_key":format!("worker-{key}"), "assignee":pubkey(key),
            "grants":[{"action":"read","branch":"/task/race/"},{"action":"claim","branch":"/task/race/"}]
        })), 201);
    }
    let replies = concurrent_claims(&p, &[2, 3, 4, 5]);
    assert_eq!(
        replies
            .iter()
            .filter(|reply| reply["task"]["id"] == "race")
            .count(),
        1
    );
    assert_eq!(replies.iter().filter(|reply| reply.is_null()).count(), 3);
}

fn concurrent_claims(p: &Project, signers: &[u8]) -> Vec<Value> {
    let gate = std::sync::Barrier::new(signers.len());
    std::thread::scope(|scope| {
        let gate = &gate;
        let workers: Vec<_> = signers
            .iter()
            .map(|&signer| {
                scope.spawn(move || {
                    let target = "/tasks/claim-next";
                    let body = br#"{"lease_seconds":60}"#;
                    let header = p.signed(signer, "POST", target, body);
                    gate.wait();
                    let (status, reply) = p.send("POST", target, body, Some(&header));
                    assert_eq!(status, 200, "{reply}");
                    serde_json::from_str(&reply).unwrap()
                })
            })
            .collect();
        workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect()
    })
}

#[test]
#[ignore = "context profiling fixture, run against each local host explicitly"]
fn claim_context_profile() {
    use std::time::Instant;
    const SPEC_COUNT: usize = 2048;
    for count in [128, SPEC_COUNT] {
        let p = Project::new();
        p.bootstrap();
        create(&p, "profile", "/task/profile/");
        for index in 0..count {
            create(
                &p,
                &format!("spec-{index:04}"),
                &format!("/spec/project/spec-{index:04}/"),
            );
        }
        let start = Instant::now();
        let lease = p.check(
            1,
            "POST",
            "/tasks/claim-next",
            Some(json!({"lease_seconds":3600})),
            200,
        );
        let initial = start.elapsed();
        for view in ["context", "intake"] {
            let started = Instant::now();
            let mut page_started = started;
            let mut context = p.check(1, "GET", &format!("/tasks/profile/{view}"), None, 200);
            assert_eq!(context["revision"], lease["revision"]);
            let mut observed = 0;
            let mut pages = 0;
            let mut longest = started.elapsed();
            loop {
                longest = longest.max(page_started.elapsed());
                observed += context["specifications"].as_array().unwrap().len();
                pages += 1;
                let Some(cursor) = context["next_cursor"].as_str() else {
                    break;
                };
                page_started = Instant::now();
                context = p.check(
                    1,
                    "GET",
                    &format!("/tasks/profile/{view}?cursor={cursor}"),
                    None,
                    200,
                );
            }
            assert_eq!(observed, count);
            eprintln!(
                "{view} {count} views, {pages} pages: claim {initial:?}, max {longest:?}, total {:?}",
                started.elapsed()
            );
        }
    }
}

#[test]
fn accepted_turn_replay_survives_reassignment_of_provisioned_child() {
    let p = Project::new();
    p.bootstrap();
    create(&p, "parent", "/task/parent/");
    p.check(
        1,
        "POST",
        "/tasks/provision",
        Some(json!({
            "idempotency_key":"child-reassign", "assignee":pubkey(2), "parent_id":"parent",
            "task":{"id":"child","path":"/task/parent/child/","title":"Child"}
        })),
        201,
    );
    let lease = p.check(
        2,
        "POST",
        "/tasks/claim-next",
        Some(json!({"lease_seconds":30})),
        200,
    );
    let mut update = json!({
        "claim":lease["claim_id"], "token":lease["token"],
        "turn_id":"session/1", "comment":"Context verified"
    });
    let accepted = p.check(2, "POST", "/tasks/child/turn", Some(update.clone()), 200);
    p.check(
        1,
        "POST",
        "/tasks/child/reassign",
        Some(json!({"assignee":pubkey(3),"revision":lease["revision"]})),
        200,
    );
    p.check(
        2,
        "POST",
        "/tasks/child/ack",
        Some(json!({"token":lease["token"],"revision":2})),
        200,
    );
    update.as_object_mut().unwrap().remove("token");
    assert_eq!(
        p.check(2, "POST", "/tasks/child/turn", Some(update), 200),
        accepted
    );
}

#[test]
fn live_intake_reads_current_authorized_ontology_without_replacing_pinned_rules() {
    let p = Project::new();
    p.bootstrap();
    create(&p, "assigned", "/task/assigned/");
    create(&p, "old-rule", "/spec/rules/old-rule/");
    let import = |source: &str, marker: &str| {
        p.check(
            1,
            "POST",
            "/imports",
            Some(json!({
                "format":"turtle", "destination":"/spec/repository/", "source":source,
                "content":format!("<urn:test:policy> <urn:test:marker> \"{marker}\" .")
            })),
            200,
        );
    };
    import("specification", "PINNED");
    for (id, parent, branch, actions) in [
        (
            "task",
            "root-task",
            "/task/assigned/",
            vec!["read", "claim"],
        ),
        ("spec", "root-spec", "/spec/repository/", vec!["read"]),
        ("rules", "root-spec", "/spec/rules/", vec!["read"]),
    ] {
        p.check(1, "POST", "/grants", Some(json!({
            "id":id, "parent_id":parent, "recipient":pubkey(2), "branch":branch, "actions":actions
        })), 201);
    }
    let lease = p.check(
        2,
        "POST",
        "/tasks/claim-next",
        Some(json!({"lease_seconds":60})),
        200,
    );
    import("new-source", "FRESH");
    create(&p, "new-rule", "/spec/rules/new-rule/");
    create(&p, "private", "/spec/project/private/");
    assert_eq!(lease["intake_route"], "/tasks/assigned/intake");
    assert!(!lease["intake"].to_string().contains("FRESH"));
    let resumed = p.check(
        2,
        "POST",
        "/tasks/claim-next",
        Some(json!({"lease_seconds":60})),
        200,
    );
    assert_eq!(resumed["resumed"], true);
    assert_eq!(resumed["claim_id"], lease["claim_id"]);
    assert_eq!(resumed["revision"], lease["revision"]);
    assert_eq!(resumed["context"], lease["context"]);
    assert!(resumed["intake"].to_string().contains("FRESH"));
    let intake = p.check(
        2,
        "GET",
        resumed["intake_route"].as_str().unwrap(),
        None,
        200,
    );
    assert_eq!(resumed["intake"], intake);
    assert_eq!(intake["claim_id"], lease["claim_id"]);
    assert_eq!(intake["ticket"], "assigned");
    assert!(
        intake["project_ontologies"]
            .as_array()
            .unwrap()
            .iter()
            .any(|graph| {
                graph["source"] == "new-source"
                    && graph["turtle"].as_str().unwrap().contains("FRESH")
            })
    );
    assert!(
        intake["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|rule| rule["id"] == "new-rule")
    );
    assert!(intake["specifications"].as_array().unwrap().is_empty());
    let pinned = p.check(2, "GET", "/tasks/assigned/context", None, 200);
    assert_eq!(pinned, lease["context"]);
    p.check(1, "GET", "/tasks/assigned/intake", None, 404);

    for n in 0..22 {
        create(&p, &format!("rule-{n}"), &format!("/spec/rules/rule-{n}/"));
    }
    let first = p.check(2, "GET", "/tasks/assigned/intake", None, 200);
    let cursor = first["next_cursor"].as_str().unwrap();
    let remainder = format!("/tasks/assigned/intake?cursor={cursor}");
    p.check(2, "GET", &remainder, None, 200);
    create(&p, "newest", "/spec/rules/newest/");
    p.check(2, "GET", &remainder, None, 409);
    p.check(1, "POST", "/grants/spec/revoke", None, 200);
    let scoped = p.check(2, "GET", "/tasks/assigned/intake", None, 200);
    assert!(scoped["project_ontologies"].as_array().unwrap().is_empty());
    assert!(!scoped.to_string().contains("FRESH"));
    p.check(1, "POST", "/grants/rules/revoke", None, 200);
    let pinned = p.check(2, "GET", "/tasks/assigned/context", None, 200);
    assert!(pinned["rules"].as_array().unwrap().is_empty());
    p.check(1, "POST", "/grants/task/revoke", None, 200);
    p.check(2, "GET", "/tasks/assigned/intake", None, 404);

    let next_claim = || {
        p.check(
            1,
            "POST",
            "/tasks/claim-next",
            Some(json!({"lease_seconds":60})),
            200,
        )
    };
    let reissued = next_claim();
    assert_eq!(reissued["resumed"], false);
    assert_ne!(reissued["claim_id"], lease["claim_id"]);
    assert_eq!(reissued["revision"], lease["revision"]);
    assert!(reissued["intake"].to_string().contains("FRESH"));
    for n in 0..15 {
        import(&format!("extra-{n}"), "EXTRA");
    }
    let blocked = next_claim();
    assert_eq!(blocked["claim_id"], reissued["claim_id"]);
    let route = blocked["intake_route"].as_str().unwrap();
    let bounded = p.check(1, "GET", route, None, 422);
    assert_eq!(blocked["intake"], bounded);
    assert_eq!(blocked["context"], reissued["context"]);
}
