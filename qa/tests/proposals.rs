mod common;

use common::{Project, pubkey};
use serde_json::{Value, json};

fn project() -> Project {
    let project = Project::new();
    project.bootstrap();
    project.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":"parent","path":"/task/parent/","title":"Parent"})),
        201,
    );
    project
}

fn grant(project: &Project, id: &str, key: u8, action: &str) {
    project.check(
        1,
        "POST",
        "/grants",
        Some(
            json!({"id":id,"parent_id":"root-task","recipient":pubkey(key),
                    "branch":"/task/parent/","actions":["read",action]}),
        ),
        201,
    );
}

fn proposal(project: &Project, key: u8, change: Value) -> String {
    let result = project.check(key, "POST", "/proposals", Some(change), 201);
    assert_eq!(result["outcome"], "pending");
    format!("/proposals/{}", result["id"].as_str().unwrap())
}

#[test]
fn scoped_follow_up_requires_review_and_approval_is_idempotent() {
    let project = project();
    grant(&project, "suggesting", 2, "suggest");
    grant(&project, "reviewing", 3, "approve");
    grant(&project, "both", 2, "approve");
    let path = proposal(
        &project,
        2,
        json!({
            "kind":"follow_up","parent_id":"parent","expected_version":1,"id":"child","title":"Child"
        }),
    );
    project.check(1, "GET", "/nodes/child", None, 404);
    project.check(4, "GET", &path, None, 404);
    assert_eq!(
        project.check(4, "GET", "/proposals", None, 200)["proposals"],
        json!([])
    );
    assert_eq!(
        project.check(3, "GET", "/proposals", None, 200)["proposals"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let authored = project.check(2, "GET", "/proposals", None, 200);
    assert_eq!(authored["proposals"], json!([]));
    assert_eq!(
        project.check(2, "GET", &path, None, 200)["outcome"],
        "pending"
    );
    let approve = format!("{path}/approve");
    project.check(2, "POST", &approve, None, 403);
    project.check(
        3,
        "PATCH",
        "/nodes/parent",
        Some(json!({"expected_version":1,"title":"Bad"})),
        403,
    );
    let result = project.check(3, "POST", &approve, None, 200);
    assert_eq!(result["outcome"], "approved");
    assert_eq!(result["proposer"], pubkey(2));
    assert_eq!(result["reviewer"], pubkey(3));
    assert_eq!(
        result["resulting_revisions"],
        json!([{"id":"child","version":1}])
    );
    assert_eq!(result, project.check(3, "POST", &approve, None, 200));
    assert_eq!(
        project.check(3, "GET", "/proposals", None, 200)["proposals"],
        json!([])
    );
    let history = project.check(3, "GET", "/history/proposals/outcomes", None, 200);
    assert_eq!(history["proposals"], json!([result]));
    assert_eq!(
        project.check(4, "GET", "/history/proposals/outcomes", None, 200)["proposals"],
        json!([])
    );
    let child = project.check(1, "GET", "/nodes/child", None, 200);
    assert_eq!(child["path"], "/task/parent/child/");
    assert!(child["assignee"].is_null());
}

#[test]
fn stale_and_revoked_proposals_are_recorded_without_applying_edits() {
    let project = project();
    grant(&project, "suggesting", 2, "suggest");
    grant(&project, "reviewing", 3, "approve");
    let path = proposal(
        &project,
        2,
        json!({
            "kind":"ticket_edit","target_id":"parent","expected_version":1,"title":"Stale"
        }),
    );
    project.check(
        1,
        "PATCH",
        "/nodes/parent",
        Some(json!({"expected_version":1,"title":"Current"})),
        200,
    );
    assert_eq!(
        project.check(3, "POST", &format!("{path}/approve"), None, 200)["outcome"],
        "stale"
    );
    let path = proposal(
        &project,
        2,
        json!({
            "kind":"ticket_edit","target_id":"parent","expected_version":2,"title":"Revoked"
        }),
    );
    project.check(1, "POST", "/grants/reviewing/revoke", None, 200);
    project.check(3, "POST", &format!("{path}/approve"), None, 404);
    project.check(1, "POST", "/grants/suggesting/revoke", None, 200);
    assert_eq!(
        project.check(1, "POST", &format!("{path}/approve"), None, 200)["outcome"],
        "ineligible"
    );
    let parent = project.check(1, "GET", "/nodes/parent", None, 200);
    assert_eq!(parent["title"], "Current");
    assert_eq!(parent["version"], 2);
}

#[test]
fn proposal_rdf_review_checks_every_binding_and_commits_no_partial_edit() {
    let project = project();
    for (id, key, action, branch) in [
        ("author", 2, "suggest", "/spec/"),
        ("scoped-reviewer", 3, "approve", "/spec/a/"),
        ("reviewer", 4, "approve", "/spec/"),
    ] {
        project.check(
            1,
            "POST",
            "/grants",
            Some(json!({
                "id":id,"parent_id":"root-spec","recipient":pubkey(key),
                "branch":branch,"actions":["read",action]
            })),
            201,
        );
    }
    let content = "<urn:sample:subject> <urn:sample:predicate> \"proposed\" .";
    let first = proposal(
        &project,
        2,
        json!({
            "kind":"ontology_edit","edits":[
                {"destination":"/spec/a/","source":"test","expected_version":0,"content":content},
                {"destination":"/spec/b/","source":"test","expected_version":0,"content":content}
            ]
        }),
    );
    project.check(3, "GET", &first, None, 404);
    project.check(3, "POST", &format!("{first}/approve"), None, 404);
    project.check(
        1,
        "POST",
        "/imports",
        Some(json!({
            "destination":"/spec/b/","source":"test","format":"turtle",
            "content":"<urn:sample:subject> <urn:sample:predicate> \"direct\" ."
        })),
        200,
    );
    assert_eq!(
        project.check(4, "POST", &format!("{first}/approve"), None, 200)["outcome"],
        "stale"
    );

    let second = proposal(
        &project,
        2,
        json!({
            "kind":"ontology_edit","edits":[
                {"destination":"/spec/a/","source":"test","expected_version":0,"content":content},
                {"destination":"/spec/b/","source":"test","expected_version":1,"content":content}
            ]
        }),
    );
    let result = project.check(4, "POST", &format!("{second}/approve"), None, 200);
    assert_eq!(result["outcome"], "approved");
    assert_eq!(
        result["resulting_revisions"],
        json!([
            {"destination":"/spec/a/","source":"test","version":1},
            {"destination":"/spec/b/","source":"test","version":2}
        ])
    );
}

#[test]
fn task_description_proposal_updates_only_the_typed_field() {
    let project = project();
    grant(&project, "suggesting", 2, "suggest");
    grant(&project, "reviewing", 3, "approve");
    project.check(
        1,
        "PATCH",
        "/nodes/parent",
        Some(json!({
            "expected_version":1,"document":{"description":"Old","other":"Preserved"},
        })),
        200,
    );
    let path = proposal(
        &project,
        2,
        json!({
            "kind":"ticket_edit","target_id":"parent","expected_version":2,"description":"New"
        }),
    );
    let result = project.check(3, "POST", &format!("{path}/approve"), None, 200);
    assert_eq!(result["before"]["description"], "Old");
    let node = project.check(1, "GET", "/nodes/parent", None, 200);
    assert_eq!(
        node["document"],
        json!({"description":"New","other":"Preserved"})
    );
    assert_eq!(node["title"], "Parent");
}

#[test]
fn reviewers_contending_for_one_proposal_create_one_follow_up() {
    let project = project();
    grant(&project, "suggesting", 2, "suggest");
    grant(&project, "reviewing", 3, "approve");
    grant(&project, "also-reviewing", 4, "approve");
    let path = proposal(
        &project,
        2,
        json!({
            "kind":"follow_up","parent_id":"parent","expected_version":1,"id":"race","title":"Race"
        }),
    );
    let route = format!("{path}/approve");
    let ready = std::sync::Barrier::new(2);
    let mut statuses = std::thread::scope(|scope| {
        [3, 4]
            .map(|key| {
                let project = &project;
                let ready = &ready;
                let route = &route;
                scope.spawn(move || {
                    let auth = project.signed(key, "POST", route, &[]);
                    ready.wait();
                    project.send("POST", route, &[], Some(&auth)).0
                })
            })
            .map(|handle| handle.join().unwrap())
    });
    statuses.sort();
    assert_eq!(statuses, [200, 409]);
    assert_eq!(
        project.check(1, "GET", "/nodes/race", None, 200)["version"],
        1
    );
}

#[path = "common/socket.rs"]
mod socket;

#[test]
fn approval_watch_refreshes_only_for_authorized_approvers() {
    let project = project();
    grant(&project, "suggesting", 2, "suggest");
    grant(&project, "reviewing", 3, "approve");
    let route = "/watch?queue=approvals";
    let mut reviewer = socket::Watch::connect(&project, 3, route);
    let mut control = socket::Watch::connect(&project, 1, route);
    let path = proposal(
        &project,
        2,
        json!({
            "kind":"ticket_edit","target_id":"parent","expected_version":1,"title":"Proposed"
        }),
    );
    assert_eq!(reviewer.event(), json!({"status":"approvals"}));
    assert_eq!(control.event(), json!({"status":"approvals"}));
    project.check(1, "POST", "/grants/reviewing/revoke", None, 200);
    project.check(1, "POST", &format!("{path}/approve"), None, 200);
    reviewer.expect_access_ended();
    drop(control);
    let _reconnected = socket::Watch::connect(&project, 1, route);
    assert_eq!(
        project.check(1, "GET", &path, None, 200)["outcome"],
        "approved"
    );
}

#[test]
#[ignore = "run explicitly to measure a paginated approval queue"]
fn proposal_queue_profile() {
    use std::time::Instant;

    let project = project();
    grant(&project, "reviewing", 3, "approve");
    project.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":"other","path":"/task/other/","title":"Other scope"})),
        201,
    );
    let grants = Instant::now();
    for n in 0..96 {
        for action in ["read", "approve"] {
            project.check(
                1,
                "POST",
                "/grants",
                Some(json!({
                    "id":format!("profile-{action}-{n:03}"),"parent_id":"root-task",
                    "recipient":pubkey(3),"branch":format!("/task/a-{action}-{n:03}/"),
                    "actions":[action]
                })),
                201,
            );
        }
    }
    let grants = grants.elapsed();
    let subscriptions = Instant::now();
    for _ in 0..20 {
        drop(socket::Watch::connect(
            &project,
            3,
            "/watch?queue=approvals",
        ));
    }
    let subscriptions = subscriptions.elapsed();
    let populate = Instant::now();
    for n in 0..200 {
        let target = if n % 2 == 0 { "parent" } else { "other" };
        proposal(
            &project,
            1,
            json!({
                "kind":"ticket_edit","target_id":target,"expected_version":1,"title":format!("Edit {n}")
            }),
        );
    }
    let populate = populate.elapsed();
    let read = Instant::now();
    let mut path = "/proposals".to_owned();
    let mut seen = std::collections::HashSet::new();
    let mut pages = 0;
    loop {
        let result = project.check(3, "GET", &path, None, 200);
        let proposals = result["proposals"].as_array().unwrap();
        assert_eq!(proposals.len(), 20);
        for proposal in proposals {
            assert_eq!(proposal["change"]["target_id"], "parent");
            assert!(seen.insert(proposal["id"].as_str().unwrap().to_owned()));
        }
        pages += 1;
        let Some(next) = result["next"].as_str() else {
            break;
        };
        path = format!("/proposals?after={next}");
    }
    assert_eq!(seen.len(), 100);
    println!(
        "proposal queue: seeded 192 disjoint grants in {grants:?}, opened 20 sockets in {subscriptions:?}, seeded 200 proposals in {populate:?}, read 100 visible proposals in {pages} pages in {:?}",
        read.elapsed(),
    );
}

#[test]
fn typed_ticket_proposals_preserve_unchanged_legacy_fields() {
    let p = project();
    grant(&p, "suggesting", 2, "suggest");
    grant(&p, "reviewing", 3, "approve");
    p.check(
        1,
        "PATCH",
        "/nodes/parent",
        Some(json!({"expected_version":1,"document":{
            "issue_type":"bug", "acceptance_criteria":"Existing prose", "files":17,
            "extension":{"enabled":true}, "actual_behavior":null, "expected_behavior":null
        }})),
        200,
    );

    let typed = json!({
        "ticket_schema_version":1, "expected_behavior":"Save", "required_skills":["sqlite"],
        "duplicate_of":"unresolved-ticket", "due_date":"2026-12-31"
    });
    let path = proposal(
        &p,
        2,
        json!({"kind":"ticket_edit","target_id":"parent","expected_version":2,
                      "ticket_fields":typed}),
    );
    let pending = p.check(3, "GET", &path, None, 200);
    assert_eq!(pending["change"]["ticket_fields"], typed);
    assert_eq!(
        pending["before"],
        json!({"ticket_fields":{"expected_behavior":null}})
    );
    p.check(3, "POST", &format!("{path}/approve"), None, 200);
    let mut expected = json!({
        "issue_type":"bug", "acceptance_criteria":"Existing prose", "files":17,
        "extension":{"enabled":true}, "actual_behavior":null
    });
    expected
        .as_object_mut()
        .unwrap()
        .extend(typed.as_object().unwrap().clone());
    assert_eq!(
        p.check(1, "GET", "/nodes/parent", None, 200)["document"],
        expected
    );

    let path = proposal(
        &p,
        2,
        json!({"kind":"follow_up","parent_id":"parent","expected_version":3,
                      "id":"child","title":"Child","description":"Investigate",
                      "ticket_fields":{"issue_type":"investigation","acceptance_criteria":["Reproduce"]}}),
    );
    p.check(3, "POST", &format!("{path}/approve"), None, 200);
    assert_eq!(
        p.check(1, "GET", "/nodes/child", None, 200)["document"],
        json!({"description":"Investigate","issue_type":"investigation","acceptance_criteria":["Reproduce"]})
    );
    p.check(
        2,
        "POST",
        "/proposals",
        Some(
            json!({"kind":"ticket_edit","target_id":"parent","expected_version":3,
                    "ticket_fields":{"due_date":"2026-02-30"}}),
        ),
        400,
    );
}
