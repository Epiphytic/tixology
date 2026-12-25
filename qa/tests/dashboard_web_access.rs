mod common;

use common::{Project, pubkey};
use serde_json::{Value, json};

fn invite(p: &Project, key: u8, action: &str, body: Value, status: u16) -> Value {
    p.check(
        key,
        "POST",
        &format!("/dashboard/invitations/{action}"),
        Some(body),
        status,
    )
}

fn read(p: &Project, actor: u8, operation: &str, scope: &str, status: u16) -> Value {
    let body = if operation == "access" {
        json!({"scope":scope})
    } else {
        json!({"scope":scope,"limit":10})
    };
    p.check(
        actor,
        "POST",
        &format!("/dashboard/{operation}"),
        Some(body),
        status,
    )
}

#[test]
fn preview_discloses_only_proven_pairing_metadata_and_access_is_live() {
    let p = Project::new();
    p.bootstrap();
    for (id, path, title) in [
        ("visible", "/task/selected/one/", "visible protected title"),
        ("hidden", "/task/private/two/", "private protected title"),
    ] {
        p.check(
            1,
            "POST",
            "/nodes",
            Some(json!({
                "id":id,"path":path,"title":title,"document":{"private":"raw private document"}
            })),
            201,
        );
    }
    let scope = "/task/selected/";
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":"selected","path":scope,"title":"Selected scope"})),
        201,
    );
    let issued = invite(&p, 1, "issue", json!({"scope":scope}), 201);
    let pair = json!({"invitation_id":issued["invitation_id"],"secret":issued["secret"]});
    let unsigned = p.send(
        "POST",
        "/dashboard/read",
        br#"{"scope":"/task/selected/","limit":10}"#,
        None,
    );
    assert_eq!(unsigned.0, 401);
    assert!(!unsigned.1.contains("protected"));
    for operation in ["access", "read"] {
        let denied = read(&p, 2, operation, scope, 403);
        assert!(!denied.to_string().contains("protected"));
    }
    for operation in ["access", "read"] {
        let malformed = read(&p, 2, operation, "/task/selected", 400);
        assert!(!malformed.to_string().contains("protected"));
    }
    let preview = invite(&p, 2, "preview", pair.clone(), 200);
    assert_eq!(preview["scope"], scope);
    assert_eq!(preview["browser_key"], pubkey(2));
    assert!(!preview.to_string().contains("protected"));
    assert!(
        !preview
            .to_string()
            .contains(issued["secret"].as_str().unwrap())
    );
    assert_eq!(
        invite(&p, 3, "preview", pair.clone(), 200)["browser_key"],
        pubkey(3)
    );
    invite(
        &p,
        1,
        "approve",
        json!({"invitation_id":issued["invitation_id"],"browser_key":pubkey(2)}),
        403,
    );
    invite(&p, 2, "pair", pair.clone(), 200);
    invite(&p, 3, "preview", pair.clone(), 403);
    let receipt = invite(
        &p,
        1,
        "approve",
        json!({"invitation_id":issued["invitation_id"],"browser_key":pubkey(2)}),
        200,
    );
    invite(&p, 2, "preview", pair, 403);
    let session = read(&p, 2, "access", scope, 200);
    assert_eq!(session["scope"], scope);
    assert!(session["valid_for"].as_i64().unwrap() > 0);
    let rows = read(&p, 2, "read", scope, 200);
    assert!(
        rows["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["title"] == "visible protected title")
    );
    assert!(!rows.to_string().contains("private protected title"));
    assert!(!rows.to_string().contains("raw private document"));
    read(&p, 2, "read", "/task/private/", 403);
    let other = Project::new();
    other.bootstrap();
    read(&other, 2, "access", scope, 403);
    let path = "/dashboard/read";
    let body = br#"{"scope":"/task/selected/","limit":10}"#;
    let foreign = other.signed(2, "POST", path, body);
    let rejected = p.send("POST", path, body, Some(&foreign));
    assert_eq!(rejected.0, 401);
    assert!(!rejected.1.contains("protected"));
    let fresh = p.signed(2, "POST", path, body);
    assert_eq!(p.send("POST", path, body, Some(&fresh)).0, 200);
    let reused = p.send("POST", path, body, Some(&fresh));
    assert_eq!(reused.0, 409);
    assert!(!reused.1.contains("protected"));
    p.check(
        1,
        "POST",
        &format!("/grants/{}/revoke", receipt["grant_id"].as_str().unwrap()),
        None,
        200,
    );
    read(&p, 2, "access", scope, 403);
    read(&p, 2, "read", scope, 403);
}

#[test]
fn dashboard_status_task_and_phase_report_states_timestamps_and_scope() {
    let p = Project::new();
    p.bootstrap();
    let scope = "/task/selected/";
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":"selected","path":scope,"title":"Selected scope"})),
        201,
    );
    // Register a workflow phase inside scope and an outside sibling phase.
    p.check(
        1,
        "POST",
        "/phases",
        Some(json!({"id":"phase-a","path":"/task/selected/phase-a/"})),
        201,
    );
    p.check(
        1,
        "POST",
        "/phases",
        Some(json!({"id":"phase-outside","path":"/task/outside/"})),
        201,
    );
    // Out-of-scope blocker node (must never leak ID or title inside scope).
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({
            "id":"ext-blocker",
            "path":"/task/outside/secret-dep/",
            "title":"SUPER SECRET OUTSIDE BLOCKER",
            "document":{"ticket_schema_version":1,"issue_type":"task","description":"top secret"}
        })),
        201,
    );
    // Create tasks covering all 7 required statuses + out-of-scope sibling.
    let create_task = |id: &str, path: &str, title: &str, priority: u8, desc: &str| {
        p.check(
            1,
            "POST",
            "/nodes",
            Some(json!({
                "id":id,"path":path,"title":title,"priority":priority,
                "document":{
                    "ticket_schema_version":1,
                    "issue_type":"task",
                    "description":desc,
                    "acceptance_criteria":["First criterion","Second criterion"]
                }
            })),
            201,
        );
    };
    create_task(
        "t-ready",
        "/task/selected/phase-a/ready/",
        "Ready task",
        200,
        "Ready to claim now",
    );
    create_task(
        "t-claimed",
        "/task/selected/phase-a/claimed/",
        "Claimed task",
        190,
        "In progress now",
    );
    create_task(
        "t-awaiting",
        "/task/selected/phase-a/awaiting/",
        "Awaiting review task",
        180,
        "Waiting on reviewer",
    );
    create_task(
        "t-reviewing",
        "/task/selected/phase-a/reviewing/",
        "Reviewing task",
        170,
        "Under active review",
    );
    create_task(
        "t-held",
        "/task/selected/phase-a/held/",
        "Held task",
        160,
        "Paused for decision",
    );
    create_task(
        "t-blocked",
        "/task/selected/phase-a/blocked/",
        "Blocked task",
        150,
        "Blocked by external dep",
    );
    create_task(
        "t-deferred",
        "/task/selected/phase-a/deferred/",
        "Deferred task",
        140,
        "Deferred until later",
    );

    // Designate phase authority and accept tasks so they have signed accepted_at timestamps.
    p.check(
        1,
        "POST",
        "/phases/authority",
        Some(json!({"grant":"root-task"})),
        201,
    );
    p.check(
        1,
        "POST",
        "/phases/phase-a/accept",
        Some(json!({"tasks":["t-ready","t-claimed","t-awaiting","t-reviewing","t-held","t-blocked","t-deferred"]})),
        200,
    );

    // Block t-blocked on ext-blocker (out of scope).
    p.check(
        1,
        "POST",
        "/edges",
        Some(json!({"from_id":"t-blocked","to_id":"ext-blocker","kind":"depends_on"})),
        201,
    );
    // Defer t-deferred.
    p.check(
        1,
        "POST",
        "/tasks/t-deferred/defer",
        Some(json!({"until":2_100_000_000_i64,"operation_key":"def-1","expected_sequence":0,"reason":"Waiting on vendor"})),
        200,
    );
    // Claim t-claimed and record a turn comment.
    let claimed_lease = p.check(
        1,
        "POST",
        "/tasks/t-claimed/claim",
        Some(json!({"lease_seconds":900})),
        200,
    );
    p.check(
        1,
        "POST",
        "/tasks/t-claimed/turn",
        Some(json!({
            "token":claimed_lease["token"],
            "claim":claimed_lease["claim_id"],
            "turn_id":"turn-1",
            "comment":"Working through implementation"
        })),
        200,
    );
    // Submit t-awaiting for detached review.
    let awaiting_lease = p.check(
        1,
        "POST",
        "/tasks/t-awaiting/claim",
        Some(json!({"lease_seconds":900})),
        200,
    );
    p.check(
        1,
        "POST",
        "/tasks/t-awaiting/detached-review/submit",
        Some(json!({
            "token":awaiting_lease["token"],"claim_id":awaiting_lease["claim_id"],
            "generation":awaiting_lease["generation"],"revision":awaiting_lease["revision"],
            "operation_id":"sub-await","artifact_head":"a".repeat(40),"evidence":"Submitted for review"
        })),
        200,
    );
    // Submit and acquire review on t-reviewing (actor 3 as independent reviewer).
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({"id":"rev","parent_id":"root-task","recipient":pubkey(3),"branch":scope,"actions":["read","approve"],"delegable":false})),
        201,
    );
    let rev_lease = p.check(
        1,
        "POST",
        "/tasks/t-reviewing/claim",
        Some(json!({"lease_seconds":900})),
        200,
    );
    p.check(
        1,
        "POST",
        "/tasks/t-reviewing/detached-review/submit",
        Some(json!({
            "token":rev_lease["token"],"claim_id":rev_lease["claim_id"],
            "generation":rev_lease["generation"],"revision":rev_lease["revision"],
            "operation_id":"sub-rev","artifact_head":"b".repeat(40),"evidence":"Ready for active review"
        })),
        200,
    );
    p.check(
        3,
        "POST",
        "/tasks/t-reviewing/detached-review/acquire",
        Some(
            json!({"handoff_operation_id":"sub-rev","operation_id":"acq-rev","lease_seconds":900}),
        ),
        200,
    );
    // Hold t-held via detached review hold.
    let held_lease = p.check(
        1,
        "POST",
        "/tasks/t-held/claim",
        Some(json!({"lease_seconds":900})),
        200,
    );
    p.check(
        1,
        "POST",
        "/tasks/t-held/detached-review/hold",
        Some(json!({
            "token":held_lease["token"],"claim_id":held_lease["claim_id"],
            "generation":held_lease["generation"],"revision":held_lease["revision"],
            "operation_id":"hold-1","next_owner":pubkey(1),"evidence":"Need design decision"
        })),
        200,
    );

    // Issue and approve scoped dashboard reader (actor 2) on /task/selected/.
    let issued = invite(&p, 1, "issue", json!({"scope":scope}), 201);
    let pair = json!({"invitation_id":issued["invitation_id"],"secret":issued["secret"]});
    invite(&p, 2, "pair", pair, 200);
    let receipt = invite(
        &p,
        1,
        "approve",
        json!({"invitation_id":issued["invitation_id"],"browser_key":pubkey(2)}),
        200,
    );

    // Unsigned request rejected.
    let unsigned = p.send(
        "POST",
        "/dashboard/status",
        br#"{"scope":"/task/selected/"}"#,
        None,
    );
    assert_eq!(unsigned.0, 401);

    // Read status board.
    let status_body = p.check(
        2,
        "POST",
        "/dashboard/status",
        Some(json!({"scope":scope,"limit":50})),
        200,
    );
    let raw_status = status_body.to_string();
    assert!(
        !raw_status.contains("ext-blocker"),
        "external blocker ID leaked"
    );
    assert!(
        !raw_status.contains("SUPER SECRET OUTSIDE BLOCKER"),
        "external blocker title leaked"
    );
    assert!(
        !raw_status.contains("top secret"),
        "external blocker description leaked"
    );
    assert!(
        !raw_status.contains("phase-outside"),
        "out-of-scope phase leaked"
    );
    assert!(status_body["observed_at"].as_i64().is_some());

    let items = status_body["items"].as_array().unwrap();
    // 7 tasks in phase-a plus the open scope root node "selected" (priority 100).
    assert_eq!(items.len(), 8);
    let status_of = |id: &str| {
        items.iter().find(|it| it["id"] == id).unwrap()["status"]
            .as_str()
            .unwrap()
    };
    assert_eq!(status_of("t-ready"), "ready");
    assert_eq!(status_of("t-claimed"), "claimed");
    assert_eq!(status_of("t-awaiting"), "awaiting-review");
    assert_eq!(status_of("t-reviewing"), "reviewing");
    assert_eq!(status_of("t-held"), "held");
    assert_eq!(status_of("t-blocked"), "blocked");
    assert_eq!(status_of("t-deferred"), "deferred");
    // Priority descending order.
    let ids: Vec<&str> = items.iter().map(|it| it["id"].as_str().unwrap()).collect();
    assert_eq!(
        ids,
        vec![
            "t-ready",
            "t-claimed",
            "t-awaiting",
            "t-reviewing",
            "t-held",
            "t-blocked",
            "t-deferred",
            "selected"
        ]
    );
    let reviewing = items.iter().find(|it| it["id"] == "t-reviewing").unwrap();
    assert!(
        reviewing["lease_expires_at"].as_i64().is_some(),
        "reviewing task must expose review lease expiry"
    );

    // Verify timestamps and rollover fields.
    let claimed = items.iter().find(|it| it["id"] == "t-claimed").unwrap();
    assert!(claimed["created_at"].as_i64().is_some());
    assert!(
        claimed["state_since"].as_i64().unwrap() <= status_body["observed_at"].as_i64().unwrap()
    );
    assert_eq!(claimed["description_excerpt"], "In progress now");
    assert_eq!(claimed["acceptance_summary"]["count"], 2);
    assert_eq!(
        claimed["latest_activity"]["excerpt"],
        "Working through implementation"
    );

    let blocked = items.iter().find(|it| it["id"] == "t-blocked").unwrap();
    assert_eq!(
        blocked["blockers"][0],
        json!({"id": null, "title": "External prerequisite", "in_scope": false})
    );
    let deferred = items.iter().find(|it| it["id"] == "t-deferred").unwrap();
    assert_eq!(deferred["reason"], "Waiting on vendor");
    assert_eq!(deferred["deferred_until"], 2_100_000_000_i64);
    let held = items.iter().find(|it| it["id"] == "t-held").unwrap();
    assert_eq!(held["reason"], "Need design decision");

    // Task detail drill-down (in scope succeeds, out of scope fails closed).
    let task_detail = p.check(
        2,
        "POST",
        "/dashboard/task",
        Some(json!({"scope":scope,"id":"t-claimed"})),
        200,
    );
    assert_eq!(task_detail["task"]["id"], "t-claimed");
    assert_eq!(
        task_detail["task"]["acceptance_criteria"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(task_detail["activity"].as_array().unwrap().len(), 1);
    p.check(
        2,
        "POST",
        "/dashboard/task",
        Some(json!({"scope":scope,"id":"ext-blocker"})),
        404,
    );

    // Phase detail drill-down (in scope succeeds, out of scope fails closed).
    let phase_detail = p.check(
        2,
        "POST",
        "/dashboard/phase",
        Some(json!({"scope":scope,"phase":"phase-a","limit":50})),
        200,
    );
    assert_eq!(phase_detail["phase"]["id"], "phase-a");
    assert_eq!(phase_detail["counts"]["total"], 7);
    assert_eq!(phase_detail["counts"]["in_process"], 3);
    assert_eq!(phase_detail["counts"]["queued"], 4);
    assert!(!phase_detail.to_string().contains("ext-blocker"));
    p.check(
        2,
        "POST",
        "/dashboard/phase",
        Some(json!({"scope":scope,"phase":"phase-outside","limit":50})),
        404,
    );

    // Event replay rejected with 409.
    let replay_body = br#"{"scope":"/task/selected/","limit":50}"#;
    let fresh = p.signed(2, "POST", "/dashboard/status", replay_body);
    assert_eq!(
        p.send("POST", "/dashboard/status", replay_body, Some(&fresh))
            .0,
        200
    );
    assert_eq!(
        p.send("POST", "/dashboard/status", replay_body, Some(&fresh))
            .0,
        409
    );

    // Revoking grant immediately denies all three endpoints.
    p.check(
        1,
        "POST",
        &format!("/grants/{}/revoke", receipt["grant_id"].as_str().unwrap()),
        None,
        200,
    );
    p.check(
        2,
        "POST",
        "/dashboard/status",
        Some(json!({"scope":scope})),
        403,
    );
    p.check(
        2,
        "POST",
        "/dashboard/task",
        Some(json!({"scope":scope,"id":"t-claimed"})),
        403,
    );
    p.check(
        2,
        "POST",
        "/dashboard/phase",
        Some(json!({"scope":scope,"phase":"phase-a"})),
        403,
    );
}
