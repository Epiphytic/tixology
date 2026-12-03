mod common;
// Each integration binary uses a subset of the shared socket fixture.
#[allow(dead_code)]
#[path = "common/socket.rs"]
mod socket;

use common::Project;
use common::pubkey;
use serde_json::json;
use socket::Watch;

#[test]
fn delegated_agent_updates_a_spec_records_approval_and_wakes_the_lead() {
    let p = Project::new();
    p.bootstrap();
    for (id, path) in [("parser", "/task/parser/"), ("format", "/spec/format/")] {
        p.check(
            1,
            "POST",
            "/nodes",
            Some(json!({"id":id,"path":path,"title":id})),
            201,
        );
    }
    let mut watcher = Watch::connect(&p, 1, "/watch?branch=/task/parser/&status=completed");
    p.check(1,"POST","/tasks/handoff",Some(json!({
        "parent_id":"parser","idempotency_key":"assign-csv","assignee":pubkey(2),
        "task":{"id":"csv","path":"/task/parser/csv/","title":"Specify quoted fields"},
        "grants":[
            {"id":"task-csv","parent_id":"root-task","branch":"/task/parser/csv/","actions":["read","claim","write"]},
            {"id":"spec-csv","parent_id":"root-spec","branch":"/spec/format/","actions":["read","write"]},
            {"id":"history-csv","parent_id":"root-history","branch":"/history/format/","actions":["read","append"]}
        ]
    })),201);
    let lease = p.check(
        2,
        "POST",
        "/tasks/csv/claim",
        Some(json!({"lease_seconds":30})),
        200,
    );
    let token = &lease["token"];
    let edited=p.check(2,"PATCH","/nodes/format",Some(json!({"expected_version":1,"title":"CSV format","document":{"summary":"Quote embedded delimiters"},"task_id":"csv","lease_token":token})),200);
    assert_eq!(edited["version"], 2);
    let commit = "1234567890abcdef1234567890abcdef12345678";
    let decision=p.check(2,"POST","/history",Some(json!({"id":"approved","path":"/history/format/quoted/","kind":"approval","commit":commit,"title":"Approved quote handling","affected":["format"],"task_id":"csv","lease_token":token})),201);
    assert_eq!(decision["task_id"], "csv");
    p.check(
        2,
        "POST",
        "/tasks/csv/complete",
        Some(json!({"token":token})),
        200,
    );
    let event = watcher.event();
    assert_eq!(
        event,
        json!({"id":"csv","path":"/task/parser/csv/","status":"completed"})
    );
    let timeline = p.check(
        1,
        "POST",
        "/history/query",
        Some(json!({"affected":"format"})),
        200,
    );
    assert_eq!(timeline["entries"][0]["commit"], commit);
    assert_eq!(
        p.check(1, "GET", "/nodes/format", None, 200)["document"]["summary"],
        "Quote embedded delimiters"
    );
    p.check(2,"PATCH","/nodes/format",Some(json!({"expected_version":2,"title":"After completion","task_id":"csv","lease_token":token})),409);
}
