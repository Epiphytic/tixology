mod common;

use common::{Project, pubkey};
use serde_json::{Value, json};

fn task(p: &Project, id: &str) -> Value {
    p.check(1, "GET", &format!("/nodes/{id}"), None, 200)["document"].clone()
}

#[test]
fn task_api_and_phase_plan_validate_and_preserve_execution_requirements() {
    let p = Project::new();
    p.bootstrap();
    let req = json!({"llm":["opus","gpt-6"],"host.os":"macos","project.renderer":"metal"});
    let malformed = json!({"llm":[]});
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({
            "id":"rejected","path":"/task/rejected/","title":"Bad requirements",
            "document":{"execution_requirements":malformed}
        })),
        400,
    );
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({
            "id":"task","path":"/task/task/","title":"Ticket",
            "document":{"execution_requirements":req}
        })),
        201,
    );
    assert_eq!(task(&p, "task")["execution_requirements"], req);
    p.check(
        1,
        "PATCH",
        "/nodes/task",
        Some(json!({
            "expected_version":1,"document":{"execution_requirements":null}
        })),
        400,
    );
    assert_eq!(task(&p, "task")["execution_requirements"], req);

    let mut plan = json!({
        "version":1,"operation_key":"capabilities","phase":{"id":"phase","path":"/task/phase/"},
        "tasks":[{"local_id":"first","title":"First","document":{"execution_requirements":malformed}},
                 {"local_id":"second","title":"Second"}]
    });
    p.check(1, "POST", "/phases/plan/preview", Some(plan.clone()), 422);
    plan["tasks"][0]["document"]["execution_requirements"] = req.clone();
    let preview = p.check(1, "POST", "/phases/plan/preview", Some(plan.clone()), 200);
    plan["expected_digest"] = preview["digest"].clone();
    p.check(1, "POST", "/phases/plan", Some(plan), 201);
    assert_eq!(
        task(&p, preview["task_ids"]["first"].as_str().unwrap())["execution_requirements"],
        req
    );
    assert!(
        task(&p, preview["task_ids"]["second"].as_str().unwrap())
            .get("execution_requirements")
            .is_none()
    );

    p.check(
        1,
        "PATCH",
        "/nodes/task",
        Some(json!({
            "expected_version":1,"document":{"description":"A client can omit the optional field"}
        })),
        200,
    );
    assert!(task(&p, "task").get("execution_requirements").is_none());
}

#[test]
fn capture_and_edit_preserve_requirements_through_approval() {
    let p = Project::new();
    p.bootstrap();
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":"parent","path":"/task/parent/","title":"Parent"})),
        201,
    );
    for (id, identity, action) in [("suggesting", 2, "suggest"), ("reviewing", 3, "approve")] {
        p.check(
            1,
            "POST",
            "/grants",
            Some(json!({
                "id":id,"parent_id":"root-task","recipient":pubkey(identity),
                "branch":"/task/parent/","actions":["read",action]
            })),
            201,
        );
    }
    let req = json!({"harness":"claude","network":"restricted"});
    let direct = p.check(
        1,
        "POST",
        "/tasks/add",
        Some(json!({
            "parent":"parent","title":"Direct capture","execution_requirements":req
        })),
        201,
    );
    assert_eq!(
        task(&p, direct["id"].as_str().unwrap())["execution_requirements"],
        req
    );

    let suggested = p.check(
        2,
        "POST",
        "/tasks/add",
        Some(json!({
            "parent":"parent","title":"Suggested capture","execution_requirements":req
        })),
        201,
    );
    let proposed = format!("/proposals/{}", suggested["proposal_id"].as_str().unwrap());
    let proposal = p.check(3, "GET", &proposed, None, 200);
    assert_eq!(
        proposal["change"]["ticket_fields"]["execution_requirements"],
        req
    );
    p.check(3, "POST", &format!("{proposed}/approve"), None, 200);
    let id = suggested["id"].as_str().unwrap();
    assert_eq!(task(&p, id)["execution_requirements"], req);

    let revised = json!({"harness":["codex","claude"],"sandbox":"workspace-write"});
    let edit = p.check(
        2,
        "POST",
        "/proposals",
        Some(json!({
            "kind":"ticket_edit","target_id":id,"expected_version":1,
            "ticket_fields":{"execution_requirements":revised}
        })),
        201,
    );
    p.check(
        3,
        "POST",
        &format!("/proposals/{}/approve", edit["id"].as_str().unwrap()),
        None,
        200,
    );
    assert_eq!(task(&p, id)["execution_requirements"], revised);
}
