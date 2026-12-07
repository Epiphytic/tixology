#![cfg(not(feature = "workflow-role-preview"))]

mod common;

use common::Project;
use serde_json::json;

#[test]
fn default_host_refuses_new_workflow_pins_and_keeps_ordinary_admission() {
    let project = Project::new();
    project.bootstrap();
    project.check(
        1,
        "POST",
        "/phases",
        Some(json!({"id": "release", "path": "/task/release/"})),
        201,
    );
    let digests = [
        "a23e82757619c128e391360eac49c0105d5c7f0a9de81d1e2aafba3b420bba4c",
        "f9752df057ff6eb1fe70015972269a9318abb5dd41117901364803cc04d54f36",
    ];
    for (index, digest) in digests.into_iter().enumerate() {
        let id = format!("workflow-candidate-{index}");
        let path = format!("/task/release/{id}/");
        project.check(
            1,
            "POST",
            "/nodes",
            Some(json!({"id": id, "path": path, "title": "Candidate"})),
            201,
        );
        let route = format!("/tasks/{id}/accept");
        let workflow = format!("/tasks/{id}/workflow");
        let before = project.check(1, "GET", &workflow, None, 200);
        assert!(before["workflow"].is_null());
        project.check(
            1,
            "POST",
            &route,
            Some(json!({"workflow_digest": "f".repeat(64)})),
            400,
        );
        project.check(
            1,
            "POST",
            &route,
            Some(json!({"workflow_digest": digest})),
            409,
        );
        assert_eq!(project.check(1, "GET", &workflow, None, 200), before);
        assert_eq!(
            project
                .check(1, "GET", "/tasks/ready", None, 200)
                .as_array()
                .unwrap()
                .len(),
            index,
        );
        project.check(1, "POST", &route, Some(json!({})), 200);
    }
    let ready = project.check(1, "GET", "/tasks/ready", None, 200);
    assert_eq!(ready.as_array().unwrap().len(), 2);
    let claimed = project.check(
        1,
        "POST",
        "/tasks/claim-next",
        Some(json!({"lease_seconds": 30})),
        200,
    );
    assert_eq!(claimed["task"]["id"], ready[0]["id"]);
}
