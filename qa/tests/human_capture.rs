mod common;
#[path = "../../crates/cli/src/human_capture.rs"]
mod human_capture;

use common::Project;
use human_capture::{Capture, Error};
use serde_json::{Value, json};
use std::{sync::Barrier, thread};

// Keep unrelated project migrations from exhausting the fixture's ten-second
// HTTP budget. The concurrent capture test still races three independent clients.
static FIXTURE: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn send(
    project: &Project,
    actor: u8,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> Result<(u16, Value), Error> {
    let bytes = body
        .map(|v| serde_json::to_vec(&v).unwrap())
        .unwrap_or_default();
    let signature = project.signed(actor, method, path, &bytes);
    let (status, text) = project.send(method, path, &bytes, Some(&signature));
    Ok((status, serde_json::from_str(&text).unwrap_or(Value::Null)))
}

fn verify(project: &Project, op: &Capture, title: &str) {
    let outcome = op.outcome_id();
    let scope = op.scope_id();
    let node = project.check(1, "GET", &format!("/nodes/{outcome}"), None, 200);
    assert_eq!(
        node["document"]["planning_maturity"]["maturity"],
        "unscoped"
    );
    assert_eq!(node["title"], title);
    assert_eq!(node["document"]["capture"]["scope_id"], scope);
    project.check(
        1,
        "POST",
        &format!("/tasks/{outcome}/claim"),
        Some(json!({"lease_seconds":60})),
        409,
    );
    let child = project.check(1, "GET", &format!("/nodes/{scope}"), None, 200);
    assert_eq!(child["title"], "Scope this outcome");
    assert_eq!(child["document"]["capture"]["outcome_id"], outcome);
    let ready = project.check(1, "GET", "/tasks/ready", None, 200);
    assert_eq!(ready.as_array().unwrap().len(), 1);
    assert_eq!(ready[0]["id"], scope);
    let report = project.check(
        1,
        "POST",
        "/graph/dependencies",
        Some(json!({"task":outcome,"depth":1})),
        200,
    );
    assert_eq!(report["rows"].as_array().unwrap().len(), 1);
    assert_eq!(report["rows"][0]["producer"]["id"], scope);
    assert_eq!(report["rows"][0]["consumer"]["id"], outcome);
    assert_eq!(report["rows"][0]["kind"], "depends_on");
    let reverse = project.check(
        1,
        "POST",
        "/graph/dependencies",
        Some(json!({"task":scope,"direction":"upstream","depth":1})),
        200,
    );
    assert_eq!(reverse["rows"], json!([]));
}

#[test]
fn concurrent_capture_creates_one_action_and_one_edge() {
    let _fixture = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let project = Project::new();
    project.bootstrap();
    let barrier = Barrier::new(3);
    thread::scope(|s| {
        for _ in 0..3 {
            s.spawn(|| {
                let op = Capture::new("shared", "Prepare release").unwrap();
                barrier.wait();
                op.apply(|m, p, b| send(&project, 1, m, p, b)).unwrap();
            });
        }
    });
    verify(
        &project,
        &Capture::new("shared", "Prepare release").unwrap(),
        "Prepare release",
    );
}

#[test]
fn interrupted_writes_are_repaired_without_losing_estimates() {
    let _fixture = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    for lose in 1..=3 {
        let project = Project::new();
        project.bootstrap();
        let original = Capture::new("idea", "Prepare release").unwrap();
        let mut writes = 0;
        let result = original.apply(|m, p, b| {
            let reply = send(&project, 1, m, p, b)?;
            if p == "/nodes" || p == "/edges" {
                writes += 1;
                assert_eq!(p, ["/nodes", "/nodes", "/edges"][writes - 1]);
                if writes == lose {
                    return Err(Error::Offline);
                }
            }
            Ok(reply)
        });
        assert!(matches!(result, Err(Error::Offline)));
        assert_eq!(writes, lose);
        let id = original.outcome_id();
        project.check(
            1,
            "POST",
            &format!("/tasks/{id}/claim"),
            Some(json!({"lease_seconds":60})),
            409,
        );
        let path = format!("/nodes/{id}");
        let mut outcome = project.check(1, "GET", &path, None, 200);
        let estimates = json!({"version":1,"provenance":"estimated","difficulty":7});
        outcome["document"]["human_work"] = estimates.clone();
        project.check(
            1,
            "PATCH",
            &path,
            Some(json!({"expected_version":outcome["version"],"document":outcome["document"]})),
            200,
        );
        let recovered = Capture::new("idea", "Prepare release").unwrap();
        recovered
            .apply(|m, p, b| send(&project, 1, m, p, b))
            .unwrap();
        recovered
            .apply(|m, p, b| {
                assert_ne!(p, "/nodes");
                assert_ne!(p, "/edges");
                send(&project, 1, m, p, b)
            })
            .unwrap();
        verify(&project, &recovered, "Prepare release");
        assert_eq!(
            project.check(1, "GET", &path, None, 200)["document"]["human_work"],
            estimates
        );
    }
}

#[test]
fn failures_never_overwrite_other_work_or_elevate_permissions() {
    let _fixture = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let project = Project::new();
    project.bootstrap();
    let op = Capture::new("op", "Plan").unwrap();
    assert!(op.apply(|_, _, _| Err(Error::Offline)).is_err());
    project.check(1,"POST","/grants",Some(json!({"id":"reader","parent_id":"root-task","recipient":common::pubkey(2),"branch":"/task/","actions":["read"]})),201);
    assert!(matches!(
        op.apply(|m, p, b| send(&project, 2, m, p, b)),
        Err(Error::Http(403))
    ));
    assert!(matches!(
        op.apply(|m, p, b| if p == "/nodes" {
            Err(Error::Offline)
        } else {
            send(&project, 1, m, p, b)
        }),
        Err(Error::Offline)
    ));
    for id in [op.outcome_id(), op.scope_id()] {
        project.check(1, "GET", &format!("/nodes/{id}"), None, 404);
    }
    assert!(
        project
            .check(1, "GET", "/tasks/ready", None, 200)
            .as_array()
            .unwrap()
            .is_empty()
    );
    op.apply(|m, p, b| send(&project, 1, m, p, b)).unwrap();
    assert!(matches!(
        Capture::new("op", "Changed")
            .unwrap()
            .apply(|m, p, b| send(&project, 1, m, p, b)),
        Err(Error::Conflict)
    ));
    verify(&project, &op, "Plan");
    assert!(Capture::new("", "Plan").is_err());
    assert!(Capture::new("op", "  ").is_err());
}

#[test]
fn progressed_capture_is_replayable_only_with_evidence() {
    let _fixture = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    for complete in [true, false] {
        let project = Project::new();
        project.bootstrap();
        let op = Capture::new("late", "Plan").unwrap();
        let result = op.apply(|m, p, b| {
            if !complete && p == "/edges" {
                return Err(Error::Offline);
            }
            send(&project, 1, m, p, b)
        });
        assert_eq!(result.is_ok(), complete);
        let path = format!("/nodes/{}", op.outcome_id());
        let mut outcome = project.check(1, "GET", &path, None, 200);
        outcome["document"]["planning_maturity"]["maturity"] = json!("scoping");
        project.check(
            1,
            "PATCH",
            &path,
            Some(json!({"expected_version":outcome["version"],"document":outcome["document"]})),
            200,
        );
        let retry = op.apply(|m, p, b| {
            assert!(m == "GET" || p == "/graph/dependencies");
            send(&project, 1, m, p, b)
        });
        if complete {
            assert_eq!(retry.unwrap(), result.unwrap());
            project.check(
                1,
                "POST",
                &format!("/tasks/{}/claim", op.scope_id()),
                Some(json!({"lease_seconds":60})),
                200,
            );
            project.check(
                1,
                "POST",
                &format!("/tasks/{}/claim", op.outcome_id()),
                Some(json!({"lease_seconds":60})),
                409,
            );
        } else {
            assert_eq!(retry, Err(Error::Conflict));
        }
        let missing = op.apply(|m, p, b| {
            let (status, mut value) = send(&project, 1, m, p, b)?;
            value["document"]
                .as_object_mut()
                .unwrap()
                .remove("planning_maturity");
            Ok((status, value))
        });
        assert_eq!(missing, Err(Error::Conflict));
    }
}

#[test]
fn uncertain_status_after_node_or_edge_creation_can_be_recovered() {
    let _fixture = FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    for (route, status) in [("/nodes", 408), ("/edges", 502)] {
        let project = Project::new();
        project.bootstrap();
        let op = Capture::new("timeout", "Plan").unwrap();
        let failure = op.apply(|m, p, b| {
            let reply = send(&project, 1, m, p, b)?;
            if p == route {
                return Ok((status, Value::Null));
            }
            Ok(reply)
        });
        assert_eq!(failure, Err(Error::Offline));
        op.apply(|m, p, b| send(&project, 1, m, p, b)).unwrap();
        verify(&project, &op, "Plan");
    }
}
