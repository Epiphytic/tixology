mod common;

use common::{Project, key, pubkey};
use serde_json::{Value, json};
use std::{process::Command, sync::Barrier, thread};

const TASK: &str = "/tasks/action-fixture";
const ACTIONS: &str = "/tasks/action-fixture/actions";
const RUNS: &str = "/tasks/action-fixture/actions/runs";

fn fixture() -> (Project, Value) {
    let project = Project::new();
    project.bootstrap();
    project.check(
        1,
        "POST",
        "/nodes",
        Some(
            json!({"id":"action-fixture","path":"/task/action-fixture/","title":"Action fixture"}),
        ),
        201,
    );
    project.check(
        1,
        "POST",
        "/grants",
        Some(
            json!({"id":"reporter","parent_id":"root-task","recipient":pubkey(2),
                    "branch":"/task/action-fixture/","actions":["read","claim"]}),
        ),
        201,
    );
    let lease = project.check(
        2,
        "POST",
        &format!("{TASK}/claim"),
        Some(json!({"lease_seconds":3600})),
        200,
    );
    let binding = json!({
        "project": project.0.rsplit('/').next().unwrap(),
        "task": "action-fixture",
        "generation": lease["generation"],
        "run_id": format!("{:012x}7aac8ccddeeff0123456", now() * 1000),
        "worktree_id": "335e563d22634e43ac41813ef7ef8a72",
        "host": "codex",
    });
    (project, binding)
}

fn event(id: u64, observed_at: u64) -> Value {
    json!({"event_id":format!("{id:032x}"), "observed_at":observed_at,
           "type":"run_start", "version":1, "payload":{}})
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[test]
fn action_receipts_survive_reassignment_with_read_access_only() {
    let (project, binding) = fixture();
    let status_path = format!("{TASK}/status");
    let status = project.check(2, "GET", &status_path, None, 200);
    project.check(1, "POST", RUNS, Some(binding.clone()), 409);
    let barrier = Barrier::new(2);
    let register = || {
        barrier.wait();
        project.check(2, "POST", RUNS, Some(binding.clone()), 200)
    };
    let (first, second) = thread::scope(|scope| {
        let first = scope.spawn(register);
        let second = register();
        (first.join().unwrap(), second)
    });
    assert_eq!(first, second);
    let mut mismatch = binding.clone();
    mismatch["worktree_id"] = json!("584ef4e1695c4bb8bc2a8d51a299fb54");
    assert_eq!(
        project.check(2, "POST", RUNS, Some(mismatch), 409)["code"],
        "action_registration_conflict"
    );
    let mut wrong_project = binding.clone();
    wrong_project["project"] = json!("some-other-project");
    assert_eq!(
        project.check(2, "POST", RUNS, Some(wrong_project), 409)["code"],
        "action_route_mismatch"
    );

    let at = now();
    let duplicate = event(1, at);
    let batch = json!({"run_id":binding["run_id"],"events":[duplicate,duplicate]});
    let response = project.check(2, "POST", ACTIONS, Some(batch.clone()), 200);
    assert_eq!(response["receipts"][0], response["receipts"][1]);
    assert!(response["receipts"][0]["cursor"].is_string());
    let page = project.check(2, "GET", ACTIONS, None, 200);
    assert_eq!(page["actions"].as_array().unwrap().len(), 1);
    assert_eq!(project.check(2, "GET", &status_path, None, 200), status);

    project.check(
        1,
        "POST",
        &format!("{TASK}/force"),
        Some(json!({"lease_seconds":60})),
        200,
    );
    let stale_batch = json!({"run_id":binding["run_id"],"events":[duplicate,event(2, at)]});
    assert_eq!(
        project.check(2, "POST", ACTIONS, Some(stale_batch), 409)["code"],
        "action_stale_claim"
    );
    assert_eq!(
        project.check(1, "POST", ACTIONS, Some(batch.clone()), 409)["code"],
        "action_reporter_mismatch"
    );
    assert_eq!(
        project.check(2, "POST", ACTIONS, Some(batch.clone()), 200),
        response
    );

    project.check(1, "POST", "/grants/reporter/revoke", None, 200);
    project.check(2, "GET", ACTIONS, None, 404);
    project.check(2, "POST", ACTIONS, Some(batch), 404);
}

#[test]
fn task_reader_cannot_distinguish_a_hidden_run_from_an_unknown_run() {
    let (project, original) = fixture();
    project.check(2, "POST", RUNS, Some(original.clone()), 200);
    project.check(
        1,
        "POST",
        "/nodes",
        Some(json!({
            "id":"visible", "path":"/task/visible/", "title":"Visible task",
        })),
        201,
    );
    project.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id":"reader", "parent_id":"root-task", "recipient":pubkey(3),
            "branch":"/task/visible/", "actions":["read"],
        })),
        201,
    );
    let mut hidden = original;
    hidden["task"] = json!("visible");
    let mut unknown = hidden.clone();
    unknown["run_id"] = json!(format!("{:012x}7aac8ccddeeff0123457", now() * 1000));
    let route = "/tasks/visible/actions/runs";
    let from_hidden = project.check(3, "POST", route, Some(hidden), 409);
    let from_unknown = project.check(3, "POST", route, Some(unknown), 409);
    assert_eq!(from_hidden, from_unknown);
    assert_eq!(from_hidden["code"], "action_stale_claim");
}

#[test]
fn exact_signed_action_receipts_require_current_authentication_and_read_access() {
    let (project, binding) = fixture();
    let register = binding.to_string();
    let register_signature = project.signed(2, "POST", RUNS, register.as_bytes());
    let register = || project.send("POST", RUNS, register.as_bytes(), Some(&register_signature));
    let registered = register();
    assert_eq!(registered.0, 200, "{}", registered.1);

    let batch = json!({"run_id":binding["run_id"], "events":[event(1, now())]}).to_string();
    let append_signature = project.signed(2, "POST", ACTIONS, batch.as_bytes());
    let append = || project.send("POST", ACTIONS, batch.as_bytes(), Some(&append_signature));
    let accepted = append();
    assert_eq!(accepted.0, 200, "{}", accepted.1);
    assert_eq!(append(), accepted);
    assert_eq!(register(), registered);

    let (origin, project_id) = project.0.split_once("/projects/").unwrap();
    let list = || {
        Command::new(std::env::var_os("TIXOLOGY_TEST_CLI").expect("use python3 qa/run.py"))
            .args([
                "--origin",
                origin,
                "--project",
                project_id,
                "actions",
                "list",
                "action-fixture",
            ])
            .current_dir(std::env::temp_dir())
            .env("TIXOLOGY_SECRET_KEY", key(2))
            .env_remove("TIXOLOGY_SITE")
            .env_remove("TIXOLOGY_PROFILE")
            .env_remove("TIXOLOGY_IDENTITY_FILE")
            .env_remove("TIXOLOGY_ACCESS_TOKEN")
            .env_remove("TIXOLOGY_DPOP_SECRET_KEY")
            .env_remove("TIXOLOGY_SESSION_SOCKET")
            .env_remove("TIXOLOGY_SESSION_CAPABILITY")
            .output()
            .unwrap()
    };
    let listing = list();
    assert!(
        listing.status.success(),
        "{}",
        String::from_utf8_lossy(&listing.stderr)
    );
    let page: Value = serde_json::from_slice(&listing.stdout).unwrap();
    assert_eq!(page["actions"].as_array().unwrap().len(), 1);
    let receipt: Value = serde_json::from_str(&accepted.1).unwrap();
    assert_eq!(
        page["actions"][0]["cursor"],
        receipt["receipts"][0]["cursor"]
    );

    project.check(1, "POST", "/grants/reporter/revoke", None, 200);
    let listing = list();
    assert!(!listing.status.success());
    assert!(listing.stdout.is_empty());
    assert!(String::from_utf8_lossy(&listing.stderr).contains("404"));
    for (status, body) in [append(), register()] {
        assert_eq!(status, 404, "{body}");
        assert!(!body.contains("receipt"), "{body}");
        assert!(!body.contains("binding"), "{body}");
    }

    project.check(1, "POST", &format!("/keys/{}/revoke", pubkey(2)), None, 200);
    for (status, body) in [append(), register()] {
        assert_eq!(status, 403, "{body}");
        assert!(!body.contains("receipt"), "{body}");
        assert!(!body.contains("binding"), "{body}");
    }
}

#[test]
fn action_batches_validate_atomically_and_page_by_insertion_order() {
    let (project, binding) = fixture();
    project.check(2, "POST", RUNS, Some(binding.clone()), 200);
    let at = now();
    let first = event(1, at);
    let append = |events: Vec<Value>, status| {
        project.check(
            2,
            "POST",
            ACTIONS,
            Some(json!({"run_id":binding["run_id"],"events":events})),
            status,
        )
    };
    let mut unknown = event(2, at);
    unknown["version"] = json!(7);
    append(vec![first.clone(), unknown], 400);
    assert!(
        project.check(2, "GET", ACTIONS, None, 200)["actions"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    append(vec![first.clone()], 200);
    assert_eq!(
        append(vec![event(2, at), event(1, at + 1)], 409)["code"],
        "action_event_conflict"
    );

    let append_start = std::time::Instant::now();
    for start in (2..=1000).step_by(100) {
        append(
            (start..=(start + 99).min(1000))
                .map(|id| event(id, at))
                .collect(),
            200,
        );
    }
    let append_elapsed = append_start.elapsed();
    let page_start = std::time::Instant::now();
    let mut after = String::new();
    for start in (1..=1000).step_by(7) {
        let query = if after.is_empty() {
            "?limit=7".to_owned()
        } else {
            format!("?limit=7&after={after}")
        };
        let page = project.check(2, "GET", &format!("{ACTIONS}{query}"), None, 200);
        let actions = page["actions"].as_array().unwrap();
        assert_eq!(actions.len(), (1001 - start).min(7));
        for (offset, action) in actions.iter().enumerate() {
            assert_eq!(action["event_id"], format!("{:032x}", start + offset));
        }
        after = page["next_cursor"].as_str().unwrap().to_owned();
    }
    eprintln!(
        "999 signed records in ten batches: {append_elapsed:?}; 143 signed pages at seven rows: {:?}",
        page_start.elapsed()
    );
    project.check(1, "POST", "/grants/reporter/revoke", None, 200);
    project.check(
        2,
        "GET",
        &format!("{ACTIONS}?limit=7&after={after}"),
        None,
        404,
    );
}

#[test]
fn signed_action_replay_path_validation_and_purge() {
    let (project, binding) = fixture();
    project.check(2, "POST", RUNS, Some(binding.clone()), 200);
    let run = binding["run_id"].as_str().unwrap();
    let at = now();
    let body = format!(
        r#"{{"run_id":"{run}","events":[{{"event_id":"same","type":"coverage_gap","version":1,"observed_at":{at},"payload":{{"reason":"overflow","count":4,"from":{at},"to":{at}}}}}]}}"#
    );
    let signed = project.signed(2, "POST", ACTIONS, body.as_bytes());
    let first = project.send("POST", ACTIONS, body.as_bytes(), Some(&signed));
    assert_eq!(first.0, 200, "{}", first.1);
    assert_eq!(
        project.send("POST", ACTIONS, body.as_bytes(), Some(&signed)),
        first
    );

    let reordered = format!(
        r#"{{"events":[{{"version":1,"type":"coverage_gap","event_id":"same","observed_at":{at},"payload":{{"count":4,"to":{at},"from":{at},"reason":"overflow"}}}}],"run_id":"{run}"}}"#
    );
    let fresh = project.signed(2, "POST", ACTIONS, reordered.as_bytes());
    assert_eq!(
        project.send("POST", ACTIONS, reordered.as_bytes(), Some(&fresh)),
        first
    );

    let invalid = json!({"event_id":"file","type":"file_batch","version":1,"observed_at":at,
                         "payload":{"changes":[{"operation":"rename","path":"allowed.txt","destination":"../private"}]}});
    project.check(
        2,
        "POST",
        ACTIONS,
        Some(json!({"run_id":run,"events":[event(2, at),invalid]})),
        400,
    );
    let page = project.check(2, "GET", ACTIONS, None, 200);
    assert_eq!(page["actions"].as_array().unwrap().len(), 1);
    let cursor = page["next_cursor"].as_str().unwrap();
    let purge = format!("{ACTIONS}/purge");
    project.check(2, "POST", &purge, Some(json!({})), 403);
    project.check(1, "POST", &purge, Some(json!({})), 200);
    let response = project.check(2, "GET", &format!("{ACTIONS}?after={cursor}"), None, 410);
    assert_eq!(response["code"], "action_resync");
    assert_eq!(
        project
            .send("POST", ACTIONS, body.as_bytes(), Some(&signed))
            .0,
        410
    );
    assert_eq!(
        project.check(2, "GET", ACTIONS, None, 200)["actions"],
        json!([])
    );
}

#[test]
fn concurrent_appends_serialize_at_the_configured_task_capacity() {
    const CAPACITY: usize = 25 * 1024 * 1024;
    let (project, binding) = fixture();
    project.check(2, "POST", RUNS, Some(binding.clone()), 200);
    let mut stored_binding = binding.clone();
    stored_binding["reporter"] = json!(pubkey(2));
    let at = now();
    let changes = (0..15)
        .map(|i| json!({"operation":"modify","path":format!("src/{i:02}-{}", "a".repeat(4000))}))
        .collect::<Vec<_>>();
    let action = |i| {
        json!({"event_id":format!("{i:032x}"),"observed_at":at,"type":"file_batch","version":1,
               "payload":{"changes":changes}})
    };
    let run_charge = stored_binding.to_string().len() + 256;
    let action_charge = json!({"binding":stored_binding,"event":action(0)})
        .to_string()
        .len()
        + 256;
    let fit = (CAPACITY - run_charge) / action_charge;
    let batch = |events: Vec<Value>| json!({"run_id":binding["run_id"],"events":events});
    let started = std::time::Instant::now();
    for index in 1..fit {
        project.check(2, "POST", ACTIONS, Some(batch(vec![action(index)])), 200);
    }
    let barrier = Barrier::new(2);
    let append = |index| {
        let body = batch(vec![action(index)]).to_string();
        let signed = project.signed(2, "POST", ACTIONS, body.as_bytes());
        barrier.wait();
        project.send("POST", ACTIONS, body.as_bytes(), Some(&signed))
    };
    let (left, right) = thread::scope(|scope| {
        let left = scope.spawn(|| append(fit));
        let right = append(fit + 1);
        (left.join().unwrap(), right)
    });
    let loser = match (left.0, right.0) {
        (200, 429) => right,
        (429, 200) => left,
        statuses => panic!("expected one append at capacity: {statuses:?}; {left:?}, {right:?}"),
    };
    let rejected: Value = serde_json::from_str(&loser.1).unwrap();
    assert_eq!(rejected["code"], "action_capacity");
    project.check(2, "POST", ACTIONS, Some(batch(vec![action(1)])), 200);
    eprintln!(
        "configured 25 MiB quota, {fit} accepted file batches at {action_charge} bytes: {:?}",
        started.elapsed()
    );
}

#[test]
fn git_head_observations_keep_symbolic_targets_and_distinct_timestamps() {
    let (project, binding) = fixture();
    project.check(2, "POST", RUNS, Some(binding.clone()), 200);
    let oid = "a".repeat(40);
    let payload = json!({
        "ref": "HEAD", "scope": "worktree", "old": oid, "new": oid, "head": oid,
        "old_target": "refs/heads/first", "new_target": "refs/heads/second",
        "commit_time": 600, "author_time": 450
    });
    let mut observation = event(1, now());
    observation["type"] = json!("git_ref_update");
    observation["payload"] = payload.clone();
    project.check(
        2,
        "POST",
        ACTIONS,
        Some(json!({"run_id":binding["run_id"],"events":[observation]})),
        200,
    );
    let page = project.check(2, "GET", ACTIONS, None, 200);
    assert_eq!(page["actions"][0]["payload"], payload);

    for (i, field, value) in [
        (2, "ref", json!("refs/heads/second")),
        (3, "new_target", json!("refs/remotes/origin/second")),
        (4, "raw_command", json!("private")),
        (5, "scope", json!("repository")),
    ] {
        let mut invalid = event(i, now());
        invalid["type"] = json!("git_ref_update");
        invalid["payload"] = payload.clone();
        invalid["payload"][field] = value;
        project.check(
            2,
            "POST",
            ACTIONS,
            Some(json!({"run_id":binding["run_id"],"events":[invalid]})),
            400,
        );
    }
}

#[test]
fn real_git_collector_envelopes_roundtrip_as_signed_actions() {
    let output = Command::new("python3")
        .args(["git_activity.py", "--emit"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("run the real Git activity fixture");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let batches: Vec<Vec<Value>> = serde_json::from_slice(&output.stdout).unwrap();
    let (project, binding) = fixture();
    project.check(2, "POST", RUNS, Some(binding.clone()), 200);
    let mut submitted = Vec::new();
    for batch in batches {
        let request = json!({"run_id":binding["run_id"],"events":batch});
        let accepted = project.check(2, "POST", ACTIONS, Some(request.clone()), 200);
        assert_eq!(
            accepted,
            project.check(2, "POST", ACTIONS, Some(request), 200)
        );
        submitted.extend(batch);
    }
    let page = project.check(2, "GET", ACTIONS, None, 200);
    let stored = page["actions"].as_array().unwrap();
    assert_eq!(stored.len(), 5);
    assert_eq!(stored.len(), submitted.len());
    for (accepted, original) in stored.iter().zip(submitted) {
        for field in ["type", "event_id", "observed_at", "payload"] {
            assert_eq!(accepted[field], original[field]);
        }
    }
}
