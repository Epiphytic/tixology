use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    path::Path,
    process::{Command, Output},
    time::{Duration, Instant},
};

const SIGNER: &str = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";
const SECRET: &str = "0000000000000000000000000000000000000000000000000000000000000003";
const OMIT: &str = "fixture-private-value";

fn cli(path: &Path, origin: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_tix"));
    command
        .env_clear()
        .env("HOME", path)
        .current_dir(path)
        .env("TIXOLOGY_ORIGIN", origin)
        .env("TIXOLOGY_PROJECT", "sample")
        .env("TIXOLOGY_SECRET_KEY", SECRET);
    command
}

fn assert_view(output: Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(!text.contains(OMIT) && !text.contains(SECRET), "{text}");
    serde_json::from_str(&text).unwrap()
}

#[test]
fn unbound_context_only_has_selected_environment_and_current_requires_id() {
    let root = tempfile::tempdir().unwrap();
    let origin = "http://127.0.0.1:1";
    let view = assert_view(cli(root.path(), origin).arg("context").output().unwrap());
    assert_eq!(
        view["environment"],
        json!({"origin":origin,"project":"sample","principal":SIGNER})
    );
    assert!(view["assignment"].is_null());
    let output = cli(root.path(), origin).arg("current").output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("explicit tix ID"));
}

fn binding(origin: &str) -> Value {
    json!({"origin":origin,"project":"sample","ticket":"task-a","signer":SIGNER,
           "claim":"b".repeat(64),"generation":"c".repeat(64),"token":OMIT})
}

fn envelope() -> Value {
    let payload = json!({
        "format":"execution-brief-v1","project":"sample","generation":"c".repeat(64), "revision":7,
        "task":{"id":"task-a","path":"/task/phase-a/task-a/","title":"Example","status":"claimed",
                "document":{"description":"Read the fixture","token":OMIT}},
        "progress":{"next_action":"Verify","completed":["Started"],"remaining":["Test"],"confidence":"reported","unsafe":OMIT},
        "policy":{"ready":true,"requirements":[],"conflicts":[],"missing_permissions":[]},
        "workflow":{"role":"builder","authority":"legacy-claim","token":OMIT},
        "input_revisions":{"pinned":7,"live":8,"pending":8},
        "rules":[],"references":[],"dependencies":[],"pending_changes":[],"blockers":null,
        "state":null,"verification":null,"review":"pending",
    });
    digest(payload)
}

fn digest(mut payload: Value) -> Value {
    payload.sort_all_objects();
    json!({"sha256":format!("{:x}", Sha256::digest(serde_json::to_vec(&payload).unwrap())), "payload":payload})
}

fn readback(script: &[(&str, Value)], change: impl FnOnce(&mut Value), args: &[&str]) -> Output {
    exchange(
        script,
        |origin| {
            let mut binding = binding(origin);
            change(&mut binding);
            Some(binding)
        },
        args,
    )
}

fn exchange(
    script: &[(&str, Value)],
    binding: impl FnOnce(&str) -> Option<Value>,
    args: &[&str],
) -> Output {
    let root = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let mut command = cli(root.path(), &origin);
    if let Some(binding) = binding(&origin) {
        let path = root.path().join("binding.json");
        std::fs::write(&path, binding.to_string()).unwrap();
        command.env("TIXOLOGY_TURN_BINDING", &path);
    }
    let mut child = command
        .args(args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    for (route, reply) in script {
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut socket = loop {
            match listener.accept() {
                Ok((socket, _)) => break socket,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(
                        child.try_wait().unwrap().is_none() && Instant::now() < deadline,
                        "CLI did not request {route}"
                    );
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("{error}"),
            }
        };
        socket.set_nonblocking(false).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut reader = BufReader::new(&mut socket);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert_eq!(
            line.trim_end(),
            format!("GET /projects/sample{route} HTTP/1.1")
        );
        let mut signed = false;
        loop {
            line.clear();
            assert_ne!(reader.read_line(&mut line).unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            signed |= line
                .to_ascii_lowercase()
                .starts_with("authorization: nostr ");
        }
        assert!(signed, "request had no Nostr authorization");
        let (status, reply) = if reply.is_null() {
            ("404 Not Found", json!({"error":OMIT}))
        } else {
            ("200 OK", reply.clone())
        };
        let reply = reply.to_string();
        write!(socket, "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}", reply.len()).unwrap();
    }
    drop(listener);
    child.wait_with_output().unwrap()
}

fn verified_script() -> Vec<(&'static str, Value)> {
    vec![
        ("/tasks/task-a/execution-brief", envelope()),
        (
            "/tasks/task-a/intake",
            json!({"project":"sample","ticket":"task-a","claim_id":"b".repeat(64),"revision":7}),
        ),
        (
            "/tasks/task-a/workflow",
            json!({"id":"task-a","work_revision":7,"workflow":{"owning_phase":{"id":"phase-a","path":"/task/phase-a/"}}}),
        ),
        (
            "/tasks/task-a/status",
            json!({"id":"task-a","status":"claimed","claimant":SIGNER,"generation":"c".repeat(64),"path":"/task/phase-a/task-a/","expires_at":4102444800i64}),
        ),
    ]
}

#[test]
fn bound_full_read_uses_signed_evidence_and_allowlists_the_output() {
    let view = assert_view(readback(
        &verified_script(),
        |_| {},
        &["context", "task-a", "--full"],
    ));
    let assignment = &view["assignment"];
    assert_eq!(assignment["id"], "task-a");
    assert_eq!(assignment["revision"], 7);
    assert_eq!(assignment["phase"], "phase-a");
    assert_eq!(assignment["role"], "builder");
    assert_eq!(assignment["progress"]["remaining"], json!(["Test"]));
    assert_eq!(assignment["details"]["description"], "Read the fixture");
}

#[test]
fn wrong_scope_wrong_id_and_stale_evidence_fail_closed() {
    for output in [
        readback(&[], |b| b["project"] = json!("another"), &["current"]),
        readback(
            &[],
            |b| b["origin"] = json!("http://127.0.0.1:1"),
            &["current"],
        ),
        readback(&[], |b| b["signer"] = json!("e".repeat(64)), &["current"]),
        readback(&[], |b| b["generation"] = json!(1), &["current"]),
        readback(&[], |_| {}, &["current", "other"]),
        readback(
            &verified_script()[..1],
            |b| b["generation"] = json!("d".repeat(64)),
            &["current"],
        ),
        readback(
            &verified_script()[..2],
            |b| b["claim"] = json!("d".repeat(64)),
            &["current"],
        ),
        readback(
            &[(
                "/tasks/task-a/execution-brief",
                json!({"payload":{"token":OMIT}}),
            )],
            |_| {},
            &["current"],
        ),
    ] {
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains(OMIT));
    }
}

#[test]
fn explicit_read_without_a_lease_shows_visible_record_and_no_assigned_role() {
    let result = assert_view(exchange(
        &[
            ("/tasks/task-a/execution-brief", Value::Null),
            (
                "/tasks/task-a/status",
                json!({"id":"task-a","status":"open","path":"/task/task-a/"}),
            ),
            (
                "/nodes/task-a",
                json!({"id":"task-a","path":"/task/task-a/","version":4,
            "title":"An open tix","document":{"description":"A visible description","weight":0.5,"token":OMIT}}),
            ),
            (
                "/tasks/task-a/workflow",
                json!({"id":"task-a","workflow":null}),
            ),
        ],
        |_| None,
        &["current", "task-a", "--full"],
    ));
    assert_eq!(result["source"], "explicit");
    assert_eq!(result["record_version"], 4);
    assert!(result["revision"].is_null());
    assert!(result["role"].is_null());
    assert!(result["progress"].is_null());
    assert_eq!(result["details"]["description"], "A visible description");
}

#[test]
fn explicit_read_accepts_a_verified_managed_role_and_fences_the_workflow_pin() {
    let mut payload = envelope()["payload"].clone();
    let workflow_digest = "a".repeat(64);
    payload["generation"] = json!(2);
    payload["workflow"] = json!({
        "authority":"managed-workflow","role":"ontology-reviewer","lease_generation":2,
        "lease_event_id":"b".repeat(64),"workflow_digest":workflow_digest,"state":"ontology-ready",
    });
    let brief = digest(payload);
    let workflow = json!({"id":"task-a","work_revision":7,"workflow":{"digest":workflow_digest,"state":"ontology-ready",
          "owning_phase":{"id":"phase-a","path":"/task/phase-a/"}}});
    let mut responses = vec![
        ("/tasks/task-a/execution-brief", brief),
        ("/tasks/task-a/workflow", workflow),
    ];
    let result = assert_view(exchange(
        &responses,
        |_| None,
        &["current", "task-a", "--brief"],
    ));
    assert_eq!(result["source"], "explicit-lease");
    assert_eq!(result["role"], "ontology-reviewer");
    assert_eq!(result["phase"], "phase-a");
    assert!(result.get("details").is_none());
    responses[1].1["workflow"]["state"] = json!("changed");
    let failed = exchange(&responses, |_| None, &["current", "task-a"]);
    assert!(!failed.status.success());
    assert!(failed.stdout.is_empty());
}

#[test]
fn server_rejection_of_a_bound_brief_and_changed_final_status_do_not_fall_back() {
    let mut responses = verified_script();
    responses[3].1["generation"] = json!("d".repeat(64));
    for result in [
        readback(&responses, |_| {}, &["current"]),
        readback(
            &[("/tasks/task-a/execution-brief", Value::Null)],
            |_| {},
            &["current", "task-a"],
        ),
    ] {
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&result.stderr).contains(OMIT));
    }
}

#[test]
fn a_duplicate_binding_field_and_conflicting_view_flags_fail_before_requests() {
    let root = tempfile::tempdir().unwrap();
    let origin = "http://127.0.0.1:1";
    let path = root.path().join("binding.json");
    std::fs::write(
        &path,
        format!(
            r#"{{"ticket":"other",{}"#,
            &binding(origin).to_string()[1..]
        ),
    )
    .unwrap();
    let output = cli(root.path(), origin)
        .env("TIXOLOGY_TURN_BINDING", path)
        .arg("current")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("invalid turn binding JSON"));

    let output = cli(root.path(), origin)
        .args(["context", "--brief", "--full"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
}
