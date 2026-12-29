mod common;

use common::Project;
use serde_json::{Value, json};

fn task(p: &Project, id: &str, path: &str) {
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":id,"path":path,"title":id})),
        201,
    );
}

fn edge(from: &str, to: &str) -> Value {
    json!({"kind":"depends_on","from_id":from,"to_id":to})
}

fn resolution(outcome: &str, target: Option<&str>) -> Value {
    json!({"expected_version":1,"outcome":outcome,"target":target,
        "reason":"Reviewed evidence","evidence":["urn:fixture:guard"]})
}

fn post(p: &Project, path: &str, data: &Value) -> (u16, Value) {
    let data = serde_json::to_vec(data).unwrap();
    let auth = p.signed(1, "POST", path, &data);
    let (status, body) = p.send("POST", path, &data, Some(&auth));
    (
        status,
        serde_json::from_str(&body).unwrap_or_else(|_| panic!("{status}: {body}")),
    )
}

#[test]
fn denied_resolution_rolls_back_event_and_does_not_replace_work() {
    let p = Project::new();
    p.bootstrap();
    for id in ["consumer", "original", "replacement"] {
        task(&p, id, &format!("/task/{id}/"));
    }
    p.check(1, "POST", "/edges", Some(edge("consumer", "original")), 201);
    let before = p.check(1, "GET", "/tasks/original/status", None, 200);
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id":"scoped-writer","parent_id":"root-task","recipient":common::pubkey(2),
            "branch":"/task/original/","actions":["read","write"]
        })),
        201,
    );
    let scoped = p.check(
        2,
        "POST",
        "/tasks/original/resolve",
        Some(resolution("obsolete", None)),
        409,
    );
    assert_eq!(
        scoped,
        json!({"error":"cannot establish graph solvability for this change"})
    );

    let data = serde_json::to_vec(&resolution("duplicate", Some("replacement"))).unwrap();
    let route = "/tasks/original/resolve";
    let auth = p.signed(1, "POST", route, &data);
    let denied = p.send("POST", route, &data, Some(&auth));
    assert_eq!(denied.0, 409, "{denied:?}");
    assert_eq!(p.send("POST", route, &data, Some(&auth)), denied);
    assert_eq!(
        p.check(1, "GET", "/tasks/original/status", None, 200),
        before
    );
    assert_eq!(
        p.check(1, "GET", "/tasks/original/resolution", None, 200)["history"],
        json!([])
    );
    assert_eq!(
        p.check(1, "GET", "/tasks/replacement/resolution", None, 200)["reverse"],
        json!([])
    );
}

#[test]
fn concurrent_resolution_and_dependency_cannot_both_commit() {
    let p = Project::new();
    p.bootstrap();
    task(&p, "consumer", "/task/consumer/");
    task(&p, "producer", "/task/producer/");
    let start = std::sync::Barrier::new(2);
    let (dependency, resolution) = std::thread::scope(|scope| {
        let dependency = scope.spawn(|| {
            start.wait();
            post(&p, "/edges", &edge("consumer", "producer"))
        });
        let resolution = scope.spawn(|| {
            start.wait();
            post(&p, "/tasks/producer/resolve", &resolution("obsolete", None))
        });
        (dependency.join().unwrap(), resolution.join().unwrap())
    });
    assert!(
        matches!((dependency.0, resolution.0), (201, 409) | (409, 200)),
        "{dependency:?} {resolution:?}"
    );
    assert_ne!(
        p.check(1, "POST", "/graph/check", Some(json!({})), 200)["current"]["outcome"],
        "infeasible"
    );
}

fn import(destination: &str, records: Value) -> Value {
    json!({"format":"beads","source":"guard-fixture","destination":destination,
        "policy":"trust_import","content":records.to_string()})
}

fn only_task(p: &Project, path: &str) -> String {
    p.check(1, "POST", "/tasks/list", Some(json!({"path":path})), 200)["items"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn import_checks_mixed_edges_after_materializing_the_entire_batch() {
    let p = Project::new();
    p.bootstrap();
    for (phase, title) in [("left", "Left fixture"), ("right", "Right fixture")] {
        let path = format!("/task/{phase}/");
        p.check(
            1,
            "POST",
            "/phases",
            Some(json!({"id":phase,"path":path})),
            201,
        );
        p.check(
            1,
            "POST",
            "/imports",
            Some(import(
                &path,
                json!({
                    "id":phase,"title":title,"status":"open"
                }),
            )),
            200,
        );
        p.check(
            1,
            "POST",
            &format!("/phases/{phase}/accept"),
            Some(json!({"tasks":[only_task(&p, &path)]})),
            200,
        );
    }
    let left = only_task(&p, "/task/left/");
    let right = only_task(&p, "/task/right/");
    p.check(
        1,
        "POST",
        "/phases/left/prerequisites",
        Some(json!({"phase":"right"})),
        201,
    );
    // Beads only checks the task-edge cycle. This back edge closes a cycle
    // through accepted membership and the cross-phase prerequisite.
    let candidate = import(
        "/task/right/",
        json!([
            {"id":"right","title":"Changed fixture","status":"open",
             "dependencies":[{"issue_id":"right","depends_on_id":left,"type":"blocks"}]},
            {"id":"sibling","title":"Must roll back","status":"open"}
        ]),
    );
    let before = p.check(1, "GET", &format!("/nodes/{right}"), None, 200);
    let (status, error) = post(&p, "/imports", &candidate);
    assert_eq!(status, 409, "{error}");
    assert_eq!(
        error["error"],
        "cannot establish graph solvability for this change"
    );
    assert_eq!(
        p.check(1, "GET", &format!("/nodes/{right}"), None, 200),
        before
    );
    assert_eq!(
        p.check(
            1,
            "POST",
            "/tasks/list",
            Some(json!({"path":"/task/right/"})),
            200
        )["total"],
        1
    );

    let forward = import(
        "/task/imported/",
        json!([
            {"id":"consumer","title":"Consumer fixture","status":"open",
             "dependencies":[{"issue_id":"consumer","depends_on_id":"producer","type":"blocks"}]},
            {"id":"producer","title":"Producer fixture","status":"open"}
        ]),
    );
    p.check(1, "POST", "/imports", Some(forward), 200);
    assert_eq!(
        p.check(
            1,
            "POST",
            "/tasks/list",
            Some(json!({"path":"/task/imported/"})),
            200
        )["total"],
        2
    );
}

#[test]
#[ignore = "profile the signed write guard separately"]
fn signed_graph_write_profile() {
    use std::time::Instant;

    let p = Project::new();
    p.bootstrap();
    for start in [0, 250] {
        let records = (start..start + 250)
            .map(|i| {
                let mut row = json!({"id":format!("task-{i:03}"),"title":"Profile task","status":"open"});
                if i % 5 == 1 {
                    row["dependencies"] = json!([
                        {"issue_id":format!("task-{i:03}"),"depends_on_id":format!("task-{:03}", i - 1),"type":"blocks"}
                    ]);
                }
                row
            })
            .collect::<Vec<_>>();
        p.check(
            1,
            "POST",
            "/imports",
            Some(import("/task/profile/", json!(records))),
            200,
        );
    }
    let mut micros = Vec::new();
    for i in 0..15 {
        let id = format!("profile-{i}");
        let begin = Instant::now();
        task(&p, &id, &format!("/task/profile-other/{id}/"));
        micros.push(begin.elapsed().as_micros());
    }
    micros.sort_unstable();
    println!(
        "signed guard: 500 existing tasks, 100 edges, 15 node writes, median={} us, max={} us",
        micros[micros.len() / 2],
        micros[micros.len() - 1]
    );
}

#[test]
fn phase_creation_cannot_enroll_a_stranded_accepted_task() {
    let p = Project::new();
    p.bootstrap();
    task(&p, "required", "/task/proposed/required/");
    let previous = p.check(
        1,
        "POST",
        "/tasks/required/resolve",
        Some(resolution("obsolete", None)),
        200,
    );
    let phase = json!({"id":"proposed","path":"/task/proposed/"});
    let (status, error) = post(&p, "/phases", &phase);
    assert_eq!(status, 409, "{error}");
    assert_eq!(
        error["error"],
        "cannot establish graph solvability for this change"
    );
    p.check(1, "GET", "/phases/proposed", None, 404);

    let mut reopened = resolution("reopened", None);
    reopened["expected_resolution"] = previous["current"]["event_id"].clone();
    p.check(1, "POST", "/tasks/required/resolve", Some(reopened), 200);
    p.check(1, "POST", "/phases", Some(phase), 201);
    p.check(
        1,
        "POST",
        "/phases/proposed/accept",
        Some(json!({"tasks":["required"]})),
        200,
    );
}

#[test]
fn withdrawing_an_ordinary_revision_preserves_the_effective_work_and_lease() {
    let p = Project::new();
    p.bootstrap();
    task(&p, "withdraw", "/task/withdraw/");
    p.check(
        1,
        "POST",
        "/grants",
        Some(json!({
            "id":"worker", "parent_id":"root-task", "recipient":common::pubkey(2),
            "branch":"/task/withdraw/", "actions":["read","claim"]
        })),
        201,
    );
    let lease = p.check(
        2,
        "POST",
        "/tasks/withdraw/claim",
        Some(json!({"lease_seconds":60})),
        200,
    );
    p.check(
        1,
        "PATCH",
        "/nodes/withdraw",
        Some(json!({"revision":lease["revision"],"title":"Pending proposal"})),
        200,
    );
    let withdrawn = p.check(
        1,
        "POST",
        "/tasks/withdraw/withdraw",
        Some(json!({"revision":2})),
        200,
    );
    assert_eq!(withdrawn["revision"], lease["revision"]);
    assert!(withdrawn["pending_revision"].is_null());
    let completed = p.check(
        2,
        "POST",
        "/tasks/withdraw/complete",
        Some(json!({"token":lease["token"],"revision":lease["revision"]})),
        200,
    );
    assert_eq!(completed["title"], "withdraw");
}

fn run_superseded_over_write_limits(host_kind: &str) {
    use std::io::{BufRead, BufReader, Write};
    use std::path::Path;
    use std::process::{Command, Stdio};

    let qa_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let project_name = format!("superseded-limits-{host_kind}-{}", common::nonce());
    let driver = r#"
import json, os, sqlite3, sys
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(0, os.environ["QA_DIR"])
from run import native, suite_worker

host_kind = sys.argv[1]
seed_sql = sys.argv[2]
worker = suite_worker()
ctrl_in_fd = os.dup(0)
devnull_fd = os.open(os.devnull, os.O_RDONLY)
os.dup2(devnull_fd, 0)
os.close(devnull_fd)
control_in = os.fdopen(ctrl_in_fd, "r")
ctrl_fd = os.dup(1)
os.dup2(2, 1)
control_out = os.fdopen(ctrl_fd, "w")

def open_host(state):
    return native(state) if host_kind == "native" else worker(state)

def find_db(state):
    for path in sorted(set(state.rglob("*.sqlite")) | set(state.rglob("*.sqlite3"))):
        with closing(sqlite3.connect(path)) as db:
            if db.execute("SELECT 1 FROM sqlite_schema WHERE name = 'workflow_phases'").fetchone():
                return path
    raise AssertionError("The host did not create a project database")

with TemporaryDirectory(prefix=f"tix-superseded-{host_kind}-") as tmp:
    state = Path(tmp)
    with open_host(state) as origin:
        control_out.write(json.dumps({"origin": origin}) + "\n")
        control_out.flush()
        line = control_in.readline().strip()
        assert line == "seed", f"unexpected command: {line!r}"
    db_path = find_db(state)
    with closing(sqlite3.connect(db_path)) as db:
        db.executescript(seed_sql)
    with open_host(state) as origin:
        control_out.write(json.dumps({"origin": origin}) + "\n")
        control_out.flush()
        line = control_in.readline().strip()
        assert line == "done", f"unexpected command: {line!r}"
control_in.close()
control_out.close()
"#;
    let seed_sql = r#"
PRAGMA foreign_keys = ON;
BEGIN;
WITH RECURSIVE seq(i) AS (VALUES (1) UNION ALL SELECT i + 1 FROM seq WHERE i < 4099)
INSERT INTO nodes(id, path, title, task_open, accepted_at)
SELECT 'legacy-' || i, '/task/legacy-' || i || '/', 'Legacy task', 1, 1 FROM seq;
INSERT INTO edges(from_id, to_id, kind) VALUES ('dep-done', 'old-completed-dep', 'depends_on');
COMMIT;
"#;

    let mut child = Command::new("python3")
        .args(["-B", "-c", driver, host_kind, seed_sql])
        .env("QA_DIR", qa_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn disposable host driver");
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let read_origin = |reader: &mut BufReader<_>| -> String {
        let mut line = String::new();
        reader.read_line(&mut line).expect("read host origin");
        let parsed: Value = serde_json::from_str(line.trim())
            .unwrap_or_else(|err| panic!("invalid host message {line:?}: {err}"));
        parsed["origin"].as_str().unwrap().to_owned()
    };

    let origin = read_origin(&mut stdout);
    let p = Project(format!("{origin}/projects/{project_name}"));
    p.bootstrap();

    let complete = |id: &str| {
        let lease = p.check(
            1,
            "POST",
            &format!("/tasks/{id}/claim"),
            Some(json!({"lease_seconds": 60})),
            200,
        );
        p.check(
            1,
            "POST",
            &format!("/tasks/{id}/complete"),
            Some(json!({"token": lease["token"], "revision": lease["revision"]})),
            200,
        );
        lease
    };

    for id in [
        "v2-complete",
        "v2-fixed",
        "v2-open",
        "v2-obsolete",
        "dep-done",
        "dep-open",
        "old-safe",
        "old-fixed-target",
        "old-completed-dep",
        "old-open-dep",
        "old-open-target",
        "old-obsolete-target",
        "old-missing-target",
        "old-obsolete-outcome",
    ] {
        task(&p, id, &format!("/task/{id}/"));
    }
    complete("v2-complete");
    complete("v2-fixed");
    p.check(
        1,
        "POST",
        "/tasks/v2-fixed/resolve",
        Some(resolution("fixed", None)),
        200,
    );
    complete("dep-done");
    p.check(
        1,
        "POST",
        "/tasks/v2-obsolete/resolve",
        Some(resolution("obsolete", None)),
        200,
    );
    p.check(
        1,
        "POST",
        "/edges",
        Some(edge("dep-open", "old-open-dep")),
        201,
    );
    p.check(
        1,
        "POST",
        "/phases",
        Some(json!({"id": "phase-unverified", "path": "/task/phase-unverified/"})),
        201,
    );
    task(&p, "old-in-phase", "/task/phase-unverified/old-in-phase/");
    p.check(
        1,
        "POST",
        "/phases/phase-unverified/accept",
        Some(json!({"tasks": ["old-in-phase"]})),
        200,
    );

    writeln!(stdin, "seed").unwrap();
    stdin.flush().unwrap();

    let restarted = read_origin(&mut stdout);
    let p = Project(format!("{restarted}/projects/{project_name}"));

    // Confirm the graph is above WRITE_LIMITS.
    let check_graph = p.check(1, "POST", "/graph/check", Some(json!({})), 200);
    assert_eq!(check_graph["current"]["outcome"], "unknown");
    assert_eq!(check_graph["current"]["reason"], "snapshot_limit");
    assert_eq!(
        post(
            &p,
            "/nodes",
            &json!({"id": "extra-over-limit", "path": "/task/extra-over-limit/", "title": "extra"})
        ),
        (
            409,
            json!({"error": "cannot establish graph solvability for this change"})
        )
    );

    // Positive cases: superseded targeting completed/fixed replacement with no
    // open dependents and not an accepted unverified phase member.
    let safe_body = resolution("superseded", Some("v2-complete"));
    let safe_data = serde_json::to_vec(&safe_body).unwrap();
    let safe_route = "/tasks/old-safe/resolve";
    let safe_auth = p.signed(1, "POST", safe_route, &safe_data);
    let (safe_status, safe_resp) = p.send("POST", safe_route, &safe_data, Some(&safe_auth));
    assert_eq!(safe_status, 200, "{host_kind} old-safe: {safe_resp}");
    let safe_json: Value = serde_json::from_str(&safe_resp).unwrap();
    assert_eq!(safe_json["current"]["outcome"], "superseded");
    assert_eq!(safe_json["current"]["target"], "v2-complete");
    assert_eq!(
        p.check(1, "GET", "/tasks/old-safe/status", None, 200)["status"],
        "resolved"
    );
    // Idempotent replay succeeds.
    assert_eq!(
        p.send("POST", safe_route, &safe_data, Some(&safe_auth)),
        (200, safe_resp)
    );

    let fixed_target = p.check(
        1,
        "POST",
        "/tasks/old-fixed-target/resolve",
        Some(resolution("superseded", Some("v2-fixed"))),
        200,
    );
    assert_eq!(fixed_target["current"]["outcome"], "superseded");
    assert_eq!(fixed_target["current"]["target"], "v2-fixed");

    let completed_dep = p.check(
        1,
        "POST",
        "/tasks/old-completed-dep/resolve",
        Some(resolution("superseded", Some("v2-complete"))),
        200,
    );
    assert_eq!(completed_dep["current"]["outcome"], "superseded");

    // Negative cases: must remain rejected and rolled back.
    for (id, body, expected_status) in [
        (
            "old-open-dep",
            resolution("superseded", Some("v2-complete")),
            409,
        ),
        (
            "old-in-phase",
            resolution("superseded", Some("v2-complete")),
            409,
        ),
        (
            "old-open-target",
            resolution("superseded", Some("v2-open")),
            409,
        ),
        (
            "old-obsolete-target",
            resolution("superseded", Some("v2-obsolete")),
            409,
        ),
        (
            "old-missing-target",
            resolution("superseded", Some("missing-target")),
            404,
        ),
        ("old-obsolete-outcome", resolution("obsolete", None), 409),
    ] {
        let (status, resp) = post(&p, &format!("/tasks/{id}/resolve"), &body);
        assert_eq!(status, expected_status, "{host_kind} {id}: {resp}");
        if expected_status == 409 {
            assert_eq!(
                resp,
                json!({"error": "cannot establish graph solvability for this change"}),
                "{host_kind} {id}"
            );
        }
        assert_eq!(
            p.check(1, "GET", &format!("/tasks/{id}/resolution"), None, 200)["history"],
            json!([]),
            "{host_kind} {id} history must roll back"
        );
        assert_eq!(
            p.check(1, "GET", &format!("/tasks/{id}/status"), None, 200)["status"],
            "open",
            "{host_kind} {id} status must remain open"
        );
    }

    writeln!(stdin, "done").unwrap();
    stdin.flush().unwrap();
    drop(stdin);
    assert!(child.wait().unwrap().success());
}

#[test]
#[ignore = "starts a disposable native SQLite host seeded above WRITE_LIMITS"]
fn superseded_resolution_over_write_limits_on_native_sqlite() {
    run_superseded_over_write_limits("native");
}

#[test]
#[ignore = "builds and starts a disposable local workerd host seeded above WRITE_LIMITS"]
fn superseded_resolution_over_write_limits_on_local_workerd() {
    run_superseded_over_write_limits("workerd");
}
