#[allow(dead_code)]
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

fn resolution(outcome: &str, target: Option<&str>) -> Value {
    json!({"expected_version":1,"outcome":outcome,"target":target,
        "reason":"Reviewed evidence","evidence":["urn:fixture:guard"]})
}

fn run_phase_retirement(host_kind: &str) {
    use std::io::{BufRead, BufReader, Write};
    use std::path::Path;
    use std::process::{Command, Stdio};

    let qa_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let project_name = format!("phase-retirement-{host_kind}-{}", common::nonce());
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

with TemporaryDirectory(prefix=f"tix-retirement-{host_kind}-") as tmp:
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
    let project = Project(format!("{origin}/projects/{project_name}"));
    project.bootstrap();
    task(&project, "target", "/task/target/");
    let lease = project.check(
        1,
        "POST",
        "/tasks/target/claim",
        Some(json!({"lease_seconds":60})),
        200,
    );
    project.check(
        1,
        "POST",
        "/tasks/target/complete",
        Some(json!({"token":lease["token"],"revision":lease["revision"]})),
        200,
    );
    for suffix in ["small", "large"] {
        let producer = format!("producer-{suffix}");
        let consumer = format!("consumer-{suffix}");
        for id in [&producer, &consumer] {
            project.check(
                1,
                "POST",
                "/phases",
                Some(json!({"id":id,"path":format!("/task/{id}/")})),
                201,
            );
        }
        let member = format!("member-{suffix}");
        task(&project, &member, &format!("/task/{producer}/{member}/"));
        project.check(
            1,
            "POST",
            &format!("/phases/{producer}/accept"),
            Some(json!({"tasks":[member]})),
            200,
        );
        project.check(
            1,
            "POST",
            &format!("/phases/{consumer}/prerequisites"),
            Some(json!({"phase":producer})),
            201,
        );
    }
    exercise_retirement(&project, "small");

    writeln!(stdin, "seed").unwrap();
    stdin.flush().unwrap();
    let origin = read_origin(&mut stdout);
    let project = Project(format!("{origin}/projects/{project_name}"));
    assert_eq!(
        project.check(1, "POST", "/graph/check", Some(json!({})), 200)["current"]["reason"],
        "snapshot_limit"
    );
    exercise_retirement(&project, "large");
    writeln!(stdin, "done").unwrap();
    drop(stdin);
    assert!(child.wait().unwrap().success());
}

fn exercise_retirement(project: &Project, suffix: &str) {
    let producer = format!("/phases/producer-{suffix}");
    let consumer = format!("/phases/consumer-{suffix}");
    let retirement = json!({"reason":" Replaced ", "evidence":[" fixture "]});
    let route = format!("{producer}/retire");
    project.check(1, "POST", &route, Some(retirement.clone()), 409);
    project.check(
        1,
        "POST",
        &format!("{consumer}/retire"),
        Some(retirement.clone()),
        200,
    );
    let before = project.check(1, "GET", &producer, None, 200);
    assert_eq!(before["retirement"], Value::Null);
    let data = serde_json::to_vec(&retirement).unwrap();
    let auth = project.signed(1, "POST", &route, &data);
    let (status, response) = project.send("POST", &route, &data, Some(&auth));
    assert_eq!(status, 200, "{response}");
    let retired: Value = serde_json::from_str(&response).unwrap();
    let replay = project.send("POST", &route, &data, Some(&auth));
    assert_eq!(replay.0, 409, "{}", replay.1);
    assert_eq!(retired["retired"], true);
    assert_eq!(retired["retirement"]["reason"], "Replaced");
    assert_eq!(retired["retirement"]["evidence"], json!(["fixture"]));

    let mut after = project.check(1, "GET", &producer, None, 200);
    assert_eq!(after["retirement"], retired["retirement"]);
    after["retirement"] = Value::Null;
    assert_eq!(after, before);
    let status = project.check(1, "GET", &format!("{producer}/status"), None, 200);
    assert_eq!(status["format"], "phase-status-v1");
    assert_eq!(status["retired"], true);
    assert_eq!(status["retirement"], retired["retirement"]);

    let resolved = replay_post(
        project,
        &format!("/tasks/member-{suffix}/resolve"),
        &resolution("superseded", Some("target")),
    );
    assert_eq!(resolved["current"]["outcome"], "superseded");
    for (action, body) in [
        ("accept", json!({"tasks":[]})),
        (
            "progress",
            json!({"revision":"a".repeat(40),"stage":"building","evidence":"fixture"}),
        ),
        (
            "prerequisites",
            json!({"phase":format!("consumer-{suffix}")}),
        ),
    ] {
        let response = project.check(1, "POST", &format!("{producer}/{action}"), Some(body), 409);
        assert_eq!(response["error"], "phase is retired");
    }
}

fn replay_post(project: &Project, route: &str, body: &Value) -> Value {
    let data = serde_json::to_vec(body).unwrap();
    let auth = project.signed(1, "POST", route, &data);
    let first = project.send("POST", route, &data, Some(&auth));
    assert_eq!(first.0, 200, "{route}: {}", first.1);
    assert_eq!(project.send("POST", route, &data, Some(&auth)), first);
    serde_json::from_str(&first.1).unwrap()
}

#[test]
#[ignore = "starts a disposable native SQLite host"]
fn phase_retirement_and_supersession_on_native_sqlite() {
    run_phase_retirement("native");
}

#[test]
#[ignore = "builds and starts a disposable local workerd host"]
fn phase_retirement_and_supersession_on_local_workerd() {
    run_phase_retirement("workerd");
}
