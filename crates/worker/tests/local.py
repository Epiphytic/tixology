"""Exercise the Rust Worker through HTTP against a restarted local workerd."""

import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
import hashlib
import http.client
import json
import os
from pathlib import Path
import select
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parents[1]
QA_ROOT = ROOT.parents[1] / "qa"
sys.path.insert(0, str(ROOT.parent / "native" / "scripts"))
from signing import OPERATOR, SECRET, authorize, build_signer

WRANGLER = ["npx", "--yes", "wrangler@4.170.0"]
NODE = {"id": "worker-1", "path": "/spec/formats/", "title": "Café CSV"}


def request(port, method, path, node=None, signer=None, *, fail_alarm=False, secret=SECRET):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        body = json.dumps(node).encode() if node is not None else None
        headers = {"Content-Type": "application/json"}
        if signer:
            headers["Authorization"] = authorize(
                signer, f"http://127.0.0.1:{port}", method, path, body, secret
            )
        if fail_alarm:
            headers["X-Tixology-Test-Fail-Alarm"] = "1"
        connection.request(method, path, body, headers)
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def check(port, method, path, status, node=None, response_node=None, signer=None, *, secret=SECRET):
    actual, body = request(port, method, path, node, signer, secret=secret)
    assert actual == status, f"{method} {path}: expected {status}, got {actual}: {body!r}"
    if response_node is not None:
        value = json.loads(body)
        assert all(value[key] == item for key, item in response_node.items()), f"{method} {path}: {body!r}"
    return body


@contextmanager
def running(config, state, enabled, jwt_config=None, cold_root=None, federated_config=None, *,
            crash_on_exit=False, operator=OPERATOR, advertised_origin=None):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]

    with tempfile.TemporaryFile() as log:
        command = WRANGLER + [
            "dev", "--local", "--ip", "127.0.0.1", "--port", str(port),
            # Let workerd allocate the inspector proxy port at bind time.
            "--inspector-port", "0",
            "--persist-to", str(state), "--show-interactive-dev-session", "false",
            "--config", config,
        ]
        if enabled:
            command += [
                "--var", "TIXOLOGY_LOCAL_SPIKE:1",
                "--var", f"TIXOLOGY_ORIGIN:{advertised_origin or f'http://127.0.0.1:{port}'}",
                "--var", f"TIXOLOGY_OPERATOR:{operator}",
            ]
        if jwt_config is not None:
            command += ["--var", f"TIXOLOGY_JWT_CONFIG:{jwt_config}"]
        if federated_config is not None:
            command += ["--var", f"TIXOLOGY_FEDERATED_AUTH_CONFIG:{federated_config}"]
        if cold_root is not None:
            command += ["--var", f"TIXOLOGY_COLD_ROOT:{cold_root}"]
        runtime = subprocess.Popen(
            command,
            cwd=ROOT,
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            env={**os.environ, "WRANGLER_SEND_METRICS": "false"},
        )
        try:
            deadline = time.monotonic() + 90
            while time.monotonic() < deadline and runtime.poll() is None:
                try:
                    request(port, "GET", "/")
                    break
                except (OSError, http.client.HTTPException):
                    time.sleep(0.2)
            else:
                raise RuntimeError("Wrangler failed to start")
            yield port
        except Exception:
            log.seek(0)
            print(log.read().decode(errors="replace"))
            raise
        finally:
            try:
                os.killpg(runtime.pid, signal.SIGKILL if crash_on_exit else signal.SIGTERM)
            except ProcessLookupError:
                pass
            runtime.wait(timeout=15)


def main():
    signer = build_signer()
    jwt_config = (QA_ROOT / "fixtures/jwt-config.json").read_text()
    subprocess.run(
        [
            "worker-build", "--release", "--out-dir", "build/test",
            "--locked", "--features", "storage-probe",
        ],
        cwd=ROOT,
        check=True,
    )
    subprocess.run(
        ["npx", "--yes", f"--package={WRANGLER[-1]}", "--", "node", "tests/federation.cjs"],
        cwd=ROOT,
        check=True,
    )
    # Keep Wrangler's bundling for the JS/Wasm imports and skip its usual rebuild.
    config = (
        (ROOT / "wrangler.toml").read_text()
        .replace('[build]\ncommand = "worker-build --release --locked"\n', "")
        .replace('main = "build/worker/shim.mjs"', 'main = "build/test/worker/shim.mjs"')
    )
    with (
        tempfile.NamedTemporaryFile(mode="w", suffix=".toml", dir=ROOT) as test_config,
        tempfile.TemporaryDirectory(prefix="tixology-workerd-") as state,
    ):
        test_config.write(config)
        test_config.flush()
        with tempfile.TemporaryDirectory(prefix="tixology-cold-workerd-") as cold_state:
            with running(test_config.name, cold_state, enabled=True, cold_root=OPERATOR) as port:
                check(port, "POST", "/projects/legacy/bootstrap", 403,
                      {"recipient": OPERATOR}, signer=signer)
                check(port, "GET", "/projects/legacy/nodes/worker-1", 404, signer=signer)
                check(port, "GET", "/v1/deployment", 200,
                      response_node={"cold_root": OPERATOR, "epoch": None})
                check_cold_revocation_releases_lease(port, cold_state, signer)
            with running(test_config.name, cold_state, enabled=True) as port:
                check(port, "POST", "/projects/legacy/bootstrap", 503,
                      {"recipient": OPERATOR}, signer=signer)
        check_cold_pagination(test_config.name, signer)
        check_deployment_roles(test_config.name, signer)
        with running(test_config.name, state, enabled=False) as port:
            check(port, "POST", "/projects/demo/bootstrap", 401, {"recipient": OPERATOR}, signer=signer)
        with running(test_config.name, state, enabled=True, jwt_config=jwt_config) as port:
            check(port, "POST", "/projects/demo/nodes", 401, NODE)
            check(port, "POST", "/projects/demo/bootstrap", 201, {"recipient": OPERATOR}, signer=signer)
            check(port, "POST", "/projects/demo/nodes", 201, NODE, NODE, signer=signer)
            check(port, "POST", "/projects/demo/nodes", 409, NODE, signer=signer)
            check(port, "POST", "/projects/demo/nodes", 409, {**NODE, "id": "duplicate-path"}, signer=signer)
            check(port, "POST", "/projects/demo/nodes", 400, {**NODE, "path": "/invalid/"}, signer=signer)
            check(port, "GET", "/projects/unopened/nodes/worker-1", 404, signer=signer)
            check(port, "POST", "/projects/unopened/nodes", 403, NODE, signer=signer)
            check(port, "POST", "/projects/unopened/bootstrap", 400, {"recipient": "invalid"}, signer=signer)
            check(port, "GET", "/projects/unopened/_storage-probe", 404, signer=signer)
            check(port, "GET", "/projects/other/nodes/worker-1", 404, signer=signer)
            check(port, "POST", "/projects/other/bootstrap", 201, {"recipient": OPERATOR}, signer=signer)
            check(port, "POST", "/projects/other/nodes", 201, NODE, NODE, signer=signer)
            check(port, "GET", "/projects/demo/_storage-probe", 200, signer=signer)
            check_idle_action_expiry(port, state, signer)
            check_scoped_imports(port, signer)
            check_history_imports(port, signer)
            check_import_watches(port, signer)
            # Both fixtures use independent projects so their idle intervals can overlap.
            with subprocess.Popen(
                ["cargo", "test", "--locked", "--manifest-path", str(QA_ROOT / "Cargo.toml"),
                 "--test", "jwt", "--", "--ignored", "--exact", "worker_hibernates_until_jwt_expires"],
                env={**os.environ, "TIXOLOGY_TEST_URL": f"http://127.0.0.1:{port}"},
            ) as jwt_watch:
                check_watch_hibernation(port, signer)
                if jwt_watch.wait() != 0:
                    raise RuntimeError("JWT watch hibernation check failed")
            check(port, "POST", "/projects/demo/nodes", 201,
                  {"id": "alarm-task", "path": "/task/alarm/", "title": "Alarm task"}, signer=signer)
            claim = "/projects/demo/tasks/alarm-task/claim"
            with watch_socket(port, "/projects/demo/watch?branch=/task/alarm/", signer) as (sock, stream):
                status, body = request(port, "POST", claim, {"lease_seconds": 60}, signer,
                                       fail_alarm=True)
                assert status == 500, body
                assert not select.select([sock], [], [], 0.2)[0], "Rollback sent a watch frame"
                check(port, "POST", claim, 200, {"lease_seconds": 1}, signer=signer)
                check_watch_frame(stream, "alarm-task", "/task/alarm/", "claimed")
                check_watch_frame(stream, "alarm-task", "/task/alarm/", "open")
                task_database = assert_task_reaped(list(Path(state).rglob("*.sqlite")))
            check(port, "POST", "/projects/demo/tasks/alarm-task/claim", 200,
                  {"lease_seconds": 5}, signer=signer)
            with closing(sqlite3.connect(f"{task_database.as_uri()}?mode=ro", uri=True)) as db:
                assert db.execute(
                    "SELECT expires_at FROM task_leases WHERE task_id = 'alarm-task'"
                ).fetchone()[0] > int(time.time())
        with running(test_config.name, state, enabled=True) as port:
            assert_task_reaped([task_database])
            check(port, "GET", "/projects/demo/nodes/worker-1", 200, response_node=NODE, signer=signer)
            check(port, "GET", "/projects/demo/nodes/rolled-back", 404, signer=signer)
        check_upgrade(test_config.name, state, task_database, signer)
        check_workflow_and_priority_upgrades(test_config.name, state, task_database, signer)
        subprocess.run(
            ["worker-build", "--release", "--out-dir", "build/workflow-preview",
             "--locked", "--features", "workflow-role-preview"],
            cwd=ROOT,
            check=True,
        )
        with tempfile.NamedTemporaryFile(mode="w", suffix=".toml", dir=ROOT) as preview_config:
            preview_config.write(config.replace("build/test/worker/shim.mjs", "build/workflow-preview/worker/shim.mjs"))
            preview_config.flush()
            check_reviewed_migration_restart(test_config.name, preview_config.name)
        databases = list(Path(state).rglob("*.sqlite"))
        versions = set()
        for database in databases:
            with database.open("rb") as db:
                header = db.read(100)
            if header.startswith(b"SQLite format 3\0"):
                # SQLite file header offset 96 stores SQLITE_VERSION_NUMBER
                # of the library that last wrote the database header.
                number = int.from_bytes(header[96:100], "big")
                versions.add(f"{number // 1_000_000}.{number // 1_000 % 1_000}.{number % 1_000}")
        assert len(versions) == 1 and "0.0.0" not in versions, (databases, versions)
    print(f"workerd SQLite {versions.pop()}: authenticated HTTP persistence, project isolation, "
          "lease alarms, watch hibernation, rollback, foreign keys, FTS5 unicode61, "
          "STRICT, RETURNING, and JSON passed")


def check_idle_action_expiry(port, state, signer):
    project = "/projects/idle-actions"
    task = f"{project}/tasks/action-expiry"
    check(port, "POST", f"{project}/bootstrap", 201, {"recipient": OPERATOR}, signer=signer)
    check(port, "POST", f"{project}/nodes", 201,
          {"id": "action-expiry", "path": "/task/expiry/", "title": "Idle action expiry"},
          signer=signer)
    lease = json.loads(check(port, "POST", f"{task}/claim", 200,
                             {"lease_seconds": 60}, signer=signer))
    # A deliberately aged UUIDv7 schedules expiry just ahead of the real clock.
    # The lease cannot drive this expiry because it remains active for a minute.
    timestamp = (int(time.time()) - 90 * 86400 + 3) * 1000
    run = f"{timestamp:012x}7aac8ccddeeff0123456"
    check(port, "POST", f"{task}/actions/runs", 200,
          {"project": "idle-actions", "task": "action-expiry", "run_id": run,
           "worktree_id": "335e563d22634e43ac41813ef7ef8a72", "host": "codex",
           "generation": lease["generation"]}, signer=signer)

    def contains_run(database):
        with closing(sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True)) as db:
            has_table = db.execute(
                "SELECT 1 FROM sqlite_schema WHERE name = 'task_action_runs'"
            ).fetchone()
            return has_table and db.execute(
                "SELECT 1 FROM task_action_runs WHERE run_id = ?", (run,)
            ).fetchone()

    database = next((db for db in Path(state).rglob("*.sqlite") if contains_run(db)), None)
    assert database is not None, "registered action run not found on disk"
    until = time.monotonic() + 8
    while contains_run(database):
        assert time.monotonic() < until, "idle action run not reclaimed by workerd alarm"
        time.sleep(0.05)
    with closing(sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True)) as db:
        assert db.execute("SELECT count(*) FROM task_action_usage").fetchone() == (0,)
        assert db.execute("SELECT count(*) FROM task_leases").fetchone() == (1,)


def check_cold_revocation_releases_lease(port, state, signer):
    secret = f"{2:064x}"
    recipient = subprocess.check_output(
        [signer, "pubkey"], env={**os.environ, "TIXOLOGY_SECRET_KEY": secret}
    ).decode().strip()
    check(port, "POST", "/v1/deployment/epochs", 201,
          {"id": "epoch", "recipient": recipient}, signer=signer)
    project = "/projects/cold"
    check(port, "POST", f"{project}/bootstrap", 201, signer=signer, secret=secret)
    check(port, "POST", f"{project}/nodes", 201,
          {"id": "cold-task", "path": "/task/cold/", "title": "Cold task"},
          signer=signer, secret=secret)
    check(port, "POST", f"{project}/tasks/cold-task/claim", 200,
          {"lease_seconds": 60}, signer=signer, secret=secret)
    check(port, "POST", f"/v1/deployment/keys/{recipient}/revoke", 200, signer=signer)
    check(port, "GET", f"{project}/nodes/cold-task", 403, signer=signer, secret=secret)
    for database in Path(state).rglob("*.sqlite"):
        with closing(sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True)) as db:
            if not db.execute("SELECT name FROM sqlite_schema WHERE name = 'task_leases'").fetchone():
                continue
            assert db.execute(
                "SELECT count(*) FROM task_leases WHERE task_id = 'cold-task'"
            ).fetchone() == (0,)
            return
    raise AssertionError("cold project database missing")


def check_deployment_roles(config, signer):
    admin, peer, viewer, subordinate, working = (f"{key:064x}" for key in (2, 3, 4, 5, 6))

    def public(secret):
        return subprocess.check_output(
            [signer, "pubkey"], env={**os.environ, "TIXOLOGY_SECRET_KEY": secret}
        ).decode().strip()

    root = "/v1/deployment"
    red = "/projects/red"
    blue = "/projects/blue"
    node = {"id": "some-task", "path": "/task/some-task/", "title": "A task"}
    with tempfile.TemporaryDirectory(prefix="tixology-roles-") as state:
        with running(config, state, enabled=True, cold_root=OPERATOR) as port:
            def grant(id, role, recipient, **args):
                return {"id": id, "role": role, "recipient": public(recipient), **args}

            check(port, "POST", f"{root}/roles", 201,
                  grant("primary", "deployment-superuser", admin), signer=signer)
            check(port, "GET", root, 200,
                  response_node={"epoch_initialized": False, "epoch": None})
            check(port, "POST", f"{root}/epochs", 201,
                  {"id": "working", "recipient": public(working)}, signer=signer)
            check(port, "POST", f"{root}/roles", 201,
                  grant("recovery", "deployment-superuser", peer), signer=signer)
            check(port, "GET", root, 200,
                  response_node={"epoch_initialized": True,
                                 "epoch": {"id": "working", "recipient": public(working), "expires_at": None}})
            check(port, "POST", f"{root}/roles", 201,
                  grant("subordinate", "deployment-superuser", subordinate, parent_id="primary"),
                  signer=signer, secret=admin)
            route = f"{root}/keys/{public(subordinate)}/revoke"
            check(port, "POST", route, 403, signer=signer, secret=working)
            check(port, "POST", route, 200, signer=signer, secret=admin)
            check(port, "POST", f"{root}/roles", 201,
                  grant("viewer", "viewer", viewer, project="red", parent_id="primary"),
                  signer=signer, secret=admin)
            for project in [red, blue]:
                check(port, "POST", f"{project}/bootstrap", 201, signer=signer, secret=admin)
                check(port, "POST", f"{project}/nodes", 201, node, signer=signer, secret=admin)
            check(port, "GET", f"{red}/nodes/some-task", 200, signer=signer, secret=viewer)
            check(port, "GET", f"{blue}/nodes/some-task", 404, signer=signer, secret=viewer)
            check(port, "POST", f"{red}/nodes", 403, node, signer=signer, secret=viewer)
            check(port, "POST", f"{root}/grants/viewer/revoke", 200, signer=signer, secret=admin)
            check(port, "GET", f"{red}/nodes/some-task", 404, signer=signer, secret=viewer)
            with ThreadPoolExecutor(max_workers=2) as pool:
                attempts = [
                    pool.submit(request, port, "POST", f"{root}/grants/{id}/revoke",
                                {}, signer)
                    for id in ("primary", "recovery")
                ]
                assert sorted(attempt.result()[0] for attempt in attempts) == [200, 409]
            check(port, "POST", f"{root}/keys/{OPERATOR}/revoke", 200, signer=signer)
            check(port, "GET", root, 200, response_node={"cold_revoked": True, "epoch": None})
        for database in Path(state).rglob("*.sqlite"):
            with closing(sqlite3.connect(database)) as db:
                if db.execute("SELECT 1 FROM sqlite_schema WHERE name='deployment_role_audit'").fetchone():
                    assert db.execute(
                        "SELECT action FROM deployment_role_audit ORDER BY rowid"
                    ).fetchall() == [("bootstrap",), ("recover",), ("enroll",), ("enroll",)]
                    return
        raise AssertionError("role audit ledger missing")


def check_cold_pagination(config, signer):
    epoch = f"{2:064x}"
    reader = f"{3:064x}"
    def public(secret):
        return subprocess.check_output(
            [signer, "pubkey"], env={**os.environ, "TIXOLOGY_SECRET_KEY": secret}
        ).decode().strip()

    project = "/projects/paged"
    node = {"id": "history", "path": "/task/history/", "title": "Historic grants"}
    with tempfile.TemporaryDirectory(prefix="tixology-revocation-pages-") as state:
        with running(config, state, enabled=True, cold_root=OPERATOR) as port:
            check(port, "POST", "/v1/deployment/epochs", 201,
                  {"id": "epoch", "recipient": public(epoch)}, signer=signer)
            bootstrap = json.loads(check(port, "POST", f"{project}/bootstrap", 201,
                                         signer=signer, secret=epoch))
            task_root = next(grant["id"] for grant in bootstrap["grants"] if grant["tree"] == "task")
            check(port, "POST", f"{project}/grants", 201,
                  {"id": "reader", "recipient": public(reader), "parent_id": task_root,
                   "branch": "/task/", "actions": ["read"]}, signer=signer, secret=epoch)
            check(port, "POST", f"{project}/nodes", 201, node, signer=signer, secret=epoch)
            check(port, "GET", f"{project}/nodes/history", 200, signer=signer, secret=reader)
        for database in Path(state).rglob("*.sqlite"):
            with closing(sqlite3.connect(database)) as db:
                if not db.execute(
                    "SELECT name FROM sqlite_schema WHERE name = 'deployment_version'"
                ).fetchone():
                    continue
                db.executescript("""
                    BEGIN IMMEDIATE;
                    WITH RECURSIVE numbers(n) AS (
                        VALUES(1) UNION ALL SELECT n+1 FROM numbers WHERE n < 1024
                    )
                    INSERT INTO deployment_revisions
                    SELECT version+n, lower(hex(randomblob(32))) FROM deployment_version, numbers;
                    INSERT INTO deployment_revocations
                    SELECT printf('%064x', version+10000), 1, version FROM deployment_revisions
                    WHERE version > (SELECT version FROM deployment_version);
                    UPDATE deployment_version SET version=version+1024;
                    COMMIT;
                """)
                break
        else:
            raise AssertionError("deployment database missing")
        with running(config, state, enabled=True, cold_root=OPERATOR) as port:
            check(port, "POST", f"/v1/deployment/keys/{public(reader)}/revoke", 200, signer=signer)
            check(port, "GET", f"{project}/nodes/history", 503, signer=signer, secret=reader)
        with closing(sqlite3.connect(database)) as db:
            version, revision = db.execute(
                "SELECT version, revision FROM deployment_revisions ORDER BY version DESC LIMIT 1"
            ).fetchone()
            db.execute("UPDATE deployment_revisions SET revision = lower(hex(randomblob(32))) "
                       "WHERE version = ?", (version,))
            db.commit()
        with running(config, state, enabled=True, cold_root=OPERATOR) as port:
            check(port, "GET", f"{project}/nodes/history", 409, signer=signer, secret=reader)
        with closing(sqlite3.connect(database)) as db:
            db.execute("UPDATE deployment_revisions SET revision = ? WHERE version = ?", (revision, version))
            db.commit()
        with running(config, state, enabled=True, cold_root=OPERATOR) as port:
            check(port, "GET", f"{project}/nodes/history", 503, signer=signer, secret=reader)
            check(port, "GET", f"{project}/nodes/history", 403, signer=signer, secret=reader)
            for _ in range(2):
                check(port, "POST", "/projects/new/bootstrap", 503, signer=signer, secret=epoch)
            check(port, "POST", "/projects/new/bootstrap", 201, signer=signer, secret=epoch)


def check_scoped_imports(port, signer):
    project = "/projects/demo"
    destination = "/spec/import-test/"
    content = '@prefix ex: <urn:test:> . _:a ex:next [ ex:name "café"@fr ] .'
    graph = {"destination": destination, "source": "Ontology fixture #1", "format": "turtle",
             "content": content}
    check(port, "POST", f"{project}/imports", 401, graph)
    check(port, "POST", f"{project}/imports", 200, graph,
          {"created": 1, "updated": 0, "skipped": 0}, signer)
    equivalent = '_:c <urn:test:name> "café"@fr . _:b <urn:test:next> _:c .'
    check(port, "POST", f"{project}/imports", 200, {**graph, "content": equivalent},
          {"created": 0, "updated": 0, "skipped": 1}, signer)
    export = {"mode": "import", "destination": destination, "source": graph["source"]}
    body = check(port, "POST", f"{project}/exports/turtle", 200, export, signer=signer)
    assert '<urn:test:name> "café"@fr' in body.decode(), body

    # Parsing the same collection generates new anonymous blank-node labels.
    collection = {**graph, "source": "list", "content": (
        '<urn:test:root> <urn:test:list> (' + ' "x"' * 100 + ' ) .'
    )}
    check(port, "POST", f"{project}/imports", 200, collection,
          {"created": 1, "updated": 0, "skipped": 0}, signer)
    check(port, "POST", f"{project}/imports", 200, collection,
          {"created": 0, "updated": 0, "skipped": 1}, signer)


def check_history_imports(port, signer):
    project = "/projects/demo"
    graph = {"destination": "/history/import-test/", "source": "history-1", "format": "turtle",
             "content": '<urn:test:event> <urn:test:revision> "original" .',
             "updated_at": "2026-12-01T15:00:00Z"}
    check(port, "POST", f"{project}/imports", 200, graph,
          {"created": 1, "updated": 0, "skipped": 0}, signer)
    check(port, "POST", f"{project}/imports", 200, graph,
          {"created": 0, "updated": 0, "skipped": 1}, signer)
    for policy in ("trust_import", "last_updated"):
        check(port, "POST", f"{project}/imports", 409,
              {**graph, "policy": policy, "updated_at": "2026-12-02T15:00:00Z",
               "content": graph["content"].replace("original", "replacement")}, signer=signer)
    export = {"mode": "import", "destination": graph["destination"], "source": graph["source"]}
    body = check(port, "POST", f"{project}/exports/turtle", 200, export, signer=signer)
    assert b'"original"' in body, body


def check_import_watches(port, signer):
    project = "demo"
    destination = "/task/import-watch/"
    source = "watch fixture"
    external_id = "issue-1"
    parts = [value.encode() for value in (project, destination, source, external_id)]
    digest = hashlib.sha256(b"tixology:import:beads:v1\0")
    for part in parts:
        digest.update(len(part).to_bytes(8, "big"))
        digest.update(part)
    task_id = f"import-{digest.hexdigest()}"
    path = f"/projects/{project}"
    payload = {"destination": destination, "source": source, "format": "beads",
               "content": json.dumps({"id": external_id, "title": "Imported task", "status": "open"})}
    with watch_socket(port, f"{path}/watch?branch={destination}", signer) as (sock, stream):
        status, body = request(port, "POST", f"{path}/imports", payload, signer, fail_alarm=True)
        assert status == 500, body
        check(port, "GET", f"{path}/nodes/{task_id}", 404, signer=signer)
        assert not select.select([sock], [], [], 0.2)[0], "Rolled-back import sent a watch frame"
        check(port, "POST", f"{path}/imports", 200, payload,
              {"created": 1, "updated": 0, "skipped": 0}, signer)
        check_watch_frame(stream, task_id, destination + task_id + "/", "open")
        check(port, "POST", f"{path}/imports", 200, payload,
              {"created": 0, "updated": 0, "skipped": 1}, signer)
        assert not select.select([sock], [], [], 0.2)[0], "Unchanged import sent a watch frame"


@contextmanager
def watch_socket(port, path, signer):
    key = base64.b64encode(os.urandom(16)).decode()
    auth = authorize(signer, f"http://127.0.0.1:{port}", "GET", path, None)
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(
            (f"GET {path} HTTP/1.1\r\n"
             f"Host: 127.0.0.1:{port}\r\n"
             f"Authorization: {auth}\r\n"
             "Upgrade: websocket\r\n"
             "Connection: Upgrade\r\n"
             f"Sec-WebSocket-Key: {key}\r\n"
             "Sec-WebSocket-Version: 13\r\n\r\n").encode()
        )
        with sock.makefile("rb", buffering=0) as stream:
            status_line = stream.readline()
            length = 0
            while (header := stream.readline()) != b"\r\n":
                assert header, "Incomplete WebSocket upgrade"
                if header.lower().startswith(b"content-length:"):
                    length = int(header.split(b":", 1)[1])
            assert status_line.split()[1] == b"101", (status_line, stream.read(length))
            yield sock, stream


def check_watch_hibernation(port, signer):
    path = "/projects/demo"
    check(port, "POST", f"{path}/nodes", 201,
          {"id": "watch-wake", "path": "/task/watch-wake/", "title": "Wake watcher"},
          signer=signer)
    with watch_socket(port, f"{path}/watch?task=watch-wake&status=completed", signer) as (sock, stream):
        instance_marker = f"{path}/_watch-instance"
        before = check(port, "GET", instance_marker, 200, signer=signer)
        claim = f"{path}/tasks/watch-wake/claim"
        token = json.loads(check(port, "POST", claim, 200, {"lease_seconds": 60},
                                 signer=signer))["token"]
        # workerd hibernates eligible Durable Objects after 10 idle seconds.
        assert not select.select([sock], [], [], 12)[0], "Unexpected frame before completion"
        check(port, "POST", f"{path}/tasks/watch-wake/complete", 200, {"token": token},
              signer=signer)
        after = check(port, "GET", instance_marker, 200, signer=signer)
        assert before != after, "Durable Object instance survived idle interval"
        check_watch_frame(stream, "watch-wake", "/task/watch-wake/", "completed")


def check_watch_frame(stream, task, path, status):
    def read_exactly(length):
        data = bytearray()
        while len(data) < length:
            chunk = stream.read(length - len(data))
            assert chunk, "WebSocket closed during frame"
            data.extend(chunk)
        return data

    opcode, length = read_exactly(2)
    assert opcode == 0x81 and length <= 126, (opcode, length)
    if length == 126:
        length = int.from_bytes(read_exactly(2), "big")
    assert json.loads(read_exactly(length)) == {"id": task, "path": path, "status": status}


def check_upgrade(config, state, database, signer):
    # Reconstruct the v2 schema in the existing project file while workerd is stopped.
    with closing(sqlite3.connect(database)) as db:
        restore_role_lease_schema_25(db)
        db.executescript("""
            DROP TABLE workflow_pin_migrations;
            DROP TABLE workflow_package_admissions;
            DROP INDEX workflow_packages_identity;
            DROP TABLE workflow_activations;
            DROP TABLE workflow_review_authority;
            DROP TABLE workflow_artifacts;
            DROP TABLE workflow_enrollment_grants;
            DROP TABLE workflow_transition_receipts;
            DROP TABLE task_workflow_pins;
            DROP TABLE workflow_packages;
            DROP INDEX task_workflow_prior_claim;
            DROP INDEX open_task_priorities;
            ALTER TABLE nodes DROP COLUMN priority;
            DROP TABLE task_actions;
            DROP TABLE task_action_runs;
            DROP TABLE task_action_usage;
            DROP TRIGGER workflow_scope_new_task;
            DROP VIEW workflow_blocked_phase_edges;
            DROP TABLE workflow_phase_audit;
            DROP TABLE workflow_phase_prerequisites;
            DROP TABLE workflow_phase_members;
            DROP TABLE workflow_phase_authority;
            DROP TABLE workflow_phases;
            ALTER TABLE nodes DROP COLUMN accepted_implicitly;
            ALTER TABLE nodes DROP COLUMN accepted_by;
            ALTER TABLE nodes DROP COLUMN accepted_at;
            DROP TABLE secret_issuance;
            DROP TABLE secret_checkouts;
            DROP TABLE secret_designations;
            DROP TABLE secret_blocks;
            DROP TABLE task_revision_completions;
            DROP TABLE task_revision_context;
            DROP TABLE task_work_state;
            DROP TABLE task_work_revisions;
            DROP TABLE task_claim_acquisitions;
            DROP TABLE projected_grant_parents;
            DROP TABLE proposal_watch_dirty;
            DROP TABLE proposals;
            DROP TRIGGER IF EXISTS task_queue_assigned;
            DROP TRIGGER IF EXISTS task_queue_assigned_insert;
            DROP TRIGGER IF EXISTS task_queue_dependency_completed;
            DROP TRIGGER IF EXISTS task_queue_dependency_completed_insert;
            DROP TRIGGER IF EXISTS task_queue_dependency_removed;
            DROP TRIGGER IF EXISTS task_queue_grant_revoked;
            DROP TRIGGER IF EXISTS task_queue_grant_removed;
            DROP TRIGGER IF EXISTS task_queue_key_revoked;
            DROP TRIGGER IF EXISTS agent_context_node_insert;
            DROP TRIGGER IF EXISTS agent_context_node_update;
            DROP TRIGGER IF EXISTS agent_context_node_delete;
            DROP TRIGGER IF EXISTS agent_context_edge_insert;
            DROP TRIGGER IF EXISTS agent_context_edge_update;
            DROP TRIGGER IF EXISTS agent_context_edge_delete;
            DROP TABLE IF EXISTS task_queue_dirty;
            DROP TABLE IF EXISTS task_queue_authority_dirty;
            DROP TABLE IF EXISTS provisioned_grants;
            DROP TABLE IF EXISTS agent_context_revision;
            DROP TABLE IF EXISTS task_turn_updates;
            DROP TRIGGER pool_binding_removed;
            DROP TABLE pool_audit;
            DROP TABLE pool_bindings;
            DROP TABLE import_tasks;
            DROP TABLE deployment_sync_keys;
            DROP TABLE deployment_sync;
            DROP TABLE deployment_projection;
            DROP TABLE import_graphs;
            DROP TRIGGER task_watch_create;
            DROP TRIGGER task_watch_claim;
            DROP TRIGGER task_watch_reclaim;
            DROP TRIGGER task_watch_release;
            DROP TRIGGER task_watch_complete_insert;
            DROP TRIGGER task_watch_complete_update;
            DROP TABLE task_watch_dirty;
            DROP VIEW task_watch_state;
            DROP TRIGGER node_fts_insert;
            DROP TRIGGER node_fts_update;
            DROP TRIGGER node_fts_delete;
            DROP VIEW node_search_source;
            DROP TABLE node_fts;
            -- The v2 operator had only the original action bits.
            UPDATE grants SET actions = actions & 15 WHERE actions & 15 != 0;
            ALTER TABLE grants DROP COLUMN deployment_depth;
            ALTER TABLE edges DROP COLUMN native;
            CREATE VIRTUAL TABLE node_fts USING fts5(title, tokenize='unicode61');
            DROP INDEX history_timeline;
            DROP TABLE history_entries;
            ALTER TABLE edges DROP COLUMN history_recorded_at;
            DROP INDEX grants_parent_id;
            DROP TABLE task_handoff_grants;
            DROP TABLE task_attributions;
            DROP TABLE task_handoffs;
            DROP TABLE task_leases;
            DROP TABLE task_state;
            ALTER TABLE nodes DROP COLUMN task_open;
            UPDATE tixology_schema SET version = 2;
            CREATE TABLE task_handoffs (conflict TEXT);
        """)
    with running(config, state, enabled=True) as port:
        check(port, "GET", "/projects/demo/nodes/worker-1", 500, signer=signer)
    with closing(sqlite3.connect(database)) as db:
        assert db.execute("SELECT version FROM tixology_schema").fetchone() == (2,)
        columns = {row[1] for row in db.execute("PRAGMA table_info(nodes)")}
        assert columns.isdisjoint({"task_open", "accepted_at", "accepted_by", "accepted_implicitly", "priority"})
        assert not db.execute(
            "SELECT name FROM sqlite_schema WHERE name IN ('task_state', 'task_leases', 'task_actions', 'task_workflow_pins', 'workflow_review_authority', 'workflow_activations', 'workflow_package_admissions', 'workflow_pin_migrations')"
        ).fetchall()
        db.execute("DROP TABLE task_handoffs")
        db.commit()
    with running(config, state, enabled=True) as port:
        check(port, "GET", "/projects/demo/nodes/worker-1", 200,
              response_node=NODE, signer=signer)
        check(port, "POST", "/projects/demo/tasks/alarm-task/claim", 200,
              {"lease_seconds": 1}, signer=signer)
        assert_task_reaped([database])
    with closing(sqlite3.connect(database)) as db:
        assert db.execute("SELECT version FROM tixology_schema").fetchone()[0] >= 24
        assert db.execute("SELECT count(*) FROM workflow_review_authority").fetchone() == (0,)
        assert db.execute("SELECT count(*) FROM workflow_activations").fetchone() == (0,)
        assert db.execute("SELECT count(*) FROM workflow_package_admissions").fetchone() == (0,)
        assert db.execute("SELECT count(*) FROM workflow_pin_migrations").fetchone() == (0,)
        assert db.execute("SELECT priority FROM nodes WHERE id = 'alarm-task'").fetchone() == (100,)
        assert db.execute("SELECT count(*) FROM workflow_artifacts").fetchone() == (0,)
        assert db.execute("SELECT count(*) FROM workflow_transition_receipts").fetchone() == (0,)
        assert db.execute("SELECT count(*) FROM task_workflow_pins").fetchone() == (0,)
        assert db.execute("SELECT count(*) FROM workflow_packages").fetchone() == (0,)
        accepted_at, accepted_by, implicit = db.execute(
            "SELECT accepted_at, accepted_by, accepted_implicitly FROM nodes WHERE id = 'alarm-task'"
        ).fetchone()
        assert accepted_at > 0 and accepted_by is None and implicit == 0
        assert db.execute("SELECT count(*) FROM task_actions").fetchone() == (0,)
        assert db.execute("SELECT count(*) FROM task_action_runs").fetchone() == (0,)


def restore_role_lease_schema_25(db):
    fixture = ROOT.parents[1] / "qa/fixtures/restore_workflow_schema_25.sql"
    db.executescript(fixture.read_text())


def restore_pin_migration_schema_24(db):
    restore_role_lease_schema_25(db)
    if "source_transition" not in {row[1] for row in db.execute(
        "PRAGMA table_info(workflow_pin_migrations)"
    )}:
        return
    triggers = db.execute("""
        SELECT name FROM sqlite_schema WHERE type = 'trigger'
        AND tbl_name = 'workflow_transition_receipts'
        AND name NOT IN ('workflow_transition_receipts_no_update',
                         'workflow_transition_receipts_no_delete')
    """).fetchall()
    for (name,) in triggers:
        db.execute('DROP TRIGGER "' + name.replace('"', '""') + '"')
    db.executescript("""
        DROP TRIGGER workflow_pin_migrations_guard;
        ALTER TABLE workflow_pin_migrations DROP COLUMN source_transition;
    """)
    released = (ROOT.parents[1] / "migrations/0024_workflow_pin_migrations.sql").read_text()
    guard = "CREATE TRIGGER workflow_pin_migrations_guard"
    db.executescript(guard + released.split(guard, 1)[1].split(
        "CREATE TRIGGER workflow_pin_migrations_apply", 1
    )[0])


def remove_pin_migration_schema(db):
    # Restore the v23 pin shape before simulating older schema versions.
    restore_pin_migration_schema_24(db)
    db.executescript("""
        DROP TABLE workflow_pin_migrations;
        DROP TRIGGER task_workflow_pins_no_replace;
        DROP TRIGGER task_workflow_pins_no_rebind;
        ALTER TABLE task_workflow_pins DROP COLUMN migration_generation;
        CREATE TRIGGER task_workflow_pins_no_rebind
        BEFORE UPDATE OF task_id, digest ON task_workflow_pins
        BEGIN
            SELECT RAISE(ABORT, 'workflow digest pins are immutable');
        END;
    """)


def check_workflow_and_priority_upgrades(config, state, database, signer):
    # Model a persisted priority-only project. The upgrades run on the next signed read.
    with closing(sqlite3.connect(database)) as db:
        current_schema = db.execute("SELECT version FROM tixology_schema").fetchone()
        restore_role_lease_schema_25(db)
        db.executescript("""
            DROP TABLE workflow_pin_migrations;
            DROP TABLE workflow_package_admissions;
            DROP INDEX workflow_packages_identity;
            DROP TABLE workflow_activations;
            DROP TABLE workflow_review_authority;
            DROP TABLE workflow_artifacts;
            DROP TABLE workflow_enrollment_grants;
            DROP TABLE workflow_transition_receipts;
            DROP TABLE task_workflow_pins;
            DROP TABLE workflow_packages;
            DROP INDEX task_workflow_prior_claim;
            UPDATE nodes SET priority = 222 WHERE id = 'alarm-task';
            UPDATE tixology_schema SET version = 16;
        """)
    task = "/projects/demo/tasks/alarm-task"
    with running(config, state, enabled=True) as port:
        check(port, "GET", "/projects/demo/nodes/alarm-task", 200,
              response_node={"priority": 222}, signer=signer)
        check(port, "GET", f"{task}/workflow", 200, response_node={"workflow": None}, signer=signer)
        check(port, "POST", "/projects/demo/phases", 201,
              {"id": "upgrade-phase", "path": "/task/upgrade/"}, signer=signer)
        check(port, "POST", "/projects/demo/nodes", 201,
              {"id": "upgrade-pin", "path": "/task/upgrade/pin/", "title": "Stored pin", "priority": 100}, signer=signer)
        pin = "/projects/demo/tasks/upgrade-pin"
        digest = "a23e82757619c128e391360eac49c0105d5c7f0a9de81d1e2aafba3b420bba4c"
        check(port, "POST", f"{pin}/accept", 409, {"workflow_digest": digest}, signer=signer)
        check(port, "GET", f"{pin}/workflow", 200, response_node={"workflow": None}, signer=signer)
        check(port, "POST", f"{pin}/accept", 200, {}, signer=signer)

    # Seed a historical pin without enabling new admission on this Worker.
    archived_workflow = {
        "id": "https://tixology.dev/workflows/predetermined-tree",
        "version": "1.0.0",
        "digest": digest,
        "state": "https://tixology.dev/workflows/reviewed-build#phase-dependency-review",
        "enrollment_issuer": None,
    }
    turtle = (ROOT.parent / "workflow/packages/predetermined-tree.ttl").read_text()
    with closing(sqlite3.connect(database)) as db, db:
        db.execute(
            "INSERT INTO workflow_packages (digest, workflow_id, version, turtle) VALUES (?, ?, ?, ?)",
            (digest, archived_workflow["id"], archived_workflow["version"], turtle),
        )
        db.execute(
            "INSERT INTO task_workflow_pins (task_id, digest, state) VALUES (?, ?, ?)",
            ("upgrade-pin", digest, archived_workflow["state"]),
        )
    # Keep the immutable pin through the workflow-only drafts and integrated schemas.
    for version in (18, 19, 20, 21):
        with closing(sqlite3.connect(database)) as db:
            remove_pin_migration_schema(db)
            db.execute("DROP TABLE workflow_package_admissions")
            db.execute("DROP INDEX workflow_packages_identity")
            db.execute("DROP TABLE workflow_activations")
            if version < 21:
                db.execute("DROP TABLE workflow_review_authority")
            if version == 18:
                db.execute("DROP TABLE workflow_artifacts")
            if version < 20:
                db.executescript("""
                    DROP INDEX open_task_priorities;
                    ALTER TABLE nodes DROP COLUMN priority;
                    CREATE INDEX open_task_paths ON nodes(path)
                        WHERE task_open = 1 AND substr(path, 1, 6) = '/task/';
                """)
            db.execute("UPDATE tixology_schema SET version = ?", (version,))
            db.commit()
        with running(config, state, enabled=True) as port:
            check(port, "GET", f"{pin}/workflow", 200,
                  response_node={"workflow": archived_workflow}, signer=signer)
            check(port, "POST", f"{pin}/accept", 200, {"workflow_digest": digest},
                  response_node={"workflow": archived_workflow}, signer=signer)
            check(port, "GET", "/projects/demo/nodes/upgrade-pin", 200,
                  response_node={"priority": 100}, signer=signer)
            check(port, "POST", f"{pin}/claim", 409, {"lease_seconds": 30}, signer=signer)
        with closing(sqlite3.connect(database)) as db:
            assert db.execute("SELECT version FROM tixology_schema").fetchone()[0] >= 24
            assert db.execute("SELECT count(*) FROM workflow_review_authority").fetchone() == (0,)
            assert db.execute("SELECT count(*) FROM workflow_activations").fetchone() == (0,)


    # Upgrade an active v22 project, then verify first admission and replay across restart.
    project = "/projects/demo"
    workflow = "https://tixology.dev/workflows/predetermined-tree"
    with running(config, state, enabled=True) as port:
        activation = json.loads(check(port, "POST", f"{project}/workflow/activations", 200, {
            "workflow": workflow, "digest": digest, "expected_generation": 0,
            "idempotency_key": "upgrade-selection",
        }, signer=signer))
    with closing(sqlite3.connect(database)) as db:
        remove_pin_migration_schema(db)
        db.executescript("""
            DROP TABLE workflow_package_admissions;
            DROP INDEX workflow_packages_identity;
            UPDATE tixology_schema SET version = 22;
        """)
    version = "1.0.1+project.canary"
    source = (ROOT.parent / "workflow" / "packages" / "predetermined-tree.ttl").read_text()
    turtle = source.replace('w:version "1.0.0"', f'w:version "{version}"')
    alternate = "4af68221cc3e4da2662abbd3118d70281055568c4d410989fd8cbd196e7d91a1"
    with running(config, state, enabled=True) as port:
        check(port, "GET", f"{pin}/workflow", 200,
              response_node={"workflow": archived_workflow}, signer=signer)
        selections = json.loads(check(port, "GET", f"{project}/workflow/activations", 200,
                                      signer=signer))
        assert len(selections) == 1
        assert all(selections[0][key] == value for key, value in activation.items())
        receipt = check(port, "POST", f"{project}/workflow/packages", 200,
                        {"digest": alternate, "turtle": turtle},
                        response_node={"workflow": workflow, "digest": alternate, "version": version},
                        signer=signer)
    with running(config, state, enabled=True) as port:
        replay = check(port, "POST", f"{project}/workflow/packages", 200,
                       {"digest": alternate, "turtle": f"# Canonically equal replay\n{turtle}"},
                       signer=signer)
        assert json.loads(replay) == json.loads(receipt)
    with closing(sqlite3.connect(database)) as db:
        assert db.execute("SELECT version FROM tixology_schema").fetchone()[0] >= 24
        assert db.execute("SELECT count(*) FROM workflow_package_admissions").fetchone() == (1,)
        assert db.execute("SELECT turtle FROM workflow_packages WHERE digest = ?", (alternate,)).fetchone() == (turtle,)


    # Upgrade v23 with an existing admission, activation and pin. Retry after restart.
    with running(config, state, enabled=True) as port:
        before = json.loads(check(port, "GET", f"{pin}/workflow", 200, signer=signer))
        check(port, "POST", f"{project}/workflow/activations", 200, {
            "workflow": workflow, "digest": alternate, "expected_generation": 1,
            "idempotency_key": "upgrade-canary",
        }, signer=signer)
    with closing(sqlite3.connect(database)) as db:
        remove_pin_migration_schema(db)
        db.execute("UPDATE tixology_schema SET version = 23")
        db.commit()

    body = {
        "expected_workflow_digest": digest,
        "expected_work_revision": before["work_revision"],
        "expected_state": before["workflow"]["state"],
        "expected_migration_generation": 0,
        "expected_activation_generation": 2,
        "target_workflow_digest": alternate,
        "target_state": before["workflow"]["state"],
        "idempotency_key": "upgrade-migration",
    }
    with running(config, state, enabled=True) as port:
        preserved = json.loads(check(port, "GET", f"{pin}/workflow", 200, signer=signer))
        assert preserved == before
        with watch_socket(port, f"{project}/watch?branch=/task/upgrade/", signer) as (sock, _):
            status, response = request(port, "POST", f"{pin}/workflow/migrate", body, signer,
                                       fail_alarm=True)
            assert status == 500, response
            assert json.loads(check(port, "GET", f"{pin}/workflow", 200, signer=signer)) == before
            with closing(sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True)) as db:
                assert db.execute("SELECT count(*) FROM workflow_pin_migrations").fetchone() == (0,)
            migrated = json.loads(check(port, "POST", f"{pin}/workflow/migrate", 200, body, signer=signer))
            assert migrated["old_digest"] == digest and migrated["new_digest"] == alternate
            assert not select.select([sock], [], [], 0.2)[0], "Migration sent a queue watch frame"
    with running(config, state, enabled=True) as port:
        replay = json.loads(check(port, "POST", f"{pin}/workflow/migrate", 200, body, signer=signer))
        assert replay == migrated
        after = json.loads(check(port, "GET", f"{pin}/workflow", 200, signer=signer))
        assert after["workflow"]["digest"] == alternate
        assert after["pin_migration_generation"] == 1
        assert after["pin_migrations"] == [migrated]
    with closing(sqlite3.connect(database)) as db:
        assert db.execute("SELECT version FROM tixology_schema").fetchone()[0] >= 24
        assert db.execute("SELECT count(*) FROM workflow_pin_migrations").fetchone() == (1,)
        assert db.execute("SELECT count(*) FROM workflow_package_admissions").fetchone() == (1,)
        assert db.execute("SELECT count(*) FROM workflow_activations").fetchone() == (2,)

    # Preserve both a generation-zero pin and a v24 generation-one receipt.
    pending = f"{project}/tasks/upgrade-pending"
    with running(config, state, enabled=True) as port:
        check(port, "POST", f"{project}/nodes", 201, {
            "id": "upgrade-pending", "path": "/task/upgrade/pending/", "title": "Pending pin",
        }, signer=signer)
        check(port, "POST", f"{pending}/accept", 409,
              {"workflow_digest": alternate}, signer=signer)
        check(port, "POST", f"{pending}/accept", 200, {}, signer=signer)
        migrated_before = check(port, "GET", f"{pin}/workflow", 200, signer=signer)
    with closing(sqlite3.connect(database)) as db, db:
        db.execute(
            "INSERT INTO task_workflow_pins (task_id, digest, state) VALUES (?, ?, ?)",
            ("upgrade-pending", alternate, archived_workflow["state"]),
        )
    with running(config, state, enabled=True) as port:
        pending_before = check(port, "GET", f"{pending}/workflow", 200, signer=signer)
    with closing(sqlite3.connect(database)) as db:
        restore_pin_migration_schema_24(db)
        db.execute("UPDATE tixology_schema SET version = 24")
        db.commit()

    with running(config, state, enabled=True) as port:
        assert check(port, "GET", f"{pending}/workflow", 200, signer=signer) == pending_before
        assert check(port, "GET", f"{pin}/workflow", 200, signer=signer) == migrated_before
        retry = check(port, "POST", f"{pin}/workflow/migrate", 200, body, signer=signer)
        assert json.loads(retry) == migrated
        assert {"source_transition", "source_event_id", "source_workflow_digest"}.isdisjoint(migrated)
    with closing(sqlite3.connect(database)) as db:
        assert db.execute("SELECT version FROM tixology_schema").fetchone() == current_schema
        assert db.execute("SELECT task_id, source_transition FROM workflow_pin_migrations").fetchall() == [
            ("upgrade-pin", None)
        ]

        # Probe the persisted schema on a copy so Python's SQLite cannot
        # overwrite the file header used to identify workerd's SQLite version.
        with closing(sqlite3.connect(":memory:")) as snapshot:
            db.backup(snapshot)
            check_reviewed_migration_storage(snapshot, workflow, digest, alternate)

    # Model a persisted v25 submission and let the next signed read upgrade it.
    workflow_iri = "https://tixology.dev/workflows/reviewed-build#"
    transition = f"{workflow_iri}submit-transition"
    event_id = "a" * 64
    patch = "stored v25 artifact"
    artifact_sha = hashlib.sha256(patch.encode()).hexdigest()
    with closing(sqlite3.connect(database)) as db:
        restore_role_lease_schema_25(db)
        assert not db.execute("SELECT 1 FROM sqlite_schema WHERE name='task_turn_updates_turns'").fetchone()
        db.execute("UPDATE tixology_schema SET version = 25")
        db.execute("UPDATE task_workflow_pins SET state = ? WHERE task_id = 'upgrade-pending'",
                   (f"{workflow_iri}ontology-ready",))
        db.execute("""
            INSERT INTO workflow_transition_receipts
                (task_id, transition, digest, from_state, to_state, actor, event_id, idempotency_key,
                 request_digest, work_revision, acceptance_actor, authority_grant, authority_lineage,
                 evidence, evidence_digest, recorded_at)
            SELECT task_id, ?, digest, ?, state, 'builder', ?, 'v25-submit', 'request',
                   1, 'acceptor', 'grant', '[]', '{}', 'evidence', 1
            FROM task_workflow_pins WHERE task_id = 'upgrade-pending'
        """, (transition, f"{workflow_iri}artifact-ready", event_id))
        db.execute("""
            INSERT INTO workflow_artifacts VALUES ('upgrade-pending', ?, ?, ?, ?, ?, ?)
        """, (transition, artifact_sha, "b" * 40, "c" * 40, len(patch), patch))
        db.commit()

    with running(config, state, enabled=True) as port:
        upgraded = json.loads(check(port, "GET", f"{pending}/workflow", 200, signer=signer))
        assert upgraded["workflow"] == {
            **json.loads(pending_before)["workflow"], "state": f"{workflow_iri}ontology-ready",
        }
        assert [receipt["event_id"] for receipt in upgraded["receipts"]] == [event_id]
        check(port, "GET", f"{pending}/workflow/artifacts/{artifact_sha}", 200,
              response_node={"event_id": event_id, "patch": patch}, signer=signer)
    with closing(sqlite3.connect(database)) as db:
        assert db.execute("SELECT version FROM tixology_schema").fetchone() == current_schema
        assert db.execute("SELECT COUNT(*) FROM workflow_attempts").fetchone() == (0,)
        assert db.execute("SELECT 1 FROM sqlite_schema WHERE name='task_turn_updates_turns'").fetchone()


def check_reviewed_migration_storage(db, workflow, target, source):
    task = "upgrade-pending"
    other = "upgrade-pin"
    initial = "https://tixology.dev/workflows/reviewed-build#phase-dependency-review"
    enrollment = "https://tixology.dev/workflows/reviewed-build#enrollment"
    transition = "https://tixology.dev/workflows/reviewed-build#accept-phase-transition"
    insert_receipt = """
        INSERT INTO workflow_transition_receipts
        (task_id, transition, digest, from_state, to_state, actor, event_id, idempotency_key,
         request_digest, work_revision, acceptance_actor, authority_grant, authority_lineage,
         evidence, evidence_digest, recorded_at)
        VALUES (?, ?, ?, ?, ?, 'reviewer', 'event', ?, 'request', ?, 'acceptor',
                'grant', '[]', '{}', 'evidence-digest', 1)
    """
    insert_migration = """
        INTO workflow_pin_migrations
        (task_id, generation, workflow_id, old_digest, new_digest, state, work_revision,
         activation_generation, actor, event_id, idempotency_key, request_digest, recorded_at,
         source_transition)
        VALUES (?, 1, ?, ?, ?, ?, 1, 3, 'admin', 'migration-event', 'migrate', 'request', 2, ?)
    """

    def reject(label, statement, values=()):
        snapshots = [
            "SELECT * FROM task_workflow_pins ORDER BY task_id",
            "SELECT * FROM workflow_pin_migrations ORDER BY task_id, generation",
            "SELECT * FROM workflow_transition_receipts ORDER BY task_id, transition",
        ]
        before = [db.execute(sql).fetchall() for sql in snapshots]
        db.execute("SAVEPOINT refusal")
        try:
            try:
                db.execute(statement, values)
            except sqlite3.IntegrityError:
                assert [db.execute(sql).fetchall() for sql in snapshots] == before, label
            else:
                raise AssertionError(f"Unexpected storage write: {label}")
        finally:
            db.execute("ROLLBACK TO refusal")
            db.execute("RELEASE refusal")

    def receipt(ticket, name, digest=source, state=enrollment, revision=1):
        return ticket, name, digest, initial, state, name, revision

    def migration(link):
        return task, workflow, source, target, enrollment, link

    db.execute("SAVEPOINT reviewed_storage")
    try:
        db.execute("""
            INSERT INTO workflow_activations
            (workflow_id, generation, digest, actor, idempotency_key, request_digest, event_id, recorded_at)
            VALUES (?, 3, ?, 'admin', 'target', 'request', 'activation-event', 1)
        """, (workflow, target))
        for ticket in (task, other):
            db.execute("UPDATE task_workflow_pins SET state = ? WHERE task_id = ?", (enrollment, ticket))
        db.execute(insert_receipt, receipt(other, transition))
        reject("cross-task link", "INSERT " + insert_migration, migration(transition))
        reject("stale receipt digest", insert_receipt, receipt(task, transition, digest=target))
        reject("stale receipt destination", insert_receipt, receipt(task, transition, state=initial))
        for case in ("stale intake revision", "unrelated source digest", "extra receipt", "enrollment grant"):
            db.execute("SAVEPOINT invalid_source")
            revision = 2 if case == "stale intake revision" else 1
            if case == "unrelated source digest":
                # Model a stale row written by v24. Reinstall the receipt
                # guards before exercising the migration guard.
                guards = db.execute("""
                    SELECT name, sql FROM sqlite_schema WHERE type = 'trigger'
                    AND tbl_name = 'workflow_transition_receipts'
                    AND name NOT IN ('workflow_transition_receipts_no_update',
                                     'workflow_transition_receipts_no_delete')
                """).fetchall()
                assert guards
                for name, _ in guards:
                    db.execute('DROP TRIGGER "' + name.replace('"', '""') + '"')
                db.execute(insert_receipt, receipt(task, transition, digest=target))
                for _, sql in guards:
                    db.execute(sql)
            else:
                db.execute(insert_receipt, receipt(task, transition, revision=revision))
            if case == "extra receipt":
                db.execute(insert_receipt, receipt(task, "urn:extra-transition"))
            if case == "enrollment grant":
                db.execute("""
                    INSERT INTO workflow_enrollment_grants
                    VALUES ('root-task', ?, ?, 1, '[]')
                """, (task, source))
            reject(case, "INSERT " + insert_migration, migration(transition))
            db.execute("ROLLBACK TO invalid_source")
            db.execute("RELEASE invalid_source")

        db.execute(insert_receipt, receipt(task, transition))
        reject("null link with an intake", "INSERT " + insert_migration, migration(None))
        reject("missing receipt", "INSERT " + insert_migration, migration("urn:missing"))
        reject("direct pin rebind",
               "UPDATE task_workflow_pins SET digest = ? WHERE task_id = ?", (target, task))
        db.execute("INSERT " + insert_migration, migration(transition))
        assert db.execute(
            "SELECT digest, migration_generation FROM task_workflow_pins WHERE task_id = ?", (task,)
        ).fetchone() == (target, 1)
        replace_receipt = insert_receipt.replace("INSERT INTO", "INSERT OR REPLACE INTO")
        reject("replace archived receipt by transition", replace_receipt,
               (*receipt(task, transition, digest=target)[:5], "different-key", 1))
        reject("replace archived receipt by operation key", replace_receipt,
               (*receipt(task, "urn:different-transition", digest=target)[:5], transition, 1))
        reject("replace existing migration", "INSERT OR REPLACE " + insert_migration, migration(transition))
        reject("change immutable source link",
               "UPDATE workflow_pin_migrations SET source_transition = NULL WHERE task_id = ?", (task,))
        # A second relabel must forward the previously linked transition.
        next_digest = "3" * 64
        db.execute("""
            INSERT INTO workflow_packages (digest, workflow_id, version, turtle)
            SELECT ?, workflow_id, '1.0.3+project.fixture', turtle
            FROM workflow_packages WHERE digest = ?
        """, (next_digest, target))
        db.execute("""
            INSERT INTO workflow_activations
            (workflow_id, generation, digest, actor, idempotency_key, request_digest, event_id, recorded_at)
            VALUES (?, 4, ?, 'admin', 'next-target', 'request', 'next-activation', 3)
        """, (workflow, next_digest))
        next_insert = insert_migration[:insert_migration.index("VALUES")] + """
            VALUES (?, 2, ?, ?, ?, ?, 1, 4, 'admin', 'next-migration', 'migrate-again', 'request', 4, ?)
        """
        args = (task, workflow, target, next_digest, enrollment)
        reject("discard the previous link", "INSERT " + next_insert, (*args, None))
        reject("replace the previous link", "INSERT " + next_insert, (*args, "urn:other"))
        db.execute("INSERT " + next_insert, (*args, transition))
        assert db.execute(
            "SELECT generation, source_transition FROM workflow_pin_migrations "
            "WHERE task_id = ? ORDER BY generation", (task,)
        ).fetchall() == [(1, transition), (2, transition)]
    finally:
        db.execute("ROLLBACK TO reviewed_storage")
        db.execute("RELEASE reviewed_storage")


def check_reviewed_migration_restart(default_config, preview_config):
    # Create the reviewed pin on opt-in, then replay after a default restart.
    with tempfile.TemporaryDirectory(prefix="tixology-reviewed-migration-") as state:
        checkpoint = Path(state) / "migration.json"
        for phase, config in (("write", preview_config), ("replay", default_config)):
            with running(config, state, enabled=True, crash_on_exit=(phase == "write")) as port:
                subprocess.run(
                    ["cargo", "test", "--locked", "--manifest-path", str(QA_ROOT / "Cargo.toml"),
                     "--features", "workflow-role-preview", "--test", "workflow_activation",
                     "--", "--ignored", "--exact",
                     "reviewed_migration_and_original_intake_replay_after_restart"],
                    env={**os.environ, "TIXOLOGY_TEST_URL": f"http://127.0.0.1:{port}",
                         "TIXOLOGY_MIGRATION_CHECKPOINT": str(checkpoint),
                         "TIXOLOGY_MIGRATION_PHASE": phase},
                    check=True,
                )
            if phase == "write":
                database, intake_before = load_intake_storage(state)
        _, intake_after = load_intake_storage(state, database)
        assert intake_after == intake_before
        saved = json.loads(checkpoint.read_text())
        receipt = json.loads(saved["migrated"])
        with closing(sqlite3.connect(database)) as db:
            source_evidence_digest, = db.execute(
                "SELECT evidence_digest FROM workflow_transition_receipts "
                "WHERE task_id = 'managed' AND transition = ? AND event_id = ? AND digest = ?",
                (receipt["source_transition"], receipt["source_event_id"], receipt["source_workflow_digest"]),
            ).fetchone()
            migration_links = db.execute(
                "SELECT generation, source_transition FROM workflow_pin_migrations "
                "WHERE task_id = 'managed' ORDER BY generation"
            ).fetchall()
            assert migration_links == [
                (1, None), (2, receipt["source_transition"]), (3, receipt["source_transition"])
            ]
            enrollments = db.execute(
                "SELECT task_id, evidence, evidence_digest FROM workflow_transition_receipts "
                "WHERE transition LIKE '%#enroll-transition' ORDER BY task_id"
            ).fetchall()
        assert [task for task, _, _ in enrollments] == ["direct", "managed", "relabel"]
        intake_events = {"direct": saved["direct_event"], "managed": receipt["source_event_id"],
                         "relabel": saved["relabel_event"]}
        for task, raw, digest in enrollments:
            expected = {
                "kind": "worktreeEnrollment",
                "source": "workflowBoundCredentialProvision",
                "issuer": saved["issuer"],
                "intake_event_id": intake_events[task],
            }
            if task == "managed":
                expected["workflow_pin_migration"] = {
                    "generation": 3,
                    "event_id": receipt["event_id"],
                    "source_event_id": receipt["source_event_id"],
                    "source_workflow_digest": receipt["source_workflow_digest"],
                    "source_evidence_digest": source_evidence_digest,
                }
            encoded = json.dumps(expected, sort_keys=True, separators=(",", ":"))
            assert raw == encoded
            assert digest == hashlib.sha256(
                b"tixology-workflow-enrollment-evidence-v1\0" + encoded.encode()
            ).hexdigest()


def load_intake_storage(state, database=None):
    rows = []
    databases = [database] if database is not None else Path(state).rglob("*.sqlite")
    for path in databases:
        # A clean workerd shutdown can remove WAL and SHM sidecars. Let SQLite
        # recreate coordination files while keeping the audit queries read-only.
        with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True)) as db:
            db.execute("PRAGMA query_only = ON")
            if db.execute(
                "SELECT 1 FROM sqlite_schema WHERE name = 'workflow_transition_receipts'"
            ).fetchone():
                rows.extend((path, row) for row in db.execute(
                    "SELECT * FROM workflow_transition_receipts "
                    "WHERE task_id = 'managed' AND transition LIKE '%#accept-suggestion-transition'"
                ))
    assert len(rows) == 1, rows
    return rows[0]


def assert_task_reaped(databases):
    # Read workerd's database directly so no client request can trigger cleanup.
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        for database in databases:
            try:
                with closing(sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True)) as db:
                    schema = db.execute(
                        "SELECT name FROM sqlite_schema WHERE name = 'task_leases'"
                    ).fetchone()
                    if schema and db.execute(
                        "SELECT id FROM nodes WHERE id = 'alarm-task'"
                    ).fetchone() and db.execute(
                        "SELECT count(*) FROM task_leases WHERE task_id = 'alarm-task'"
                    ).fetchone() == (0,):
                        return database
            except sqlite3.OperationalError as error:
                # The runtime may have shut down cleanly and removed the WAL/SHM.
                if error.sqlite_errorcode & 0xFF not in (sqlite3.SQLITE_CANTOPEN, sqlite3.SQLITE_BUSY):
                    raise
        time.sleep(0.05)
    raise AssertionError("workerd did not reap the lease in the background")


if __name__ == "__main__":
    main()
