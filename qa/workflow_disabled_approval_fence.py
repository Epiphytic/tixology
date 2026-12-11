"""Check the disabled approval fence on local SQLite and workerd.

Supply workflow-role-preview builds with working roles and the synthetic
qualification in workflow_lifecycle_first_event.QUALIFICATION. Set PYTHONPATH
to crates/native/scripts. Use the disposable fixture signer. The Worker
config must point to a prebuilt shim and omit the build command.
"""

import argparse
from contextlib import closing
from hashlib import sha256
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from time import monotonic
import tomllib
from urllib.parse import urlsplit

from rdf_revision_index import latest_schema_version, project_db, schema_version
from run import native, worker
from workflow_lifecycle_first_event import BUILD, PROJECT, request
from workflow_staged_working_roles import builder_to_independent_dispatch

TASK = "working-role-admission-candidate"
WORKFLOW = f"{PROJECT}/tasks/{TASK}/workflow"
READY = PROJECT + "/tasks/ready"
GATED = BUILD + "approve-technical-with-gate-transition"
GATED_STATE = BUILD + "approval-request-ready"
FENCE_ERROR = "working technical approval gate is disabled"
PROBE = "/_qa-disabled-approval-fence"
REVIEW = """INSERT INTO workflow_working_reviews
    (task_id, event_id, artifact_event_id, ontology_event_id, work_revision, role, actor,
     grant_id, authority_lineage, disposition, base, head, sha256, findings, recorded_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, '[]', 'approve', ?, ?, ?, ?, ?)"""
EVENT = """INSERT INTO workflow_working_role_events
    (task_id, sequence, digest, work_revision, transition, from_state, to_state, actor,
     grant_id, event_id, request_id, request_digest, lease_role, lease_generation,
     artifact_event_id, recorded_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"""
PIN_STATE = "SELECT state FROM task_workflow_pins WHERE task_id = ?"
TABLES = (
    "workflow_working_reviews", "workflow_working_role_events", "workflow_handoff_notifications",
    "workflow_working_lease_fences", "workflow_working_request_keys", "workflow_transition_receipts",
    "task_workflow_pins",
)


def worker_fixture(config, scratch):
    # Wrap the built shim only in the local test configuration. Workerd runs
    # the two fixed statements on the same Project object as the signed API.
    settings = config.read_text()
    parsed = tomllib.loads(settings)
    assert "build" not in parsed
    shim = config.parent / parsed["main"]
    assert shim.is_file()
    output = scratch / "probe.toml"
    output.write_text(settings.replace(f'main = "{parsed["main"]}"', 'main = "probe.mjs"'))
    assert tomllib.loads(output.read_text())["main"] == "probe.mjs"
    module = "./" + os.path.relpath(shim, scratch)
    bindings = [REVIEW, EVENT, PIN_STATE, PROBE, PROJECT.rsplit("/", 1)[1]]
    (scratch / "probe.mjs").write_text(
        f'import App, {{ Project as RustProject }} from {json.dumps(module)};\n'
        + f'const [review, event, pin, route, project] = {json.dumps(bindings)};\n'
        + """
export default class extends App {
    fetch(request) {
        const url = new URL(request.url);
        if (request.method === "POST" && url.hostname === "127.0.0.1" && url.pathname === route) {
            const projects = this.env.PROJECTS;
            return projects.get(projects.idFromName(project)).fetch(request);
        }
        return super.fetch(request);
    }
}

export class Project extends RustProject {
    constructor(ctx, env) {
        super(ctx, env);
        this.fixtureStorage = ctx.storage;
    }

    async fetch(request) {
        if (new URL(request.url).pathname !== route) return super.fetch(request);
        const { task, reviewArgs, eventArgs } = await request.json();
        const storage = this.fixtureStorage;
        const rollback = new Error("rollback fixture");
        let observation;
        try {
            storage.transactionSync(() => {
                storage.sql.exec(review, ...reviewArgs);
                try {
                    storage.sql.exec(event, ...eventArgs);
                } catch (error) {
                    observation = { error: error.message };
                    throw rollback;
                }
                observation = { projected: storage.sql.exec(pin, task).one().state };
                throw rollback;
            });
        } catch (error) {
            if (error !== rollback) throw error;
        }
        return Response.json(observation);
    }
}
"""
    )
    return output


def snapshot(state, version):
    with closing(sqlite3.connect(project_db(state))) as db:
        assert schema_version(db) == version
        assert db.execute("SELECT 1 FROM workflow_working_role_events WHERE transition = ?",
                          (GATED,)).fetchone() is None
        return {table: db.execute(f"SELECT * FROM {table} WHERE task_id = ? ORDER BY 1, 2",
                                  (TASK,)).fetchall() for table in TABLES}


def probe_args(state, body):
    with closing(sqlite3.connect(project_db(state))) as db:
        holder, recorded_at = db.execute("""
            SELECT holder, recorded_at FROM workflow_working_role_leases
            WHERE task_id = ? AND role = ? AND generation = ? AND event_id = ?
        """, (TASK, body["role"], body["lease_generation"], body["lease_event_id"])).fetchone()
    event_id = "qa-disabled-approval-gate"
    grant = body["review_grant_id"]
    role = body["role"]
    revision = body["expected_revision"]
    evidence = body["review"]
    artifact = evidence["artifact_event_id"]
    at = recorded_at + 1
    return (
        (TASK, event_id, artifact, evidence["ontology_event_id"], revision, role, holder, grant,
         evidence["base"], evidence["head"], evidence["sha256"], evidence["findings"], at),
        (TASK, body["expected_sequence"], body["workflow_digest"], revision, GATED,
         body["expected_state"], GATED_STATE, holder, grant, event_id, event_id,
         sha256(event_id.encode()).hexdigest(), role, body["lease_generation"], artifact, at),
    )


def probe_sqlite(state, _origin, body):
    review, event = probe_args(state, body)
    with closing(sqlite3.connect(project_db(state))) as db:
        db.execute("PRAGMA foreign_keys = ON")
        db.execute("BEGIN IMMEDIATE")
        try:
            db.execute(REVIEW, review)
            try:
                db.execute(EVENT, event)
            except sqlite3.IntegrityError as error:
                return {"error": str(error)}
            return {"projected": db.execute(PIN_STATE, (TASK,)).fetchone()[0]}
        finally:
            db.rollback()


def probe_workerd(state, origin, body):
    review, event = probe_args(state, body)
    address = urlsplit(origin)
    assert address.hostname == "127.0.0.1"
    with closing(HTTPConnection(address.hostname, address.port, timeout=10)) as conn:
        conn.request("POST", PROBE, json.dumps({"task": TASK, "reviewArgs": review, "eventArgs": event}),
                     {"Content-Type": "application/json"})
        response = conn.getresponse()
        payload = response.read()
        assert response.status == 200, payload
        return json.loads(payload)


def signed_snapshot(send):
    ready = send("GET", READY)
    assert ready == []
    return send("GET", WORKFLOW, actor=5), ready


def test_fence(send, probe, state, origin, version, route, body):
    before = signed_snapshot(send)
    assert before[0]["workflow"]["state"] == BUILD + "technical-in-review"
    assert [row["sequence"] for row in before[0]["receipts"]] == list(range(1, 10))
    assert (body["expected_revision"], body["expected_sequence"]) == (1, 10)
    stored = snapshot(state, version)
    send("POST", route, {**body, "transition": GATED, "idempotency_key": "signed-dormant-gate"},
         actor=5, status=409)
    observation = probe(state, origin, body)
    assert signed_snapshot(send) == before
    assert snapshot(state, version) == stored
    return observation


def approve(send, state, version, route, body):
    before = snapshot(state, version)
    receipt = send("POST", route, body, actor=5, raw=True)
    after = snapshot(state, version)
    for table in TABLES[:3]:
        assert len(after[table]) == len(before[table]) + 1, table
    event = json.loads(receipt)
    assert event["sequence"] == 10
    assert event["transition"] == BUILD + "approve-technical-transition"
    with closing(sqlite3.connect(project_db(state))) as db:
        for table in TABLES[:3]:
            assert db.execute(f"SELECT COUNT(*) FROM {table} WHERE task_id = ? AND event_id = ?",
                              (TASK, event["event_id"])).fetchone() == (1,), table
        assert db.execute("""
            SELECT retired_at, active_until FROM workflow_working_lease_fences
            WHERE task_id = ? AND role = ? AND generation = ?
        """, (TASK, body["role"], body["lease_generation"])).fetchone() == (event["recorded_at"],) * 2
    view, _ = signed_snapshot(send)
    assert view["workflow"]["state"] == BUILD + "ready-to-push"
    assert [row["sequence"] for row in view["receipts"]] == list(range(1, 11))
    assert send("POST", route, body, actor=5, raw=True) == receipt
    assert snapshot(state, version) == after
    return receipt


def fresh(open_host, probe, state, signer, version):
    with open_host(state) as origin:
        send = request(origin, signer)
        route, body = builder_to_independent_dispatch(send, reviews=True, pause_technical=True)
        observation = test_fence(send, probe, state, origin, version, route, body)
        approve(send, state, version, route, body)
    return observation


def upgrade(open_base, open_current, probe, state, signer, *, completed, base_version, current_version):
    with open_base(state) as origin:
        send = request(origin, signer)
        route, body = builder_to_independent_dispatch(send, reviews=True, pause_technical=True)
        receipt = approve(send, state, base_version, route, body) if completed else None
        signed_before = signed_snapshot(send)
        stored = snapshot(state, base_version)
    with open_current(state) as origin:
        send = request(origin, signer)
        assert signed_snapshot(send) == signed_before
        assert snapshot(state, current_version) == stored
        if completed:
            assert send("POST", route, body, actor=5, raw=True) == receipt
            assert signed_snapshot(send) == signed_before
            assert snapshot(state, current_version) == stored
            return "unchanged receipt and rows"
        observation = test_fence(send, probe, state, origin, current_version, route, body)
        approve(send, state, current_version, route, body)
        return observation


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("native-bin", "worker-config", "signer"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--predecessor-native-bin", type=Path)
    parser.add_argument("--predecessor-worker-config", type=Path)
    parser.add_argument("--schema", type=int, choices=range(73, latest_schema_version() + 1), default=74)
    args = parser.parse_args()
    if bool(args.predecessor_native_bin) != bool(args.predecessor_worker_config):
        parser.error("supply both predecessor builds")
    if args.predecessor_native_bin and args.schema == 73:
        parser.error("upgrade requires schema 74 or later builds")
    observations = {}
    with TemporaryDirectory(prefix="disabled-approval-fence-") as temp:
        root = Path(temp)
        os.environ.update(CLOUDFLARE_CF_FETCH_ENABLED="false",
                          CLOUDFLARE_DEV_REGISTRY_PATH=str(root / "registry"),
                          WRANGLER_LOG_PATH=str(root / "wrangler.log"),
                          npm_config_offline="true")
        current = root / "current"
        current.mkdir()
        current_worker = worker_fixture(args.worker_config.resolve(), current)
        hosts = (
            ("sqlite", native, "executable", args.native_bin.resolve(), args.predecessor_native_bin,
             probe_sqlite),
            ("workerd", worker, "config", current_worker, args.predecessor_worker_config, probe_workerd),
        )
        for label, host, key, binary, predecessor, probe in hosts:
            start = monotonic()

            def open_current(state):
                return host(state, **{key: binary})

            name = f"{label} fresh {args.schema}"
            observations[name] = fresh(open_current, probe, root / label, args.signer, args.schema)
            print(f"{name}: signed refusal, rollback, default approval and replay passed; "
                  f"storage {observations[name]} ({monotonic() - start:.2f}s)", flush=True)
            if predecessor:
                def open_base(state):
                    return host(state, **{key: predecessor.resolve()})

                base_version = args.schema - 1
                name = f"{label} persisted {base_version} -> {args.schema}"
                start = monotonic()
                observations[name] = upgrade(open_base, open_current, probe, root / f"{label}-held",
                                             args.signer, completed=False, base_version=base_version, current_version=args.schema)
                replay = upgrade(open_base, open_current, probe, root / f"{label}-approved",
                                 args.signer, completed=True, base_version=base_version, current_version=args.schema)
                print(f"{name}: storage {observations[name]}; {replay} "
                      f"({monotonic() - start:.2f}s)", flush=True)
    failures = {name: result for name, result in observations.items()
                if FENCE_ERROR not in result.get("error", "")}
    assert not failures, f"disabled approval storage fence failed: {failures}"


if __name__ == "__main__":
    main()
