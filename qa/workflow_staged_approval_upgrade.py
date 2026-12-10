"""Check staged approval storage on fresh and upgraded local hosts.

Build preview hosts at schema 68 and 69. Set the qualification build values
from workflow_lifecycle_first_event and enable working roles. Set PYTHONPATH
to crates/native/scripts. Use the disposable fixture signer.
"""

import argparse
from contextlib import closing
import http.client
import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from time import sleep, time
from urllib.parse import urlsplit

from rdf_revision_index import project_db, schema_version
from run import native, worker
from signing import authorize
from test_staged_approval_schema import APPROVALS, approval_keys, snapshot
from workflow_hold_preview import DELEGATOR
from workflow_staged_closeout import prepare_closeout
from workflow_staged_integration import (
    BUILD, PROJECT, approve_and_claim, check_schema, designate, prepare,
    reject_merge_notification, request,
)

BASE = 68
CANDIDATE = 69
DELETE_GUARD = "workflow_working_integration_authorization_no_delete"


def evidence(state):
    with closing(sqlite3.connect(project_db(state))) as db:
        rows = snapshot(db)
        (grant_id, lineage) = db.execute(f"SELECT grant_id, authority_lineage FROM {APPROVALS}").fetchone()
        assert [item["id"] for item in json.loads(lineage)] == [grant_id, "root-task"]
        return rows + (
            db.execute("SELECT * FROM workflow_working_request_keys ORDER BY event_id").fetchall(),
            db.execute("SELECT * FROM workflow_handoff_notifications ORDER BY sequence").fetchall(),
        )


def check_candidate(state):
    check_schema(state, CANDIDATE)
    with closing(sqlite3.connect(project_db(state))) as db:
        assert ("task_id", "artifact_event_id") in approval_keys(db)
        assert ("task_id",) not in approval_keys(db)


def fail_migration(host, candidate, state, signer, workflow, stored):
    # Put the same trigger name on an unrelated table. This makes the actual
    # migration fail when it restores the guards after copying the approval.
    with closing(sqlite3.connect(project_db(state))) as db, db:
        guard = db.execute("SELECT sql FROM sqlite_schema WHERE name = ?", (DELETE_GUARD,)).fetchone()[0]
        db.execute("BEGIN IMMEDIATE")
        db.execute(f"DROP TRIGGER {DELETE_GUARD}")
        db.execute("CREATE TABLE fixture_trigger_owner (value TEXT)")
        db.execute(guard.replace(f"ON {APPROVALS}", "ON fixture_trigger_owner"))
        schema = db.execute("SELECT type, name, sql FROM sqlite_schema ORDER BY name").fetchall()

    try:
        with host(state, **candidate) as origin:
            headers = {"Authorization": authorize(signer, origin, "GET", workflow, None)}
            location = urlsplit(origin)
            with closing(http.client.HTTPConnection(location.hostname, location.port, timeout=10)) as conn:
                conn.request("GET", workflow, headers=headers)
                response = conn.getresponse()
                payload = response.read()
                assert response.status == 500, (response.status, payload)
        with closing(sqlite3.connect(project_db(state))) as db:
            assert schema_version(db) == BASE
            assert db.execute("SELECT type, name, sql FROM sqlite_schema ORDER BY name").fetchall() == schema
        assert evidence(state) == stored
    finally:
        with closing(sqlite3.connect(project_db(state))) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DROP TABLE fixture_trigger_owner")
            db.execute(guard)


def replay(send, integration):
    for operation in ("approval", "claim"):
        route, body, actor, original = integration[operation]
        assert send("POST", route, body, actor=actor, raw=True) == original


def in_progress(host, candidate, predecessor, state, signer):
    with host(state, **predecessor, crash_on_exit=True) as origin:
        send = request(origin, signer)
        case = prepare(send)
        _, workflow, *_ = case
        integration = approve_and_claim(send, case, state)
        before = send("GET", workflow)
        assert before["workflow"]["state"] == BUILD + "integrating"
    check_schema(state, BASE)
    stored = evidence(state)
    with host(state, **candidate, crash_on_exit=True) as origin:
        send = request(origin, signer)
        assert send("GET", workflow) == before
        check_candidate(state)
        replay(send, integration)
        assert evidence(state) == stored

        route, merge = integration["merge_route"], integration["merge"]
        sleep(max(0, integration["approval_at"] // 1_000_000 + 1 - time() + 0.02))
        merge["proof"]["reported_merged_at"] = int(time())
        with reject_merge_notification(state):
            send("POST", route, merge, actor=8, status=500)
            assert send("GET", workflow) == before
            assert evidence(state) == stored

    with host(state, **candidate) as origin:
        send = request(origin, signer)
        assert send("GET", workflow) == before
        assert evidence(state) == stored
        replay(send, integration)
        send("POST", route, merge, actor=8)
        assert send("GET", workflow)["workflow"]["state"] == BUILD + "closeout-ready"
    print(f"{host.__name__}: 68 -> 69 integrating approval and claim replay; failed merge rolled back; retry succeeded",
          flush=True)


def terminal(host, candidate, source, state, signer, *, source_schema):
    with host(state, **source, crash_on_exit=True) as origin:
        send = request(origin, signer)
        task, workflow, closeout, _, integration, dependent, _ = prepare_closeout(send, state, red=False)
        merge_raw = send("POST", integration["merge_route"], integration["merge"], actor=8, raw=True)
        designate(send, task, "integrator", DELEGATOR, closeout["grant_id"])
        route = workflow + "/attempts/1/closeout"
        closeout_raw = send("POST", route, closeout, actor=9, raw=True)
        done = send("GET", workflow)
        assert done["workflow"]["state"] == BUILD + "done"
    check_schema(state, source_schema)
    stored = evidence(state)
    if source_schema == BASE:
        fail_migration(host, candidate, state, signer, workflow, stored)
        print(f"{host.__name__}: failed schema 69 migration preserved schema 68 and all evidence", flush=True)

    with host(state, **candidate) as origin:
        send = request(origin, signer)
        assert send("GET", workflow) == done
        check_candidate(state)
        replay(send, integration)
        assert send("POST", integration["merge_route"], integration["merge"], actor=8, raw=True) == merge_raw
        assert send("POST", route, closeout, actor=9, raw=True) == closeout_raw
        assert dependent in {row["id"] for row in send("GET", PROJECT + "/tasks/ready")}
        assert evidence(state) == stored
    print(f"{host.__name__}: {source_schema} -> 69 terminal approval, claim, merge and closeout replay; grant lineage retained",
          flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for host in ("native-bin", "worker-config"):
        parser.add_argument("--" + host, type=Path)
        parser.add_argument("--predecessor-" + host, type=Path)
    parser.add_argument("--signer", required=True, type=Path)
    args = parser.parse_args()
    pairs = ((native, "executable", args.native_bin, args.predecessor_native_bin),
             (worker, "config", args.worker_config, args.predecessor_worker_config))
    if not any(candidate for _, _, candidate, _ in pairs):
        parser.error("supply at least one host pair")
    for _, _, candidate, base in pairs:
        if bool(candidate) != bool(base):
            parser.error("supply both the candidate and the predecessor for each host")
    with TemporaryDirectory(prefix="staged-approval-upgrade-") as scratch:
        root = Path(scratch)
        os.environ.update(CLOUDFLARE_CF_FETCH_ENABLED="false",
                          CLOUDFLARE_DEV_REGISTRY_PATH=str(root / "registry"),
                          WRANGLER_LOG_PATH=str(root / "wrangler.log"))
        for host, key, candidate_path, base_path in pairs:
            if candidate_path:
                candidate, base = {key: candidate_path}, {key: base_path}
                terminal(host, candidate, base, root / f"{host.__name__}-terminal", args.signer,
                         source_schema=BASE)
                in_progress(host, candidate, base, root / f"{host.__name__}-integrating", args.signer)
                terminal(host, candidate, candidate, root / f"{host.__name__}-fresh", args.signer,
                         source_schema=CANDIDATE)


if __name__ == "__main__":
    main()
