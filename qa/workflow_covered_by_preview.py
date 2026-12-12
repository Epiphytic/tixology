"""Check signed task coverage decisions on disposable project hosts."""

import argparse
from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
import http.client
import json
import os
import socket
import sqlite3
import struct
from pathlib import Path
from threading import Barrier
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

from run import native, worker
from signing import OPERATOR, authorize
from workflow_build_dispatch_preview import actor_race
from workflow_builder_direct_wake_preview import scope_target
from workflow_builder_ready_preview import from_ready, ready
from workflow_hold_preview import DELEGATOR
from workflow_integration_preview import TARGET
from workflow_phase_coverage_preview import PHASE, prepare_reviewed_child_closeout
from workflow_phase_child_preview import phase
from workflow_rework_profile import BRANCH, ISSUER, ONTOLOGY, PROJECT, bootstrap, enroll_initial_attempt, signed
from workflow_role_preview import (
    CURRENT_PREVIEW_SCHEMA, PHASE_CHILD_PREVIEW_DIGEST, check_schema_version,
)
from workflow_squash_integration_preview import squash_fixture

DIGEST = PHASE_CHILD_PREVIEW_DIGEST
REQUIREMENTS = ["audit", "queue"]
GRANT = "coverage-covered"
REVIEWER = 9


def enroll(send, task, requirements):
    send("POST", PROJECT + "/nodes", {
        "id": task, "path": BRANCH + task + "/", "title": task,
        "document": {"coverage_requirements": requirements},
    }, expect=201)
    route = PROJECT + "/tasks/" + task
    send("POST", route + "/accept", {
        "workflow_digest": DIGEST, "enrollment_issuer": ISSUER,
        "integration_target": TARGET, "owning_phase_id": PHASE,
    })
    path, revision, grant, _ = enroll_initial_attempt(send, task, digest=DIGEST)
    return route, path, revision, grant


def decision(covering, covered_revision, covering_revision, key, requirements, *,
             action="approve", previous=None, grant=GRANT):
    return {
        "grant_id": grant, "covering_task_id": covering,
        "covered_revision": covered_revision, "covering_revision": covering_revision,
        "requirements": requirements, "decision": action,
        "previous_event_id": previous, "idempotency_key": key,
    }


def ready_tasks(send):
    return {row["task_id"]: row for row in ready(send, limit=64)["tasks"]}


def race(operations):
    barrier = Barrier(len(operations))

    def contender(operation):
        barrier.wait(timeout=5)
        return operation()

    with ThreadPoolExecutor(max_workers=len(operations)) as pool:
        return list(pool.map(contender, operations))


def advance_persisted_revision(state, task):
    # A managed pin rejects ordinary claims. Seed a changed, persisted revision
    # under a stopped disposable host to test recovery from stale coverage.
    root = Path(state)
    for database in sorted(set(root.rglob("*.sqlite")) | set(root.rglob("*.sqlite3"))):
        with closing(sqlite3.connect(database.as_uri() + "?mode=rw", uri=True)) as db, db:
            if not db.execute("SELECT 1 FROM sqlite_schema WHERE name = 'task_work_state'").fetchone():
                continue
            prior = db.execute("SELECT effective_revision FROM task_work_state WHERE task_id = ?", (task,)).fetchone()
            if prior is None:
                continue
            revision = prior[0] + 1
            db.execute("PRAGMA foreign_keys = ON")
            db.execute(
                "INSERT INTO task_work_revisions(task_id, revision, author, recorded_at, content) "
                "SELECT task_id, ?, author, recorded_at + 1, json_set(content, '$.title', 'Changed covering tix') "
                "FROM task_work_revisions WHERE task_id = ? AND revision = ?",
                (revision, task, prior[0]),
            )
            db.execute("UPDATE task_work_state SET effective_revision = ? WHERE task_id = ?", (revision, task))
            db.execute("UPDATE nodes SET version = version + 1, title = 'Changed covering tix' WHERE id = ?", (task,))
            return revision
    raise AssertionError("Could not find the disposable covering tix")


@contextmanager
def completion_watch(origin, signer, *, project=PROJECT, branch=BRANCH):
    route = project + "/watch?branch=" + branch + "&status=completed"
    destination = urlsplit(origin)
    authorization = authorize(signer, origin, "GET", route, None)
    key = b64encode(os.urandom(16)).decode("ascii")
    with socket.create_connection((destination.hostname, destination.port), timeout=5) as connection:
        connection.sendall((
            f"GET {route} HTTP/1.1\r\nHost: {destination.netloc}\r\n"
            f"Authorization: {authorization}\r\nConnection: Upgrade\r\n"
            "Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
            f"Sec-WebSocket-Key: {key}\r\n\r\n"
        ).encode("ascii"))
        with connection.makefile("rb") as stream:
            status = stream.readline()
            assert status.split()[1:2] == [b"101"], status
            for line in stream:
                if line == b"\r\n":
                    break
            else:
                raise AssertionError("Incomplete WebSocket upgrade response")

            def next_completion():
                opcode, length = stream.read(2)
                assert opcode == 0x81 and length < 128
                if length == 126:
                    length, = struct.unpack("!H", stream.read(2))
                assert length < 65536
                return json.loads(stream.read(length))

            yield next_completion


def discard_closeout_response(origin, signer, route, body):
    payload = json.dumps(body, separators=(",", ":")).encode()
    headers = {
        "Authorization": authorize(signer, origin, "POST", route, payload, f"{8:064x}"),
        "Content-Type": "application/json",
    }
    destination = urlsplit(origin)
    with closing(http.client.HTTPConnection(destination.hostname, destination.port, timeout=10)) as connection:
        connection.request("POST", route, payload, headers)
        # Confirm that the host committed. The retried client receives no receipt.
        with connection.getresponse() as response:
            assert response.status == 200, (response.status, response.read())


def prepare_covered(send, requirements):
    bootstrap(send, digest=PHASE_CHILD_PREVIEW_DIGEST, phase=False)
    phase(send, PHASE, BRANCH)
    return enroll(send, "covered", requirements)


def exercise(host, options, signer, requirements, *, previous_options=None, previous_schema=None):
    with TemporaryDirectory(prefix="workflow-covered-by-") as state:
        restored = None
        if previous_options is not None:
            with host(state, crash_on_exit=True, **previous_options) as origin:
                def send_previous(*args, **kwargs):
                    return signed(origin, signer, *args, **kwargs)

                restored = prepare_covered(send_previous, requirements)
                covered, covered_workflow, revision, _ = restored
                assert send_previous("GET", covered_workflow)["work_revision"] == revision
                send_previous("GET", covered + "/coverage", expect=404)
            check_schema_version(state, previous_schema)

        with host(state, crash_on_exit=True, **options) as origin:
            def send(*args, **kwargs):
                return signed(origin, signer, *args, **kwargs)

            if restored is None:
                restored = prepare_covered(send, requirements)
            covered, covered_workflow, revision, builder_grant = restored
            assert send("GET", covered_workflow)["work_revision"] == revision
            assert ready_tasks(send)["covered"]["enrollment_grant_id"] == builder_grant
            unrelated, _, unrelated_revision, unrelated_grant = enroll(send, "unrelated", requirements)
            raced, raced_workflow, raced_revision, _ = enroll(send, "race-covered", requirements)
            stale, _, stale_revision, stale_grant = enroll(send, "stale-covered", requirements)
            _, _, stale_covering_revision, _ = enroll(send, "stale-covering", requirements)
            covering = PROJECT + "/tasks/covering"
            endpoint = covered + "/coverage"
            edge = send("POST", PROJECT + "/edges", {
                "from_id": "covered", "to_id": "unrelated", "kind": "covered_by",
            }, expect=400)
            assert "unknown variant" in edge["error"], edge
            assert send("GET", covered + "/status")["status"] == "open"
            initial = send("GET", endpoint)
            assert initial["decisions"] == [] and initial["status"] == "open"
            send("GET", endpoint, actor=10, expect=404)
            send("POST", PROJECT + "/grants", {
                "id": "coverage-phase-reader", "parent_id": "root-task", "recipient": DELEGATOR,
                "branch": BRANCH, "actions": ["read"], "delegable": False,
            }, expect=201)
            for task, route in (
                ("covered", covered), ("unrelated", unrelated), ("race-covered", raced), ("stale-covered", stale),
            ):
                grant = "coverage-" + task
                send("POST", PROJECT + "/grants", {
                    "id": grant, "parent_id": "root-task", "recipient": DELEGATOR,
                    "branch": BRANCH + task + "/", "actions": ["read", "approve"], "delegable": False,
                }, expect=201)
                send("POST", route + "/coverage-authority", {"grant_id": grant}, expect=(200, 201))

            overlapping_grant = "coverage-overlapping-reviewer"
            send("POST", PROJECT + "/grants", {
                "id": overlapping_grant, "parent_id": "root-task", "recipient": ONTOLOGY,
                "branch": BRANCH + "covered/", "actions": ["read", "approve"], "delegable": False,
            }, expect=201)
            send("POST", covered + "/coverage-authority", {"grant_id": overlapping_grant}, expect=(200, 201))

            send("POST", PROJECT + "/nodes", {
                "id": "hidden", "path": "/task/private/hidden/", "title": "Hidden",
            }, expect=201)
            send("POST", PROJECT + "/nodes", {
                "id": "dependent", "path": "/task/dependent/", "title": "Dependent",
            }, expect=201)
            send("POST", PROJECT + "/edges", {
                "from_id": "dependent", "to_id": "covered", "kind": "depends_on",
            }, expect=201)
            ordinary_ready = PROJECT + "/tasks/ready"
            assert "dependent" not in {row["id"] for row in send("GET", ordinary_ready)}

            reverse = decision("covered", unrelated_revision, revision, "reverse", requirements, grant="coverage-unrelated")
            reverse_approval = send("POST", unrelated + "/coverage", reverse, actor=REVIEWER)
            cycle = decision("unrelated", revision, unrelated_revision, "cycle", requirements)
            send("POST", endpoint, cycle, actor=REVIEWER, expect=409)
            send("POST", unrelated + "/coverage", {
                **reverse, "decision": "reopen", "previous_event_id": reverse_approval["event_id"],
                "idempotency_key": "reopen-reverse",
            }, actor=REVIEWER)

            artifact, objects = squash_fixture(Path(state) / "proof")
            closeout_route, closeout_request = prepare_reviewed_child_closeout(
                send, "covering", artifact, objects,
            )
            covering_revision = closeout_request["expected_revision"]
            covered_row = ready_tasks(send)["covered"]
            unrelated_wake = send("GET", scope_target(unrelated_grant), actor=3)
            baseline_wake = send("GET", scope_target(builder_grant), actor=3)
            request = decision("covering", revision, covering_revision, "approve", requirements)
            send("POST", endpoint, request, actor=10, expect=404)
            send("POST", endpoint, request, actor=4, expect=403)
            send("POST", endpoint, {**request, "grant_id": overlapping_grant}, actor=4, expect=403)
            hidden = send("POST", endpoint, {**request, "covering_task_id": "hidden"},
                          actor=REVIEWER, expect=404)
            absent = send("POST", endpoint, {**request, "covering_task_id": "absent"},
                          actor=REVIEWER, expect=404)
            assert hidden == absent
            send("POST", endpoint, {**request, "covered_revision": revision + 1}, actor=REVIEWER, expect=409)
            send("POST", endpoint, {**request, "requirements": requirements[:-1]},
                 actor=REVIEWER, expect=(400, 409))
            send("POST", endpoint, {**request, "requirements": [f"extra-{i:02d}" for i in range(65)]},
                 actor=REVIEWER, expect=400)

            rejected = send("POST", endpoint, {**request, "decision": "reject",
                                               "idempotency_key": "reject"}, actor=REVIEWER)
            assert "covered" in ready_tasks(send)
            reopened = send("POST", endpoint, {
                **request, "decision": "reopen", "previous_event_id": rejected["event_id"],
                "idempotency_key": "reopen",
            }, actor=REVIEWER)
            assert "covered" in ready_tasks(send)
            previous = reopened["event_id"]
            key, approval = actor_race(lambda key: send(
                "POST", endpoint, {**request, "previous_event_id": previous, "idempotency_key": key},
                actor=REVIEWER, expect=(200, 409),
            ))
            approval_request = {**request, "previous_event_id": previous, "idempotency_key": key}
            assert "covered" not in ready_tasks(send)
            assert "unrelated" in ready_tasks(send)
            covered_wake = send("GET", scope_target(builder_grant), actor=3)
            assert covered_wake != baseline_wake
            assert send("GET", scope_target(unrelated_grant), actor=3) == unrelated_wake
            send("POST", covered_workflow + "/leases", from_ready(covered_row, "blocked"),
                 actor=3, expect=409)
            assert send("GET", covered + "/status")["status"] == "open"
            pending = send("GET", endpoint, actor=REVIEWER)
            assert pending["settlement"] is None and pending["status"] == "active"

            stale_endpoint = stale + "/coverage"
            stale_request = decision("stale-covering", stale_revision, stale_covering_revision, "stale", requirements,
                                     grant="coverage-stale-covered")
            stale_receipt = send("POST", stale_endpoint, stale_request, actor=REVIEWER)
            assert "stale-covered" not in ready_tasks(send)
            stale_wake = send("GET", scope_target(stale_grant), actor=3)

            # Decision and fresh builder claim share the same serialized eligibility.
            race_row = ready_tasks(send)["race-covered"]
            result = race([
                lambda: send("POST", raced + "/coverage",
                             decision("unrelated", raced_revision,
                                      unrelated_revision, "race", requirements, grant="coverage-race-covered"),
                             actor=REVIEWER, expect=(200, 409)),
                lambda: send("POST", raced_workflow + "/leases", from_ready(race_row, "race"),
                             actor=3, expect=(200, 409)),
            ])
            assert sum("event_id" in response for response in result) == 1, result

        new_revision = advance_persisted_revision(state, "stale-covering")
        closeout_endpoint = closeout_route + "/closeout"
        with host(state, crash_on_exit=True, **options) as origin:
            assert send("GET", covered + "/status")["status"] == "open"
            assert "covered" not in ready_tasks(send)
            assert send("POST", endpoint, approval_request, actor=REVIEWER) == approval
            assert "stale-covered" in ready_tasks(send)
            assert send("GET", scope_target(stale_grant), actor=3) != stale_wake
            stale_status = send("GET", stale_endpoint, actor=REVIEWER)
            assert stale_status["settlement"] is None and stale_status["status"] == "stale"
            reopened = {
                **stale_request, "decision": "reopen", "previous_event_id": stale_receipt["event_id"],
                "idempotency_key": "reopen-stale",
            }
            send("POST", stale_endpoint, reopened, actor=REVIEWER, expect=409)
            send("POST", stale_endpoint, {**reopened, "covering_revision": new_revision}, actor=REVIEWER)
            with completion_watch(origin, signer) as next_completion:
                discard_closeout_response(origin, signer, closeout_endpoint, closeout_request)
                events = [next_completion(), next_completion()]
                assert {event["id"] for event in events} == {"covered", "covering"}
                assert all(event["status"] == "completed" for event in events)

        with host(state, crash_on_exit=True, **options) as origin:
            closeout = send("POST", closeout_endpoint, closeout_request, actor=8)
            assert send("GET", covering + "/status")["status"] == "completed"
            assert send("GET", covered + "/status")["status"] == "completed"
            assert send("GET", unrelated + "/status")["status"] == "open"
            assert "dependent" in {row["id"] for row in send("GET", ordinary_ready)}
            state_after = send("GET", endpoint, actor=REVIEWER)
            assert len(state_after["decisions"]) == 3
            assert state_after["next"] is None and state_after["status"] == "settled"
            suffix = send("GET", endpoint + "?after=" + state_after["decisions"][0]["event_id"], actor=REVIEWER)
            assert suffix["decisions"] == state_after["decisions"][1:]
            settlement = state_after["settlement"]
            assert settlement["decision_event_id"] == approval["event_id"]
            assert settlement["covering_closeout_event_id"] == closeout["event_id"]
            assert closeout["to_state"].endswith("#done")

            assert send("POST", closeout_endpoint, closeout_request, actor=8) == closeout
            assert send("POST", endpoint, approval_request, actor=REVIEWER) == approval
            assert send("GET", endpoint, actor=REVIEWER) == state_after
            assert send("GET", covered + "/status")["status"] == "completed"
            assert "covered" not in ready_tasks(send) and "unrelated" in ready_tasks(send)

            send("POST", PROJECT + "/grants/coverage-phase-reader/revoke")
            send("GET", endpoint, actor=REVIEWER, expect=404)
            send("POST", endpoint, approval_request, actor=REVIEWER, expect=404)
            assert send("GET", endpoint) == state_after
        check_schema_version(state, CURRENT_PREVIEW_SCHEMA)


def check_disabled(host, options, signer):
    with TemporaryDirectory(prefix="workflow-covered-by-disabled-") as state:
        with host(state, **options) as origin:
            signed(origin, signer, "POST", PROJECT + "/bootstrap", {"recipient": OPERATOR}, expect=201)
            signed(origin, signer, "POST", PROJECT + "/nodes", {
                "id": "covered", "path": BRANCH + "covered/", "title": "Covered",
                "document": {"coverage_requirements": REQUIREMENTS},
            }, expect=201)
            route = PROJECT + "/tasks/covered/coverage"
            signed(origin, signer, "GET", route, expect=404)
            signed(origin, signer, "POST", route, {}, expect=404)
            signed(origin, signer, "POST", route + "-authority", {}, expect=404)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", choices=("native", "worker"))
    parser.add_argument("signer", type=Path)
    parser.add_argument("host_config", type=Path)
    parser.add_argument("--disabled", action="store_true")
    parser.add_argument("--manifest-size", type=int, default=2, metavar="2..64")
    parser.add_argument("--previous-config", type=Path)
    parser.add_argument("--previous-schema", type=int)
    args = parser.parse_args()
    config = args.host_config.resolve()
    host, options = {
        "native": (native, {"executable": config}),
        "worker": (worker, {"config": config}),
    }[args.host]
    signer = args.signer.resolve()
    if bool(args.previous_config) != (args.previous_schema is not None) or (args.disabled and args.previous_config):
        parser.error("--previous-config and --previous-schema require each other and preview mode")
    if not 2 <= args.manifest_size <= 64:
        parser.error("--manifest-size requires 2 to 64")
    if args.disabled:
        check_disabled(host, options, signer)
    else:
        previous = None
        if args.previous_config:
            (option,) = options
            previous = {option: args.previous_config.resolve()}
        exercise(host, options, signer, [f"requirement-{i:02d}" for i in range(args.manifest_size)],
                 previous_options=previous, previous_schema=args.previous_schema)
    scenario = "default-off coverage routes" if args.disabled else "signed coverage workflow"
    if args.previous_schema is not None:
        scenario += f" restored from schema {args.previous_schema}"
    print(f"{args.host}: {scenario} passed")
