"""Check atomic notification writes and exact replay on disposable local hosts."""

import argparse
from contextlib import closing, contextmanager
from functools import partial
from http.client import HTTPConnection
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from time import monotonic
from urllib.parse import urlsplit

from run import native, worker
from signing import authorize
from workflow_build_dispatch_preview import (
    artifact, claim_body, commit_body, create_task, dispatch_body, inherited_rework, start_body,
)
from workflow_changed_head_preview import exercise as changed_head
from workflow_closeout_preview import prepare_closeout
from workflow_phase_child_preview import exercise as phase_child, node, phase
from workflow_integration_preview import TARGET
from workflow_rework_profile import BRANCH, BUILD, ISSUER, PROJECT, bootstrap, enroll_initial_attempt, signed
from workflow_role_preview import (
    BUILD_DISPATCH_PREVIEW_DIGEST, CHANGED_HEAD_PREVIEW_DIGEST, CLOSEOUT_PREVIEW_DIGEST,
    PHASE_CHILD_PREVIEW_DIGEST, SINGLE_PARENT_INTEGRATION_PREVIEW_DIGEST, check_schema_version,
)
from workflow_squash_integration_preview import exercise as single_parent, squash_fixture

FAMILIES = (
    BUILD_DISPATCH_PREVIEW_DIGEST, SINGLE_PARENT_INTEGRATION_PREVIEW_DIGEST,
    CLOSEOUT_PREVIEW_DIGEST, CHANGED_HEAD_PREVIEW_DIGEST, PHASE_CHILD_PREVIEW_DIGEST,
)
TASK = "atomic-handoff"
FAILURE = """
    CREATE TRIGGER fixture_notification_failure AFTER INSERT ON workflow_handoff_notifications
    BEGIN SELECT RAISE(ABORT, 'fixture: notification write failed'); END;
"""


@contextmanager
def project_db(state):
    files = set(Path(state).rglob("*.sqlite")) | set(Path(state).rglob("*.sqlite3"))
    for path in sorted(files):
        with closing(sqlite3.connect(f"{path.as_uri()}?mode=rw", uri=True)) as db:
            if db.execute("SELECT 1 FROM sqlite_schema WHERE name = 'workflow_attempts'").fetchone():
                with db:
                    yield db
                return
    raise AssertionError("Missing project SQLite database")


def snapshot(db):
    state = db.execute("SELECT state FROM task_workflow_pins WHERE task_id = ?", (TASK,)).fetchone()[0]
    counts = []
    for table in ("workflow_attempt_artifacts", "workflow_attempt_builder_evidence",
                  "workflow_attempt_receipts", "workflow_role_lease_claims"):
        counts.append(db.execute(f"SELECT count(*) FROM {table} WHERE task_id = ?", (TASK,)).fetchone()[0])
    notifications = db.execute(
        """SELECT event_id, actor, request_id, recorded_at, from_state, to_state, lease_generation
           FROM workflow_handoff_notifications WHERE task_id = ? ORDER BY sequence""",
        (TASK,),
    ).fetchall()
    return state, counts, notifications


def discard_receipt(origin, signer, route, body, actor):
    encoded = json.dumps(body, separators=(",", ":")).encode()
    headers = {
        "Content-Type": "application/json",
        "Authorization": authorize(signer, origin, "POST", route, encoded, f"{actor:064x}"),
    }
    destination = urlsplit(origin)
    with closing(HTTPConnection(destination.hostname, destination.port, timeout=10)) as conn:
        conn.request("POST", route, encoded, headers)
        with closing(conn.getresponse()) as response:
            assert response.status == 200, (route, response.status, response.read())
            # Close the connection before the caller reads the receipt.


def setup(send, digest):
    if digest == BUILD_DISPATCH_PREVIEW_DIGEST:
        bootstrap(send, digest=digest)
        return create_task(send, TASK, digest)
    bootstrap(send, digest=digest, phase=False)
    accept = {"workflow_digest": digest, "enrollment_issuer": ISSUER, "integration_target": TARGET}
    if digest == PHASE_CHILD_PREVIEW_DIGEST:
        phase(send, "release", BRANCH)
        accept["owning_phase_id"] = "release"
    send("POST", node(send, TASK) + "/accept", accept)
    return enroll_initial_attempt(send, TASK, digest=digest)


def check_family(host, signer, digest):
    with TemporaryDirectory(prefix="workflow-handoff-notification-") as state:
        with host(state) as origin:
            send = partial(signed, origin, signer)
            path, revision, grant, _ = setup(send, digest)
            lease = send("POST", path + "/leases",
                         claim_body(digest, revision, grant, 1, 0, "handoff-lease"), actor=3)
            route = path + "/attempts/1"
            send("POST", route + "/start", start_body(digest, revision, grant, lease, "handoff-start"), actor=3)
            body = commit_body(digest, revision, grant, lease, artifact(1), "handoff-commit")

        with project_db(state) as db:
            before = snapshot(db)
            assert before[:2] == (BUILD + "artifact-ready", [0, 0, 0, 1]), before
            db.execute(FAILURE)

        with host(state) as origin:
            send = partial(signed, origin, signer)
            send("POST", route + "/events", body, actor=3, expect=(409, 500))
            assert send("GET", path, actor=3)["build_execution"]["stage"] == "in_progress"

        with project_db(state) as db:
            assert snapshot(db) == before
            db.execute("DROP TRIGGER fixture_notification_failure")

        with host(state) as origin:
            discard_receipt(origin, signer, route + "/events", body, actor=3)

        with project_db(state) as db:
            committed = snapshot(db)
            assert committed[:2] == (BUILD + "artifact-committed", [1, 1, 1, 1]), committed
            assert committed[2][:-1] == before[2], committed
            event_id, actor, request_id, recorded_at, old, new, generation = committed[2][-1]
            assert (request_id, old, new, generation) == (
                body["idempotency_key"], BUILD + "artifact-ready", BUILD + "artifact-committed",
                lease["generation"],
            )
            assert db.execute(
                """SELECT event_id, actor, recorded_at FROM workflow_attempt_receipts
                   WHERE task_id = ?""", (TASK,),
            ).fetchone() == (event_id, actor, recorded_at)

        with host(state) as origin:
            send = partial(signed, origin, signer)
            replay = send("POST", route + "/events", body, actor=3)
            assert (replay["event_id"], replay["recorded_at"]) == (event_id, recorded_at)
            send("POST", route + "/events", {**body, "artifact": artifact(2)}, actor=3, expect=409)
            send("POST", path + "/leases",
                 claim_body(digest, revision, grant, 1, 1, "handoff-stale-lease"), actor=3, expect=409)

        with project_db(state) as db:
            assert snapshot(db) == committed


def check_upgrade(previous, current, signer):
    digest = BUILD_DISPATCH_PREVIEW_DIGEST
    with TemporaryDirectory(prefix="workflow-notification-upgrade-") as state:
        with previous(state) as origin:
            send = partial(signed, origin, signer)
            path, revision, grant, _ = setup(send, digest)
            lease = send("POST", path + "/leases",
                         claim_body(digest, revision, grant, 1, 0, "previous-lease"), actor=3)
            route = path + "/attempts/1"
            send("POST", route + "/start", start_body(digest, revision, grant, lease, "previous-start"), actor=3)
            patch = artifact(1)
            body = commit_body(digest, revision, grant, lease, patch, "previous-commit")
            receipt = send("POST", route + "/events", body, actor=3)
        check_schema_version(state, 52)

        with current(state) as origin:
            send = partial(signed, origin, signer)
            assert send("POST", route + "/events", body, actor=3) == receipt
            dispatch = dispatch_body(digest, revision, receipt, patch, "dispatch-after-upgrade")
            handed_off = send("POST", route + "/dispatch", dispatch, actor=2)
        check_schema_version(state, 53)
        with project_db(state) as db:
            pin, counts, notifications = snapshot(db)
            assert (pin, counts) == (BUILD + "ontology-ready", [1, 1, 1, 1])
            assert notifications == [(
                handed_off["event_id"], handed_off["actor"], dispatch["idempotency_key"],
                handed_off["recorded_at"], BUILD + "artifact-committed", BUILD + "ontology-ready", None,
            )]


def check_closeout_rollback(host, signer):
    digest = CLOSEOUT_PREVIEW_DIGEST
    dependent = "waiting-for-handoff"
    with TemporaryDirectory(prefix="workflow-closeout-notification-") as state:
        with host(state) as origin:
            send = partial(signed, origin, signer)
            bootstrap(send, digest=digest, phase=False)
            patch, proof = squash_fixture(Path(state) / "local-objects")
            route, _, _, _, body, _, _ = prepare_closeout(send, TASK, dependent, digest, patch, proof)

        with project_db(state) as db:
            before = snapshot(db)
            assert before[0] == BUILD + "closeout-ready"
            db.execute(FAILURE)

        with host(state) as origin:
            send = partial(signed, origin, signer)
            send("POST", route + "/closeout", body, actor=9, expect=(409, 500))
            assert send("GET", PROJECT + f"/tasks/{TASK}/status")["status"] == "open"
            assert dependent not in {node["id"] for node in send("GET", PROJECT + "/tasks/ready")}

        with project_db(state) as db:
            assert snapshot(db) == before
            assert db.execute("SELECT count(*) FROM workflow_attempt_closeout_receipts").fetchone() == (0,)
            db.execute("DROP TRIGGER fixture_notification_failure")

        with host(state) as origin:
            discard_receipt(origin, signer, route + "/closeout", body, actor=9)

        with host(state) as origin:
            send = partial(signed, origin, signer)
            receipt = send("POST", route + "/closeout", body, actor=9)
            assert send("GET", PROJECT + f"/tasks/{TASK}/status")["status"] == "completed"
            assert sum(node["id"] == dependent for node in send("GET", PROJECT + "/tasks/ready")) == 1

        with project_db(state) as db:
            final = snapshot(db)
            assert final[:2] == (BUILD + "done", before[1])
            assert final[2][:-1] == before[2]
            assert final[2][-1] == (
                receipt["event_id"], receipt["actor"], body["idempotency_key"], receipt["recorded_at"],
                BUILD + "closeout-ready", BUILD + "done", None,
            )


RECEIPT_TABLES = (
    "workflow_transition_receipts", "workflow_attempt_receipts", "workflow_attempt_dispatch_receipts",
    "workflow_attempt_review_receipts", "workflow_rework_enrollments",
    "workflow_attempt_integration_authorizations", "workflow_attempt_single_parent_integration_receipts",
    "workflow_attempt_changed_head_receipts", "workflow_changed_head_rework_enrollments",
    "workflow_attempt_closeout_receipts",
)


def check_lifecycle(host, signer, family, digest):
    cases = {
        7: (inherited_rework, [0, 1, 2, 3, 4]),
        8: (single_parent, [0, 1, 2, 3, 5, 6]),
        10: (changed_head, [0, 1, 2, 3, 5, 6, 7, 8, 9]),
        11: (phase_child, [0, 1, 2, 3, 5, 6, 9]),
    }
    if family == 9:
        check_closeout_rollback(host, signer)
        return
    run_case, expected_tables = cases[family]
    seen = set()

    @contextmanager
    def inspect_after_exit(state, **_):
        with host(state) as origin:
            yield origin
        with project_db(state) as db:
            expected = []
            for index, table in enumerate(RECEIPT_TABLES):
                where = " AND transition = ?" if index == 0 else ""
                rows = db.execute(
                    f"""SELECT task_id, digest, work_revision, actor, idempotency_key, event_id, recorded_at
                        FROM {table} WHERE digest = ?{where}""",
                    (digest, BUILD + "enroll-transition") if index == 0 else (digest,),
                ).fetchall()
                if rows:
                    seen.add(index)
                    expected.extend(rows)
            stored = db.execute(
                """SELECT task_id, workflow_digest, work_revision, actor, request_id, event_id, recorded_at
                   FROM workflow_handoff_notifications""",
            ).fetchall()
            assert sorted(stored) == sorted(expected)
            if 7 in seen:
                records = db.execute(
                    """SELECT n.lease_role, n.lease_generation, lease.role, lease.generation
                       FROM workflow_attempt_changed_head_receipts r
                       JOIN workflow_handoff_notifications n ON n.event_id = r.event_id
                       JOIN workflow_attempt_integration_claims lease
                         ON lease.authorization_event = r.authorization_event""",
                ).fetchall()
                assert records and all(row[:2] == row[2:] for row in records), records

    run_case(inspect_after_exit, {}, signer, digest)
    assert seen == set(expected_tables), seen


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", choices=("native", "worker"), required=True)
    parser.add_argument("--binary", type=Path)
    parser.add_argument("--config", type=Path)
    parser.add_argument("--previous-binary", type=Path)
    parser.add_argument("--previous-config", type=Path)
    parser.add_argument("--upgrade-only", action="store_true")
    parser.add_argument("--signer", type=Path, required=True)
    parser.add_argument("--family", type=int, choices=range(7, 12))
    args = parser.parse_args()
    host = (partial(native, executable=args.binary, workflow_role_preview=True, crash_on_exit=True)
            if args.host == "native" else
            partial(worker, config=args.config, workflow_role_preview=True, crash_on_exit=True))
    previous = None
    if args.host == "native" and args.previous_binary:
        previous = partial(native, executable=args.previous_binary, crash_on_exit=True)
    if args.host == "worker" and args.previous_config:
        previous = partial(worker, config=args.previous_config, crash_on_exit=True)
    if args.upgrade_only and not previous:
        parser.error("--upgrade-only requires the previous binary or config for the selected host")
    if previous:
        check_upgrade(previous, host, args.signer)
        print(f"{args.host}: schema 52 to 53 preserved the old receipt and journaled the next handoff", flush=True)
    if args.upgrade_only:
        return
    for family in ([args.family] if args.family else range(7, 12)):
        started = monotonic()
        digest = FAMILIES[family - 7]
        check_family(host, args.signer, digest)
        check_lifecycle(host, args.signer, family, digest)
        print(f"{args.host}: preview.{family} notification, rollback and replay passed "
              f"in {monotonic() - started:.2f}s", flush=True)


if __name__ == "__main__":
    main()
