"""Exercise staged builder claim admission on a disposable qualified host."""

import argparse
import json
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic, sleep, time_ns

from run import ROOT, native, worker
from rdf_revision_index import latest_schema_version, project_db, schema_version
from workflow_lifecycle_first_event import (
    BRANCH, BUILD, DIGEST, PACKAGES_ROUTE, PROJECT, QUALIFICATION, REVIEWER,
    TASK, WORKFLOW, candidate, enroll, first_event, prepare, refused_pin, request, seed, stage,
)
from signing import build_signer
from workflow_rework_profile import ISSUER, grant_request

from test_lifecycle_staged_admission import CLAIM_DIGEST, CLAIM_SOURCE_FILE

CLAIM_PACKAGE = ROOT / "crates/workflow/packages" / CLAIM_SOURCE_FILE


def stage_claim_package(send, *, expect_refused=True, seeded=False):
    if not seeded:
        seed(send)
        stage(send)
        send("POST", TASK + "/accept", {"workflow_digest": DIGEST})
    previous_pin = send("GET", WORKFLOW)
    candidate(send, "claim-admission-candidate")
    body = {
        "digest": CLAIM_DIGEST,
        "turtle": CLAIM_PACKAGE.read_text(),
        "staged_qualification": QUALIFICATION,
    }
    staged = send("POST", PACKAGES_ROUTE, body)
    assert staged["status"] == "staged"
    assert send("POST", PACKAGES_ROUTE, body) == staged
    assert send("POST", PACKAGES_ROUTE, {
        **body,
        "turtle": body["turtle"] + "\n# graph-equivalent but unreviewed source\n",
    }, status=400) == {"error": "unrecognized staged lifecycle package source"}
    if expect_refused:
        refused_pin(send, PROJECT + "/tasks/claim-admission-candidate", digest=CLAIM_DIGEST)
    assert send("GET", WORKFLOW) == previous_pin
    assert previous_pin["workflow"]["digest"] == DIGEST
    return staged["status"], staged["digest"], previous_pin["workflow"]["state"]


@contextmanager
def reject_claim_notification(state):
    with closing(sqlite3.connect(project_db(state))) as conn:
        conn.executescript(
            "CREATE TRIGGER reject_staged_claim_notification BEFORE INSERT ON workflow_handoff_notifications "
            "WHEN NEW.transition LIKE '%#claim-build-transition' "
            "BEGIN SELECT RAISE(ABORT, 'claim notification write failed'); END;"
        )
    try:
        yield
    finally:
        with closing(sqlite3.connect(project_db(state))) as conn:
            conn.executescript("DROP TRIGGER reject_staged_claim_notification;")


def claim_new_package(send, state, *, previous_pin=None, expected_schema=None):
    stage_claim_package(send, expect_refused=False, seeded=previous_pin is not None)
    node = PROJECT + "/tasks/claim-admission-candidate"
    workflow = node + "/workflow"
    if previous_pin is None:
        send("POST", PROJECT + "/grants", {
            "id": "phase-reviewer", "parent_id": "root-task", "recipient": REVIEWER,
            "branch": BRANCH, "actions": ["read", "approve"], "delegable": False,
        }, status=201)
        send("POST", PROJECT + "/phases/authority", {"grant": "phase-reviewer"}, status=201)
        send("POST", PROJECT + "/grants", {
            "id": "issuer", "parent_id": "root-task", "recipient": ISSUER,
            "branch": BRANCH, "actions": ["read", "claim", "write"], "delegable": True,
        }, status=201)
    send("POST", node + "/accept", {"workflow_digest": CLAIM_DIGEST, "enrollment_issuer": ISSUER})
    revision = send("GET", workflow)["work_revision"]
    send("POST", workflow + "/events", {
        "idempotency_key": "phase", "workflow_digest": CLAIM_DIGEST,
        "transition": BUILD + "accept-phase-transition", "expected_state": BUILD + "design-scoped",
        "expected_revision": revision, "expected_sequence": 1,
    }, actor=2)
    grants = send("POST", PROJECT + "/tasks/provision",
                  grant_request("claim-admission-candidate", revision, digest=CLAIM_DIGEST), actor=6, status=201)
    grant = grants["grants"][0]["id"]
    send("POST", workflow + "/events", {
        "idempotency_key": "enrollment", "workflow_digest": CLAIM_DIGEST,
        "transition": BUILD + "enroll-transition", "expected_state": BUILD + "enrollment",
        "expected_revision": revision, "expected_sequence": 2, "enrollment_grant_id": grant,
    }, actor=3)
    body = {
        "idempotency_key": "claim", "workflow_digest": CLAIM_DIGEST, "attempt": 1,
        "role": BUILD + "builder", "expected_state": BUILD + "ready", "expected_revision": revision,
        "expected_sequence": 3, "expected_generation": 0, "lease_seconds": 4,
        "enrollment_grant_id": grant,
    }
    # Exercise the existing prerequisite fence on a disposable project. The
    # ordinary editor is already fenced once the task has retained work.
    def phase_fixture(statement):
        with closing(sqlite3.connect(project_db(state))) as conn, conn:
            conn.execute(statement, ("claim-admission-candidate", "lifecycle"))

    phase_fixture("INSERT INTO edges (from_id, to_id, kind) VALUES (?, ?, 'depends_on')")
    try:
        blocked = send("GET", workflow, actor=3)
        assert "builder_claim" not in blocked
        assert [step["unavailable"] for step in blocked["steps"]
                if step["transition"] == BUILD + "claim-build-transition"] == ["prerequisite_blocked"]
        send("POST", workflow + "/leases", body, actor=3, status=409)
    finally:
        phase_fixture("DELETE FROM edges WHERE from_id = ? AND to_id = ? AND kind = 'depends_on'")
    ready = send("GET", workflow, actor=3)
    assert ready["builder_claim"]["expected_sequence"] == 3
    assert ready["builder_claim"]["expected_generation"] == 0
    assert ready["builder_claim"]["expected_state"] == BUILD + "ready"
    assert [step["unavailable"] for step in ready["steps"]
            if step["transition"] == BUILD + "claim-build-transition"] == [None]
    assert "builder_claim" not in send("GET", workflow, actor=2)
    send("POST", workflow + "/leases", body, actor=2, status=403)
    send("POST", workflow + "/leases", {**body, "expected_generation": 1}, actor=3, status=409)
    send("POST", workflow + "/leases", {**body, "expected_sequence": 2}, actor=3, status=409)
    receipt = send("POST", workflow + "/leases", body, actor=3, raw=True)
    after = send("GET", workflow, actor=3)
    assert after["workflow"]["state"] == BUILD + "claimed"
    assert [row["sequence"] for row in after["receipts"]] == [1, 2, 3]
    assert send("POST", workflow + "/leases", body, actor=3, raw=True) == receipt
    send("POST", workflow + "/leases", {**body, "lease_seconds": 100}, actor=3, status=409)
    assert send("GET", workflow, actor=3) == after
    title_edit = PROJECT + "/nodes/claim-admission-candidate"
    node_version = send("GET", title_edit)["version"]
    send("PATCH", title_edit, {"expected_version": node_version, "title": "Legacy edit"}, status=409)
    send("PATCH", title_edit, {"revision": revision, "title": "Legacy revision"}, status=409)
    assert send("GET", workflow, actor=3) == after
    lease = json.loads(receipt)
    assert after["builder_claim"]["available_after"] == lease["expires_at"]
    steps = {step["transition"]: step for step in after["steps"]}
    assert steps[BUILD + "expire-builder-claim-transition"]["automatic"] is True
    assert steps[BUILD + "expire-builder-claim-transition"]["unavailable"] == "lease_active"
    assert steps[BUILD + "start-build-transition"]["unavailable"] is None
    assert steps[BUILD + "start-build-transition"]["expected_sequence"] == 4
    assert steps[BUILD + "start-build-transition"]["lease_event_id"] == lease["event_id"]
    assert steps[BUILD + "start-build-transition"]["lease_generation"] == lease["generation"]
    replacement = {
        **body, "idempotency_key": "replacement", "expected_state": BUILD + "claimed",
        "expected_sequence": 4, "expected_generation": 1, "lease_seconds": 30,
    }
    send("POST", workflow + "/leases", replacement, actor=3, status=409)
    sleep(max(0, (lease["expires_at"] - time_ns() // 1_000) / 1_000_000) + 0.01)
    assert send("POST", workflow + "/leases", body, actor=3, raw=True) == receipt
    send("POST", workflow + "/leases", {**replacement, "expected_generation": 0}, actor=3, status=409)
    send("POST", workflow + "/attempts/1/start", {
        "workflow_digest": CLAIM_DIGEST, "expected_revision": revision,
        "expected_state": BUILD + "claimed", "expected_sequence": 4,
        "lease_generation": 1, "lease_event_id": lease["event_id"],
        "enrollment_grant_id": grant, "idempotency_key": "expired-start",
    }, actor=3, status=409)
    expired = send("GET", workflow, actor=3)
    assert expired["workflow"] == after["workflow"]
    assert expired["receipts"] == after["receipts"]
    assert expired["builder_claim"] == after["builder_claim"]
    with reject_claim_notification(state):
        send("POST", workflow + "/leases", replacement, actor=3, status=500)
        assert send("GET", workflow, actor=3) == expired
    renewed = send("POST", workflow + "/leases", replacement, actor=3)
    assert renewed["generation"] == 2
    assert renewed["sequence"] == 5
    assert send("POST", workflow + "/leases", body, actor=3, raw=True) == receipt
    final = send("GET", workflow, actor=3)
    assert final["workflow"]["state"] == BUILD + "claimed"
    assert [row["sequence"] for row in final["receipts"]] == [1, 2, 3, 4, 5]
    assert [row["transition"] for row in final["receipts"]][3:] == [
        BUILD + "expire-builder-claim-transition", BUILD + "claim-build-transition",
    ]
    assert send("GET", PROJECT + "/tasks/ready", actor=3) == []
    send("POST", node + "/claim", {"lease_seconds": 30}, actor=3, status=409)
    if previous_pin is not None:
        assert send("GET", WORKFLOW, actor=3) == previous_pin
    with closing(sqlite3.connect(project_db(state))) as conn:
        assert schema_version(conn) == (latest_schema_version() if expected_schema is None else expected_schema)
        assert conn.execute(
            "SELECT generation FROM workflow_staged_builder_leases ORDER BY generation"
        ).fetchall() == [(1,), (2,)]
        assert conn.execute(
            "SELECT sequence, lease_generation FROM workflow_staged_role_events ORDER BY sequence"
        ).fetchall() == [(3, 1), (4, 1), (5, 2)]
        assert conn.execute(
            "SELECT COUNT(*) FROM workflow_handoff_notifications WHERE task_id = 'claim-admission-candidate'"
        ).fetchone() == (5,)
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
        for table in ("workflow_staged_builder_leases", "workflow_staged_role_events"):
            for statement in (
                f"UPDATE {table} SET recorded_at = recorded_at",
                f"DELETE FROM {table}",
                f"INSERT OR REPLACE INTO {table} SELECT * FROM {table} LIMIT 1",
            ):
                try:
                    conn.execute(statement)
                except sqlite3.IntegrityError:
                    conn.rollback()
                else:
                    raise AssertionError(f"Ledger accepted {statement}")
        try:
            conn.execute("UPDATE task_workflow_pins SET state = ? WHERE task_id = ?",
                         (BUILD + "ready", "claim-admission-candidate"))
        except sqlite3.IntegrityError:
            conn.rollback()
        else:
            raise AssertionError("Pin moved without a policy event")
    start = {
        "workflow_digest": CLAIM_DIGEST, "expected_revision": revision,
        "expected_state": BUILD + "claimed", "expected_sequence": 6,
        "lease_generation": 2, "lease_event_id": renewed["event_id"],
        "enrollment_grant_id": grant, "idempotency_key": "start-build",
    }
    start_route = workflow + "/attempts/1/start"
    send("POST", start_route, {**start, "lease_generation": 1, "lease_event_id": lease["event_id"]},
         actor=3, status=409)
    send("POST", start_route, {**start, "expected_revision": revision + 1}, actor=3, status=409)
    send("POST", start_route, {**start, "expected_sequence": 5}, actor=3, status=409)
    send("POST", start_route, start, actor=2, status=403)
    started = send("POST", start_route, start, actor=3, raw=True)
    progress = send("GET", workflow, actor=3)
    assert progress["workflow"]["state"] == BUILD + "in-progress"
    assert "builder_claim" not in progress
    assert progress["receipts"][-1]["sequence"] == 6
    assert progress["receipts"][-1]["transition"] == BUILD + "start-build-transition"
    assert any(step["unavailable"] == "missing_adapter" for step in progress["steps"])
    with closing(sqlite3.connect(project_db(state))) as conn:
        assert conn.execute(
            "SELECT lease_generation FROM workflow_handoff_notifications "
            "WHERE task_id = 'claim-admission-candidate' AND transition LIKE '%#start-build-transition'"
        ).fetchall() == [(2,)]
        try:
            conn.execute("UPDATE task_workflow_pins SET state = ? WHERE task_id = ?",
                         (BUILD + "claimed", "claim-admission-candidate"))
        except sqlite3.IntegrityError:
            conn.rollback()
        else:
            raise AssertionError("Started pin moved without a policy event")
    assert send("POST", start_route, start, actor=3, raw=True) == started
    send("POST", start_route, {**start, "idempotency_key": "start-again"}, actor=3, status=409)
    return [row["transition"] for row in progress["receipts"]]


def retain_previous_pin(send):
    prepare(send, None)
    _, _, before = first_event(send)
    _, _, after = enroll(send, before["work_revision"])
    assert after["workflow"]["state"] == BUILD + "ready"
    return after


def preserve_legacy_role_lease(predecessor, current, signer, state):
    from workflow_build_dispatch_preview import claim_body
    from workflow_rework_profile import DIGEST as old_digest, bootstrap, initial_attempt, signed

    with predecessor(state) as origin:
        def send(*args, **kwargs):
            return signed(origin, signer, *args, **kwargs)

        bootstrap(send)
        path, revision, grant, _ = initial_attempt(send, "older-role-lease")
        body = claim_body(old_digest, revision, grant, 1, 0, "old-lease")
        receipt = send("POST", path + "/leases", body, actor=3, raw=True)
        previous = send("GET", path, actor=3)
    with closing(sqlite3.connect(project_db(state))) as conn:
        assert schema_version(conn) == 57
    with current(state) as origin:
        assert signed(origin, signer, "GET", path, actor=3) == previous
        assert signed(origin, signer, "POST", path + "/leases", body, actor=3, raw=True) == receipt
    with closing(sqlite3.connect(project_db(state))) as conn:
        assert schema_version(conn) == latest_schema_version()
        assert conn.execute("SELECT generation FROM workflow_role_lease_claims").fetchall() == [(1,)]
        assert conn.execute("SELECT COUNT(*) FROM workflow_staged_builder_leases").fetchone() == (0,)
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", choices=["native", "workerd", "both"], default="both")
    parser.add_argument("--native-bin", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--predecessor-native-bin", type=Path)
    parser.add_argument("--predecessor-worker-config", type=Path)
    parser.add_argument("--claim", action="store_true")
    options = parser.parse_args()
    if not options.claim and (options.predecessor_native_bin or options.predecessor_worker_config):
        parser.error("predecessor qualification requires --claim")

    def exercise(send, state, previous_pin=None):
        if options.claim:
            return claim_new_package(send, state, previous_pin=previous_pin)
        return stage_claim_package(send)

    description = "claim, expiry, rollback and retry" if options.claim else "stage and pin refusal"
    signer = build_signer()
    results = []
    with TemporaryDirectory(prefix="workflow-staged-builder-claim-") as temporary:
        root = Path(temporary)
        if options.host in ("native", "both"):
            start = monotonic()
            state = root / "sqlite"
            previous_pin = None
            if options.predecessor_native_bin:
                with native(state, executable=options.predecessor_native_bin) as origin:
                    previous_pin = retain_previous_pin(request(origin, signer))
                with closing(sqlite3.connect(project_db(state))) as conn:
                    assert schema_version(conn) == 57
            with native(state, executable=options.native_bin, workflow_role_preview=True) as origin:
                results.append(exercise(request(origin, signer), state, previous_pin))
            if options.predecessor_native_bin:
                preserve_legacy_role_lease(
                    lambda state: native(state, executable=options.predecessor_native_bin),
                    lambda state: native(state, executable=options.native_bin, workflow_role_preview=True),
                    signer, root / "sqlite-legacy",
                )
            print(f"SQLite {description} passed in {monotonic() - start:.2f}s")
        if options.host in ("workerd", "both"):
            start = monotonic()
            state = root / "workerd"
            previous_pin = None
            if options.predecessor_worker_config:
                with worker(state, config=options.predecessor_worker_config) as origin:
                    previous_pin = retain_previous_pin(request(origin, signer))
                with closing(sqlite3.connect(project_db(state))) as conn:
                    assert schema_version(conn) == 57
            with worker(state, config=options.worker_config, workflow_role_preview=True) as origin:
                results.append(exercise(request(origin, signer), state, previous_pin))
            if options.predecessor_worker_config:
                preserve_legacy_role_lease(
                    lambda state: worker(state, config=options.predecessor_worker_config),
                    lambda state: worker(state, config=options.worker_config, workflow_role_preview=True),
                    signer, root / "workerd-legacy",
                )
            print(f"workerd {description} passed in {monotonic() - start:.2f}s")
    if len(results) == 2:
        assert results[0] == results[1]


if __name__ == "__main__":
    main()
