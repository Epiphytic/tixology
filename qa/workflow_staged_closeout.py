"""Exercise signed staged closeout with disposable SQLite and workerd hosts.

Set the qualification build values from workflow_lifecycle_first_event and
enable working roles. Build both hosts at schema 66 and at the candidate.
Use the schema 66 hosts with --expect-red or as --predecessor-* hosts.
Use the default candidate builds to verify the retained readback and write gate.
Set PYTHONPATH to crates/native/scripts. Use the disposable fixture signer.
"""

import argparse
from contextlib import closing, contextmanager
import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from time import monotonic, sleep, time

from rdf_revision_index import latest_schema_version, project_db
from run import native, worker
import workflow_closeout_preview as legacy
from workflow_role_preview import CLOSEOUT_PREVIEW_DIGEST
from workflow_hold_preview import DELEGATOR
from workflow_staged_integration import (
    BRANCH, BUILD, DIGEST, PROJECT, TARGET, approve_and_claim, check_schema,
    designate, prepare, request, step, without_reply,
)


@contextmanager
def reject_notification(state):
    with closing(sqlite3.connect(project_db(state))) as conn:
        conn.executescript("""
            CREATE TRIGGER fixture_reject_closeout_notification
            BEFORE INSERT ON workflow_handoff_notifications
            WHEN NEW.transition LIKE '%#closeout-transition'
            BEGIN SELECT RAISE(ABORT, 'closeout notification write failed'); END;
        """)
    try:
        yield
    finally:
        with closing(sqlite3.connect(project_db(state))) as conn:
            conn.executescript("DROP TRIGGER fixture_reject_closeout_notification")


def prepare_closeout(send, state, *, red):
    case = prepare(send)
    task, workflow, *_ = case
    closer = "closeout-integrator"
    if red:
        designate(send, task, "integrator", DELEGATOR, closer)
    revoked = designate(send, task, "integrator", DELEGATOR, "revoked-closeout-integrator")
    send("POST", PROJECT + f"/grants/{revoked}/revoke")
    dependent = "waiting-for-closeout"
    send("POST", PROJECT + "/nodes", {
        "id": dependent, "path": BRANCH + dependent + "/", "title": "Waiting for closeout",
    }, status=201)
    send("POST", PROJECT + f"/tasks/{dependent}/accept", {})
    assert dependent in {row["id"] for row in send("GET", PROJECT + "/tasks/ready")}
    send("POST", PROJECT + "/edges", {
        "from_id": dependent, "to_id": task, "kind": "depends_on",
    }, status=201)
    send("POST", PROJECT + "/grants", {
        "id": "wrong-closeout-scope", "parent_id": "root-task", "recipient": DELEGATOR,
        "branch": BRANCH + dependent + "/", "actions": ["read", "approve"], "delegable": False,
    }, status=201)
    integration = approve_and_claim(send, case, state)
    merge = integration["merge"]
    sleep(max(0, integration["approval_at"] // 1_000_000 + 1 - time() + 0.02))
    merge["proof"]["reported_merged_at"] = int(time())
    result = send("POST", integration["merge_route"], merge, actor=8)
    view = send("GET", workflow)
    assert view["workflow"]["state"] == BUILD + "closeout-ready"
    assert view["receipts"][-1]["event_id"] == result["event_id"]
    assert dependent not in {row["id"] for row in send("GET", PROJECT + "/tasks/ready")}
    body = {
        "workflow_digest": DIGEST, "expected_revision": result["work_revision"],
        "expected_sequence": result["sequence"] + 1, "grant_id": closer,
        "idempotency_key": "exact-closeout", "integration_event_id": result["event_id"],
        "approval_digest": result["approval_digest"], "integration_target": TARGET,
        "merge_commit": result["proof"]["merge_commit"], "reviewed_head": result["proof"]["head"],
        "lease_event_id": merge["lease_event_id"], "lease_generation": merge["lease_generation"],
    }
    return task, workflow, body, view, integration, dependent, revoked


def projection(state, task):
    with closing(sqlite3.connect(project_db(state))) as db:
        return db.execute("""
            SELECT node.task_open, completion.completed_at,
                (SELECT COUNT(*) FROM workflow_working_closeouts WHERE task_id = node.id),
                (SELECT COUNT(*) FROM workflow_working_role_events
                 WHERE task_id = node.id AND transition LIKE '%#closeout-transition'),
                (SELECT COUNT(*) FROM workflow_handoff_notifications
                 WHERE task_id = node.id AND transition LIKE '%#closeout-transition')
            FROM nodes node LEFT JOIN task_state completion ON completion.task_id = node.id
            WHERE node.id = ?
        """, (task,)).fetchone()



@contextmanager
def advance_current_revision(state, task, revision):
    with closing(sqlite3.connect(project_db(state))) as db:
        db.execute("PRAGMA foreign_keys = ON")
        with db:
            db.execute("""
                INSERT INTO task_work_revisions (task_id, revision, author, recorded_at, content)
                SELECT task_id, revision + 1, author, recorded_at, content
                FROM task_work_revisions WHERE task_id = ? AND revision = ?
            """, (task, revision))
            db.execute("UPDATE task_work_state SET effective_revision = ? WHERE task_id = ?", (revision + 1, task))
        try:
            yield
        finally:
            with db:
                db.execute("UPDATE task_work_state SET effective_revision = ? WHERE task_id = ?", (revision, task))
                db.execute("DELETE FROM task_work_revisions WHERE task_id = ? AND revision = ?", (task, revision + 1))


def check_storage_guards(state, task, body):
    with closing(sqlite3.connect(project_db(state))) as db:
        db.execute("PRAGMA foreign_keys = ON")

        def reject(sql, args, message):
            try:
                with db:
                    db.execute(sql, args)
            except sqlite3.IntegrityError as error:
                assert message in str(error), error
            else:
                raise AssertionError(f"SQLite accepted {sql}")

        reject("UPDATE task_workflow_pins SET state = ? WHERE task_id = ?",
               (BUILD + "done", task), "matching ledger event")
        reject("UPDATE nodes SET task_open = 0 WHERE id = ?", (task,), "controls task openness")
        reject("INSERT INTO task_state (task_id, completed_at) VALUES (?, 1) "
               "ON CONFLICT(task_id) DO UPDATE SET completed_at = excluded.completed_at",
               (task,), "controls ordinary completion")
        forged_event = "fixture-forged-closeout"
        # An evidence row alone cannot reserve a closeout or its request receipt.
        reject("""
            INSERT INTO workflow_working_closeouts
                (task_id, event_id, integration_event_id, approval_digest, lease_event_id,
                 lease_generation, merge_commit, reviewed_head, integration_target)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (task, forged_event, body["integration_event_id"], body["approval_digest"],
              body["lease_event_id"], body["lease_generation"], body["merge_commit"],
              body["reviewed_head"], json.dumps(body["integration_target"])), "FOREIGN KEY constraint failed")


def exercise(host, options, root, signer, *, predecessor=None, default=None, red=False):
    state = root / host.__name__
    started = monotonic()
    with host(state, **(predecessor or options), crash_on_exit=True) as origin:
        task, workflow, body, before, integration, dependent, revoked = prepare_closeout(
            request(origin, signer), state, red=red
        )
        route = workflow + "/attempts/1/closeout"
        if red:
            request(origin, signer)("POST", route, body, actor=9, status=400)
    if red:
        check_schema(state, 66)
        print(f"{host.__name__} RED: schema 66 rejected the exact signed closeout (400)", flush=True)
        return

    if predecessor:
        check_schema(state, 66)
    with host(state, **options, crash_on_exit=True) as origin:
        send = request(origin, signer)
        current = send("GET", workflow)
        assert current["receipts"] == before["receipts"]
        assert current["workflow"] == before["workflow"]
        designate(send, task, "integrator", DELEGATOR, body["grant_id"])
        approval_route, approval_body, approval_actor, approval_raw = integration["approval"]
        assert send("POST", approval_route, approval_body, actor=approval_actor, raw=True) == approval_raw
        send("POST", PROJECT + f"/grants/{integration['maintainer']}/revoke")
        current = send("GET", workflow)
        for field, invalid in (
            ("expected_revision", body["expected_revision"] + 1),
            ("expected_sequence", body["expected_sequence"] - 1),
            ("integration_event_id", body["lease_event_id"]), ("approval_digest", "f" * 64),
            ("merge_commit", "f" * 40), ("reviewed_head", "f" * 40),
            ("integration_target", {**TARGET, "ref": "refs/heads/other"}),
            ("lease_event_id", "stale-lease"), ("lease_generation", body["lease_generation"] + 1),
        ):
            send("POST", route, {**body, field: invalid}, actor=9, status=409)
        for actor, grant in (
            (8, integration["integrator"]), (7, integration["maintainer"]),
            (9, revoked), (9, "wrong-closeout-scope"),
        ):
            send("POST", route, {**body, "grant_id": grant}, actor=actor, status=403)
        assert "route" not in step(send, workflow, "closeout", 8)
        with advance_current_revision(state, task, body["expected_revision"]):
            send("POST", route, body, actor=9, status=409)
            assert "route" not in step(send, workflow, "closeout", 9)
        check_storage_guards(state, task, body)
        assert projection(state, task) == (1, None, 0, 0, 0)
        hint = step(send, workflow, "closeout", 9)
        assert hint["route"] == route.removeprefix(PROJECT)
        for field in ("integration_event_id", "approval_digest", "integration_target", "merge_commit",
                      "reviewed_head", "lease_event_id", "lease_generation", "expected_sequence"):
            assert hint[field] == body[field], (field, hint)
        with reject_notification(state):
            send("POST", route, body, actor=9, status=500)
            assert send("GET", workflow) == current
            assert projection(state, task) == (1, None, 0, 0, 0)
        delivered = without_reply(origin, signer, route, body, actor=9, confirm_delivery=True)
        deadline = monotonic() + 5
        while (view := send("GET", workflow))["workflow"]["state"] != BUILD + "done":
            assert monotonic() < deadline, "closeout did not commit after disconnect"
            sleep(0.02)
        assert len(view["receipts"]) == len(before["receipts"]) + 1
        final_event = view["receipts"][-1]["event_id"]
        assert final_event == delivered

    with host(state, **options) as origin:
        send = request(origin, signer)
        raw = send("POST", route, body, actor=9, raw=True)
        receipt = json.loads(raw)
        assert receipt["event_id"] == final_event and receipt["state"] == BUILD + "done"
        for field in ("integration_event_id", "approval_digest", "merge_commit", "integration_target",
                      "reviewed_head", "lease_event_id", "lease_generation"):
            assert receipt[field] == body[field]
        assert receipt["work_revision"] == body["expected_revision"]
        assert send("POST", route, body, actor=9, raw=True) == raw
        mismatch = send("POST", route, {**body, "approval_digest": "a" * 64}, actor=9, status=409)
        assert mismatch == {"error": "workflow operation key was used for different input"}
        send("POST", route, {**body, "idempotency_key": "duplicate-closeout"}, actor=9, status=409)
        assert dependent in {row["id"] for row in send("GET", PROJECT + "/tasks/ready")}
        assert projection(state, task) == (0, receipt["recorded_at"] // 1_000_000, 1, 1, 1)
        completion = send("GET", f"{PROJECT}/tasks/{task}/revision/{body['expected_revision']}")["completion"]
        assert completion["closeout_event_id"] == final_event
        assert completion["integration_event_id"] == body["integration_event_id"]
        assert completion["completed_at"] == receipt["recorded_at"] // 1_000_000
        old_route, old_body, actor, prior = integration["claim"]
        assert send("POST", old_route, old_body, actor=actor, raw=True) == prior
        assert send("POST", integration["merge_route"], integration["merge"], actor=8)["event_id"] == (
            body["integration_event_id"]
        )

    if default:
        with host(state, **default) as origin:
            send = request(origin, signer)
            send("POST", route, body, actor=9, status=404)
            assert send("GET", workflow)["receipts"] == view["receipts"]
            assert send("GET", workflow)["workflow"]["state"] == BUILD + "done"
    check_schema(state, latest_schema_version())
    print(f"{host.__name__}: staged closeout, rollback and restart replay passed ({monotonic() - started:.2f}s)",
          flush=True)


def check_legacy_closeout(host, predecessor, candidate, root, signer):
    state = root / f"{host.__name__}-legacy"
    task = "legacy-terminal-fixture"
    with host(state, **predecessor, crash_on_exit=True) as origin:
        def send(*args, **kwargs):
            return legacy.signed(origin, signer, *args, **kwargs)

        legacy.bootstrap(send, digest=CLOSEOUT_PREVIEW_DIGEST, phase=False)
        patch, objects = legacy.squash_fixture(root / f"{host.__name__}-legacy-objects")
        route, revision, _, _, body, _, _ = legacy.prepare_closeout(
            send, task, "legacy-dependent", CLOSEOUT_PREVIEW_DIGEST, patch, objects,
        )
        receipt = send("POST", route + "/closeout", body, actor=9, raw=True)
    check_schema(state, 66)
    with host(state, **candidate) as origin:
        assert legacy.signed(origin, signer, "POST", route + "/closeout", body, actor=9, raw=True) == receipt
        completion = legacy.signed(origin, signer, "GET", f"{legacy.PROJECT}/tasks/{task}/revision/{revision}")
        assert completion["completion"]["closeout_event_id"] == json.loads(receipt)["event_id"]
    check_schema(state, latest_schema_version())
    print(f"{host.__name__}: legacy terminal receipt survived schema 66 upgrade", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for host in ("native-bin", "worker-config"):
        for prefix in ("", "predecessor-", "default-"):
            parser.add_argument("--" + prefix + host, type=Path)
    parser.add_argument("--signer", required=True, type=Path)
    parser.add_argument("--expect-red", action="store_true")
    args = parser.parse_args()
    if not (args.native_bin or args.worker_config):
        parser.error("supply at least one host")
    with TemporaryDirectory(prefix="staged-closeout-") as scratch:
        root = Path(scratch)
        os.environ.update(CLOUDFLARE_CF_FETCH_ENABLED="false",
                          CLOUDFLARE_DEV_REGISTRY_PATH=str(root / "registry"),
                          WRANGLER_LOG_PATH=str(root / "wrangler.log"))
        for host, key, candidate, predecessor, default in (
            (native, "executable", args.native_bin, args.predecessor_native_bin, args.default_native_bin),
            (worker, "config", args.worker_config, args.predecessor_worker_config, args.default_worker_config),
        ):
            if candidate:
                exercise(host, {key: candidate}, root, args.signer,
                         predecessor={key: predecessor} if predecessor else None,
                         default={key: default} if default else None, red=args.expect_red)
                if predecessor and not args.expect_red:
                    check_legacy_closeout(host, {key: predecessor}, {key: candidate}, root, args.signer)


if __name__ == "__main__":
    main()
