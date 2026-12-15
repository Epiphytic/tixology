"""Check durable handoff reports through signed SQLite and workerd requests."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.client import HTTPConnection
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from threading import Barrier
from time import monotonic
from urllib.parse import urlsplit

from rdf_revision_index import latest_schema_version, project_db, schema_version
from run import ROOT, native, suite_worker
from signing import OPERATOR, authorize, build_signer
from slot2_exact_claim import BUILDER, OTHER, SPLIT, signed

PROJECT = "/projects/agent-knowledge-handoff"
TASK = "/tasks/out"
DETACHED = f"{TASK}/detached-review"
FIXTURE = json.loads((ROOT / "qa/fixtures/execution-brief-v1.json").read_text())
EXAMPLE = FIXTURE["resume"]["payload"]["progress"]["handoff"]
REPORT_FIELDS = ("completed", "remaining", "next_action", "failed_attempts", "blockers", "verification", "state")


def discard_checkpoint_response(origin, signer, checkpoint):
    route = PROJECT + DETACHED + "/checkpoint"
    request = json.dumps(checkpoint, separators=(",", ":")).encode()
    auth = authorize(signer, origin, "POST", route, request, f"{2:064x}")
    target = urlsplit(origin)
    with closing(HTTPConnection(target.hostname, target.port, timeout=10)) as connection:
        connection.request("POST", route, request, {"Authorization": auth, "Content-Type": "application/json"})
        with connection.getresponse() as response:
            assert response.status == 200, (response.status, response.read())


def exercise(host, state, signer, predecessor=None):
    def client(origin):
        return lambda method, route, *args, **kwargs: signed(
            origin, signer, method, PROJECT + route, *args, **kwargs)

    def report(sequence, **fields):
        return {key: EXAMPLE[key] for key in REPORT_FIELDS} | {"expected_sequence": sequence} | fields

    def release(claim, operation, **fields):
        return {key: claim[key] for key in ("token", "claim_id", "generation", "revision")} | {
            "operation_id": operation, "evidence": "Synthetic signed handoff",
        } | fields

    def claim(send, actor=2):
        return send("POST", TASK + "/claim", {"lease_seconds": 120}, actor=actor)

    def bootstrap(send):
        send("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
        send("POST", "/nodes", {"id": "out", "path": "/task/out/", "title": "Output"}, expect=201)
        send("POST", "/grants", {"id": "read-rules", "parent_id": "root-spec", "recipient": BUILDER,
                                "branch": "/spec/rules/", "actions": ["read"], "delegable": False}, expect=201)
        for index in range(20):
            send("POST", "/nodes", {"id": f"rule-{index}", "path": f"/spec/rules/rule-{index}/",
                                    "title": f"Rule {index}", "document": {"description": "x" * 3072}}, expect=201)
        for actor, signer, actions in ((2, BUILDER, ["read", "claim"]),
                                       (3, OTHER, ["read", "approve"]),
                                       (4, SPLIT, ["read", "claim", "write"])):
            send("POST", "/grants", {"id": f"role-{actor}", "parent_id": "root-task", "recipient": signer,
                                    "branch": "/task/out/", "actions": actions, "delegable": False}, expect=201)

    legacy = None
    with (predecessor or host)(state) as origin:
        send = client(origin)
        bootstrap(send)
        initial = claim(send)
        assert "handoff" not in initial["context"]
        if predecessor:
            legacy = release(initial, "legacy-hold", next_owner=SPLIT)
            legacy_receipt = send("POST", DETACHED + "/hold", legacy, actor=2, raw=True)
    if predecessor:
        with closing(sqlite3.connect(project_db(state))) as db:
            assert schema_version(db) == 106

    with host(state, crash_on_exit=True) as origin:
        send = client(origin)
        if legacy:
            assert send("POST", DETACHED + "/hold", legacy, actor=2, raw=True) == legacy_receipt
            send("POST", DETACHED + "/resume", {"handoff_operation_id": "legacy-hold",
                 "operation_id": "legacy-resume", "evidence": "Legacy resume"}, actor=4)
            initial = claim(send)
        payload = report(0, failed_attempts=["test runner unavailable"], blockers=["toolchain"],
                         verification=[{"result": "LF test failed", "evidence": ["run-8"]}],
                         state=EXAMPLE["state"] | {"pr": "https://example.test/pull/8", "dirty": True})
        checkpoint = release(initial, "checkpoint", progress=payload)
        del checkpoint["evidence"]
        started = monotonic()
        discard_checkpoint_response(origin, signer, checkpoint)
        checkpoint_ms = (monotonic() - started) * 1000

    with closing(sqlite3.connect(project_db(state))) as db, db:
        db.execute("""CREATE TRIGGER fixture_fail_receipt BEFORE INSERT ON task_detached_review_receipts
                      WHEN NEW.operation_id = 'fail-receipt'
                      BEGIN SELECT RAISE(ABORT, 'fixture failed the receipt write'); END""")

    with host(state) as origin:
        send = client(origin)
        retry_started = monotonic()
        saved = send("POST", DETACHED + "/checkpoint", checkpoint | {"token": None}, actor=2)
        replay_ms = (monotonic() - retry_started) * 1000
        record = saved["handoff"]
        expected = {key: payload[key] for key in REPORT_FIELDS} | {
            "format": "handoff-v1", "ticket": "out", "revision": initial["revision"],
            "generation": initial["generation"], "operation_id": "checkpoint", "agent": BUILDER,
            "sequence": 1, "time": record["time"],
        }
        assert record == expected and type(record["time"]) is int and record["time"] > 0
        assert "token" not in json.dumps(saved)

        assert send("POST", DETACHED + "/checkpoint", checkpoint | {"progress": report(0)}, actor=2, expect=409)
        resumed = send("POST", "/tasks/claim-next", {"lease_seconds": 120}, actor=2)
        assert resumed["resumed"] and resumed["context"]["handoff"] == record
        first = send("GET", TASK + "/context", actor=2)
        assert first["handoff"] == record and first["next_cursor"]
        following = send("GET", TASK + "/context?cursor=" + first["next_cursor"], actor=2)
        assert "handoff" not in following and following["next_cursor"] != first["next_cursor"]
        assert send("GET", TASK + "/intake", actor=2)["handoff"] == record
        send("GET", TASK + "/context", actor=3, expect=404)
        send("GET", TASK + "/intake", actor=5, expect=404)
        send("POST", DETACHED + "/checkpoint", checkpoint, actor=3, expect=403)
        declined = checkpoint | {"operation_id": "oversize", "progress": report(1, next_action="é" * 8192)}
        send("POST", DETACHED + "/checkpoint", declined, actor=2, expect=413)
        heartbeat = send("POST", TASK + "/heartbeat", {"token": initial["token"], "lease_seconds": 120}, actor=2)
        assert "handoff" not in heartbeat and send("GET", TASK + "/context", actor=2)["handoff"] == record
        expired = checkpoint | {"operation_id": "invalid-generation", "generation": "0" * 64}
        send("POST", DETACHED + "/checkpoint", expired, actor=2, expect=409)
        send("POST", DETACHED + "/checkpoint", checkpoint | {"operation_id": "stale-revision",
             "revision": initial["revision"] + 1}, actor=2, expect=409)

        hold = release(initial, "hold", progress=report(1), next_owner=SPLIT)
        for operation, sequence, status in (("hold", 0, 409), ("fail-receipt", 1, 500)):
            send("POST", DETACHED + "/hold", hold | {"operation_id": operation, "progress": report(sequence)},
                 actor=2, expect=status)
            assert send("GET", TASK + "/status")["generation"] == initial["generation"]
            send("GET", DETACHED + f"/receipts/{operation}", actor=2, expect=404)
            assert send("GET", TASK + "/context", actor=2)["handoff"] == record
        barrier = Barrier(2)

        def hold_once(operation):
            barrier.wait(timeout=10)
            return send("POST", DETACHED + "/hold", hold | {"operation_id": operation}, actor=2, expect=(200, 409), raw=True)

        with ThreadPoolExecutor(max_workers=2) as pool:
            contested = list(pool.map(hold_once, ("hold", "hold-race")))
        winners = [body for body in contested if "handoff" in json.loads(body)]
        assert len(winners) == 1, contested
        held = json.loads(winners[0])["handoff"]
        assert held["sequence"] == 2 and held["generation"] == initial["generation"]
        assert send("POST", DETACHED + "/hold", hold | {"operation_id": held["operation_id"]},
                    actor=2, raw=True) == winners[0]
        assert send("GET", DETACHED + f"/receipts/{held['operation_id']}", actor=2, raw=True) == winners[0]
        next_role = {"handoff_operation_id": held["operation_id"], "operation_id": "resume", "evidence": "Resumed"}
        assert send("POST", DETACHED + "/resume", next_role, actor=4)["handoff"] == held
        fresh = claim(send, 4)
        assert fresh["generation"] != initial["generation"] and fresh["context"]["handoff"] == held
        assert send("POST", DETACHED + "/checkpoint", checkpoint, actor=2) == saved
        send("POST", DETACHED + "/checkpoint", checkpoint | {"operation_id": "former-owner"}, actor=2, expect=409)
        send("GET", TASK + "/intake", actor=2, expect=404)

        submit = release(fresh, "submit", progress=report(2), artifact_head=EXAMPLE["state"]["commit"])
        submitted = send("POST", DETACHED + "/submit", submit, actor=4)["handoff"]
        assert submitted["sequence"] == 3
        review = send("POST", DETACHED + "/acquire", {"handoff_operation_id": "submit", "operation_id": "review",
                      "lease_seconds": 120}, actor=3)
        assert review["handoff"] == submitted
        decision = {"handoff_operation_id": "submit", "operation_id": "decision",
                    "review_generation": review["review_generation"], "decision": "changes_requested",
                    "evidence": "Independent reviewer requests changes", "progress": report(3)}
        reviewed = send("POST", DETACHED + "/decision", decision, actor=3)["handoff"]
        assert (reviewed["agent"], reviewed["generation"], reviewed["sequence"]) == (OTHER, review["review_generation"], 4)
        replacement = send("POST", "/tasks/claim-next", {"lease_seconds": 120}, actor=2)
        assert replacement["context"]["handoff"] == reviewed and replacement["generation"] != initial["generation"]
        proposal = send("PATCH", "/nodes/out", {"revision": replacement["revision"],
                        "document": {"description": "Revised assignment"}})
        revised = proposal["pending_revision"]["revision"]
        stale = release(replacement, "revised", progress=report(4))
        del stale["evidence"]
        send("POST", DETACHED + "/checkpoint", stale, actor=2, expect=409)
        send("POST", TASK + "/ack", {"revision": revised, "token": replacement["token"]}, actor=2)
        send("POST", DETACHED + "/checkpoint", stale, actor=2, expect=409)
        newer = send("POST", TASK + "/force", {"lease_seconds": 120}, actor=4)
        assert newer["revision"] == revised and newer["context"]["handoff"] == reviewed
        assert newer["context"]["handoff"]["revision"] != newer["revision"]
        send("GET", TASK + "/context", actor=2, expect=404)
        next_checkpoint = release(newer, "checkpoint", progress=report(4))
        del next_checkpoint["evidence"]
        final = send("POST", DETACHED + "/checkpoint", next_checkpoint, actor=4)["handoff"]
        assert (final["revision"], final["sequence"], final["agent"]) == (revised, 5, SPLIT)

        send("POST", DETACHED + "/hold", release(newer, "reserved-hold", next_owner=OPERATOR), actor=4)
        send("POST", DETACHED + "/resume", {"handoff_operation_id": "reserved-hold",
             "operation_id": "reserved-resume", "evidence": "Resume for a reserved claim"})
        reserved = {"lease_seconds": 120, "exact": {"operation_id": "a" * 64, "path": "/task/out/",
                    "signer": BUILDER, "grant": "role-2", "version": send("GET", "/nodes/out")["version"],
                    "previous_generation": newer["generation"]}}
        exact_raw = send("POST", TASK + "/claim", reserved, actor=2, raw=True)
        exact = json.loads(exact_raw)
        assert exact["handoff"] == final
        exact_checkpoint = release(exact, "reserved-checkpoint", progress=report(5))
        del exact_checkpoint["evidence"]
        send("POST", DETACHED + "/checkpoint", exact_checkpoint, actor=2)
        assert send("POST", TASK + "/claim", reserved, actor=2, raw=True) == exact_raw
        send("POST", "/grants/role-2/revoke")
        send("POST", TASK + "/claim", reserved, actor=2, expect=404)
        send("POST", DETACHED + "/checkpoint", exact_checkpoint, actor=2, expect=404)

    with closing(sqlite3.connect(project_db(state))) as db:
        assert schema_version(db) == latest_schema_version()
        assert db.execute("SELECT sequence FROM task_progress_handoffs ORDER BY sequence").fetchall() == [(n,) for n in range(1, 7)]
    print(json.dumps({
        "durable_records": 6, "context_rules": 20,
        "checkpoint_bytes": len(json.dumps(record, separators=(",", ":")).encode()),
        "checkpoint_ms": round(checkpoint_ms, 2), "replay_ms": round(replay_ms, 2),
        "host_restart_and_replay_ms": round((monotonic() - started) * 1000, 2),
    }))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", choices=("native", "workerd"), required=True)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    parser.add_argument("--previous-native", type=Path)
    parser.add_argument("--previous-worker-config", type=Path)
    parser.add_argument("--signer", type=Path)
    args = parser.parse_args()
    workerd = suite_worker()
    with TemporaryDirectory(prefix="ak02-state-", dir=ROOT) as directory:
        if args.host == "native":
            host = lambda state, **kwargs: native(state, executable=args.native, **kwargs)
            previous = (lambda state: native(state, executable=args.previous_native)) if args.previous_native else None
        else:
            host = lambda state, **kwargs: workerd(state, config=args.worker_config, **kwargs)
            previous = (lambda state: workerd(state, config=args.previous_worker_config)) if args.previous_worker_config else None
        exercise(host, Path(directory), args.signer or build_signer(), previous)


if __name__ == "__main__":
    main()
