"""Exercise signed authority requests on disposable native and workerd ledgers."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import sqlite3
from pathlib import Path
import tempfile
from time import sleep, time

from run import native, suite_worker
from signing import OPERATOR, authorize, build_signer
from contextlib import closing
from urllib.parse import urlsplit
import http.client
import json

ORIGIN = "http://iam-fixture.test"


def signed(listener, signer, method, target, body=None, *, actor=1, expect=200):
    encoded = json.dumps(body, separators=(",", ":")).encode() if body is not None else None
    headers = {"Authorization": authorize(signer, ORIGIN, method, target, encoded, f"{actor:064x}")}
    headers["CF-Connecting-IP"] = f"192.0.2.{actor}"
    headers["X-Forwarded-For"] = f"192.0.2.{actor}"
    if encoded is not None:
        headers["Content-Type"] = "application/json"
    address = urlsplit(listener)
    with closing(http.client.HTTPConnection(address.hostname, address.port, timeout=10)) as connection:
        connection.request(method, target, encoded, headers)
        response = connection.getresponse()
        reply = json.loads(response.read())
        if target.startswith("/v1/deployment/requests") and response.status < 400:
            assert response.getheader("Cache-Control") == "private, no-store"
        assert response.status in (expect if isinstance(expect, tuple) else (expect,)), (target, response.status, reply)
        return reply

COLD = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
REQUESTER = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"


def fixture_principal(signer, actor):
    proof = authorize(signer, ORIGIN, "GET", "/v1/deployment/requests", None, f"{actor:064x}")
    return json.loads(base64.b64decode(proof.split()[1]))["pubkey"]


def exercise(origin, signer):
    path = "/v1/deployment/requests"

    def send(method, suffix="", body=None, actor=2, expect=200):
        return signed(origin, signer, method, path + suffix, body, actor=actor, expect=expect)

    signed(origin, signer, "GET", "/v1/deployment")
    enrollment = {
        "operation_id": "new-worker",
        "kind": "enrollment",
        "origin": ORIGIN,
        "project": "iam-fixture",
        "principal": REQUESTER,
        "scope": "/task/example/",
        "permissions": ["read", "claim"],
        "duration_seconds": 600,
        "delegable": False,
        "reason": "Work on the assigned ticket",
        "ticket": "example",
        "agent_identity": "runner-1",
    }
    send("POST", body={**enrollment, "origin": "https://wrong.example"}, expect=400)
    send("POST", body={**enrollment, "principal": OPERATOR}, expect=403)
    with ThreadPoolExecutor(4) as pool:
        replays = list(pool.map(lambda _: send("POST", body=enrollment, expect=(200, 201)), range(4)))
    created = replays[0]
    assert all(reply == created for reply in replays)
    assert created["state"] == "pending"
    assert created["request"] == enrollment
    assert created["handoff"]["link"].startswith(ORIGIN + "/v1/deployment/request#")
    assert created["handoff"]["qr_payload"] == created["handoff"]["link"]
    assert len(created["handoff"]["code"].replace("-", "")) == 20
    assert send("POST", body=enrollment) == created
    send("POST", body={**enrollment, "reason": "Different authority"}, expect=409)
    resource = "/" + created["request_id"]
    pending = send("GET", resource)
    assert pending["state"] == "pending" and "handoff" not in pending
    send("GET", resource, actor=1, expect=404)
    send("POST", resource + "/cancel", {}, actor=1, expect=404)
    cancelled = send("POST", resource + "/cancel", {})
    assert cancelled["state"] == "cancelled"
    assert send("POST", resource + "/cancel", {}) == cancelled
    assert send("POST", body=enrollment) == cancelled

    elevation = {**enrollment, "kind": "elevation", "operation_id": "elevate",
                 "request_ttl_seconds": 2, "permissions": ["approve"], "delegable": True}
    expires = send("POST", body=elevation, expect=201)
    sleep(2.2)
    resource = "/" + expires["request_id"]
    expired = send("GET", resource)
    assert expired["state"] == "expired"
    send("POST", resource + "/cancel", {}, expect=409)
    assert send("POST", body=elevation) == expired
    for i in range(8):
        send("POST", body={**enrollment, "operation_id": f"quota-{i}"}, expect=201)
    send("POST", body={**enrollment, "operation_id": "quota-limit"}, expect=429)
    signed(origin, signer, "GET", "/projects/iam-fixture/nodes/example", actor=2, expect=(403, 404))
    decided = {
        state: send("POST", body={**enrollment, "operation_id": state, "principal": OPERATOR},
                    actor=1, expect=201)["request_id"]
        for state in ("approved", "denied")
    }
    for actor in range(4, 9):
        principal = fixture_principal(signer, actor)
        send("POST", body={**enrollment, "operation_id": "source-quota", "principal": principal},
             actor=actor, expect=201 if actor < 8 else 429)
    return decided


def seed_terminal_projections(state, decided):
    # IAM05 owns the actual approval endpoint. Seed terminal ledger rows while
    # the host is down to exercise signed reads after restart on both hosts.
    for database in Path(state).rglob("*"):
        if database.suffix not in (".sqlite", ".sqlite3"):
            continue
        with closing(sqlite3.connect(f"{database.as_uri()}?mode=rw", uri=True)) as db, db:
            if not db.execute("SELECT 1 FROM sqlite_schema WHERE name='deployment_iam_requests'").fetchone():
                continue
            for outcome, request in decided.items():
                result = db.execute(
                    """UPDATE deployment_iam_requests SET state=?,decided_by=?,decided_at=?,
                        link_secret=NULL,human_code=NULL WHERE request_id=? AND state='pending'""",
                    (outcome, COLD, int(time()), request),
                )
                assert result.rowcount == 1
            assert db.execute("SELECT count(*) FROM deployment_grants").fetchone() == (0,)
            now = int(time())
            rows = []
            for i in range(99):
                cancelled = i >= 97
                old = 96 <= i <= 97
                rows.append((f"{i + 1:048x}", ORIGIN, COLD, "iam-fixture", f"seed-{i}", "{}",
                             "0" * 64, now - 7200 if old else now, now - 7100 if old else now + 900,
                             "cancelled" if cancelled else "pending",
                             None if cancelled else f"{i + 1:064x}",
                             None if cancelled else f"{i + 1:020X}",
                             COLD if cancelled else None,
                             now - 7100 if old and cancelled else now if cancelled else None))
            db.executemany(
                """INSERT INTO deployment_iam_requests
                   (request_id,origin,principal,project,operation_id,document,request_sha256,
                    created_at,expires_at,state,link_secret,human_code,decided_by,decided_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", rows)

            return
    raise AssertionError("deployment request ledger not found")


def check_pruning(state):
    for database in Path(state).rglob("*"):
        if database.suffix not in (".sqlite", ".sqlite3"):
            continue
        with closing(sqlite3.connect(f"{database.as_uri()}?mode=rw", uri=True)) as db:
            if db.execute("SELECT 1 FROM sqlite_schema WHERE name='deployment_iam_requests'").fetchone():
                retained = db.execute(
                    """SELECT operation_id FROM deployment_iam_requests
                       WHERE operation_id IN ('seed-96','seed-97','seed-98')"""
                ).fetchall()
                assert retained == [("seed-98",)], retained
                return
    raise AssertionError("deployment request ledger not found")


def check_reserved_capacity(listener, signer):
    path = "/v1/deployment/requests"
    # Initialize the synthetic current epoch, then install a fixture grant.
    signed(listener, signer, "POST", "/v1/deployment/epochs", {
        "id": "fixture-epoch", "recipient": OPERATOR,
    }, actor=2, expect=201)
    body = {
        "operation_id": "reserved", "kind": "elevation", "origin": ORIGIN,
        "project": "iam-fixture", "principal": fixture_principal(signer, 9), "scope": "/task/example/",
        "permissions": ["read"], "duration_seconds": 600, "delegable": False,
        "reason": "Exercise reserved capacity",
    }
    denied = signed(listener, signer, "POST", path, body, actor=9, expect=429)
    assert denied["error"] == "access request quota reached", denied
    signed(listener, signer, "POST", path, {**body, "principal": OPERATOR}, actor=1, expect=201)


def check_terminal_projections(origin, signer, decided):
    for state, request in decided.items():
        route = f"/v1/deployment/requests/{request}"
        status = signed(origin, signer, "GET", route)
        assert status["state"] == state and "handoff" not in status
        signed(origin, signer, "GET", route, actor=2, expect=404)
        signed(origin, signer, "POST", route + "/cancel", {}, expect=409)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", choices=["sqlite", "workerd"])
    args = parser.parse_args()
    signer = build_signer()
    for name, launch in [("sqlite", native), ("workerd", suite_worker())]:
        if not args.host or args.host == name:
            with tempfile.TemporaryDirectory() as directory:
                state = Path(directory)
                fixed_origin = ORIGIN
                with launch(state, cold_root=COLD, advertised_origin=fixed_origin) as listener:
                    print(name, flush=True)
                    # The actual transport connects to the ephemeral loopback address
                    # while the fixture signature binds the stable advertised origin.
                    decided = exercise(listener, signer)
                seed_terminal_projections(state, decided)
                with launch(state, cold_root=REQUESTER, advertised_origin=fixed_origin) as listener:
                    # This must be the first authority request after rotation.
                    signed(listener, signer, "POST", "/v1/deployment/requests", {
                        "operation_id": "replaced-root", "kind": "enrollment", "origin": fixed_origin,
                        "project": "iam-fixture", "principal": COLD, "scope": "/task/example/",
                        "permissions": ["read"], "duration_seconds": 600, "delegable": False,
                        "reason": "A replaced cold root cannot request authority",
                    }, actor=3, expect=403)
                    check_reserved_capacity(listener, signer)
                    check_terminal_projections(listener, signer, decided)
                check_pruning(state)
