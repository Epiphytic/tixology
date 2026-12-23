"""Exercise signed authority requests on disposable native and workerd ledgers."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import sqlite3
from pathlib import Path
import tempfile
from time import perf_counter, sleep, time

from run import native, suite_worker
from signing import OPERATOR, authorize, build_signer
from contextlib import closing
from urllib.parse import urlsplit
import http.client
import json

ORIGIN = "http://iam-fixture.test"


def signed(listener, signer, method, target, body=None, *, actor=1, expect=200, with_status=False):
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
        if (target in {"/v1/deployment/agents", "/v1/deployment/home"}
                or target.startswith(("/v1/deployment/agents/", "/v1/deployment/home/", "/projects/home-"))):
            assert response.getheader("Cache-Control") == "private, no-store", (target, response.status)
        if response.status < 400 and (
            target.startswith("/v1/deployment/requests")
            or target in {"/v1/deployment/grants/list", "/v1/deployment/grants/preview",
                          "/v1/deployment/grants/commit"}
        ):
            assert response.getheader("Cache-Control") == "private, no-store"
        assert response.status in (expect if isinstance(expect, tuple) else (expect,)), (target, response.status, reply)
        return (response.status, reply) if with_status else reply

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


def check_decision_audit(state, signer):
    for database in Path(state).rglob("*"):
        if database.suffix not in (".sqlite", ".sqlite3"):
            continue
        with closing(sqlite3.connect(f"{database.as_uri()}?mode=rw", uri=True)) as db:
            if not db.execute("SELECT 1 FROM sqlite_schema WHERE name='deployment_iam_decisions'").fetchone():
                continue
            audit = db.execute(
                """SELECT a.operation_id,a.decision,a.actor,a.parent_id,a.recipient,
                          a.project,a.scope,a.event_id,a.grant_id,a.receipt,
                          r.link_secret,r.human_code
                   FROM deployment_iam_decisions a JOIN deployment_iam_requests r USING(request_id)
                   ORDER BY a.operation_id"""
            ).fetchall()
            assert [(row[0], row[1]) for row in audit] == [
                ("collision", "denied"), ("decision-approval", "approved"),
                ("deny", "denied"), ("deny-partial-scope", "approved"),
            ]
            assert len({row[7] for row in audit}) == 4
            partial_reviewer = fixture_principal(signer, 4)
            for operation, result, actor, parent, recipient, project, scope, _, grant, receipt, link, code in audit:
                expected = ((partial_reviewer, "partial-scope") if operation == "deny-partial-scope"
                            else (OPERATOR, "fixture-epoch"))
                assert (actor, parent) == expected
                assert (recipient, project, scope) == (REQUESTER, "iam-fixture", "/task/example/child/")
                assert (grant is not None) == (result == "approved")
                assert link is None and code is None
                assert "handoff" not in json.loads(receipt)["request"]
            try:
                db.execute("DELETE FROM deployment_iam_decisions")
            except sqlite3.IntegrityError as error:
                assert "immutable" in str(error)
            else:
                raise AssertionError("decision audit accepted deletion")
            return
    raise AssertionError("deployment decision ledger not found")


def exercise_decisions(listener, signer):
    path = "/v1/deployment/requests"
    authority = "/v1/deployment"
    signed(listener, signer, "POST", authority + "/epochs", {
        "id": "fixture-epoch", "recipient": OPERATOR,
    }, actor=3, expect=201)

    def create(operation_id, **options):
        return signed(listener, signer, "POST", path, {
            "operation_id": operation_id, "kind": "elevation", "origin": ORIGIN,
            "project": "iam-fixture", "principal": REQUESTER, "scope": "/task/example/",
            "permissions": ["read", "claim"], "duration_seconds": 600, "delegable": False,
            "reason": "Exercise reviewed access", **options,
        }, actor=2, expect=201)

    def preview(proof, proposal=None, *, actor=1, expect=200):
        body = {"proof": proof}
        if proposal is not None:
            body["proposal"] = proposal
        return signed(listener, signer, "POST", path + "/preview", body, actor=actor, expect=expect)

    def decision(proof, operation_id, outcome="approved"):
        review = preview(proof, proposal)
        return {"proof": proof, "proposal": proposal, "review_digest": review["review_digest"],
                "decision": outcome, "operation_id": operation_id}

    def decide(command, *, expect=201, with_status=False):
        return signed(listener, signer, "POST", path + "/decisions", command,
                      expect=expect, with_status=with_status)

    def status(created):
        return signed(listener, signer, "GET", f"{path}/{created['request_id']}", actor=2)["state"]

    def handoff(created):
        return {"kind": "code", "value": created["handoff"]["code"]}

    def effective(created, *, actor=2, expect=200):
        return signed(listener, signer, "GET", f"{path}/{created['request_id']}/effective",
                      actor=actor, expect=expect)

    created = create("decision-request")
    proof = handoff(created)
    listed = signed(listener, signer, "POST", path + "/pending", {"project": "iam-fixture"})
    assert listed["requests"] == [{k: v for k, v in created.items() if k != "handoff"}]
    assert listed["next_after"] is None
    signed(listener, signer, "POST", path + "/pending", {"project": "iam-fixture"}, actor=2, expect=404)
    by_id = {"kind": "request_id", "value": created["request_id"]}
    assert preview(by_id)["request"] == listed["requests"][0]
    preview(by_id, actor=4, expect=404)
    preview(proof, actor=2, expect=404)
    discovery = preview(proof)
    assert discovery["request"]["request_id"] == created["request_id"]
    assert discovery["current_access"] == []
    assert discovery["requested_delta"]["permissions"] == ["read", "claim"]
    assert [parent["id"] for parent in discovery["eligible_parents"]] == ["fixture-epoch"]
    proposal = {"parent_id": "fixture-epoch", "scope": "/task/example/child/",
                "permissions": ["read"], "expires_at": int(time()) + 300, "delegable": False}
    preview(proof, {**proposal, "scope": "/task/"}, expect=400)
    preview(proof, {**proposal, "permissions": ["write"]}, expect=400)
    preview(proof, {**proposal, "delegable": True}, expect=400)
    preview(proof, {**proposal, "expires_at": int(time()) + 900}, expect=400)
    wrong_tree = create("request-wrong-tree", scope="/history/example/")
    preview(handoff(wrong_tree), {
        **proposal, "scope": "/history/example/", "permissions": ["claim"],
    }, expect=400)
    signed(listener, signer, "POST", f"{path}/{wrong_tree['request_id']}/cancel", {}, actor=2)
    command = decision(proof, "decision-approval")
    decide({**command, "review_digest": "0" * 64}, expect=409)
    assert status(created) == "pending"
    with ThreadPoolExecutor(4) as pool:
        receipts = list(pool.map(lambda _: decide(command, expect=(200, 201), with_status=True), range(4)))
    assert sorted(status_code for status_code, _ in receipts) == [200, 200, 200, 201]
    winner = receipts[0][1]
    assert all(receipt == winner for _, receipt in receipts)
    assert winner["request"]["state"] == "approved"
    assert decide(command, expect=200) == winner
    replay = {k: v for k, v in command.items() if k not in ("proof", "proposal")}
    assert decide(replay, expect=200) == winner
    decide({**command, "decision": "denied"}, expect=409)
    decide({**command, "proof": by_id}, expect=409)
    decide({**command, "operation_id": "second-decision"}, expect=409)
    preview(proof, expect=404)
    assert status(created) == "approved"
    assert effective(created)["grant"] == winner["grant"]
    effective(created, actor=4, expect=404)
    covered = create("request-covered", scope="/task/example/child/", duration_seconds=60)
    delta = preview(handoff(covered))["requested_delta"]
    assert delta["permissions"] == ["claim"]
    signed(listener, signer, "POST", f"{path}/{covered['request_id']}/cancel", {}, actor=2)
    grant_id = winner["grant"]["id"]
    signed(listener, signer, "POST", f"{authority}/grants/{grant_id}/revoke", {}, actor=3)
    assert effective(created)["grant"] is None

    for parent, branch, actions in [
        ("partial-scope", "/task/example/child/", ["read", "claim"]),
        ("partial-permissions", "/task/example/", ["read"]),
    ]:
        signed(listener, signer, "POST", authority + "/grants", {
            "id": parent, "parent_id": "fixture-epoch", "recipient": fixture_principal(signer, 4),
            "project": "iam-fixture", "branch": branch, "actions": actions, "delegable": True,
        }, expect=201)
        pending = create("request-" + parent)
        partial_proof = handoff(pending)
        partial_proposal = {**proposal, "parent_id": parent}
        review = preview(partial_proof, partial_proposal, actor=4)
        assert review["can_deny"] is False
        partial_decision = {
            "proof": partial_proof, "proposal": partial_proposal, "decision": "denied",
            "operation_id": "deny-" + parent, "review_digest": review["review_digest"],
        }
        signed(listener, signer, "POST", path + "/decisions", partial_decision, actor=4, expect=403)
        assert status(pending) == "pending"
        preview(partial_proof)
        if parent == "partial-scope":
            approved = signed(listener, signer, "POST", path + "/decisions", {
                **partial_decision, "decision": "approved",
            }, actor=4, expect=201)
            assert approved["grant"]["scope"] == partial_proposal["scope"]
            assert approved["grant"]["permissions"] == ["read"]
            signed(listener, signer, "POST", f"{authority}/grants/{approved['grant']['id']}/revoke", {}, actor=3)
        else:
            signed(listener, signer, "POST", f"{path}/{pending['request_id']}/cancel", {}, actor=2)

    denied = create("request-denied")
    assert decide(decision({"kind": "request_id", "value": denied["request_id"]}, "deny", "denied"))["grant"] is None
    assert status(denied) == "denied"

    collision = create("request-collision")
    collision_id = "iam-" + collision["request_id"]
    common = {"id": collision_id, "parent_id": "fixture-epoch", "recipient": REQUESTER,
              "project": "iam-fixture", "branch": "/task/example/child/", "actions": ["read"],
              "expires_at": proposal["expires_at"], "delegable": False}
    signed(listener, signer, "POST", authority + "/grants", common, expect=400)
    signed(listener, signer, "POST", authority + "/roles", {**common, "role": "custom"}, expect=400)
    signed(listener, signer, "POST", authority + "/roles", {
        "id": collision_id, "recipient": REQUESTER, "role": "deployment-superuser",
    }, actor=3, expect=400)
    signed(listener, signer, "POST", authority + "/epochs", {
        "id": collision_id, "recipient": REQUESTER,
    }, actor=3, expect=400)
    expires = create("request-expires", request_ttl_seconds=3)
    expired_command = decision(handoff(expires), "expiry")
    sleep(3.1)
    decide(expired_command, expect=409)
    assert status(expires) == "expired"

    stale = create("request-stale")
    stale_command = decision(handoff(stale), "stale")
    return collision, proposal, stale, stale_command


def seed_reserved_collision(state, collision):
    for database in Path(state).rglob("*"):
        if database.suffix not in (".sqlite", ".sqlite3"):
            continue
        with closing(sqlite3.connect(f"{database.as_uri()}?mode=rw", uri=True)) as db, db:
            if not db.execute("SELECT 1 FROM sqlite_schema WHERE name='deployment_iam_decisions'").fetchone():
                continue
            # Simulate a legacy row in the now-reserved namespace. The host is stopped.
            inserted = db.execute(
                """INSERT INTO deployment_grants
                   (generation,id,token,parent_id,issuer,recipient,project,branch,actions,delegable,depth)
                   SELECT generation,?,lower(hex(randomblob(32))),id,recipient,recipient,
                          'iam-fixture','/task/example/child/',1,0,depth+1
                   FROM deployment_grants WHERE id='fixture-epoch'""",
                ("iam-" + collision["request_id"],),
            )
            assert inserted.rowcount == 1
            return
    raise AssertionError("deployment decision ledger not found")


def check_rollback_and_revocation(listener, signer, collision, proposal, stale, stale_command):
    path = "/v1/deployment/requests"
    proof = {"kind": "code", "value": collision["handoff"]["code"]}
    preview = {"proof": proof, "proposal": proposal}
    review = signed(listener, signer, "POST", path + "/preview", preview)
    command = {**preview, "review_digest": review["review_digest"],
               "decision": "approved", "operation_id": "collision"}
    signed(listener, signer, "POST", path + "/decisions", command, expect=409)
    resource = f"{path}/{collision['request_id']}"
    assert signed(listener, signer, "GET", resource, actor=2)["state"] == "pending"
    signed(listener, signer, "POST", path + "/preview", preview)
    assert signed(listener, signer, "GET", resource + "/effective", actor=2)["grant"] is None
    # A successful denial under the same operation ID proves the failed approval left no audit entry.
    replacement = signed(listener, signer, "POST", path + "/decisions", {**command, "decision": "denied"}, expect=201)
    assert replacement["request"]["state"] == "denied"
    signed(listener, signer, "POST", "/v1/deployment/grants/fixture-epoch/revoke", {}, actor=3)
    signed(listener, signer, "POST", path + "/decisions", stale_command, expect=409)
    assert signed(listener, signer, "GET", f"{path}/{stale['request_id']}", actor=2)["state"] == "pending"
    signed(listener, signer, "POST", path + "/preview", {"proof": stale_command["proof"]}, expect=404)


def exercise_administration(listener, signer):
    base = "/v1/deployment/grants"
    project = "iam-fixture"
    expires_at = int(time()) + 600

    def send(route, body, *, actor=1, expect=200):
        return signed(listener, signer, "POST", base + route, body, actor=actor, expect=expect)

    def change(action, value):
        return {"project": project, "change": {"action": action, "input": value}}

    def commit(payload, *, actor=1):
        digest = send("/preview", payload, actor=actor)["review_digest"]
        return send("/commit", {**payload, "review_digest": digest}, actor=actor,
                    expect=200 if payload["change"]["action"] == "revoke" else 201)

    target = urlsplit(listener)
    with closing(http.client.HTTPConnection(target.hostname, target.port, timeout=10)) as connection:
        connection.request("POST", base + "/list", json.dumps({"project": project}))
        assert connection.getresponse().status == 401

    bootstrap = change("role", {"id": "first", "recipient": OPERATOR,
                                "role": "deployment-superuser"})
    commit(bootstrap, actor=3)
    grant = change("grant", {
        "id": "read-example", "parent_id": "first", "recipient": REQUESTER, "project": project,
        "branch": "/task/example/", "actions": ["read"], "expires_at": expires_at, "delegable": False,
    })
    send("/preview", grant, actor=2, expect=403)
    review = send("/preview", grant)
    assert review["current_grant"] is None
    assert review["proposed_grant"]["permissions"] == ["read"]
    send("/commit", {**grant, "review_digest": "0" * 64}, expect=409)
    assert [item["id"] for item in send("/list", {"project": project})["grants"]] == ["first"]
    commit(grant)
    assert [item["id"] for item in send("/list", {"project": project}, actor=2)["grants"]] == ["read-example"]
    assert [item["id"] for item in send("/list", {"project": "other"}, actor=2)["grants"]] == []
    assert send("/list", {"project": project, "after": "first"})["grants"][0]["id"] == "read-example"

    revoke = change("revoke", "read-example")
    send("/preview", revoke, actor=2, expect=403)
    send("/preview", {**revoke, "project": "other"}, expect=403)
    old = send("/preview", revoke)["review_digest"]
    delegate = change("role", {"id": "second", "parent_id": "first", "recipient": REQUESTER,
                               "role": "deployment-superuser"})
    commit(delegate)
    send("/commit", {**revoke, "review_digest": old}, expect=409)
    commit(revoke)
    assert {item["id"] for item in send("/list", {"project": project}, actor=2)["grants"]} == {"first", "second"}
    send("/preview", revoke, expect=409)
    commit(change("revoke", "second"))
    assert send("/list", {"project": project}, actor=2)["grants"] == []
    for number in range(33):
        signed(listener, signer, "POST", base, {
            **grant["change"]["input"], "id": f"paging-{number:02}",
        }, expect=201)
    start = perf_counter()
    first_page = send("/list", {"project": project})
    second_page = send("/list", {"project": project, "after": first_page["next_after"]})
    elapsed = perf_counter() - start
    assert len(first_page["grants"]) == 32
    assert [row["id"] for row in second_page["grants"]] == ["paging-31", "paging-32"]
    assert second_page["next_after"] is None
    print(f"Signed administration and two list pages for 34 grants verified in {elapsed:.3f}s",
          flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", choices=["sqlite", "workerd"])
    parser.add_argument("--admin-only", action="store_true")
    args = parser.parse_args()
    signer = build_signer()
    for name, launch in [("sqlite", native), ("workerd", suite_worker())]:
        if not args.host or args.host == name:
            with tempfile.TemporaryDirectory() as directory:
                with launch(Path(directory), cold_root=COLD, advertised_origin=ORIGIN) as listener:
                    print(name, flush=True)
                    exercise_administration(listener, signer)
            if args.admin_only:
                continue
            with tempfile.TemporaryDirectory() as directory:
                state = Path(directory)
                with launch(state, cold_root=COLD, advertised_origin=ORIGIN) as listener:
                    collision, proposal, stale, stale_command = exercise_decisions(listener, signer)
                seed_reserved_collision(state, collision)
                with launch(state, cold_root=COLD, advertised_origin=ORIGIN) as listener:
                    check_rollback_and_revocation(listener, signer, collision, proposal, stale, stale_command)
                check_decision_audit(state, signer)
            with tempfile.TemporaryDirectory() as directory:
                state = Path(directory)
                fixed_origin = ORIGIN
                with launch(state, cold_root=COLD, advertised_origin=fixed_origin) as listener:
                    print(name, flush=True)
                    # The actual transport connects to the ephemeral loopback address
                    # while the fixture signature binds the stable advertised origin.
                    # Fixed-hour source quota must run within one fixture hour.
                    remaining = 3600 - time() % 3600
                    if remaining < 15:
                        sleep(remaining + 0.1)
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
