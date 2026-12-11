"""Run the signed staged follow-up approval test on disposable preview hosts.

Run with PYTHONPATH=qa python3 qa/workflow_staged_follow_up_approval.py.
Before the signed route exists each host must fail on the expected HTTP 200.
For the schema 77 to 78 upgrade, provide the prebuilt preview hosts from
schema 77 in STAGED_FOLLOW_UP_PREDECESSOR_NATIVE and STAGED_FOLLOW_UP_PREDECESSOR_WORKER.
The Worker value is a local Wrangler configuration pointing to a prebuilt shim.
"""

from base64 import b64decode
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from hashlib import sha256
import http.client
import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from threading import Barrier
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

import run
from rdf_revision_index import project_db, schema_version
from signing import authorize
from test_lifecycle_admission_rollback import project_snapshot
from test_lifecycle_staged_admission import (
    OPERATOR, ROOT, build_signer, qualification_worker_config, signed,
)
from workflow_preview_gate import BUILD, REVIEWER, SUGGESTION
from workflow_rework_profile import ISSUER, ONTOLOGY as PROPOSER, TECHNICAL

PROJECT = "/projects/staged-follow-up-review"
CHANGE_DOMAIN = b"tixology-staged-follow-up-change-v1\0"
RECEIPTS = "workflow_staged_follow_up_approvals"
REVIEWER_GRANT = "follow-up-reviewer"


def proposal_digest(change):
    canonical = json.dumps(change, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return sha256(CHANGE_DOMAIN + canonical.encode("utf-8")).hexdigest()


class SignedStagedFollowUpApproval(unittest.TestCase):
    def test_canonical_followup_digest(self):
        self.assertEqual(proposal_digest({
            "kind": "follow_up", "parent_id": "parent", "expected_version": 1,
            "id": "child", "title": "Café",
        }), "9052715f75a0809fc9cc00bcb90ea499302690fcea330d066e9355b74f9c9a0e")

    def test_signed_path_both_hosts(self):
        with TemporaryDirectory(prefix="staged-follow-up-approval-") as settings:
            settings = Path(settings)
            environment = {
                name: value for name, value in os.environ.items()
                if not name.startswith("TIXOLOGY_")
            }
            predecessors = (
                environment.get("STAGED_FOLLOW_UP_PREDECESSOR_NATIVE"),
                environment.get("STAGED_FOLLOW_UP_PREDECESSOR_WORKER"),
            )
            self.assertEqual(bool(predecessors[0]), bool(predecessors[1]), "Supply both predecessor hosts")
            environment.update(
                XDG_CONFIG_HOME=str(settings), XDG_STATE_HOME=str(settings),
                CLOUDFLARE_CF_FETCH_ENABLED="false",
                CLOUDFLARE_DEV_REGISTRY_PATH=str(settings / "registry"),
            )
            with patch.dict(os.environ, environment, clear=True):
                signer = build_signer()
                for host in ("native", "worker"):
                    with self.subTest(host=host), TemporaryDirectory(dir=settings) as state:
                        config = (
                            qualification_worker_config(ROOT, True, settings, {}, environment, {})
                            if host == "worker" else None
                        )

                        def open_host():
                            if host == "native":
                                return run.native(state, workflow_role_preview=True)
                            return run.worker(state, config=config)

                        def client(origin):
                            return lambda *args, **kwargs: signed(origin, signer, *args, **kwargs)

                        if predecessors[0]:
                            with TemporaryDirectory(dir=settings) as upgrade_state:
                                upgrade_state = Path(upgrade_state)
                                predecessor = (
                                    run.native(upgrade_state, executable=Path(predecessors[0]))
                                    if host == "native"
                                    else run.worker(upgrade_state, config=Path(predecessors[1]))
                                )
                                candidate = (
                                    run.native(upgrade_state, workflow_role_preview=True)
                                    if host == "native"
                                    else run.worker(upgrade_state, config=config)
                                )
                                self.assert_upgrade(predecessor, candidate, client, upgrade_state)
                        with open_host() as origin:
                            send = client(origin)
                            self.seed(send)
                            replays = []
                            for parent in ("managed", "standalone"):
                                with self.subTest(parent=parent):
                                    replays.append(self.exercise(send, state, parent))
                            if len(replays) != 2:
                                continue
                            self.assert_legacy_control(send, state)
                            self.assert_competing_reviews(send)
                            self.assert_split_grants_and_occupied_child(send, state)
                            rollback = [self.prepare(send, parent, "rollback") for parent in ("managed", "standalone")]
                        self.assert_storage_fences(state)
                        self.assert_restart_and_rollback(open_host, client, state, replays, rollback)
                        if host == "native":
                            default = run.native(state, workflow_role_preview=False)
                        else:
                            default_config = qualification_worker_config(ROOT, False, settings, {}, environment, {})
                            default = run.worker(state, config=default_config)
                        with default as origin:
                            self.assert_default_gate(origin, signer, client(origin), state)

    def assert_upgrade(self, predecessor, candidate, client, state):
        with predecessor as origin:
            send = client(origin)
            self.seed(send)
            _, _, legacy_route, _, _ = self.prepare(send, "standalone", "upgrade-old")
            before = send("POST", legacy_route + "/approve", {}, actor=2, raw=True)
            _, pending, proposal_route, route, body = self.prepare(send, "managed", "upgrade-unreviewed")
        with closing(sqlite3.connect(project_db(state))) as db:
            self.assertEqual(schema_version(db), 77)
            self.assertIsNone(db.execute("SELECT 1 FROM sqlite_schema WHERE name = ?", (RECEIPTS,)).fetchone())
        with candidate as origin:
            send = client(origin)
            self.assertEqual(send("POST", legacy_route + "/approve", {}, actor=2, raw=True), before)
            self.assertEqual(send("GET", proposal_route, actor=2), pending)
            receipt = send("POST", route, body, actor=2, raw=True)
            self.assertEqual(send("POST", route, body, actor=2, raw=True), receipt)
        with closing(sqlite3.connect(project_db(state))) as db:
            self.assertEqual(schema_version(db), 78)
            self.assertEqual(db.execute(f"SELECT proposal_id FROM {RECEIPTS}").fetchall(), [(pending["id"],)])
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchall(), [("ok",)])
            self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])

    def assert_default_gate(self, origin, signer, send, state):
        _, proposal, proposal_route, route, body = self.prepare(send, "managed", "default-gate")
        before = project_snapshot(state)
        request = json.dumps(body, separators=(",", ":")).encode()
        token = authorize(signer, origin, "POST", route, request, f"{2:064x}")
        event_id = json.loads(b64decode(token.split()[1]))["id"]
        location = urlsplit(origin)
        with closing(http.client.HTTPConnection(location.hostname, location.port, timeout=10)) as conn:
            conn.request("POST", route, request, {
                "Authorization": token, "Content-Type": "application/json",
            })
            response = conn.getresponse()
            self.assertEqual((response.status, json.loads(response.read())), (404, {"error": "route not found"}))
        self.assertEqual(send("GET", proposal_route, actor=2), proposal)
        self.assertEqual(project_snapshot(state), before)
        with closing(sqlite3.connect(project_db(state))) as db:
            self.assertIsNone(db.execute("SELECT 1 FROM consumed_events WHERE id = ?", (event_id,)).fetchone())

    def seed(self, send):
        send("POST", PROJECT + "/bootstrap", {"recipient": OPERATOR}, expected=201)
        send("POST", PROJECT + "/phases", {
            "id": "managed-phase", "path": "/task/managed/",
        }, expected=201)
        for name in ("managed", "standalone"):
            send("POST", PROJECT + "/nodes", {
                "id": name, "path": f"/task/{name}/", "title": f"{name} parent",
            }, expected=201)
        for grant, recipient, actions in (
            ("follow-up-proposer", PROPOSER, ["read", "suggest"]),
            (REVIEWER_GRANT, REVIEWER, ["read", "approve"]),
            ("follow-up-alternative", REVIEWER, ["read", "approve"]),
            ("follow-up-competing-read", TECHNICAL, ["read"]),
            ("follow-up-competing", TECHNICAL, ["write"]),
        ):
            send("POST", PROJECT + "/grants", {
                "id": grant, "parent_id": "root-task", "recipient": recipient,
                "branch": "/task/", "actions": actions, "delegable": False,
            }, expected=201)
        send("POST", PROJECT + "/phases/authority", {"grant": REVIEWER_GRANT}, expected=201)

    def prepare(self, send, parent, suffix="follow-up"):
        task_id = f"{parent}-{suffix}"
        proposal = send("POST", PROJECT + "/proposals", {
            "kind": "follow_up", "parent_id": parent, "expected_version": 1,
            "id": task_id, "title": "Signed follow-up",
        }, actor=4, expected=201)
        self.assertEqual(proposal["outcome"], "pending")
        proposal_route = f"{PROJECT}/proposals/{proposal['id']}"
        route = proposal_route + "/staged/approve"
        body = {
            "proposal_digest": proposal_digest(proposal["change"]),
            "review_grant_id": REVIEWER_GRANT,
            "enrollment_issuer": ISSUER,
            "idempotency_key": f"{task_id}-approval",
        }
        return task_id, proposal, proposal_route, route, body

    def exercise(self, send, state, parent):
        task_id, proposal, proposal_route, route, body = self.prepare(send, parent)
        before = project_snapshot(state)
        try:
            receipt = send("POST", route, body, actor=2, raw=True)
        except AssertionError:
            # Verify that a failed staged approval cannot create or dispose anything.
            self.assertEqual(send("GET", proposal_route, actor=2), proposal)
            self.assertEqual(project_snapshot(state), before)
            raise
        evidence = json.loads(receipt)
        self.assertEqual(evidence["proposal_id"], proposal["id"])
        self.assertEqual(evidence["proposal_digest"], body["proposal_digest"])
        self.assertEqual(evidence["outcome"], "approved")
        self.assertEqual(evidence["reviewer"], REVIEWER)
        self.assertEqual(evidence["grant_id"], REVIEWER_GRANT)
        self.assertEqual(evidence["enrollment_issuer"], ISSUER)
        self.assertEqual(evidence["result"], {
            "task_id": task_id, "node_version": 1, "work_revision": 1,
        })
        self.assertEqual(send("POST", route, body, actor=2, raw=True), receipt)
        task = f"{PROJECT}/tasks/{task_id}"
        self.assertIsNone(send("GET", task + "/workflow", actor=2)["workflow"])
        self.assertNotIn(task_id, [row["id"] for row in send("GET", PROJECT + "/tasks/ready")])
        send("POST", task + "/claim", {"lease_seconds": 30}, expected=409)
        self.assertEqual(send("GET", proposal_route, actor=2)["resulting_revisions"], [
            {"id": task_id, "version": 1},
        ])
        with closing(sqlite3.connect(project_db(state))) as db:
            self.assertEqual(db.execute(
                "SELECT accepted_at, accepted_by, accepted_implicitly FROM nodes WHERE id = ?", (task_id,),
            ).fetchone(), (None, None, 0))

        other = self.prepare(send, parent, "key-reuse")
        _, other_proposal, _, other_route, other_body = other
        durable = project_snapshot(state)
        for selected_route, request, actor, status in (
            (route, dict(reversed(list(body.items()))), 2, 409),
            (route, {**body, "idempotency_key": f"{task_id}-other"}, 2, 409),
            (route, {**body, "review_grant_id": "follow-up-alternative"}, 2, 409),
            (route, body, 5, 403),
            (other_route, {**other_body, "idempotency_key": body["idempotency_key"]}, 2, 409),
            (other_route, {**other_body, "proposal_digest": "0" * 64}, 2, 409),
            (other_route, {**other_body, "enrollment_issuer": PROPOSER}, 2, 403),
            (other_route, {**other_body, "enrollment_issuer": REVIEWER}, 2, 403),
            (other_route, {**other_body, "enrollment_issuer": OPERATOR}, 2, 403),
            (other_route, {**other_body, "review_grant_id": "absent-grant"}, 2, 403),
        ):
            with self.subTest(denial=(selected_route, actor, status)):
                send("POST", selected_route, request, actor=actor, expected=status)
                self.assertEqual(project_snapshot(state), durable)
        self.assertEqual(send("GET", f"{PROJECT}/proposals/{other_proposal['id']}", actor=2)["outcome"], "pending")

        # Explicit generic acceptance semantics are unchanged. The newly stored
        # witness cannot satisfy the legacy intake despite a valid legacy pin.
        send("POST", task + "/accept", {"workflow_digest": SUGGESTION})
        before_intake = project_snapshot(state)
        denied = send("POST", task + "/workflow/events", {
            "workflow_digest": SUGGESTION, "expected_state": BUILD + "suggestion-review",
            "transition": BUILD + "accept-suggestion-transition", "expected_revision": 1,
            "proposal_id": proposal["id"], "idempotency_key": f"{task_id}-legacy-intake",
        }, actor=2, expected=409)
        self.assertEqual(denied, {"error": "staged follow-up approval requires staged suggestion intake"})
        self.assertEqual(project_snapshot(state), before_intake)
        return route, body, receipt

    def assert_legacy_control(self, send, state):
        for parent in ("managed", "standalone"):
            task_id, proposal, proposal_route, staged_route, staged_body = self.prepare(send, parent, "legacy")
            approved = send("POST", proposal_route + "/approve", {}, actor=2, raw=True)
            self.assertEqual(send("POST", proposal_route + "/approve", {}, actor=2, raw=True), approved)
            self.assertEqual(json.loads(approved)["resulting_revisions"], [{"id": task_id, "version": 1}])
            before = project_snapshot(state)
            send("POST", staged_route, staged_body, actor=2, expected=409)
            self.assertEqual(project_snapshot(state), before)
            with closing(sqlite3.connect(project_db(state))) as db:
                implicit, = db.execute(
                    "SELECT accepted_implicitly FROM nodes WHERE id = ?", (task_id,),
                ).fetchone()
                self.assertEqual(implicit, int(parent == "standalone"))
                self.assertEqual(db.execute(
                    f"SELECT * FROM {RECEIPTS} WHERE proposal_id = ?", (proposal["id"],),
                ).fetchall(), [])
            if parent == "managed":
                task = f"{PROJECT}/tasks/{task_id}"
                send("POST", task + "/accept", {"workflow_digest": SUGGESTION})
                body = {
                    "workflow_digest": SUGGESTION, "expected_state": BUILD + "suggestion-review",
                    "transition": BUILD + "accept-suggestion-transition", "expected_revision": 1,
                    "proposal_id": proposal["id"], "idempotency_key": "legacy-intake",
                }
                old = send("POST", task + "/workflow/events", body, actor=2, raw=True)
                self.assertEqual(send("POST", task + "/workflow/events", body, actor=2, raw=True), old)
                self.assertEqual(send("GET", task + "/workflow", actor=2)["workflow"]["state"], BUILD + "enrollment")

    def assert_competing_reviews(self, send):
        _, proposal, proposal_route, route, body = self.prepare(send, "managed", "competing")
        ready = Barrier(2)

        def review(actor, grant):
            ready.wait(timeout=5)
            try:
                response = send("POST", route, {**body, "review_grant_id": grant}, actor=actor)
            except AssertionError as error:
                method, path, expected, actual, reply = error.args[0]
                self.assertEqual((method, path, expected, actual), ("POST", route, 200, 409))
                self.assertEqual(reply, {"error": "proposal already reviewed"})
                return None
            return response

        with ThreadPoolExecutor(max_workers=2) as executor:
            first = executor.submit(review, 2, REVIEWER_GRANT)
            second = executor.submit(review, 5, "follow-up-competing")
            winners = [result for result in (first.result(), second.result()) if result is not None]
        winner, = winners
        self.assertEqual(winner["proposal_id"], proposal["id"])
        self.assertEqual(send("GET", proposal_route)["reviewer"], winner["reviewer"])

    def assert_split_grants_and_occupied_child(self, send, state):
        _, _, _, route, body = self.prepare(send, "managed", "split-grants")
        receipt = send("POST", route, {**body, "review_grant_id": "follow-up-competing"}, actor=5)
        self.assertEqual(receipt["reviewer"], TECHNICAL)
        self.assertEqual(receipt["grant_id"], "follow-up-competing")
        self.assertEqual(receipt["authority_lineage"][0], {
            "id": "follow-up-competing", "parent_id": "root-task",
            "issuer": OPERATOR, "recipient": TECHNICAL,
        })

        task_id, pending, proposal_route, route, body = self.prepare(send, "managed", "occupied")
        send("POST", PROJECT + "/nodes", {
            "id": task_id, "title": "Existing child", "path": f"/task/managed/{task_id}/",
        }, expected=201)
        before = project_snapshot(state)
        send("POST", route, body, actor=2, expected=409)
        self.assertEqual(send("GET", proposal_route, actor=2), pending)
        self.assertEqual(project_snapshot(state), before)

    def assert_storage_fences(self, state):
        with closing(sqlite3.connect(project_db(state))) as db:
            db.execute("PRAGMA foreign_keys=ON")
            first = db.execute(f"SELECT proposal_id FROM {RECEIPTS} ORDER BY proposal_id LIMIT 1").fetchone()
            self.assertIsNotNone(first)
            for sql in (
                f"UPDATE {RECEIPTS} SET request_id = request_id WHERE proposal_id = ?",
                f"DELETE FROM {RECEIPTS} WHERE proposal_id = ?",
                f"INSERT OR REPLACE INTO {RECEIPTS} SELECT * FROM {RECEIPTS} WHERE proposal_id = ?",
                "INSERT OR REPLACE INTO proposals SELECT * FROM proposals WHERE id = ?",
            ):
                with self.subTest(sql=sql), self.assertRaises(sqlite3.IntegrityError):
                    db.execute(sql, first)
            db.rollback()

    def assert_restart_and_rollback(self, open_host, client, state, replays, rollback):
        with closing(sqlite3.connect(project_db(state))) as db:
            db.execute(f"""CREATE TRIGGER qa_rollback_staged_follow_up
                BEFORE INSERT ON {RECEIPTS} BEGIN SELECT RAISE(ABORT, 'fixture rollback'); END""")
            db.commit()
        with open_host() as origin:
            send = client(origin)
            for previous_route, previous_body, receipt in replays:
                self.assertEqual(send("POST", previous_route, previous_body, actor=2, raw=True), receipt)
            for _, proposal, proposal_route, route, body in rollback:
                before = project_snapshot(state)
                send("POST", route, body, actor=2, expected=500)
                self.assertEqual(send("GET", proposal_route, actor=2), proposal)
                self.assertEqual(project_snapshot(state), before)
        with closing(sqlite3.connect(project_db(state))) as db:
            db.execute("DROP TRIGGER qa_rollback_staged_follow_up")
            db.commit()
        with open_host() as origin:
            send = client(origin)
            for _, _, _, route, body in rollback:
                receipt = send("POST", route, body, actor=2, raw=True)
                self.assertEqual(send("POST", route, body, actor=2, raw=True), receipt)
            send("POST", PROJECT + f"/grants/{REVIEWER_GRANT}/revoke", {})
            for _, _, proposal_route, route, body in rollback:
                before = project_snapshot(state)
                send("POST", route, body, actor=2, expected=403)
                self.assertEqual(project_snapshot(state), before)
                self.assertEqual(send("GET", proposal_route, actor=2)["outcome"], "approved")


if __name__ == "__main__":
    unittest.main()
