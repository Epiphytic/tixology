"""Check the operator workflow with deterministic, in-memory signed API responses."""

import contextlib
from copy import deepcopy
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import dashboard_live_qualification as runner
import test_dev_command_history

FIXTURE_REVISION = "4" * 40


class StagedService:
    def __init__(self):
        self.keys = dict(operator="a" * 64, worker="b" * 64, reader="c" * 64)
        self.nodes = {"fixture-parent": {"id": "fixture-parent", "path": "/task/fixture-parent/"}}
        self.grants = {}
        self.calls = []
        self.denied = []
        self.leak = None
        self.depth = 3
        self.lose_handoff = False
        self.handoffs = {}
        self.handoff_attempts = []

    def __call__(self, actor, *args, body=None):
        self.calls.append((actor, args))
        if args == ("pubkey",):
            return self.keys[actor]
        if args[0] == "read":
            return self.nodes[args[1]]
        if args == ("handoff", "-"):
            encoded = json.dumps(body, sort_keys=True)
            self.handoff_attempts.append(encoded)
            key = body["idempotency_key"]
            if key not in self.handoffs:
                grant, = body["grants"]
                grant = dict(grant, issuer=self.keys[actor], recipient=body["assignee"],
                             revoked_at=None, tree="task", depth=self.depth)
                task = dict(body["task"], assignee=body["assignee"], status="ready")
                self.nodes[task["id"]] = {**task, "status": "open"}
                self.grants[grant["id"]] = grant
                self.handoffs[key] = encoded, deepcopy(dict(task=task, grants=[grant]))
                if self.lose_handoff:
                    raise runner.CommandFailed("handoff response lost")
            original, receipt = self.handoffs[key]
            if original != encoded:
                raise runner.CommandFailed("different request bytes", status=409)
            return deepcopy(receipt)
        method, route = args[1:]
        if route == "/nodes":
            self.nodes[body["id"]] = body
            return body
        if route == "/grants?replay=exact":
            grant = dict(body, issuer=self.keys[actor], revoked_at=None, tree="task", depth=self.depth)
            if grant["id"] in self.grants:
                return self.grants[grant["id"]]
            self.grants[grant["id"]] = grant
            return grant
        if route.startswith("/grants/"):
            grant = self.grants[route.split("/")[2]]
            grant["revoked_at"] = 321
            return {"id": grant["id"], "revoked_at": 321}
        ticket = route.split("/")[2]
        if ticket in ("dashboard-command-history-qualification", "b2-codex-startup-receipt-missing"):
            if self.leak == (actor, route):
                return {"id": ticket, "status": "open"}
            self.denied.append((actor, route, ()))
            raise runner.CommandFailed("signed denial", status=404)
        node = self.nodes[ticket]
        if actor == "operator" and route.endswith("/status"):
            return dict(id=ticket, path=node["path"], status=node["status"])
        active = tuple(grant["branch"] for grant in self.grants.values()
                       if grant["recipient"] == self.keys[actor] and grant["revoked_at"] is None)
        if node["path"] not in active and self.leak != (actor, route):
            self.denied.append((actor, route, active))
            raise runner.CommandFailed("signed denial", status=404)
        row = {"event_id": ticket, "run_id": ticket}
        if route.endswith("/command-executions"):
            return {"graph": {"@graph": [row]}, "next_cursor": None}
        if route.endswith("/latest"):
            return {"graph": {"@graph": [row]}}
        return {"latest_command_execution": {"entry": row}}


class DashboardLiveQualification(unittest.TestCase):
    def setUp(self):
        state = tempfile.TemporaryDirectory(dir=runner.ROOT)
        self.addCleanup(state.cleanup)
        self.path = Path(state.name) / "evidence.json"
        self.service = StagedService()
        self.plan = runner.Plan("fixture-parent", "fixture-parent-grant", "case123")
        self.launched = []

    def work(self, ticket, sibling, signer, modes, grant_id, branch):
        self.assertEqual(signer, self.service.keys["worker"])
        active = [g["branch"] for g in self.service.grants.values()
                  if g["recipient"] == signer and g["revoked_at"] is None]
        self.assertEqual(active, ["/task/fixture-parent/" + ticket + "/"])
        self.assertEqual(self.service.grants[grant_id]["branch"], branch)
        self.assertNotEqual(ticket, sibling)
        self.launched.append((ticket, modes))
        self.service.nodes[ticket]["status"] = "completed"
        generation = sha256(ticket.encode()).hexdigest()
        return dict(ticket=ticket, signer=signer, generation=generation, modes=modes, revision=1,
                    records=[{"event_id": ticket, "run_id": ticket}],
                    completion_witness=dict(revision=1, generation=generation, owner=signer))

    def stage(self, work=None):
        return runner.qualify(self.plan, self.service, work or self.work, self.path, expires=1234,
                              revision=FIXTURE_REVISION)

    def test_defaults_to_loopback_and_rejects_dev_options_without_opt_in(self):
        self.assertEqual(runner.options([]).target, "loopback")
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                runner.options(["--parent", "fixture-parent"])
            with self.assertRaises(SystemExit):
                runner.options(["--dev", "--origin", "https://example.invalid"])
        with patch.object(runner, "loopback") as isolated, patch.object(runner, "dev") as live:
            runner.main([])
            isolated.assert_called_once()
            live.assert_not_called()

    def test_two_sequential_worker_scopes_and_independent_reader(self):
        report = self.stage()
        first, second = self.plan.tickets
        self.assertEqual(set(self.service.nodes), {"fixture-parent", first, second})
        self.assertEqual(self.launched, [(first, ("enabled", "disabled", "kill")), (second, ("second",))])
        self.assertEqual(len(report["retired"]), 3)
        self.assertEqual(len(set(self.service.keys.values())), 3)
        self.assertEqual(len(self.service.grants), 3)
        self.assertTrue(all(g["revoked_at"] == 321 for g in self.service.grants.values()))
        self.assertEqual(report["reader"]["sibling_denials"], 3)
        self.assertEqual(report["runner_revision"], FIXTURE_REVISION)
        self.assertEqual(json.loads(self.path.read_text())["runner_revision"], FIXTURE_REVISION)
        first_path = self.service.nodes[first]["path"]
        views = ("/command-executions", "/command-executions/latest", "/status?include=latest-command")
        expected = [("worker", f"/tasks/{first}{view}", (self.service.nodes[second]["path"],))
                    for view in (*views, "/turns", "/context", "/intake")]
        expected += [("reader", f"/tasks/{second}{view}", (first_path,)) for view in views]
        self.assertEqual([denial for denial in self.service.denied if denial[2]], expected)
        self.assertEqual([status["status"] for status in report["disposition"].values()],
                         ["completed", "completed"])
        self.assertEqual(list(self.service.handoffs), [first, second])
        self.assertTrue(self.path.is_file())

    def test_fixture_never_appears_as_unassigned_work(self):
        def observe(actor, *args, body=None):
            if args == ("request", "POST", "/nodes"):
                self.fail("POST /nodes exposes an unassigned fixture to other eligible claimants")
            return self.service(actor, *args, body=body)

        runner.qualify(self.plan, observe, self.work, self.path, expires=1234, revision=FIXTURE_REVISION)

    def test_successful_sibling_read_stops_qualification(self):
        for actor, index, view, completed_launches in (
                ("worker", 0, "/turns", 1), ("reader", 1, "/command-executions/latest", 2)):
            with self.subTest(actor=actor), tempfile.TemporaryDirectory(dir=runner.ROOT) as directory:
                self.path = Path(directory) / "evidence.json"
                self.service = StagedService()
                self.launched.clear()
                self.service.leak = (actor, f"/tasks/{self.plan.tickets[index]}{view}")
                with self.assertRaisesRegex(ValueError, f"{actor} unexpectedly read"):
                    self.stage()
                self.assertEqual(len(self.launched), completed_launches)

    def test_unexpected_depth_stops_before_work_and_retains_signed_receipt(self):
        self.service.depth = 2
        with self.assertRaisesRegex(ValueError, "non-root"):
            self.stage()
        self.assertEqual(self.launched, [])
        self.assertIn("receipt", json.loads(self.path.read_text())["handoffs"][self.plan.tickets[0]])
        self.assertIsNotNone(next(iter(self.service.grants.values()))["revoked_at"])

    def test_completed_status_alone_does_not_prove_this_generation_completed(self):
        def other_generation(*args):
            result = self.work(*args)
            result["completion_witness"] = dict(owner=result["signer"], generation="0" * 64, revision=1)
            return result

        with self.assertRaisesRegex(ValueError, "completion"):
            self.stage(other_generation)
        self.assertEqual(len(self.launched), 1)

    def test_operator_must_be_denied_existing_out_of_scope_control(self):
        self.service.leak = ("operator", "/tasks/dashboard-command-history-qualification/status")
        with self.assertRaisesRegex(ValueError, "operator unexpectedly read"):
            self.stage()
        self.assertEqual(self.service.grants, {})
        self.assertEqual(set(self.service.nodes), {"fixture-parent"})

    def test_request_uses_cli_json_stdin_only_for_a_signed_post(self):
        cmd = ("request", "POST", "/grants?replay=exact")
        self.assertEqual(runner.request_command("/native/tix", cmd, {}),
                         ["/native/tix", *cmd, "--json", "-"])
        self.assertEqual(runner.request_command("/native/tix", ("handoff", "-"), {}),
                         ["/native/tix", "handoff", "-"])
        with self.assertRaises(ValueError):
            runner.request_command("/native/tix", ("request", "GET", "/tasks/ready"), {})

    def test_checked_recognizes_denial_from_exact_main_binary_name(self):
        command = [sys.executable, "-c", 'import sys; sys.exit("tixology: HTTP 404")']

        def call(*args):
            return runner.checked(command, {}, label="fixture signed GET")

        runner.deny(call, "worker", "/tasks/sibling/turns")

    def test_wrong_worker_generation_or_signer_cannot_pass(self):
        first_generation = sha256(self.plan.tickets[0].encode()).hexdigest()
        for key, value in (("generation", first_generation), ("signer", "c" * 64)):
            with self.subTest(key=key):
                with tempfile.TemporaryDirectory(dir=runner.ROOT) as directory:
                    self.service = StagedService()
                    self.path = Path(directory) / "evidence.json"

                    def wrong_second(ticket, sibling, signer, modes, grant_id, branch):
                        result = self.work(ticket, sibling, signer, modes, grant_id, branch)
                        if ticket == self.plan.tickets[1]:
                            result[key] = value
                        return result

                    with self.assertRaisesRegex(ValueError, "worker receipt"):
                        self.stage(wrong_second)

    def test_work_failure_still_retires_confirmed_scopes_only(self):
        existing = {"id": "earlier", "branch": "/task/earlier/", "revoked_at": None,
                    "recipient": "d" * 64}
        self.service.grants["earlier"] = deepcopy(existing)

        def fail(*_args):
            raise runner.CommandFailed("launch failed")

        with self.assertRaisesRegex(runner.CommandFailed, "launch failed"):
            self.stage(fail)
        self.assertEqual(existing, self.service.grants.pop("earlier"))
        self.assertEqual(len(self.service.grants), 1)
        self.assertIsNotNone(next(iter(self.service.grants.values()))["revoked_at"])

    def test_uncertain_handoff_needs_exact_receipt_before_cleanup(self):
        self.service.lose_handoff = True
        with self.assertRaisesRegex(runner.CommandFailed, "handoff response lost"):
            self.stage()
        self.assertFalse(any("/revoke" in args[-1] for _, args in self.service.calls))
        self.assertTrue(self.path.is_file())
        report = runner.recover(self.plan, self.service, self.path, revision=FIXTURE_REVISION)
        self.assertEqual(len(report["retired"]), 1)
        self.assertEqual(len(self.service.grants), 1)
        self.assertEqual(len(self.service.handoff_attempts), 2)
        self.assertEqual(len(set(self.service.handoff_attempts)), 1)
        self.assertEqual(len(self.service.handoffs), 1)
        self.assertEqual(set(self.service.nodes), {"fixture-parent", self.plan.tickets[0]})
        self.assertEqual(report["disposition"][self.plan.tickets[0]]["status"], "open")
        self.assertEqual(self.service.nodes[self.plan.tickets[0]]["assignee"], self.service.keys["worker"])

    def test_recovery_rejects_changed_or_missing_runner_revision_before_signing(self):
        for revision in (None, "f" * 40):
            with self.subTest(revision=revision), tempfile.TemporaryDirectory(dir=runner.ROOT) as directory:
                self.service = StagedService()
                self.path = Path(directory) / "evidence.json"
                state = self.stage()
                if revision is None:
                    state.pop("runner_revision", None)
                else:
                    state["runner_revision"] = revision
                self.path.write_text(json.dumps(state))
                self.service.calls.clear()
                with self.assertRaisesRegex(ValueError, "runner revision"):
                    runner.recover(self.plan, self.service, self.path, revision=FIXTURE_REVISION)
                self.assertEqual(self.service.calls, [])

    def test_signed_stop_must_match_claim_and_be_unique(self):
        binding = dict(ticket="fixture-first", claim="claim", signer="b" * 64)
        turn = "codex:123"
        comment = "Fixture handoff"
        receipt = dict(task_id=binding["ticket"], claim_id="claim", owner=binding["signer"],
                       kind="turn_update", turn_id=turn, state=None, comment=comment)
        page = dict(updates=[receipt], next_cursor=None)
        self.assertEqual(runner.stop_receipt(page, binding, turn, comment), receipt)
        for updates in ([receipt, receipt], [dict(receipt, claim_id="other")],
                        [receipt, dict(receipt, turn_id="codex:other")], []):
            with self.subTest(updates=updates), self.assertRaises(ValueError):
                runner.stop_receipt(dict(page, updates=updates), binding, turn, comment)

    def test_startup_receipt_must_match_exact_session_and_binding(self):
        session = "12345678-1234-1234-1234-123456789abc"
        binding = dict(ticket="fixture-first", claim="claim", project="tixology")
        receipt = dict(host="codex", session=session, binding=binding, digest="a" * 64)
        runner.verify_startup(receipt, binding, session)
        for bad in (dict(receipt, digest=""), dict(receipt, session=session.upper()),
                    dict(receipt, binding=dict(binding, ticket="fixture-other"))):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                runner.verify_startup(bad, binding, session)


class StopService:
    """Model the broker boundary and the server's claim-keyed turn table."""

    ticket = "qa-dash-case123-first"
    sibling = "qa-dash-case123-second"
    branch = f"/task/fixture-parent/{ticket}/"
    signer = "b" * 64
    generation = "d" * 64
    claim = "e" * 64
    grant_id = "qa-dash-case123-worker-1"

    def __init__(self, root, *, duplicate=False, other_effect=False, lose_response=False, uncommitted=False,
                 changed_status=None, changed_claim=False, changed_grant=False, wrong_context=False,
                 deny_completion=False, lose_completion=False):
        self.root = root
        self.rows = {}
        self.extra = []
        self.replays = []
        self.recovered = []
        self.launches = []
        self.claim_reads = 0
        self.completions = []
        self.wrong_context = wrong_context
        self.deny_completion = deny_completion
        self.lose_completion = lose_completion
        self.completed = False
        self.duplicate = duplicate
        self.other_effect = other_effect
        self.lose_response = lose_response
        self.uncommitted = uncommitted
        self.changed_status = changed_status or {}
        self.changed_claim = changed_claim
        self.changed_grant = changed_grant
        self.binding = dict(origin=runner.DEV[0], project=runner.DEV[1], ticket=self.ticket,
                            signer=self.signer, claim=self.claim, generation=self.generation)

    def record(self, payload):
        key = (payload["ticket"], self.signer, payload["claim"], payload["turn_id"])
        digest = sha256(json.dumps([payload["comment"], payload.get("state")]).encode()).hexdigest()
        receipt = dict(task_id=key[0], claim_id=key[2], turn_id=key[3], state=None)
        row = dict(receipt, owner=key[1], comment=payload["comment"], kind="turn_update")
        if key in self.rows:
            if self.rows[key][0] != digest:
                raise runner.CommandFailed("different content", status=409)
            if self.duplicate:
                self.extra.append(row)
            if self.other_effect:
                self.extra.append(dict(row, turn_id="other", comment="Unrelated change"))
        else:
            self.rows[key] = (digest, row)
        return receipt

    def run_host(self, plugin, mode, root, env, *, assignment):
        self.launches.append(mode)
        session = f"12345678-1234-1234-1234-{len(self.launches):012}"
        if mode != "kill":
            path = Path(env["TIXOLOGY_TURN_BINDING"])
            public = {field: self.binding[field] for field in ("project", "ticket", "claim")}
            path.with_suffix(".json.session.json").write_text(json.dumps(
                dict(host="codex", session=session, digest="a" * 64, binding=public)))
            payload = dict(public, turn_id=f"codex:{session}", comment=env["TIXOLOGY_TURN_COMMENT"])

            def deliver_stop():
                if not self.uncommitted:
                    self.record(payload)
                if self.lose_response:
                    raise runner.CommandFailed("Stop response lost")

            try:
                deliver_stop()
                delivery = "accepted"
            except runner.CommandFailed:
                delivery = "pending"
            with contextlib.closing(sqlite3.connect(path.with_suffix(".json.sqlite3"))) as db, db:
                db.execute("CREATE TABLE IF NOT EXISTS updates (payload, delivery, state)")
                db.execute("INSERT INTO updates VALUES (?, ?, NULL)", (json.dumps(payload), delivery))
        return session, [], {"mode": mode}

    def checked(self, command, env, *, body=None, label):
        args = command[1:]
        if command[0] == sys.executable and args == ["-B", str(self.root / "scripts/turn-update.py"), "retry"]:
            path = Path(env["TIXOLOGY_TURN_BINDING"]).with_suffix(".json.sqlite3")
            with contextlib.closing(sqlite3.connect(path)) as db, db:
                [(pending,)] = db.execute("SELECT payload FROM updates WHERE delivery = 'pending'").fetchall()
                payload = json.loads(pending)
                self.record(payload)
                self.recovered.append(payload)
                db.execute("UPDATE updates SET delivery = 'accepted' WHERE payload = ?", (pending,))
            return ""
        if args == ["session", "check"]:
            return None
        if args == ["pubkey"]:
            return self.signer
        if args == ["ready"]:
            return [dict(id=self.ticket, path=self.branch, assignee=self.signer)]
        if args == ["claim-next"]:
            assert env["TIXOLOGY_TURN_BINDING"] == str(self.root / "binding.json")
            selected = self.sibling if self.wrong_context else self.ticket
            return dict(view="bound", task=dict(id=selected, path=self.branch,
                        document={"description": f"Assignment marker {selected}."}),
                        claim_id=self.claim, generation=self.generation, revision=1)
        if args[0] == "claim-next":
            Path(args[-1]).write_text(json.dumps(self.binding))
            return dict(task=dict(id=self.ticket, path=self.branch, assignee=self.signer), claim_id=self.claim,
                        revision=1,
                        generation=self.generation, claim_grant_id=("other" if self.changed_grant else self.grant_id))
        if args[:2] == ["request", "GET"]:
            if args[2] == f"/tasks/{self.ticket}/revision/1":
                return dict(revision=1, completion=dict(owner=self.signer, generation=self.generation)
                            if self.completed else None)
            expected = (f"/tasks/{self.ticket}/claim-enrollment?grant={self.grant_id}"
                        f"&generation={self.generation}&claim_id={self.claim}")
            if args[2] != expected:
                raise runner.CommandFailed("signed claim did not match", status=404)
            self.claim_reads += 1
            return dict(task_id=self.ticket, generation=self.generation,
                        claim_id="f" * 64 if self.changed_claim and self.claim_reads > 1 else self.claim,
                        grant=dict(id=self.grant_id, parent_id="fixture-parent-grant", tree="task", branch=self.branch,
                                   recipient=self.signer, actions=["read", "claim"], delegable=False,
                                   depth=3, revoked_at=None))
        if args == ["comments", self.ticket]:
            return dict(updates=deepcopy([row for _, row in self.rows.values()] + self.extra), next_cursor=None)
        if args == ["turn-update", "--stdin"]:
            self.replays.append(deepcopy(body))
            return self.record(body)
        if args == ["status", self.ticket]:
            return dict(id=self.ticket, path=self.branch, status="completed" if self.completed else "claimed",
                        claimant=self.signer,
                        generation=self.generation) | self.changed_status
        if args == ["complete", self.ticket, "--revision", "1"]:
            assert env["TIXOLOGY_TURN_BINDING"] == str(self.root / "binding.json")
            self.completions.append(args)
            if self.deny_completion:
                raise runner.CommandFailed("workflow or review completion guard", status=409)
            self.completed = True
            if self.lose_completion:
                raise runner.CommandFailed("fixture lost completion reply")
            return dict(id=self.ticket, path=self.branch, assignee=self.signer, status="completed")
        raise AssertionError(args)


class BrokerWorkerTests(unittest.TestCase):
    def run_worker(self, *, modes=("enabled",), **changes):
        with tempfile.TemporaryDirectory(dir=runner.ROOT) as directory:
            root = Path(directory)
            self.service = StopService(root, **changes)
            env = dict(TIXOLOGY_ORIGIN=runner.DEV[0], TIXOLOGY_PROJECT=runner.DEV[1],
                       TIXOLOGY_SESSION_SOCKET="fixture", TIXOLOGY_SESSION_CAPABILITY="fixture",
                       TIXOLOGY_TURN_BINARY="/fixture/tix")
            with patch.dict(os.environ, env, clear=True), patch.object(sys, "path", sys.path.copy()), \
                    patch.object(runner, "checked", self.service.checked), \
                    patch.object(runner.history, "run", self.service.run_host):
                return runner.broker_worker(root, root, self.service.ticket, self.service.sibling,
                                            self.service.signer, modes, self.service.grant_id, self.service.branch)

    def test_two_exact_stop_replays_per_successful_launch(self):
        result = self.run_worker(modes=("enabled", "disabled", "kill", "second"))
        self.assertEqual([r["mode"] for r in result["receipts"]], ["enabled", "disabled", "second"])
        self.assertEqual(len(self.service.rows), 3)
        self.assertEqual(len(self.service.replays), 6)
        for index, (_, row) in enumerate(self.service.rows.values()):
            expected = dict(ticket=row["task_id"], claim=row["claim_id"], project=runner.DEV[1],
                            turn_id=row["turn_id"], comment=row["comment"])
            self.assertEqual(self.service.replays[2 * index:2 * index + 2], [expected, expected])

    def test_worker_completes_after_exact_claim_proof(self):
        result = self.run_worker()
        self.assertEqual(result.get("completion", {}).get("status"), "completed")
        self.assertEqual(len(self.service.completions), 1)

    def test_worker_does_not_launch_or_complete_with_wrong_runtime_context(self):
        with self.assertRaisesRegex(ValueError, "runtime context"):
            self.run_worker(wrong_context=True)
        self.assertEqual(self.service.launches, [])
        self.assertEqual(self.service.completions, [])

    def test_worker_preserves_proof_when_normal_completion_is_denied(self):
        result = self.run_worker(deny_completion=True)
        self.assertEqual(len(self.service.completions), 1)
        self.assertEqual(result["completion"]["status"], "claimed")
        self.assertIsNone(result["completion_witness"])
        self.assertEqual(len(result["receipts"]), 1)

    def test_worker_checks_exact_revision_when_completion_reply_is_lost(self):
        result = self.run_worker(lose_completion=True)
        self.assertEqual(len(self.service.completions), 1)
        self.assertEqual(result["completion"]["status"], "completed")
        self.assertEqual(result["completion_witness"],
                         dict(owner=self.service.signer, generation=self.service.generation, revision=1))

    def test_stop_replay_cannot_create_duplicate_effect(self):
        with self.assertRaisesRegex(ValueError, "exactly one matching effect"):
            self.run_worker(duplicate=True)

    def test_stop_replay_cannot_change_other_turn_history(self):
        with self.assertRaisesRegex(ValueError, "changed the committed turn history"):
            self.run_worker(other_effect=True)

    def test_stop_replay_recovers_after_committed_hook_response_is_lost(self):
        result = self.run_worker(lose_response=True)
        self.assertEqual(len(self.service.replays), 2)
        self.assertEqual(len(self.service.rows), 1)
        self.assertEqual(result["receipts"][0]["receipt"], next(iter(self.service.rows.values()))[1])
        self.assertTrue(result["receipts"][0]["recovered_pending"])
        self.assertEqual(self.service.recovered, self.service.replays[:1])

    def test_changed_signed_generation_or_holder_fails_even_with_same_stop_receipts(self):
        for change in ({"generation": "1" * 64}, {"claimant": "2" * 64}):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "changed the lease"):
                self.run_worker(changed_status=change)

    def test_changed_signed_claim_fails_even_with_same_generation_and_holder(self):
        with self.assertRaisesRegex(ValueError, "signed claim"):
            self.run_worker(changed_claim=True)
        self.assertEqual(self.service.replays, [])

    def test_changed_signed_claim_prevents_retry_after_response_loss(self):
        with self.assertRaisesRegex(ValueError, "signed claim"):
            self.run_worker(lose_response=True, changed_claim=True)
        self.assertEqual(self.service.recovered, [])
        self.assertEqual(self.service.replays, [])

    def test_pending_stop_without_committed_effect_is_not_replayed(self):
        with self.assertRaisesRegex(ValueError, "exactly one matching effect"):
            self.run_worker(lose_response=True, uncommitted=True)
        self.assertEqual(self.service.recovered, [])
        self.assertEqual(self.service.replays, [])

    def test_claim_backed_by_wrong_grant_stops_before_launch(self):
        with self.assertRaisesRegex(ValueError, "fixture grant"):
            self.run_worker(changed_grant=True)
        self.assertEqual(self.service.launches, [])


class RunnerRevisionTests(unittest.TestCase):
    def test_worker_runs_the_committed_runner_and_helpers(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            revision = subprocess.check_output(
                ["git", "rev-parse", "HEAD"], cwd=runner.ROOT, text=True
            ).strip()
            worker = runner.stage_worker(root, revision)
            self.assertEqual(worker, root / "qa" / runner.SCRIPT.name)
            self.assertEqual(worker.parent.joinpath("dev_command_history.py").read_bytes(),
                             subprocess.check_output(
                                 ["git", "show", f"{revision}:qa/dev_command_history.py"], cwd=runner.ROOT
                             ))
            self.assertEqual(worker.read_bytes(), subprocess.check_output(
                ["git", "show", f"{revision}:qa/{runner.SCRIPT.name}"], cwd=runner.ROOT
            ))

    def setUp(self):
        private = tempfile.TemporaryDirectory(dir=runner.ROOT)
        self.addCleanup(private.cleanup)
        self.private = Path(private.name).resolve()
        self.checkout = self.private / "checkout"
        self.checkout.mkdir()
        self.git_env = dict(PATH=os.defpath, HOME=str(self.private),
                            GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        self.git("init", "--quiet", "--template=")
        self.source = self.checkout / "qa" / "runner.py"
        self.source.parent.mkdir()
        self.source.write_text("# reviewed base\n")
        self.commit("reviewed")
        self.base = self.git("rev-parse", "HEAD")
        self.source.write_text("# committed descendant\n")
        self.commit("runner")
        self.revision = self.git("rev-parse", "HEAD")
        cli = self.private / "tix"
        cli.touch()
        self.args = runner.options(["--dev", "--parent", "fixture-parent", "--parent-grant", "fixture-grant",
                                    "--run-id", "case123", "--operator-profile", "fixture-operator", "--cli",
                                    str(cli), "--journal", str(self.private / "evidence.json")])

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.checkout, env=self.git_env, text=True).strip()

    def commit(self, message):
        self.git("add", "qa/runner.py")
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "--quiet", "--no-gpg-sign", "-m", message)

    def run_dev_with_fixtures(self, *, base=None):
        native = dict(HOME=str(self.private), PATH=os.defpath, XDG_CONFIG_HOME="/native/config",
                      XDG_DATA_HOME="/native/data", XDG_STATE_HOME="/native/state",
                      TIXOLOGY_SECRET_KEY="fixture-selector-to-remove")
        self.commands = []

        def checked(command, env, **kwargs):
            self.commands.append((command, dict(env)))
            return {"protocols": ["bound-claim-next-v1"]} if "--capabilities" in command else []

        result = dict(created=[], retired={}, disposition={}, chrome="pending", post_commit_disconnect="pending",
                      detached_review="pending")
        temporary_directory = tempfile.TemporaryDirectory
        with patch.dict(os.environ, native, clear=True), contextlib.redirect_stdout(io.StringIO()), \
                patch.object(runner, "ROOT", self.checkout), patch.object(runner, "BASE", base or self.base), \
                patch.object(runner.tempfile, "TemporaryDirectory",
                             side_effect=lambda **kw: temporary_directory(dir=self.private)), \
                patch.object(runner, "checked", side_effect=checked), \
                patch.object(shutil, "which", return_value="/fixture/codex"), \
                patch.object(test_dev_command_history, "extract") as extract, \
                patch.object(runner, "qualify", return_value=result) as qualify:
            runner.dev(self.args)
        return extract, qualify

    def test_clean_committed_descendant_keeps_plugin_pinned_and_passes_actual_revision(self):
        extract, qualify = self.run_dev_with_fixtures()
        self.assertEqual([(call.args[0], call.args[2]) for call in extract.call_args_list],
                         [(self.base, "integrations/agent-turn"), (self.revision, "qa")])
        self.assertEqual(qualify.call_args.kwargs["revision"], self.revision)

    def test_native_config_is_preserved_with_private_state_and_no_inherited_credentials(self):
        self.run_dev_with_fixtures(base=self.revision)
        for _, env in self.commands:
            self.assertEqual(env["XDG_CONFIG_HOME"], "/native/config")
            self.assertEqual(env["XDG_DATA_HOME"], "/native/data")
            self.assertNotEqual(env["XDG_STATE_HOME"], "/native/state")
            self.assertNotIn("TIXOLOGY_SECRET_KEY", env)

    def test_dirty_or_unrelated_checkout_stops_before_signing(self):
        for variant in ("tracked", "untracked", "unrelated"):
            with self.subTest(variant=variant):
                untracked = self.checkout / "qa" / "shadow.py"
                if variant == "tracked":
                    self.source.write_text("# dirty\n")
                if variant == "untracked":
                    untracked.touch()
                with self.assertRaisesRegex(ValueError, "clean|descendant"):
                    self.run_dev_with_fixtures(base="f" * 40 if variant == "unrelated" else self.revision)
                self.assertEqual(self.commands, [])
                self.git("restore", "qa/runner.py")
                untracked.unlink(missing_ok=True)
