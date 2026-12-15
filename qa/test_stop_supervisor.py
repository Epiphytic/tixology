"""Durable managed Stop recovery with private disposable fixtures."""

from contextlib import closing
import importlib.util
import json
import os
from pathlib import Path
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / "integrations/agent-turn/scripts"
sys.path.insert(0, str(SCRIPTS))
from intake import CONTEXT
from lease_heartbeat import LeaseHeartbeat
import stop_supervisor
import worker_loop

spec = importlib.util.spec_from_file_location("turn_update", SCRIPTS / "turn-update.py")
turn_update = importlib.util.module_from_spec(spec)
spec.loader.exec_module(turn_update)


class StopSupervisorTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.workspace = self.root / "checkout"
        self.workspace.mkdir()
        self.git("init", "-q", "-b", "work")
        self.git("commit", "-qm", "start", "--allow-empty")
        self.binding = self.root / "binding.json"
        self.bound = {"project": "p", "ticket": "t", "origin": "https://example.test",
                      "claim": "1" * 64, "generation": "2" * 64, "signer": "3" * 64}
        self.binding.write_text(json.dumps(self.bound))
        self.binding.chmod(0o600)
        self.context = self.root / "context.json"
        self.context.write_text(json.dumps({"task": {"id": "t"}, "revision": 1}))
        self.env = {"TIXOLOGY_TURN_BINDING": str(self.binding), CONTEXT: str(self.context),
                    "TIXOLOGY_TURN_WORKSPACE": str(self.workspace)}
        self.proof = {"binding": self.bound, "attempt": "f" * 32, "workflow": None, "revision": 1}
        stop_supervisor.prepare(self.binding, self.bound, self.context, self.workspace)
        (self.workspace / "result").write_text("accepted work")
        self.git("add", "result")
        self.git("commit", "-qm", "progress")
        stop_supervisor.prepare_notes(self.binding, self.proof,
                                      dict(accepted_work="committed result", remaining_objectives="review the result",
                                           tests="fixture", evidence="result", blockers="", ontology="",
                                           next_action="check the result"))

    def git(self, *args):
        return subprocess.check_output(["git", "-c", "user.name=Fixture",
                                        "-c", "user.email=fixture@example.test", *args], cwd=self.workspace)

    def record(self, *, accepted=False):
        with closing(sqlite3.connect(self.binding.with_suffix(".json.sqlite3"))) as database, database:
            authority = {key: self.bound[key] for key in ("project", "ticket", "claim")}
            turn_update.bind_outbox(database, authority, {})
            with patch.object(turn_update, "workspace_directory", return_value=self.workspace):
                turn_update.enqueue(database, authority, "Codex", "codex:turn", None, self.proof,
                                    supervisor_path=self.binding)
            self.comment = json.loads(database.execute("SELECT payload FROM updates").fetchone()[0])["comment"]
            if accepted:
                database.execute("UPDATE updates SET delivery='accepted' WHERE turn_id='codex:turn'")

    def dead_host(self, acknowledge=None, signum=signal.SIGKILL):
        child = subprocess.Popen([sys.executable, "-c", "import signal; signal.pause()"])
        try:
            heartbeat = LeaseHeartbeat("tix", self.env, self.bound)
            self.assertTrue(heartbeat.record("running", child.pid))
            if acknowledge is not None:
                acknowledge()
        finally:
            child.send_signal(signum)
            child.wait()
        self.assertTrue(heartbeat.record("review_required", child.pid, child.returncode))

    def authorize(self, *, receipt=True, generation=None):
        def signed(_proof, _env, _deadline, *args):
            if args[0] == "comments":
                updates = [{"kind": "turn_update", "task_id": "t", "owner": self.bound["signer"],
                            "claim_id": self.bound["claim"], "turn_id": "codex:turn",
                            "state": None, "comment": self.comment}] if receipt else []
                return {"updates": updates, "next_cursor": None}
            if args[0] == "status":
                return {"id": "t", "status": "claimed", "claimant": self.bound["signer"],
                        "generation": generation or self.bound["generation"]}
            return {"project": "p", "revision": 1, "pending_revision": None}
        return patch("assignment.signed_read", side_effect=signed)

    def test_lost_local_ack_recovers_exactly_once_after_host_death(self):
        self.dead_host(self.record)
        with self.authorize():
            decision = stop_supervisor.reserve(self.binding, self.bound, self.context, self.env)
            self.assertEqual(decision["turn_id"], "codex:turn")
            self.assertEqual(decision["checkpoint"]["head"], self.git("rev-parse", "HEAD").decode().strip())
            with self.assertRaisesRegex(ValueError, "already"):
                stop_supervisor.reserve(self.binding, self.bound, self.context, self.env)

    def test_before_signed_ack_stays_pending_and_work_survives(self):
        self.dead_host()
        with self.authorize(), self.assertRaisesRegex(ValueError, "no durable Stop acknowledgment"):
            stop_supervisor.reserve(self.binding, self.bound, self.context, self.env)
        self.record()
        with self.authorize(receipt=False), self.assertRaisesRegex(ValueError, "acknowledgment"):
            stop_supervisor.reserve(self.binding, self.bound, self.context, self.env)
        self.assertEqual((self.workspace / "result").read_text(), "accepted work")
        with self.authorize():
            self.assertEqual(stop_supervisor.reserve(self.binding, self.bound, self.context, self.env)["turn_id"],
                             "codex:turn")

    def test_acknowledged_but_changed_checkout_is_held(self):
        self.dead_host(lambda: self.record(accepted=True))
        (self.workspace / "result").write_text("changed")
        with self.authorize(), self.assertRaisesRegex(ValueError, "checkout"):
            stop_supervisor.reserve(self.binding, self.bound, self.context, self.env)

    def test_rejects_rewind_and_empty_commit(self):
        self.git("reset", "--hard", "HEAD^")
        self.git("commit", "--allow-empty", "-qm", "no material change")
        self.dead_host(self.record)
        with self.authorize(), self.assertRaisesRegex(ValueError, "no eligible Stop checkpoint"):
            stop_supervisor.reserve(self.binding, self.bound, self.context, self.env)

    def test_signed_successor_cannot_restart_original_generation(self):
        self.dead_host(self.record)
        with self.authorize(generation="4" * 64), self.assertRaisesRegex(ValueError, "no longer current"):
            stop_supervisor.reserve(self.binding, self.bound, self.context, self.env)

    def test_checkpoint_and_comment_tampering_are_rejected(self):
        self.dead_host(self.record)
        # Even when the local comment and checkpoint agree, the signed
        # comment commits to the original checkpoint bytes.
        with closing(sqlite3.connect(self.binding.with_suffix(".json.sqlite3"))) as db, db:
            checkpoint = json.loads(db.execute("SELECT checkpoint FROM stop_checkpoints").fetchone()[0])
            checkpoint["notes"]["next_action"] = "tampered action"
            payload = json.loads(db.execute("SELECT payload FROM updates").fetchone()[0])
            payload["comment"] = f"Codex turn finished. [checkpoint {stop_supervisor.digest(checkpoint)}]"
            db.execute("UPDATE stop_checkpoints SET checkpoint=?", (stop_supervisor.encoded(checkpoint),))
            db.execute("UPDATE updates SET payload=?", (json.dumps(payload),))
        with self.authorize(), self.assertRaisesRegex(ValueError, "no signed Stop acknowledgment"):
            stop_supervisor.reserve(self.binding, self.bound, self.context, self.env)

    def test_user_cancellation_denies_restart_after_ack(self):
        self.dead_host(self.record, signal.SIGTERM)
        with self.authorize(), self.assertRaisesRegex(ValueError, "cancellation"):
            stop_supervisor.reserve(self.binding, self.bound, self.context, self.env)

    def test_resume_passes_only_verified_checkpoint_to_fresh_launch(self):
        claim = self.root / "claim-original"
        claim.mkdir(mode=0o700)
        for path in (self.binding, self.context, self.binding.with_name(stop_supervisor.POLICY),
                     self.binding.with_name(stop_supervisor.NOTES)):
            path.rename(claim / path.name)
        self.binding = claim / self.binding.name
        self.context = claim / self.context.name
        self.env.update({"TIXOLOGY_TURN_BINDING": str(self.binding), CONTEXT: str(self.context)})
        self.dead_host(self.record)
        launched = []

        def launch(env, bound):
            self.assertEqual(bound, self.bound)
            self.assertNotEqual(env[CONTEXT], str(self.context))
            self.assertNotIn("TIXOLOGY_RESUME_SESSION", env)
            launched.append(json.loads(Path(env[CONTEXT]).read_text()))
            return 0

        with self.authorize(), patch.object(worker_loop, "finish_claim", return_value=False):
            worker_loop.resume_retained("tix", self.binding, self.bound, self.context, self.env,
                                        lambda: None, launch, SCRIPTS / "turn-update.py")
        [bundle] = launched
        self.assertEqual(bundle["stop_checkpoint"]["budget"], {"restarts_used": 1, "restarts_limit": 1})
        self.assertFalse((self.root / "resumed-original/resumed-context.json").exists())
        audit = json.loads((self.root / "resumed-original/stop-settlement.json").read_text())
        self.assertEqual(audit["decision"]["turn_id"], "codex:turn")
        self.assertFalse((self.root / "resumed-original/binding.json.sqlite3").exists())

    def test_stale_reclaim_in_fresh_state_never_launches(self):
        state = self.root / "fresh"
        state.mkdir(mode=0o700)
        launched = []

        def read(command, **kwargs):
            self.assertEqual(command[1], "claim-next")
            path = command[command.index("--turn-binding") + 1]
            path.write_text(json.dumps(self.bound))
            path.chmod(0o600)
            return {"task": {"id": "t"}, "claim_id": self.bound["claim"], "revision": 1, "resumed": True}

        with patch.dict(os.environ, self.env, clear=False), patch.object(worker_loop.subprocess, "run") as run, \
                patch.object(worker_loop.signal, "signal"), patch.object(worker_loop, "read_result", side_effect=read), \
                patch.object(worker_loop, "claimed_context", return_value=({}, {})), \
                patch.object(worker_loop, "supported", return_value=False), \
                patch.object(worker_loop, "claim_protocols", return_value={"bound-claim-next-v1"}), \
                patch.object(worker_loop, "supports_linked_intake", return_value=False), \
                patch.object(stop_supervisor, "checkout", return_value={}):
            with self.assertRaisesRegex(ValueError, "retained generation"):
                worker_loop.run_worker("tix", state, 1, lambda: None, lambda *args: launched.append(args),
                                       resume_stop=True)
        self.assertEqual(launched, [])
        self.assertEqual(run.call_args.args[0][1:3], ["credentials", "attach"])

    def test_idle_wait_has_no_model_call_and_cancellation_leaves_no_claim(self):
        state = self.root / "idle"
        state.mkdir(mode=0o700)
        waiting, release = threading.Event(), threading.Event()
        launched, errors = [], []

        def wait(command, **kwargs):
            self.assertEqual(command[1:3], ["claim-next", "--wait"])
            waiting.set()
            if not release.wait(3):
                raise AssertionError("fixture did not cancel the blocked claim")
            raise SystemExit(143)

        def worker():
            try:
                worker_loop.run_worker("tix", state, 1, lambda: None, lambda *args: launched.append(args))
            except BaseException as error:
                errors.append(error)

        with patch.dict(os.environ, self.env, clear=False), patch.object(worker_loop.subprocess, "run"), \
                patch.object(worker_loop.signal, "signal"), patch.object(worker_loop, "read_result", side_effect=wait), \
                patch.object(worker_loop, "claim_protocols", return_value={"bound-claim-next-v1"}), \
                patch.object(worker_loop, "supports_linked_intake", return_value=False):
            thread = threading.Thread(target=worker)
            thread.start()
            try:
                self.assertTrue(waiting.wait(3))
                self.assertEqual(launched, [])
            finally:
                release.set()
                thread.join(3)
        self.assertFalse(thread.is_alive())
        self.assertEqual([error.code for error in errors], [143])
        self.assertEqual(list(state.iterdir()), [])

    def test_freeze_uses_assignment_root_from_subdirectory(self):
        nested = self.workspace / "nested"
        nested.mkdir()
        authority = {key: self.bound[key] for key in ("project", "ticket", "claim")}
        with closing(sqlite3.connect(self.binding.with_suffix(".json.sqlite3"))) as db, db:
            turn_update.bind_outbox(db, authority, {})
            # The hook CWD can be a tracked subdirectory of the assigned root.
            with patch.object(stop_supervisor.Path, "cwd", return_value=nested):
                turn_update.enqueue(db, authority, "Codex", "codex:turn", None, self.proof,
                                    supervisor_path=self.binding)
            self.assertIn("[checkpoint ", json.loads(db.execute("SELECT payload FROM updates").fetchone()[0])["comment"])

    def test_informational_stop_with_signed_completion_does_not_resume(self):
        self.dead_host(lambda: self.record(accepted=True))
        launched = []

        def read(args, **kwargs):
            if args[-1] == "status":
                return [{"turn_id": "codex:turn", "state": None, "delivery": "accepted"}]
            if "/revision/effective" in args[-1]:
                return {"revision": 1, "completion": {"generation": self.bound["generation"],
                                                      "owner": self.bound["signer"]}}
            if args[1] == "status":
                return {"status": "completed"}
            raise AssertionError(args)

        with patch.object(worker_loop, "read_result", side_effect=read):
            self.assertFalse(worker_loop.finish_or_resume(
                "tix", self.binding, self.bound, self.context, 1, self.env, lambda: None,
                lambda *args: launched.append(args), SCRIPTS / "turn-update.py", 0, True,
            ))
        self.assertEqual(launched, [])

    def test_reconcile_cancelled_claim_only_after_exact_signed_completion(self):
        claim = self.root / "claim-cancelled"
        claim.mkdir(mode=0o700)
        for path in (self.binding, self.context, self.binding.with_name(stop_supervisor.POLICY),
                     self.binding.with_name(stop_supervisor.NOTES)):
            path.rename(claim / path.name)
        self.binding = claim / self.binding.name
        self.context = claim / self.context.name
        self.env.update({"TIXOLOGY_TURN_BINDING": str(self.binding), CONTEXT: str(self.context)})
        self.dead_host(self.record, signal.SIGTERM)
        generation = "4" * 64

        def read(args, **kwargs):
            if args[1] == "status":
                return {"id": "t", "status": "completed"}
            if args[-1].endswith("/revision/effective"):
                return {"revision": 1, "completion": {"generation": generation, "owner": self.bound["signer"]}}
            return {"state": None}

        with patch.object(worker_loop, "read_result", side_effect=read):
            with self.assertRaisesRegex(ValueError, "exact terminal or release"):
                worker_loop.reconcile_stop("tix", self.binding, self.bound, self.context, self.env)
            self.assertTrue(claim.exists())
            generation = self.bound["generation"]
            worker_loop.reconcile_stop("tix", self.binding, self.bound, self.context, self.env)
        self.assertFalse(claim.exists())
        retained = self.root / "settled-cancelled"
        self.assertTrue((retained / "stop-settlement.json").exists())
        self.assertTrue((retained / "binding.json.sqlite3").exists())

    def test_reconcile_signed_release_when_cancelled_before_launch_receipt(self):
        claim = self.root / "claim-prelaunch"
        claim.mkdir(mode=0o700)
        for path in (self.binding, self.context, self.binding.with_name(stop_supervisor.POLICY)):
            path.rename(claim / path.name)
        binding = claim / self.binding.name
        context = claim / self.context.name
        operation = "7" * 64
        receipt = {"released": True, "task_id": "t", "claim_id": self.bound["claim"],
                   "generation": self.bound["generation"], "revision": 1, "operation_id": operation,
                   "owner": self.bound["signer"], "state": "held"}

        def read(args, **kwargs):
            if args[1] == "status":
                return {"id": "t", "status": "held"}
            if args[-1].endswith("/detached-review"):
                return {"handoff_operation_id": operation}
            self.assertTrue(args[-1].endswith(f"/receipts/{operation}"))
            return receipt

        with patch.object(worker_loop, "read_result", side_effect=read):
            worker_loop.reconcile_stop("tix", binding, self.bound, context, self.env)
        evidence = self.root / "settled-prelaunch/stop-settlement.json"
        self.assertEqual(json.loads(evidence.read_text())["settlement"], receipt)


if __name__ == "__main__":
    unittest.main()
