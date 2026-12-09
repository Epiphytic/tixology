"""Test the reviewer and observer against private operational source copies."""
import ast
import json
import os
import runpy
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

STAGE = Path(os.environ["NATIVE_POOL_REGISTRATION_FIXTURE"])
sys.path.insert(0, str(STAGE / "review"))
import implementation
import reviewer_registration
import slot_capacity

OWNER = "a" * 64
GENERATION = "b" * 64
CLAIM = "c" * 64


class ReviewerTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.home = self.root / "review/implementation"
        self.home.mkdir(parents=True)
        for name, value in (("HOME", self.home), ("SLOTS", self.root)):
            mock = patch.object(implementation, name, value)
            mock.start()
            self.addCleanup(mock.stop)

    def binding(self, slot, ticket):
        root = self.root / slot
        folder = root / "loop/claim-fixture"
        folder.mkdir(parents=True)
        (root / "identity.json").write_text(json.dumps({"public_key": OWNER}))
        (folder / "binding.json").write_text(json.dumps({
            "project": "tixology", "ticket": ticket, "claim": CLAIM,
            "signer": OWNER, "generation": GENERATION,
        }))
        return folder

    def test_unrouted_binding_does_not_interrupt_routed_candidate(self):
        self.binding("slot-2", "dashboard-command-history-display")
        ticket = "routed-candidate"
        folder = self.binding("slot-3", ticket)
        leaf = "/task/other/routed-candidate/"
        (folder / "native-review-protocol.json").write_text(json.dumps({
            "mode": "structured", "ticket": ticket, "project": "tixology",
            "path": leaf, "claim": CLAIM, "generation": GENERATION,
        }))
        route = {"path": leaf, "generation": GENERATION}
        rejected = subprocess.CompletedProcess([], 1, "", 'Error: HTTP 404\n{"error":"node not found"}\n')
        calls = []

        def execute(role, args):
            self.assertEqual(role, "reviewer")
            self.assertEqual(args[1], ticket)
            calls.append(args[0])
            if args[0] == "status":
                return {"id": ticket, "path": leaf, "status": "claimed",
                        "claimant": OWNER, "generation": GENERATION}
            self.assertEqual(args[0], "comments")
            return {"updates": []}

        with (patch.object(implementation.project, "task", side_effect=lambda t: route if t == ticket else None),
              patch.object(implementation.project, "execute", side_effect=execute),
              patch.object(implementation.subprocess, "run", return_value=rejected) as cli,
              patch.object(implementation, "event") as event,
              patch.object(implementation, "run", side_effect=AssertionError("must not inspect checkout"))):
            implementation.local_candidate("slot-2")
            implementation.local_candidate("slot-3")
        self.assertEqual(cli.call_count, 1)
        self.assertEqual(cli.call_args.args[0][1:], ["status", "dashboard-command-history-display"])
        self.assertEqual(calls, ["status", "comments"])
        self.assertEqual(event.call_args.kwargs["reason"], "pool_task_unavailable")
        self.assertFalse(list(self.home.glob("local-*.json")))

    def test_retained_owner_change_during_comments_defers_review(self):
        ticket = "in-pool"
        self.binding("slot-2", ticket)
        status = {"id": ticket, "path": f"/task/native-build-pool/{ticket}/",
                  "status": "claimed", "claimant": OWNER, "generation": GENERATION}
        comments = {"updates": [{
            "state": "in_progress", "claim_id": CLAIM, "owner": OWNER,
            "comment": "READY FOR REVIEW",
        }]}
        with (patch.object(implementation.project, "task", return_value=None),
              patch.object(implementation, "signed", side_effect=[
                  status, comments, {**status, "generation": "d" * 64},
              ]) as signed,
              patch.object(implementation, "run", side_effect=AssertionError("must not inspect checkout"))):
            implementation.local_candidate("slot-2")
        self.assertEqual([call.args[0] for call in signed.call_args_list],
                         ["status", "comments", "status"])

    def test_launcher_leaves_registration_to_preflight(self):
        launcher = self.home.parent / "restart-role.py"
        shutil.copyfile(STAGE / "review/restart-role.py", launcher)
        record = self.home / "listener.json"
        previous = '{"pid":71057}'
        record.write_text(previous)
        with (patch.object(sys, "argv", [str(launcher), "implementation"]),
              patch.object(reviewer_registration, "stop_registered") as stop,
              patch.object(subprocess, "Popen") as launch,
              patch("builtins.print")):
            runpy.run_path(str(launcher))
        stop.assert_called_once_with(record)
        argv = launch.call_args.args[0]
        self.assertEqual(argv[1:4], ["session", "run", "--no-prompt"])
        self.assertIn(str(self.home / "identity.json"), argv)
        self.assertTrue(launch.call_args.kwargs["start_new_session"])
        self.assertEqual(record.read_text(), previous)

    def test_unrouted_transport_failure_is_reported(self):
        self.binding("slot-2", "retained")
        command = subprocess.CompletedProcess([], 1, "", "Error: HTTP 503\n")
        with (patch.object(implementation.project, "task", return_value=None),
              patch.object(implementation.subprocess, "run", return_value=command)):
            with self.assertRaises(RuntimeError):
                implementation.local_candidate("slot-2")

    def test_fresh_observer_sweep_uses_replacement_identity(self):
        record = self.home / "listener.json"
        record.write_text(json.dumps({"pid": 71057}))
        source = STAGE / "monitor/observe.py"
        roles = next(n for n in ast.parse(source.read_text()).body
                     if isinstance(n, ast.FunctionDef) and n.name == "roles")
        scope = {
            "POOL": self.root, "json": json, "alive": lambda pid: False,
            "host_alive": lambda receipt: slot_capacity.host_alive(receipt, self.processes.get),
        }
        exec(compile(ast.Module(body=[roles], type_ignores=[]), str(source), "exec"), scope)
        self.processes = {89134: "501 Wed Dec 9 12:05:12 2026",
                          89112: "501 Wed Dec 9 12:05:12 2026"}
        health = lambda: scope["roles"]()["implementation-reviewer"]["alive"]
        self.assertIs(health(), False)
        pointer = self.home / "identity.json"
        pointer.write_text(json.dumps({"public_key": OWNER}))
        with (patch.object(implementation, "event"),
              patch.object(implementation, "signed", return_value={
                  "id": "native-build-pool", "path": "/task/native-build-pool/"}),
              patch.object(implementation, "run", return_value="wrong signer"),
              patch.object(implementation.reviewer_registration.os, "getpid", return_value=89134),
              patch.object(implementation.reviewer_registration.os, "getuid", return_value=501),
              patch.object(implementation.reviewer_registration.os, "getppid", return_value=89112),
              patch.object(implementation.reviewer_registration.os, "getsid", return_value=89112),
              patch.object(implementation.reviewer_registration.os, "getpgrp", return_value=89112),
              patch.object(implementation.reviewer_registration, "process_start", self.processes.get)):
            with self.assertRaisesRegex(RuntimeError, "signer differs"):
                implementation.reviewer_preflight()
            self.assertIs(health(), False)
            with patch.object(implementation, "run", return_value=OWNER):
                implementation.reviewer_preflight()
        self.assertIs(health(), True)
        session = self.processes.pop(89112)
        self.assertIsNone(health())
        self.processes[89112] = session
        self.processes[89134] = "501 Wed Dec 9 12:06:00 2026"
        self.assertIs(health(), False)


    def test_restart_signals_only_the_verified_session_group(self):
        record = self.home / "listener.json"
        started = "501 Wed Dec 9 12:05:12 2026"
        with (patch.object(reviewer_registration, "process_start") as process,
              patch.object(reviewer_registration.os, "getuid", return_value=501),
              patch.object(reviewer_registration.os, "getpgid", return_value=89112),
              patch.object(reviewer_registration.os, "getsid", return_value=89112),
              patch.object(reviewer_registration.os, "killpg") as kill):
            record.write_text(json.dumps({"pid": 71057}))
            process.return_value = started
            with self.assertRaises(RuntimeError):
                reviewer_registration.stop_registered(record)
            kill.assert_not_called()
            process.return_value = ""
            reviewer_registration.stop_registered(record)
            kill.assert_not_called()

            session = {"pid": 89112, "state": "running", "process_start": started}
            record.write_text(json.dumps({"pid": 89134, "session": session}))
            process.side_effect = ["501 Wed Dec 9 12:06:00 2026"]
            with self.assertRaises(RuntimeError):
                reviewer_registration.stop_registered(record)
            kill.assert_not_called()
            process.side_effect = [started, ""]
            reviewer_registration.stop_registered(record)
            kill.assert_called_once_with(89112, reviewer_registration.signal.SIGTERM)


if __name__ == "__main__":
    unittest.main()
