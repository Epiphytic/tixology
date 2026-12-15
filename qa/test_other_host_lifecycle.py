"""Exercise the exact OpenCode acknowledgment gate without a model."""
import json
import os
import signal
import subprocess
import tempfile
from threading import Event
import importlib.util
import sqlite3
from contextlib import closing
import sys
from unittest.mock import patch
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "integrations/agent-turn/scripts"))
import assignment
import opencode_adapter
import worker_loop
from opencode_adapter import OpenCodeSession, RecoveryHold


spec = importlib.util.spec_from_file_location("turn_update", Path(sys.path[0]) / "turn-update.py")
turn_update = importlib.util.module_from_spec(spec)
spec.loader.exec_module(turn_update)


class AntigravityTests(unittest.TestCase):
    def test_managed_stop_waits_for_clean_exit_and_cannot_override_a_continuation(self):
        with closing(sqlite3.connect(":memory:")) as db:
            turn_update.record_agy_stop(db, "awaiting_exit")
            self.assertFalse(turn_update.agy_can_deliver(db))
            turn_update.record_agy_stop(db, "held")
            turn_update.record_agy_stop(db, "awaiting_exit")
            with self.assertRaisesRegex(ValueError, "continuation"):
                turn_update.accept_agy_exit(db)
            self.assertFalse(turn_update.agy_can_deliver(db))

    def test_managed_stop_does_not_accept_legacy_ambiguous_payload(self):
        event = {"hookEventName": "Stop", "fullyIdle": True, "conversationId": "fixture"}
        self.assertIsNone(turn_update.host_turn(event, managed=True))

    def test_managed_first_stop_can_deliver_after_clean_exit(self):
        with closing(sqlite3.connect(":memory:")) as db:
            turn_update.record_agy_stop(db, "awaiting_exit")
            self.assertFalse(turn_update.agy_can_deliver(db))
            turn_update.accept_agy_exit(db)
            self.assertTrue(turn_update.agy_can_deliver(db))


class CancellationServer:
    def create(self, root, block_creation=False, fail_interrupt=False, block_interrupt=False):
        from host_telemetry_probe import LocalServer, QuietHandler

        fixture = self
        self.calls = []
        self.creating, self.release_creation = Event(), Event()
        self.waiting, self.interrupted = Event(), Event()
        self.release_interrupt = Event()

        class Handler(QuietHandler):
            def do_POST(self):
                self.read_json()
                path = self.path
                fixture.calls.append(path)
                if path == "/api/session":
                    fixture.creating.set()
                    if block_creation and not fixture.release_creation.wait(8):
                        return self.reply(503, b"{}")
                    body = {"data": {"id": "ses_fixture", "location": {"directory": str(root)}}}
                elif path.endswith("/prompt"):
                    body = {"data": {"id": "msg_user", "sessionID": "ses_fixture", "type": "user"}}
                elif path.endswith("/interrupt"):
                    fixture.interrupted.set()
                    if block_interrupt and not fixture.release_interrupt.wait(8):
                        return self.reply(503, b"{}")
                    if fail_interrupt == "transport":
                        return self.reply(503, b"{}")
                    body = {} if fail_interrupt else {"interrupted": not block_creation}
                elif path.endswith("/wait"):
                    if not fixture.interrupted.is_set():
                        fixture.waiting.set()
                        fixture.interrupted.wait(8)
                    return self.reply(204, b"")
                else:
                    return self.reply(400, b"{}")
                self.reply(200, json.dumps(body).encode())

        return LocalServer(Handler)


class OpenCodeCancellationTests(unittest.TestCase):
    def launch_and_signal(self, signum, *, block_creation=False, fail_interrupt=False, repeat=False):
        from native_host_lifecycle import fixture_child
        from native_other_host_lifecycle import isolated, managed_opencode_fixture

        with tempfile.TemporaryDirectory(prefix="tix-open-signal-") as directory:
            root = Path(directory).resolve()
            fixture = CancellationServer()
            with fixture.create(root, block_creation, fail_interrupt, repeat) as server, server.running():
                env = isolated(root) | {"TIXOLOGY_OPENCODE_URL": f"http://127.0.0.1:{server.server_port}"}
                command, env, delivery = managed_opencode_fixture(root, "/fixture/opencode", env)
                binding = Path(env["TIXOLOGY_TURN_BINDING"])
                binding.with_name("stop-recovery.json").write_text("{}")
                with fixture_child(command, cwd=root, env=env, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as launcher:
                    try:
                        ready = fixture.creating if block_creation else fixture.waiting
                        self.assertTrue(ready.wait(6), "adapter never entered the blocked native request")
                        launcher.send_signal(signum)
                        fixture.release_creation.set()
                        if repeat and fixture.interrupted.wait(3):
                            launcher.send_signal(signal.SIGHUP)
                        fixture.release_interrupt.set()
                        out, err = launcher.communicate(timeout=8)
                    finally:
                        fixture.release_creation.set()
                        fixture.release_interrupt.set()
                        fixture.interrupted.set()
                receipt = json.loads(binding.with_suffix(".json.exit.json").read_text())
                self.assertFalse(delivery.exists())
                expected = opencode_adapter.EXIT_UNCONFIRMED if fail_interrupt else 128 + signum
                self.assertEqual(launcher.returncode, expected, (out, err, fixture.calls))
                self.assertEqual(receipt["exit_status"], expected)
                self.assertEqual(fixture.calls.count("/api/session/ses_fixture/interrupt"), 1)
                self.assertEqual(fixture.calls.count("/api/session/ses_fixture/prompt"), 0 if block_creation else 1)
                waits = [path for path in fixture.calls if path.endswith("/wait")]
                self.assertEqual(len(waits), 1 if block_creation or fail_interrupt else 2)

    def test_unconfirmed_native_exit_cannot_start_supervisor_recovery(self):
        for resume_stop in (False, True):
            with self.subTest(resume_stop=resume_stop), \
                    patch.object(worker_loop, "resume_retained") as launch, \
                    patch.object(worker_loop, "finish_claim") as settle:
                with self.assertRaises(SystemExit) as exit_info:
                    worker_loop.finish_or_resume("tix", None, None, None, None, {}, None, None,
                                                 None, opencode_adapter.EXIT_UNCONFIRMED, resume_stop)
                self.assertEqual(exit_info.exception.code, opencode_adapter.EXIT_UNCONFIRMED)
                launch.assert_not_called()
                settle.assert_not_called()

    def test_termination_cancels_work_and_waits(self):
        for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            with self.subTest(signum=signum):
                self.launch_and_signal(signum)

    def test_failed_cancellation_survives_launcher_exit_mapping(self):
        for failure in ("transport", "invalid acknowledgment"):
            with self.subTest(failure=failure):
                self.launch_and_signal(signal.SIGTERM, fail_interrupt=failure)

    def test_repeated_signal_does_not_abort_native_cleanup(self):
        self.launch_and_signal(signal.SIGTERM, repeat=True)

    def test_cancellation_during_session_post_interrupts_without_prompt(self):
        self.launch_and_signal(signal.SIGTERM, block_creation=True)


class OpenCodeTests(unittest.TestCase):
    def controller(self, compaction):
        self.calls = []
        session = "ses_fixture"
        user = {"id": "msg_user", "type": "user"}
        completed = {"id": "msg_response", "type": "assistant", "finish": "stop", "time": {"completed": 1}}
        idle = {"id": "msg_idle", "type": "idle", "outcome": "succeeded"}
        baseline = [user, completed, idle]
        reads = 0
        def request(path, data=None, timeout=5):
            nonlocal reads
            self.calls.append(path)
            if path.endswith("/wait"):
                return None
            if path.endswith("/inbox"):
                return {"data": []}
            if path.endswith("/prompt"):
                return {"data": {"id": user["id"], "sessionID": session, "type": "user"}}
            if path.endswith("/compact"):
                return {"data": {"id": "msg_reset", "sessionID": session, "type": "compaction"}}
            reads += 1
            return {"data": baseline if reads == 1 else baseline + compaction}
        return OpenCodeSession(session, request, timeout=0.2)

    def test_managed_stale_assignment_never_creates_native_session(self):
        binding = {"ticket": "fixture"}
        activation = {"binding": binding, "binding_path": "/fixture/binding.json", "attempt": "trial",
                      "revision": 1, "workflow": None, "host": "opencode",
                      "context_sha256": "fixture"}
        env = {assignment.ACTIVATION: "/fixture/activation.json", "TIXOLOGY_CLAIM_CONTEXT": "/fixture/context.json"}
        with patch.dict(os.environ, env, clear=True), patch.object(sys, "argv", [
                "opencode_adapter.py", "--managed-http", "fixture"]), \
                patch.object(assignment, "load", return_value=activation), \
                patch("intake.read_snapshot", return_value=({}, b"{}")), \
                patch.object(assignment, "verify_current", side_effect=assignment.StaleAssignment("retired")) as verify, \
                patch.object(opencode_adapter, "request_from_environment") as request:
            with self.assertRaisesRegex(assignment.StaleAssignment, "retired"):
                opencode_adapter.main()
            verify.assert_called_once()
            request.return_value.assert_not_called()

    def test_wait_and_idle_ack_do_not_admit_followup_after_compaction_failure(self):
        session = self.controller([{"id": "msg_reset", "type": "compaction", "status": "failed"}])
        self.assertEqual(session.prompt("initial"), "msg_user")
        with self.assertRaises(RecoveryHold):
            session.compact("msg_user")
        with self.assertRaises(RecoveryHold):
            session.prompt("must not be sent")
        self.assertEqual(sum(path.endswith("/prompt") for path in self.calls), 1)

    def test_exact_completed_compaction_is_acknowledged(self):
        session = self.controller([{"id": "msg_reset", "type": "compaction", "status": "completed"}])
        self.assertEqual(session.prompt("initial"), "msg_user")
        self.assertEqual(session.compact("msg_user"), "msg_reset")
        self.assertEqual([path.split("?")[0].rsplit("/", 1)[-1] for path in self.calls],
                         ["prompt", "wait", "message", "compact", "wait", "message", "inbox"])

    def test_interposed_turn_and_foreign_compaction_hold_even_with_exact_result(self):
        exact = {"id": "msg_reset", "type": "compaction", "status": "completed"}
        for foreign in ({"id": "msg_foreign", "type": "user"},
                        {"id": "msg_foreign", "type": "compaction", "status": "completed"}):
            for messages in ([foreign, exact], [exact, foreign]):
                with self.subTest(messages=messages):
                    session = self.controller(messages)
                    session.prompt("initial")
                    with self.assertRaises(RecoveryHold):
                        session.compact("msg_user")
                    with self.assertRaises(RecoveryHold):
                        session.prompt("held")
                    self.assertEqual(sum(path.endswith("/prompt") for path in self.calls), 1)

    def test_wait_timeout_does_not_turn_foreign_acknowledgment_into_success(self):
        session = self.controller([{"id": "msg_other", "type": "compaction", "status": "completed"}])
        session.prompt("initial")
        with self.assertRaises(RecoveryHold):
            session.compact("msg_user")
        with self.assertRaises(RecoveryHold):
            session.prompt("held")

    def test_mismatch_or_external_compaction_never_authorizes_a_prompt(self):
        session = self.controller([{"id": "msg_other", "type": "compaction", "status": "completed"}])
        self.assertEqual(session.prompt("initial"), "msg_user")
        with self.assertRaises(RecoveryHold):
            session.compact("msg_other")
        self.assertFalse(any(path.endswith("/compact") for path in self.calls))


if __name__ == "__main__":
    unittest.main()
