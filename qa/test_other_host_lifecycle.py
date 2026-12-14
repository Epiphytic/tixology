"""Exercise the exact OpenCode acknowledgment gate without a model."""
import os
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
