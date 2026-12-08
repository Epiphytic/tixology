"""Exercise the bounded retry policy without relying on a remote service."""

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / "integrations/agent-turn/scripts/review-apply.py"
sys.path.insert(0, str(SCRIPT.parent))
PROPOSAL = "a" * 64
PROPOSER = "b" * 64
REVIEWER = "c" * 64


class Fixture:
    def __init__(self, module):
        self.module = module
        self.calls = []
        self.now = 0
        self.sleeps = []
        self.status = "claimed"
        self.version = 1
        self.approve = None
        self.authorized = True
        self.proposal = {
            "id": PROPOSAL, "proposer": PROPOSER, "reviewer": None,
            "proposed_at": 1000000, "outcome": "pending",
            "change": {
                "kind": "ticket_edit", "target_id": "task",
                "expected_version": 1, "description": "new private proposal text",
            },
            "before": {"description": "old private proposal text"},
        }

    def call(self, *args):
        self.calls.append(args)
        match args:
            case ("pubkey",):
                return REVIEWER
            case ("approvals", "show", _):
                if not self.authorized:
                    raise self.module.CommandError(404)
                return self.proposal.copy()
            case ("status", "task"):
                return {"id": "task", "status": self.status}
            case ("read", "task"):
                return {"id": "task", "version": self.version, "title": "Task",
                        "document": {"description": self.proposal["change"]["description"]}}
            case ("approve", _):
                if self.approve == "uncertain":
                    raise self.module.CommandError()
                if self.approve == "always-conflict" or self.status == "claimed":
                    raise self.module.CommandError(409, {
                        "error": "task has retained work; use an explicit ticket revision",
                        "revision": 1, "garbage": "secret diagnostic",
                    })
                self.version += 1
                self.proposal.update(outcome="approved", reviewer=REVIEWER,
                                     resulting_revisions=[{"id": "task", "version": self.version}])
                return self.proposal.copy()
        raise AssertionError(args)

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds

    @property
    def writes(self):
        return self.calls.count(("approve", PROPOSAL))


class RecoveryTest(unittest.TestCase):
    def setUp(self):
        assert SCRIPT.is_file(), "review recovery command is missing"
        spec = importlib.util.spec_from_file_location("review_apply", SCRIPT)
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name)
        self.fixture = Fixture(self.module)
        self.recovery = self.session()

    def session(self, origin="http://127.0.0.1:1234", project="fixture"):
        return self.module.Recovery(
            self.fixture.call, self.path, origin, project,
            monotonic=lambda: self.fixture.now, sleep=self.fixture.sleep,
        )

    def start(self):
        reviewed = self.recovery.inspect(PROPOSAL)
        return self.recovery.apply(PROPOSAL, reviewed["digest"])

    def test_inspect_delivers_exact_scoped_read_guidance(self):
        reviewed = self.recovery.inspect(PROPOSAL)
        self.assertIn(f"tix approvals show {PROPOSAL}", reviewed["next_information"])
        self.assertIn("tix read task", reviewed["next_information"])
        self.assertNotIn("private proposal text", reviewed["next_information"])
        self.assertEqual(self.fixture.writes, 0)

    def test_only_approval_disables_native_recovery_in_its_subprocess(self):
        result = subprocess.CompletedProcess([], 0, stdout="{}", stderr="")
        with patch.dict(os.environ, {"TIXOLOGY_RECOVERY_BUDGET_MS": "750", "TIX_TEST_MARKER": "kept"}):
            with patch.object(self.module, "tix_binary", return_value="/fixture/tix"):
                with patch.object(self.module.subprocess, "run", return_value=result) as run:
                    self.module.command("approve", PROPOSAL)
                    argv = run.call_args.args[0]
                    env = run.call_args.kwargs["env"]
                    self.assertEqual(argv, ["/fixture/tix", "approve", PROPOSAL])
                    self.assertEqual(env["TIXOLOGY_RECOVERY_BUDGET_MS"], "0")
                    self.assertEqual(env["TIX_TEST_MARKER"], "kept")
                    self.assertEqual(os.environ["TIXOLOGY_RECOVERY_BUDGET_MS"], "750")

                    self.module.command("approvals", "show", PROPOSAL)
                    options = run.call_args.kwargs
                    self.assertEqual(options["env"]["TIX_TEST_MARKER"], "kept")
                    self.assertLess(int(options["env"]["TIXOLOGY_RECOVERY_BUDGET_MS"]), 750)
                    self.assertLessEqual(options["timeout"], 0.75)

                    with patch.dict(os.environ, {"TIXOLOGY_RECOVERY_BUDGET_MS": "0"}):
                        self.module.command("read", "task")
                    options = run.call_args.kwargs
                    self.assertEqual(options["env"]["TIXOLOGY_RECOVERY_BUDGET_MS"], "0")
                    self.assertEqual(options["timeout"], 5)

    def test_records_409_and_pending_separately_until_signed_completion(self):
        deferred = self.start()
        self.assertEqual(deferred["phase"], "deferred")
        self.assertEqual(deferred["outcome"], "pending")
        self.assertEqual(deferred["last_apply"]["http_status"], 409)
        self.assertEqual(deferred["last_apply"]["work_revision"], 1)
        self.assertEqual(self.fixture.writes, 1)
        self.fixture.status = "open"
        still_deferred = self.session().resume(PROPOSAL, wait_seconds=30)
        self.assertEqual(still_deferred["phase"], "deferred")
        self.assertEqual(self.fixture.sleeps, [1, 2, 4, 8, 8, 7])
        self.assertEqual(self.fixture.writes, 1)

        self.fixture.status = "completed"
        settled = self.session().resume(PROPOSAL)
        self.assertEqual(settled["phase"], "settled")
        self.assertEqual(settled["outcome"], "approved")
        self.assertEqual(settled["resulting_revision"], {"id": "task", "version": 2})
        self.assertTrue(settled["readback_verified"])
        self.assertEqual(self.fixture.writes, 2)
        self.assertEqual(self.session().resume(PROPOSAL), settled)
        self.assertEqual(self.fixture.writes, 2)
        journal = next(self.path.glob("*.json"))
        for private in ("new private proposal text", "old private proposal text", "secret diagnostic"):
            self.assertNotIn(private, journal.read_text())

    def test_requires_new_review_for_a_changed_target_and_mismatched_digest(self):
        with self.assertRaises(self.module.RecoveryError):
            self.recovery.apply(PROPOSAL, "0" * 64)
        self.assertEqual(self.fixture.writes, 0)
        self.start()
        self.fixture.version += 1
        self.fixture.status = "completed"
        self.assertEqual(self.session().resume(PROPOSAL)["phase"], "review_required")
        self.assertEqual(self.fixture.writes, 1)

    def test_requires_authority_and_correct_target_session_on_resume(self):
        self.start()
        self.fixture.status = "completed"
        self.fixture.authorized = False
        self.assertEqual(self.recovery.resume(PROPOSAL)["phase"], "deferred")
        with self.assertRaises(self.module.RecoveryError):
            self.session(project="other").resume(PROPOSAL)
        self.assertEqual(self.fixture.writes, 1)

    def test_ambiguous_apply_is_reconciled_without_resending(self):
        self.fixture.approve = "uncertain"
        self.assertEqual(self.start()["phase"], "uncertain")
        self.fixture.status = "completed"
        self.assertEqual(self.recovery.resume(PROPOSAL)["phase"], "uncertain")
        self.assertEqual(self.fixture.writes, 1)
        self.fixture.version = 2
        self.fixture.proposal.update(outcome="approved", reviewer=REVIEWER,
                                     resulting_revisions=[{"id": "task", "version": 2}])
        self.assertEqual(self.recovery.resume(PROPOSAL)["phase"], "settled")
        self.assertEqual(self.fixture.writes, 1)

    def test_external_settlement_is_distinct_from_the_reviewed_signer(self):
        self.start()
        self.fixture.version = 2
        self.fixture.proposal.update(outcome="approved", reviewer="d" * 64,
                                     resulting_revisions=[{"id": "task", "version": 2}])
        settled = self.session().resume(PROPOSAL)
        self.assertEqual(settled["outcome"], "approved")
        self.assertEqual(settled["applied_by"], "d" * 64)
        self.assertFalse(settled["reviewer_matches"])
        self.assertEqual(settled["blocker"], "settled_by_other_reviewer")
        self.assertEqual(self.fixture.writes, 1)

    def test_later_ticket_edits_preserve_proven_readback(self):
        self.start()
        self.fixture.status = "completed"
        settled = self.session().resume(PROPOSAL)
        self.assertTrue(settled["readback_verified"])
        self.fixture.version = 3
        self.fixture.authorized = False
        self.assertEqual(self.session().resume(PROPOSAL), settled)

    def test_records_crashed_attempt_before_transmission(self):
        self.start()
        journal = next(self.path.glob("*.json"))
        state = json.loads(journal.read_text())
        state.update(phase="applying", attempts=2)
        journal.write_text(json.dumps(state))
        self.fixture.status = "completed"
        self.assertEqual(self.session().resume(PROPOSAL)["phase"], "uncertain")
        self.assertEqual(self.fixture.writes, 1)

    def test_second_conflict_exhausts_the_reviewed_decision(self):
        self.start()
        self.fixture.status = "completed"
        self.fixture.approve = "always-conflict"
        self.assertEqual(self.recovery.resume(PROPOSAL)["phase"], "exhausted")
        self.fixture.approve = None
        self.assertEqual(self.recovery.resume(PROPOSAL)["phase"], "exhausted")
        self.assertEqual(self.fixture.writes, 2)


if __name__ == "__main__":
    unittest.main()
