"""Exercise native pool intake in an isolated listener directory."""

import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[1]
LISTENER = Path(os.environ["NATIVE_POOL_LISTENER"])
SCOPE = "/task/native-build-pool/"


def _tix_binary():
    for key in ("TIX_BIN", "TIXOLOGY_TEST_BIN"):
        value = os.environ.get(key)
        if value:
            path = Path(value).resolve()
            if path.is_file():
                return str(path)
            raise FileNotFoundError(f"{key} does not exist: {path}")
    target_root = Path(os.environ.get("CARGO_TARGET_DIR") or (REPO / "target"))
    for profile in ("debug", "release"):
        candidate = target_root / profile / "tix"
        if candidate.is_file():
            return str(candidate.resolve())
    raise FileNotFoundError("tix binary not found; set TIX_BIN or build crates/cli --bin tix")


def ENROLL(role_directory, principal):
    proc = subprocess.run(
        [_tix_binary(), "pool", "custody", "enroll-monitor", str(role_directory), principal],
        capture_output=True, text=True, check=False,
    )
    if proc.returncode != 0:
        raise ValueError(proc.stderr.strip() or "enroll-monitor failed")
MONITOR = "a" * 64
PROPOSAL = {
    "id": "test-proposal",
    "proposer": MONITOR,
    "outcome": "pending",
    "change": {"kind": "ticket_edit", "target_id": "pool-task", "expected_version": 1},
}


class ListenerTests(unittest.TestCase):
    def run_listener(self, steps, *, revoke_during_assessment=False, stale_during_assessment=False):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "listener.py"
            shutil.copyfile(LISTENER, source)
            (root / "repository-proposer").write_text("repository")
            role = root / "tix"
            role.mkdir()
            stop = role / "stop"
            stop.touch()
            with patch.object(sys, "argv", [str(source), "tix"]):
                run = runpy.run_path(str(source))["run"]
            stop.unlink()
            config = role / "approved-external-proposers.json"
            reviews = []
            approvals = []
            events = []
            before = iter(steps)
            step = {}
            proposal = dict(PROPOSAL)
            target = {}

            def cli(*args, checked=True):
                nonlocal step
                if args[:2] == ("approvals", "list"):
                    step = next(before)
                    if step.get("enrolled"):
                        ENROLL(role, MONITOR)
                    if step.get("evidence"):
                        evidence = role / "supporting-evidence"
                        evidence.mkdir(exist_ok=True)
                        (evidence / f"{proposal['id']}.json").write_text('{"verified": true}')
                    target.clear()
                    target.update(step.get("target") or {})
                    return {"proposals": [{"id": proposal["id"]}] * 2}
                if args[:2] == ("approvals", "show"):
                    return dict(proposal)
                if args[0] == "read":
                    return dict(target) or None
                if args[0] == "approve":
                    approvals.append(args[1])
                    proposal["outcome"] = "approved"
                    if step.get("approval_timeout"):
                        raise subprocess.TimeoutExpired("approve", 20)
                    return None if step.get("lost_response") else {}
                self.fail(args)

            def assess(proposal, facts):
                reviews.append(facts)
                if revoke_during_assessment:
                    config.unlink()
                if stale_during_assessment:
                    target["version"] += 1
                return {"decision": step.get("decision", "approve"), "reason": "fixture"}

            cycles = 0

            def sleep(_):
                nonlocal cycles
                cycles += 1
                if cycles == len(steps):
                    stop.touch()

            with patch.dict(run.__globals__, {
                "cli": cli,
                "assess": assess,
                "event": lambda name, **fields: events.append((name, fields)),
                "time": type("Time", (), {"sleep": staticmethod(sleep)}),
            }):
                run()
            return reviews, approvals, events

    def test_enrollment_after_deferral_and_duplicate_after_settlement(self):
        target = {"path": SCOPE + "pool-task/", "version": 1}
        reviews, approvals, events = self.run_listener([
            {"target": target},
            {"target": target, "enrolled": True},
            {"target": target},
        ])
        self.assertTrue(any(fields.get("reason") == "proposer_not_enrolled" for _, fields in events))
        self.assertEqual(len(reviews), 1)
        self.assertEqual(approvals, [PROPOSAL["id"]])

    def test_read_recovery_and_outside_scope(self):
        reviews, approvals, _ = self.run_listener([
            {"enrolled": True},
            {"target": {"path": "/task/elsewhere/pool-task/", "version": 1}},
            {"target": {"path": SCOPE + "pool-task/", "version": 1}},
        ])
        self.assertEqual(len(reviews), 1)
        self.assertEqual(approvals, [PROPOSAL["id"]])

    def test_independent_deferral_reassessed_only_after_evidence_changes(self):
        target = {"path": SCOPE + "pool-task/", "version": 1}
        reviews, approvals, _ = self.run_listener([
            {"target": target, "enrolled": True, "decision": "defer"},
            {"target": target, "decision": "defer"},
            {"target": target, "evidence": True},
        ])
        self.assertEqual(len(reviews), 2)
        self.assertNotIn("coordinator_verified_evidence", reviews[0])
        self.assertIn("coordinator_verified_evidence", reviews[1])
        self.assertEqual(approvals, [PROPOSAL["id"]])

    def test_lost_approval_response_uses_signed_outcome(self):
        target = {"path": SCOPE + "pool-task/", "version": 1}
        reviews, approvals, _ = self.run_listener([
            {"target": target, "enrolled": True, "lost_response": True},
            {"target": target},
        ])
        self.assertEqual(len(reviews), 1)
        self.assertEqual(approvals, [PROPOSAL["id"]])

    def test_approval_timeout_reads_committed_outcome(self):
        target = {"path": SCOPE + "pool-task/", "version": 1}
        reviews, approvals, events = self.run_listener([
            {"target": target, "enrolled": True, "approval_timeout": True},
        ])
        self.assertEqual(len(reviews), 1)
        self.assertEqual(approvals, [PROPOSAL["id"]])
        self.assertIn(("decision_readback", {
            "id": PROPOSAL["id"], "attempted": False, "outcome": "approved",
        }), events)

    def test_setup_is_scoped_and_idempotent(self):
        with tempfile.TemporaryDirectory() as directory:
            role = Path(directory)
            config = role / "approved-external-proposers.json"
            other = {
                "coordinator_authorized": True,
                "principal": "b" * 64,
                "scope": SCOPE + "other/",
            }
            config.write_text(json.dumps([other]))
            ENROLL(role, MONITOR)
            expected = [other, {
                "coordinator_authorized": True,
                "principal": MONITOR,
                "scope": SCOPE,
            }]
            self.assertEqual(json.loads(config.read_text()), expected)
            ENROLL(role, MONITOR)
            with self.assertRaises(ValueError):
                ENROLL(role, "invalid")
            self.assertEqual(json.loads(config.read_text()), expected)

    def test_rechecks_enrollment_and_version_before_approval(self):
        target = {"path": SCOPE + "pool-task/", "version": 1}
        for check in ("revoke_during_assessment", "stale_during_assessment"):
            with self.subTest(check=check):
                reviews, approvals, _ = self.run_listener(
                    [{"target": target, "enrolled": True}], **{check: True}
                )
                self.assertEqual(len(reviews), 1)
                self.assertEqual(approvals, [])


if __name__ == "__main__":
    unittest.main()
