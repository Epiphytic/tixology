"""Exercise retained heartbeat recovery through the operator entry point."""

import argparse
from contextlib import closing, redirect_stdout
import fcntl
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


INSTALL = Path(__file__).resolve().parents[1] / "deploy/native-pool/install-retained-heartbeat.py"
SOURCES = ("recover-slot.py", "recovery-common.py", "plugin_runtime.py",
           "detached_release.py", "expired_reassignment.py", "provider_capacity.py")
SOURCE = None
BASELINE = False


class RetainedHeartbeat(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.pool = self.root / "pool"
        self.pool.mkdir()
        for name in SOURCES:
            shutil.copy2(SOURCE / name, self.pool / name)
        self.script = self.pool / "recover-slot.py"
        self.backup = self.root / "source-backup"
        self.lock = self.pool / "guardian.lock"
        self.lock.touch(mode=0o600)
        self.slot = self.pool / "slot-2"
        self.binding = self.slot / "loop/original/binding.json"
        self.binding.parent.mkdir(parents=True)
        self.bound = {
            "ticket": "fixture", "claim": "a" * 64, "generation": "b" * 64,
            "signer": "c" * 64, "project": "tixology", "origin": "https://tix.dev.epiphytic.org",
        }
        self.binding.write_text(json.dumps(self.bound))
        self.exact = {
            **self.bound, "owner": self.bound["signer"], "path": "/task/fixture/",
            "binding": str(self.binding), "attempt": 2,
            "operator_checkpoint": {key: self.bound[key] for key in ("ticket", "claim", "generation")},
        }
        (self.slot / "guardian-recovery.json").write_text(json.dumps(self.exact))
        self.status = {
            "id": "fixture", "status": "claimed", "path": "/task/fixture/",
            "claimant": self.bound["signer"], "generation": self.bound["generation"],
            "expires_at": 1500,
        }
        self.database = self.root / "fixture-service.sqlite3"
        self.db = sqlite3.connect(self.database)
        self.addCleanup(self.db.close)
        self.db.execute("CREATE TABLE status (body TEXT)")
        self.db.execute("INSERT INTO status VALUES (?)", (json.dumps(self.status),))
        self.db.commit()
        self.now = 1000
        self.calls = []
        self.events = io.StringIO()

    def command(self, *args, succeeds=True):
        result = subprocess.run(
            [sys.executable, "-B", INSTALL, self.pool, self.backup, *args],
            text=True, capture_output=True,
        )
        self.assertEqual(result.returncode == 0, succeeds, result.stderr)
        return result

    def service_status(self):
        with closing(sqlite3.connect(self.database)) as observer:
            return json.loads(observer.execute("SELECT body FROM status").fetchone()[0])

    def store_status(self, updates):
        data = {**self.service_status(), **updates}
        with self.db:
            self.db.execute("UPDATE status SET body = ?", (json.dumps(data),))

    def exercise(self, *, heartbeat="unknown", commit=True, changes=None,
                 reads=(), resume_marker=False, prior=1500, complete=False,
                 binding_changes=None, elapsed=0, after_success=None,
                 prior_path="/task/fixture/"):
        if not BASELINE:
            self.command()
        self.store_status({"expires_at": prior, "path": prior_path})
        if resume_marker:
            (self.slot / "resume-host").touch()
        if binding_changes:
            self.binding.write_text(json.dumps({**self.bound, **binding_changes}))
        reads = iter(reads)
        writes = 0
        after_write = False

        def cli(command, **kwargs):
            nonlocal writes, after_write
            self.assertEqual(command[0], "fixture-tix")
            action = command[1]
            if action == "pubkey":
                return self.bound["signer"]
            if action == "claim-next":
                Path(command[3]).write_text(
                    json.dumps({**self.bound, **(binding_changes or {})}))
                return json.dumps({"resumed": True, "revision": 1})
            if action == "status":
                self.assertEqual(command[2:], ["fixture"])
                if after_write:
                    self.calls.append("status")
                    if not BASELINE:
                        self.assertEqual(kwargs["env"]["TIXOLOGY_TURN_BINDING"], str(self.binding))
                    failure = next(reads, None)
                    if failure == "timeout":
                        self.now += 12
                        raise subprocess.TimeoutExpired(command, 12)
                    if failure == "denied":
                        raise subprocess.CalledProcessError(1, command)
                    if failure == "late":
                        self.now = prior
                    if failure == "null":
                        return "null"
                return json.dumps(self.service_status())
            self.assertEqual(action, "heartbeat")
            self.assertEqual(command[2:], ["fixture", "--lease-seconds", "900"])
            self.assertEqual(kwargs["env"]["TIXOLOGY_TURN_BINDING"], str(self.binding))
            if not BASELINE:
                self.assertNotIn("TIXOLOGY_LEASE_TOKEN", kwargs["env"])
            self.calls.append("heartbeat")
            writes += 1
            if writes > 1:
                raise SystemExit("next scheduled heartbeat")
            after_write = True
            if complete:
                with closing(sqlite3.connect(self.binding.with_suffix(".json.sqlite3"))) as outbox:
                    outbox.executescript(
                        "CREATE TABLE updates (state, delivery);"
                        "INSERT INTO updates VALUES ('completed', 'accepted');"
                        "CREATE TABLE completion_request (comment);")
            if commit:
                self.store_status({"expires_at": max(prior, self.now + 900)})
            if changes:
                self.store_status(changes)
            self.now += elapsed
            if heartbeat == "timeout":
                self.now += 12
                raise subprocess.TimeoutExpired(command, 12)
            if heartbeat in ("unknown", "denied"):
                raise subprocess.CalledProcessError(3 if heartbeat == "unknown" else 1, command)
            if after_success:
                self.store_status(after_success)
            return json.dumps({"expires_at": self.service_status()["expires_at"]})

        def launch(*_args):
            self.calls.append("launch")
            raise SystemExit("successor launched")

        def sleep(seconds):
            self.calls.append(("sleep", seconds))
            self.now += seconds

        with patch.object(sys, "path", [str(self.pool), *sys.path]), \
                patch.dict(sys.modules), \
                patch.dict(os.environ, {"TIXOLOGY_TURN_BINARY": "fixture-tix",
                                        "TIXOLOGY_LEASE_TOKEN": "fixture-unrelated-token"}, clear=True), \
                patch.object(sys, "argv", [str(self.script), "2", "checkpoint"]), \
                patch.object(subprocess, "check_output", side_effect=cli), \
                patch.object(os, "execv", side_effect=launch), \
                patch("time.time", side_effect=lambda: self.now), \
                patch("time.sleep", side_effect=sleep), redirect_stdout(self.events):
            for name in ("plugin_runtime", "detached_release", "expired_reassignment", "provider_capacity"):
                sys.modules.pop(name, None)
            try:
                runpy.run_path(str(self.script), run_name="__main__")
            except (SystemExit, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
                return error
        self.fail("recovery returned")

    def test_committed_heartbeat_with_lost_response_keeps_exact_custody(self):
        result = self.exercise()
        self.assertEqual(self.service_status()["expires_at"], 1900)
        self.assertEqual(str(result), "next scheduled heartbeat")
        self.assertEqual(self.calls, ["heartbeat", "status", ("sleep", 40), "status", "heartbeat"])
        self.assertIn("held_heartbeat_renewal_verified", self.events.getvalue())

    def test_transport_error_before_commit_preserves_original_failure(self):
        result = self.exercise(commit=False, resume_marker=True)
        self.assertEqual(result.returncode, 3)
        self.assertEqual(self.service_status()["expires_at"], 1500)
        self.assertEqual(self.calls, ["heartbeat", "status"])
        self.assertTrue((self.slot / "resume-host").exists())

    def test_heartbeat_timeout_reads_back_before_another_mutation(self):
        result = self.exercise(heartbeat="timeout")
        self.assertEqual(str(result), "next scheduled heartbeat")
        self.assertEqual(self.calls, ["heartbeat", "status", ("sleep", 40), "status", "heartbeat"])

    def test_heartbeat_timeout_without_commit_preserves_timeout(self):
        result = self.exercise(heartbeat="timeout", commit=False)
        self.assertIsInstance(result, subprocess.TimeoutExpired)
        self.assertEqual(self.calls, ["heartbeat", "status"])

    def test_status_timeout_retries_only_the_read(self):
        result = self.exercise(reads=("timeout", None, "timeout"))
        self.assertEqual(str(result), "next scheduled heartbeat")
        self.assertEqual(self.calls, ["heartbeat", "status", ("sleep", 5), "status",
                                      ("sleep", 40), "status", ("sleep", 5), "status", "heartbeat"])

    def test_denied_heartbeat_is_not_inferred_from_status(self):
        result = self.exercise(heartbeat="denied", commit=False)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.calls, ["heartbeat"])

    def test_denied_signed_read_is_not_retried(self):
        result = self.exercise(reads=("denied",))
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.calls, ["heartbeat", "status"])

    def test_stale_deadline_prevents_even_the_mutation(self):
        result = self.exercise(prior=1025)
        self.assertIn("exact live lease not verified", str(result))
        self.assertEqual(self.calls, [])

    def test_changed_path_before_heartbeat_stops_custody(self):
        result = self.exercise(prior_path="/task/moved/")
        self.assertIn("signed claim ceased to match", str(result))
        self.assertEqual(self.calls, [])

    def test_changed_path_after_success_does_not_open_the_successor_gate(self):
        result = self.exercise(heartbeat="success", complete=True,
                               after_success={"status": "completed", "path": "/task/moved/"})
        self.assertIn("signed claim ceased to match", str(result))
        self.assertEqual(self.calls, ["heartbeat", ("sleep", 40), "status"])

    def test_prior_expiry_in_the_expected_renewal_window_is_insufficient(self):
        result = self.exercise(prior=1900, commit=False)
        self.assertEqual(result.returncode, 3)
        self.assertEqual(self.calls, ["heartbeat", "status"])

    def test_changed_binding_generation_cannot_prove_renewal(self):
        result = self.exercise(binding_changes={"generation": "d" * 64})
        self.assertEqual(result.returncode, 3)
        self.assertEqual(self.calls, ["heartbeat"])

    def test_readback_after_prior_lease_window_is_insufficient(self):
        result = self.exercise(reads=("late",))
        self.assertEqual(result.returncode, 3)
        self.assertEqual(self.calls, ["heartbeat", "status"])

    def test_readback_without_status_is_insufficient(self):
        result = self.exercise(reads=("null",))
        self.assertEqual(result.returncode, 3)
        self.assertEqual(self.calls, ["heartbeat", "status"])

    def test_timeout_uses_only_the_remaining_prior_lease_window(self):
        result = self.exercise(prior=1065, elapsed=41, heartbeat="timeout")
        self.assertIsInstance(result, subprocess.TimeoutExpired)
        self.assertEqual(self.calls, ["heartbeat"])

    def test_timeout_retry_cannot_outlast_the_prior_lease(self):
        result = self.exercise(prior=1065, elapsed=38, reads=("timeout",))
        self.assertIn("signed lease verification window exhausted", str(result))
        self.assertEqual(self.calls, ["heartbeat", "status"])

    def test_verified_renewal_supplies_the_next_status_deadline(self):
        result = self.exercise(prior=1065, elapsed=41)
        self.assertEqual(str(result), "next scheduled heartbeat")
        self.assertEqual(self.calls, ["heartbeat", "status", ("sleep", 40), "status", "heartbeat"])

    def test_normal_completion_still_requires_the_settled_outbox(self):
        result = self.exercise(heartbeat="success", complete=True,
                               after_success={"status": "completed"})
        self.assertEqual(str(result), "successor launched")
        self.assertEqual(self.calls, ["heartbeat", ("sleep", 40), "status", "launch"])

    def test_ambiguous_completion_does_not_open_the_successor_gate(self):
        result = self.exercise(changes={"status": "completed"}, complete=True)
        self.assertEqual(result.returncode, 3)
        self.assertEqual(self.calls, ["heartbeat", "status"])

    def test_install_retry_and_restore_are_source_only(self):
        before = self.script.read_bytes(), self.script.stat().st_mode
        checkpoint = (self.slot / "guardian-recovery.json").read_bytes()
        self.command()
        after = self.script.read_bytes(), self.script.stat().st_mode
        self.assertNotEqual(before[0], after[0])
        self.assertEqual(before[1], after[1])
        self.command()
        self.assertEqual(after, (self.script.read_bytes(), self.script.stat().st_mode))
        self.command("--restore")
        self.command("--restore")
        self.assertEqual(before, (self.script.read_bytes(), self.script.stat().st_mode))
        self.assertEqual(checkpoint, (self.slot / "guardian-recovery.json").read_bytes())

    def test_installer_refuses_active_guardian_and_changed_source(self):
        with self.lock.open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.assertIn("guardian is running", self.command(succeeds=False).stderr)
        self.assertFalse(self.backup.exists())
        self.command()
        self.script.write_text("# Another operator update\n")
        self.command("--restore", succeeds=False)
        self.assertEqual(self.script.read_text(), "# Another operator update\n")

    def test_failed_atomic_publication_leaves_original_and_reusable_backup(self):
        installer = runpy.run_path(str(INSTALL))
        before = self.script.read_bytes()
        replace = os.replace

        def fail_publication(staged, target):
            if target == self.script:
                raise OSError("fixture publication failed")
            replace(staged, target)

        with patch.object(os, "replace", side_effect=fail_publication):
            with self.assertRaisesRegex(OSError, "fixture publication failed"):
                installer["update"](self.pool, self.backup, False)
        self.assertEqual(self.script.read_bytes(), before)
        self.assertEqual((self.backup / self.script.name).read_bytes(), before)
        self.command()
        self.command("--restore")
        self.assertEqual(self.script.read_bytes(), before)


def reject_readback(changes):
    def test(self):
        result = self.exercise(changes=changes, resume_marker=True)
        self.assertEqual(result.returncode, 3)
        self.assertEqual(self.calls, ["heartbeat", "status"])
        self.assertTrue((self.slot / "resume-host").exists())
    return test


for case, changes in {
    "wrong_ticket": {"id": "different"},
    "wrong_path": {"path": "/task/different/"},
    "wrong_owner": {"claimant": "d" * 64},
    "wrong_generation": {"generation": "e" * 64},
    "released": {"status": "awaiting_review"},
    "expired": {"expires_at": 1000},
    "still_live_but_too_short": {"expires_at": 1700},
    "impossibly_far_expiry": {"expires_at": 5000},
    "malformed_expiry": {"expires_at": "1900"},
}.items():
    setattr(RetainedHeartbeat, f"test_readback_rejects_{case}", reject_readback(changes))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="source-only pool or predecessor operator directory")
    parser.add_argument("--baseline", action="store_true", help="skip patch installation for RED")
    options, extra = parser.parse_known_args()
    SOURCE, BASELINE = options.source.resolve(), options.baseline
    unittest.main(argv=[__file__, *extra])
