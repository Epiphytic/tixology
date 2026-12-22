import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import subscription as s


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.helper = self.root / "provision"
        self.done = self.root / "called"
        self.helper.write_text('#!/bin/sh\ntest -z "$OPENAI_API_KEY" || exit 1\necho yes >> called\n')
        self.helper.chmod(0o700)
        self.policy = {"provisioner": str(self.helper),
                       "sha256": hashlib.sha256(self.helper.read_bytes()).hexdigest()}
        self.ok = (b"READY", b"model: chosen\n")

    def run_gate(self, *events):
        with patch.object(s, "check"), patch.dict(os.environ, OPENAI_API_KEY="forbidden"), \
                patch.object(s, "probe", side_effect=events):
            return s.allocate("ticket", "chosen", self.policy)

    def test_no_start_on_failure(self):
        cases = [(b"invalid_api_key", "invalid_key"), (b"model_not_found", "missing_model"),
                 (b"codex_byok_restricted_by_api_credit_promo", "billing"),
                 (b"token_expired", "login_required"), (b"rate_limit_exceeded", "rate_limit"),
                 (b"unknown", "unclassified")]
        for diagnostic, reason in cases:
            error = subprocess.CalledProcessError(1, ["codex"], stderr=diagnostic + b" PRIVATE")
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, "^" + reason + "$"):
                self.run_gate(error)
        for bad in [(b"READY", b"model: other"), (b"unavailable", b"model: chosen")]:
            with self.assertRaises(ValueError):
                self.run_gate(bad)
        self.assertFalse(self.done.exists())

    def test_success_has_no_reusable_result(self):
        self.run_gate(self.ok)
        with self.assertRaises(ValueError):
            self.run_gate(subprocess.TimeoutExpired("codex", 1))
        self.assertEqual(self.done.read_text(), "yes\n")

    def test_tampered_helper(self):
        self.helper.write_text("#!/bin/sh\ntouch called\n")
        with self.assertRaises(ValueError):
            self.run_gate(self.ok)
        self.assertFalse(self.done.exists())

    def test_stale_after_claim_read(self):
        with patch.object(s.time, "monotonic", side_effect=[1, 1000, 2000]), self.assertRaises(ValueError):
            self.run_gate(self.ok)
        self.assertFalse(self.done.exists())

    def test_errors_are_bounded(self):
        self.assertEqual(s.public_reason(ValueError("PRIVATE")), "admission_failed")
        self.assertEqual(s.public_reason(ValueError("billing")), "billing")
        self.assertEqual(s.public_reason(OSError("PRIVATE")), "admission_failed")

    def test_native_logout(self):
        with patch.object(s, "check"), patch.object(s, "local", side_effect=subprocess.CalledProcessError(
                1, ["codex", "login", "status"], output=b"Not logged in")):
            with self.assertRaisesRegex(ValueError, "^login_required$"):
                s.allocate("ticket", "chosen", self.policy)
        self.assertFalse(self.done.exists())

    def test_changed_account_or_cli_requires_fresh_probe(self):
        with patch.object(s, "check"), patch.object(s, "probe", side_effect=[
                self.ok, (b"READY", b"model: changed"), subprocess.TimeoutExpired("codex", 1)]) as probe:
            s.allocate("ticket", "chosen", self.policy)
            for _ in range(2):
                with self.assertRaises(ValueError):
                    s.allocate("ticket", "chosen", self.policy)
            self.assertEqual(probe.call_count, 3)
        self.assertEqual(self.done.read_text(), "yes\n")

    def test_use_only_verified_bytes(self):
        def swap(*args):
            if gate.call_count == 2:
                self.helper.write_text("#!/bin/sh\necho swapped > called\n")
        with patch.object(s, "check", side_effect=swap) as gate, patch.object(s, "probe", return_value=self.ok):
            s.allocate("t", "chosen", self.policy)
        self.assertEqual(self.done.read_text(), "yes\n")

    def test_insecure_permissions(self):
        self.helper.chmod(0o740)
        with self.assertRaisesRegex(ValueError, "^invalid_helper$"):
            self.run_gate(self.ok)
        self.assertFalse(self.done.exists())

    def test_child_failure(self):
        self.helper.write_text("#!/bin/sh\nexit 1\n")
        self.policy["sha256"] = hashlib.sha256(self.helper.read_bytes()).hexdigest()
        with self.assertRaisesRegex(ValueError, "^helper_failed$"):
            self.run_gate(self.ok)

    def test_timeout(self):
        with patch.object(s.subprocess, "Popen") as factory, patch.object(s.os, "killpg") as kill:
            child = factory.return_value.__enter__.return_value
            child.wait.side_effect = subprocess.TimeoutExpired("helper", 180)
            with patch.object(s.time, "monotonic", side_effect=[0, 1, 2, 183]), \
                    self.assertRaisesRegex(ValueError, "^helper_timeout$"):
                self.run_gate(self.ok)
            kill.assert_called_once_with(child.pid, s.signal.SIGKILL)

    def test_child_cannot_consume_script(self):
        self.helper.write_text("#!/bin/sh\ncat >/dev/null\necho cleaned > called\nexit 7\n")
        self.policy["sha256"] = hashlib.sha256(self.helper.read_bytes()).hexdigest()
        with self.assertRaisesRegex(ValueError, "^helper_failed$"):
            self.run_gate(self.ok)
        self.assertEqual(self.done.read_text(), "cleaned\n")

    def test_subscription_exhaustion(self):
        for text in [b"usage_limit_reached", b"You hit your usage limit"]:
            error = subprocess.CalledProcessError(1, ["codex"], stderr=text)
            with self.assertRaisesRegex(ValueError, "^rate_limit$"):
                self.run_gate(error)
        self.assertFalse(self.done.exists())

    def test_exiting_group_does_not_mask_success(self):
        with patch.object(s.os, "killpg", side_effect=PermissionError):
            self.run_gate(self.ok)
        self.assertEqual(self.done.read_text(), "yes\n")

    def test_interrupt_reaps_detached_children(self):
        import signal
        for sig in (signal.SIGHUP, signal.SIGTERM):
            previous = signal.getsignal(sig)
            with patch.object(s.subprocess, "Popen") as factory, patch.object(s.os, "killpg") as kill:
                child = factory.return_value.__enter__.return_value
                def interrupt(timeout):
                    handler = signal.getsignal(sig)
                    self.assertTrue(callable(handler))
                    handler(sig, None)
                    return 0
                child.wait.side_effect = interrupt
                with self.assertRaisesRegex(ValueError, "^helper_interrupted$"):
                    self.run_gate(self.ok)
                kill.assert_called_once_with(child.pid, signal.SIGKILL)
            self.assertEqual(signal.getsignal(sig), previous)
