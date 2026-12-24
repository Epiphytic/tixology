import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import receipt
import subscription


class ReceiptTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.key = self.root / "result"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", self.key], check=True)
        self.pin = " ".join(self.key.with_suffix(".pub").read_text().split()[:2])
        self.image = "a"*64
        (self.root/"image").write_text(self.image)
        self.args = ["python", self.image, "b"*64, "c"*64]
        self.data = b"selected modules"

    def run_worker(self, args, data):
        with patch.object(subscription, "runner", return_value=["true"]):
            return receipt.execute(self.root, args, data)

    def test_signature_binding(self):
        with patch.object(subscription, "runner", return_value=["true"]):
            signature = self.run_worker(self.args, self.data)
            body = receipt.statement(self.args, self.data)
        receipt.verify(self.pin, body, signature)
        with self.assertRaises(ValueError):
            receipt.verify(self.pin, body, signature+b"unreviewed output")
        with patch.object(receipt, "NAMESPACE", "other"), self.assertRaises(ValueError):
            receipt.verify(self.pin, body, signature)
        with tempfile.TemporaryDirectory() as other:
            key = Path(other)/"other"
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], check=True)
            with self.assertRaises(ValueError):
                receipt.verify(" ".join(key.with_suffix(".pub").read_text().split()[:2]), body, signature)
        for field in body:
            with self.subTest(field=field), self.assertRaises(ValueError):
                receipt.verify(self.pin, dict(body, **{field:"changed"}), signature)
        for pin in ("", self.pin+"\n*", None):
            with self.assertRaises(ValueError):
                receipt.verify(pin, body, signature)

    def test_refuse_bad_inputs_and_failure(self):
        for args in (["rust", "f"*64, *self.args[2:]], ["other", *self.args[1:]], self.args[:-1]):
            with self.assertRaises(ValueError):
                self.run_worker(args, self.data)
        with self.assertRaises(ValueError):
            self.run_worker(self.args, b"x"*(2*1024*1024+1))
        with patch.object(subscription, "runner", return_value=["false"]), self.assertRaises(subprocess.CalledProcessError):
            receipt.execute(self.root, self.args, self.data)

    def test_pilot_verifies_and_rejects_replay(self):
        policy = dict(user="u", tenant="t", revision=1, expires=123, provider="codex", model="model", receipt_key=self.pin, task="task", generation="generation")
        def send(command, data):
            self.assertNotIn("generation", str(command))
            args = command[-1].split()[-4:]
            return self.run_worker(args, data)
        with patch.object(subscription, "runner", return_value=["true"]), \
                patch.object(subscription, "check"), patch.object(subscription, "preflight"), \
                patch.object(receipt, "exchange", side_effect=send) as transport:
            def run():
                return json.loads(subscription.pilot("task","model","worker",self.image,
                                                     ["test_subscription.py"], policy))
            first = run()
            self.assertEqual(first["statement"]["image"], self.image)
            with patch.object(subscription, "check", side_effect=ValueError("revoked")), self.assertRaisesRegex(ValueError, "claim_recheck_failed"):
                run()
            transport.side_effect = None
            transport.return_value = first["signature"].encode()
            with self.assertRaises(ValueError):
                run()
            policy["receipt_key"] = ""
            with self.assertRaises(ValueError):
                run()
            self.assertEqual(transport.call_count, 3)

    def test_bounded_transport(self):
        import sys
        with self.assertRaises(ValueError):
            receipt.exchange([sys.executable,"-c","print('x'*9999)"], b"")
        with self.assertRaises(subprocess.TimeoutExpired):
            receipt.exchange([sys.executable,"-c","import time; time.sleep(5)"], b"", timeout=0.1)

    def test_cli_requires_pin_before_preflight(self):
        import sys
        policy = self.root/"policy"
        policy.write_text('{"reciept_key":"typo"}')
        policy.chmod(0o600)
        run = subprocess.run([sys.executable, "-B", subscription.__file__, "--require-receipt",
                              "--policy", policy, "--host", "worker", "--image", self.image,
                              "--ssh-config", "/dev/null", "--ticket", "t", "--model", "m",
                              "test_subscription.py"], capture_output=True)
        self.assertEqual(run.returncode, 2)
        self.assertIn(b"requires receipt_key", run.stderr)
        self.assertFalse(run.stdout)
