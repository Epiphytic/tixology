"""Assertions for the managed startup and detached review qualification."""

import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest


class StartupEvidenceTests(unittest.TestCase):
    def test_startup_requires_the_marker_and_exact_current_signed_generation(self):
        from b2_managed_startup import startup_witness
        from intake import session_receipt, startup_marker

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            binding_file = root / "binding.json"
            context = root / "context.json"
            binding = {"ticket": "b2", "claim": "claim-1", "generation": "fresh",
                       "signer": "worker", "project": "fixture", "origin": "http://127.0.0.1:1"}
            binding_file.write_text(json.dumps(binding))
            context.write_text(json.dumps({"task": {"id": "b2"}, "revision": 2, "context": {}, "intake": {}}))
            digest = hashlib.sha256(b"[{}, {}]").hexdigest()
            thread = "12345678-1234-1234-1234-123456789abc"
            status = {"id": "b2", "status": "claimed", "generation": "fresh", "claimant": "worker"}
            effective = {"revision": 2, "task": {"id": "b2"}}
            identity = {key: binding[key] for key in ("ticket", "claim", "project")}
            receipt = {"host": "codex", "session": thread, "binding": identity, "digest": digest}

            with self.assertRaisesRegex(AssertionError, "startup marker"):
                startup_witness(binding_file, context, thread, status, effective)
            startup_marker(context).touch(mode=0o600)
            with self.assertRaisesRegex(AssertionError, "session receipt"):
                startup_witness(binding_file, context, thread, status, effective)
            session_receipt(binding_file).write_text(json.dumps(receipt))
            session_receipt(binding_file).chmod(0o600)
            with self.assertRaisesRegex(AssertionError, "signed claim"):
                startup_witness(binding_file, context, thread, status | {"generation": "old"}, effective)
            stale = receipt | {"binding": identity | {"claim": "previous-claim"}}
            session_receipt(binding_file).write_text(json.dumps(stale))
            with self.assertRaisesRegex(AssertionError, "session receipt"):
                startup_witness(binding_file, context, thread, status, effective)
            session_receipt(binding_file).write_text(json.dumps(receipt))
            self.assertEqual(startup_witness(binding_file, context, thread, status, effective)["digest"], digest)


class ReleaseEvidenceTests(unittest.TestCase):
    def test_preflight_and_prearm_failure_cannot_pass_with_a_release(self):
        from b2_managed_startup import failure_witness

        for mode, binding, status in (
            ("preflight", None, {"status": "open"}),
            ("startup", {"generation": "g2", "signer": "worker"},
             {"status": "claimed", "generation": "g2", "claimant": "worker"}),
            ("prearm", {"generation": "g1", "signer": "worker"},
             {"status": "claimed", "generation": "g1", "claimant": "worker"}),
        ):
            with self.subTest(mode=mode):
                self.assertEqual(failure_witness(mode, binding, status, [], []), mode)
                with self.assertRaisesRegex(AssertionError, "release"):
                    failure_witness(mode, binding, status, [], [{"released": True}])
                with self.assertRaisesRegex(AssertionError, "review queue"):
                    failure_witness(mode, binding, status, ["b2"], [])
        with self.assertRaisesRegex(AssertionError, "signed claim"):
            failure_witness("prearm", {"generation": "g1", "signer": "worker"},
                            {"status": "claimed", "generation": "g2", "claimant": "worker"}, [], [])


@unittest.skipUnless(os.environ.get("TIX_B2_CLI") and os.environ.get("TIX_B2_NATIVE"),
                     "set TIX_B2_CLI and TIX_B2_NATIVE to the local fixture binaries")
class NativeQualificationTests(unittest.TestCase):
    def test_real_managed_startup_and_detached_review(self):
        from b2_managed_startup import qualify

        result = qualify(Path(os.environ["TIX_B2_CLI"]), Path(os.environ["TIX_B2_NATIVE"]))
        self.assertEqual(result["cases"]["preflight"]["outcome"], "preflight")
        for mode in ("disabled", "intake", "startup", "prearm"):
            with self.subTest(mode=mode):
                control = result["cases"][mode]
                self.assertEqual(control["outcome"], mode)
                self.assertEqual(control["submissions"], 0)
        for mode in ("release", "postcommit"):
            with self.subTest(mode=mode):
                success = result["cases"][mode]
                self.assertEqual(success["acquisitions"], 1)
                self.assertEqual(success["informational_stop_effects"], 1)
                self.assertEqual(success["release_effects"], 1)
                self.assertEqual(success["terminal"], "completed")
                self.assertTrue(success["idle"])
        self.assertTrue(result["cases"]["postcommit"]["replacement_replayed"])


if __name__ == "__main__":
    unittest.main()
