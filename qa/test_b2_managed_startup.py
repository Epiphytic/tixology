"""Assertions for the managed startup and detached review qualification."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch


class PluginRevisionTests(unittest.TestCase):
    def test_only_the_committed_fixture_plugin_can_be_installed(self):
        import b2_managed_startup as managed

        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {
                key: value for key, value in os.environ.items() if not key.startswith("GIT_")
        }, clear=True):
            repo = Path(tmp)
            plugin = repo / "integrations/agent-turn"
            plugin.mkdir(parents=True)
            manifest = plugin / "plugin.json"
            manifest.write_text("{}")
            def git(*args):
                return subprocess.check_output(["git", *args], cwd=repo, text=True).strip()

            git("init", "-q", "--template=")
            git("add", ".")
            git("-c", "user.name=fixture", "-c", "user.email=test@example.invalid", "commit", "-qm", "plugin")
            with patch.object(managed, "__file__", str(repo / "qa/b2_managed_startup.py")):
                self.assertEqual(managed.local_revision(), git("rev-parse", "HEAD"))
                with patch.dict(os.environ, GIT_DIR=str(repo / ".git")):
                    with self.assertRaisesRegex(ValueError, "Git overrides"):
                        managed.local_revision()
                (plugin / "extra.py").touch()
                with self.assertRaisesRegex(ValueError, "clean"):
                    managed.local_revision()
                (plugin / "extra.py").unlink()
                manifest.write_text("changed")
                git("add", ".")
                with self.assertRaisesRegex(ValueError, "clean"):
                    managed.local_revision()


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


    def test_startup_checks_the_brief_digest_and_receipt_generation(self):
        from b2_managed_startup import startup_witness
        from intake import session_receipt, startup_marker

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "binding.json"
            context = path.with_name("context.json")
            fixture = Path(__file__).parent / "fixtures/execution-brief-v1.json"
            payload = json.loads(fixture.read_bytes())["fresh"]["payload"]
            payload["generation"] = "a" * 64
            payload["policy"] = {"ready": True, "requirements": [], "conflicts": [], "missing_permissions": []}
            wire = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
            digest = hashlib.sha256(wire).hexdigest()
            scope = {"project": payload["project"], "ticket": payload["task"]["id"], "claim": "claim"}
            pin = {"generation": payload["generation"], "revision": payload["revision"]}
            path.write_text(json.dumps(dict(scope, generation=pin["generation"], signer="worker")))
            effective = {"task": {"id": scope["ticket"]}, "revision": pin["revision"]}
            snapshot = dict(effective, execution_brief={"payload": payload, "sha256": digest})
            context.write_text(json.dumps(snapshot))
            startup_marker(context).touch(mode=0o600)
            thread = "12345678-1234-1234-1234-123456789abc"
            status = {"generation": pin["generation"], "claimant": "worker", "status": "claimed"}
            receipt = dict(host="codex", session=thread, binding=scope, digest=digest, execution_brief=pin)
            proof = session_receipt(path)
            proof.touch(mode=0o600)
            proof.write_text(json.dumps(receipt))
            self.assertEqual(startup_witness(path, context, thread, status, effective)["digest"], digest)
            proof.write_text(json.dumps(dict(receipt, execution_brief=dict(pin, generation="b" * 64))))
            with self.assertRaisesRegex(AssertionError, "session receipt"):
                startup_witness(path, context, thread, status, effective)
            proof.write_text(json.dumps(receipt))
            payload["task"]["title"] = "tampered"
            context.write_text(json.dumps(snapshot))
            with self.assertRaisesRegex(ValueError, "digest"):
                startup_witness(path, context, thread, status, effective)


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
