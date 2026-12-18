#!/usr/bin/env python3
"""Offline launcher boundary tests using controlled readiness processes."""

import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "integrations/agent-turn/scripts"))
import managed_secrets

BINDING = {"ticket": "ticket", "generation": "a" * 64}
CANARY = "never-report-this-synthetic-secret"


class ManagedSecretLaunch(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name).resolve()

    def fixture(self, reply):
        binary = self.root / "fixture"
        binary.write_text(
            f"#!{sys.executable}\n"
            "import os, sys\n"
            f"sys.stdout.write({json.dumps(reply) + chr(10)!r})\n"
            "sys.stdout.flush()\n"
            "sys.stdin.buffer.read()\n"
            f"open({str(self.root / 'evicted')!r}, 'w').close()\n"
        )
        binary.chmod(0o700)
        return str(binary)

    def test_no_secret_requires_no_controller_or_sandbox(self):
        with managed_secrets.start(self.fixture({"status": "not_required"}), {}, BINDING, 1, None) as session:
            self.assertIsNone(session.receipt)
        self.assertTrue((self.root / "evicted").is_file())

    def test_null_task_document_still_requires_signed_no_secret_readback(self):
        snapshot = {"task": {"id": "ticket", "document": None}, "revision": 1}
        with patch.object(subprocess, "run") as signed:
            signed.return_value.stdout = '{"status":"not_required"}'
            managed_secrets.require_no_secrets("tix", {}, BINDING, snapshot)
            self.assertEqual(signed.call_args.args[0], [
                "tix", "secrets", "claim-readiness", "ticket", "--generation", "a" * 64,
                "--revision", "1"])
            signed.return_value.stdout = '{"status":"ready"}'
            with self.assertRaises(ValueError):
                managed_secrets.require_no_secrets("tix", {}, BINDING, snapshot)

    def test_malformed_or_required_references_never_fall_back(self):
        for document in ([], {"secret_references": None},
                         {"secret_references": {"effective": ["private"]}}):
            with self.subTest(document=document), self.assertRaises(ValueError):
                managed_secrets.require_no_secrets("tix", {}, BINDING, {"task": {"document": document}})

    def test_invalid_readiness_is_redacted_and_evicted(self):
        with self.assertRaisesRegex(ValueError, "readiness") as error:
            with managed_secrets.start(self.fixture({"status": CANARY}), {}, BINDING, 1, None):
                self.fail("host could have started without verified readiness")
        self.assertNotIn(CANARY, str(error.exception))
        self.assertTrue((self.root / "evicted").is_file())

    def test_protected_launch_requires_supported_exact_socket_sandbox(self):
        path = self.root / "sock"
        with socket.socket(socket.AF_UNIX) as endpoint:
            endpoint.bind(str(path))
            with managed_secrets.start(self.fixture({
                "status": "ready", "socket": str(path), "capability": "1" * 64,
            }), {}, BINDING, 1, None) as session:
                with patch.object(managed_secrets.sys, "platform", "linux"):
                    with self.assertRaisesRegex(ValueError, "exact Unix socket permissions"):
                        session.configure(["/usr/bin/codex"], {}, "/usr/bin/tix", None)
        self.assertTrue((self.root / "evicted").is_file())


    def test_controller_descriptor_does_not_cross_automatic_signer_setup(self):
        launcher = Path(managed_secrets.__file__).with_name("agent-launch.py")
        binary = self.fixture({"status": "not_required"})
        policy = self.root / "policy.json"
        policy.write_text("{}")
        controller, peer = socket.socketpair()
        with controller, peer:
            result = subprocess.run(
                [sys.executable, launcher, "--secret-consumer-policy", policy,
                 "--secret-controller-fd", str(controller.fileno()), "--", "/usr/bin/codex"],
                pass_fds=(controller.fileno(),), cwd=self.root, stdin=subprocess.DEVNULL,
                env={"HOME": str(self.root), "PATH": os.environ["PATH"], "TIXOLOGY_TURN_BINARY": binary,
                     "TIXOLOGY_PROFILE": "fixture", "PYTHONDONTWRITEBYTECODE": "1"},
                timeout=5, capture_output=True, text=True,
            )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("start the scoped signing session", result.stderr)
        self.assertFalse((self.root / "evicted").exists())

    @unittest.skipUnless(os.environ.get("TIX_QA_CODEX") and sys.platform == "darwin",
                         "set TIX_QA_CODEX to a trusted local Codex binary on macOS")
    def test_native_sandbox_allows_only_signer_and_recipient_and_denies_private_files(self):
        from codex_preflight import signing_preflight

        codex = os.environ["TIX_QA_CODEX"]
        state = self.root / "state"
        state.mkdir(mode=0o700)
        (self.root / "codex").mkdir(mode=0o700)
        previous = Path.cwd()
        os.chdir(self.root)
        self.addCleanup(os.chdir, previous)
        policy = state / "policy.json"
        policy.write_text("{}")
        policy.chmod(0o600)
        binding = self.root / "binding.json"
        binding.write_text(json.dumps(BINDING | {"project": "fixture", "claim": "claim"}))
        binding.chmod(0o600)
        binary = self.root / "tix"
        binary.write_text(
            f"#!{sys.executable}\n"
            "import os, socket, sys\n"
            "name = 'TIXOLOGY_SECRET_SESSION' if sys.argv[1:2] == ['secrets'] else 'TIXOLOGY_SESSION_SOCKET'\n"
            "with socket.socket(socket.AF_UNIX) as endpoint: endpoint.connect(os.environ[name])\n"
        )
        binary.chmod(0o700)
        path = self.root / "sock"
        signer_path = self.root / "signer"
        env = {"HOME": str(self.root), "CODEX_HOME": str(self.root / "codex"),
               "XDG_CONFIG_HOME": str(self.root / "xdg"), "PATH": os.environ["PATH"],
               "TIXOLOGY_TURN_BINDING": str(binding), "TIXOLOGY_SESSION_SOCKET": str(signer_path)}
        controller, controller_peer = socket.socketpair()
        with (socket.socket(socket.AF_UNIX) as recipient, socket.socket(socket.AF_UNIX) as signer,
              controller, controller_peer):
            for endpoint, destination in ((recipient, path), (signer, signer_path)):
                endpoint.bind(str(destination))
                endpoint.listen()
            ready = self.fixture({"status": "ready", "socket": str(path), "capability": "1" * 64})
            with managed_secrets.start(ready, env, BINDING, 1, (policy, controller.fileno())) as session:
                scoped, _ = session.configure(
                    [codex, "exec", "--strict-config", "--sandbox", "read-only", "Fixture without a model turn"],
                    env, str(binary), signing_preflight,
                )
                parsed = subprocess.run([*scoped[:-1], "--help"], env=env, capture_output=True, timeout=5)
                self.assertEqual(parsed.returncode, 0, parsed.stderr.decode())


if __name__ == "__main__":
    unittest.main()
