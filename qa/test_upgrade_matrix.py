"""Offline tests for the upgrade runner's input and evidence checks."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import upgrade_matrix as matrix


class UpgradeMatrixTests(unittest.TestCase):
    def test_retained_claim_adds_only_dependency_state(self):
        old = {"status": "claimed", "generation": "same", "expires_at": 42}
        upgraded = old | {"dependency_blocked": False}
        self.assertEqual(matrix.retained_claim(old, upgraded), upgraded)
        for change in ({"dependency_blocked": True}, {"generation": "other"}, {"extra": 1}):
            with self.assertRaises(AssertionError):
                matrix.retained_claim(old, upgraded | change)

    def test_current_configuration_cannot_start_a_worker_build(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = root / "wrangler.toml"
            (root / "worker.mjs").write_text("export default {}")
            config.write_text('main = "worker.mjs"\n[build]\ncommand = "unexpected build"\n')
            with self.assertRaisesRegex(ValueError, "prebuilt"):
                matrix.worker_input(config)
            config.write_text('main = "worker.mjs"\n')
            proof = matrix.worker_input(config)
            self.assertEqual(set(proof), {"config_sha256", "assets"})
            self.assertEqual(set(proof["assets"]), {"worker.mjs"})

    def test_worker_snapshot_isolates_mutable_build_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build = root / "build"
            build.mkdir()
            (build / "worker").mkdir()
            main = build / "worker/shim.mjs"
            main.write_text('import "../index.js"')
            (build / "index.js").write_text("compiled worker")
            (build / "index_bg.wasm").write_bytes(b"wasm")
            config = root / "wrangler.toml"
            config.write_text('main = "build/worker/shim.mjs"\nname = "worker"\n')
            snapshot = matrix.snapshot_worker(config, root / "isolated")
            self.assertEqual(snapshot.parent, root / "isolated")
            actual = matrix.worker_input(snapshot)
            expected = matrix.worker_input(config)
            self.assertEqual(actual["assets"], expected["assets"])
            self.assertNotEqual(actual["config_sha256"], expected["config_sha256"])
            (snapshot.parent / "assets/index.js").write_text("changed in local worker directory")
            self.assertEqual((build / "index.js").read_text(), "compiled worker")

    def test_artifact_pin_and_parity_are_exact(self):
        self.assertEqual(matrix.require_parity({"passed": True}, {"passed": True}),
                         matrix.digest_json({"passed": True}))
        with self.assertRaisesRegex(AssertionError, "parity"):
            matrix.require_parity({"passed": True}, {"passed": False})
        with self.assertRaisesRegex(ValueError, "input digests"):
            matrix.require_pins({"old-cli": "new"}, {"old-cli": "pinned"})

    def test_runner_isolates_auth_env_and_refuses_non_loopback(self):
        with tempfile.TemporaryDirectory() as path:
            root = Path(path)
            with patch.dict("os.environ", {"HOME": "/outside", "GH_TOKEN": "sensitive",
                                          "TIXOLOGY_SESSION_CAPABILITY": "sensitive"}):
                env = matrix.fixture_environment(root)
            self.assertEqual(env["HOME"], str(root / "home"))
            self.assertNotIn("GH_TOKEN", env)
            self.assertNotIn("TIXOLOGY_SESSION_CAPABILITY", env)
        self.assertEqual(matrix.require_loopback("http://127.0.0.1:1234"),
                         "http://127.0.0.1:1234")
        for origin in ("https://127.0.0.1:1234", "http://example.org:1234",
                       "http://127.0.0.1", "http://127.0.0.1:1234/admin"):
            with self.assertRaisesRegex(ValueError, "loopback"):
                matrix.require_loopback(origin)


if __name__ == "__main__":
    unittest.main()
