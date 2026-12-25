"""Verify first installation of the native pool tix reviewer."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[1]
LISTENER_SOURCE = Path(os.environ["NATIVE_POOL_LISTENER_SOURCE"])
MONITOR = "a" * 64
REPOSITORY_PROPOSER = "b" * 64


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


TIX = _tix_binary()


class PhaseSetupTests(unittest.TestCase):
    def test_first_install_enrolls_monitor_and_runs_intake_checks(self):
        with tempfile.TemporaryDirectory() as directory:
            review_root = Path(directory) / "review"
            command = [TIX, "pool", "custody", "setup-phase", str(review_root), str(LISTENER_SOURCE), MONITOR]
            review_root.mkdir()
            proposer = review_root / "repository-proposer"
            proposer.write_text(REPOSITORY_PROPOSER + "\n")
            config = review_root / "tix/approved-external-proposers.json"

            subprocess.run(command, check=True)
            self.assertEqual(json.loads(config.read_text()), [{
                "coordinator_authorized": True,
                "principal": MONITOR,
                "scope": "/task/native-build-pool/",
            }])
            first_config = config.read_bytes()
            installed = review_root / "listener.py"
            first_listener = installed.read_bytes()

            subprocess.run(command, check=True)
            command[-2] = str(installed)
            subprocess.run(command, check=True)
            self.assertEqual(config.read_bytes(), first_config)
            self.assertEqual(installed.read_bytes(), first_listener)
            self.assertEqual(proposer.read_text(), REPOSITORY_PROPOSER + "\n")
            # Exercise the installed entry point without opening a signed watch.
            (review_root / "tix/stop").touch()
            subprocess.run([sys.executable, str(installed), "tix"], check=True, timeout=5)
            event = json.loads((review_root / "tix/metrics.ndjson").read_text())
            self.assertEqual(event["event"], "started")
            self.assertEqual(event["role"], "tix")
            subprocess.run(
                [sys.executable, str(REPO / "qa/test_native_pool_listener.py")],
                env={**os.environ, "NATIVE_POOL_LISTENER": str(installed)},
                check=True,
            )

    def test_missing_or_invalid_repository_proposer_leaves_root_intact(self):
        for value in (None, "", "invalid"):
            with self.subTest(value=value), tempfile.TemporaryDirectory() as directory:
                review_root = Path(directory)
                if value is not None:
                    (review_root / "repository-proposer").write_text(value)
                original = set(review_root.iterdir())
                run = subprocess.run(
                    [TIX, "pool", "custody", "setup-phase", str(review_root), str(LISTENER_SOURCE), MONITOR],
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(run.returncode, 0)
                self.assertIn("repository-proposer", run.stderr)
                self.assertEqual(set(review_root.iterdir()), original)

    def test_incompatible_source_leaves_existing_listener_and_config_intact(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "incompatible.py"
            source.write_text("pass\n")
            review_root = root / "review"
            role = review_root / "tix"
            role.mkdir(parents=True)
            (review_root / "repository-proposer").write_text(REPOSITORY_PROPOSER + "\n")
            installed = review_root / "listener.py"
            shutil.copyfile(LISTENER_SOURCE, installed)
            original = installed.read_bytes()
            config = role / "approved-external-proposers.json"
            config.write_text("[]\n")

            run = subprocess.run(
                [TIX, "pool", "custody", "setup-phase", str(review_root), str(source), MONITOR],
                capture_output=True,
            )
            self.assertNotEqual(run.returncode, 0)
            self.assertEqual(installed.read_bytes(), original)
            self.assertEqual(config.read_text(), "[]\n")


if __name__ == "__main__":
    unittest.main()
