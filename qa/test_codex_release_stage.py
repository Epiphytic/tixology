"""Tests for immutable Codex release staging in disposable homes."""

from concurrent.futures import ThreadPoolExecutor
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "stage_codex_release", ROOT / ".github/scripts/stage_codex_release.py",
)
stage = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(stage)

SHA = "a" * 40
FILES = {"plugin.json": b'{"name":"agent-turn","version":"0.27.0"}',
         "hooks/hooks.json": b'{"hooks":{}}', "scripts/start": b'#!/bin/sh\n'}


class ReleaseStage(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.home = Path(self.directory.name).resolve()
        self.state = self.home / "state"
        self.state.mkdir(mode=0o700)
        self.bundle = self.home / "bundle.zip"
        self.pending = self.state / "pending.json"

    def write_bundle(self, *, commit=SHA, tag="v1.2.3", tamper=False, partial=False, extra=None):
        manifest = {
            "format": 1, "tag": tag, "commit": commit, "plugin_version": "0.27.0",
            "codex_versions": ["0.177.1", "0.177.4"],
            "files": {path: {"mode": 0o755 if path.startswith("scripts/") else 0o644,
                             "sha256": hashlib.sha256(contents).hexdigest()}
                      for path, contents in FILES.items()},
        }
        with ZipFile(self.bundle, "w") as bundle:
            bundle.writestr("manifest.json", json.dumps(manifest))
            bundle.writestr("stage.py", "unused by direct fixture")
            for name, contents in FILES.items():
                if partial and name == "scripts/start":
                    continue
                bundle.writestr("plugin/" + name, b"corrupt" if tamper and name == "scripts/start" else contents)
            if extra:
                bundle.writestr(extra, b"unexpected")

    def run_stage(self, tag="v1.2.3", commit=SHA, codex="0.177.4"):
        return stage.stage(self.state, self.bundle, tag, commit, codex)

    def test_restart_and_repeat_are_idempotent(self):
        self.write_bundle()
        first = self.run_stage()
        original = self.pending.stat()
        self.assertEqual(first, self.run_stage())
        self.assertEqual(original.st_ino, self.pending.stat().st_ino)
        self.assertEqual(first["status"], "pending")
        path = self.state / first["candidate"]
        self.assertEqual((path / "integrations/agent-turn/scripts/start").stat().st_mode & 0o777, 0o755)
        self.bundle.unlink()
        self.assertEqual(json.loads(self.pending.read_bytes()), first)

    def test_invalid_inputs_leave_prior_selection(self):
        self.write_bundle()
        self.run_stage()
        original = self.pending.read_bytes()
        for options in ({"tamper": True}, {"partial": True}, {"extra": "plugin/../unsafe"},
                        {"commit": "b" * 40}, {"tag": "v1.2.4"}):
            with self.subTest(options=options):
                self.write_bundle(**options)
                with self.assertRaises(ValueError):
                    self.run_stage()
                self.assertEqual(self.pending.read_bytes(), original)
        self.write_bundle()
        with self.assertRaisesRegex(ValueError, "incompatible"):
            self.run_stage(codex="0.176.0")

    def test_pending_rename_failure_and_recovery(self):
        self.write_bundle()
        with patch.object(stage, "write_pending", side_effect=OSError(28, "No space left")):
            with self.assertRaises(OSError):
                self.run_stage()
        self.assertFalse(self.pending.exists())
        self.assertEqual(self.run_stage()["status"], "pending")

    def test_parallel_retries_and_abandoned_staging(self):
        self.write_bundle()
        abandoned = self.state / ".stage-interrupted"
        abandoned.mkdir(mode=0o700)
        (abandoned / "incomplete").write_bytes(b"interrupted before publication")
        with ThreadPoolExecutor(max_workers=4) as threads:
            results = list(threads.map(lambda _: self.run_stage(), range(4)))
        self.assertTrue(all(result == results[0] for result in results))
        self.assertFalse(abandoned.exists())
        self.assertEqual(len([path for path in self.state.glob("release-*") if path.is_dir()]), 1)
        self.assertEqual(json.loads(self.pending.read_bytes()), results[0])

    def test_existing_candidate_damage_cannot_change_pending(self):
        self.write_bundle()
        receipt = self.run_stage()
        original = self.pending.read_bytes()
        candidate = self.state / receipt["candidate"]
        (candidate / "integrations/agent-turn/scripts/start").chmod(0o644)
        with self.assertRaisesRegex(ValueError, "differs from attested package"):
            self.run_stage()
        self.assertEqual(self.pending.read_bytes(), original)

    def test_older_release_cannot_replace_pending(self):
        self.write_bundle(tag="v1.3.0")
        self.run_stage(tag="v1.3.0")
        self.write_bundle()
        with self.assertRaisesRegex(ValueError, "older"):
            self.run_stage()


if __name__ == "__main__":
    unittest.main()
