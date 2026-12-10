"""Exercise the attended recovery checkpoint with disposable Git repositories."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = Path(os.environ.get("TIX_QA_AGENT_TURN", Path(__file__).resolve().parents[1] /
                             "integrations/agent-turn")) / "scripts"
SCRIPT = SCRIPTS / "attended-recovery.py"


class Recovery(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        self.source = self.root / "clean"
        self.source.mkdir()
        self.archive = self.root / "archive"
        self.archive.mkdir(mode=0o700)
        self.state = self.root / "binding"
        self.state.mkdir(mode=0o700)
        self.binding = self.state / "binding.json"
        self.binding.write_text(json.dumps({
            "origin": "https://fixture.invalid", "project": "fixture", "ticket": "test",
            "claim": "a" * 64, "generation": "b" * 64, "signer": "c" * 64,
        }))
        self.git("init", "--template=", "-q")
        self.git("config", "user.name", "Fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        self.file = self.source / "tracked"
        self.file.write_text("base\n")
        self.base = self.commit("base")
        self.file.write_text("authored\n")
        self.preserved = self.commit("preserve")
        self.patch = self.root / "saved.patch"
        self.patch.write_bytes(self.git("diff", "--binary", "--full-index", self.base, self.preserved))
        (self.source / "other").write_text("independent change\n")
        self.head = self.commit("independent changes")

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.source)

    def commit(self, message):
        self.git("add", ".")
        self.git("commit", "-qm", message)
        return self.git("rev-parse", "HEAD").decode().strip()

    def invoke(self, mode="prepare", *, check=True, changes=None):
        arguments = {
            "binding": self.binding, "checkout": self.source, "archive": self.archive,
            "head": self.head, "base": self.base, "preservation": self.preserved,
            "saved-diff": self.patch, "path": "/task/test/", "revision": 2,
            "attendee": "fixture original owner", "review-evidence": "Independent review of the fixture head",
        }
        arguments.update(changes or {})
        return subprocess.run(
            [sys.executable, SCRIPT, mode, *(str(arg) for key, value in arguments.items()
                                            for arg in (f"--{key}", value))],
            cwd=self.root, text=True, capture_output=True, check=check,
        )

    def test_exact_artifact_contains_saved_diff_and_has_standard_bundle(self):
        report = json.loads(self.invoke().stdout)
        self.assertEqual(report["artifact_head"], self.head)
        self.assertEqual(report["owner"], "c" * 64)
        self.assertIn("fixture original owner", report["evidence"])
        bundle = self.archive / "test" / ("b" * 64) / f"{self.head}.bundle"
        self.assertTrue(bundle.is_file())
        self.assertEqual(self.git("bundle", "list-heads", str(bundle)).decode().split()[0], self.head)
        self.assertEqual(self.git("status", "--porcelain"), b"")
        self.assertEqual(list(self.state.iterdir()), [self.binding])

    def test_dirty_or_inexact_checkout_and_unsafe_archive_are_refused(self):
        self.file.write_text("uncommitted\n")
        self.assertNotEqual(self.invoke(check=False).returncode, 0)
        self.git("restore", "tracked")
        self.assertNotEqual(self.invoke(check=False, changes={"head": self.preserved}).returncode, 0)
        self.archive.chmod(0o755)
        self.assertNotEqual(self.invoke(check=False).returncode, 0)
        self.assertEqual(list(self.archive.iterdir()), [])

    def test_changed_bundle_is_refused(self):
        self.invoke()
        bundle = self.archive / "test" / ("b" * 64) / f"{self.head}.bundle"
        bundle.write_bytes(b"Different bytes at the approved archive path")
        self.assertNotEqual(self.invoke(check=False).returncode, 0)

    def test_wrong_patch_or_reverted_authored_diff_is_refused(self):
        patch = self.patch.read_bytes()
        self.patch.write_bytes(b"different saved diff\n")
        self.assertNotEqual(self.invoke(check=False).returncode, 0)
        self.patch.write_bytes(patch)
        self.file.write_text("base\n")
        reverted = self.commit("revert preservation")
        self.assertNotEqual(self.invoke(check=False, changes={"head": reverted}).returncode, 0)
        self.assertEqual(list(self.archive.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
