"""Exercise the attended recovery checkpoint with disposable Git repositories."""

import hashlib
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

    def landed_derivative(self):
        self.git("switch", "--quiet", "--detach", self.preserved)
        added = self.source / "added"
        added.write_text("Captured whole-file addition\n")
        self.git("add", "added")
        self.git("commit", "--amend", "--no-edit", "-q")
        self.preserved = self.git("rev-parse", "HEAD").decode().strip()
        patch = self.git("diff", "--binary", "--full-index", self.base, self.preserved)
        self.patch.write_bytes(patch)

        self.git("-c", "advice.detachedHead=false", "switch", "--quiet", "--detach", self.base)
        (self.source / "independent").write_text("Product base changed\n")
        self.product_base = self.commit("product base")
        self.file.write_text("authored\n")
        added.write_text("Captured whole-file addition\n")
        self.transformation = self.commit("preserve on separate product branch")
        added.write_text("Reviewed whole-file addition with qualification changes\n")
        self.head = self.commit("reviewed derivative")
        tree = self.git("rev-parse", "HEAD^{tree}").decode().strip()
        self.landed = self.git("commit-tree", tree, "-p", self.product_base, "-m", "squash").decode().strip()
        return {
            "transformation": self.transformation, "landed": self.landed,
            "saved-diff-sha256": hashlib.sha256(patch).hexdigest(),
        }

    def invoke(self, mode="prepare", *, check=True, changes=None):
        arguments = {
            "binding": self.binding, "checkout": self.source, "archive": self.archive,
            "head": self.head, "base": self.base, "preservation": self.preserved,
            "saved-diff": self.patch, "path": "/task/test/", "revision": 2,
            "attendee": "fixture original owner", "review-evidence": "Independent review of the fixture head",
        }
        arguments.update(changes or {})
        return subprocess.run(
            [sys.executable, "-B", SCRIPT, mode, *(str(arg) for key, value in arguments.items()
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

    def test_landed_derivative_binds_both_checkpoints_to_review_evidence(self):
        flags = self.landed_derivative()
        reverse = subprocess.run(["git", "apply", "--reverse", "--check", self.patch],
                                 cwd=self.source, capture_output=True)
        self.assertNotEqual(reverse.returncode, 0)
        self.assertNotEqual(self.invoke(check=False).returncode, 0)
        prepared = json.loads(self.invoke(changes=flags).stdout)
        evidence = prepared["evidence"]
        rows = evidence.splitlines()
        manifest_line = next(row for row in rows if row.startswith("Transformation manifest JSON "))
        manifest_bytes = manifest_line.removeprefix("Transformation manifest JSON ").encode()
        manifest = json.loads(manifest_bytes)
        self.assertIn("Transformation manifest SHA-256 " + hashlib.sha256(manifest_bytes).hexdigest(), rows)
        self.assertEqual(prepared["evidence_sha256"], hashlib.sha256(evidence.encode()).hexdigest())
        self.assertEqual(prepared["artifact_head"], self.head)
        self.assertEqual(manifest["original"]["base"], self.base)
        self.assertEqual(manifest["original"]["saved_diff_sha256"], flags["saved-diff-sha256"])
        self.assertEqual(manifest["transformation"]["base"], self.product_base)
        self.assertEqual(manifest["transformation"]["head"], self.transformation)
        self.assertEqual(manifest["landed"]["base"], self.product_base)
        self.assertEqual(manifest["landed"]["head"], self.landed)
        self.assertEqual(manifest["landed"]["tree"], manifest["reviewed"]["tree"])
        self.assertFalse(manifest["ancestry"]["original_to_reviewed"])
        self.assertTrue(manifest["ancestry"]["transformation_to_reviewed"])
        self.assertFalse(manifest["ancestry"]["reviewed_to_landed"])
        for key, head in (("original", self.preserved), ("reviewed", self.head)):
            bundle = self.archive / "test" / ("b" * 64) / f"{head}.bundle"
            checkpoint = manifest[key]
            self.assertEqual(checkpoint["head"], head)
            self.assertEqual(checkpoint["tree"], self.git("rev-parse", f"{head}^{{tree}}").decode().strip())
            self.assertEqual(checkpoint["bundle"], str(bundle))
            self.assertEqual(checkpoint["bytes"], bundle.stat().st_size)
            self.assertEqual(checkpoint["sha256"], hashlib.sha256(bundle.read_bytes()).hexdigest())
            self.assertEqual(self.git("bundle", "list-heads", str(bundle)).decode().split()[0], head)
        self.assertIn(f"Verified shared Git checkpoint: {manifest['reviewed']['bundle']}", evidence)
        self.assertEqual(json.loads(self.invoke(changes=flags).stdout), prepared)
        self.assertEqual(list(self.state.iterdir()), [self.binding])

    def test_landed_derivative_refuses_changed_git_proof(self):
        flags = self.landed_derivative()
        unrelated = self.git("commit-tree", "HEAD^{tree}", "-m", "unrelated root").decode().strip()
        unrelated_landing = self.git("commit-tree", "HEAD^{tree}", "-p", unrelated,
                                     "-m", "unrelated landing").decode().strip()
        for changes, message in (
            ({"saved-diff-sha256": "not-a-digest"}, "exact"),
            ({"saved-diff-sha256": "0" * 64}, "capture"),
            ({"landed": "abc"}, "exact"),
            ({"landed": self.transformation}, "same tree"),
            ({"landed": unrelated_landing}, "landing base"),
            ({"transformation": self.landed}, "ancestor"),
            ({"preservation": self.head, "head": self.preserved}, "exact reviewed head"),
            ({"transformation": self.preserved}, "ancestor"),
        ):
            with self.subTest(changes=changes):
                result = self.invoke(check=False, changes=flags | changes)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
                self.assertEqual(list(self.archive.iterdir()), [])
        incomplete = flags.copy()
        del incomplete["saved-diff-sha256"]
        self.assertNotEqual(self.invoke(check=False, changes=incomplete).returncode, 0)
        self.patch.write_bytes(b"Replacement for the retained capture\n")
        changed = hashlib.sha256(self.patch.read_bytes()).hexdigest()
        result = self.invoke(check=False, changes=flags | {"saved-diff-sha256": changed})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("exact saved authored diff", result.stderr)

    def test_landed_derivative_keeps_the_archive_out_of_original_custody(self):
        flags = self.landed_derivative()
        result = self.invoke(check=False, changes=flags | {"archive": self.state})
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(list(self.state.iterdir()), [self.binding])

    def test_landed_derivative_refuses_swapped_checkpoint_bundles(self):
        flags = self.landed_derivative()
        self.invoke(changes=flags)
        directory = self.archive / "test" / ("b" * 64)
        original, reviewed = (directory / f"{head}.bundle" for head in (self.preserved, self.head))
        original_bytes, reviewed_bytes = original.read_bytes(), reviewed.read_bytes()
        original.write_bytes(reviewed_bytes)
        reviewed.write_bytes(original_bytes)
        result = self.invoke(check=False, changes=flags)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("checkpoint bundle does not contain exactly the selected head", result.stderr)
        reviewed.write_bytes(reviewed_bytes)
        result = self.invoke(check=False, changes=flags)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("checkpoint bundle does not contain exactly the selected head", result.stderr)


if __name__ == "__main__":
    unittest.main()
