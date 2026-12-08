import importlib.util
from pathlib import Path
from types import SimpleNamespace
import subprocess
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "publish_ontology.py"
spec = importlib.util.spec_from_file_location("publication", SCRIPT)
publication = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publication)

GRAPH = b"<urn:s> <urn:p> [ <urn:q> 1 ] ."
SAME = b"_:b <urn:q> 1 . <urn:s> <urn:p> _:b ."
OTHER = b"<urn:s> <urn:p> 22 ."


class Publication(unittest.TestCase):
    def run_publication(self, before, after, immutable=False):
        reads = iter([before, after])
        writes = []
        def export():
            return next(reads)
        def upload():
            writes.append(True)
        result = publication.reconcile(GRAPH, export, upload, immutable)
        return result, writes

    def test_equivalent_replay_skips_upload(self):
        self.assertEqual(self.run_publication(SAME, None), ("verified", []))

    def test_success_requires_independent_equivalent_readback(self):
        self.assertEqual(self.run_publication(OTHER, SAME), ("published", [True]))
        with self.assertRaisesRegex(ValueError, "does not match"):
            self.run_publication(OTHER, OTHER)

    def test_first_publish_and_immutable_history_conflict(self):
        self.assertEqual(self.run_publication(None, SAME, True), ("published", [True]))
        with self.assertRaisesRegex(ValueError, "immutable"):
            self.run_publication(OTHER, SAME, True)

    def test_publication_is_resumable_per_merge_even_if_git_reverts_a_graph(self):
        revision = "a" * 40
        args = SimpleNamespace(repo=Path("."), revision=revision, tix="tix", project="p",
                               origin="https://dev.example", profile=None)
        reads = iter([None, SAME] * 3)
        uploads = []
        def invoke(cmd, **kwargs):
            if "import" in cmd:
                uploads.append(cmd)
                return subprocess.CompletedProcess(cmd, 0)
            exported = next(reads)
            return subprocess.CompletedProcess(cmd, 0 if exported else 1, exported or b"",
                                             b'HTTP 404\n{"error":"graph not found"}')
        with patch.object(publication, "require_current_main"), \
             patch.object(publication, "git", return_value=revision), \
             patch.object(publication.subprocess, "check_output", return_value=GRAPH), \
             patch.object(publication.subprocess, "run", side_effect=invoke), patch("builtins.print"):
            publication.publish(args)
        self.assertEqual(len(uploads), 3)
        for cmd in uploads:
            self.assertIn("--operation", cmd)
            self.assertEqual(cmd[cmd.index("--operation") + 1], revision)

    def test_stale_merge_refused(self):
        with patch.object(publication, "git", return_value="f" * 40 + "\trefs/heads/main"):
            with self.assertRaisesRegex(ValueError, "main"):
                publication.require_current_main(Path("."), "a" * 40)
