import importlib.util
from pathlib import Path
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

    def test_stale_merge_refused(self):
        with patch.object(publication, "git", return_value="f" * 40 + "\trefs/heads/main"):
            with self.assertRaisesRegex(ValueError, "main"):
                publication.require_current_main(Path("."), "a" * 40)
