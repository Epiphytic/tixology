import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from deploy.cloudflare.ontology_batch import coordinate


class Batch(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.state = Path(temp.name)
        self.head = "1" * 40
        self.send = Mock(return_value=[{"source": "history-111111111111"}])
        self.changes = []
        self.run_batch("flush")
        self.send.reset_mock()
        self.head = "2" * 40
        self.changes = [(self.head, 10)]

    def run_batch(self, mode="tick", release=False, now=11):
        return coordinate(self.state, mode, now, 60, lambda: self.head,
                          lambda active, tip: (self.changes, release), self.send)

    def test_coalesce_and_release(self):
        for n in range(2, 10):
            self.head = str(n) * 40
            self.assertEqual(self.run_batch()["active"], "1" * 40)
        self.send.assert_not_called()
        self.assertEqual(self.run_batch(release=True)["active"], self.head)
        self.run_batch(release=True)
        self.send.assert_called_once_with(self.head)

    def test_deadline_and_explicit_flush(self):
        self.assertEqual(self.run_batch("status", now=70)["reason"], "overdue")
        self.send.assert_not_called()
        self.run_batch(now=70)
        self.send.assert_called_once()
        self.head = "3" * 40
        self.run_batch("flush")
        self.assertEqual(self.send.call_count, 2)

    def test_partial_failure_and_rollback_commit(self):
        self.send.side_effect = ValueError("signed readback failed")
        with self.assertRaises(ValueError):
            self.run_batch("flush")
        state = self.run_batch("status")
        self.assertEqual(state["last_verified"], "1" * 40)
        self.assertIsNone(state["active"])
        self.send.side_effect = None
        self.head = "3" * 40
        self.assertEqual(self.run_batch()["active"], self.head)

    def test_racing_merge_and_reentrant_writer(self):
        def race(tip):
            with self.assertRaises(BlockingIOError):
                self.run_batch("flush")
            self.head = "3" * 40
            return []
        self.send.side_effect = race
        with self.assertRaises(ValueError):
            self.run_batch("flush")
        self.assertIsNone(self.run_batch("status")["active"])

    def test_signed_readback_result_required_for_every_graph(self):
        from deploy.cloudflare.ontology_batch import verified_rows
        import json
        rows = [dict(revision=self.head, source=source, result="verified",
                     graph_input_sha256="a"*64)
                for source in ("history-222222222222", "vocabulary", "specification")]
        def read(items):
            return verified_rows("\n".join(map(json.dumps, items)), self.head)
        self.assertEqual(len(read(rows)), 3)
        for failed in (rows[:2], rows[::-1], [*rows[:2], dict(rows[2], result="failed")],
                       [*rows[:2], dict(rows[2], revision="3"*40)]):
            with self.assertRaises(ValueError):
                read(failed)

    def test_bad_remote(self):
        from deploy.cloudflare.ontology_batch import official
        self.assertTrue(official("git@github.com:Epiphytic/tixology.git"))
        self.assertFalse(official("https://github.com/other/tixology.git"))

    def test_busy_status_and_fresh_result(self):
        def publishing(tip):
            for mode in ("status", "tick"):
                report = self.run_batch(mode)
                self.assertTrue(report["busy"])
                self.assertIsNone(report["active"])
            return []
        self.send.side_effect = publishing
        self.assertEqual(self.run_batch(now=71)["reason"], "published")

    def test_invalid_receipt_and_shared_directory(self):
        (self.state / "receipt.json").write_text("[]")
        with self.assertRaises(ValueError):
            self.run_batch()
        self.state.chmod(0o755)
        with self.assertRaises(ValueError):
            self.run_batch()
