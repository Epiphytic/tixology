"""Offline tests for graph roundtrip and rebuild evidence."""
from contextlib import closing
import sqlite3
import unittest
from unittest.mock import Mock
from rdflib.compare import isomorphic

import rdf_graph_profile as profile


class Profile(unittest.TestCase):
    def test_real_modules_and_retraction(self):
        graph, root, predicate, triple = profile.repository()
        self.assertGreater(len(graph), 2000)
        parts = profile.transport(graph)
        self.assertGreater(len(parts), 2)
        self.assertEqual(parts, profile.transport(graph))
        self.assertTrue(isomorphic(graph, profile.read_graph(b"".join(parts))))
        before, digest = profile.expected(graph, root, predicate)
        self.assertTrue(before[1]["statements"])
        graph.remove(triple)
        self.assertNotEqual(profile.expected(graph, root, predicate)[1], digest)

    def test_incomplete_or_wrong_digest(self):
        graph, root, predicate, _ = profile.repository()
        entities, digest = profile.expected(graph, root, predicate)
        page = {"entities": entities, "cursor": None, "sha256": digest}
        profile.check(page, entities, digest)
        for change in [{"sha256": "a"*64}, {"complete": False}, {"cursor": "a"*64},
                       {"entities": entities[:-1]}]:
            with self.assertRaises(ValueError):
                profile.check({**page, **change}, entities, digest)

    def test_interrupted_rebuild_is_bounded(self):
        pending = {"state": "pending"}
        for responses in [[pending, {"state": "unavailable"}], [pending] * 20, [{"state": "ready"}]]:
            send = Mock(side_effect=responses)
            with self.assertRaises(ValueError):
                profile.advance(send, 3)
            self.assertLessEqual(send.call_count, 5)
        profile.advance(Mock(side_effect=[pending, pending, {"state": "ready"}]), 3)

    def test_rebuild_starts_empty_and_retains_prior_revision(self):
        with closing(sqlite3.connect(":memory:")) as db:
            db.executescript("""
                CREATE TABLE rdf_index_revisions(id,destination,source,version,ready,adjacency_ready);
                CREATE TABLE rdf_backfill_pending(destination,source,version,next_part DEFAULT 0,failure);
                CREATE TABLE rdf_assertions(revision);
                INSERT INTO rdf_index_revisions VALUES
                    ('old','/spec/','fixture',1,1,1), ('current','/spec/','fixture',2,1,1);
                INSERT INTO rdf_assertions VALUES ('old'),('current'),('current');
            """)
            with self.assertRaises(ValueError):
                profile.seed(db, "current", 1)
            profile.seed(db, "current", 2)
            self.assertEqual(db.execute("SELECT * FROM rdf_assertions").fetchall(), [("old",)])
            self.assertEqual(db.execute("SELECT version FROM rdf_backfill_pending").fetchall(), [(2,)])

    def test_truncated_retained_revision_export(self):
        graph, *_ = profile.repository()
        parts = profile.transport(graph)
        post = Mock(return_value={**profile.BINDING, "version": 1,
                                  "turtle": parts[0].decode(), "next_part": None})
        with self.assertRaises(ValueError):
            profile.export(post, [(graph, parts)])

    def test_missing_or_mutated_revision(self):
        parts = [b"test"]
        original = ("revision", 1, 1, 1, 1, 1)
        checksums = [(0, profile.sha256(parts[0]))]
        profile.verify(original, checksums, parts, 1)
        for row, sums in [(None, checksums), (original[:-1]+(0,), checksums),
                          (original, [(0, "x")]), (original, [])]:
            with self.assertRaises(ValueError):
                profile.verify(row, sums, parts, 1)


if __name__ == "__main__":
    unittest.main()
