"""Offline checks for the signed RDF profile driver."""
import sqlite3
import unittest
from contextlib import closing

from rdf_publication_profile import check_index, check_page, check_resume, shards, summarize


class PublicationProfile(unittest.TestCase):
    def test_sharding_and_limits(self):
        for count, sources in [(1000, 1), (10000, 2), (100000, 13)]:
            batches = shards(count)
            self.assertEqual(len(batches), sources)
            self.assertEqual(batches, shards(count))
            lines = []
            for parts in batches:
                self.assertLessEqual(len(parts), 64)
                self.assertLessEqual(sum(map(len, parts)), 2 * 1024 ** 2)
                for part in parts:
                    self.assertLessEqual(len(part), 48 * 1024)
                    self.assertLessEqual(part.count(b"\n"), 256)
                rows = b"".join(parts).splitlines()
                self.assertLessEqual(len(rows), 8192)
                lines.extend(rows)
            self.assertEqual(len(lines), count)
            self.assertEqual(len(set(lines)), count)
            self.assertLess(512 * count + 8 * sum(len(row) + 1 for row in lines), 128 * 1024 ** 2)

    def test_distribution(self):
        self.assertEqual(summarize(list(range(20, 0, -1))),
                         {"n": 20, "min": 1, "p50": 10, "p95": 19, "max": 20})
        self.assertEqual(summarize([4])["p95"], 4)
        with self.assertRaises(ValueError):
            summarize([])

    def test_incomplete_or_incorrect_pages_rejected(self):
        first = {"entities": [{"iri": "urn:s:0", "depth": 0}, {"iri": "urn:s:1", "depth": 1}],
                 "cursor": "a" * 64, "sha256": None}
        check_page(first, False)
        for change in [{"complete": False}, {"entities": []}, {"cursor": None},
                       {"entities": first["entities"][::-1]}]:
            with self.assertRaises(ValueError):
                check_page({**first, **change}, False)
        last = {"entities": [{"iri": "urn:s:2", "depth": 2}], "cursor": None, "sha256": "b" * 64}
        check_page(last, True)
        with self.assertRaises(ValueError):
            check_page({**last, "sha256": None}, True)

    def test_dropped_resume_state_rejected(self):
        resumed = {"id": "held", "missing": [2, 3]}
        check_resume(resumed, "held", 2, 4)
        for change in [{"id": "new"}, {"missing": [0, 1, 2, 3]}, {"missing": []}]:
            with self.assertRaises(ValueError):
                check_resume({**resumed, **change}, "held", 2, 4)

    def test_fallback_and_missing_rows_rejected(self):
        with closing(sqlite3.connect(":memory:")) as db:
            db.executescript("""
                CREATE TABLE rdf_index_revisions(id,source,version,ready,retired,assertions);
                CREATE TABLE rdf_assertions(revision);
                CREATE TABLE rdf_publication_parts(part);
                INSERT INTO rdf_index_revisions VALUES (1,'profile-0',1,1,0,2);
                INSERT INTO rdf_assertions VALUES (1),(1);
            """)
            self.assertEqual(check_index(db, [2]), 2)
            for sql in ["UPDATE rdf_index_revisions SET ready=0", "DELETE FROM rdf_assertions",
                        "INSERT INTO rdf_publication_parts VALUES (0)"]:
                db.execute(sql)
                with self.assertRaises(ValueError):
                    check_index(db, [2])
                db.rollback()


if __name__ == "__main__":
    unittest.main()
