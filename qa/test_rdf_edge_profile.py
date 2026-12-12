"""Offline boundary and redaction checks for the signed edge profile."""
from contextlib import closing
import sqlite3
import unittest

from rdf_edge_profile import blank_lines, hidden_lines, require_index, check_page, expected


class EdgeProfile(unittest.TestCase):
    def test_connected_blank_labels(self):
        for n in (256, 257):
            lines = blank_lines(n)
            self.assertEqual(len(lines), len(set(lines)))
            self.assertEqual({term for line in lines for term in line.split() if term.startswith(b"_:")},
                             {f"_:b{i}".encode() for i in range(n)})
            self.assertEqual(sum(row.startswith(b"_:b0 ") for row in lines), n - 1)

    def test_hidden_partition_degree(self):
        for n in (4096, 4097):
            lines = hidden_lines(n)
            self.assertEqual(len(set(lines)), n)
            self.assertEqual(len({s.split()[2] for s in lines}), n)
            self.assertTrue(all(s.startswith(b"<urn:root> ") and b":private>" in s for s in lines))

    def test_requires_indexed_search(self):
        with closing(sqlite3.connect(":memory:")) as db:
            db.execute("CREATE TABLE edges(x)")
            sql = "SELECT * FROM edges WHERE x=?1"
            with self.assertRaises(ValueError):
                require_index(db, sql, [1], "edges")
            db.execute("CREATE INDEX by_x ON edges(x)")
            self.assertIn("by_x", require_index(db, sql, [1], "edges"))

    def test_rejects_leaks_and_partial_pages(self):
        entities, digest = expected("hidden")
        first = {"entities": entities[:1], "cursor": "a" * 64, "sha256": None}
        last = {"entities": entities[1:], "cursor": None, "sha256": digest}
        check_page(first, entities[0], None)
        check_page(last, entities[1], digest)
        for change in [{"complete": False}, {"entities": []}, {"sha256": "0" * 64},
                       {"entities": [{**entities[1], "private": True}]}, {"cursor": "a" * 64}]:
            with self.assertRaises(ValueError):
                check_page({**last, **change}, entities[1], digest)
        with self.assertRaises(ValueError):
            check_page({**first, "cursor": None}, entities[0], None)


if __name__ == "__main__":
    unittest.main()
