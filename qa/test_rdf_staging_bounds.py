"""Offline adversarial checks of the signed stage boundary driver."""
from contextlib import closing
from hashlib import sha256
import sqlite3
import struct
import unittest
from unittest.mock import Mock

import rdf_staging_bounds as bounds


class Boundaries(unittest.TestCase):
    def test_only_one_limit_changes_and_manifest_matches(self):
        for variant, totals in [(None, (128, 5242880, 20480)), ("parts", (129, 5242880, 20480)),
                                ("bytes", (128, 5242881, 20480)), ("statements", (128, 5242880, 20481))]:
            parts = bounds.fixture(variant)
            lines = [p.splitlines(keepends=True) for p in parts]
            self.assertEqual((len(parts), sum(map(len, parts)), sum(map(len, lines))), totals)
            self.assertEqual(len(set(b"".join(parts).splitlines())), totals[2])
            self.assertEqual(max(map(len, parts)), 49152)
            self.assertEqual(max(map(len, lines)), 256)
            data = bytes.fromhex(bounds.manifest(parts))
            self.assertEqual(data[:16], b"TIXRDF11" + struct.pack(">II", 0, len(parts)))
            for i, part in enumerate(parts):
                if i:
                    self.assertTrue(len(lines[i-1]) == 256 or len(parts[i-1])+len(lines[i][0]) > 49152)
                self.assertEqual(struct.unpack_from(">II32s", data, 16 + 40*i),
                                 (len(part), len(lines[i]), sha256(part).digest()))

    def test_validation_budget_accepts_late_progress_but_stops(self):
        post = Mock(side_effect=[{"validated": False}] * 600 + [{"validated": True}])
        self.assertTrue(bounds.validate(post, "/commit")["validated"])
        stalled = Mock(return_value={"validated": False})
        with self.assertRaisesRegex(AssertionError, "did not finish"):
            bounds.validate(stalled, "/commit")
        self.assertEqual(stalled.call_count, 1024)

    def test_rejection_must_preserve_rows_and_match_error(self):
        for changed, message in [(True, "expected"), (False, "unrelated")]:
            snapshot = Mock(side_effect=[("open", 9), ("open", 9+changed)])
            with self.assertRaises(ValueError):
                bounds.reject(Mock(return_value={"error": message}), snapshot, "/route", {}, 413, "expected")

    def test_in_place_reservation_and_receipt_mutations_are_detected(self):
        with closing(sqlite3.connect(":memory:")) as db:
            db.executescript("""
                CREATE TABLE rdf_stages(id,bytes,result);
                INSERT INTO rdf_stages VALUES (1,400,NULL),(2,700,'receipt');
                CREATE TABLE rdf_stage_validation(id);
                CREATE TABLE rdf_stage_parts(id);
                CREATE TABLE rdf_transfer_payload_parts(id);
                CREATE TABLE rdf_index_revisions(id);
                CREATE TABLE rdf_index_parts(id);
                CREATE TABLE rdf_publications(id);
                CREATE TABLE import_graphs(id);
                CREATE TABLE rdf_neighborhood_sessions(id);
            """)
            for mutation in ["UPDATE rdf_stages SET bytes=401 WHERE id=1",
                             "UPDATE rdf_stages SET result='changed' WHERE id=2",
                             "INSERT INTO rdf_index_parts VALUES(1)"]:
                def post(*args):
                    db.execute(mutation)
                    return {"error": "expected"}

                with self.assertRaises(ValueError):
                    bounds.reject(post, lambda: bounds.snapshot(db), "/route", {}, 413, "expected")
                db.rollback()

    def test_signed_readback_rejects_early_end_or_different_bytes(self):
        for change in [{"next_part": None}, {"turtle": "other"}]:
            page = {**bounds.BINDING, "version": 1, "turtle": "a", "next_part": 1, **change}
            with self.assertRaises(ValueError):
                bounds.readback(Mock(return_value=page), [b"a", b"b"])

    def test_incomplete_page_rejected(self):
        page = {"complete": False, "cursor": "a"*64, "entities": [], "sha256": None}
        with self.assertRaises(ValueError):
            bounds.query(Mock(return_value=page))


if __name__ == "__main__":
    unittest.main()
