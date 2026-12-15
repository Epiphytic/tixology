"""Check the local workflow dispatch benchmark without a running host."""

import unittest

from workflow_dispatch_profile import measure, summarize


class DispatchProfile(unittest.TestCase):
    def test_signed_claim_is_the_one_ranked_before_the_race(self):
        def competitor(operation):
            return {"task_id": "wrong", "resumed": operation == 1,
                    "lease": {"event_id": "same"}}
        with self.assertRaisesRegex(ValueError, "ranked"):
            measure(competitor, "first")

    def test_duplicate_winners_and_distinct_leases_fail(self):
        for duplicate in (True, False):
            def competitor(operation):
                return {"task_id": "first", "resumed": False if duplicate else operation == 1,
                        "lease": {"event_id": "same" if duplicate else str(operation)}}
            with self.assertRaisesRegex(ValueError, "lease"):
                measure(competitor, "first")

    def test_percentiles_exclude_warmup(self):
        records = [{"wake_ms": 500, "claim_ms": 499}] + [
            {"wake_ms": i+10, "claim_ms": i} for i in range(1,21)]
        self.assertEqual(summarize(records),
                         dict(samples=20, p50_wake_ms=20, p95_wake_ms=29,
                              p50_claim_ms=10, p95_claim_ms=19))
        with self.assertRaises(ValueError):
            summarize(records[:-1])

    def test_candidate_query_counts_steps_and_checks_cardinality(self):
        from workflow_dispatch_profile import query_steps
        import sqlite3
        from contextlib import closing
        with closing(sqlite3.connect(":memory:")) as db:
            statement = "SELECT ?1 WHERE ?2 > 0 AND ?3 IS NULL AND ?4 = 0"
            self.assertGreater(query_steps(db, statement, "sample", 1), 0)
            with self.assertRaisesRegex(ValueError, "candidate"):
                query_steps(db, statement, "sample", 2)
