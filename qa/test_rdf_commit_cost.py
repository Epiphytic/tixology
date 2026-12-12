"""Offline checks for replay evidence and graph-growth gates."""
import unittest

import rdf_commit_cost as cost


class CommitCost(unittest.TestCase):
    def test_final_commit_cost_independent_of_graph(self):
        baseline = {"row_visits": 6046, "schema_visits": 5995, "vm_steps": 20226, "total_changes": 13}
        for count in (1000, 10000, 100000):
            cost.check_cost(baseline, baseline)
            for metric in baseline:
                with self.subTest(metric=metric, count=count):
                    growth = {**baseline, metric: baseline[metric] + count}
                    with self.assertRaises(ValueError):
                        cost.check_cost(growth, baseline)
                    with self.assertRaises(ValueError):
                        cost.check_cost(growth, None)
                    with self.assertRaises(ValueError):
                        cost.check_cost({**baseline, metric: 0}, baseline)

    def test_small_growth_and_missing_counters(self):
        baseline = {"row_visits": 6046, "schema_visits": 5995, "vm_steps": 20226, "total_changes": 13}
        for name in baseline:
            with self.assertRaises(ValueError):
                cost.check_cost({**baseline, name: baseline[name] + 1}, baseline)
            with self.assertRaises(ValueError):
                cost.check_cost({k: v for k, v in baseline.items() if k != name}, None)
        with self.assertRaises(ValueError):
            cost.check_cost({**baseline, "row_visits": 6060}, None)

    def test_fixed_source_cardinality(self):
        for count in (1000, 10000, 100000):
            groups = list(cost.sources(count))
            self.assertEqual(len(groups), 13)
            self.assertEqual(sum(len(b"".join(parts).splitlines()) for parts in groups), count)
            self.assertLessEqual(max(map(len, groups)), 32)

    def test_no_weak_receipt_or_partial_effect(self):
        for receipt, effect in [({"version": 1}, None), ({"version": 2}, (1,)),
                                ({"version": 1}, (2,))]:
            with self.assertRaises(ValueError):
                cost.check_effect(receipt, (1,), effect)


if __name__ == "__main__":
    unittest.main()
