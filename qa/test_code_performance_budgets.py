"""Offline checks for the local performance gate."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

if __package__:
    from . import code_performance_budgets as perf
else:
    import code_performance_budgets as perf


class PerformanceTests(unittest.TestCase):
    def test_nearest_rank_and_floors(self):
        self.assertEqual(perf.p95(range(40, 0, -1)), 38)
        self.assertEqual(perf.p95([12]), 12)
        for data in ([], [float("nan")], [-1], [True]):
            with self.assertRaises(ValueError):
                perf.p95(data)
        self.assertEqual(perf.ceiling("hook_ms", 5), 15)
        self.assertEqual(perf.ceiling("warm_ms", 180), 270)
        self.assertEqual(perf.ceiling("refresh_ms", 300), 1300)
        self.assertAlmostEqual(perf.ceiling("refresh_ms", 30000), 33000)
        self.assertEqual(perf.ceiling("graph_bytes", 400), 1048976)

    def test_distinguish_hard_limit_from_regression(self):
        report = dict(commit="a"*40, environment={"hardware": "fixture"},
                      workload={"count": 40}, metrics={"warm_ms": 250, "hook_ms": 100})
        fixture = perf.baseline(report)
        self.assertEqual(perf.evaluate(report, None), 0)
        report["metrics"]["warm_ms"] = 251
        self.assertEqual(perf.evaluate(report, fixture), 2)
        self.assertEqual(report["targets_missed"], ["warm_ms"])
        report["metrics"]["warm_ms"] = 380
        self.assertEqual(perf.evaluate(report, fixture), 6)
        report["metrics"]["warm_ms"] = 200
        smaller = dict(fixture, ceilings={"hook_ms": 80, "warm_ms": 250})
        self.assertEqual(perf.evaluate(report, smaller), 4)
        for key in ("environment", "workload", "ceilings"):
            with self.assertRaises(ValueError):
                perf.evaluate(report, dict(fixture, **{key: {}}))

    def test_abort_once_on_bad_sample(self):
        for invalid in ({"status": "stale"}, {"status": "current", "results": []},
                        {"status": "current", "results": [{}], "coverage": {
                            "cache_persisted": False, "reparsed_modules": 0}}):
            with patch.object(perf, "timed", return_value=(json.dumps(invalid), {})) as run:
                with self.assertRaises((ValueError, KeyError)):
                    perf.search([], "query", {}, warm=True)
                run.assert_called_once()

    def test_edited_symbol_requires_exact_identity(self):
        reply = dict(status="current", coverage=dict(cache_persisted=True, reparsed_modules=2),
                     results=[dict(name="other", path=perf.EDIT, ambiguous=False)])
        with patch.object(perf, "timed", return_value=(json.dumps(reply), {})):
            with self.assertRaises(ValueError):
                perf.search([], perf.ADDED, {})

    def test_wall_and_cpu_and_failed_child(self):
        args = [sys.executable, "-c"]
        out, t = perf.timed([*args, "print(42)"], os.environ)
        self.assertEqual(out.strip(), "42")
        self.assertGreater(t["wall_ms"], 0)
        self.assertGreaterEqual(t["cpu_ms"], 0)
        with self.assertRaises(subprocess.CalledProcessError):
            perf.timed([*args, "raise SystemExit(9)"], os.environ)

    def test_disk_sample_ignores_external_link(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = root / "file"
            data.write_bytes(bytes(125))
            (root / "alias").symlink_to(data)
            self.assertEqual(perf.storage(root), (125, data.stat().st_blocks * 512))

    def test_cold_then_fully_cached_interleave(self):
        def run(args, env, data="", timeout=20):
            query = args[-4]
            reply = {"status": "current", "results": [] if query == perf.MISSING else
                     [{"ambiguous": query == "main"}],
                     "coverage": {"cache_persisted": True, "reparsed_modules": 10 if not seen else 0}}
            seen.append(query)
            return json.dumps(reply), dict(wall_ms=len(seen), cpu_ms=1)
        seen = []
        with patch.object(perf, "timed", run):
            report = {}
            perf.queries(report, [], {})
        self.assertEqual(len(seen), 41)
        self.assertEqual(seen[1:], perf.QUERIES * 8)
        self.assertEqual(report["cold"]["reparsed"], 10)
        self.assertEqual(perf.p95(x["wall_ms"] for x in report["warm"]), 39)

    def test_check_fixture_before_measurement(self):
        for key in ("commit", "ceilings", "workload", "environment"):
            fixture = dict(commit="a"*40, ceilings={"hook_ms": 5},
                           environment={"cpu": "test"}, workload=perf.WORKLOAD)
            fixture.pop(key)
            with self.assertRaises(ValueError):
                perf.check_fixture(fixture, {"cpu": "test"})

    def test_degraded_cache_is_not_incremental(self):
        with self.assertRaises(ValueError):
            perf.reuse(dict(reparsed=44), dict(reparsed=44))
        self.assertEqual(perf.reuse(dict(reparsed=44), dict(reparsed=2)), 42)

    def test_no_edit_in_operator_checkout(self):
        with self.assertRaisesRegex(ValueError, "disposable"):
            perf.guard(Path.cwd(), Path.cwd(), "a"*40)


if __name__ == "__main__":
    unittest.main()
