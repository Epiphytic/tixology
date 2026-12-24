"""Unit tests for the comparative search benchmark harness."""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

import code_search_comparative_benchmark as bench


class ComparativeBenchmarkTests(unittest.TestCase):
    def test_metrics_and_parsers(self):
        self.assertEqual(bench.estimated_tokens(0), 0)
        self.assertEqual(bench.estimated_tokens(1), 1)
        self.assertEqual(bench.estimated_tokens(8), 2)
        self.assertEqual(bench.estimated_tokens(9), 3)

        ev = bench.evaluate_hits(["a/b.rs"], False, ["x/y.rs", "a/b.rs", "c/d.rs"])
        self.assertEqual(ev["exact_at_1"], 0.0)
        self.assertEqual(ev["exact_at_5"], 1.0)
        self.assertAlmostEqual(ev["recall_at_5"], 1.0)
        self.assertAlmostEqual(ev["rr"], 0.5)
        self.assertAlmostEqual(ev["precision_at_5"], 1.0 / 3.0)

        neg = bench.evaluate_hits([], True, [])
        self.assertTrue(neg["true_negative"])
        neg_fp = bench.evaluate_hits([], True, ["a/b.rs"])
        self.assertFalse(neg_fp["true_negative"])

        tix_out = (
            "crates/code-search/src/rank.rs:10 [rust:fn] pub fn search()\n"
            "qa/test.py:3 [python:fn] def test()\n"
        )
        self.assertEqual(
            bench.parse_tix_text_paths(tix_out),
            ["crates/code-search/src/rank.rs", "qa/test.py"],
        )
        self.assertEqual(bench.parse_tix_text_paths("No matches.\n"), [])

        rg_out = "./src/a.rs:1:fn foo()\nsrc/a.rs:2:foo()\nsrc/b.rs:5:foo\n"
        self.assertEqual(bench.parse_rg_paths(rg_out), ["src/a.rs", "src/b.rs"])

    def test_dev_and_held_out_sets_cover_required_classes_and_are_disjoint(self):
        required = {
            "exact_symbol",
            "concept",
            "ontology_capability",
            "cross_file_ownership",
            "negative_ambiguous",
        }
        self.assertEqual({c for c, _, _, _ in bench.DEV_QUERIES}, required)
        self.assertEqual({c for c, _, _, _ in bench.HELD_OUT_QUERIES}, required)
        dev_q = {q for _, q, _, _ in bench.DEV_QUERIES}
        held_q = {q for _, q, _, _ in bench.HELD_OUT_QUERIES}
        unified_q = {q for _, q, _, _ in bench.UNIFIED_QUERIES}
        self.assertEqual(dev_q & held_q, set())
        self.assertEqual(held_q & unified_q, set())

        dev_targets = {bench.normalize_path(p) for _, _, ps, _ in bench.DEV_QUERIES for p in ps}
        held_targets = {bench.normalize_path(p) for _, _, ps, _ in bench.HELD_OUT_QUERIES for p in ps}
        unified_targets = {bench.normalize_path(p) for _, _, ps, _ in bench.UNIFIED_QUERIES for p in ps}
        self.assertEqual(dev_targets & held_targets, set())
        self.assertEqual(held_targets & unified_targets, set())
        self.assertEqual(dev_targets & unified_targets, set())

    def test_update_published_preserves_progression_history(self):
        def fake_run(sha: str, r5: float) -> dict:
            tool = {
                "queries": 10, "positive_queries": 8, "negative_queries": 2,
                "exact_at_1": 0.7, "exact_at_5": r5, "recall_at_5": r5,
                "mrr": 0.8, "ndcg_at_5": 0.82, "precision_at_5": 0.4,
                "true_negative_rate": 1.0, "mean_bytes": 400.0, "p95_bytes": 600.0,
                "mean_estimated_tokens": 100.0, "p95_estimated_tokens": 150.0,
                "cold_ms": 500.0, "p50_ms": 20.0, "p95_ms": 35.0, "mean_ms": 22.0,
            }
            host = {
                "host": "sqlite", "queries": 10, "positive_queries": 8, "negative_queries": 2,
                "exact_at_5": 0.8, "recall_at_5": 0.8, "mrr": 0.75, "ndcg_at_5": 0.78,
                "true_negative_rate": 1.0, "mean_bytes": 500.0, "mean_estimated_tokens": 125.0,
                "p50_ms": 5.0, "p95_ms": 10.0, "mean_ms": 6.0, "parity_verified": True,
            }
            return {
                "commit_sha": sha,
                "recorded_at_utc": "2026-12-24T22:50:00Z",
                "commands": {"tix": "tix code search"},
                "workload": {
                    "tracked_files": 100, "dev_queries": 25, "held_out_queries": 10,
                    "unified_queries": 10, "warm_rounds": 3, "ontology_modules_imported": 5,
                },
                "dev": {"tix": tool, "semble": tool, "rg": tool},
                "held_out": {"tix": tool, "semble": tool, "rg": tool},
                "categories": {},
                "unified_hosts": {"sqlite": host, "workerd": dict(host, host="workerd", p50_ms=15.0)},
                "notes": [],
            }

        with tempfile.TemporaryDirectory() as tmp:
            jp = Path(tmp) / "code-search.json"
            mp = Path(tmp) / "code-search.md"
            bench.update_published_report(fake_run("1111111111", 0.85), "first", jp, mp)
            bench.update_published_report(fake_run("2222222222", 0.92), "second", jp, mp)
            parsed = json.loads(jp.read_text(encoding="utf-8"))
            self.assertEqual([r["commit_sha"] for r in parsed["history"]], ["1111111111", "2222222222"])
            md = mp.read_text(encoding="utf-8")
            self.assertIn("11111111", md)
            self.assertIn("22222222", md)
            self.assertIn("Progression history", md)

            # A1: same commit_sha with distinct recorded_at_utc appends a new row instead of overwriting.
            second_same_sha = fake_run("2222222222", 0.95)
            second_same_sha["recorded_at_utc"] = "2026-12-24T23:59:00Z"
            bench.update_published_report(second_same_sha, "rerun", jp, mp)
            parsed2 = json.loads(jp.read_text(encoding="utf-8"))
            self.assertEqual(len(parsed2["history"]), 3)
            self.assertEqual(
                [(r["commit_sha"], r["recorded_at_utc"]) for r in parsed2["history"]],
                [
                    ("1111111111", "2026-12-24T22:50:00Z"),
                    ("2222222222", "2026-12-24T22:50:00Z"),
                    ("2222222222", "2026-12-24T23:59:00Z"),
                ],
            )

    def test_precision_deduplicates_paths_and_category_counts_unique_queries(self):
        # A3: duplicate relevant paths must not inflate precision@5 above unique ratio.
        ev = bench.evaluate_hits(["a/b.rs"], False, ["a/b.rs", "a/b.rs", "x/y.rs"])
        self.assertAlmostEqual(ev["precision_at_5"], 0.5)

        # A4: 3 rounds of 2 unique queries reports queries=2, not 6.
        rows = []
        for _ in range(3):
            for q in ("q1", "q2"):
                rows.append({
                    "category": "exact_symbol",
                    "tool": "tix",
                    "query": q,
                    "eval": ev,
                    "bytes": 100,
                    "elapsed_ms": 10.0,
                })
        cats = bench.aggregate_categories(rows)
        self.assertEqual(cats["exact_symbol"]["tix"]["queries"], 2)

    def test_chunk_turtle_preserves_prefixes_and_bounds(self):
        prefix = "@prefix tx: <urn:tixology:repo:> .\n@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .\n\n"
        blocks = [f"tx:cap{i} a tx:Capability ; rdfs:label \"Cap {i} {'x' * 80}\" ." for i in range(6)]
        ttl = prefix + "\n\n".join(blocks) + "\n"
        chunks = bench.chunk_turtle(ttl, max_bytes=350)
        self.assertGreater(len(chunks), 1)
        for chunk in chunks:
            self.assertLessEqual(len(chunk.encode("utf-8")), 350)
            self.assertIn("@prefix tx:", chunk)
            self.assertIn("@prefix rdfs:", chunk)
        reconstructed = "\n".join(chunks)
        for i in range(6):
            self.assertIn(f"tx:cap{i}", reconstructed)


if __name__ == "__main__":
    unittest.main()
