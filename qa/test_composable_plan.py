"""Check the project backlog against the phase table and disposable Tix hosts."""
import json
import re
import unittest
from graphlib import TopologicalSorter
from pathlib import Path

PLAN = Path(__file__).resolve().parents[1] / "docs/superpowers/plans/2026-12-13-composable-workflows-and-federation"
BACKLOG = PLAN / "tickets.jsonl"


class Plan(unittest.TestCase):
    def test_dependencies(self):
        phases = dict(re.findall(r"^\| ([A-L]) \| ([^|]+?) \|", PLAN.with_suffix(".md").read_text(), re.M))
        self.assertEqual(set(phases), set("ABCDEFGHIJKL"))
        tickets = [json.loads(line) for line in BACKLOG.read_text().splitlines()]
        edges = {}
        for ticket in tickets:
            key = ticket["id"]
            self.assertNotIn(key, edges)
            self.assertEqual(ticket["status"], "open")
            self.assertTrue(ticket["description"] and ticket["owner_role"])
            edges[key] = {d["depends_on_id"] for d in ticket["dependencies"] if d["type"] == "blocks"}
            self.assertEqual(len(edges[key]), len(ticket["dependencies"]))
        order = list(TopologicalSorter(edges).static_order())
        self.assertEqual(set(order), set(edges))
        self.assertEqual({k for k in order if not edges[k]}, {"cw-a1", "cw-d1"})
        self.assertEqual({k[3].upper() for k in order}, set(phases))
        for phase, required in phases.items():
            group = [k for k in order if k[3].upper() == phase]
            external = {d for k in group for d in edges[k] if d not in group}
            expected = set() if required == "Baseline" else set(required.split(", "))
            self.assertEqual(external, {next(k for k in reversed(order) if k[3].upper() == p) for p in expected})
            for before, after in zip(group, group[1:]):
                self.assertIn(before, edges[after])
            self.assertTrue(external <= edges[group[0]])

    def test_qualification_includes_the_trial(self):
        root = Path(__file__).resolve().parents[1]
        self.assertIn("test_composable_plan.py", (root / "Makefile").read_text().split("unit-tests:", 1)[1].split("lint:", 1)[0])
        self.assertIn("exercise_composable(url, signer)", (root / "qa/run.py").read_text())
