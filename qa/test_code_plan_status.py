"""Check the code ontology status note without requiring historical Git objects."""
from hashlib import sha256
import json
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
PLAN = ROOT / "docs/superpowers/plans/2026-12-11-repository-code-ontology-search.md"


class PlanStatus(unittest.TestCase):
    def setUp(self):
        self.assertTrue(PLAN.is_file(), "the code ontology plan must be preserved")
        self.status, separator, self.proposal = PLAN.read_text().partition("## Original proposal\n\n")
        self.assertTrue(separator, "separate current guidance from the historical checklist")

    def test_preserved_proposal(self):
        # Digest of the original plan at f74accb5, including the shared title.
        original = self.status.split("\n", 1)[0] + "\n\n" + self.proposal
        self.assertEqual(sha256(original.encode()).hexdigest(),
                         "27a1c20e64c9841ee6a355e1e71419edf86f11e1697c3888a00539558686beae")

    def test_evidence_and_local_scope(self):
        self.assertIn("Semble is the default", self.status)
        self.assertIn("TIX_CODE_INDEX_STAGED=1", self.status)
        self.assertIn("tix code index check --staged", self.status)
        self.assertIn("tix code search", self.status)
        links = re.findall(r"\[[^\]]+\]\(([^)]+)\)", self.status)
        for path in links:
            if not path.startswith("https://"):
                self.assertTrue((PLAN.parent / path.split("#")[0]).is_file(), path)
        for pr in (286, 295, 299, 303, 304, 309, 310, 311, 312):
            self.assertIn(f"https://github.com/Epiphytic/tixology/pull/{pr}", links)

    def test_performance_evidence(self):
        baseline = json.loads((ROOT / "qa/code_performance_baseline.json").read_text())
        if not baseline["commit"].startswith("d2b02e60"):
            self.skipTest("the historical baseline has since been replaced")
        measured = baseline["measured"]
        for key in ("warm_ms", "hook_ms"):
            self.assertIn(f'{measured["metrics"][key]} ms', self.status)
            self.assertIn(f'{measured["targets"][key]} ms', self.status)
        self.assertIn(f'{measured["metrics"]["graph_bytes"]:,} bytes', self.status)
        self.assertIn(f'{measured["tracked_graph_bytes"]} bytes', self.status)


if __name__ == "__main__":
    unittest.main()
