"""Test the integration preview against real Git trees."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from rdflib import Graph

SCRIPT = Path(__file__).resolve().parents[1] / "integrations/agent-turn/scripts/ontology-merge-preview.py"
HISTORY = "docs/ontology/history.ttl"
SPECIFICATION = "docs/ontology/specification.ttl"
PREFIX = "@prefix : <urn:tixology:repo:> .\n"
ENV = dict(os.environ, GIT_AUTHOR_NAME="Fixture", GIT_COMMITTER_NAME="Fixture",
           GIT_AUTHOR_EMAIL="fixture@example.invalid", GIT_COMMITTER_EMAIL="fixture@example.invalid")


class IntegrationPreview(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.repo = Path(directory.name)
        self.git("init", "-q")
        self.git("config", "commit.gpgsign", "false")
        (self.repo / HISTORY).parent.mkdir(parents=True)
        (self.repo / SPECIFICATION).write_text(PREFIX + ":spec :state :published .\n")
        (self.repo / HISTORY).write_text(PREFIX + ":history :includes :old .\n")
        self.git("add", ".")
        self.git("commit", "-qm", "base")
        self.base = self.git("rev-parse", "HEAD")

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.repo, env=ENV, text=True).strip()

    def branch(self, name, suffix):
        self.git("switch", "-qc", name, self.base)
        with (self.repo / HISTORY).open("a") as graph:
            graph.write(suffix)
        self.git("commit", "-qam", name)
        return self.git("rev-parse", "HEAD")

    def preview(self, left, right):
        result = subprocess.run(
            [sys.executable, str(SCRIPT), left, right], cwd=self.repo,
            capture_output=True, text=True,
        )
        self.assertTrue(result.stdout, result.stderr)
        return result.returncode, json.loads(result.stdout)

    def test_disjoint_records_preserve_both_graphs_in_exact_tree(self):
        left = self.branch("main-advanced", ":history :includes :one .\n:one :state :open .\n")
        right = self.branch("reviewed", ":history :includes :two .\n:two :state :open .\n")
        baseline = subprocess.run(["git", "merge-tree", "--write-tree", left, right],
                                  cwd=self.repo, capture_output=True)
        self.assertEqual(baseline.returncode, 1)
        before = self.git("status", "--porcelain")
        code, result = self.preview(left, right)
        self.assertEqual(code, 0, result)
        self.assertEqual(result["status"], "review_required")
        self.assertEqual(self.preview(left, right), (code, result))
        tree = result["tree"]
        merged = self.git("commit-tree", tree, "-p", left, "-p", right, "-m", "fixture candidate")
        self.assertEqual(self.git("rev-parse", merged + "^{tree}"), tree)
        actual = Graph().parse(data=self.git("show", f"{merged}:{HISTORY}"), format="turtle")
        expected = Graph().parse(data=PREFIX + """
            :history :includes :old, :one, :two .
            :one :state :open .
            :two :state :open .
        """, format="turtle")
        self.assertEqual(set(actual), set(expected))
        self.assertEqual(self.git("show", f"{merged}:{SPECIFICATION}"),
                         self.git("show", f"{self.base}:{SPECIFICATION}"))
        self.assertEqual(len(Graph().parse(data=self.git("show", f"{merged}:{SPECIFICATION}"),
                                           format="turtle")), 1)
        self.assertEqual(self.git("rev-parse", "HEAD"), right)
        self.assertEqual(self.git("status", "--porcelain"), before)

    def test_divergent_values_require_rework(self):
        left = self.branch("advanced", ":pr :state :open .\n")
        right = self.branch("candidate", ":pr :state :merged .\n")
        code, result = self.preview(left, right)
        self.assertEqual(code, 1, result)
        self.assertEqual(result["status"], "rework_required")
        self.assertEqual(result["predicate"], "urn:tixology:repo:state")
        self.assertNotIn("tree", result)


    def test_semantic_disagreement_in_a_git_clean_merge(self):
        history = self.repo / HISTORY
        history.write_text(PREFIX + "# First insertion point\n\n\n\n# Second insertion point\n")
        self.git("commit", "-qam", "separate insertion points")
        self.base = self.git("rev-parse", "HEAD")
        self.git("switch", "-qc", "advanced")
        history.write_text(history.read_text().replace(
            "# First insertion point", "# First insertion point\n:pr :state :open ."
        ))
        self.git("commit", "-qam", "open metadata")
        left = self.git("rev-parse", "HEAD")
        right = self.branch("candidate", ":pr :state :merged .\n")
        self.git("merge-tree", "--write-tree", left, right)
        code, result = self.preview(left, right)
        self.assertEqual(code, 1, result)
        self.assertEqual(result["reason"], "divergent_values")

    def test_duplicate_pull_request_numbers_require_rework(self):
        left = self.branch("advanced", ":one :number 82 .\n")
        right = self.branch("candidate", ":two :number 82 .\n")
        code, result = self.preview(left, right)
        self.assertEqual(code, 1, result)
        self.assertEqual(result["reason"], "duplicate_pull_request_number")


if __name__ == "__main__":
    unittest.main()
