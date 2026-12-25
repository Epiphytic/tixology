"""Test the ontology merge preview (`tix ontology merge-preview`) against real Git trees."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from rdflib import Graph

ROOT = Path(__file__).resolve().parents[1]
HISTORY = "docs/ontology/history.ttl"
SPECIFICATION = "docs/ontology/specification.ttl"
PREFIX = "@prefix : <urn:tixology:repo:> .\n"
ENV = dict(os.environ, GIT_AUTHOR_NAME="Fixture", GIT_COMMITTER_NAME="Fixture",
           GIT_AUTHOR_EMAIL="fixture@example.invalid", GIT_COMMITTER_EMAIL="fixture@example.invalid")
_REPORTED_TIX_BIN = None


def resolve_tix_bin():
    global _REPORTED_TIX_BIN
    explicit = os.getenv("TIXOLOGY_TEST_TIX_BIN")
    if explicit:
        resolved = str(Path(explicit).resolve())
    else:
        candidates = []
        target_dir = os.getenv("CARGO_TARGET_DIR")
        if target_dir:
            candidates.extend([
                Path(target_dir) / "release/tix",
                Path(target_dir) / "debug/tix",
            ])
        candidates.extend([
            ROOT / "crates/cli/target/release/tix",
            ROOT / "crates/cli/target/debug/tix",
        ])
        resolved = None
        for candidate in candidates:
            if candidate.is_file() and os.access(candidate, os.X_OK):
                resolved = str(candidate.resolve())
                break
        if resolved is None:
            raise RuntimeError(
                "could not locate built tix binary under CARGO_TARGET_DIR or crates/cli/target; "
                "build crates/cli or set TIXOLOGY_TEST_TIX_BIN (PATH fallback disabled to avoid stale binaries)"
            )
    if _REPORTED_TIX_BIN != resolved:
        print(f"[test_ontology_merge_preview] using tix: {resolved}", file=sys.stderr)
        _REPORTED_TIX_BIN = resolved
    return resolved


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

    def preview(self, left, right, cwd=None):
        tix_bin = resolve_tix_bin()
        result = subprocess.run(
            [tix_bin, "ontology", "merge-preview", left, right],
            cwd=cwd or self.repo,
            capture_output=True, text=True,
        )
        self.assertTrue(result.stdout, result.stderr)
        return result.returncode, json.loads(result.stdout)

    def linked_base(self, first=":pr :state :open .", second=":pr :number 82 ."):
        # Keep the same subject in two modules to exercise a clean Git merge
        # whose merged logical graph may still disagree.
        ontology = (self.repo / HISTORY).parent
        modules = ontology / "history"
        modules.mkdir()
        (self.repo / HISTORY).write_text(
            PREFIX + ':history <http://www.w3.org/2002/07/owl#imports> '
            '<https://github.com/Epiphytic/tixology/blob/main/docs/ontology/history/first.ttl> .'
        )
        (modules / "first.ttl").write_text(
            PREFIX + first + '\n:history <http://www.w3.org/2002/07/owl#imports> '
            '<https://github.com/Epiphytic/tixology/blob/main/docs/ontology/history/second.ttl> .'
        )
        (modules / "second.ttl").write_text(PREFIX + second)
        self.git("add", ".")
        self.git("commit", "-qm", "split history")
        return self.git("rev-parse", "HEAD")

    def test_disagreement_across_transitive_modules_requires_rework(self):
        base = self.linked_base()
        self.git("switch", "-qc", "advanced")
        second = self.repo / "docs/ontology/history/second.ttl"
        second.write_text(second.read_text() + "\n:pr :state :merged .")
        self.git("commit", "-qam", "change state in second module")
        left = self.git("rev-parse", "HEAD")
        self.git("switch", "-qc", "candidate", base)
        first = self.repo / "docs/ontology/history/first.ttl"
        first.write_text(first.read_text().replace(":state :open", ":state :closed"))
        self.git("commit", "-qam", "change state in first module")
        right = self.git("rev-parse", "HEAD")
        self.git("merge-tree", "--write-tree", left, right)
        code, result = self.preview(left, right)
        self.assertEqual(code, 1, result)
        self.assertEqual(result["reason"], "divergent_values")

    def test_clean_merge_checks_disjoint_changes_in_linked_modules(self):
        self.base = self.linked_base()
        left = self.branch("advanced", "\n:history :includes :new .")
        self.git("switch", "-qc", "candidate", self.base)
        second = self.repo / "docs/ontology/history/second.ttl"
        second.write_text(second.read_text() + "\n:another :number 83 .")
        self.git("commit", "-qam", "add second pull request")
        right = self.git("rev-parse", "HEAD")
        second.unlink()
        code, result = self.preview(left, right)
        self.assertEqual(code, 0, result)
        self.assertIn(":another", self.git("show", f'{result["tree"]}:docs/ontology/history/second.ttl'))

    def test_exact_tree_lookup_works_from_a_checkout_subdirectory(self):
        base = self.linked_base()
        code, result = self.preview(base, base, self.repo / "docs")
        self.assertEqual(code, 0, result)

    def test_git_symbolic_link_is_not_a_module(self):
        base = self.linked_base()
        module = self.repo / "docs/ontology/history/second.ttl"
        module.unlink()
        module.symlink_to("../specification.ttl")
        self.git("commit", "-qam", "symbolic link")
        code, result = self.preview(base, self.git("rev-parse", "HEAD"))
        self.assertEqual(code, 1, result)
        self.assertEqual(result["reason"], "non_regular_ontology_module")

    def test_unauthorized_or_missing_import_requires_rework(self):
        base = self.linked_base()
        for iri in (
            "https://example.invalid/remote.ttl",
            "https://github.com/Epiphytic/tixology/blob/main/docs/ontology/specification/first.ttl",
            "https://github.com/Epiphytic/tixology/blob/main/docs/ontology/history/../outside.ttl",
            "https://github.com/Epiphytic/tixology/blob/main/docs/ontology/history/%2e%2e%2fescape.ttl",
            "https://github.com/Epiphytic/tixology/blob/main/docs/ontology/history/missing.ttl",
        ):
            with self.subTest(iri=iri):
                history = self.repo / HISTORY
                history.write_text(PREFIX + ':history <http://www.w3.org/2002/07/owl#imports> <'
                                   + iri + '> .')
                self.git("commit", "-qam", "invalid import")
                revision = self.git("rev-parse", "HEAD")
                code, result = self.preview(base, revision)
                self.assertEqual(code, 1, result)
                self.assertNotIn("tree", result)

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
