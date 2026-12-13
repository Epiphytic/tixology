import unittest
from unittest.mock import patch

import test_release_inputs as fixtures
from test_workflows import workflow


class Phase(unittest.TestCase):
    setUp = fixtures.ReleaseInputs.setUp
    git = fixtures.ReleaseInputs.git
    commit = fixtures.ReleaseInputs.commit

    def test_one_increment_and_reviewed_range(self):
        import phase
        with patch("phase.published_tags", return_value={self.base: "v1.2.3"}):
            with self.assertRaises(ValueError):
                phase.notes("x/y", self.base)
            a = self.commit("feat: feature (#1)", {})
            b = self.commit("fix: patch (#2)", {})
            tag, body = phase.notes("x/y", b)
            self.assertEqual(tag, "v1.3.0")
            for item in ("v1.2.3", a, b, "feature (#1)", "patch (#2)"):
                self.assertIn(item, body)
            path = "releases/v1.3.0.md"
            tip = self.commit("release", {path: body, "docs/ontology/history.ttl": "log"})
            pull = dict(number=3, merge_commit_sha=tip, labels=[dict(name="phase-release")],
                        head=dict(ref="release/v1.3.0", repo=dict(full_name="x/y")))
            with patch("phase.merged_pulls", return_value=[pull]):
                self.assertEqual(phase.select("x/y", b, tip), (tag, 3))
                for key, value in (("labels", []), ("merge_commit_sha", b), ("head", dict(
                        ref="release/v1.3.0", repo=dict(full_name="fork/y")))):
                    with patch("phase.merged_pulls", return_value=[{**pull, key: value}]):
                        with self.assertRaises(ValueError):
                            phase.select("x/y", b, tip)
                for changes in ({path:"edited"}, {"build.rs":"code"}):
                    extra = self.commit("change", changes)
                    pull["merge_commit_sha"] = extra
                    with self.assertRaises(ValueError):
                        phase.select("x/y", b, extra)
                    self.git("reset", "--hard", tip)

    def test_preview(self):
        event = workflow("release-preview.yml")["on"]["pull_request"]
        self.assertIn("labeled", event["types"])
        self.assertIn("unlabeled", event["types"])
        self.assertIn("releases/v*.md", event["paths"])

    def test_gates(self):
        self.assertEqual(set(workflow("prepare-release.yml")["on"]), {"workflow_dispatch"})
        jobs = workflow("release.yml")["jobs"]
        self.assertEqual(jobs["checks"]["uses"], "./.github/workflows/phase-checks.yml")
        self.assertEqual(jobs["checks"]["needs"], "select")
        self.assertEqual(jobs["build"]["needs"], ["select", "checks"])
