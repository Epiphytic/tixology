"""Check the opt-in code-search gate and installed policy."""
import json
import os
from pathlib import Path
import tempfile
import unittest

if __package__:
    from . import code_search_guidance as g
else:
    import code_search_guidance as g

ROOT = Path(__file__).resolve().parents[1]


class Guidance(unittest.TestCase):
    def setUp(self):
        self.host = dict(plugin="digest", arch="arm64")
        self.p = dict(completed=True, commit="sha", cli_sha256="binary", environment=self.host.copy(),
                      metrics=dict(warm_ms=250, hook_ms=100), targets_missed=[], regressions=[],
                      warm=[dict(wall_ms=250)] * 40, hooks=dict(samples=[dict(wall_ms=100)] * 40))
        self.b = json.loads((ROOT / "qa/code_search_results.json").read_text())
        cases = [c for c in self.b["cases"] if c[0] in ("identifier", "heading")]
        samples = [dict(query=query, tool=tool, hits=[(path, line, line) for path, line in gold],
                        wall_ms=200, coverage=self.b["coverage"])
                   for _, query, gold in cases for tool in g.bench.TOOLS for _ in range(4)]
        self.b.update(commit="sha", cli_sha256="binary", samples=samples,
                      categories=g.bench.summarize(cases, samples))

    def allowed(self, kind="identifier", query="check_settings"):
        return g.qualified(self.b, self.p, "sha", "binary", self.host, kind, query)

    def test_exact_only(self):
        self.assertTrue(self.allowed())
        self.assertTrue(self.allowed("heading", "Project ontology"))
        for kind, text in [("typo", "check setings"), ("identifier", "two terms"),
                           ("heading", "  "), ("concept", "ownership"),
                           ("capability", "cap"), ("identifier", "--option")]:
            self.assertFalse(self.allowed(kind, text))

    def test_failed_or_foreign_receipt(self):
        for doc in [self.p, self.b]:
            for key, bad in [("completed", False), ("commit", "old"), ("cli_sha256", "changed")]:
                old = doc[key]
                doc[key] = bad
                self.assertFalse(self.allowed())
                doc[key] = old
        self.p["environment"]["plugin"] = "old"
        self.assertFalse(self.allowed())

    def test_budget_and_regression(self):
        for key in ["targets_missed", "regressions"]:
            self.p[key] = ["hook_ms"]
            self.assertFalse(self.allowed())
            self.p[key] = []
        self.p["hooks"]["samples"] = [dict(wall_ms=101.617)] * 40
        self.assertFalse(self.allowed())

    def test_category_coverage(self):
        row = self.b["categories"]["identifier"]["tix"]
        for key, bad in [("exact_line_at_5", .875), ("p95_ms", 251)]:
            old = row[key]
            row[key] = bad
            self.assertFalse(self.allowed())
            row[key] = old
        self.b["cases"].pop(0)
        self.assertFalse(self.allowed())

    def test_evidence(self):
        self.b["samples"].pop()
        self.assertFalse(self.allowed("heading", "Project ontology"))
        installed = Path(os.environ.get("INSTALLED", ROOT / "integrations/agent-turn"))
        if g.platform.system() == "Darwin":
            self.assertEqual(g.environment(installed), g.environment(ROOT / "integrations/agent-turn"))

    def test_single_refresh(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertTrue(g.reserve(root, "binding"))
            self.assertFalse(g.reserve(root, "binding"))
            self.assertTrue(g.reserve(root, "next"))

    def test_bound_edit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            binding = root / "binding"
            binding.write_text("{}")
            marker = root / "tix-code-index/dirty"
            marker.parent.mkdir()
            marker.write_text('"qa/test.py"\n')
            self.assertTrue(g.edited(root, binding, "qa/test.py"))
            self.assertFalse(g.edited(root, binding, "qa/other.py"))
            marker.write_text('{"broad":true}\n')
            self.assertFalse(g.edited(root, binding, "qa/test.py"))

    def test_installed_guidance(self):
        installed = Path(os.environ.get("INSTALLED", ROOT / "integrations/agent-turn"))
        skill = installed / "skills/code-search"
        self.assertIn("allow_implicit_invocation: false", (skill / "agents/openai.yaml").read_text())
        text = (skill / "SKILL.md").read_text()
        for phrase in ["disable-model-invocation: true", "--reserve-refresh", "300",
                       "unavailable", "stale", "typo_budget_exhausted", "exhaustive"]:
            self.assertIn(phrase, text)
        for doc in [text, (ROOT / "AGENTS.md").read_text(), (installed / "README.md").read_text()]:
            for phrase in ["Semble is the default", "code_search_guidance.py", "identifier", "heading"]:
                self.assertIn(phrase, doc)
        for prefix in ["", ".claude-plugin"]:
            self.assertEqual(json.loads((installed / prefix / "plugin.json").read_text())["version"],
                             "0.15.0")
        for name in ["hooks.json", "hooks/hooks.json"]:
            self.assertNotIn("TIX_CODE_INDEX_DIRTY", (installed / name).read_text())


if __name__ == "__main__":
    unittest.main()
