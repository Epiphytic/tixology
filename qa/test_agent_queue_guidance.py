"""Keep queue instructions scoped and check the fresh-agent trace evaluator."""

from pathlib import Path
import unittest

from agent_cli_baseline import accepted


ROOT = Path(__file__).resolve().parents[1]
SKILLS = ROOT / "integrations/agent-turn/skills"
QUEUE_FILES = (ROOT / "AGENTS.md", SKILLS / "phase-dependency-review/SKILL.md")
MEMORY = SKILLS / "tix-knowledge/SKILL.md"


def section(path):
    return path.read_text().split("## Choose a queue read\n", 1)[1].split("\n## ", 1)[0]


class QueueGuidance(unittest.TestCase):
    def test_scoped_defaults(self):
        self.assertEqual(*map(section, QUEUE_FILES))
        for path in QUEUE_FILES:
            with self.subTest(path=path.name):
                guide = " ".join(section(path).split())
                for phrase in ("unfinished", "tix list --json", "tix list --phase delivery --json",
                               "tix ready", "dispatch", "completed", "resolved", "audit",
                               "forest", "status sweep", "claim", "cursor"):
                    self.assertIn(phrase, guide)
                self.assertLess(guide.index("tix list"), guide.index("tix ready"))

    def test_dependency_guidance_checks_readiness_and_mutability(self):
        guide = " ".join(QUEUE_FILES[1].read_text().split())
        for phrase in (
            '--task', 'depends_on', '.stages.build.ready', 'HTTP 409',
            '{visibility, truncated, blockers:', 'hidden blockers',
            'until `next_cursor` is null', 'incomplete even after the last page',
            'unleased', 'before claim', 'after member review', '--expected-revision',
        ):
            self.assertIn(phrase, guide)

    def test_graph_exit_table(self):
        self.assertIn("| `5` | The graph check found an infeasible milestone. |",
                      (ROOT / "crates/cli/README.md").read_text())

    def test_memory_rules(self):
        guide = " ".join(MEMORY.read_text().split())
        self.assertIn("The originating session gets no notice for its own commit or a memory "
                      "it created or meaningfully edited.", guide)
        self.assertIn("Another session with the same signer can still receive it.", guide)
        self.assertIn("Optional memory never grants permission.", guide)
        for phrase in ("originating session", "critical", "fresh", "threshold",
                       "decay", "mandatory", "once per session", "on demand",
                       "another session", "commit", "file"):
            self.assertIn(phrase, guide)

    def test_trace_rejects_excess_reads_and_writes(self):
        step = ["list", "--phase", "delivery", "--json"]
        case = {"steps": [step], "answer": ["waiting"]}
        reply = '["waiting"]'
        self.assertTrue(accepted(case, [step], reply))
        for other in (["list"], ["ready"], ["claim-next"], ["export", "jsonld", "-"],
                      ["status", "waiting"], step + ["--include-completed"]):
            for trace in ([other], [other, step], [step, other]):
                self.assertFalse(accepted(case, trace, reply))
