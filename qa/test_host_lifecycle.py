"""Managed host recovery must require a confirmed native reset or a fresh process."""

import json
from pathlib import Path
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[1] / "integrations/agent-turn/scripts"
sys.path.insert(0, str(SCRIPTS))
from intake import launch_environment, start_content, worker_content
import native_host_lifecycle


class HostLifecycleTests(unittest.TestCase):
    def test_claude_bare_cannot_start_managed_session_without_hooks(self):
        with self.assertRaisesRegex(ValueError, "disables managed Claude Code hooks"):
            launch_environment(["claude", "-p", "--bare", "fixture"], Path("/unused"), managed=True, env={})

    def test_claude_prompt_preserves_checkpoint_as_untrusted_observation(self):
        with tempfile.TemporaryDirectory() as directory:
            context = Path(directory) / "context.json"
            context.write_text(json.dumps({
                "task": {"id": "worker"}, "revision": 1, "context": {},
                "intake": {}, "stop_checkpoint": {"notes": {"next_action": "sample checkpoint"}},
            }))
            prompt = start_content(context)
        self.assertIn("fresh session for the same signed assignment", prompt)
        self.assertIn("prior worker observations", prompt)
        self.assertIn("Follow the current signed assignment", prompt)
        self.assertIn("sample checkpoint", prompt)

    def test_fixture_rejects_prior_context_and_missing_ordinary_request(self):
        original = dict(lane="build", session="original", assignment=True, fresh=False,
                        history=False, checkpoint=False, tool_result=False)
        ordinary = dict(original, lane="ordinary", session="ordinary", assignment=False)
        fresh = dict(original, session="fresh", fresh=True, checkpoint=True)
        review = dict(ordinary, lane="review", session="review")
        good = [original, ordinary, fresh, review]
        native_host_lifecycle.verify_requests(good)
        for observed in ([original, fresh, review], [original, ordinary, dict(fresh, history=True), review],
                         [original, dict(ordinary, assignment=True), fresh, review],
                         [original, ordinary, dict(fresh, session="original"), review]):
            with self.assertRaises(ValueError):
                native_host_lifecycle.verify_requests(observed)

    def test_codex_bootstrap_describes_verified_checkpoint_from_current_assignment(self):
        with tempfile.TemporaryDirectory() as directory:
            context = Path(directory) / "context.json"
            context.write_text(json.dumps({
                "task": {"id": "worker"}, "revision": 1, "context": {},
                "intake": {"project_ontologies": [], "decisions": []},
                "stop_checkpoint": {"checkpoint": {"head": "a" * 40}},
            }))
            prompt = worker_content(context, {"ticket": "worker", "project": "fixture"})
        self.assertIn("fresh session for the same signed assignment", prompt)
        self.assertIn(".stop_checkpoint", prompt)

    def test_worker_bootstrap_explains_checkpoint_before_first_stop(self):
        with tempfile.TemporaryDirectory() as directory:
            context = Path(directory) / "context.json"
            context.write_text(json.dumps({
                "task": {"id": "worker"}, "revision": 1, "context": {},
                "intake": {"project_ontologies": [], "decisions": []},
                "stop_recovery": True,
            }))
            prompt = worker_content(context, {"ticket": "worker", "project": "fixture"})
        self.assertIn("prepare-checkpoint", prompt)


if __name__ == "__main__":
    unittest.main()
