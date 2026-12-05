"""A host tool call is evidence of success only when the command succeeded."""
import unittest
from live_agent_workflow import require_codex_success


class CommandWitness(unittest.TestCase):
    def test_rejects_attempted_but_failed_suggestion(self):
        event = {"type": "item.completed", "item": {
            "type": "command_execution", "command": "tix suggest -", "exit_code": 1}}
        with self.assertRaisesRegex(RuntimeError, "succeed"):
            require_codex_success([event], "tix suggest -")
        event["item"]["exit_code"] = 0
        require_codex_success([event], "tix suggest -")
