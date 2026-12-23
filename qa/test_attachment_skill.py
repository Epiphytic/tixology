"""Keep the agent workflow executable as argument arrays without a shell."""

import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / "integrations/agent-turn/skills/tix-knowledge/SKILL.md"


class AttachmentSkill(unittest.TestCase):
    def test_artifact_examples(self):
        guide = SKILL.read_text().split("## Exchange archive attachments", 1)
        self.assertEqual(len(guide), 2)
        examples = json.loads(guide[1].split("```json\n", 1)[1].split("\n```", 1)[0])
        commands = {}
        for argv in examples:
            self.assertIsInstance(argv, list)
            self.assertTrue(all(isinstance(arg, str) and arg for arg in argv))
            self.assertEqual(argv[:4], ["tix", "--project", "work", "artifact"])
            commands[argv[4]] = argv[5:]
        self.assertTrue({"upload", "download", "inspect", "list", "list-links", "create",
                         "attach", "detach", "attach-graph", "detach-graph", "reconcile",
                         "chat-attach", "chat-detach", "chat-list"} <= commands.keys())
        artifact = commands["upload"][0]
        self.assertRegex(artifact, r"^[0-9a-f]{32}$")
        for action in ("attach", "attach-graph", "chat-attach", "inspect", "download"):
            self.assertIn(artifact, commands[action])
        self.assertEqual(commands["chat-list"][0], commands["chat-attach"][0])
        self.assertEqual(commands["chat-detach"], commands["chat-attach"][:2])


if __name__ == "__main__":
    unittest.main()
