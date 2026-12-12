"""Check worktree setup discovery without installing the plugin or starting a model turn."""

import asyncio
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
MARKETPLACE = ROOT / ".agents/plugins/marketplace.json"


class PluginDiscovery(unittest.TestCase):
    def test_codex_hook_handlers_have_distinct_display_labels(self):
        manifest = ROOT / "integrations/agent-turn/hooks/hooks.json"
        hooks = json.loads(manifest.read_text())["hooks"]
        labels = [handler.get("statusMessage", "") for groups in hooks.values()
                  for group in groups for handler in group["hooks"]]
        self.assertTrue(all(label.startswith("Tix: ") and label[5:].strip() for label in labels), labels)
        self.assertEqual(len(labels), len(set(labels)))

    def test_codex_marketplace_can_read_worktree_setup_skill(self):
        requests = [
            {
                "id": 0,
                "method": "initialize",
                "params": {"clientInfo": {"name": "tix-test", "version": "1"}},
            },
            {"method": "initialized"},
            {
                "id": 1,
                "method": "plugin/read",
                "params": {"marketplacePath": str(MARKETPLACE), "pluginName": "agent-turn"},
            },
        ]
        async def read_plugin(directory):
            process = await asyncio.create_subprocess_exec(
                "codex", "app-server", cwd=directory,
                env={**os.environ, "CODEX_HOME": directory},
                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            )
            try:
                for request in requests:
                    process.stdin.write(json.dumps(request).encode() + b"\n")
                await process.stdin.drain()
                while line := await process.stdout.readline():
                    message = json.loads(line)
                    if message.get("id") == 1:
                        return message
            finally:
                process.stdin.close()
                await process.wait()

        with tempfile.TemporaryDirectory(prefix="tix-plugin-discovery-") as directory:
            detail = asyncio.run(asyncio.wait_for(read_plugin(directory), timeout=30))
        self.assertIsNotNone(detail, "Codex exited without responding to plugin/read")
        self.assertIn("result", detail, detail)
        plugin = detail["result"]["plugin"]
        self.assertEqual(plugin["marketplaceName"], "tixology")
        skills = {s["name"] for s in plugin["skills"]}
        self.assertIn("agent-turn:worktree-setup", skills)
        self.assertIn("agent-turn:code-search", skills)


if __name__ == "__main__":
    unittest.main()
