"""Check agent-turn skill discovery and recording guidance without a model turn."""

import asyncio
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
MARKETPLACE = ROOT / ".agents/plugins/marketplace.json"
PLUGIN = ROOT / "integrations/agent-turn"
RECORD_FINDINGS = "skills/record-findings/SKILL.md"


class FindingGuidance(unittest.TestCase):
    def test_plugin_guide_distinguishes_turn_updates_from_new_work(self):
        guide = (PLUGIN / "README.md").read_text()
        self.assertIn("[`agent-turn:record-findings`](skills/record-findings/SKILL.md)", guide)
        self.assertIn("A turn update does not create a follow-up tix.", guide)

    def test_every_other_shipped_skill_points_to_record_findings(self):
        skill_paths = sorted((PLUGIN / "skills").glob("*/SKILL.md"))
        self.assertIn(PLUGIN / RECORD_FINDINGS, skill_paths)
        for path in skill_paths:
            if path != PLUGIN / RECORD_FINDINGS:
                with self.subTest(skill=path.parent.name):
                    self.assertIn(
                        "[record-findings](../record-findings/SKILL.md)", path.read_text()
                    )

    def test_findings_guidance_covers_suggest_only_recurrence(self):
        guidance = self.record_findings()
        for text in (
            "tix ready", "tix status TICKET_ID", "tix read TICKET_ID",
            "tix approvals show PROPOSAL_ID", "tix approvals list --after CURSOR",
            "excludes the caller's own pending proposals", "completed item",
            "reuse the pending proposal", "suggest-only", "tix suggest -",
            "tix comment TICKET_ID", "tix comments TICKET_ID",
            "tix request POST /nodes --json -", "next_cursor",
        ):
            with self.subTest(text=text):
                self.assertIn(text, guidance)

    def test_recording_payload_examples_use_native_shapes(self):
        guidance = self.record_findings()
        bodies = {
            payload.get("kind", "node"): payload
            for line in guidance.splitlines()
            if line.startswith("{")
            for payload in [json.loads(line)]
        }
        for kind, fields in {
            "follow_up": {"kind", "parent_id", "expected_version", "id", "title", "description"},
            "ticket_edit": {"kind", "target_id", "expected_version", "description"},
            "node": {"id", "path", "title", "document"},
        }.items():
            with self.subTest(kind=kind):
                self.assertEqual(set(bodies[kind]), fields)
        self.assertEqual(set(bodies["node"]["document"]), {"description"})
        self.assertTrue(bodies["node"]["path"].endswith("/" + bodies["node"]["id"] + "/"))
        for kind in ("follow_up", "ticket_edit"):
            self.assertIs(type(bodies[kind]["expected_version"]), int)

    def record_findings(self):
        skill = PLUGIN / RECORD_FINDINGS
        self.assertTrue(skill.is_file(), f"missing shipped skill {RECORD_FINDINGS}")
        return skill.read_text()


class PluginDiscovery(unittest.TestCase):
    def test_codex_hook_handlers_have_distinct_display_labels(self):
        manifest = ROOT / "integrations/agent-turn/hooks/hooks.json"
        hooks = json.loads(manifest.read_text())["hooks"]
        labels = [handler.get("statusMessage", "") for groups in hooks.values()
                  for group in groups for handler in group["hooks"]]
        self.assertTrue(all(label.startswith("Tix: ") and label[5:].strip() for label in labels), labels)
        self.assertEqual(len(labels), len(set(labels)))

    def test_codex_marketplace_can_read_shipped_skills(self):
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
        self.assertIn("agent-turn:phase-dependency-review", skills)
        self.assertIn("agent-turn:record-findings", skills)


if __name__ == "__main__":
    unittest.main()
