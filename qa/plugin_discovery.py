"""Check agent-turn skill discovery and recording guidance without a model turn."""

import asyncio
import json
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PLUGIN = ROOT / "integrations/agent-turn"
RECORD_FINDINGS = "skills/record-findings/SKILL.md"


class FindingGuidance(unittest.TestCase):
    def test_worker_starter_limits_the_workspace(self):
        skill = PLUGIN / "skills/devcontainer-setup"
        self.assertIn("name: devcontainer-setup", (skill / "SKILL.md").read_text())
        assets = skill / "assets"
        config = json.loads((assets / "devcontainer.json").read_text())
        compose = json.loads((assets / config["dockerComposeFile"]).read_text())
        service = compose["services"][config["service"]]
        self.assertEqual(service["volumes"], ["..:" + config["workspaceFolder"]])
        self.assertEqual(service["user"], config["remoteUser"])
        self.assertEqual(service["user"], "ubuntu")
        self.assertFalse(service.get("privileged"))
        self.assertNotIn("initializeCommand", config)
        self.assertFalse(config.get("mounts"))
        self.assertFalse(config.get("features"))
        self.assertIn("@sha256:", (assets / service["build"] / "Dockerfile").read_text())


    def test_access_recovery_uses_original_scope(self):
        guide = (PLUGIN / "skills/access-recovery/SKILL.md").read_text()
        for term in ("access request --elevation", "access_verified", "operation ID",
                     "project signing session", "same state file", "once"):
            self.assertIn(term, guide)

    def test_project_status_dashboard_skill_is_read_only_and_single_purpose(self):
        path = PLUGIN / "skills/project-status-dashboard/SKILL.md"
        self.assertTrue(path.is_file(), "missing project-status-dashboard skill")
        guide = path.read_text()
        for term in (
            "name: project-status-dashboard",
            "tix project-status",
            "--phase",
            "--task",
            "--url",
            "--open",
            "read-only",
            "In Process",
            "Queued",
            "[record-findings](../record-findings/SKILL.md)",
        ):
            self.assertIn(term, guide)

    def test_fleet_role_skills_exist_and_reference_record_findings(self):
        roles = (
            "fleet-builder",
            "fleet-reviewer",
            "fleet-review-fixer",
            "fleet-integrator",
            "fleet-release-agent",
            "fleet-orchestrator",
            "fleet-agent-doctor",
        )
        for role in roles:
            with self.subTest(role=role):
                path = PLUGIN / f"skills/{role}/SKILL.md"
                self.assertTrue(path.is_file(), f"missing {role} skill")
                guide = path.read_text()
                self.assertIn(f"name: {role}", guide)
                self.assertIn("secret://roles/", guide)
                self.assertIn("[record-findings](../record-findings/SKILL.md)", guide)

    def test_agent_operations_cover_recovery_and_authority(self):
        path = PLUGIN / "skills/manage-agents/SKILL.md"
        self.assertTrue(path.is_file())
        guide = path.read_text()
        for term in ("tix agent --dry-run", "reconcile", "result", "operation ID",
                     "signed", "generation", "resume", "scale", "follow"):
            self.assertIn(term, guide)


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
            "--dry-run", "duplicates", "tix status TICKET_ID", "tix read TICKET_ID",
            "tix approvals show PROPOSAL_ID", "pending follow-up review procedure",
            "Never approve your own proposal", "older tix is completed",
            "pending proposal ID", "suggest-only", "tix suggest -",
            "--attach TICKET_ID", "tix comments TICKET_ID",
            "tix add", "--parent PARENT_ID", "--idempotency-key FINDING_KEY", "next_cursor",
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
        self.assertEqual(set(bodies), {"ticket_edit"})
        self.assertEqual(set(bodies["ticket_edit"]),
                         {"kind", "target_id", "expected_version", "description"})
        self.assertIs(type(bodies["ticket_edit"]["expected_version"]), int)
        for destination in ("--parent PARENT_ID", "--attach TICKET_ID"):
            command = f'tix add "FINDING TITLE" {destination} --description "$finding" --idempotency-key FINDING_KEY'
            self.assertIn(command, guidance)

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

    def test_fresh_codex_discovers_installed_skills(self):
        requests = [
            {
                "id": 0,
                "method": "initialize",
                "params": {"clientInfo": {"name": "tix-test", "version": "1"}},
            },
            {"method": "initialized"},
            {
                "id": 1,
                "method": "skills/list",
                "params": {},
            },
        ]
        async def read_skills(directory, env):
            process = await asyncio.create_subprocess_exec(
                "codex", "app-server", cwd=directory,
                env=env,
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
            root = Path(directory)
            calls = root / "tix-calls"
            state = root / "state"
            bin_dir = root / "bin"
            bin_dir.mkdir()
            tix = bin_dir / "tix"
            tix.write_text('#!/bin/sh\nprintf "called\\n" >> "$TIX_TEST_CALLS"\nexit 91\n')
            tix.chmod(0o700)
            env = {"PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}", "HOME": directory,
                   "CODEX_HOME": directory, "XDG_STATE_HOME": str(state), "TIX_TEST_CALLS": str(calls),
                   "TIXOLOGY_TURN_BINARY": str(tix), "TIXOLOGY_PROJECT": "legacy-fixture",
                   "TIXOLOGY_ORIGIN": "http://127.0.0.1:1",
                   "TIXOLOGY_TURN_BINDING": str(root / "not-an-activated-binding.json"),
                   "PYTHONDONTWRITEBYTECODE": "1"}
            subprocess.run(["codex", "plugin", "marketplace", "add", ROOT],
                           cwd=directory, env=env, check=True, capture_output=True, timeout=30)
            installation = subprocess.run(["codex", "plugin", "add", "agent-turn@tixology", "--json"],
                                          cwd=directory, env=env, check=True, capture_output=True, timeout=30)
            installed = Path(json.loads(installation.stdout)["installedPath"])
            subprocess.run(["diff", "-qr", "-x", "__pycache__", PLUGIN, installed], check=True)
            detail = asyncio.run(asyncio.wait_for(read_skills(directory, env), timeout=30))

            hooks = json.loads((installed / "hooks/hooks.json").read_text())["hooks"]
            for event, groups in hooks.items():
                payload = json.dumps({"hook_event_name": event, "source": "startup", "cwd": directory})
                for group in groups:
                    for hook in group["hooks"]:
                        command = [word.replace("${CLAUDE_PLUGIN_ROOT}", str(installed))
                                   for word in shlex.split(hook["command"])]
                        with self.subTest(unmanaged_hook=command[1:], event=event):
                            result = subprocess.run(command, cwd=directory, env=env, input=payload, text=True,
                                                    capture_output=True, check=True, timeout=10)
                            self.assertEqual(json.loads(result.stdout), {})
            self.assertFalse(calls.exists(), "ordinary hooks invoked Tix")
            self.assertFalse((state / "tixology").exists(), "ordinary hooks created Tix state")

        self.assertIsNotNone(detail, "Codex exited without responding to skills/list")
        self.assertIn("result", detail, detail)
        skills = {s["name"] for entry in detail["result"]["data"] for s in entry["skills"] if s["enabled"]}
        self.assertIn("agent-turn:worktree-setup", skills)
        self.assertIn("agent-turn:code-search", skills)
        self.assertIn("agent-turn:phase-dependency-review", skills)
        self.assertIn("agent-turn:record-findings", skills)
        self.assertIn("agent-turn:tix-knowledge", skills)
        self.assertIn("agent-turn:dashboard-invite", skills)
        self.assertIn("agent-turn:project-status-dashboard", skills)
        self.assertIn("agent-turn:manage-agents", skills)
        self.assertIn("agent-turn:devcontainer-setup", skills)
        self.assertIn("agent-turn:ci-setup", skills)
        self.assertIn("agent-turn:access-recovery", skills)
        self.assertIn("agent-turn:fleet-builder", skills)
        self.assertIn("agent-turn:fleet-reviewer", skills)
        self.assertIn("agent-turn:fleet-review-fixer", skills)
        self.assertIn("agent-turn:fleet-integrator", skills)
        self.assertIn("agent-turn:fleet-release-agent", skills)
        self.assertIn("agent-turn:fleet-orchestrator", skills)
        self.assertIn("agent-turn:fleet-agent-doctor", skills)


if __name__ == "__main__":
    unittest.main()
