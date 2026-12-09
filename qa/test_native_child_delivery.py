"""Test native-child projection and opt in to the installed loopback clients."""

import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from codex_delivery_probe import RULE as CODEX_RULE, scan_profile
from codex_model_hook import digest, project
from host_telemetry_probe import CHILDREN, CHILD_RULE, PROMPT, RULE
from native_child_delivery import (
    CALL, MODES, compare_claude, compare_codex, fixture_order, project_claude_input, qualified,
    run_claude, run_codex,
)


class ProjectionTests(unittest.TestCase):
    def test_profile_scan_excludes_only_the_unchanged_seed_file(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            rules = root / "AGENTS.md"
            seeded = f"{CODEX_RULE}\n".encode()
            rules.write_bytes(seeded)
            extra = root / "Library" / "fixture.log"
            extra.parent.mkdir()
            extra.write_bytes(seeded)
            self.assertEqual(scan_profile(root, (CODEX_RULE,), seeded_files={rules: seeded}), 1)
            rules.write_bytes(seeded + b"extra data")
            self.assertEqual(scan_profile(root, (CODEX_RULE,), seeded_files={rules: seeded}), 2)

    def test_claude_projection_drops_content_and_retains_only_fixture_digests(self):
        canary = "SYNTHETIC_UNAPPROVED_TEXT"
        body = {
            "system": [{"type": "text", "text": RULE}, {"type": "text", "text": canary}],
            "messages": [
                {"role": "user", "content": PROMPT},
                {"role": "assistant", "content": [{"type": "tool_use", "input": {"secret": canary}}]},
                {"role": "user", "content": [{"type": "tool_result", "tool_use_id": CALL,
                                              "content": f"{canary} agentId: 01aba9"}]},
            ],
        }
        projected = project_claude_input(json.dumps(body))
        self.assertEqual(fixture_order(projected), [("system", 0, digest(RULE)), ("user", 1, digest(PROMPT))])
        self.assertEqual(projected["output_links"], [digest("01aba9")])
        self.assertEqual([block["redacted"] for block in projected["blocks"] if "redacted" in block],
                         ["unapproved_text", "tool_payload", "tool_payload"])
        encoded = json.dumps(projected)
        for value in (RULE, PROMPT, CALL, canary, "01aba9"):
            self.assertNotIn(json.dumps(value)[1:-1], encoded)

    def test_claude_rejects_mismatched_or_missing_child(self):
        parent = project_claude_input(json.dumps({"system": RULE,
                                                 "messages": [{"role": "user", "content": PROMPT}]}))
        child = project_claude_input(json.dumps({"system": f"Prefix {CHILD_RULE}",
                                                 "messages": [{"role": "user", "content": CHILDREN[0]}]}))
        continuation = parent | {"output_links": ["child"]}
        session = {"session.id": "session", "prompt.id": "same-prompt"}
        identities = ({}, {"agent_id": "child"}, {})
        records, delivered = [], {}
        for number, (projection, agent) in enumerate(zip((parent, child, continuation), identities), 1):
            attempt = session | agent | {"request_body_id": str(number)}
            receipt = digest(f"req_fixture_{number}")
            delivered[receipt] = projection
            records.extend([attempt | projection | {"event": "api_request_body"},
                            attempt | {"event": "api_response_body", "request_id": receipt}])
        records.extend([
            session | {"event": "subagent_completed", "agent_id": "child"},
            session | {"event": "tool_decision", "tool_use_id": digest(CALL),
                       "request_id": digest("req_fixture_1")},
        ])
        self.assertTrue(compare_claude(records, delivered)["child_handoff_join"])
        self.assertFalse(compare_claude(records[:2] + records[3:], delivered)["child_handoff_join"])
        records[3] |= {"agent_id": "other"}
        self.assertFalse(compare_claude(records, delivered)["attempt_join"])
        self.assertFalse(compare_claude(records, delivered)["child_handoff_join"])

    def test_codex_projection_drops_error_and_unknown_content(self):
        canary = "PUBLIC_FIXTURE_DO_NOT_RETAIN"
        result = project({"hook_event_name": "PostModelRequest", "request_id": canary,
                          "error": canary, "input": [canary], canary: canary})
        self.assertNotIn(canary, json.dumps(result))
        self.assertEqual(result["ids"], {"request_id": digest(canary)})
        self.assertTrue(result["error_present"])
        self.assertEqual(result["assembled_fields"], ["input"])

    def test_codex_child_join_allows_parent_continuation_to_arrive_first(self):
        parent = ("parent-thread", "parent-turn")
        child = ("child-thread", "child-turn")
        receipts = [{"turn": parent, "response_id": "1"}, {"turn": parent, "response_id": "2"},
                    {"turn": child, "parent_turn": parent, "response_id": "3"}]
        hooks = [project({"hook_event_name": "SubagentStart", "agent_id": "child"})]
        for receipt in receipts:
            thread, turn = receipt["turn"]
            payload = {"thread_id": thread, "turn_id": turn, "request_id": receipt["response_id"],
                       "attempt_number": 1, "transcript_path": None}
            if thread == child[0]:
                payload["agent_id"] = "child"
            hooks.extend([
                project(payload | {"hook_event_name": "PreModelRequest"}),
                project(payload | {"hook_event_name": "PostModelRequest", "status": "completed",
                                   "response_id": receipt["response_id"]}),
            ])
        self.assertTrue(compare_codex(hooks, receipts)["native_child"])


class InstalledHostTests(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("TIX_RUN_CLAUDE_TELEMETRY") == "1",
                         "opt in to isolated installed Claude")
    def test_installed_claude(self):
        for mode in MODES["claude"]:
            with self.subTest(mode=mode):
                result = run_claude(mode)
                self.assertTrue(qualified("claude", mode, result), result)

    @unittest.skipUnless(os.environ.get("TIX_RUN_CODEX_DELIVERY_PROBE") == "1",
                         "opt in to isolated installed Codex")
    def test_installed_codex(self):
        for mode in MODES["codex"]:
            with self.subTest(mode=mode):
                result = run_codex(mode)
                self.assertTrue(qualified("codex", mode, result), result)


if __name__ == "__main__":
    unittest.main()
