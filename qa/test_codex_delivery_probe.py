"""Verification for the synthetic Codex Responses receiver."""

import hashlib
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

from codex_delivery_probe import HANDOFF

import host_delivery_contract as contract


PARENT = "01a256a7-1920-73a1-8a14-30059447bbe8"
TURN = "01a256a7-1926-7a73-bc41-f4f10f18b7aa"
CHILD = "01a256a7-192b-7bb0-a037-12f696f7e8d1"
CHILD_TURN = "01a256a7-192c-73d1-91b6-daa671e2e258"
RULE = "Synthetic revision rule."
SECRET = "SYNTHETIC_TOOL_PAYLOAD"
PARENT_META = {"thread_id": PARENT, "turn_id": TURN, "root_turn_id": TURN,
               "thread_source": "user"}


class CodexDeliveryProbe(unittest.TestCase):
    def project(self, body, metadata=PARENT_META):
        if isinstance(body, dict):
            body = json.dumps(body).encode()
        return contract.observe_codex_request(body, json.dumps(metadata), {RULE})

    def test_records_request_order_and_projects_only_approved_fixture_text(self):
        record = self.project({
            "input": [
                {"type": "message", "role": "developer",
                 "content": [{"type": "input_text", "text": RULE}]},
                {"type": "function_call", "arguments": SECRET},
                {"type": "function_call_output", "output": SECRET},
                {"type": "agent_message", "author": SECRET,
                 "content": [{"type": "encrypted_content", "encrypted_content": SECRET}]},
                {"type": "message", "role": "user",
                 "content": [{"type": "input_text", "text": SECRET}]},
            ],
            "instructions": SECRET, "tools": [SECRET], "unknown": SECRET,
        }, PARENT_META | {"agent_name": SECRET})
        self.assertEqual(record["turn"], (PARENT, TURN))
        self.assertEqual(record["blocks"], [
            {"role": "system", "redacted": "unapproved_text"},
            {"role": "developer", "text": RULE, "sha256": hashlib.sha256(RULE.encode()).hexdigest()},
            {"role": "tool", "redacted": "tool_payload"},
            {"role": "tool", "redacted": "tool_payload"},
            {"role": "agent_message", "redacted": "unapproved_block"},
            {"role": "user", "redacted": "unapproved_text"},
        ])
        self.assertNotIn(SECRET, json.dumps(record))
        self.assertNotIn(hashlib.sha256(SECRET.encode()).hexdigest(), json.dumps(record))

    def test_child_requires_dedicated_parent_thread_and_turn(self):
        metadata = PARENT_META | {"thread_id": CHILD, "turn_id": CHILD_TURN,
                                  "thread_source": "subagent", "parent_thread_id": PARENT}
        self.assertEqual(self.project({"input": []}, metadata), {"gap": "unlinked_child"})
        record = self.project({"input": []}, metadata | {"parent_turn_id": TURN})
        self.assertEqual(record["turn"], (CHILD, CHILD_TURN))
        self.assertEqual(record["parent_turn"], (PARENT, TURN))
        self.assertEqual(record["root_turn_id"], TURN)

    def test_rule_extracted_from_wrapper_marks_omitted_text(self):
        record = self.project({"input": [
            {"type": "message", "role": "user", "content": [
                {"type": "input_text", "text": f"wrapper\n{RULE}\n{SECRET}"},
            ]},
        ]})
        self.assertEqual(record["blocks"], [
            {"role": "user", "redacted": "unapproved_text"},
            {"role": "user", "text": RULE, "extracted": True,
             "sha256": hashlib.sha256(RULE.encode()).hexdigest()},
            {"role": "user", "redacted": "unapproved_text"},
        ])
        self.assertNotIn(SECRET, json.dumps(record))

    def test_only_matching_child_handoff_sets_fixture_evidence(self):
        metadata = PARENT_META | {"thread_id": CHILD, "turn_id": CHILD_TURN,
                                  "thread_source": "subagent", "parent_thread_id": PARENT,
                                  "parent_turn_id": TURN}
        for handoff in [HANDOFF, SECRET]:
            with self.subTest(matches=handoff == HANDOFF):
                body = {"input": [{"type": "agent_message", "content": [
                    {"type": "encrypted_content", "encrypted_content": handoff},
                ]}]}
                record = contract.observe_codex_request(
                    json.dumps(body).encode(), json.dumps(metadata), {RULE}, fixture_handoff=HANDOFF
                )
                self.assertIs(record["fixture_handoff_matches"], handoff == HANDOFF)
                self.assertNotIn(handoff, json.dumps(record))

    def test_missing_incremental_context_and_malformed_input_are_gaps(self):
        for body, gap in [
            ({"input": [], "previous_response_id": "prior"}, "incremental_input"),
            ({"input": []}, "missing_identity"),
            ({"input": [None]}, "invalid_body"),
            (b"x" * (contract.MAX_CODEX_BODY_BYTES + 1), "body_limit"),
        ]:
            with self.subTest(gap=gap):
                meta = {} if gap == "missing_identity" else PARENT_META
                self.assertEqual(self.project(body, meta), {"gap": gap})

    @unittest.skipUnless(os.environ.get("TIX_RUN_CODEX_DELIVERY_PROBE") == "1",
                         "explicitly opt in to launching a disposable Codex CLI")
    def test_installed_codex_delivers_native_child_to_disposable_receiver(self):
        probe = Path(__file__).with_name("codex_delivery_probe.py")
        result = subprocess.run([sys.executable, "-B", str(probe)],
                                capture_output=True, text=True, timeout=35, check=True)
        report = json.loads(result.stdout)
        self.assertEqual(report["result"], "qualified_synthetic_delivery")
        self.assertTrue(report["linked_child"])
        self.assertTrue(report["rule_precedes_submission"])
        self.assertTrue(report["tool_payloads_redacted"])
        self.assertTrue(report["handoff_matched"])
        self.assertTrue(report["handoff_redacted"])
        self.assertNotIn(SECRET, result.stdout)
        self.assertEqual(result.stderr, "")
