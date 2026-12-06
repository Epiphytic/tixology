"""Synthetic inputs for phase-p-host-delivery-contract."""

import copy
import hashlib
import json
import unittest

from host_delivery_contract import observe


PARENT = "Inspect synthetic revision one.\nKeep role order."
CHILD = "Review synthetic revision two.\nUse the separate child rule."
RULE_V1 = "Synthetic rule, revision one.\nOnly inspect fixture data."
RULE_V2 = "Synthetic rule, revision two.\nUse the revised fixture."
SECRET = "SYNTHETIC_SECRET_DO_NOT_PERSIST"
PUBLIC = frozenset({PARENT, CHILD, RULE_V1, RULE_V2})
PARENT_KEY = ("session-1", "prompt-1", None)
CHILD_KEY = ("session-1", "prompt-1", "agent-2")
HANDOFFS = {CHILD_KEY: (PARENT_KEY, "handoff-2")}


def request(attempt, prompt, rule, *, child=False):
    event = {
        "event.name": "api_request_body",
        "session.id": "session-1",
        "prompt.id": "prompt-1",
        "request_body_id": attempt,
        "query_source": "subagent" if child else "repl_main_thread",
        "body": json.dumps({
            "system": [{"type": "text", "text": rule}],
            "messages": [
                {"role": "user", "content": prompt},
                {"role": "assistant", "content": [
                    {"type": "tool_use", "name": SECRET, "input": {"token": SECRET}},
                ]},
                {"role": "user", "content": [
                    {"type": "tool_result", "content": SECRET},
                    {"type": "text", "text": SECRET},
                ]},
            ],
            "tools": [{"name": SECRET}],
        }),
    }
    if child:
        event["agent_id"] = "agent-2"
    return event


class HostDeliveryContract(unittest.TestCase):
    def project(self, event, handoffs=HANDOFFS):
        return observe("claude-inline", event, PUBLIC, handoffs)

    def test_order_linkage_and_exact_fixture_context(self):
        parent = self.project(request("attempt-1", PARENT, RULE_V1))
        child = self.project(request("attempt-2", CHILD, RULE_V2, child=True))
        self.assertEqual(parent["turn"], PARENT_KEY)
        self.assertEqual(child["turn"], CHILD_KEY)
        self.assertEqual(child["parent_turn"], PARENT_KEY)
        self.assertEqual(child["handoff"], "handoff-2")
        self.assertEqual(child["attempt"], "attempt-2")
        self.assertEqual(
            child["blocks"][:2], [
                {"role": "system", "text": RULE_V2,
                 "sha256": hashlib.sha256(RULE_V2.encode()).hexdigest()},
                {"role": "user", "text": CHILD,
                 "sha256": hashlib.sha256(CHILD.encode()).hexdigest()},
            ],
        )
        self.assertNotEqual(parent["blocks"][0]["sha256"], child["blocks"][0]["sha256"])

    def test_redaction_precedes_serialization(self):
        record = self.project(request("attempt-1", PARENT, RULE_V1))
        self.assertEqual(record["blocks"][2:], [
            {"role": "assistant", "redacted": "tool_payload"},
            {"role": "user", "redacted": "tool_payload"},
            {"role": "user", "redacted": "unapproved_text"},
        ])
        saved = json.dumps(record)
        self.assertNotIn(SECRET, saved)
        self.assertNotIn(hashlib.sha256(SECRET.encode()).hexdigest(), saved)

    def test_parent_prompt_id_is_insufficient_for_child_join(self):
        event = request("attempt-2", CHILD, RULE_V2, child=True)
        self.assertEqual(self.project(event, {}), {"gap": "unlinked_child"})
        del event["agent_id"]
        self.assertEqual(self.project(event), {"gap": "unlinked_child"})

    def test_request_attempt_identity_survives_shared_prompt_id(self):
        first = self.project(request("attempt-1", PARENT, RULE_V1))
        retry = self.project(request("attempt-3", PARENT, RULE_V1))
        self.assertEqual(first["turn"], retry["turn"])
        self.assertNotEqual(first["attempt"], retry["attempt"])

    def test_incomplete_and_malformed_inputs(self):
        event = request("attempt-1", PARENT, RULE_V1)
        cases = (
            ({"body_truncated": "true"}, "truncated_body"),
            ({"body_ref": "/unused/request.json"}, "raw_persistence"),
            ({"body": "{"}, "invalid_body"),
            ({"body": " " * (60 * 1024 + 1)}, "body_limit"),
            ({"body": '{"messages":[{"role":"unrecognized","content":"secret"}]}'},
             "invalid_body"),
            ({"request_body_id": ""}, "missing_identity"),
            ({"event.name": "api_request"}, "no_assembled_body"),
        )
        for overrides, gap in cases:
            with self.subTest(gap=gap):
                self.assertEqual(self.project(event | overrides), {"gap": gap})

    def test_codex_preview_and_disk_first_rollout_are_gaps(self):
        payload = {"input": [{"role": "user", "content": PARENT}], "tool": SECRET}
        self.assertEqual(observe("codex-preview", payload, PUBLIC, HANDOFFS),
                         {"gap": "preview_only"})
        self.assertEqual(observe("codex-rollout", payload, PUBLIC, HANDOFFS),
                         {"gap": "raw_persistence"})

    def test_metadata_is_allowlisted_and_input_is_untouched(self):
        event = request("attempt-1", PARENT, RULE_V1) | {"credential": SECRET}
        before = copy.deepcopy(event)
        self.assertNotIn(SECRET, json.dumps(self.project(event)))
        self.assertEqual(event, before)


if __name__ == "__main__":
    unittest.main()
