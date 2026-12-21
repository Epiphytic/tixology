"""Exercise the offline warm-container model fixture."""
import json
import unittest
from warm_fixture import response, receipt, assignment


class WarmFixture(unittest.TestCase):
    def test_request_requires_pinned_input(self):
        data = {"generation": 7, "digest": "b" * 64, "model": "synthetic",
                "engine": "opencode", "provider_port": 41371, "prompt": "exact ticket"}
        wire = json.dumps(data).encode()
        self.assertEqual(assignment(wire, ["b" * 64, "process"]), data)
        for pin in [["c" * 64, "process"], ["b" * 64, "vm"]]:
            with self.assertRaises(ValueError):
                assignment(wire, pin)

    def test_mismatched_handoff(self):
        request = {"provider_port": 41371, "engine": "codex", "generation": 1, "model": "gpt-6.2", "digest": "a" * 64}
        result = request | {"pid": 2, "startup": {"session": "s"},
                            "completion": {"session": "s", "turn": "t"},
                            "handoff": {"session": "s", "turn": "other", "status": "completed"}}
        with self.assertRaises(ValueError):
            receipt(request, result)
        result["handoff"]["turn"] = "t"
        with self.assertRaises(ValueError):
            receipt(request, result | {"provider_port": 41372})
        self.assertEqual(receipt(request, result),
                         {"engine": "codex", "pid": 2, "session": "s", "turn": "t"})

    def test_codex(self):
        wire = response("codex", "/v1/responses", {"input": ["current"]}, "current")
        self.assertIn(b"response.output_item.done", wire)
        self.assertIn(b"response.completed", wire)

    def test_opencode(self):
        wire = response("opencode", "/v1/chat/completions", {"messages": ["current"]}, "current")
        self.assertIn(b"data: [DONE]", wire)

    def test_missing_or_previous_prompt(self):
        for body in ([], ["current", "warm-ticket-codex-1"]):
            with self.assertRaises(ValueError):
                response("codex", "/v1/responses", {"input": body}, "current")


if __name__ == "__main__":
    unittest.main()
