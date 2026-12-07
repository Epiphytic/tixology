import os
from pathlib import Path
import tempfile
import unittest

from claude_delivery_preflight import observe_metadata_batch, preflight


def request(marker, event="user_prompt", extra=None):
    def attrs(**values):
        return [
            {"key": name, "value": {"stringValue": value}}
            for name, value in values.items()
        ]

    return {
        "resourceLogs": [{
            "resource": {"attributes": attrs(**{"tixology.phase_p_probe": marker})},
            "scopeLogs": [{"logRecords": [{
                "attributes": attrs(**{"event.name": event, **(extra or {})}),
            }]}],
        }],
    }


class ClaudePreflightTest(unittest.TestCase):
    def test_only_matching_metadata_proves_routing(self):
        self.assertTrue(observe_metadata_batch(request("expected"), "expected"))
        self.assertFalse(observe_metadata_batch(request("other"), "expected"))
        self.assertFalse(observe_metadata_batch(request("expected", "api_request"), "expected"))
        self.assertFalse(observe_metadata_batch({"resourceLogs": []}, "expected"))

    def test_content_in_matching_batch_is_rejected(self):
        for event, extra in (
            ("user_prompt", {"prompt": "SYNTHETIC TEST CONTENT"}),
            ("user_prompt", {"prompt_text": "SYNTHETIC TEST CONTENT"}),
            ("user_prompt", {"unknown": "SYNTHETIC TEST CONTENT"}),
            ("api_request_body", {"body": "SYNTHETIC TEST CONTENT"}),
            ("api_response_body", {"body_ref": "SYNTHETIC TEST CONTENT"}),
        ):
            with self.subTest(event=event):
                with self.assertRaisesRegex(ValueError, "content"):
                    observe_metadata_batch(request("expected", event, extra), "expected")

    def test_subprocess_route_uses_loopback_and_disables_content(self):
        with tempfile.TemporaryDirectory() as directory:
            executable = Path(directory) / "claude-fixture"
            executable.write_text("""#!/usr/bin/env python3
import json, os, sys, urllib.request
assert sys.argv[1:] == [
    "-p", "--no-session-persistence", "--setting-sources", "",
    "--strict-mcp-config", "--tools", "",
]
assert "synthetic routing check" in sys.stdin.read()
assert all(os.environ[flag] == "0" for flag in (
    "OTEL_LOG_RAW_API_BODIES", "OTEL_LOG_USER_PROMPTS",
    "OTEL_LOG_ASSISTANT_RESPONSES", "OTEL_LOG_TOOL_DETAILS", "OTEL_LOG_TOOL_CONTENT",
))
endpoint = os.environ["OTEL_EXPORTER_OTLP_LOGS_ENDPOINT"]
assert endpoint.startswith("http://127.0.0.1:") and endpoint.endswith("/v1/logs")
key, marker = os.environ["OTEL_RESOURCE_ATTRIBUTES"].split("=", 1)
record = {"attributes": [
    {"key": "event.name", "value": {"stringValue": "user_prompt"}},
    {"key": key, "value": {"stringValue": marker}},
]}
data = json.dumps({"resourceLogs": [{"scopeLogs": [{"logRecords": [record]}]}]}).encode()
request = urllib.request.Request(endpoint, data=data, headers={"Content-Type": "application/json"})
with urllib.request.urlopen(request, timeout=2) as response:
    assert response.status == 200
""")
            os.chmod(executable, 0o700)
            self.assertIsNone(preflight(str(executable), 5))

    def test_redacted_prompt_metadata_is_eligible(self):
        self.assertTrue(observe_metadata_batch(request("expected", extra={"prompt": "<REDACTED>"}), "expected"))


if __name__ == "__main__":
    unittest.main()
