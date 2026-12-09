"""Controls for the isolated host telemetry receiver."""

import json
import os
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from host_telemetry_probe import Receiver, fixture, project_batch


CANARY = "Synthetic content to discard."


def batch(*events):
    records = [{"attributes": [
        {"key": key, "value": {"stringValue": value}} for key, value in event.items()
    ]} for event in events]
    return {"resourceLogs": [{"scopeLogs": [{"logRecords": records}]}]}


def event(sequence, **attrs):
    return {"event.name": "api_request_body", "event.sequence": sequence,
            "session.id": "session", "prompt.id": "prompt"} | attrs


class HostTelemetryProbe(unittest.TestCase):
    def test_deduplication_uses_session_sequence_not_prompt(self):
        first = event("1", request_body_id="attempt-1", body=CANARY)
        second = event("2", request_body_id="attempt-2", body=CANARY)
        with Receiver() as receiver:
            receiver.ingest(batch(first, second, first))
            self.assertEqual(receiver.summary()["events"], {"api_request_body": 2})
            self.assertEqual(receiver.summary()["duplicates"], 1)

    def test_projection_drops_unknown_and_response_content(self):
        response = event("2", **{"event.name": "api_response_body", "body": CANARY,
                                 "request_body_id": "attempt-1", "unknown": CANARY})
        [record] = project_batch(batch(response))
        self.assertEqual(record["request_body_id"], "attempt-1")
        self.assertNotIn(CANARY, json.dumps(record))

    def test_rejects_bad_authentication_before_accepting_events(self):
        with Receiver() as receiver:
            request = Request(receiver.url, data=json.dumps(batch(event("1"))).encode(),
                              headers={"Authorization": "Bearer invalid"})
            with self.assertRaises(HTTPError) as status:
                urlopen(request, timeout=2)
            with status.exception as response:
                self.assertEqual(response.code, 401)
            self.assertEqual(receiver.summary()["events"], {})
            self.assertEqual(receiver.summary()["unauthorized"], 1)

    @unittest.skipUnless(os.environ.get("TIX_RUN_CLAUDE_TELEMETRY") == "1",
                         "opt in to running the isolated installed Claude")
    def test_installed_claude_emits_metadata_to_the_authenticated_receiver(self):
        report = fixture("metadata")
        self.assertEqual(report["exit"], 0, report)
        self.assertGreater(report["provider"]["completed"], 0, report)
        self.assertGreater(report["telemetry"]["events"].get("user_prompt", 0), 0, report)
        self.assertNotIn("api_request_body", report["telemetry"]["events"])


    @unittest.skipUnless(os.environ.get("TIX_RUN_CLAUDE_TELEMETRY") == "1", "opt in")
    def test_installed_claude_joins_inline_attempts_and_redacts_native_tool_history(self):
        report = fixture("inline")
        self.assertEqual(report["exit"], 0, report)
        self.assertTrue(report["comparison"]["projected_inputs_match_provider"], report)
        self.assertTrue(report["comparison"]["parent_role_order_and_digests"], report)
        self.assertTrue(report["comparison"]["native_tool_history_redacted"], report)
        self.assertEqual(report["comparison"]["discarded_response_bodies"], 2, report)
        self.assertEqual(report["profile_canary_hits"], 0, report)

    @unittest.skipUnless(os.environ.get("TIX_RUN_CLAUDE_TELEMETRY") == "1", "opt in")
    def test_installed_claude_distinguishes_provider_retry_attempts(self):
        report = fixture("provider-drop")
        self.assertEqual(report["exit"], 0, report)
        self.assertEqual(report["provider"]["receipts"], 3, report)
        self.assertEqual(report["comparison"]["unanswered_attempts"], 1, report)
        self.assertTrue(report["comparison"]["unique_attempt_ids"], report)
        self.assertTrue(report["comparison"]["projected_inputs_match_provider"], report)

    @unittest.skipUnless(os.environ.get("TIX_RUN_CLAUDE_TELEMETRY") == "1", "opt in")
    def test_installed_claude_rejects_bad_auth_without_interrupting_provider(self):
        report = fixture("auth-failure")
        self.assertEqual(report["exit"], 0, report)
        self.assertGreater(report["provider"]["completed"], 0, report)
        self.assertGreater(report["telemetry"]["unauthorized"], 0, report)
        self.assertEqual(report["telemetry"]["events"], {}, report)

    def test_inline_collection_stops_when_metadata_route_cannot_be_verified(self):
        with patch("host_telemetry_probe.run_claude", return_value={
            "exit": 0, "telemetry": {"events": {}}, "profile_canary_hits": 0,
        }) as run:
            report = fixture("inline")
        run.assert_called_once_with("metadata", "claude")
        self.assertEqual(report["reason"], "unconfirmed_metadata_route")

    @unittest.skipUnless(os.environ.get("TIX_RUN_CLAUDE_TELEMETRY") == "1", "opt in")
    def test_installed_claude_completes_after_losing_collector_acknowledgment(self):
        report = fixture("lost-ack")
        self.assertEqual(report["exit"], 0, report)
        self.assertEqual(report["telemetry"]["lost_acknowledgments"], 1, report)
        self.assertEqual(report["telemetry"]["conflicts"], 0, report)
        self.assertTrue(report["comparison"]["projected_inputs_match_provider"], report)

    def test_lost_ack_and_explicit_replay_keep_one_effect(self):
        from http.client import RemoteDisconnected

        with Receiver(drop_ack=True) as receiver:
            request = Request(receiver.url, data=json.dumps(batch(event("1"))).encode(),
                              headers={"Authorization": receiver.authorization})
            with self.assertRaises(RemoteDisconnected):
                urlopen(request, timeout=2)
            with urlopen(request, timeout=2) as response:
                self.assertEqual(response.status, 200)
            self.assertEqual(receiver.summary()["events"], {"api_request_body": 1})
            self.assertEqual(receiver.summary()["duplicates"], 1)


    @unittest.skipUnless(os.environ.get("TIX_RUN_CODEX_DELIVERY_PROBE") == "1", "opt in")
    def test_codex_telemetry_reports_native_requests_without_assembled_input(self):
        from host_telemetry_probe import codex_fixture

        report = codex_fixture()
        self.assertEqual(report["provider"]["result"], "qualified_synthetic_delivery", report)
        self.assertGreater(report["telemetry"]["events"].get("codex.api_request", 0), 0, report)
        self.assertEqual(report["telemetry"]["assembled_inputs"], 0, report)
        self.assertEqual(report["telemetry"]["api_requests_with_thread_and_turn"], 0, report)
        self.assertGreater(report["telemetry"]["present_handoff_canaries_before_projection"], 0, report)
        self.assertTrue(report["telemetry"]["synthetic_content_removed"], report)


if __name__ == "__main__":
    unittest.main()
