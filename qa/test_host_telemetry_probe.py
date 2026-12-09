"""Controls for the isolated host telemetry receiver."""

import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from codex_delivery_probe import HANDOFF, PROMPT as CODEX_PROMPT, scan_profile
from host_telemetry_probe import Receiver, compare_delivery, fixture, main, project_batch, project_codex_batch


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

    def test_matching_provider_and_collector_projections_can_still_miss_fixture_input(self):
        incomplete = {"blocks": [{"role": "user", "redacted": "unapproved_block"}]}
        records = [
            {"event": "api_request_body", "request_body_id": "attempt"} | incomplete,
            {"event": "api_response_body", "request_body_id": "attempt", "request_id": "receipt"},
        ]
        report = compare_delivery(records, {"receipt": incomplete})
        self.assertTrue(report["projected_inputs_match_provider"])
        self.assertFalse(report["parent_role_order_and_digests"])

    def test_rejects_bad_authentication_before_accepting_events(self):
        with Receiver() as receiver:
            request = Request(receiver.url, data=b"not JSON",
                              headers={"Authorization": "Bearer invalid"})
            with self.assertRaises(HTTPError) as status:
                urlopen(request, timeout=2)
            with status.exception as response:
                self.assertEqual(response.code, 401)
            self.assertEqual(receiver.summary()["events"], {})
            self.assertEqual(receiver.summary()["unauthorized"], 1)
            self.assertEqual(receiver.summary()["invalid"], 0)

    def test_wrong_otlp_path_has_its_own_rejection_before_body_decode(self):
        with Receiver() as receiver:
            request = Request(receiver.url.replace("/v1/logs", "/v1/metrics"), data=b"not JSON",
                              headers={"Authorization": receiver.authorization})
            with self.assertRaises(HTTPError) as status:
                urlopen(request, timeout=2)
            with status.exception as response:
                self.assertEqual(response.code, 404)
            self.assertEqual(receiver.summary()["wrong_path"], 1)
            self.assertEqual(receiver.summary()["unauthorized"], 0)
            self.assertEqual(receiver.summary()["invalid"], 0)

    def test_codex_observes_canaries_in_otlp_body_and_unexpected_prompt_fields(self):
        raw = batch({"event.name": "codex.agent_communication"},
                    {"event.name": "codex.user_prompt", "unexpected": CODEX_PROMPT})
        first = raw["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]
        first["body"] = {"stringValue": HANDOFF}
        [communication, prompt] = project_codex_batch(raw)
        self.assertTrue(communication["handoff_canary"])
        self.assertTrue(prompt["content_present"])
        self.assertNotIn(HANDOFF, json.dumps(communication))
        self.assertNotIn(CODEX_PROMPT.splitlines()[0], json.dumps(prompt))

    def test_codex_communication_route_counts_only_complete_linkage(self):
        communication = {"event.name": "codex.agent_communication", "sender_thread_id": "parent",
                         "receiver_thread_id": "child"}
        raw = batch(communication, communication | {"communication_id": "link"})
        self.assertEqual([record["communication_with_route"] for record in project_codex_batch(raw)],
                         [False, True])

    def test_retention_audit_detects_a_canary_if_the_projector_leaks(self):
        raw = batch({"event.name": "codex.agent_communication", "unexpected": HANDOFF})

        def leaking_projection(payload):
            for record in project_codex_batch(payload):
                yield record | {"unexpected": {"retained_payload": [HANDOFF]}}

        for projector, expected in ((project_codex_batch, 0), (leaking_projection, 1)):
            with self.subTest(projector=projector), Receiver(project=projector) as receiver:
                request = Request(receiver.url, data=json.dumps(raw).encode(),
                                  headers={"Authorization": receiver.authorization})
                with urlopen(request, timeout=2) as response:
                    self.assertEqual(response.status, 200)
                self.assertEqual(receiver.summary(canaries=(HANDOFF,))["retained_canary_hits"], expected)

    def test_profile_scan_detects_canaries_in_disposable_state_and_helper(self):
        with TemporaryDirectory() as directory:
            for name in ("state", "helper"):
                location = Path(directory) / name
                location.mkdir()
                (location / "fixture").write_text("unrelated", encoding="utf-8")
                self.assertEqual(scan_profile(location, (HANDOFF,)), 0)
                (location / "fixture").write_text(f"prefix {HANDOFF} suffix", encoding="utf-8")
                self.assertEqual(scan_profile(location, (HANDOFF,)), 1)
                (location / "fixture").write_text(json.dumps({"input": CODEX_PROMPT}), encoding="utf-8")
                self.assertEqual(scan_profile(location, (CODEX_PROMPT,)), 1)

    def test_codex_command_fails_when_a_retained_canary_is_detected(self):
        with patch("sys.argv", ["host_telemetry_probe.py", "codex"]), patch(
            "host_telemetry_probe.codex_fixture", return_value={
                "provider": {"result": "qualified_synthetic_delivery"},
                "telemetry": {"events": {"codex.api_request": 1}, "retained_canary_hits": 1,
                              "unauthorized": 0, "wrong_path": 0, "invalid": 0,
                              "content_in_prompt_event": 0},
                "profile_canary_hits": {"codex_home": 0, "helper": 0},
            },
        ), patch("builtins.print"):
            self.assertEqual(main(), 1)

    @unittest.skipUnless(os.environ.get("TIX_RUN_CLAUDE_TELEMETRY") == "1",
                         "opt in to running the isolated installed Claude")
    def test_installed_claude_emits_metadata_to_the_authenticated_receiver(self):
        report = fixture("metadata")
        self.assertEqual(report["exit"], 0, report)
        self.assertGreater(report["provider"]["completed"], 0, report)
        self.assertGreater(report["telemetry"]["events"].get("user_prompt", 0), 0, report)
        self.assertNotIn("api_request_body", report["telemetry"]["events"])
        self.assertEqual(report["telemetry"]["content_in_prompt_event"], 0, report)

    @unittest.skipUnless(os.environ.get("TIX_RUN_CLAUDE_TELEMETRY") == "1", "opt in")
    def test_installed_claude_joins_inline_attempts_and_redacts_native_tool_history(self):
        report = fixture("inline")
        self.assertEqual(report["exit"], 0, report)
        self.assertTrue(report["comparison"]["projected_inputs_match_provider"], report)
        self.assertTrue(report["comparison"]["parent_role_order_and_digests"], report)
        self.assertTrue(report["comparison"]["native_tool_history_redacted"], report)
        self.assertEqual(report["comparison"]["discarded_response_bodies"], 2, report)
        self.assertEqual(report["comparison"]["child_request_events"], 0, report)
        self.assertFalse(report["provider"]["agent_tool"], report)
        self.assertEqual(report["profile_canary_hits"], 0, report)

    @unittest.skipUnless(os.environ.get("TIX_RUN_CLAUDE_TELEMETRY") == "1", "opt in")
    def test_installed_claude_distinguishes_provider_retry_attempts(self):
        report = fixture("provider-drop")
        self.assertEqual(report["exit"], 0, report)
        self.assertEqual(report["provider"]["receipts"], 3, report)
        self.assertEqual(report["comparison"]["unanswered_attempts"], 1, report)
        self.assertEqual(report["telemetry"]["missing_event_identity"], 0, report)
        self.assertTrue(report["comparison"]["unique_attempt_ids"], report)
        self.assertTrue(report["comparison"]["projected_inputs_match_provider"], report)

    @unittest.skipUnless(os.environ.get("TIX_RUN_CLAUDE_TELEMETRY") == "1", "opt in")
    def test_installed_claude_rejects_bad_auth_without_interrupting_provider(self):
        report = fixture("auth-failure")
        self.assertEqual(report["exit"], 0, report)
        self.assertGreater(report["provider"]["completed"], 0, report)
        self.assertGreater(report["telemetry"]["unauthorized"], 0, report)
        self.assertEqual(report["telemetry"]["exports"], 0, report)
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
        self.assertEqual(report["telemetry"]["duplicates"], 0, report)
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
        self.assertEqual(report["telemetry"]["events"].get("codex.api_request"), 3, report)
        self.assertEqual(report["telemetry"]["api_requests_with_attempt"], 3, report)
        self.assertEqual(report["telemetry"]["api_requests_with_inference_id"], 0, report)
        self.assertGreater(report["telemetry"]["communications_with_route"], 0, report)
        self.assertGreater(report["telemetry"]["events"].get("codex.user_prompt", 0), 0, report)
        self.assertEqual(report["telemetry"]["assembled_inputs"], 0, report)
        self.assertEqual(report["telemetry"]["api_requests_with_thread_and_turn"], 0, report)
        self.assertEqual(report["telemetry"]["retained_canary_hits"], 0, report)
        self.assertEqual(report["telemetry"]["unauthorized"], 0, report)
        self.assertEqual(report["telemetry"]["wrong_path"], 0, report)
        self.assertEqual(report["telemetry"]["content_in_prompt_event"], 0, report)
        self.assertEqual(report["profile_canary_hits"], {"codex_home": 0, "helper": 0}, report)

    @unittest.skipUnless(os.environ.get("TIX_RUN_CODEX_DELIVERY_PROBE") == "1", "opt in")
    def test_installed_codex_rejects_bad_export_auth_without_interrupting_delivery(self):
        from host_telemetry_probe import codex_fixture

        report = codex_fixture(bad_auth=True)
        self.assertEqual(report["provider"]["result"], "qualified_synthetic_delivery", report)
        self.assertGreater(report["telemetry"]["unauthorized"], 0, report)
        for key in ("wrong_path", "invalid", "exports", "accepted_wire_bytes"):
            self.assertEqual(report["telemetry"][key], 0, report)
        self.assertEqual(report["telemetry"]["events"], {}, report)
        self.assertEqual(report["profile_canary_hits"], {"codex_home": 0, "helper": 0}, report)


if __name__ == "__main__":
    unittest.main()
